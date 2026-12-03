//! U-74 L9a: the BFT output marks a block output only once the sequencer took it, and gives the blocks after the mark again after a restart. The
//! sequencer, restarted on its journal, skips what it took before (the blocks up to its last `O` line, and in the block it was taking the requests
//! and the tick its events show) and takes the rest: its events are those of a run that never stopped.
#![allow(clippy::unwrap_used, reason = "integration test")]
use std::sync::Arc;

use canton_participant::sequencing_wire as sw;
use canton_participant::topology_wire::Ed25519Key;
use canton_sequencer_server::onboarding::{Registered, Registry};
use canton_sequencer_server::synchronizer_state::TopologyStore;
use canton_sequencer_server::{new_synchronizer_in, ConnectService, SynchronizerConfig};

fn member(kind: &str, name: &str, seed: u8) -> (String, Ed25519Key, Registered) {
    let key = Ed25519Key::from_seed([seed; 32]);
    let id = format!("{kind}::{name}::{}", key.fingerprint);
    let raw = canton_algo::member_signature::own_ed25519_key(&key.spki_der).unwrap();
    let registered = Registered {
        member: id.clone(),
        signing_keys: vec![raw.clone()],
        authentication_keys: vec![raw],
        encryption_keys: Vec::new(),
    };
    (id, key, registered)
}

fn dir(label: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ordered-recovery-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The service on the journal in `state`, with alice and bob (participants) and a sequencer as members.
fn open(state: &std::path::Path, config: &SynchronizerConfig) -> ConnectService {
    let store = Arc::new(TopologyStore::initial(
        &config.name,
        &config.sequencer_name,
        "rm1",
        &config.keys,
    ));
    let registry = Arc::new(Registry::default());
    for (_, _, registered) in [
        member("PAR", "alice", 41),
        member("PAR", "bob", 42),
        member("SEQ", "seq", 43),
    ] {
        registry.insert(registered);
    }
    ConnectService::open_seeded(config.clone(), store, registry, None, Some(state)).unwrap()
}

/// What the orderer gives: blocks of `(message id, time)` requests from alice to bob, each with its BFT time and whether it ends an epoch whose
/// tick is due (`tick_at_least`).
struct Block {
    number: i64,
    time: i64,
    requests: Vec<(&'static str, i64)>,
    tick: bool,
}

fn blocks(base: i64) -> Vec<Block> {
    vec![
        Block {
            number: 1,
            time: base,
            requests: vec![("m1", base), ("m2", base + 1)],
            tick: false,
        },
        // an empty block makes nothing and leaves no `O` line
        Block {
            number: 2,
            time: base + 500,
            requests: vec![],
            tick: false,
        },
        Block {
            number: 3,
            time: base + 1_000,
            requests: vec![("m3", base + 1_000), ("m4", base + 1_001)],
            tick: true,
        },
        Block {
            number: 4,
            time: base + 2_000,
            requests: vec![("m5", base + 2_000)],
            tick: false,
        },
        Block {
            number: 5,
            time: base + 3_000,
            requests: vec![],
            tick: false,
        },
    ]
}

/// Gives `blocks` to the service's sequencer as the output does.
fn deliver(service: &ConnectService, blocks: &[Block]) {
    let (alice, alice_key, _) = member("PAR", "alice", 41);
    let (bob, _, _) = member("PAR", "bob", 42);
    let sequencer = service.sequencer();
    for block in blocks {
        for (id, at) in &block.requests {
            let plain = sw::submission_request(
                &alice,
                id,
                &[(bob.clone(), b"hi".to_vec())],
                at + 60_000_000,
            );
            let body = sw::signed_submission_request(plain, &alice_key);
            sequencer.apply_ordered_request(block.number, "send", &body, *at);
        }
        let last = block.requests.last().map_or(block.time, |(_, at)| *at);
        sequencer.finish_ordered_block(block.number, block.time, block.tick.then_some(last));
    }
}

/// The events of the journal in `state`, in order (`E` lines without the chain link, which depends on nothing else).
fn events(state: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(state.join("journal"))
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("E "))
        .map(str::to_string)
        .collect()
}

/// Cuts the journal in `state` after its `keep`-th line, as a stop there leaves it.
fn cut_journal(state: &std::path::Path, keep: usize) {
    let text = std::fs::read_to_string(state.join("journal")).unwrap();
    let lines: Vec<&str> = text.lines().take(keep).collect();
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    std::fs::write(state.join("journal"), text).unwrap();
}

fn journal_lines(state: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(state.join("journal"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

/// A run that never stops, and runs stopped at each line of the journal: restarted and given every block again (the output's mark is behind, as
/// it is when the stop comes before it), the journal holds the same events in the same order.
///
/// [CANTON-NOTE: LIMITATION] A stop between two event lines of one request (one line per recipient) loses that request's later recipients: it is
/// not taken again, since that would make its first events and its traffic twice. Those cuts are checked to lose exactly those lines and nothing
/// else (`UNRESOLVED.md` U-74: the journal is not framed per request).
#[test]
fn a_sequencer_given_blocks_again_after_a_restart_makes_the_events_of_a_run_that_never_stopped() {
    let base = 1_800_000_000_000_000;
    let reference = dir("reference");
    let config = new_synchronizer_in(&reference, "recovery", "seq", 1).unwrap();
    {
        let service = open(&reference, &config);
        deliver(&service, &blocks(base));
    }
    let expected = events(&reference);
    let all = journal_lines(&reference);
    assert!(
        all.iter().filter(|l| l.starts_with("O ")).count() == 3,
        "one `O` line per block that made something: {all:?}"
    );
    assert!(expected.len() >= 6, "five sends and a tick: {expected:?}");
    let first_event = all.iter().position(|l| l.starts_with("E ")).unwrap();
    // every point a stop can leave the journal at, from before the first event to the end
    let (mut boundaries, mut within_request) = (0, 0);
    for keep in first_event..=all.len() {
        let state = dir(&format!("stop-{keep}"));
        for file in std::fs::read_dir(&reference).unwrap() {
            let file = file.unwrap();
            if file.file_name() != "lock" {
                std::fs::copy(file.path(), state.join(file.file_name())).unwrap();
            }
        }
        cut_journal(&state, keep);
        {
            let service = open(&state, &config);
            deliver(&service, &blocks(base));
        }
        // the event lines of the request the stop cut through, which nothing writes again
        let time = |l: &str| l.split(' ').nth(2).map(str::to_string);
        let cut_request = keep
            .checked_sub(1)
            .and_then(|i| all.get(i))
            .filter(|l| l.starts_with("E "))
            .and_then(|l| time(l));
        let lost: Vec<&String> = all[keep..]
            .iter()
            .take_while(|l| l.starts_with("E ") && cut_request.is_some() && time(l) == cut_request)
            .collect();
        // and the member's next event links to the event before the lost one (`previous_timestamp` is the member's previous event)
        let mut want: Vec<String> = Vec::new();
        let mut relink: std::collections::BTreeMap<String, String> = Default::default();
        for e in &expected {
            let mut fields: Vec<String> = e.split(' ').map(str::to_string).collect();
            if lost.contains(&e) {
                relink.insert(fields[1].clone(), fields[3].clone());
                continue;
            }
            if let Some(previous) = relink.remove(&fields[1]) {
                fields[3] = previous;
            }
            want.push(fields.join(" "));
        }
        if lost.is_empty() {
            boundaries += 1;
        } else {
            within_request += 1;
        }
        assert_eq!(
            events(&state),
            want,
            "stopped after journal line {keep} ({:?}), {} line(s) of the request cut through lost",
            all.get(keep.saturating_sub(1)),
            lost.len()
        );
        let _ = std::fs::remove_dir_all(&state);
    }
    // the five sends to bob make a receipt for alice too: five cuts fall inside a request, the others between requests, blocks and marks
    assert_eq!(within_request, 5, "cuts inside a request");
    assert!(boundaries >= 9, "cuts between requests: {boundaries}");
    let _ = std::fs::remove_dir_all(&reference);
}

/// The journal keeps only the last `O` line when it is compacted, and every event after it, so a restart after a compaction still knows how far
/// the block it was taking got.
#[test]
fn a_compacted_journal_keeps_the_last_mark_and_what_follows_it() {
    let base = 1_800_000_000_000_000;
    let state = dir("compacted");
    let config = new_synchronizer_in(&state, "recovery", "seq", 1).unwrap();
    {
        let service = open(&state, &config);
        deliver(&service, &blocks(base));
    }
    let expected = events(&state);
    // the compaction runs when the journal is opened
    drop(open(&state, &config));
    let lines = journal_lines(&state);
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.starts_with("O "))
            .collect::<Vec<_>>(),
        vec!["O 4"],
        "{lines:?}"
    );
    {
        let service = open(&state, &config);
        deliver(&service, &blocks(base));
    }
    assert_eq!(events(&state), expected, "nothing is taken twice");
    let _ = std::fs::remove_dir_all(&state);
}
