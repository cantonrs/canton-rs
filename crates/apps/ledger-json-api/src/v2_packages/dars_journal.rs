//! Atomic, deduplicated persistence and rollback for `dars.journal` (U-64, U-66, Medium #1/#2).
//!
//! [CANTON-NOTE: INVARIANT] `dars.journal` uses a 100% backward-compatible line format consumed
//! by `NodeCommitter::restore_admin_in` and `supervisor/snapshot/bundle.rs`:
//! - `<base64(dar_bytes)>` when DAR `description` is empty (identical to legacy format), or
//! - `<base64(dar_bytes)>\t<base64(description_utf8)>` when `description` is non-empty.
//!
//! Every mutation rewrites the key atomically via `JournalStore::write` (`FileStore::write`
//! temp-file `fsync` + `rename` + `sync_dir`, or `PgStore::write`), deduplicated by
//! `main_package_id` with **first-wins** semantics (`on conflict (main_package_id) do nothing`,
//! matching Canton 3.7.2 `DbDamlPackageStore.scala:313-314`). Any corrupt/unparseable line in
//! `dars.journal` fails closed (`Err`) so an unrelated upload or removal can never silently drop
//! corrupt entries (Medium #1). Upload paths persist BEFORE loading/vetting and hold an RAII
//! [`DarJournalGuard`] that rolls back ONLY on storage-phase failures (never on vetting failures,
//! U-66).

use std::collections::BTreeSet;
use std::sync::Arc;

use sha2::Digest;

use crate::service::ExecutionService;
use crate::v2::JournalStore;

const DARS_JOURNAL_KEY: &str = "dars.journal";

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// One validated DAR to persist into `dars.journal`.
pub(super) struct JournalDarUpload<'a> {
    pub(super) main_package_id: &'a str,
    pub(super) bytes: &'a [u8],
    pub(super) description: &'a str,
}

/// Decoded `dars.journal` entry returned by [`decode_unique_journal_dars`].
#[cfg(feature = "protocol")]
pub(crate) struct DecodedJournalDar {
    pub(crate) bytes: Arc<[u8]>,
    pub(crate) loaded: lf_archive::SharedLoadedDar,
    pub(crate) description: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct JournalDarEntry {
    main_package_id: String,
    dar_b64: String,
    description: String,
}

/// RAII rollback guard for `dars.journal` writes during storage-phase DAR loading.
///
/// If dropped without [`Self::commit`], restores `pre_text` atomically via [`JournalStore::write`].
pub(super) struct DarJournalGuard<'a> {
    service: Option<&'a ExecutionService>,
    store: Option<Arc<dyn JournalStore>>,
    pre_text: String,
    committed_cache: Option<([u8; 32], BTreeSet<String>)>,
    modified: bool,
}

impl<'a> DarJournalGuard<'a> {
    pub(super) fn noop() -> Self {
        Self {
            service: None,
            store: None,
            pre_text: String::new(),
            committed_cache: None,
            modified: false,
        }
    }

    fn armed(
        service: &'a ExecutionService,
        store: Arc<dyn JournalStore>,
        pre_text: String,
        committed_cache: ([u8; 32], BTreeSet<String>),
    ) -> Self {
        Self {
            service: Some(service),
            store: Some(store),
            pre_text,
            committed_cache: Some(committed_cache),
            modified: true,
        }
    }

    /// Marks the journal update durable and disables rollback on drop.
    pub(super) fn commit(mut self) {
        self.modified = false;
        if let (Some(service), Some(cache_entry)) = (self.service, self.committed_cache.take()) {
            let mut cache = service
                .v2_state()
                .dars_journal_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *cache = Some(cache_entry);
        }
    }

    /// Explicitly rolls back `dars.journal` to its pre-call snapshot, propagating any write error
    /// so upload handlers can escalate unrecovered journal divergence to HTTP 500 / gRPC 13
    /// (U-64-R1-F5). `Drop` remains as a panic safety net.
    pub(super) fn rollback(mut self) -> Result<(), String> {
        self.rollback_inner()
    }

    fn rollback_inner(&mut self) -> Result<(), String> {
        if !self.modified {
            return Ok(());
        }
        self.modified = false;
        if let Some(service) = self.service {
            let mut cache = service
                .v2_state()
                .dars_journal_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *cache = None;
        }
        if let Some(store) = self.store.as_ref() {
            store.write(DARS_JOURNAL_KEY, &self.pre_text)?;
        }
        Ok(())
    }
}

impl Drop for DarJournalGuard<'_> {
    fn drop(&mut self) {
        if let Err(err) = self.rollback_inner() {
            crate::diag::diag_eprintln!(
                "failed to roll back {DARS_JOURNAL_KEY} after DAR storage failure: {err}"
            );
        }
    }
}

fn decode_b64_strict(raw: &str) -> Option<Vec<u8>> {
    // [CANTON-NOTE: INVARIANT] Reject empty strings, impossible 4k+1 unpadded lengths, inner `=`
    // characters, excessive padding (>2), and any padded input whose total length is not a
    // multiple of 4 (e.g., `"A="`, `"A=="`, `"AA="`, `"AAAA=="`, `"AAAAA=="`; U-66-R1-F2).
    let stripped = raw.trim_end_matches('=');
    let pad_len = raw.len() - stripped.len();
    if stripped.is_empty()
        || stripped.len() % 4 == 1
        || pad_len > 2
        || stripped.contains('=')
        || (pad_len > 0 && !raw.len().is_multiple_of(4))
    {
        return None;
    }
    crate::v2::unbase64(raw)
}

fn format_single_line(dar_b64: &str, description: &str) -> String {
    if description.is_empty() {
        dar_b64.to_string()
    } else {
        format!("{dar_b64}\t{}", crate::v2::base64(description.as_bytes()))
    }
}

fn format_journal_lines(entries: &[JournalDarEntry]) -> String {
    if entries.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for entry in entries {
        out.push_str(&format_single_line(&entry.dar_b64, &entry.description));
        out.push('\n');
    }
    out
}

/// Inserts `entry` only if no entry with the same `main_package_id` is already present
/// (`DbDamlPackageStore.scala:313-314`, `on conflict (main_package_id) do nothing`, Medium #2).
fn insert_entry_if_absent(entries: &mut Vec<JournalDarEntry>, entry: JournalDarEntry) {
    if !entries
        .iter()
        .any(|existing| existing.main_package_id == entry.main_package_id)
    {
        entries.push(entry);
    }
}

/// Parses one non-empty `dars.journal` line (`<dar_b64>` or `<dar_b64>\t<desc_b64>`), failing
/// closed on invalid base64, invalid UTF-8 description, or unexpected tab columns (Medium #1/#2).
fn parse_journal_line(line_no: usize, line: &str) -> Result<(String, Vec<u8>, String), String> {
    let mut parts = line.split('\t');
    let dar_b64 = parts
        .next()
        .ok_or_else(|| format!("corrupt empty line {} in {DARS_JOURNAL_KEY}", line_no + 1))?;
    let desc_b64 = parts.next();
    if parts.next().is_some() {
        return Err(format!(
            "corrupt entry on line {} of {DARS_JOURNAL_KEY}: unexpected extra tab columns",
            line_no + 1
        ));
    }
    let bytes = decode_b64_strict(dar_b64).ok_or_else(|| {
        format!(
            "corrupt base64 DAR on line {} of {DARS_JOURNAL_KEY}",
            line_no + 1
        )
    })?;
    let description = match desc_b64 {
        None => String::new(),
        Some(raw_desc) => {
            let desc_bytes = decode_b64_strict(raw_desc).ok_or_else(|| {
                format!(
                    "corrupt base64 DAR description on line {} of {DARS_JOURNAL_KEY}",
                    line_no + 1
                )
            })?;
            String::from_utf8(desc_bytes).map_err(|err| {
                format!(
                    "corrupt UTF-8 DAR description on line {} of {DARS_JOURNAL_KEY}: {err}",
                    line_no + 1
                )
            })?
        }
    };
    Ok((dar_b64.to_string(), bytes, description))
}

/// Parses existing `dars.journal` text into deterministic, `main_package_id`-deduplicated
/// entries (first appearance wins, Medium #2), failing closed on poisoned `loaded_dars` lock OR
/// any corrupt base64 / description / DAR archive line so corrupt lines are NEVER silently dropped
/// during an unrelated upload or removal (Medium #1, U-64-R1-F8).
fn parse_journal_entries(
    service: &ExecutionService,
    text: &str,
) -> Result<Vec<JournalDarEntry>, String> {
    // [CANTON-NOTE: WHY] Clone only `Arc<[u8]>` pointers (not raw DAR bytes) so parsing the
    // journal never copies loaded DAR payloads (`RT-003`).
    let loaded_cache: Vec<(String, Arc<[u8]>)> = service
        .v2_state()
        .loaded_dars
        .lock()
        .map_err(|_| "loaded_dars lock poisoned".to_string())?
        .iter()
        .map(|d| (d.main_package_id.clone(), Arc::clone(&d.bytes)))
        .collect();
    let mut entries: Vec<JournalDarEntry> = Vec::new();
    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_matches(['\r', '\n', ' ']);
        if line.is_empty() {
            continue;
        }
        let (dar_b64, bytes, description) = parse_journal_line(line_no, line)?;
        let main_id = match loaded_cache
            .iter()
            .find(|(_, cached)| !cached.is_empty() && cached.as_ref() == bytes.as_slice())
            .map(|(id, _)| id.clone())
        {
            Some(id) => id,
            None => lf_archive::parse_dar_bytes(&bytes)
                .map(|archive| archive.main_package_id)
                .map_err(|err| {
                    format!(
                        "corrupt DAR archive on line {} of {DARS_JOURNAL_KEY}: {err}",
                        line_no + 1
                    )
                })?,
        };
        insert_entry_if_absent(
            &mut entries,
            JournalDarEntry {
                main_package_id: main_id,
                dar_b64,
                description,
            },
        );
    }
    Ok(entries)
}

/// Atomically persists one or more validated external DARs into `dars.journal` during the storage
/// phase, preserving first-uploaded entries on `main_package_id` conflict (`on conflict do nothing`,
/// Medium #2), failing closed on corrupt existing lines (Medium #1), and returning an RAII
/// rollback guard for storage-phase failures.
pub(super) fn persist_dars_for_upload<'a>(
    service: &'a ExecutionService,
    dars: &[JournalDarUpload<'_>],
) -> Result<DarJournalGuard<'a>, String> {
    if dars.is_empty() {
        return Ok(DarJournalGuard::noop());
    }
    if let Some(store) = service.v2_state().journal_store()? {
        let pre_text = store.read(DARS_JOURNAL_KEY)?.unwrap_or_default();
        let pre_hash = sha256_bytes(pre_text.as_bytes());
        // [CANTON-NOTE: WHY] Fast-path duplicate uploads (`RT-003`): when `dars.journal` bytes are
        // cryptographically unchanged (same SHA-256) since the last validated write/parse AND
        // every requested `main_package_id` is already present, skip base64/ZIP re-parsing while
        // still failing closed whenever the underlying store is modified or corrupted externally.
        {
            let cache = service
                .v2_state()
                .dars_journal_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((cached_hash, cached_ids)) = cache.as_ref() {
                if *cached_hash == pre_hash
                    && dars.iter().all(|d| cached_ids.contains(d.main_package_id))
                {
                    return Ok(DarJournalGuard::noop());
                }
            }
        }
        let mut entries = parse_journal_entries(service, &pre_text)?;
        for dar in dars {
            insert_entry_if_absent(
                &mut entries,
                JournalDarEntry {
                    main_package_id: dar.main_package_id.to_string(),
                    dar_b64: crate::v2::base64(dar.bytes),
                    description: dar.description.to_string(),
                },
            );
        }
        let next_text = format_journal_lines(&entries);
        let next_ids: BTreeSet<String> =
            entries.iter().map(|e| e.main_package_id.clone()).collect();
        if next_text == pre_text {
            let mut cache = service
                .v2_state()
                .dars_journal_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *cache = Some((pre_hash, next_ids));
            return Ok(DarJournalGuard::noop());
        }
        let next_hash = sha256_bytes(next_text.as_bytes());
        store.write(DARS_JOURNAL_KEY, &next_text)?;
        return Ok(DarJournalGuard::armed(
            service,
            store,
            pre_text,
            (next_hash, next_ids),
        ));
    }

    // Fallback for legacy append-only `set_journal_sink_for_test` callers without a `JournalStore`.
    if !service.v2_state().has_journal_sink()? {
        return Ok(DarJournalGuard::noop());
    }
    let already_loaded: BTreeSet<String> = service
        .v2_state()
        .loaded_dars
        .lock()
        .map_err(|_| "loaded_dars lock poisoned".to_string())?
        .iter()
        .map(|d| d.main_package_id.clone())
        .collect();
    let mut seen_in_batch = BTreeSet::new();
    for dar in dars {
        if already_loaded.contains(dar.main_package_id)
            || !seen_in_batch.insert(dar.main_package_id)
        {
            continue;
        }
        let line = format_single_line(&crate::v2::base64(dar.bytes), dar.description);
        if !service.v2_state().journal(DARS_JOURNAL_KEY, || Ok(line)) {
            return Err("append journal sink failed".to_string());
        }
    }
    Ok(DarJournalGuard::noop())
}

/// Atomically rewrites `dars.journal` omitting `main_package_id` (and deduplicating any legacy
/// duplicate lines), failing closed if reading, parsing corrupt lines, or writing `dars.journal`
/// fails, or if only an append-only `journal_sink` is configured without a whole-key
/// [`JournalStore`] (U-64, U-64-R1-F5, Medium #1).
pub(super) fn remove_dar_from_journal(
    service: &ExecutionService,
    main_package_id: &str,
) -> Result<(), String> {
    let Some(store) = service.v2_state().journal_store()? else {
        if service.v2_state().has_journal_sink()? {
            return Err(
                "cannot remove DAR from append-only journal_sink without JournalStore".to_string(),
            );
        }
        return Ok(());
    };
    let pre_text = store.read(DARS_JOURNAL_KEY)?.unwrap_or_default();
    if pre_text.trim_matches(['\r', '\n', ' ']).is_empty() {
        return Ok(());
    }
    let mut entries = parse_journal_entries(service, &pre_text)?;
    entries.retain(|entry| entry.main_package_id != main_package_id);
    let next_text = format_journal_lines(&entries);
    let next_ids: BTreeSet<String> = entries.iter().map(|e| e.main_package_id.clone()).collect();
    if next_text != pre_text {
        store.write(DARS_JOURNAL_KEY, &next_text)?;
    }
    {
        let mut cache = service
            .v2_state()
            .dars_journal_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *cache = Some((sha256_bytes(next_text.as_bytes()), next_ids));
    }
    Ok(())
}

/// Decodes `dars.journal` lines into unique [`DecodedJournalDar`] entries ordered by first
/// appearance (first entry wins on duplicate `main_package_id`, matching `DbDamlPackageStore`),
/// failing closed on any corrupt base64, description, or DAR archive line (Medium #1/#2).
#[cfg(feature = "protocol")]
pub(crate) fn decode_unique_journal_dars(text: &str) -> Result<Vec<DecodedJournalDar>, String> {
    let mut entries: Vec<DecodedJournalDar> = Vec::new();
    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_matches(['\r', '\n', ' ']);
        if line.is_empty() {
            continue;
        }
        let (_, bytes, description) = parse_journal_line(line_no, line)?;
        let loaded = lf_archive::parse_shared_dar(std::io::Cursor::new(&bytes)).map_err(|err| {
            format!(
                "corrupt DAR archive on line {} of {DARS_JOURNAL_KEY}: {err}",
                line_no + 1
            )
        })?;
        let main_id = loaded.archive.main_package_id.as_str();
        if !entries
            .iter()
            .any(|existing| existing.loaded.archive.main_package_id == main_id)
        {
            entries.push(DecodedJournalDar {
                bytes: Arc::from(bytes),
                loaded,
                description,
            });
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn sample_and_tree_dars() -> (Vec<u8>, String, Vec<u8>, String) {
        let sample_bytes = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/target/sample-contract.dar"),
        )
        .expect("read sample-contract.dar");
        let tree_bytes = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../contracts/fixtures/tree/target/tree-view.dar"),
        )
        .expect("read tree-view.dar");
        let sample_id = lf_archive::parse_dar_bytes(&sample_bytes)
            .expect("parse sample")
            .main_package_id;
        let tree_id = lf_archive::parse_dar_bytes(&tree_bytes)
            .expect("parse tree")
            .main_package_id;
        (sample_bytes, sample_id, tree_bytes, tree_id)
    }

    #[test]
    fn parse_journal_entries_fails_closed_on_corrupt_base64_and_corrupt_dar_lines() {
        let (sample_bytes, _, _, _) = sample_and_tree_dars();
        let svc = ExecutionService::new();
        let sample_b64 = crate::v2::base64(&sample_bytes);

        let bad_b64_journal = format!("{sample_b64}\nnot-valid-base64!!!\n");
        let err_b64 = parse_journal_entries(&svc, &bad_b64_journal)
            .expect_err("Medium #1: corrupt base64 line must fail closed");
        assert!(
            err_b64.contains("corrupt base64 DAR on line 2"),
            "unexpected error: {err_b64}"
        );

        let non_dar_b64 = crate::v2::base64(b"valid-base64-but-not-a-dar-archive");
        let bad_dar_journal = format!("{sample_b64}\n{non_dar_b64}\n");
        let err_dar = parse_journal_entries(&svc, &bad_dar_journal)
            .expect_err("Medium #1: corrupt DAR archive line must fail closed");
        assert!(
            err_dar.contains("corrupt DAR archive on line 2"),
            "unexpected error: {err_dar}"
        );

        let bad_desc_journal = format!("{sample_b64}\tnot-b64!!!\n");
        let err_desc = parse_journal_entries(&svc, &bad_desc_journal)
            .expect_err("Medium #1: corrupt description base64 must fail closed");
        assert!(
            err_desc.contains("corrupt base64 DAR description on line 1"),
            "unexpected error: {err_desc}"
        );

        let bad_utf8_desc = format!("{sample_b64}\t{}\n", crate::v2::base64(&[0xff, 0xfe]));
        let err_utf8 = parse_journal_entries(&svc, &bad_utf8_desc)
            .expect_err("Medium #1: invalid UTF-8 description must fail closed");
        assert!(
            err_utf8.contains("corrupt UTF-8 DAR description on line 1"),
            "unexpected error: {err_utf8}"
        );

        let extra_col = format!(
            "{sample_b64}\t{}\textra\n",
            crate::v2::base64(b"valid-desc")
        );
        let err_col = parse_journal_entries(&svc, &extra_col)
            .expect_err("Medium #1: extra tab column must fail closed");
        assert!(
            err_col.contains("unexpected extra tab columns"),
            "unexpected error: {err_col}"
        );

        // U-66-R1-F2: all 5 malformed padded base64 shapes MUST fail closed in both DAR and
        // description columns, even when `loaded_dars` contains a legacy empty-bytes entry.
        svc.v2_state()
            .loaded_dars
            .lock()
            .expect("lock loaded_dars")
            .push(crate::v2::LoadedDarEntry {
                main_package_id: "0".repeat(64),
                name: String::new(),
                version: String::new(),
                bytes: Arc::from([]),
                package_ids: Vec::new(),
                description: String::new(),
            });
        for malformed in ["A=", "A==", "AA=", "AAAA==", "AAAAA=="] {
            let err_dar_col = parse_journal_entries(&svc, &format!("{malformed}\n"))
                .expect_err("U-66-R1-F2: malformed padded base64 DAR must fail closed");
            assert!(
                err_dar_col.contains("corrupt base64 DAR on line 1"),
                "malformed={malformed} -> {err_dar_col}"
            );
            let err_desc_col = parse_journal_entries(&svc, &format!("{sample_b64}\t{malformed}\n"))
                .expect_err("U-66-R1-F2: malformed padded base64 description must fail closed");
            assert!(
                err_desc_col.contains("corrupt base64 DAR description on line 1"),
                "malformed={malformed} -> {err_desc_col}"
            );
        }

        // U-66-R1-F2: tab-only journal (`"\t\n"`) must fail closed in BOTH `parse_journal_entries`
        // AND `remove_dar_from_journal` rather than being treated as empty.
        let err_tab = parse_journal_entries(&svc, "\t\n")
            .expect_err("U-66-R1-F2: tab-only line must fail closed in parse_journal_entries");
        assert!(err_tab.contains("corrupt base64 DAR"), "{err_tab}");

        struct StaticJournalStore(String);
        impl JournalStore for StaticJournalStore {
            fn read(&self, _key: &str) -> Result<Option<String>, String> {
                Ok(Some(self.0.clone()))
            }
            fn write(&self, _key: &str, _text: &str) -> Result<(), String> {
                Err("unexpected write on corrupt journal".to_string())
            }
        }
        svc.set_journal_store_for_test(Arc::new(StaticJournalStore("\t\n".to_string())));
        let err_remove_tab = remove_dar_from_journal(&svc, &"0".repeat(64))
            .expect_err("U-66-R1-F2: remove_dar_from_journal must fail closed on tab-only journal");
        assert!(
            err_remove_tab.contains("corrupt base64 DAR"),
            "{err_remove_tab}"
        );
    }

    #[test]
    fn parse_journal_entries_preserves_first_entry_and_description_format() {
        let (sample_bytes, sample_id, tree_bytes, tree_id) = sample_and_tree_dars();
        let svc = ExecutionService::new();
        let sample_b64 = crate::v2::base64(&sample_bytes);
        let tree_b64 = crate::v2::base64(&tree_bytes);

        let line1 = format_single_line(&sample_b64, "first-sample desc\t한국어");
        let line2 = format_single_line(&tree_b64, "");
        let line3 = format_single_line(&sample_b64, "second-sample-must-lose");
        assert!(!line2.contains('\t'), "empty description stays 1-column");

        let text = format!("{line1}\n{line2}\n{line3}\n");
        let parsed = parse_journal_entries(&svc, &text).expect("valid journal");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].main_package_id, sample_id);
        assert_eq!(parsed[0].description, "first-sample desc\t한국어");
        assert_eq!(parsed[1].main_package_id, tree_id);
        assert_eq!(parsed[1].description, "");
    }

    #[cfg(feature = "protocol")]
    #[test]
    fn decode_unique_journal_dars_first_wins_and_fails_closed_on_corrupt_lines() {
        let (sample_bytes, sample_id, tree_bytes, tree_id) = sample_and_tree_dars();
        let sample_b64 = crate::v2::base64(&sample_bytes);
        let tree_b64 = crate::v2::base64(&tree_bytes);

        let legacy_and_desc = format!(
            "{sample_b64}\t{}\n{tree_b64}\n{sample_b64}\t{}\n{tree_b64}\t{}\n",
            crate::v2::base64(b"first-desc"),
            crate::v2::base64(b"later-desc"),
            crate::v2::base64(b"later-tree-desc"),
        );
        let decoded = decode_unique_journal_dars(&legacy_and_desc).expect("decode valid journal");
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].loaded.archive.main_package_id, sample_id);
        assert_eq!(decoded[0].description, "first-desc");
        assert_eq!(decoded[1].loaded.archive.main_package_id, tree_id);
        assert_eq!(
            decoded[1].description, "",
            "Medium #2: legacy 1-column first entry wins over later described duplicate"
        );

        let corrupt = format!("{sample_b64}\nnot-valid-base64!!!\n{tree_b64}\n");
        let err = decode_unique_journal_dars(&corrupt)
            .err()
            .expect("Medium #1: corrupt line must fail closed in decode_unique_journal_dars");
        assert!(err.contains("line 2"), "unexpected error: {err}");
    }
}
