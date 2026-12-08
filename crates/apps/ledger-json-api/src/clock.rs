//! The clock of the service: the wall clock or a static ledger clock, with a per-thread override (S-STORE-004).
//!
//! [CANTON-NOTE: SEMANTICS] A ledger that is rebuilt by replaying its request log (`store.rs`) must see, while a request is
//! replayed, the time at which the request was first served: record times, dedup periods and offsets of the rebuilt state
//! have to equal the original ones. Every place that reads the time goes through this module. While a request is served
//! under a persistent store, the time is fixed to one instant for the whole request, in the live run and in the replay alike,
//! so the two runs cannot differ by the microseconds a request takes.
use std::cell::Cell;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

thread_local! {
    static FIXED: Cell<Option<i64>> = const { Cell::new(None) };
}

/// Microseconds the clock has been moved forward by `advance` (a simulation hook: tests let time pass without sleeping).
static SKEW: AtomicI64 = AtomicI64::new(0);

/// The static ledger time in microseconds since the epoch; `WALL_CLOCK` while the ledger follows the system clock.
static STATIC: AtomicI64 = AtomicI64::new(WALL_CLOCK);
const WALL_CLOCK: i64 = i64::MIN;

/// Moves the service clock forward. Only simulations and tests call this; it is process-wide and never goes back.
pub fn advance(micros: i64) {
    SKEW.fetch_add(micros.max(0), Ordering::SeqCst);
}

/// The system clock in microseconds since the epoch, ignoring any override (but not `advance`).
pub fn real_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_micros() as i64)
        + SKEW.load(Ordering::SeqCst)
}

/// Puts the ledger on a static clock that starts at the epoch and moves only through [`set_static_micros`]
/// (`sandbox --static-time`; `TimeServiceBackend.simple`). Process-wide; call before the ledger serves anything.
///
/// [CANTON-NOTE: INVARIANT] Only ledger and record times follow it. Token expiry, log timestamps and random ids read
/// [`real_micros`] / [`wall_secs`]: a token must still expire on a ledger whose time stands still.
pub fn use_static_time() {
    // an already static clock keeps its time
    let _already_static =
        STATIC.compare_exchange(WALL_CLOCK, 0, Ordering::SeqCst, Ordering::SeqCst);
}

/// The static ledger time, or `None` on the wall clock.
pub fn static_micros() -> Option<i64> {
    Some(STATIC.load(Ordering::SeqCst)).filter(|t| *t != WALL_CLOCK)
}

/// Moves the static clock from `current` to `new`. `Err` carries the actual time when `current` is not it.
pub fn set_static_micros(current: i64, new: i64) -> Result<(), i64> {
    STATIC
        .compare_exchange(current, new, Ordering::SeqCst, Ordering::SeqCst)
        .map(|_| ())
}

/// The current ledger time in microseconds: the fixed instant while a request is served under a store, else the static
/// clock when one is in use, else the system clock.
pub fn now_micros() -> i64 {
    FIXED
        .with(Cell::get)
        .or_else(static_micros)
        .unwrap_or_else(real_micros)
}

/// The current time in whole seconds (see `now_micros`).
pub fn now_secs() -> u64 {
    (now_micros() / 1_000_000).max(0) as u64
}

/// The RFC 3339 text of a ledger time as Java's `Instant` prints it (no fraction when it is zero).
pub fn instant_text(micros: i64) -> String {
    let mut text = crate::v2_commands::rfc3339_from_micros(micros);
    // Java drops the fraction in groups of three zero digits
    for group in [".000000Z", "000Z"] {
        if let Some(head) = text.strip_suffix(group) {
            text = format!("{head}Z");
            break;
        }
    }
    text
}

/// The system clock in whole seconds, whatever the ledger clock says.
pub fn wall_secs() -> u64 {
    (real_micros() / 1_000_000).max(0) as u64
}

/// Runs `f` with the clock fixed at `micros`, restoring the previous setting afterwards (also when `f` unwinds).
pub fn with_fixed<R>(micros: i64, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<i64>);
    impl Drop for Restore {
        fn drop(&mut self) {
            FIXED.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(FIXED.with(|c| c.replace(Some(micros))));
    f()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instants_print_like_java() {
        assert_eq!(instant_text(0), "1970-01-01T00:00:00Z");
        assert_eq!(instant_text(500_000), "1970-01-01T00:00:00.500Z");
        assert_eq!(instant_text(1), "1970-01-01T00:00:00.000001Z");
        assert_eq!(instant_text(1_000_000), "1970-01-01T00:00:01Z");
    }

    #[test]
    fn fixed_clock_overrides_and_restores() {
        let outer = with_fixed(5_000_000, || {
            assert_eq!(now_micros(), 5_000_000);
            assert_eq!(now_secs(), 5);
            with_fixed(7_000_000, now_micros)
        });
        assert_eq!(outer, 7_000_000);
        assert!(now_micros() > 1_000_000_000_000_000); // the real clock again
    }
}
