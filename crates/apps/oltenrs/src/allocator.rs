//! glibc allocator settings for long-running nodes.

/// [CANTON-NOTE: WHY] glibc raises its mmap and trim thresholds each time a large block is freed (up to 32 and
/// 64 MiB), after which every thread arena may keep that much free memory: a participant grew by 40 to 150 MB
/// under a burst of Ledger API reads and kept it while idle. Pinning both at glibc's initial 128 KiB keeps the
/// thresholds from moving, at about 8% longer for the same reads.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const THRESHOLD_BYTES: libc::c_int = 128 * 1024;

/// Whether the operator already chose a value, by the `MALLOC_*_` variable or by `GLIBC_TUNABLES`.
#[cfg(any(test, all(target_os = "linux", target_env = "gnu")))]
fn operator_chose(var: impl Fn(&str) -> Option<String>, env_name: &str, tunable: &str) -> bool {
    var(env_name).is_some()
        || var("GLIBC_TUNABLES").is_some_and(|all| {
            all.split(':')
                .any(|one| one.split_once('=').is_some_and(|(k, _)| k == tunable))
        })
}

/// Pins the thresholds unless the operator set them. Call first in `main`, before any thread exists.
pub fn pin_malloc_thresholds() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        let var = |name: &str| std::env::var(name).ok();
        if !operator_chose(var, "MALLOC_TRIM_THRESHOLD_", "glibc.malloc.trim_threshold") {
            // SAFETY: `mallopt` only stores an allocator parameter, and no other thread is running yet.
            unsafe { libc::mallopt(libc::M_TRIM_THRESHOLD, THRESHOLD_BYTES) };
        }
        if !operator_chose(var, "MALLOC_MMAP_THRESHOLD_", "glibc.malloc.mmap_threshold") {
            // SAFETY: as above.
            unsafe { libc::mallopt(libc::M_MMAP_THRESHOLD, THRESHOLD_BYTES) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::operator_chose;

    fn chose(vars: &[(&str, &str)]) -> bool {
        operator_chose(
            |name| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_string())
            },
            "MALLOC_TRIM_THRESHOLD_",
            "glibc.malloc.trim_threshold",
        )
    }

    #[test]
    fn an_operator_value_is_left_alone() {
        assert!(!chose(&[]));
        assert!(chose(&[("MALLOC_TRIM_THRESHOLD_", "1048576")]));
        assert!(chose(&[(
            "GLIBC_TUNABLES",
            "glibc.malloc.arena_max=2:glibc.malloc.trim_threshold=1048576"
        )]));
        assert!(!chose(&[("GLIBC_TUNABLES", "glibc.malloc.arena_max=2")]));
        assert!(!chose(&[("MALLOC_MMAP_THRESHOLD_", "1048576")]));
    }
}
