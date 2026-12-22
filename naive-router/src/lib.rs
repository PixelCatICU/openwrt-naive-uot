pub mod api;
pub mod config;
pub mod dns;
pub mod inbound;
pub mod router;
pub mod sniff;
pub mod socks5;
pub mod uot;
pub mod uri;

/// Hint the platform allocator to return freed heap pages back to the OS.
/// Strictly skips `malloc_trim` on musl (OpenWrt builds statically against musl).
#[cfg(target_os = "macos")]
pub fn release_unused_memory_to_os() {
    extern "C" {
        fn malloc_zone_pressure_relief(
            zone: *mut libc::c_void,
            goal: libc::size_t,
        ) -> libc::size_t;
    }
    // SAFETY: Passing a null zone requests pressure relief across all default malloc zones,
    // and goal=0 asks the allocator to purge as many unused pages as possible back to the OS.
    unsafe {
        let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
    }
}

/// Hint the platform allocator to return freed heap pages back to the OS.
/// Strictly gated on `target_env = "gnu"` so musl targets never reference `malloc_trim`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub fn release_unused_memory_to_os() {
    extern "C" {
        fn malloc_trim(pad: libc::size_t) -> libc::c_int;
    }
    // SAFETY: `malloc_trim(0)` releases free top-of-heap pages back to the kernel without
    // invalidating any live allocations.
    unsafe {
        let _ = malloc_trim(0);
    }
}

/// No-op on platforms without a safe heap-trim hook (including Linux musl on OpenWrt).
#[cfg(not(any(
    target_os = "macos",
    all(target_os = "linux", target_env = "gnu")
)))]
pub fn release_unused_memory_to_os() {}
