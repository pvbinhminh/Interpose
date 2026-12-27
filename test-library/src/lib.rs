//! Minimal CDLL used as a loadable test target.

/// Adds two integers. This is intentionally trivial and harmless.
#[unsafe(no_mangle)]
pub extern "C" fn test_library_add(left: i32, right: i32) -> i32 {
    left.wrapping_add(right)
}

/// Returns the library version (currently 1).
#[unsafe(no_mangle)]
pub extern "C" fn test_library_version() -> u32 {
    1
}
