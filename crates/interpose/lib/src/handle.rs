//! RAII wrapper around a Win32 `HANDLE`.
//!
//! A [`Handle`] owns exactly one kernel handle and closes it with
//! `CloseHandle` when dropped. The wrapper refuses null and
//! `INVALID_HANDLE_VALUE`, so a value of this type is always closable.

use std::fmt;
use std::os::windows::raw::HANDLE;

type Bool = i32;

/// The value Windows returns from a failed handle-producing call.
const INVALID_HANDLE_VALUE: HANDLE = usize::MAX as HANDLE;

unsafe extern "system" {
    fn CloseHandle(h_object: HANDLE) -> Bool;
}

/// A Win32 handle that is closed exactly once when it is dropped.
pub struct Handle(HANDLE);

impl Handle {
    /// Wraps a raw handle, returning `None` for `NULL` or
    /// `INVALID_HANDLE_VALUE`.
    pub fn from_raw(handle: HANDLE) -> Option<Self> {
        if Self::is_invalid(handle) {
            None
        } else {
            Some(Self(handle))
        }
    }

    /// Returns `true` when `handle` is `NULL` or `INVALID_HANDLE_VALUE`.
    pub fn is_invalid(handle: HANDLE) -> bool {
        handle.is_null() || handle == INVALID_HANDLE_VALUE
    }

    /// Returns `true` when the wrapped handle is neither null nor
    /// `INVALID_HANDLE_VALUE`.
    pub fn is_valid(&self) -> bool {
        !Self::is_invalid(self.0)
    }

    /// Borrows the underlying raw handle.
    pub fn as_raw(&self) -> HANDLE {
        self.0
    }

    /// Consumes the wrapper and returns the raw handle without closing it.
    ///
    /// The caller becomes responsible for closing the handle.
    pub fn into_raw(self) -> HANDLE {
        let raw = self.0;
        std::mem::forget(self);
        raw
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the wrapper only holds handles produced by successful Win32
        // calls, and `into_raw` is the only way to take ownership away, so this
        // is the single place where the handle is closed.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

impl fmt::Debug for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Handle(0x{:X})", self.0 as usize)
    }
}

// SAFETY: a kernel handle is just a per-process table index; it can be used
// from any thread as long as it is not used after being closed.
unsafe impl Send for Handle {}
