#![allow(dead_code)] // Each test crate uses a different subset of these helpers.

//! Helpers shared by the Windows integration tests.

use std::ffi::c_void;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_READWRITE: u32 = 0x04;

unsafe extern "system" {
    fn VirtualAlloc(
        lp_address: *mut c_void,
        dw_size: usize,
        fl_allocation_type: u32,
        fl_protect: u32,
    ) -> *mut c_void;
    fn VirtualFree(lp_address: *mut c_void, dw_size: usize, dw_free_type: u32) -> i32;
    fn GetHandleInformation(h_object: *mut c_void, lpdw_flags: *mut u32) -> i32;
    fn GetModuleHandleA(lp_module_name: *const u8) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
}

/// Returns `true` when the tests run under Wine.
///
/// Wine honours `VirtualProtectEx` when queried, but its `WriteProcessMemory`
/// ignores page protection, so assertions that rely on a denied write are
/// skipped there.
pub fn running_under_wine() -> bool {
    unsafe {
        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        if ntdll.is_null() {
            return false;
        }
        !GetProcAddress(ntdll, c"wine_get_version".as_ptr().cast()).is_null()
    }
}

/// A read/write page range allocated inside the test process itself.
pub struct TestBuffer {
    pointer: *mut u8,
    size: usize,
}

impl TestBuffer {
    pub fn new(size: usize) -> Self {
        let pointer = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        assert!(!pointer.is_null(), "VirtualAlloc failed");
        Self {
            pointer: pointer.cast(),
            size,
        }
    }

    pub fn address(&self) -> usize {
        self.pointer as usize
    }

    pub fn bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.pointer, self.size) }
    }

    pub fn write(&mut self, offset: usize, data: &[u8]) {
        assert!(offset + data.len() <= self.size, "write out of bounds");
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), self.pointer.add(offset), data.len());
        }
    }
}

impl Drop for TestBuffer {
    fn drop(&mut self) {
        unsafe {
            VirtualFree(self.pointer.cast(), 0, MEM_RELEASE);
        }
    }
}

/// Returns `true` when the raw handle is still open in this process.
pub fn handle_is_open(handle: *mut c_void) -> bool {
    let mut flags: u32 = 0;
    unsafe { GetHandleInformation(handle, &mut flags) != 0 }
}
