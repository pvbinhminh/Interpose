
use std::ffi::c_void;
use std::os::windows::raw::HANDLE;
pub const ERROR_INVALID_PARAMETER: u32 = 87;

/// Mirror of `MEMORY_BASIC_INFORMATION` on x64 (see winnt.h).
///
/// The padding fields exist so the layout matches the 48-byte x64 structure
/// used by the kernel; the trailing padding is not read by this code.
#[repr(C, align(8))]
#[allow(dead_code)]
pub struct MemoryBasicInformation {
    pub base_address: u64,
    pub allocation_base: u64,
    pub allocation_protect: u32,
    pub alignment1: u32,
    pub region_size: u64,
    pub state: u32,
    pub protect: u32,
    pub memory_type: u32,
    pub alignment2: u32,
}

pub type BOOL = i32;


pub const TH32CS_SNAPMODULE: u32 = 0x00000008;
pub const TH32CS_SNAPMODULE32: u32 = 0x00000010;
pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
pub const PROCESS_VM_READ: u32 = 0x0010;
pub const TH32CS_SNAPPROCESS: u32 = 0x00000002;
pub const STILL_ACTIVE: u32 = 259;

pub const FILETIME_TO_UNIX_EPOCH: u64 = 11_644_473_600 * 10_000_000;

/// A Win32 handle that owns its resource and closes it on drop.
///
/// The handle is created by `OpenProcess` or `CreateToolhelp32Snapshot`, so it
/// is owned exclusively here. `CloseHandle` must be called exactly once.
pub struct Handle(pub HANDLE);

impl Handle {
    pub fn from_raw(handle: HANDLE) -> Option<Self> {
        let invalid = -1_isize as HANDLE;
        (!handle.is_null() && handle != invalid).then_some(Self(handle))
    }

    pub fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a non-null handle returned by a Win32 call and is
        // not shared with anything else, so closing it here releases it once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

unsafe extern "system"{

pub (crate) fn VirtualQueryEx(
    hProcess: HANDLE,
    lpAddress: *const c_void,
    lpBuffer: *mut MemoryBasicInformation,
    dwLength: usize,
) -> usize;

pub (crate)fn ReadProcessMemory(
    hProcess: HANDLE,
    lpBaseAddress: *const c_void,
    lpBuffer: *mut c_void,
    nSize: usize,
    lpNumberOfBytesRead: *mut usize,
) -> i32;

pub (crate)fn WriteProcessMemory(
    hProcess: HANDLE,
    lpBaseAddress: *mut c_void,
    lpBuffer: *const c_void,
    nSize: usize,
    lpNumberOfBytesWritten: *mut usize,
) -> i32;

pub (crate)fn GetLastError() -> u32;


pub (crate) fn CloseHandle(hObject: HANDLE) -> BOOL;
pub (crate) fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> HANDLE;
pub (crate) fn Process32FirstW(hSnapshot: HANDLE, lppe: *mut ProcessEntry32) -> BOOL;
pub (crate) fn Process32NextW(hSnapshot: HANDLE, lppe: *mut ProcessEntry32) -> BOOL;
pub (crate) fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: BOOL, dwProcessId: u32) -> HANDLE;
pub (crate) fn QueryFullProcessImageNameW(
    hProcess: HANDLE,
    dwFlags: u32,
    lpExeName: *mut u16,
    lpdwSize: *mut u32,
) -> BOOL;
pub (crate) fn GetProcessTimes(
    hProcess: HANDLE,
    lpCreationTime: *mut FileTime,
    lpExitTime: *mut FileTime,
    lpKernelTime: *mut FileTime,
    lpUserTime: *mut FileTime,
) -> BOOL;
pub (crate) fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *mut u32) -> BOOL;
pub (crate) fn GetPriorityClass(hProcess: HANDLE) -> u32;

}




#[repr(C)]
#[allow(dead_code)] // Only some fields are read; the rest define the Win32 layout.
pub struct ProcessEntry32 {
    pub dw_size: u32,
    pub cnt_usage: u32,
    pub th32_process_id: u32,
    pub th32_default_heap_id: usize,
    pub th32_module_id: u32,
    pub cnt_threads: u32,
    pub th32_parent_process_id: u32,
    pub pc_pri_class_base: i32,
    pub dw_flags: u32,
    pub sz_exe_file: [u16; 260],
}

#[repr(C)]
#[allow(dead_code)] // Only some fields are read; the rest define the Win32 layout.
pub struct ProcessMemoryCounters {
    pub page_fault_count: u32,
    pub working_set_size: usize,
    pub quota_peak_paged_pool_usage: usize,
    pub quota_non_paged_pool_usage: usize,
    pub pagefile_usage: usize,
    pub quota_peak_pagefile_usage: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileTime {
    pub low_date_time: u32,
    pub high_date_time: u32,
}


#[link(name = "psapi")]
unsafe extern "system" {
    pub (crate)fn GetProcessMemoryInfo(
        hProcess: HANDLE,
        lpProcessMemory: *mut ProcessMemoryCounters,
        cb: u32,
    ) -> BOOL;
}


/// Mirror of `MODULEENTRY32W` (see tlhelp32.h).
///
/// `szModule` and `szExePath` are inline arrays in the wide variant, unlike the
/// pointers in the ANSI variant.
#[repr(C)]
#[allow(dead_code)] // Only some fields are read; the rest define the Win32 layout.
pub struct ModuleEntry32 {
    pub dw_size: u32,
    pub th32_module_id: u32,
    pub th32_process_id: u32,
    pub glblcnt_usage: u32,
    pub proccnt_usage: u32,
    pub mod_base_addr: *mut std::ffi::c_void,
    pub mod_base_size: u32,
    pub h_module: *mut std::ffi::c_void,
    pub sz_module: [u16; 256],
    pub sz_exe_path: [u16; 260],
}



unsafe extern "system" {
    pub (crate)fn Module32FirstW(hSnapshot: HANDLE, lpme: *mut ModuleEntry32) -> BOOL;
    pub (crate)fn Module32NextW(hSnapshot: HANDLE, lpme: *mut ModuleEntry32) -> BOOL;
}
