use std::{
    ffi::c_void,
    os::windows::raw::HANDLE,
};

// ============================================================
// Types
// ============================================================

pub type BOOL = i32;

// ============================================================
// Constants
// ============================================================

// Errors
pub const ERROR_INVALID_PARAMETER: u32 = 87;

// Process access
pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
pub const PROCESS_VM_READ: u32 = 0x0010;

// Toolhelp snapshot flags
pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
pub const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
pub const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;

// Process status
pub const STILL_ACTIVE: u32 = 259;

// ============================================================
// Structures
// ============================================================

/// MEMORY_BASIC_INFORMATION (x64).
#[repr(C, align(8))]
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

/// PROCESSENTRY32W.
#[repr(C)]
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

/// MODULEENTRY32W.
#[repr(C)]
pub struct ModuleEntry32 {
    pub dw_size: u32,
    pub th32_module_id: u32,
    pub th32_process_id: u32,
    pub glblcnt_usage: u32,
    pub proccnt_usage: u32,
    pub mod_base_addr: *mut c_void,
    pub mod_base_size: u32,
    pub h_module: *mut c_void,
    pub sz_module: [u16; 256],
    pub sz_exe_path: [u16; 260],
}

/// PROCESS_MEMORY_COUNTERS.
#[repr(C)]
pub struct ProcessMemoryCounters {
    pub cb: u32,
    pub page_fault_count: u32,
    pub peak_working_set_size: usize,
    pub working_set_size: usize,
    pub quota_peak_paged_pool_usage: usize,
    pub quota_paged_pool_usage: usize,
    pub quota_peak_non_paged_pool_usage: usize,
    pub quota_non_paged_pool_usage: usize,
    pub pagefile_usage: usize,
    pub peak_pagefile_usage: usize,
}

/// FILETIME.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileTime {
    pub low_date_time: u32,
    pub high_date_time: u32,
}

// ============================================================
// Handle
// ============================================================

/// Owns a Win32 handle and closes it on drop.
pub struct Handle(HANDLE);

impl Handle {
    pub(crate) fn from_raw(handle: HANDLE) -> Option<Self> {
        let invalid = -1_isize as HANDLE;

        (!handle.is_null() && handle != invalid).then_some(Self(handle))
    }

    pub(crate) fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

// ============================================================
// Kernel32 API
// ============================================================

#[link(name = "kernel32")]
unsafe extern "system" {
    // Handle management
    pub(crate) fn CloseHandle(handle: HANDLE) -> BOOL;

    // Process management
    pub(crate) fn OpenProcess(
        desired_access: u32,
        inherit_handle: BOOL,
        process_id: u32,
    ) -> HANDLE;

    pub(crate) fn QueryFullProcessImageNameW(
        process: HANDLE,
        flags: u32,
        exe_name: *mut u16,
        size: *mut u32,
    ) -> BOOL;

    pub(crate) fn GetProcessTimes(
        process: HANDLE,
        creation_time: *mut FileTime,
        exit_time: *mut FileTime,
        kernel_time: *mut FileTime,
        user_time: *mut FileTime,
    ) -> BOOL;

    pub(crate) fn GetExitCodeProcess(
        process: HANDLE,
        exit_code: *mut u32,
    ) -> BOOL;

    pub(crate) fn GetPriorityClass(process: HANDLE) -> u32;

    // Process memory
    pub(crate) fn VirtualQueryEx(
        process: HANDLE,
        address: *const c_void,
        buffer: *mut MemoryBasicInformation,
        length: usize,
    ) -> usize;

    pub(crate) fn ReadProcessMemory(
        process: HANDLE,
        base_address: *const c_void,
        buffer: *mut c_void,
        size: usize,
        bytes_read: *mut usize,
    ) -> BOOL;

    pub(crate) fn WriteProcessMemory(
        process: HANDLE,
        base_address: *mut c_void,
        buffer: *const c_void,
        size: usize,
        bytes_written: *mut usize,
    ) -> BOOL;

    // Toolhelp process enumeration
    pub(crate) fn CreateToolhelp32Snapshot(
        flags: u32,
        process_id: u32,
    ) -> HANDLE;

    pub(crate) fn Process32FirstW(
        snapshot: HANDLE,
        entry: *mut ProcessEntry32,
    ) -> BOOL;

    pub(crate) fn Process32NextW(
        snapshot: HANDLE,
        entry: *mut ProcessEntry32,
    ) -> BOOL;

    // Toolhelp module enumeration
    pub(crate) fn Module32FirstW(
        snapshot: HANDLE,
        entry: *mut ModuleEntry32,
    ) -> BOOL;

    pub(crate) fn Module32NextW(
        snapshot: HANDLE,
        entry: *mut ModuleEntry32,
    ) -> BOOL;

    // Error handling
    pub(crate) fn GetLastError() -> u32;
}

// ============================================================
// Psapi API
// ============================================================

#[link(name = "psapi")]
unsafe extern "system" {
    pub(crate) fn GetProcessMemoryInfo(
        process: HANDLE,
        counters: *mut ProcessMemoryCounters,
        size: u32,
    ) -> BOOL;
}