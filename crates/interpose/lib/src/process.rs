use std::os::windows::raw::HANDLE;
use std::time::{Duration, SystemTime, UNIX_EPOCH};


use crate::{AppError, Result,memory};


type BOOL = i32;

const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const PROCESS_VM_READ: u32 = 0x0010;
const TH32CS_SNAPPROCESS: u32 = 0x00000002;
const STILL_ACTIVE: u32 = 259;

const FILETIME_TO_UNIX_EPOCH: u64 = 11_644_473_600 * 10_000_000;

/// A Win32 handle that owns its resource and closes it on drop.
///
/// The handle is created by `OpenProcess` or `CreateToolhelp32Snapshot`, so it
/// is owned exclusively here. `CloseHandle` must be called exactly once.
pub struct Handle(HANDLE);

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

#[repr(C)]
#[allow(dead_code)] // Only some fields are read; the rest define the Win32 layout.
struct ProcessEntry32 {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[repr(C)]
#[allow(dead_code)] // Only some fields are read; the rest define the Win32 layout.
struct ProcessMemoryCounters {
    page_fault_count: u32,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    quota_peak_pagefile_usage: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FileTime {
    low_date_time: u32,
    high_date_time: u32,
}


pub struct ProcessSummary {
    pub pid: u32,
    pub parent_pid: u32,
    pub thread_count: u32,
    pub name: String,
}

pub struct ProcessDetail {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub parent_pid: Option<u32>,
    pub thread_count: Option<u32>,
    pub priority: Option<u32>,
    pub create_time: Option<SystemTime>,
    pub exit_time: Option<SystemTime>,
    pub kernel_time: Option<Duration>,
    pub user_time: Option<Duration>,
    pub working_set: Option<usize>,
    pub private_bytes: Option<usize>,
    pub page_faults: Option<u32>,
    pub exit_code: Option<u32>,
}

pub struct Process{
    detail: ProcessDetail,
    handle: Handle,
}


unsafe extern "system" {
    fn CloseHandle(hObject: HANDLE) -> BOOL;
    fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> HANDLE;
    fn Process32FirstW(hSnapshot: HANDLE, lppe: *mut ProcessEntry32) -> BOOL;
    fn Process32NextW(hSnapshot: HANDLE, lppe: *mut ProcessEntry32) -> BOOL;
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: BOOL, dwProcessId: u32) -> HANDLE;
    fn GetLastError() -> u32;
    fn QueryFullProcessImageNameW(
        hProcess: HANDLE,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> BOOL;
    fn GetProcessTimes(
        hProcess: HANDLE,
        lpCreationTime: *mut FileTime,
        lpExitTime: *mut FileTime,
        lpKernelTime: *mut FileTime,
        lpUserTime: *mut FileTime,
    ) -> BOOL;
    fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *mut u32) -> BOOL;
    fn GetPriorityClass(hProcess: HANDLE) -> u32;
}

#[link(name = "psapi")]
unsafe extern "system" {
    fn GetProcessMemoryInfo(
        hProcess: HANDLE,
        lpProcessMemory: *mut ProcessMemoryCounters,
        cb: u32,
    ) -> BOOL;
}

pub fn list_processes() -> Result<Vec<ProcessSummary>> {
    let snapshot = Handle::from_raw(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })
        .ok_or_else(|| {
            AppError::win32("CreateToolhelp32Snapshot(processes)", unsafe {
                GetLastError()
            })
        })?;

    let mut entry: ProcessEntry32 = unsafe { std::mem::zeroed() };
    entry.dw_size = std::mem::size_of::<ProcessEntry32>() as u32;

    let mut processes = Vec::new();
    let mut found = unsafe { Process32FirstW(snapshot.as_raw(), &mut entry) } != 0;
    while found {
        processes.push(ProcessSummary {
            pid: entry.th32_process_id,
            parent_pid: entry.th32_parent_process_id,
            thread_count: entry.cnt_threads,
            name: wide_to_string(&entry.sz_exe_file),
        });
        found = unsafe { Process32NextW(snapshot.as_raw(), &mut entry) } != 0;
    }

    Ok(processes)
}

pub fn get_process_detail(pid: u32) -> Result<(ProcessDetail,Handle)> {
    let summary = list_processes()?.into_iter().find(|entry| entry.pid == pid);
    let handle = open_process(pid)?;

    let mut path_buffer = vec![0u16; 32768];
    let mut path_length = path_buffer.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle.as_raw(),
            0,
            path_buffer.as_mut_ptr(),
            &mut path_length,
        )
    };
    if ok == 0 {
        return Err(AppError::win32(
            &format!("QueryFullProcessImageNameW(PID {pid})"),
            unsafe { GetLastError() },
        ));
    }
    let path = String::from_utf16_lossy(&path_buffer[..path_length as usize]);

    let mut creation = FileTime {
        low_date_time: 0,
        high_date_time: 0,
    };
    let mut exit = FileTime {
        low_date_time: 0,
        high_date_time: 0,
    };
    let mut kernel = FileTime {
        low_date_time: 0,
        high_date_time: 0,
    };
    let mut user = FileTime {
        low_date_time: 0,
        high_date_time: 0,
    };
    let times_ok = unsafe {
        GetProcessTimes(
            handle.as_raw(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        ) != 0
    };

    let mut counters: ProcessMemoryCounters = unsafe { std::mem::zeroed() };
    let counters_ok = unsafe {
        GetProcessMemoryInfo(
            handle.as_raw(),
            &mut counters,
            std::mem::size_of::<ProcessMemoryCounters>() as u32,
        ) != 0
    };

    let mut exit_code: u32 = 0;
    let exit_code_ok = unsafe { GetExitCodeProcess(handle.as_raw(), &mut exit_code) } != 0;

    let (parent_pid, thread_count, name) = match summary {
        Some(summary) => (
            Some(summary.parent_pid),
            Some(summary.thread_count),
            summary.name,
        ),
        None => (
            None,
            None,
            path.rsplit('\\').next().unwrap_or_default().to_string(),
        ),
    };


    let detail = ProcessDetail{
        pid,
        name,
        path,
        parent_pid,
        thread_count,
        priority: {
            let priority = unsafe { GetPriorityClass(handle.as_raw()) };
            if priority == 0 { None } else { Some(priority) }
        },
        create_time: times_ok
            .then(|| file_time_to_system_time(creation))
            .flatten(),
        exit_time: times_ok.then(|| file_time_to_system_time(exit)).flatten(),
        kernel_time: times_ok.then(|| file_time_duration(kernel)),
        user_time: times_ok.then(|| file_time_duration(user)),
        working_set: counters_ok.then(|| counters.working_set_size),
        private_bytes: counters_ok.then(|| counters.pagefile_usage),
        page_faults: counters_ok.then(|| counters.page_fault_count),
        exit_code: exit_code_ok
            .then(|| exit_code)
            .filter(|code| *code != STILL_ACTIVE),
    };

    Ok((detail, handle))
}

pub fn open_process(pid: u32) -> Result<Handle> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    if handle.is_null() {
        return Err(AppError::win32(
            &format!("OpenProcess(PID {pid})"),
            unsafe { GetLastError() },
        ));
    }
    Ok(Handle(handle))
}

pub fn wide_to_string(chars: &[u16]) -> String {
    let end = chars
        .iter()
        .position(|&character| character == 0)
        .unwrap_or(chars.len());
    String::from_utf16_lossy(&chars[..end])
}

fn file_time_ticks(time: FileTime) -> u64 {
    ((time.high_date_time as u64) << 32) | time.low_date_time as u64
}

fn file_time_to_system_time(time: FileTime) -> Option<SystemTime> {
    let ticks = file_time_ticks(time);
    let unix_ticks = ticks.checked_sub(FILETIME_TO_UNIX_EPOCH)?;
    let nanos = unix_ticks.checked_mul(100)?;
    Some(UNIX_EPOCH + Duration::from_nanos(nanos))
}

fn file_time_duration(time: FileTime) -> Duration {
    Duration::from_nanos(file_time_ticks(time).saturating_mul(100))
}

impl Process {

    // Create a new Process instance from a process name (first match).
    pub fn from_name(name: &str) -> Result<Self> {
        let summary = list_processes()?
            .into_iter()
            .find(|entry| entry.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| AppError::new(format!("process '{name}' not found")))?;
        let (detail, handle) = get_process_detail(summary.pid)?;

        Ok(Self {
            detail,
            handle,
        })
    }

    pub fn new(pid: u32) -> Result<Self> {
        let (detail, handle) = get_process_detail(pid)?;

        Ok(Self {
            detail,
            handle,
        })
    }


    pub fn detail(&self) -> &ProcessDetail {
        &self.detail
    }


    pub fn handle(&self) -> &Handle {
        &self.handle
    }

    pub fn read_memory(&self, address: usize, buffer: &mut [u8]) -> Result<usize> {
        let mut bytes_read: usize = 0;
        let ok = unsafe {
            memory::ReadProcessMemory(
                self.handle.as_raw(),
                address as *const std::ffi::c_void,
                buffer.as_mut_ptr() as *mut std::ffi::c_void,
                buffer.len(),
                &mut bytes_read,
            )
        };
        if ok == 0 {
            return Err(AppError::win32(
                &format!("ReadProcessMemory(PID {}, Address {:#X})", self.detail.pid, address),
                unsafe { memory::GetLastError() },
            ));
        }
        Ok(bytes_read)
    }

    pub fn write_memory(&self, address: usize, buffer: &[u8]) -> Result<usize> {
        let mut bytes_written: usize = 0;
        let ok = unsafe {
            memory::WriteProcessMemory(
                self.handle.as_raw(),
                address as *mut std::ffi::c_void,
                buffer.as_ptr() as *const std::ffi::c_void,
                buffer.len(),
                &mut bytes_written,
            )
        };
        if ok == 0 {
            return Err(AppError::win32(
                &format!("WriteProcessMemory(PID {}, Address {:#X})", self.detail.pid, address),
                unsafe { memory::GetLastError() },
            ));
        }
        Ok(bytes_written)
    }

}