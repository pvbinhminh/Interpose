use std::time::{Duration, SystemTime, UNIX_EPOCH};


use crate::{AppError, Result, winapi};

use crate::winapi::{
    Handle, 
    PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, STILL_ACTIVE, 
    GetLastError, QueryFullProcessImageNameW, GetProcessTimes, 
    FileTime, GetPriorityClass, ProcessMemoryCounters, 
    GetProcessMemoryInfo, GetExitCodeProcess, OpenProcess, CreateToolhelp32Snapshot,
     Process32FirstW, Process32NextW,TH32CS_SNAPPROCESS,ProcessEntry32};

const FILETIME_TO_UNIX_EPOCH: u64 = 11_644_473_600 * 10_000_000;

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
    let handle = open_process(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;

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



pub fn open_process(pid: u32, access: u32) -> Result<Handle> {
    let handle = unsafe { OpenProcess(access, 0, pid) };
    if handle.is_null() {
        return Err(AppError::win32(
            &format!("OpenProcess(PID {pid})"),
            unsafe { GetLastError() },
        ));
    }

    Handle::from_raw(handle)
    .ok_or_else(|| AppError::new("Invalid process handle"))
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
            winapi::ReadProcessMemory(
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
                unsafe { winapi::GetLastError() },
            ));
        }
        Ok(bytes_read)
    }

    pub fn write_memory(&self, address: usize, buffer: &[u8]) -> Result<usize> {
        let mut bytes_written: usize = 0;
        let ok = unsafe {
            winapi::WriteProcessMemory(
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
                unsafe { winapi::GetLastError() },
            ));
        }
        Ok(bytes_written)
    }

}