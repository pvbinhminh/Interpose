//! Enumeration of running processes and access to their handles and memory.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::{AppError, Result};
#[cfg(windows)]
use crate::handle::Handle;
#[cfg(windows)]
use crate::memory;
use crate::memory::{MemoryRegion, Protection};
#[cfg(windows)]
use crate::module;
use crate::module::ModuleInfo;
#[cfg(windows)]
use std::os::windows::raw::HANDLE;

/// Access rights requested when a process handle is opened.
///
/// The values are the `PROCESS_*` constants from `winnt.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access(u32);

impl Access {
    /// `PROCESS_QUERY_INFORMATION`.
    pub const QUERY_INFORMATION: Self = Self(0x0400);
    /// `PROCESS_QUERY_LIMITED_INFORMATION`.
    pub const QUERY_LIMITED_INFORMATION: Self = Self(0x1000);
    /// `PROCESS_VM_READ`.
    pub const VM_READ: Self = Self(0x0010);
    /// `PROCESS_VM_WRITE`.
    pub const VM_WRITE: Self = Self(0x0020);
    /// `PROCESS_VM_OPERATION`.
    pub const VM_OPERATION: Self = Self(0x0008);
    /// Read-only access: query information and read memory.
    pub const READ: Self =
        Self(Self::QUERY_INFORMATION.0 | Self::QUERY_LIMITED_INFORMATION.0 | Self::VM_READ.0);
    /// Read and write access, required by [`Process::write_memory`].
    pub const READ_WRITE: Self = Self(Self::READ.0 | Self::VM_WRITE.0 | Self::VM_OPERATION.0);

    /// Returns the raw access mask.
    pub const fn bits(self) -> u32 {
        self.0
    }
}

impl std::ops::BitOr for Access {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// A short description of a running process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSummary {
    /// Process identifier.
    pub pid: u32,
    /// Identifier of the parent process.
    pub parent_pid: u32,
    /// Number of threads owned by the process.
    pub thread_count: u32,
    /// Executable file name without its directory.
    pub name: String,
}

/// Detailed information about a single process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessDetail {
    /// Process identifier.
    pub pid: u32,
    /// Executable file name without its directory.
    pub name: String,
    /// Full path to the executable.
    pub path: String,
    /// Parent process identifier, when it could be read.
    pub parent_pid: Option<u32>,
    /// Thread count, when it could be read.
    pub thread_count: Option<u32>,
    /// Raw priority class returned by `GetPriorityClass`.
    pub priority: Option<u32>,
    /// Process creation time.
    pub create_time: Option<SystemTime>,
    /// Process exit time; only meaningful once the process has exited.
    pub exit_time: Option<SystemTime>,
    /// Time spent in kernel mode.
    pub kernel_time: Option<Duration>,
    /// Time spent in user mode.
    pub user_time: Option<Duration>,
    /// Working set size in bytes.
    pub working_set: Option<usize>,
    /// Private bytes (`PrivateUsage` from `PROCESS_MEMORY_COUNTERS_EX`).
    pub private_bytes: Option<usize>,
    /// Number of page faults.
    pub page_faults: Option<u32>,
    /// Exit code; `None` while the process is still running.
    pub exit_code: Option<u32>,
}

/// A running process with an open handle.
///
/// The handle is owned by the value and is closed automatically when it is
/// dropped, so a `Process` is the RAII entry point for process inspection.
pub struct Process {
    detail: ProcessDetail,
    #[cfg(windows)]
    handle: Handle,
}

impl Process {
    /// Returns the cached details for the process.
    pub fn detail(&self) -> &ProcessDetail {
        &self.detail
    }

    /// Returns the process identifier.
    pub fn pid(&self) -> u32 {
        self.detail.pid
    }

    /// Returns the executable file name.
    pub fn name(&self) -> &str {
        &self.detail.name
    }

    /// Returns the full path to the executable.
    pub fn path(&self) -> &str {
        &self.detail.path
    }
}

impl std::fmt::Debug for Process {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Process")
            .field("pid", &self.detail.pid)
            .field("name", &self.detail.name)
            .field("path", &self.detail.path)
            .finish()
    }
}

/// Number of 100-nanosecond ticks between 1601-01-01 and 1970-01-01.
#[cfg_attr(not(windows), allow(dead_code))]
const FILETIME_TO_UNIX_EPOCH: u64 = 11_644_473_600 * 10_000_000;

/// A Windows `FILETIME` split into its two 32-bit halves.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
struct FileTime {
    low_date_time: u32,
    high_date_time: u32,
}

#[cfg_attr(not(windows), allow(dead_code))]
fn file_time_ticks(time: FileTime) -> u64 {
    ((time.high_date_time as u64) << 32) | time.low_date_time as u64
}

#[cfg_attr(not(windows), allow(dead_code))]
fn file_time_to_system_time(time: FileTime) -> Option<SystemTime> {
    let ticks = file_time_ticks(time);
    let unix_ticks = ticks.checked_sub(FILETIME_TO_UNIX_EPOCH)?;
    let nanos = unix_ticks.checked_mul(100)?;
    Some(UNIX_EPOCH + Duration::from_nanos(nanos))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn file_time_duration(time: FileTime) -> Duration {
    Duration::from_nanos(file_time_ticks(time).saturating_mul(100))
}

/// Converts a NUL-terminated UTF-16 buffer into a `String`.
///
/// Decoding stops at the first `0` unit or at the end of the slice. Invalid
/// surrogate pairs are replaced with `U+FFFD`.
pub fn wide_to_string(chars: &[u16]) -> String {
    let end = chars
        .iter()
        .position(|&character| character == 0)
        .unwrap_or(chars.len());
    String::from_utf16_lossy(&chars[..end])
}

#[cfg(windows)]
mod platform {
    use super::*;

    type Bool = i32;

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_NO_MORE_FILES: u32 = 18;

    /// Mirror of `PROCESSENTRY32W` (see `tlhelp32.h`).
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

    /// Mirror of `PROCESS_MEMORY_COUNTERS_EX` (see `psapi.h`).
    ///
    /// The layout starts with `cb`, which must be initialised to the size of
    /// the structure before the call. `private_usage` is the private-bytes
    /// figure reported for the process.
    #[repr(C)]
    #[allow(dead_code)] // Only some fields are read; the rest define the Win32 layout.
    #[derive(Clone, Copy, Default)]
    struct ProcessMemoryCountersEx {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(
            std::mem::size_of::<ProcessEntry32>() == 568,
            "PROCESSENTRY32W must be 568 bytes on 64-bit Windows"
        );
        assert!(
            std::mem::size_of::<ProcessMemoryCountersEx>() == 80,
            "PROCESS_MEMORY_COUNTERS_EX must be 80 bytes on 64-bit Windows"
        );
        assert!(std::mem::size_of::<FileTime>() == 8);
    };

    unsafe extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> HANDLE;
        fn Process32FirstW(h_snapshot: HANDLE, lppe: *mut ProcessEntry32) -> Bool;
        fn Process32NextW(h_snapshot: HANDLE, lppe: *mut ProcessEntry32) -> Bool;
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: Bool,
            dw_process_id: u32,
        ) -> HANDLE;
        fn GetLastError() -> u32;
        fn QueryFullProcessImageNameW(
            h_process: HANDLE,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> Bool;
        fn GetProcessTimes(
            h_process: HANDLE,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> Bool;
        fn GetExitCodeProcess(h_process: HANDLE, lp_exit_code: *mut u32) -> Bool;
        fn GetPriorityClass(h_process: HANDLE) -> u32;
        fn K32GetProcessMemoryInfo(
            h_process: HANDLE,
            ppsmem_counters: *mut ProcessMemoryCountersEx,
            cb: u32,
        ) -> Bool;
    }

    /// Opens a handle to `pid` with the requested access rights.
    pub(crate) fn open_process_handle(pid: u32, access: Access) -> Result<Handle> {
        let raw = unsafe { OpenProcess(access.bits(), 0, pid) };
        Handle::from_raw(raw).ok_or_else(|| {
            AppError::win32(&format!("OpenProcess(PID {pid})"), unsafe {
                GetLastError()
            })
        })
    }

    /// Enumerates every process visible to a toolhelp snapshot.
    fn snapshot_processes() -> Result<Vec<ProcessSummary>> {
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
        if !found {
            let error = unsafe { GetLastError() };
            if error == ERROR_NO_MORE_FILES {
                return Ok(processes);
            }
            return Err(AppError::win32("Process32FirstW", error));
        }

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

    fn query_image_path(handle: &Handle, pid: u32) -> Result<String> {
        let mut buffer = vec![0u16; 32_768];
        let mut length = buffer.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(handle.as_raw(), 0, buffer.as_mut_ptr(), &mut length)
        };
        if ok == 0 {
            return Err(AppError::win32(
                &format!("QueryFullProcessImageNameW(PID {pid})"),
                unsafe { GetLastError() },
            ));
        }
        Ok(String::from_utf16_lossy(&buffer[..length as usize]))
    }

    fn query_times(
        handle: &Handle,
    ) -> Option<(Option<SystemTime>, Option<SystemTime>, Duration, Duration)> {
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        let ok = unsafe {
            GetProcessTimes(
                handle.as_raw(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        if ok == 0 {
            return None;
        }
        Some((
            file_time_to_system_time(creation),
            file_time_to_system_time(exit),
            file_time_duration(kernel),
            file_time_duration(user),
        ))
    }

    fn query_memory_counters(handle: &Handle) -> Option<ProcessMemoryCountersEx> {
        let mut counters = ProcessMemoryCountersEx {
            cb: std::mem::size_of::<ProcessMemoryCountersEx>() as u32,
            ..ProcessMemoryCountersEx::default()
        };
        let ok = unsafe {
            K32GetProcessMemoryInfo(
                handle.as_raw(),
                &mut counters,
                std::mem::size_of::<ProcessMemoryCountersEx>() as u32,
            )
        };
        (ok != 0).then_some(counters)
    }

    fn query_exit_code(handle: &Handle) -> Option<u32> {
        let mut code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(handle.as_raw(), &mut code) };
        (ok != 0).then_some(code)
    }

    fn query_priority(handle: &Handle) -> Option<u32> {
        let priority = unsafe { GetPriorityClass(handle.as_raw()) };
        (priority != 0).then_some(priority)
    }

    fn detail_from_handle(handle: &Handle, pid: u32) -> Result<ProcessDetail> {
        let path = query_image_path(handle, pid)?;
        let name = path
            .rsplit('\\')
            .next()
            .unwrap_or(path.as_str())
            .to_string();

        let summary = snapshot_processes()
            .ok()
            .and_then(|list| list.into_iter().find(|entry| entry.pid == pid));
        let (parent_pid, thread_count) = match summary {
            Some(summary) => (Some(summary.parent_pid), Some(summary.thread_count)),
            None => (None, None),
        };

        let times = query_times(handle);
        let counters = query_memory_counters(handle);

        Ok(ProcessDetail {
            pid,
            name,
            path,
            parent_pid,
            thread_count,
            priority: query_priority(handle),
            create_time: times.and_then(|times| times.0),
            exit_time: times.and_then(|times| times.1),
            kernel_time: times.map(|times| times.2),
            user_time: times.map(|times| times.3),
            working_set: counters.map(|counters| counters.working_set_size),
            private_bytes: counters.map(|counters| counters.private_usage),
            page_faults: counters.map(|counters| counters.page_fault_count),
            exit_code: query_exit_code(handle).filter(|code| *code != STILL_ACTIVE),
        })
    }

    impl Process {
        /// Enumerates all processes visible to the current user.
        pub fn list() -> Result<Vec<ProcessSummary>> {
            snapshot_processes()
        }

        /// Opens a process with read-only access.
        pub fn open(pid: u32) -> Result<Self> {
            Self::open_with(pid, Access::READ)
        }

        /// Opens a process with the requested access rights.
        ///
        /// [`Access::READ_WRITE`] is required before
        /// [`Process::write_memory`] or [`Process::protect`] can succeed.
        pub fn open_with(pid: u32, access: Access) -> Result<Self> {
            let handle = open_process_handle(pid, access)?;
            let detail = detail_from_handle(&handle, pid)?;
            Ok(Self { detail, handle })
        }

        /// Opens the first process whose executable name matches `name`.
        ///
        /// The comparison is case-insensitive and expects the file name only
        /// (for example `notepad.exe`), not a full path.
        pub fn from_name(name: &str) -> Result<Self> {
            Self::from_name_with(name, Access::READ)
        }

        /// Opens the first process named `name` with the requested access.
        pub fn from_name_with(name: &str, access: Access) -> Result<Self> {
            let summary = snapshot_processes()?
                .into_iter()
                .find(|entry| entry.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| AppError::not_found(format!("process '{name}' not found")))?;
            Self::open_with(summary.pid, access)
        }

        /// Returns the borrowed underlying handle.
        pub fn handle(&self) -> &Handle {
            &self.handle
        }

        /// Re-reads the process details through the existing handle.
        pub fn refresh(&mut self) -> Result<()> {
            self.detail = detail_from_handle(&self.handle, self.detail.pid)?;
            Ok(())
        }

        /// Returns `true` while the process has not exited.
        pub fn is_alive(&self) -> Result<bool> {
            let mut code: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(self.handle.as_raw(), &mut code) };
            if ok == 0 {
                return Err(AppError::win32(
                    &format!("GetExitCodeProcess(PID {})", self.detail.pid),
                    unsafe { GetLastError() },
                ));
            }
            Ok(code == STILL_ACTIVE)
        }

        /// Lists the modules loaded into this process.
        pub fn modules(&self) -> Result<Vec<ModuleInfo>> {
            module::list(self.detail.pid)
        }

        /// Lists every virtual memory region of this process.
        pub fn memory_regions(&self) -> Result<Vec<MemoryRegion>> {
            memory::regions_for_handle(&self.handle)
        }

        /// Returns the memory region that contains `address`.
        pub fn query_memory(&self, address: usize) -> Result<MemoryRegion> {
            memory::region_for_handle(&self.handle, address)?
                .ok_or_else(|| AppError::invalid_argument(format!("no region at 0x{address:X}")))
        }

        /// Reads up to `buffer.len()` bytes from `address`.
        ///
        /// Returns the number of bytes copied; a range that straddles an
        /// inaccessible page yields a partial count instead of an error.
        pub fn read_memory(&self, address: usize, buffer: &mut [u8]) -> Result<usize> {
            memory::read_memory(&self.handle, address, buffer)
        }

        /// Writes up to `buffer.len()` bytes to `address`.
        ///
        /// The process must have been opened with [`Access::READ_WRITE`];
        /// otherwise the call fails with a Win32 access error.
        pub fn write_memory(&self, address: usize, buffer: &[u8]) -> Result<usize> {
            memory::write_memory(&self.handle, address, buffer)
        }

        /// Reads `length` bytes from `address` into a new `Vec`.
        ///
        /// The returned vector is shorter than `length` when the read ends at
        /// an inaccessible page.
        pub fn read_bytes(&self, address: usize, length: usize) -> Result<Vec<u8>> {
            let mut buffer = vec![0u8; length];
            let read = self.read_memory(address, &mut buffer)?;
            buffer.truncate(read);
            Ok(buffer)
        }

        /// Writes all of `buffer` to `address`.
        pub fn write_bytes(&self, address: usize, buffer: &[u8]) -> Result<usize> {
            self.write_memory(address, buffer)
        }

        /// Reads a NUL-terminated ANSI/UTF-8 string starting at `address`.
        ///
        /// At most `max_len` bytes are scanned. An error is returned when the
        /// very first bytes cannot be read.
        pub fn read_c_string(&self, address: usize, max_len: usize) -> Result<String> {
            let mut out: Vec<u8> = Vec::new();
            let mut cursor = address;
            let mut remaining = max_len;

            while remaining > 0 {
                let chunk = remaining.min(256);
                let mut buffer = vec![0u8; chunk];
                let read = match self.read_memory(cursor, &mut buffer) {
                    Ok(0) => break,
                    Ok(read) => read,
                    Err(error) => {
                        if out.is_empty() {
                            return Err(error);
                        }
                        break;
                    }
                };

                if let Some(position) = buffer[..read].iter().position(|byte| *byte == 0) {
                    out.extend_from_slice(&buffer[..position]);
                    break;
                }
                out.extend_from_slice(&buffer[..read]);
                cursor = cursor.wrapping_add(read);
                remaining -= read;
            }

            Ok(String::from_utf8_lossy(&out).into_owned())
        }

        /// Reads a NUL-terminated UTF-16 string starting at `address`.
        ///
        /// At most `max_units` UTF-16 code units are scanned.
        pub fn read_wide_string(&self, address: usize, max_units: usize) -> Result<String> {
            let mut units: Vec<u16> = Vec::new();
            let mut cursor = address;
            let mut remaining = max_units;

            while remaining > 0 {
                let chunk_units = remaining.min(128);
                let mut buffer = vec![0u8; chunk_units * 2];
                let read = match self.read_memory(cursor, &mut buffer) {
                    Ok(0) => break,
                    Ok(read) => read,
                    Err(error) => {
                        if units.is_empty() {
                            return Err(error);
                        }
                        break;
                    }
                };

                let usable = read & !1;
                let mut index = 0;
                let mut finished = false;
                while index < usable {
                    let unit = u16::from_le_bytes([buffer[index], buffer[index + 1]]);
                    if unit == 0 {
                        finished = true;
                        break;
                    }
                    units.push(unit);
                    index += 2;
                }
                if finished || index == 0 {
                    break;
                }
                cursor = cursor.wrapping_add(index);
                remaining -= index / 2;
            }

            Ok(String::from_utf16_lossy(&units))
        }

        /// Changes the page protection of `address..address + size`.
        ///
        /// Returns the previous protection so the caller can restore it.
        pub fn protect(
            &self,
            address: usize,
            size: usize,
            protection: Protection,
        ) -> Result<Protection> {
            memory::protect_memory(&self.handle, address, size, protection)
        }
    }

    /// Returns the details for `pid` without keeping the handle open.
    pub fn get_process_detail(pid: u32) -> Result<ProcessDetail> {
        let handle = open_process_handle(pid, Access::READ)?;
        detail_from_handle(&handle, pid)
    }

    /// Lists all processes visible to the current user.
    pub fn list_processes() -> Result<Vec<ProcessSummary>> {
        snapshot_processes()
    }
}

#[cfg(windows)]
pub(crate) use platform::open_process_handle;
#[cfg(windows)]
pub use platform::{get_process_detail, list_processes};

#[cfg(not(windows))]
mod platform {
    use super::*;

    fn unsupported<T>() -> Result<T> {
        Err(AppError::unsupported(
            "process inspection is only available on 64-bit Windows",
        ))
    }

    impl Process {
        /// Not available on this platform.
        pub fn list() -> Result<Vec<ProcessSummary>> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn open(_pid: u32) -> Result<Self> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn open_with(_pid: u32, _access: Access) -> Result<Self> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn from_name(_name: &str) -> Result<Self> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn from_name_with(_name: &str, _access: Access) -> Result<Self> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn refresh(&mut self) -> Result<()> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn is_alive(&self) -> Result<bool> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn modules(&self) -> Result<Vec<ModuleInfo>> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn memory_regions(&self) -> Result<Vec<MemoryRegion>> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn query_memory(&self, _address: usize) -> Result<MemoryRegion> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn read_memory(&self, _address: usize, _buffer: &mut [u8]) -> Result<usize> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn write_memory(&self, _address: usize, _buffer: &[u8]) -> Result<usize> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn read_bytes(&self, _address: usize, _length: usize) -> Result<Vec<u8>> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn write_bytes(&self, _address: usize, _buffer: &[u8]) -> Result<usize> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn read_c_string(&self, _address: usize, _max_len: usize) -> Result<String> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn read_wide_string(&self, _address: usize, _max_units: usize) -> Result<String> {
            unsupported()
        }

        /// Not available on this platform.
        pub fn protect(
            &self,
            _address: usize,
            _size: usize,
            _protection: Protection,
        ) -> Result<Protection> {
            unsupported()
        }
    }

    /// Not available on this platform.
    pub fn get_process_detail(_pid: u32) -> Result<ProcessDetail> {
        unsupported()
    }

    /// Not available on this platform.
    pub fn list_processes() -> Result<Vec<ProcessSummary>> {
        unsupported()
    }
}

#[cfg(not(windows))]
pub use platform::{get_process_detail, list_processes};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_masks_match_winnt_constants() {
        assert_eq!(Access::QUERY_INFORMATION.bits(), 0x0400);
        assert_eq!(Access::VM_READ.bits(), 0x0010);
        assert_eq!(Access::VM_WRITE.bits(), 0x0020);
        assert_eq!(Access::VM_OPERATION.bits(), 0x0008);
        assert_eq!(Access::READ.bits(), 0x0400 | 0x1000 | 0x0010);
        assert_eq!(
            Access::READ_WRITE.bits(),
            0x0400 | 0x1000 | 0x0010 | 0x0020 | 0x0008
        );
        assert_eq!((Access::VM_READ | Access::VM_WRITE).bits(), 0x0010 | 0x0020);
    }

    #[test]
    fn file_time_epoch_conversion() {
        // 11_644_473_600 * 10_000_000 = 0x019DB1DE_D53E8000
        let epoch = FileTime {
            low_date_time: 0xD53E_8000,
            high_date_time: 0x019D_B1DE,
        };
        assert_eq!(file_time_to_system_time(epoch), Some(UNIX_EPOCH));
        assert_eq!(file_time_to_system_time(FileTime::default()), None);

        // One day later is exactly 24 hours of ticks.
        let next_day = FileTime {
            low_date_time: 0xFFA8_4000,
            high_date_time: 0x019D_B2A7,
        };
        assert_eq!(
            file_time_to_system_time(next_day),
            Some(UNIX_EPOCH + Duration::from_secs(86_400))
        );
    }

    #[test]
    fn file_time_duration_conversion() {
        let one_second = FileTime {
            low_date_time: 10_000_000,
            high_date_time: 0,
        };
        assert_eq!(file_time_duration(one_second), Duration::from_secs(1));
    }

    #[test]
    fn wide_to_string_stops_at_nul() {
        let buffer = [0x41u16, 0x42, 0x00, 0x43];
        assert_eq!(wide_to_string(&buffer), "AB");
        assert_eq!(wide_to_string(&[]), "");
    }
}
