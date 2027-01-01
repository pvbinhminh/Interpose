//! Enumeration of the modules (the executable and its DLLs) loaded in a
//! process.

use crate::error::{AppError, Result};

#[cfg(windows)]
use crate::handle::Handle;
#[cfg(windows)]
use crate::process::wide_to_string;

/// A module loaded into the address space of a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleInfo {
    /// Load address of the module.
    pub base: u64,
    /// Size of the module image in bytes.
    pub size: u32,
    /// Module name (for example `kernel32.dll`).
    pub name: String,
    /// Full path of the module on disk.
    pub path: String,
}

impl ModuleInfo {
    /// Returns the address just past the end of the module.
    pub fn end(&self) -> u64 {
        self.base.saturating_add(self.size as u64)
    }

    /// Returns `true` when `address` lies inside the module image.
    pub fn contains(&self, address: u64) -> bool {
        address >= self.base && address < self.end()
    }
}

/// Lists the modules loaded into the process `pid`.
///
/// The first entry returned by the snapshot is the main executable of the
/// process. A process whose architecture differs from the caller (a 32-bit
/// process inspected from 64-bit code, or the other way around) is retried
/// with the 32-bit snapshot flag.
pub fn list(pid: u32) -> Result<Vec<ModuleInfo>> {
    #[cfg(windows)]
    {
        snapshot_modules(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Err(AppError::unsupported(
            "module enumeration is only available on 64-bit Windows",
        ))
    }
}

/// Returns the main module of the process `pid`.
pub fn main_module(pid: u32) -> Result<ModuleInfo> {
    let mut modules = list(pid)?;
    if modules.is_empty() {
        return Err(AppError::not_found(format!(
            "process {pid} has no loaded modules"
        )));
    }
    Ok(modules.remove(0))
}

/// Returns the module named `name` (case-insensitive) loaded in `pid`.
pub fn find(pid: u32, name: &str) -> Result<ModuleInfo> {
    list(pid)?
        .into_iter()
        .find(|module| module.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| AppError::not_found(format!("module '{name}' not found in process {pid}")))
}

#[cfg(windows)]
const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
#[cfg(windows)]
const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;
#[cfg(windows)]
const ERROR_NO_MORE_FILES: u32 = 18;
#[cfg(windows)]
const ERROR_BAD_LENGTH: u32 = 24;
#[cfg(windows)]
const ERROR_PARTIAL_COPY: u32 = 299;

/// Mirror of `MODULEENTRY32W` (see `tlhelp32.h`).
///
/// `szModule` and `szExePath` are inline arrays in the wide variant, unlike the
/// pointers used by the ANSI variant.
#[cfg(windows)]
#[repr(C)]
#[allow(dead_code)] // Only some fields are read; the rest define the Win32 layout.
struct ModuleEntry32 {
    dw_size: u32,
    th32_module_id: u32,
    th32_process_id: u32,
    glblcnt_usage: u32,
    proccnt_usage: u32,
    mod_base_addr: *mut std::ffi::c_void,
    mod_base_size: u32,
    h_module: *mut std::ffi::c_void,
    sz_module: [u16; 256],
    sz_exe_path: [u16; 260],
}

#[cfg(all(windows, target_pointer_width = "64"))]
const _: () = assert!(
    std::mem::size_of::<ModuleEntry32>() == 1080,
    "MODULEENTRY32W must be 1080 bytes on 64-bit Windows"
);

#[cfg(windows)]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(
        dw_flags: u32,
        th32_process_id: u32,
    ) -> std::os::windows::raw::HANDLE;
    fn Module32FirstW(h_snapshot: std::os::windows::raw::HANDLE, lpme: *mut ModuleEntry32) -> i32;
    fn Module32NextW(h_snapshot: std::os::windows::raw::HANDLE, lpme: *mut ModuleEntry32) -> i32;
    fn GetLastError() -> u32;
}

#[cfg(windows)]
fn create_module_snapshot(pid: u32) -> Result<Handle> {
    let first = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if let Some(handle) = Handle::from_raw(first) {
        return Ok(handle);
    }
    let error = unsafe { GetLastError() };

    // Querying a 32-bit process from 64-bit code (or the other way around) can
    // fail with ERROR_PARTIAL_COPY / ERROR_BAD_LENGTH; retry with the 32-bit
    // flag on its own, as documented for Module32First.
    if error == ERROR_PARTIAL_COPY || error == ERROR_BAD_LENGTH {
        let second = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE32, pid) };
        if let Some(handle) = Handle::from_raw(second) {
            return Ok(handle);
        }
        let retry_error = unsafe { GetLastError() };
        return Err(AppError::win32(
            &format!("CreateToolhelp32Snapshot(modules, PID {pid})"),
            retry_error,
        ));
    }

    Err(AppError::win32(
        &format!("CreateToolhelp32Snapshot(modules, PID {pid})"),
        error,
    ))
}

#[cfg(windows)]
fn snapshot_modules(pid: u32) -> Result<Vec<ModuleInfo>> {
    let snapshot = create_module_snapshot(pid)?;

    let mut entry: ModuleEntry32 = unsafe { std::mem::zeroed() };
    entry.dw_size = std::mem::size_of::<ModuleEntry32>() as u32;

    let mut modules = Vec::new();
    let mut found = unsafe { Module32FirstW(snapshot.as_raw(), &mut entry) } != 0;
    if !found {
        let error = unsafe { GetLastError() };
        if error == ERROR_NO_MORE_FILES {
            return Ok(modules);
        }
        return Err(AppError::win32(
            &format!("Module32FirstW(PID {pid})"),
            error,
        ));
    }

    while found {
        modules.push(ModuleInfo {
            base: entry.mod_base_addr as u64,
            size: entry.mod_base_size,
            name: wide_to_string(&entry.sz_module),
            path: wide_to_string(&entry.sz_exe_path),
        });
        found = unsafe { Module32NextW(snapshot.as_raw(), &mut entry) } != 0;
    }

    Ok(modules)
}
