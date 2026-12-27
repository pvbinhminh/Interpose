use std::os::windows::raw::HANDLE;

use crate::process::{Handle, open_process, wide_to_string};
use crate::{AppError, Result};

type BOOL = i32;

const TH32CS_SNAPMODULE: u32 = 0x00000008;
const TH32CS_SNAPMODULE32: u32 = 0x00000010;

/// Mirror of `MODULEENTRY32W` (see tlhelp32.h).
///
/// `szModule` and `szExePath` are inline arrays in the wide variant, unlike the
/// pointers in the ANSI variant.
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

pub struct ModuleInfo {
    pub base: u64,
    pub size: u32,
    pub name: String,
    pub path: String,
}

unsafe extern "system" {
    fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> HANDLE;
    fn Module32FirstW(hSnapshot: HANDLE, lpme: *mut ModuleEntry32) -> BOOL;
    fn Module32NextW(hSnapshot: HANDLE, lpme: *mut ModuleEntry32) -> BOOL;
    fn GetLastError() -> u32;
}

pub fn list(pid: u32) -> Result<Vec<ModuleInfo>> {
    let _handle = open_process(pid)?;
    let snapshot = Handle::from_raw(unsafe {
        CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    })
    .ok_or_else(|| {
        AppError::win32(
            &format!("CreateToolhelp32Snapshot(modules, PID {pid})"),
            unsafe { GetLastError() },
        )
    })?;

    let mut entry: ModuleEntry32 = unsafe { std::mem::zeroed() };
    entry.dw_size = std::mem::size_of::<ModuleEntry32>() as u32;

    let mut modules = Vec::new();
    let mut found = unsafe { Module32FirstW(snapshot.as_raw(), &mut entry) } != 0;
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
