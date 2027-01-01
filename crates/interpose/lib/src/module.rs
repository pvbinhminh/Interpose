use crate::process::{open_process, wide_to_string};
use crate::{AppError, Result};
use crate::winapi::{
    Handle,CreateToolhelp32Snapshot, GetLastError, ModuleEntry32, Module32FirstW, Module32NextW,
    TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,PROCESS_QUERY_INFORMATION
};

pub struct ModuleInfo {
    pub base: u64,
    pub size: u32,
    pub name: String,
    pub path: String,
}

pub fn list(pid: u32) -> Result<Vec<ModuleInfo>> {
    let _handle = open_process(pid, PROCESS_QUERY_INFORMATION)?;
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
