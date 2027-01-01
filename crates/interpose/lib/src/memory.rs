
use std::ffi::c_void;
use crate::winapi::{VirtualQueryEx, GetLastError, MemoryBasicInformation, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ, ERROR_INVALID_PARAMETER};

use crate::process::open_process;
use crate::{AppError, Result};



pub struct MemoryRegion {
    pub base: u64,
    pub size: u64,
    pub state: u32,
    pub protect: u32,
    pub memory_type: u32,
}

pub fn regions(pid: u32) -> Result<Vec<MemoryRegion>> {
    let handle = open_process(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;
    let mut regions = Vec::new();
    let mut address: u64 = 0;

    loop {
        let mut info: MemoryBasicInformation = unsafe { std::mem::zeroed() };
        let returned = unsafe {
            VirtualQueryEx(
                handle.as_raw(),
                address as *const c_void,
                &mut info,
                std::mem::size_of::<MemoryBasicInformation>(),
            )
        };

        if returned == 0 {
            let error = unsafe { GetLastError() };
            // Scanning past the end of the user address space reports
            // ERROR_INVALID_PARAMETER; treat that as the end of the walk.
            if address != 0 && error == ERROR_INVALID_PARAMETER {
                break;
            }
            return Err(AppError::win32(
                &format!("VirtualQueryEx at 0x{address:X}"),
                error,
            ));
        }

        if info.region_size == 0 {
            break;
        }

        regions.push(MemoryRegion {
            base: info.base_address,
            size: info.region_size,
            state: info.state,
            protect: info.protect,
            memory_type: info.memory_type,
        });

        let next = match info.base_address.checked_add(info.region_size) {
            Some(next) => next,
            None => break,
        };
        if next <= address {
            break;
        }
        address = next;
    }

    Ok(regions)
}
