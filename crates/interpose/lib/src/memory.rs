use std::ffi::c_void;
use std::os::windows::raw::HANDLE;

use crate::process::open_process;
use crate::{AppError, Result};

const ERROR_INVALID_PARAMETER: u32 = 87;

/// Mirror of `MEMORY_BASIC_INFORMATION` on x64 (see winnt.h).
///
/// The padding fields exist so the layout matches the 48-byte x64 structure
/// used by the kernel; the trailing padding is not read by this code.
#[repr(C, align(8))]
#[allow(dead_code)]
struct MemoryBasicInformation {
    base_address: u64,
    allocation_base: u64,
    allocation_protect: u32,
    alignment1: u32,
    region_size: u64,
    state: u32,
    protect: u32,
    memory_type: u32,
    alignment2: u32,
}

pub struct MemoryRegion {
    pub base: u64,
    pub size: u64,
    pub state: u32,
    pub protect: u32,
    pub memory_type: u32,
}

unsafe extern "system" {
    fn VirtualQueryEx(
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
}

pub fn regions(pid: u32) -> Result<Vec<MemoryRegion>> {
    let handle = open_process(pid)?;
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
