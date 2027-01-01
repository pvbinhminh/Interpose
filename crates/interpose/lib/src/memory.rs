//! Inspection of the virtual address space of a process.
//!
//! The module exposes the page state, protection, and type of every virtual
//! memory region of a process ([`regions`], [`query`]), plus the low-level
//! helpers used by [`crate::Process`] to read and write memory.

use std::fmt;

use crate::error::{AppError, Result};

#[cfg(windows)]
use crate::handle::Handle;
#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::os::windows::raw::HANDLE;

#[cfg(windows)]
type Bool = i32;

/// `ERROR_INVALID_PARAMETER`, returned by `VirtualQueryEx` at the end of the
/// user address space.
#[cfg(windows)]
const ERROR_INVALID_PARAMETER: u32 = 87;

/// Page protection flags (`PAGE_*` constants from `winnt.h`).
///
/// The low byte selects the access mode; the upper flags are modifiers such as
/// `PAGE_GUARD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Protection(u32);

impl Protection {
    /// `PAGE_NOACCESS` — no access is allowed.
    pub const NOACCESS: Self = Self(0x01);
    /// `PAGE_READONLY` — read-only access.
    pub const READONLY: Self = Self(0x02);
    /// `PAGE_READWRITE` — read and write access.
    pub const READWRITE: Self = Self(0x04);
    /// `PAGE_WRITECOPY` — copy-on-write access.
    pub const WRITECOPY: Self = Self(0x08);
    /// `PAGE_EXECUTE` — execute-only access.
    pub const EXECUTE: Self = Self(0x10);
    /// `PAGE_EXECUTE_READ` — execute and read access.
    pub const EXECUTE_READ: Self = Self(0x20);
    /// `PAGE_EXECUTE_READWRITE` — execute, read and write access.
    pub const EXECUTE_READWRITE: Self = Self(0x40);
    /// `PAGE_EXECUTE_WRITECOPY` — execute and copy-on-write access.
    pub const EXECUTE_WRITECOPY: Self = Self(0x80);
    /// `PAGE_GUARD` — guard page; access raises `STATUS_GUARD_PAGE_VIOLATION`.
    pub const GUARD: Self = Self(0x100);
    /// `PAGE_NOCACHE` — not cached.
    pub const NOCACHE: Self = Self(0x200);
    /// `PAGE_WRITECOMBINE` — write-combined.
    pub const WRITECOMBINE: Self = Self(0x400);

    /// Wraps a raw `PAGE_*` mask.
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw `PAGE_*` mask.
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Returns the access mode without the modifier flags.
    const fn base(self) -> u32 {
        self.0 & 0xFF
    }

    /// Returns `true` when the `PAGE_GUARD` modifier is set.
    pub const fn is_guard(self) -> bool {
        self.0 & Self::GUARD.0 != 0
    }

    /// Returns `true` when the page can be read (guard pages excluded).
    pub const fn is_readable(self) -> bool {
        if self.is_guard() {
            return false;
        }
        matches!(self.base(), 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80)
    }

    /// Returns `true` when the page can be written (guard pages excluded).
    pub const fn is_writable(self) -> bool {
        if self.is_guard() {
            return false;
        }
        matches!(self.base(), 0x04 | 0x08 | 0x40 | 0x80)
    }

    /// Returns `true` when the page can be executed.
    pub const fn is_executable(self) -> bool {
        matches!(self.base(), 0x10 | 0x20 | 0x40 | 0x80)
    }
}

impl fmt::Display for Protection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let access = match self.base() {
            0x02 => "R--",
            0x04 => "RW-",
            0x08 => "RW-",
            0x10 => "--X",
            0x20 => "R-X",
            0x40 => "RWX",
            0x80 => "RWX",
            _ => "---",
        };
        f.write_str(access)?;
        if self.0 & Self::GUARD.0 != 0 {
            f.write_str("+G")?;
        }
        if self.0 & Self::NOCACHE.0 != 0 {
            f.write_str("+N")?;
        }
        if self.0 & Self::WRITECOMBINE.0 != 0 {
            f.write_str("+W")?;
        }
        Ok(())
    }
}

/// State of a virtual memory region (`MEM_*` constants from `winnt.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegionState {
    /// `MEM_COMMIT` — pages are committed and backed by physical storage.
    Commit,
    /// `MEM_RESERVE` — address range is reserved but not committed.
    Reserve,
    /// `MEM_FREE` — address range is free.
    Free,
    /// A state value that is not one of the documented constants.
    Unknown(u32),
}

impl RegionState {
    /// Converts a raw `MEM_*` value.
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            0x0000_1000 => Self::Commit,
            0x0000_2000 => Self::Reserve,
            0x0001_0000 => Self::Free,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw `MEM_*` value.
    pub const fn raw(self) -> u32 {
        match self {
            Self::Commit => 0x0000_1000,
            Self::Reserve => 0x0000_2000,
            Self::Free => 0x0001_0000,
            Self::Unknown(raw) => raw,
        }
    }

    /// Returns a short uppercase label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Commit => "COMMIT",
            Self::Reserve => "RESERVE",
            Self::Free => "FREE",
            Self::Unknown(_) => "UNKNOWN",
        }
    }
}

/// Backing type of a virtual memory region (`MEM_*` type constants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegionType {
    /// `MEM_IMAGE` — the region is mapped from a PE file (image section).
    Image,
    /// `MEM_MAPPED` — the region is mapped from a data file or shared memory.
    Mapped,
    /// `MEM_PRIVATE` — the region is private to the process.
    Private,
    /// A type value that is not one of the documented constants.
    Unknown(u32),
}

impl RegionType {
    /// Converts a raw `MEM_*` type value.
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            0x0100_0000 => Self::Image,
            0x0004_0000 => Self::Mapped,
            0x0002_0000 => Self::Private,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw `MEM_*` type value.
    pub const fn raw(self) -> u32 {
        match self {
            Self::Image => 0x0100_0000,
            Self::Mapped => 0x0004_0000,
            Self::Private => 0x0002_0000,
            Self::Unknown(raw) => raw,
        }
    }

    /// Returns a short uppercase label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Image => "IMAGE",
            Self::Mapped => "MAPPED",
            Self::Private => "PRIVATE",
            Self::Unknown(_) => "UNKNOWN",
        }
    }
}

/// One region of the virtual address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    /// Lowest address of the region.
    pub base: u64,
    /// Size of the region in bytes.
    pub size: u64,
    /// Commit state (`MEM_COMMIT`, `MEM_RESERVE`, `MEM_FREE`).
    pub state: RegionState,
    /// Page protection (`PAGE_*`).
    pub protect: Protection,
    /// Backing type (`MEM_IMAGE`, `MEM_MAPPED`, `MEM_PRIVATE`).
    pub memory_type: RegionType,
}

impl MemoryRegion {
    /// Returns the address just past the end of the region.
    pub fn end(&self) -> u64 {
        self.base.saturating_add(self.size)
    }

    /// Returns `true` when `address` lies inside the region.
    pub fn contains(&self, address: u64) -> bool {
        address >= self.base && address < self.end()
    }

    /// Returns `true` when the region is committed.
    pub fn is_committed(&self) -> bool {
        self.state == RegionState::Commit
    }

    /// Returns `true` when the region is committed and readable.
    pub fn is_readable(&self) -> bool {
        self.is_committed() && self.protect.is_readable()
    }

    /// Returns `true` when the region is committed and writable.
    pub fn is_writable(&self) -> bool {
        self.is_committed() && self.protect.is_writable()
    }

    /// Returns `true` when the region is committed and executable.
    pub fn is_executable(&self) -> bool {
        self.is_committed() && self.protect.is_executable()
    }
}

/// Lists every virtual memory region of the process `pid`.
///
/// The walk starts at address `0` and follows `VirtualQueryEx` until the end
/// of the user address space. Only 64-bit Windows is supported.
pub fn regions(pid: u32) -> Result<Vec<MemoryRegion>> {
    #[cfg(windows)]
    {
        let handle = crate::process::open_process_handle(pid, crate::process::Access::READ)?;
        regions_for_handle(&handle)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Err(unsupported())
    }
}

/// Returns the memory region that contains `address` in the process `pid`.
pub fn query(pid: u32, address: usize) -> Result<MemoryRegion> {
    #[cfg(windows)]
    {
        let handle = crate::process::open_process_handle(pid, crate::process::Access::READ)?;
        region_for_handle(&handle, address)?
            .ok_or_else(|| AppError::invalid_argument(format!("no region at 0x{address:X}")))
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, address);
        Err(unsupported())
    }
}

#[cfg(not(windows))]
fn unsupported() -> AppError {
    AppError::unsupported("memory inspection is only available on 64-bit Windows")
}

#[cfg(windows)]
#[repr(C, align(8))]
#[allow(dead_code)] // Only some fields are read; the rest define the Win32 layout.
struct MemoryBasicInformation {
    base_address: u64,
    allocation_base: u64,
    allocation_protect: u32,
    partition_id: u32,
    region_size: u64,
    state: u32,
    protect: u32,
    memory_type: u32,
    alignment2: u32,
}

#[cfg(all(windows, target_pointer_width = "64"))]
const _: () = assert!(
    std::mem::size_of::<MemoryBasicInformation>() == 48,
    "MEMORY_BASIC_INFORMATION must be 48 bytes on 64-bit Windows"
);

#[cfg(windows)]
unsafe extern "system" {
    fn VirtualQueryEx(
        h_process: HANDLE,
        lp_address: *const c_void,
        lp_buffer: *mut MemoryBasicInformation,
        dw_length: usize,
    ) -> usize;

    fn ReadProcessMemory(
        h_process: HANDLE,
        lp_base_address: *const c_void,
        lp_buffer: *mut c_void,
        n_size: usize,
        lp_number_of_bytes_read: *mut usize,
    ) -> Bool;

    fn WriteProcessMemory(
        h_process: HANDLE,
        lp_base_address: *mut c_void,
        lp_buffer: *const c_void,
        n_size: usize,
        lp_number_of_bytes_written: *mut usize,
    ) -> Bool;

    fn VirtualProtectEx(
        h_process: HANDLE,
        lp_address: *mut c_void,
        dw_size: usize,
        fl_new_protect: u32,
        lpfl_old_protect: *mut u32,
    ) -> Bool;

    fn GetLastError() -> u32;
}

/// Queries a single region, returning `Ok(None)` at the end of the address
/// space.
#[cfg(windows)]
fn query_raw(handle: &Handle, address: usize) -> Result<Option<MemoryRegion>> {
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
        if error == ERROR_INVALID_PARAMETER && address != 0 {
            return Ok(None);
        }
        return Err(AppError::win32(
            &format!("VirtualQueryEx(address 0x{address:X})"),
            error,
        ));
    }

    if returned != std::mem::size_of::<MemoryBasicInformation>() {
        return Err(AppError::new(format!(
            "VirtualQueryEx returned {returned} bytes, expected {}",
            std::mem::size_of::<MemoryBasicInformation>()
        )));
    }

    if info.region_size == 0 {
        return Ok(None);
    }

    Ok(Some(MemoryRegion {
        base: info.base_address,
        size: info.region_size,
        state: RegionState::from_raw(info.state),
        protect: Protection::from_raw(info.protect),
        memory_type: RegionType::from_raw(info.memory_type),
    }))
}

/// Walks the whole address space of the process behind `handle`.
#[cfg(windows)]
pub(crate) fn regions_for_handle(handle: &Handle) -> Result<Vec<MemoryRegion>> {
    let mut regions = Vec::new();
    let mut address: u64 = 0;

    loop {
        let address_usize = usize::try_from(address)
            .map_err(|_| AppError::new("address space exceeds usize range"))?;
        let Some(region) = query_raw(handle, address_usize)? else {
            break;
        };

        let next = match region.base.checked_add(region.size) {
            Some(next) => next,
            None => {
                regions.push(region);
                break;
            }
        };
        regions.push(region);

        if next <= address {
            break;
        }
        address = next;
    }

    Ok(regions)
}

/// Queries the region that contains `address`.
#[cfg(windows)]
pub(crate) fn region_for_handle(handle: &Handle, address: usize) -> Result<Option<MemoryRegion>> {
    query_raw(handle, address)
}

/// Reads `buffer.len()` bytes from `address` into `buffer`.
///
/// Returns the number of bytes actually copied. A partial read — where the
/// requested range straddles an inaccessible page — returns the bytes that
/// were read instead of an error.
#[cfg(windows)]
pub(crate) fn read_memory(handle: &Handle, address: usize, buffer: &mut [u8]) -> Result<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }

    let mut bytes_read: usize = 0;
    let ok = unsafe {
        ReadProcessMemory(
            handle.as_raw(),
            address as *const c_void,
            buffer.as_mut_ptr() as *mut c_void,
            buffer.len(),
            &mut bytes_read,
        )
    };

    if ok == 0 {
        if bytes_read > 0 {
            return Ok(bytes_read);
        }
        return Err(AppError::win32(
            &format!(
                "ReadProcessMemory(address 0x{address:X}, size {})",
                buffer.len()
            ),
            unsafe { GetLastError() },
        ));
    }

    Ok(bytes_read)
}

/// Writes `buffer` to `address`.
///
/// Returns the number of bytes actually written; a partial write returns the
/// count instead of an error.
#[cfg(windows)]
pub(crate) fn write_memory(handle: &Handle, address: usize, buffer: &[u8]) -> Result<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }

    let mut bytes_written: usize = 0;
    let ok = unsafe {
        WriteProcessMemory(
            handle.as_raw(),
            address as *mut c_void,
            buffer.as_ptr() as *const c_void,
            buffer.len(),
            &mut bytes_written,
        )
    };

    if ok == 0 {
        if bytes_written > 0 {
            return Ok(bytes_written);
        }
        return Err(AppError::win32(
            &format!(
                "WriteProcessMemory(address 0x{address:X}, size {})",
                buffer.len()
            ),
            unsafe { GetLastError() },
        ));
    }

    Ok(bytes_written)
}

/// Changes the protection of the pages in `address..address + size`.
///
/// Returns the previous protection so the caller can restore it.
#[cfg(windows)]
pub(crate) fn protect_memory(
    handle: &Handle,
    address: usize,
    size: usize,
    protection: Protection,
) -> Result<Protection> {
    let mut old_protect: u32 = 0;
    let ok = unsafe {
        VirtualProtectEx(
            handle.as_raw(),
            address as *mut c_void,
            size,
            protection.raw(),
            &mut old_protect,
        )
    };
    if ok == 0 {
        return Err(AppError::win32(
            &format!("VirtualProtectEx(address 0x{address:X}, size {size})"),
            unsafe { GetLastError() },
        ));
    }
    Ok(Protection::from_raw(old_protect))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_classification() {
        assert!(Protection::READONLY.is_readable());
        assert!(!Protection::READONLY.is_writable());
        assert!(Protection::READWRITE.is_readable());
        assert!(Protection::READWRITE.is_writable());
        assert!(Protection::EXECUTE_READ.is_executable());
        assert!(!Protection::NOACCESS.is_readable());
        assert!(!Protection::NOACCESS.is_writable());
        assert!(!Protection::EXECUTE.is_readable());
    }

    #[test]
    fn guard_pages_are_not_readable() {
        let guard = Protection::from_raw(Protection::READWRITE.raw() | Protection::GUARD.raw());
        assert!(guard.is_guard());
        assert!(!guard.is_readable());
        assert!(!guard.is_writable());
    }

    #[test]
    fn protection_display_includes_modifiers() {
        assert_eq!(Protection::READWRITE.to_string(), "RW-");
        assert_eq!(Protection::EXECUTE_READ.to_string(), "R-X");
        assert_eq!(
            Protection::from_raw(Protection::EXECUTE_READWRITE.raw() | Protection::GUARD.raw())
                .to_string(),
            "RWX+G"
        );
    }

    #[test]
    fn region_state_round_trips() {
        for raw in [0x1000u32, 0x2000, 0x10000, 0xDEAD] {
            assert_eq!(RegionState::from_raw(raw).raw(), raw);
        }
        assert_eq!(RegionState::from_raw(0x1000), RegionState::Commit);
        assert_eq!(RegionState::from_raw(0x2000).label(), "RESERVE");
        assert_eq!(RegionState::from_raw(0x10000).label(), "FREE");
        assert_eq!(RegionState::from_raw(7).label(), "UNKNOWN");
    }

    #[test]
    fn region_type_round_trips() {
        for raw in [0x0100_0000u32, 0x40000, 0x20000, 0xBEEF] {
            assert_eq!(RegionType::from_raw(raw).raw(), raw);
        }
        assert_eq!(RegionType::from_raw(0x0100_0000), RegionType::Image);
        assert_eq!(RegionType::from_raw(0x40000).label(), "MAPPED");
        assert_eq!(RegionType::from_raw(0x20000).label(), "PRIVATE");
    }

    #[test]
    fn region_helpers() {
        let region = MemoryRegion {
            base: 0x1000,
            size: 0x2000,
            state: RegionState::Commit,
            protect: Protection::READONLY,
            memory_type: RegionType::Private,
        };
        assert_eq!(region.end(), 0x3000);
        assert!(region.contains(0x1000));
        assert!(region.contains(0x2FFF));
        assert!(!region.contains(0x3000));
        assert!(region.is_readable());
        assert!(!region.is_writable());
    }
}
