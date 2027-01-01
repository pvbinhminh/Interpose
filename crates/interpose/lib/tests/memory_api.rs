#![cfg(windows)]

mod common;

use common::TestBuffer;
use interpose::{Access, ErrorKind, Process, Protection, memory, module};

fn current_pid() -> u32 {
    std::process::id()
}

#[test]
fn lists_memory_regions() {
    let regions = memory::regions(current_pid()).unwrap();

    assert!(
        regions.len() > 10,
        "expected many regions, got {}",
        regions.len()
    );
    assert!(regions.iter().all(|region| region.size > 0));
    assert!(regions.iter().any(|region| region.is_readable()));
    assert!(regions.iter().any(|region| region.is_committed()));
    assert!(
        regions
            .iter()
            .any(|region| region.memory_type == interpose::RegionType::Image)
    );

    // VirtualQueryEx walks the address space in ascending, non-overlapping order.
    for pair in regions.windows(2) {
        assert_eq!(
            pair[0].end(),
            pair[1].base,
            "regions should be contiguous: {:#X} then {:#X}",
            pair[0].base,
            pair[1].base
        );
    }
}

#[test]
fn queries_region_for_module_base() {
    let pid = current_pid();
    let process = Process::open(pid).unwrap();
    let main = module::main_module(pid).unwrap();

    let region = process.query_memory(main.base as usize).unwrap();
    assert!(region.contains(main.base));
    assert!(region.is_readable() || region.is_executable());
    assert_eq!(region.memory_type, interpose::RegionType::Image);
}

#[test]
fn queries_single_region_by_pid() {
    let pid = current_pid();
    let regions = memory::regions(pid).unwrap();
    let sample = regions
        .iter()
        .find(|region| region.is_readable())
        .expect("at least one readable region");

    let queried = memory::query(pid, sample.base as usize).unwrap();
    assert_eq!(queried.base, sample.base);
    assert_eq!(queried.size, sample.size);
    assert_eq!(queried.state, sample.state);
}

#[test]
fn reads_sample_data_from_own_process() {
    let mut buffer = TestBuffer::new(0x1000);
    let pattern: Vec<u8> = (0u8..64).collect();
    buffer.write(0x40, &pattern);

    let process = Process::open(current_pid()).unwrap();

    let bytes = process
        .read_bytes(buffer.address() + 0x40, pattern.len())
        .unwrap();
    assert_eq!(bytes, pattern);

    let mut raw = [0u8; 16];
    let read = process
        .read_memory(buffer.address() + 0x40, &mut raw)
        .unwrap();
    assert_eq!(read, 16);
    assert_eq!(raw, pattern[..16]);
}

#[test]
fn reads_empty_buffer_as_zero_bytes() {
    let process = Process::open(current_pid()).unwrap();
    assert_eq!(process.read_memory(0, &mut []).unwrap(), 0);
}

#[test]
fn read_with_invalid_address_fails() {
    let process = Process::open(current_pid()).unwrap();
    let mut buffer = [0u8; 8];

    let error = process.read_memory(1, &mut buffer).unwrap_err();
    assert!(
        error.win32_code().is_some(),
        "expected a Win32 code: {error}"
    );
    assert!(
        error.to_string().contains("ReadProcessMemory"),
        "unexpected message: {error}"
    );

    let error = process.read_bytes(0, 32).unwrap_err();
    assert!(matches!(
        error.kind(),
        ErrorKind::Win32 | ErrorKind::AccessDenied | ErrorKind::InvalidArgument
    ));
}

#[test]
fn writes_into_controlled_region() {
    let mut buffer = TestBuffer::new(0x1000);
    let process = Process::open_with(current_pid(), Access::READ_WRITE).unwrap();

    let payload = b"interpose-write-test";
    let written = process
        .write_bytes(buffer.address() + 0x40, payload)
        .unwrap();
    assert_eq!(written, payload.len());
    assert_eq!(&buffer.bytes()[0x40..0x40 + payload.len()], payload);

    let written = process
        .write_memory(buffer.address(), &[1, 2, 3, 4])
        .unwrap();
    assert_eq!(written, 4);

    let mut small = [0u8; 4];
    assert_eq!(
        process.read_memory(buffer.address(), &mut small).unwrap(),
        4
    );
    assert_eq!(small, [1, 2, 3, 4]);

    buffer.write(0, b"local");
    assert_eq!(&buffer.bytes()[..5], b"local");
}

#[test]
fn read_only_handle_cannot_write() {
    let buffer = TestBuffer::new(0x1000);
    let process = Process::open(current_pid()).unwrap();

    let error = process
        .write_bytes(buffer.address(), b"denied")
        .unwrap_err();
    assert!(
        error.win32_code().is_some(),
        "expected a Win32 code: {error}"
    );
}

#[test]
fn protects_pages_and_restores_the_previous_protection() {
    let buffer = TestBuffer::new(0x1000);
    let process = Process::open_with(current_pid(), Access::READ_WRITE).unwrap();

    let previous = process
        .protect(buffer.address(), 0x1000, Protection::READONLY)
        .unwrap();
    assert!(previous.is_writable(), "previous protection: {previous}");

    let queried = process.query_memory(buffer.address()).unwrap();
    assert_eq!(queried.protect, Protection::READONLY);
    assert!(!queried.is_writable());

    // Wine applies the protection but lets WriteProcessMemory ignore it.
    if !common::running_under_wine() {
        let error = process.write_bytes(buffer.address(), b"nope").unwrap_err();
        assert!(
            error.win32_code().is_some(),
            "expected access denial: {error}"
        );
    }

    let current = process.protect(buffer.address(), 0x1000, previous).unwrap();
    assert_eq!(current, Protection::READONLY);

    assert_eq!(process.write_bytes(buffer.address(), b"ok").unwrap(), 2);
}

#[test]
fn reads_c_and_wide_strings() {
    let mut buffer = TestBuffer::new(0x1000);
    buffer.write(0x100, b"hello world\0");
    let wide: Vec<u16> = "xin chao\0".encode_utf16().collect();
    let mut bytes = Vec::with_capacity(wide.len() * 2);
    for unit in &wide {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    buffer.write(0x400, &bytes);

    let process = Process::open(current_pid()).unwrap();

    let ansi = process.read_c_string(buffer.address() + 0x100, 64).unwrap();
    assert_eq!(ansi, "hello world");

    let wide = process
        .read_wide_string(buffer.address() + 0x400, 64)
        .unwrap();
    assert_eq!(wide, "xin chao");

    assert!(process.read_c_string(1, 16).is_err());
}
