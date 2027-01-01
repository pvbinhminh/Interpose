use std::fs;
use std::path::PathBuf;

use interpose::ErrorKind;
use interpose::pe::{parse_pe, parse_pe_bytes};

fn sample_pe32plus() -> Vec<u8> {
    let mut data = vec![0u8; 0x400];
    data[0..2].copy_from_slice(b"MZ");
    data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    data[0x80..0x84].copy_from_slice(b"PE\0\0");

    let coff = 0x84;
    data[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    data[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    data[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    data[coff + 18..coff + 20].copy_from_slice(&0x22u16.to_le_bytes());

    let optional = coff + 20;
    data[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    data[optional + 0x10..optional + 0x14].copy_from_slice(&0x1000u32.to_le_bytes());
    data[optional + 0x18..optional + 0x20].copy_from_slice(&0x140000000u64.to_le_bytes());
    data[optional + 0x38..optional + 0x3c].copy_from_slice(&0x2000u32.to_le_bytes());
    data[optional + 0x3c..optional + 0x40].copy_from_slice(&0x200u32.to_le_bytes());
    data[optional + 0x44..optional + 0x46].copy_from_slice(&2u16.to_le_bytes());
    data[optional + 0x6c..optional + 0x70].copy_from_slice(&16u32.to_le_bytes());

    let sections = optional + 240;
    data[sections..sections + 8].copy_from_slice(b".text\0\0\0");
    data[sections + 8..sections + 12].copy_from_slice(&0x1800u32.to_le_bytes());
    data[sections + 12..sections + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    data[sections + 16..sections + 20].copy_from_slice(&0x200u32.to_le_bytes());
    data[sections + 20..sections + 24].copy_from_slice(&0x200u32.to_le_bytes());
    data[sections + 36..sections + 40].copy_from_slice(&0x60000020u32.to_le_bytes());

    data
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("interpose-{}-{name}", std::process::id()))
}

#[test]
fn parses_a_file_from_disk() {
    let path = temp_path("valid.exe");
    fs::write(&path, sample_pe32plus()).unwrap();

    let info = parse_pe(&path).unwrap();
    assert!(info.path.ends_with("valid.exe"));
    assert_eq!(info.machine, 0x8664);
    assert!(info.is_64bit());
    assert_eq!(info.sections.len(), 1);
    assert_eq!(info.sections[0].name, ".text");
    assert!(info.sections[0].is_executable());
    assert_eq!(info.data_directories.len(), 16);

    fs::remove_file(&path).unwrap();
}

#[test]
fn rejects_a_file_that_is_not_a_pe() {
    let path = temp_path("invalid.exe");
    fs::write(&path, b"MZ this is not a portable executable").unwrap();

    let error = parse_pe(&path).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Parse);
    assert!(error.to_string().contains("invalid.exe"));

    fs::remove_file(&path).unwrap();
}

#[test]
fn reports_io_errors_for_missing_files() {
    let error = parse_pe(&temp_path("does-not-exist.exe")).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Io);
}

#[cfg(windows)]
#[test]
fn parses_the_running_executable() {
    let exe = std::env::current_exe().unwrap();
    let info = parse_pe(&exe).unwrap();

    assert!(info.is_executable_image());
    assert!(!info.sections.is_empty());
    assert!(info.size_of_image > 0);
    assert_eq!(info.file_size, fs::metadata(&exe).unwrap().len());
    assert!(
        info.sections
            .iter()
            .any(|section| section.name.starts_with(".text")),
        "expected a .text section, got {:?}",
        info.sections
            .iter()
            .map(|section| &section.name)
            .collect::<Vec<_>>()
    );
    assert!(info.section_for_rva(info.address_of_entry_point).is_some());
}

#[test]
fn rejects_malformed_headers() {
    assert_eq!(
        parse_pe_bytes(b"", "empty").unwrap_err().kind(),
        ErrorKind::Parse
    );
    assert_eq!(
        parse_pe_bytes(b"not-a-pe-file-at-all", "bad")
            .unwrap_err()
            .kind(),
        ErrorKind::Parse
    );

    let mut bad_offset = sample_pe32plus();
    bad_offset[0x3c..0x40].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    assert!(parse_pe_bytes(&bad_offset, "bad-offset").is_err());

    let mut bad_magic = sample_pe32plus();
    bad_magic[0x98..0x9a].copy_from_slice(&0x0002u16.to_le_bytes());
    assert!(parse_pe_bytes(&bad_magic, "bad-magic").is_err());
}
