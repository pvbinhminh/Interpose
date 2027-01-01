//! A small, dependency-free parser for the headers of a PE image.
//!
//! [`parse_pe`] reads a file and [`parse_pe_bytes`] parses an in-memory
//! buffer. Both understand PE32 (`0x10B`) and PE32+ (`0x20B`, used by 64-bit
//! images), validate every offset before reading, and return the COFF header,
//! optional header fields, data directories, and section table.

use std::fs;
use std::path::Path;

use crate::error::{AppError, Result};

/// Size of the MS-DOS header (`IMAGE_DOS_HEADER`).
const DOS_HEADER_SIZE: usize = 0x40;
/// Offset of `e_lfanew` inside the MS-DOS header.
const E_LFANEW_OFFSET: usize = 0x3c;
/// Size of the `PE\0\0` signature.
const PE_SIGNATURE_SIZE: usize = 4;
/// Size of `IMAGE_FILE_HEADER` (the COFF header).
const COFF_HEADER_SIZE: usize = 20;
/// Size of `IMAGE_SECTION_HEADER`.
const SECTION_HEADER_SIZE: usize = 40;
/// `IMAGE_NT_OPTIONAL_HDR32_MAGIC`.
const PE32_MAGIC: u16 = 0x10b;
/// `IMAGE_NT_OPTIONAL_HDR64_MAGIC`.
const PE32PLUS_MAGIC: u16 = 0x20b;
/// Bytes of optional header required in a PE32 image to reach
/// `NumberOfRvaAndSizes`.
const PE32_REQUIRED_OPTIONAL_SIZE: usize = 0x60;
/// Bytes of optional header required in a PE32+ image to reach
/// `NumberOfRvaAndSizes`.
const PE32PLUS_REQUIRED_OPTIONAL_SIZE: usize = 0x70;
/// Windows reserves at most 16 data directories.
const MAX_DATA_DIRECTORIES: usize = 16;

/// `IMAGE_SCN_MEM_EXECUTE`.
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// `IMAGE_SCN_MEM_READ`.
const SCN_MEM_READ: u32 = 0x4000_0000;
/// `IMAGE_SCN_MEM_WRITE`.
const SCN_MEM_WRITE: u32 = 0x8000_0000;
/// `IMAGE_FILE_DLL`.
const FILE_DLL: u16 = 0x2000;
/// `IMAGE_FILE_EXECUTABLE_IMAGE`.
const FILE_EXECUTABLE_IMAGE: u16 = 0x0002;

/// A single data directory from the optional header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataDirectory {
    /// RVA of the directory, or `0` when the directory is missing.
    pub virtual_address: u32,
    /// Size of the directory in bytes.
    pub size: u32,
}

/// One entry of the section table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionInfo {
    /// Section name (usually NUL-padded ASCII such as `.text`).
    pub name: String,
    /// Virtual size of the section when loaded.
    pub virtual_size: u32,
    /// RVA of the start of the section.
    pub virtual_address: u32,
    /// Size of the section's raw data on disk.
    pub size_of_raw_data: u32,
    /// File offset of the section's raw data.
    pub pointer_to_raw_data: u32,
    /// Section characteristics flags.
    pub characteristics: u32,
}

impl SectionInfo {
    /// Returns `true` when `rva` falls inside the section.
    ///
    /// Both the virtual size and the raw size are considered, because some
    /// linkers leave a zero virtual size for sections with raw data.
    pub fn contains_rva(&self, rva: u32) -> bool {
        let size = self.virtual_size.max(self.size_of_raw_data);
        match self.virtual_address.checked_add(size) {
            Some(end) => rva >= self.virtual_address && rva < end,
            None => rva >= self.virtual_address,
        }
    }

    /// Returns `true` when the section is executable (`IMAGE_SCN_MEM_EXECUTE`).
    pub fn is_executable(&self) -> bool {
        self.characteristics & SCN_MEM_EXECUTE != 0
    }

    /// Returns `true` when the section is readable (`IMAGE_SCN_MEM_READ`).
    pub fn is_readable(&self) -> bool {
        self.characteristics & SCN_MEM_READ != 0
    }

    /// Returns `true` when the section is writable (`IMAGE_SCN_MEM_WRITE`).
    pub fn is_writable(&self) -> bool {
        self.characteristics & SCN_MEM_WRITE != 0
    }
}

/// A parsed PE image header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeInfo {
    /// Path or label the image was read from.
    pub path: String,
    /// Size of the image file in bytes.
    pub file_size: u64,
    /// COFF machine type (for example `0x8664` for x86-64).
    pub machine: u16,
    /// Number of section headers.
    pub number_of_sections: u16,
    /// COFF `TimeDateStamp`.
    pub time_date_stamp: u32,
    /// COFF `Characteristics` flags.
    pub characteristics: u16,
    /// Optional header magic (`0x10B` PE32, `0x20B` PE32+).
    pub optional_magic: u16,
    /// Entry point as an RVA.
    pub address_of_entry_point: u32,
    /// Preferred load address (`ImageBase`).
    pub image_base: u64,
    /// Total size of the image when loaded (`SizeOfImage`).
    pub size_of_image: u32,
    /// Size of all headers (`SizeOfHeaders`).
    pub size_of_headers: u32,
    /// Windows subsystem (`Subsystem`).
    pub subsystem: u16,
    /// `DllCharacteristics` flags.
    pub dll_characteristics: u16,
    /// `NumberOfRvaAndSizes` from the optional header.
    pub number_of_rva_and_sizes: u32,
    /// Data directories in optional-header order.
    pub data_directories: Vec<DataDirectory>,
    /// Section headers in file order.
    pub sections: Vec<SectionInfo>,
}

impl PeInfo {
    /// Returns `true` for a PE32+ (64-bit) image.
    pub fn is_64bit(&self) -> bool {
        self.optional_magic == PE32PLUS_MAGIC
    }

    /// Returns `true` when the COFF header marks the image as a DLL.
    pub fn is_dll(&self) -> bool {
        self.characteristics & FILE_DLL != 0
    }

    /// Returns `true` when the COFF header marks the image as executable.
    pub fn is_executable_image(&self) -> bool {
        self.characteristics & FILE_EXECUTABLE_IMAGE != 0
    }

    /// Returns the virtual address of the entry point.
    pub fn entry_point_va(&self) -> u64 {
        self.image_base
            .wrapping_add(self.address_of_entry_point as u64)
    }

    /// Returns the data directory at `index`, when present.
    ///
    /// Index `0` is the export table, `1` the import table, `2` the resource
    /// table, and so on.
    pub fn data_directory(&self, index: usize) -> Option<DataDirectory> {
        self.data_directories.get(index).copied()
    }

    /// Returns the first section whose `virtual_address` is `0` or whose
    /// virtual size covers `rva`.
    pub fn section_for_rva(&self, rva: u32) -> Option<&SectionInfo> {
        self.sections
            .iter()
            .find(|section| section.contains_rva(rva))
    }

    /// Returns the section named `name` (exact match).
    pub fn section_by_name(&self, name: &str) -> Option<&SectionInfo> {
        self.sections.iter().find(|section| section.name == name)
    }
}

/// Reads `path` and parses its PE headers.
pub fn parse_pe(path: &Path) -> Result<PeInfo> {
    let data = fs::read(path)
        .map_err(|error| AppError::io(&format!("failed to read {}", path.display()), error))?;
    parse_pe_bytes(&data, &path.display().to_string())
}

/// Parses a PE image from memory.
///
/// `source` is only used in error messages and in [`PeInfo::path`].
pub fn parse_pe_bytes(data: &[u8], source: &str) -> Result<PeInfo> {
    if data.len() < DOS_HEADER_SIZE {
        return Err(parse_error(source, "file is smaller than a DOS header"));
    }
    if &data[0..2] != b"MZ" {
        return Err(parse_error(source, "missing MZ DOS signature"));
    }

    let pe_offset = read_u32(data, E_LFANEW_OFFSET, source)? as usize;
    let pe_signature_end = pe_offset
        .checked_add(PE_SIGNATURE_SIZE)
        .ok_or_else(|| parse_error(source, "e_lfanew overflows the address space"))?;
    if pe_signature_end > data.len() {
        return Err(parse_error(
            source,
            &format!("e_lfanew 0x{pe_offset:X} points past the end of the file"),
        ));
    }
    if &data[pe_offset..pe_signature_end] != b"PE\0\0" {
        return Err(parse_error(source, "missing PE signature"));
    }

    let coff_offset = pe_signature_end;
    let optional_offset = coff_offset
        .checked_add(COFF_HEADER_SIZE)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| parse_error(source, "truncated COFF header"))?;

    let machine = read_u16(data, coff_offset, source)?;
    let number_of_sections = read_u16(data, coff_offset + 2, source)?;
    let time_date_stamp = read_u32(data, coff_offset + 4, source)?;
    let size_of_optional_header = read_u16(data, coff_offset + 16, source)?;
    let characteristics = read_u16(data, coff_offset + 18, source)?;

    if (size_of_optional_header as usize) < 2 {
        return Err(parse_error(source, "optional header is too small"));
    }

    let optional_end = optional_offset
        .checked_add(size_of_optional_header as usize)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| parse_error(source, "optional header is truncated"))?;

    let optional_magic = read_u16(data, optional_offset, source)?;
    let required_optional_size = match optional_magic {
        PE32_MAGIC => PE32_REQUIRED_OPTIONAL_SIZE,
        PE32PLUS_MAGIC => PE32PLUS_REQUIRED_OPTIONAL_SIZE,
        other => {
            return Err(parse_error(
                source,
                &format!(
                    "unsupported optional header magic 0x{other:X} (expected PE32 0x10B or PE32+ 0x20B)"
                ),
            ));
        }
    };
    if optional_offset
        .checked_add(required_optional_size)
        .is_none_or(|end| end > optional_end)
    {
        return Err(parse_error(
            source,
            "optional header is shorter than the standard fields require",
        ));
    }

    let (
        address_of_entry_point,
        image_base,
        size_of_image,
        size_of_headers,
        subsystem,
        dll_characteristics,
        number_of_rva_and_sizes,
    ) = if optional_magic == PE32PLUS_MAGIC {
        // PE32+: entry point 0x10, image base 0x18 (u64), SizeOfImage 0x38,
        // SizeOfHeaders 0x3C, Subsystem 0x44, DllCharacteristics 0x46,
        // NumberOfRvaAndSizes 0x6C.
        (
            read_u32(data, optional_offset + 0x10, source)?,
            read_u64(data, optional_offset + 0x18, source)?,
            read_u32(data, optional_offset + 0x38, source)?,
            read_u32(data, optional_offset + 0x3c, source)?,
            read_u16(data, optional_offset + 0x44, source)?,
            read_u16(data, optional_offset + 0x46, source)?,
            read_u32(data, optional_offset + 0x6c, source)?,
        )
    } else {
        // PE32: entry point 0x10, image base 0x1C (u32), SizeOfImage 0x38,
        // SizeOfHeaders 0x3C, Subsystem 0x44, DllCharacteristics 0x46,
        // NumberOfRvaAndSizes 0x5C.
        (
            read_u32(data, optional_offset + 0x10, source)?,
            read_u32(data, optional_offset + 0x1c, source)? as u64,
            read_u32(data, optional_offset + 0x38, source)?,
            read_u32(data, optional_offset + 0x3c, source)?,
            read_u16(data, optional_offset + 0x44, source)?,
            read_u16(data, optional_offset + 0x46, source)?,
            read_u32(data, optional_offset + 0x5c, source)?,
        )
    };

    // Data directories follow the standard fields. A header may declare more
    // directories than it actually stores; only the bytes that are present are
    // parsed.
    let directory_count = (number_of_rva_and_sizes as usize).min(MAX_DATA_DIRECTORIES);
    let directories_start = optional_offset + required_optional_size;
    let mut data_directories = Vec::with_capacity(directory_count);
    for index in 0..directory_count {
        let offset = directories_start + index * 8;
        if offset.checked_add(8).is_none_or(|end| end > optional_end) {
            break;
        }
        data_directories.push(DataDirectory {
            virtual_address: read_u32(data, offset, source)?,
            size: read_u32(data, offset + 4, source)?,
        });
    }

    let section_table_offset = optional_end;
    let section_table_size = (number_of_sections as usize)
        .checked_mul(SECTION_HEADER_SIZE)
        .ok_or_else(|| parse_error(source, "section table size overflows"))?;
    section_table_offset
        .checked_add(section_table_size)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| parse_error(source, "section table is truncated"))?;

    let mut sections = Vec::with_capacity(number_of_sections as usize);
    for index in 0..number_of_sections as usize {
        let offset = section_table_offset + index * SECTION_HEADER_SIZE;
        sections.push(SectionInfo {
            name: section_name(&data[offset..offset + 8]),
            virtual_size: read_u32(data, offset + 8, source)?,
            virtual_address: read_u32(data, offset + 12, source)?,
            size_of_raw_data: read_u32(data, offset + 16, source)?,
            pointer_to_raw_data: read_u32(data, offset + 20, source)?,
            characteristics: read_u32(data, offset + 36, source)?,
        });
    }

    Ok(PeInfo {
        path: source.to_string(),
        file_size: data.len() as u64,
        machine,
        number_of_sections,
        time_date_stamp,
        characteristics,
        optional_magic,
        address_of_entry_point,
        image_base,
        size_of_image,
        size_of_headers,
        subsystem,
        dll_characteristics,
        number_of_rva_and_sizes,
        data_directories,
        sections,
    })
}

fn read_u16(data: &[u8], offset: usize, source: &str) -> Result<u16> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| parse_error(source, "offset overflow"))?;
    let slice = data
        .get(offset..end)
        .ok_or_else(|| parse_error(source, "unexpected end of file"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(data: &[u8], offset: usize, source: &str) -> Result<u32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| parse_error(source, "offset overflow"))?;
    let slice = data
        .get(offset..end)
        .ok_or_else(|| parse_error(source, "unexpected end of file"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(data: &[u8], offset: usize, source: &str) -> Result<u64> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| parse_error(source, "offset overflow"))?;
    let slice = data
        .get(offset..end)
        .ok_or_else(|| parse_error(source, "unexpected end of file"))?;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(slice);
    Ok(u64::from_le_bytes(bytes))
}

fn parse_error(source: &str, detail: &str) -> AppError {
    AppError::parse(format!("{source}: {detail}"))
}

fn section_name(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PE32PLUS_OPTIONAL: usize = 0x80 + 4 + COFF_HEADER_SIZE;
    const PE32PLUS_OPTIONAL_SIZE: u16 = 240;
    const PE32PLUS_SECTIONS: usize = PE32PLUS_OPTIONAL + PE32PLUS_OPTIONAL_SIZE as usize;

    fn pe32plus_sample() -> Vec<u8> {
        let mut data = vec![0u8; 0x1000];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        let pe = 0x80usize;
        data[pe..pe + 4].copy_from_slice(b"PE\0\0");

        let coff = pe + 4;
        data[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        data[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        data[coff + 4..coff + 8].copy_from_slice(&0x5f000001u32.to_le_bytes());
        data[coff + 16..coff + 18].copy_from_slice(&PE32PLUS_OPTIONAL_SIZE.to_le_bytes());
        data[coff + 18..coff + 20].copy_from_slice(&0x22u16.to_le_bytes());

        let optional = PE32PLUS_OPTIONAL;
        data[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        data[optional + 0x10..optional + 0x14].copy_from_slice(&0x1000u32.to_le_bytes());
        data[optional + 0x18..optional + 0x20].copy_from_slice(&0x140000000u64.to_le_bytes());
        data[optional + 0x38..optional + 0x3c].copy_from_slice(&0x2000u32.to_le_bytes());
        data[optional + 0x3c..optional + 0x40].copy_from_slice(&0x400u32.to_le_bytes());
        data[optional + 0x44..optional + 0x46].copy_from_slice(&2u16.to_le_bytes());
        data[optional + 0x6c..optional + 0x70].copy_from_slice(&16u32.to_le_bytes());

        // One import directory at index 1.
        let directories = optional + PE32PLUS_REQUIRED_OPTIONAL_SIZE;
        data[directories + 8..directories + 12].copy_from_slice(&0x2100u32.to_le_bytes());
        data[directories + 12..directories + 16].copy_from_slice(&0x40u32.to_le_bytes());

        let sections = PE32PLUS_SECTIONS;
        data[sections..sections + 8].copy_from_slice(b".text\0\0\0");
        data[sections + 8..sections + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        data[sections + 12..sections + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[sections + 16..sections + 20].copy_from_slice(&0x200u32.to_le_bytes());
        data[sections + 20..sections + 24].copy_from_slice(&0x400u32.to_le_bytes());
        data[sections + 36..sections + 40].copy_from_slice(&0x60000020u32.to_le_bytes());

        data
    }

    fn pe32_sample() -> Vec<u8> {
        let mut data = vec![0u8; 0x800];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        let pe = 0x80usize;
        data[pe..pe + 4].copy_from_slice(b"PE\0\0");

        let coff = pe + 4;
        data[coff..coff + 2].copy_from_slice(&0x014cu16.to_le_bytes());
        data[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        data[coff + 16..coff + 18].copy_from_slice(&224u16.to_le_bytes());
        data[coff + 18..coff + 20].copy_from_slice(&0x0102u16.to_le_bytes());

        let optional = coff + COFF_HEADER_SIZE;
        data[optional..optional + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        data[optional + 0x10..optional + 0x14].copy_from_slice(&0x2000u32.to_le_bytes());
        data[optional + 0x1c..optional + 0x20].copy_from_slice(&0x00400000u32.to_le_bytes());
        data[optional + 0x38..optional + 0x3c].copy_from_slice(&0x3000u32.to_le_bytes());
        data[optional + 0x3c..optional + 0x40].copy_from_slice(&0x200u32.to_le_bytes());
        data[optional + 0x44..optional + 0x46].copy_from_slice(&3u16.to_le_bytes());
        data[optional + 0x5c..optional + 0x60].copy_from_slice(&16u32.to_le_bytes());

        let sections = optional + 224;
        data[sections..sections + 8].copy_from_slice(b".data\0\0\0");
        data[sections + 8..sections + 12].copy_from_slice(&0x100u32.to_le_bytes());
        data[sections + 12..sections + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[sections + 16..sections + 20].copy_from_slice(&0x100u32.to_le_bytes());
        data[sections + 20..sections + 24].copy_from_slice(&0x200u32.to_le_bytes());
        data[sections + 36..sections + 40].copy_from_slice(&0xc0000040u32.to_le_bytes());

        data
    }

    #[test]
    fn parses_pe32plus_headers_and_sections() {
        let info = parse_pe_bytes(&pe32plus_sample(), "sample.dll").unwrap();

        assert_eq!(info.file_size, 0x1000);
        assert_eq!(info.machine, 0x8664);
        assert_eq!(info.number_of_sections, 1);
        assert_eq!(info.time_date_stamp, 0x5f000001);
        assert_eq!(info.characteristics, 0x22);
        assert_eq!(info.optional_magic, 0x20b);
        assert_eq!(info.address_of_entry_point, 0x1000);
        assert_eq!(info.image_base, 0x140000000);
        assert_eq!(info.size_of_image, 0x2000);
        assert_eq!(info.size_of_headers, 0x400);
        assert_eq!(info.subsystem, 2);
        assert_eq!(info.number_of_rva_and_sizes, 16);
        assert_eq!(info.sections.len(), 1);
        assert_eq!(info.sections[0].name, ".text");
        assert_eq!(info.sections[0].virtual_size, 0x1000);
        assert_eq!(info.sections[0].virtual_address, 0x1000);
        assert_eq!(info.sections[0].size_of_raw_data, 0x200);
        assert_eq!(info.sections[0].pointer_to_raw_data, 0x400);
        assert_eq!(info.sections[0].characteristics, 0x60000020);
        assert!(info.is_64bit());
        assert!(!info.is_dll());
        assert!(info.is_executable_image());
        assert_eq!(info.entry_point_va(), 0x140001000);
    }

    #[test]
    fn parses_pe32_headers() {
        let info = parse_pe_bytes(&pe32_sample(), "sample32.exe").unwrap();

        assert_eq!(info.machine, 0x014c);
        assert_eq!(info.optional_magic, 0x10b);
        assert!(!info.is_64bit());
        assert_eq!(info.image_base, 0x00400000);
        assert_eq!(info.address_of_entry_point, 0x2000);
        assert_eq!(info.entry_point_va(), 0x00402000);
        assert_eq!(info.subsystem, 3);
        assert_eq!(info.characteristics, 0x0102);
        assert_eq!(info.sections[0].name, ".data");
        assert!(info.sections[0].is_readable());
        assert!(info.sections[0].is_writable());
        assert!(!info.sections[0].is_executable());
    }

    #[test]
    fn parses_data_directories() {
        let info = parse_pe_bytes(&pe32plus_sample(), "sample.dll").unwrap();
        assert_eq!(info.data_directories.len(), 16);
        let import = info.data_directory(1).unwrap();
        assert_eq!(import.virtual_address, 0x2100);
        assert_eq!(import.size, 0x40);
        assert_eq!(info.data_directory(0).unwrap().virtual_address, 0);
        assert_eq!(info.data_directory(99), None);
    }

    #[test]
    fn resolves_sections_by_rva_and_name() {
        let info = parse_pe_bytes(&pe32plus_sample(), "sample.dll").unwrap();
        let section = info.section_for_rva(0x1200).unwrap();
        assert_eq!(section.name, ".text");
        assert!(info.section_for_rva(0x5000).is_none());
        assert_eq!(
            info.section_by_name(".text").unwrap().virtual_address,
            0x1000
        );
        assert!(info.section_by_name(".rdata").is_none());
    }

    #[test]
    fn accepts_image_without_sections() {
        let mut data = pe32plus_sample();
        data[0x86..0x88].copy_from_slice(&0u16.to_le_bytes()); // NumberOfSections
        let info = parse_pe_bytes(&data, "empty.dll").unwrap();
        assert_eq!(info.number_of_sections, 0);
        assert!(info.sections.is_empty());
    }

    #[test]
    fn rejects_missing_mz_signature() {
        let mut data = pe32plus_sample();
        data[0] = b'N';
        assert!(parse_pe_bytes(&data, "bad.exe").is_err());
    }

    #[test]
    fn rejects_truncated_pe() {
        let data = pe32plus_sample();
        assert!(parse_pe_bytes(&data[..0x100], "trunc.exe").is_err());
    }

    #[test]
    fn rejects_unsupported_optional_magic() {
        let mut data = pe32plus_sample();
        let magic_offset = PE32PLUS_OPTIONAL;
        data[magic_offset..magic_offset + 2].copy_from_slice(&0x107u16.to_le_bytes());
        assert!(parse_pe_bytes(&data, "rom.rom").is_err());
    }

    #[test]
    fn rejects_e_lfanew_past_end_of_file() {
        let mut data = pe32plus_sample();
        data[0x3c..0x40].copy_from_slice(&0x7fff_fff0u32.to_le_bytes());
        assert!(parse_pe_bytes(&data, "bad.exe").is_err());
    }

    #[test]
    fn rejects_missing_pe_signature() {
        let mut data = pe32plus_sample();
        data[0x80..0x84].copy_from_slice(b"NE\0\0");
        assert!(parse_pe_bytes(&data, "bad.exe").is_err());
    }

    #[test]
    fn rejects_truncated_section_table() {
        let mut data = pe32plus_sample();
        data[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); // declare two sections
        data.truncate(PE32PLUS_SECTIONS + 50); // room for one header only
        assert!(parse_pe_bytes(&data, "bad.exe").is_err());
    }

    #[test]
    fn rejects_short_optional_header() {
        let mut data = pe32plus_sample();
        data[0x80 + 4 + 16..0x80 + 4 + 18].copy_from_slice(&16u16.to_le_bytes());
        assert!(parse_pe_bytes(&data, "bad.exe").is_err());
    }

    #[test]
    fn rejects_tiny_file() {
        assert!(parse_pe_bytes(b"MZ", "tiny.exe").is_err());
        assert!(parse_pe_bytes(&[], "empty.exe").is_err());
    }
}
