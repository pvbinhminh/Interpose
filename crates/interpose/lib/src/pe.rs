use std::fs;
use std::path::Path;

use crate::{AppError, Result};

pub struct PeInfo {
    pub path: String,
    pub file_size: u64,
    pub machine: u16,
    pub number_of_sections: u16,
    pub time_date_stamp: u32,
    pub characteristics: u16,
    pub optional_magic: u16,
    pub address_of_entry_point: u32,
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub number_of_rva_and_sizes: u32,
    pub sections: Vec<SectionInfo>,
}

pub struct SectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

pub fn parse_pe(path: &Path) -> Result<PeInfo> {
    let data = fs::read(path)
        .map_err(|error| AppError::new(format!("failed to read {}: {error}", path.display())))?;
    parse_pe_bytes(&data, &path.display().to_string())
}

pub fn parse_pe_bytes(data: &[u8], source: &str) -> Result<PeInfo> {
    if data.len() < 0x40 {
        return Err(truncated(source));
    }
    if &data[0..2] != b"MZ" {
        return Err(AppError::new(format!("{source}: missing MZ DOS signature")));
    }

    let pe_offset = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    let pe_signature_offset = pe_offset.checked_add(4).ok_or_else(|| truncated(source))?;
    let coff_offset = pe_signature_offset;
    let optional_offset = coff_offset
        .checked_add(20)
        .ok_or_else(|| truncated(source))?;

    if pe_signature_offset > data.len() || data[pe_offset..pe_signature_offset] != *b"PE\0\0" {
        return Err(AppError::new(format!("{source}: missing PE signature")));
    }

    let machine = read_u16(data, coff_offset, source)?;
    let number_of_sections = read_u16(data, coff_offset + 2, source)?;
    let time_date_stamp = read_u32(data, coff_offset + 4, source)?;
    let size_of_optional_header = read_u16(data, coff_offset + 16, source)?;
    let characteristics = read_u16(data, coff_offset + 18, source)?;

    let optional_end = optional_offset
        .checked_add(size_of_optional_header as usize)
        .ok_or_else(|| truncated(source))?;
    if optional_end > data.len() {
        return Err(truncated(source));
    }

    let optional_magic = read_u16(data, optional_offset, source)?;
    let required_optional_size = match optional_magic {
        0x10b => 0x60usize, // PE32 standard fields through NumberOfRvaAndSizes.
        0x20b => 0x70usize, // PE32+ standard fields through NumberOfRvaAndSizes.
        other => {
            return Err(AppError::new(format!(
                "{source}: unsupported optional header magic 0x{other:X} (expected PE32 0x10B or PE32+ 0x20B)"
            )));
        }
    };
    if optional_offset
        .checked_add(required_optional_size)
        .map_or(true, |end| end > optional_end)
    {
        return Err(truncated(source));
    }

    let (
        address_of_entry_point,
        image_base,
        size_of_image,
        size_of_headers,
        subsystem,
        dll_characteristics,
        number_of_rva_and_sizes,
    ) = match optional_magic {
        // PE32: entry 0x10, base of code 0x14, base of data 0x18,
        // image base 0x1C, section/file alignment 0x20/0x24.
        0x10b => (
            read_u32(data, optional_offset + 0x10, source)?,
            read_u32(data, optional_offset + 0x1c, source)? as u64,
            read_u32(data, optional_offset + 0x38, source)?,
            read_u32(data, optional_offset + 0x3c, source)?,
            read_u16(data, optional_offset + 0x44, source)?,
            read_u16(data, optional_offset + 0x46, source)?,
            read_u32(data, optional_offset + 0x5c, source)?,
        ),
        // PE32+: entry 0x10, base of code 0x14, image base 0x18 (u64).
        0x20b => (
            read_u32(data, optional_offset + 0x10, source)?,
            read_u64(data, optional_offset + 0x18, source)?,
            read_u32(data, optional_offset + 0x38, source)?,
            read_u32(data, optional_offset + 0x3c, source)?,
            read_u16(data, optional_offset + 0x44, source)?,
            read_u16(data, optional_offset + 0x46, source)?,
            read_u32(data, optional_offset + 0x6c, source)?,
        ),
        _ => unreachable!("magic validated above"),
    };

    let section_table_offset = optional_end;
    let section_table_size = (number_of_sections as usize)
        .checked_mul(40)
        .ok_or_else(|| truncated(source))?;
    let section_table_end = section_table_offset
        .checked_add(section_table_size)
        .ok_or_else(|| truncated(source))?;
    if section_table_end > data.len() {
        return Err(truncated(source));
    }

    let mut sections = Vec::with_capacity(number_of_sections as usize);
    for index in 0..number_of_sections as usize {
        let offset = section_table_offset + index * 40;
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
        sections,
    })
}

fn read_u16(data: &[u8], offset: usize, source: &str) -> Result<u16> {
    let end = offset.checked_add(2).ok_or_else(|| truncated(source))?;
    let slice = data.get(offset..end).ok_or_else(|| truncated(source))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(data: &[u8], offset: usize, source: &str) -> Result<u32> {
    let end = offset.checked_add(4).ok_or_else(|| truncated(source))?;
    let slice = data.get(offset..end).ok_or_else(|| truncated(source))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(data: &[u8], offset: usize, source: &str) -> Result<u64> {
    let end = offset.checked_add(8).ok_or_else(|| truncated(source))?;
    let slice = data.get(offset..end).ok_or_else(|| truncated(source))?;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(slice);
    Ok(u64::from_le_bytes(bytes))
}

fn truncated(source: &str) -> AppError {
    AppError::new(format!(
        "{source}: file is truncated or is not a valid PE image"
    ))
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
        data[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        data[coff + 18..coff + 20].copy_from_slice(&0x22u16.to_le_bytes());

        let optional = coff + 20;
        data[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        data[optional + 0x10..optional + 0x14].copy_from_slice(&0x1000u32.to_le_bytes());
        data[optional + 0x18..optional + 0x20].copy_from_slice(&0x140000000u64.to_le_bytes());
        data[optional + 0x20..optional + 0x24].copy_from_slice(&0x1000u32.to_le_bytes());
        data[optional + 0x24..optional + 0x28].copy_from_slice(&0x200u32.to_le_bytes());
        data[optional + 0x38..optional + 0x3c].copy_from_slice(&0x2000u32.to_le_bytes());
        data[optional + 0x3c..optional + 0x40].copy_from_slice(&0x400u32.to_le_bytes());
        data[optional + 0x44..optional + 0x46].copy_from_slice(&2u16.to_le_bytes());
        data[optional + 0x6c..optional + 0x70].copy_from_slice(&16u32.to_le_bytes());

        let sections = optional + 240;
        data[sections..sections + 8].copy_from_slice(b".text\0\0\0");
        data[sections + 8..sections + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        data[sections + 12..sections + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[sections + 16..sections + 20].copy_from_slice(&0x200u32.to_le_bytes());
        data[sections + 20..sections + 24].copy_from_slice(&0x400u32.to_le_bytes());
        data[sections + 36..sections + 40].copy_from_slice(&0x60000020u32.to_le_bytes());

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
        data[0x98..0x9a].copy_from_slice(&0x107u16.to_le_bytes());
        assert!(parse_pe_bytes(&data, "rom.rom").is_err());
    }
}
