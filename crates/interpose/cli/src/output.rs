use interpose::memory::MemoryRegion;
use interpose::module::ModuleInfo;
use interpose::pe::PeInfo;
use interpose::process::{ProcessDetail, ProcessSummary};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn print_processes(processes: &[ProcessSummary]) {
    println!("{:<7} {:<7} {:<9} Name", "PID", "PPID", "Threads");
    for process in processes {
        println!(
            "{:<7} {:<7} {:<9} {}",
            process.pid, process.parent_pid, process.thread_count, process.name
        );
    }
}

pub fn print_process(process: &ProcessDetail) {
    println!("Process {}", process.pid);
    println!("  Name: {}", process.name);
    println!("  Path: {}", process.path);
    println!("  Parent PID: {}", option_display(process.parent_pid));
    println!("  Threads: {}", option_display(process.thread_count));
    println!(
        "  Priority: {}",
        match process.priority {
            Some(class) => format_priority(class),
            None => "n/a".to_string(),
        }
    );
    println!(
        "  Created: {}",
        process
            .create_time
            .map(format_system_time)
            .unwrap_or_else(|| "n/a".to_string())
    );
    println!(
        "  Exited: {}",
        process
            .exit_time
            .map(format_system_time)
            .unwrap_or_else(|| "n/a".to_string())
    );
    println!(
        "  Kernel time: {}",
        process
            .kernel_time
            .map(format_duration)
            .unwrap_or_else(|| "n/a".to_string())
    );
    println!(
        "  User time: {}",
        process
            .user_time
            .map(format_duration)
            .unwrap_or_else(|| "n/a".to_string())
    );
    println!(
        "  Working set: {}",
        process
            .working_set
            .map(|bytes| format!("{} ({} bytes)", human_size(bytes as u64), bytes))
            .unwrap_or_else(|| "n/a".to_string())
    );
    println!(
        "  Private bytes: {}",
        process
            .private_bytes
            .map(|bytes| format!("{} ({} bytes)", human_size(bytes as u64), bytes))
            .unwrap_or_else(|| "n/a".to_string())
    );
    println!("  Page faults: {}", option_display(process.page_faults));
    println!("  Exit code: {}", option_display(process.exit_code));
}

pub fn print_modules(pid: u32, modules: &[ModuleInfo]) {
    println!("Modules for PID {pid}:");
    println!("{:<16} {:<12} {:<40} Path", "Base", "Size", "Name");
    for module in modules {
        println!(
            "{:<16} {:<12} {:<40} {}",
            hex(module.base),
            human_size(module.size as u64),
            module.name,
            module.path
        );
    }
}

pub fn print_memory_regions(pid: u32, regions: &[MemoryRegion]) {
    println!("Memory regions for PID {pid}:");
    println!(
        "{:<18} {:<14} {:<10} {:<14} Type",
        "Base", "Size", "State", "Protection"
    );
    for region in regions {
        println!(
            "{:<18} {:<14} {:<10} {:<14} {}",
            hex(region.base),
            human_size(region.size),
            region.state.label(),
            region.protect,
            region.memory_type.label()
        );
    }
}

pub fn print_memory_bytes(pid: u32, address: usize, bytes: &[u8]) {
    println!(
        "Memory at 0x{address:X} in PID {pid} ({} bytes):",
        bytes.len()
    );
    for (row, chunk) in bytes.chunks(16).enumerate() {
        println!("{}", format_hex_row(address + row * 16, chunk));
    }
}

fn format_hex_row(address: usize, chunk: &[u8]) -> String {
    let hex_part = chunk
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let ascii: String = chunk
        .iter()
        .map(|&byte| {
            if (0x20..0x7f).contains(&byte) {
                byte as char
            } else {
                '.'
            }
        })
        .collect();
    format!("{address:016X}  {hex_part:<47}  {ascii}")
}

pub fn print_pe(info: &PeInfo) {
    println!("PE: {}", info.path);
    println!("  File size: {}", human_size(info.file_size));
    println!("  Machine: {}", format_machine(info.machine));
    println!("  Number of sections: {}", info.number_of_sections);
    println!(
        "  TimeDateStamp: 0x{:08X} ({})",
        info.time_date_stamp,
        format_unix_time(info.time_date_stamp as u64)
    );
    println!(
        "  Characteristics: {}",
        format_coff_characteristics(info.characteristics)
    );
    println!(
        "  Optional header: {}",
        format_optional_magic(info.optional_magic)
    );
    println!(
        "  Entry point: RVA 0x{:X} (VA 0x{:X})",
        info.address_of_entry_point,
        info.image_base
            .wrapping_add(info.address_of_entry_point as u64)
    );
    println!("  Image base: {}", hex(info.image_base));
    println!("  SizeOfImage: {}", hex(info.size_of_image));
    println!("  SizeOfHeaders: {}", hex(info.size_of_headers));
    println!("  Subsystem: {}", format_subsystem(info.subsystem));
    println!("  DllCharacteristics: 0x{:04X}", info.dll_characteristics);
    println!("  RVA/size directories: {}", info.number_of_rva_and_sizes);

    if !info.data_directories.is_empty() {
        println!("\nData directories:");
        for (index, directory) in info.data_directories.iter().enumerate() {
            if directory.virtual_address == 0 && directory.size == 0 {
                continue;
            }
            println!(
                "  [{index:>2}] RVA 0x{:X}  size 0x{:X}",
                directory.virtual_address, directory.size
            );
        }
    }

    println!("\nSections:");
    println!(
        "{:<12} {:<12} {:<12} {:<14} {:<14} Characteristics",
        "Name", "VirtSize", "RawSize", "VirtualAddr", "RawPtr"
    );
    for section in &info.sections {
        println!(
            "{:<12} {:<12} {:<12} {:<14} {:<14} {}",
            section.name,
            hex(section.virtual_size),
            hex(section.size_of_raw_data),
            hex(section.virtual_address),
            hex(section.pointer_to_raw_data),
            format_section_characteristics(section.characteristics)
        );
    }
}

fn option_display<T: std::fmt::Display>(value: Option<T>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "n/a".to_string())
}

fn hex<T: std::fmt::UpperHex>(value: T) -> String {
    format!("0x{value:X}")
}

fn format_priority(class: u32) -> String {
    let name = match class {
        0x0000_0040 => "IDLE",
        0x0000_0020 => "NORMAL",
        0x0000_4000 => "BELOW_NORMAL",
        0x0000_8000 => "ABOVE_NORMAL",
        0x0000_0080 => "HIGH",
        0x0000_0100 => "REALTIME",
        _ => "UNKNOWN",
    };
    format!("{name} (0x{class:X})")
}

fn format_duration(duration: Duration) -> String {
    let total_seconds = duration.as_secs();
    let days = total_seconds / 86_400;
    let hours = (total_seconds % 86_400) / 3600;
    let minutes = (total_seconds % 3600) / 60;
    let seconds = total_seconds % 60;
    if days > 0 {
        format!("{days}d {hours:02}:{minutes:02}:{seconds:02}")
    } else {
        format!("{hours:02}:{minutes:02}:{seconds:02}")
    }
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

fn format_machine(machine: u16) -> String {
    let name = match machine {
        0x014c => "i386",
        0x8664 => "AMD64",
        0x01c0 => "ARMNT",
        0xaa64 => "ARM64",
        0x0200 => "IA64",
        _ => "unknown",
    };
    format!("0x{machine:04X} ({name})")
}

fn format_optional_magic(magic: u16) -> &'static str {
    match magic {
        0x10b => "PE32",
        0x20b => "PE32+",
        _ => "unknown",
    }
}

fn format_subsystem(subsystem: u16) -> String {
    let name = match subsystem {
        1 => "NATIVE",
        2 => "WINDOWS_GUI",
        3 => "WINDOWS_CUI",
        9 => "WINDOWS_CE_GUI",
        _ => "unknown",
    };
    format!("{name} ({subsystem})")
}

fn format_coff_characteristics(characteristics: u16) -> String {
    let mut names = Vec::new();
    if characteristics & 0x0002 != 0 {
        names.push("EXECUTABLE_IMAGE");
    }
    if characteristics & 0x0020 != 0 {
        names.push("LARGE_ADDRESS_AWARE");
    }
    if characteristics & 0x0100 != 0 {
        names.push("32BIT_MACHINE");
    }
    if characteristics & 0x0200 != 0 {
        names.push("64BIT_MACHINE");
    }
    if names.is_empty() {
        format!("0x{characteristics:04X}")
    } else {
        format!("0x{characteristics:04X} ({})", names.join("|"))
    }
}

fn format_section_characteristics(characteristics: u32) -> String {
    let mut names = Vec::new();
    if characteristics & 0x2000_0000 != 0 {
        names.push("EXECUTE");
    }
    if characteristics & 0x4000_0000 != 0 {
        names.push("READ");
    }
    if characteristics & 0x8000_0000 != 0 {
        names.push("WRITE");
    }
    if characteristics & 0x0000_0020 != 0 {
        names.push("CODE");
    }
    if characteristics & 0x0000_0040 != 0 {
        names.push("INITIALIZED_DATA");
    }
    if characteristics & 0x0000_0080 != 0 {
        names.push("UNINITIALIZED_DATA");
    }
    if characteristics & 0x0200_0000 != 0 {
        names.push("DISCARDABLE");
    }
    if names.is_empty() {
        format!("0x{characteristics:08X}")
    } else {
        format!("0x{characteristics:08X} ({})", names.join("|"))
    }
}

fn format_unix_time(timestamp: u64) -> String {
    let days = timestamp / 86_400;
    let second_of_day = timestamp % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    let hour = second_of_day / 3600;
    let minute = (second_of_day % 3600) / 60;
    let second = second_of_day % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

fn format_system_time(time: SystemTime) -> String {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => format_unix_time(duration.as_secs()),
        Err(_) => "before 1970-01-01 UTC".to_string(),
    }
}

/// Convert days since 1970-01-01 to a proleptic Gregorian date.
///
/// Algorithm from Howard Hinnant's `civil_from_days`; it avoids pulling in a
/// date-time crate for a diagnostic-only formatter.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_unix_epoch() {
        assert_eq!(format_unix_time(0), "1970-01-01 00:00:00 UTC");
    }

    #[test]
    fn formats_known_dates() {
        assert_eq!(format_unix_time(946_684_800), "2000-01-01 00:00:00 UTC");
        assert_eq!(format_unix_time(951_782_400), "2000-02-29 00:00:00 UTC");
    }

    #[test]
    fn formats_duration() {
        assert_eq!(format_duration(Duration::from_secs(3_725)), "01:02:05");
        assert_eq!(format_duration(Duration::from_secs(90_061)), "1d 01:01:01");
    }

    #[test]
    fn formats_hex_rows() {
        let row = format_hex_row(0x1000, &[0x4D, 0x5A, 0x00, 0x41]);
        assert!(row.starts_with("0000000000001000  4D 5A 00 41"));
        assert!(row.ends_with("MZ.A"));

        let ascii = format_hex_row(0, b"hello");
        assert!(ascii.ends_with("hello"));
    }

    #[test]
    fn formats_machine() {
        assert_eq!(format_machine(0x8664), "0x8664 (AMD64)");
    }
}
