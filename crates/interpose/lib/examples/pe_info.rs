//! Parses the PE headers of a file (defaults to the running executable).
//!
//! ```text
//! cargo run -p interpose --example pe_info
//! cargo run -p interpose --example pe_info -- C:\Windows\System32\notepad.exe
//! ```

use std::path::PathBuf;

use interpose::{Result, pe};

fn main() -> Result<()> {
    let path = match std::env::args().nth(1) {
        Some(value) => PathBuf::from(value),
        None => std::env::current_exe().unwrap_or_default(),
    };

    let info = pe::parse_pe(&path)?;

    println!("File: {}", info.path);
    println!("Size: {} bytes", info.file_size);
    println!(
        "Machine: 0x{:04X}  PE32{}  DLL: {}",
        info.machine,
        if info.is_64bit() { "+" } else { "" },
        info.is_dll()
    );
    println!("Image base: 0x{:X}", info.image_base);
    println!("Entry point RVA: 0x{:X}", info.address_of_entry_point);
    println!("Size of image: 0x{:X}", info.size_of_image);
    println!("Sections: {}", info.number_of_sections);

    for section in &info.sections {
        println!(
            "  {:<10} RVA 0x{:<8X} virtual 0x{:<8X} raw 0x{:<8X}",
            section.name, section.virtual_address, section.virtual_size, section.size_of_raw_data
        );
    }

    Ok(())
}
