//! Shows details, modules, and memory regions of a process.
//!
//! ```text
//! cargo run -p interpose --example inspect_process              # current process
//! cargo run -p interpose --example inspect_process -- 1234      # by PID
//! cargo run -p interpose --example inspect_process -- notepad.exe
//! ```

use std::env;

use interpose::{Process, Result};

fn main() -> Result<()> {
    let argument = env::args().nth(1);

    let process = match argument.as_deref() {
        Some(value) => match value.parse::<u32>() {
            Ok(pid) => Process::open(pid)?,
            Err(_) => Process::from_name(value)?,
        },
        None => Process::open(std::process::id())?,
    };

    let detail = process.detail();
    println!("PID: {}", detail.pid);
    println!("Name: {}", detail.name);
    println!("Path: {}", detail.path);
    println!("Parent PID: {:?}", detail.parent_pid);
    println!("Threads: {:?}", detail.thread_count);
    println!("Working set: {:?} bytes", detail.working_set);
    println!("Private bytes: {:?} bytes", detail.private_bytes);
    println!("Exit code: {:?}", detail.exit_code);

    let modules = process.modules()?;
    println!("\nModules ({}):", modules.len());
    for module in modules.iter().take(10) {
        println!(
            "  0x{:016X}  {:<10}  {}",
            module.base, module.size, module.name
        );
    }

    let regions = process.memory_regions()?;
    let readable = regions.iter().filter(|region| region.is_readable()).count();
    println!(
        "\nMemory regions: {} ({} readable)",
        regions.len(),
        readable
    );

    Ok(())
}
