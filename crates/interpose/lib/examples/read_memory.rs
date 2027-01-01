//! Reads the first bytes of the main module of a process.
//!
//! ```text
//! cargo run -p interpose --example read_memory          # current process
//! cargo run -p interpose --example read_memory -- 1234  # by PID
//! ```

use interpose::{Process, Result, module};

fn main() -> Result<()> {
    let pid = std::env::args()
        .nth(1)
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or_else(std::process::id);

    let process = Process::open(pid)?;
    let main = module::main_module(pid)?;

    let mut header = [0u8; 2];
    let read = process.read_memory(main.base as usize, &mut header)?;
    println!(
        "Read {read} bytes at 0x{:X} from {}: {:02X?}",
        main.base, main.name, header
    );

    Ok(())
}
