//! Lists every process visible to the current user.
//!
//! ```text
//! cargo run -p interpose --example list_processes
//! ```

use interpose::{Process, Result};

fn main() -> Result<()> {
    let processes = Process::list()?;

    println!("{:<7} {:<7} {:<9} Name", "PID", "PPID", "Threads");
    for process in processes {
        println!(
            "{:<7} {:<7} {:<9} {}",
            process.pid, process.parent_pid, process.thread_count, process.name
        );
    }

    Ok(())
}
