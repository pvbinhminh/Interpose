

use std::process::ExitCode;
use interpose::{AppError, Result,memory, module, pe, process};


const TARGET_NAME: &str = "test-client.exe";

fn main() -> interpose::Result<()>{

    if let Ok(target) = process::Process::from_name(TARGET_NAME) {
        println!("Opened PID: {}", target.detail.pid);
    } else {
        println!("{} not found", TARGET_NAME);
    }

    Ok(())
}