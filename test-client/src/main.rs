
use std::process::ExitCode;
use interpose::{AppError, Result,memory, module, pe, process};


const TARGET_NAME: &str = "test-client.exe";

fn main() -> interpose::Result<()>{

    let processes = process::list()?;

    if let Some(process) = processes.iter().find(|p| p.name == TARGET_NAME) {
        let target = process::Process::new(process.pid)?;

        println!("Opened PID: {}", target.detail.pid);
    } else {
        println!("{} not found", TARGET_NAME);
    }



    Ok(())
}