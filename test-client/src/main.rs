

use interpose::{Result,process};


const TARGET_NAME: &str = "test-client.exe";

fn main() -> Result<()> {
    let target = process::Process::from_name(TARGET_NAME)?;

    println!("Opened PID: {}", target.detail().pid);

    Ok(())
}