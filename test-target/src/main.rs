use std::time::Duration;

fn main() {
    let pid = std::process::id();
    let executable = std::env::current_exe()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let current_dir = std::env::current_dir()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let arguments: Vec<String> = std::env::args().skip(1).collect();

    println!("test-target");
    println!("PID: {pid}");
    println!("Executable: {executable}");
    println!("Working directory: {current_dir}");
    println!("Arguments: {arguments:?}");
    println!("Running. Press Ctrl+C to terminate.");

    // Keep the process alive so it can be inspected by `interpose`.
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}
