mod cli;
mod memory;
mod module;
mod output;
mod pe;
mod process;

use std::fmt;
use std::process::ExitCode;

/// Application error carrying a single human-readable message.
#[derive(Debug)]
pub(crate) struct AppError {
    message: String,
}

impl AppError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub(crate) fn win32(context: &str, code: u32) -> Self {
        Self::new(format!("{context} failed (Win32 error {code})"))
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AppError {}

pub(crate) type Result<T> = std::result::Result<T, AppError>;

fn main() -> ExitCode {
    match cli::run(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
