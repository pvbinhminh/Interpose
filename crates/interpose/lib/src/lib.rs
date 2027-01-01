//! # Interpose
//!
//! `interpose` is a small inspection library for Windows processes. It
//! enumerates running processes, opens them with RAII handles, lists their
//! loaded modules, walks their virtual memory regions, reads and writes
//! process memory, and parses PE headers — with no external dependencies.
//!
//! ## Quick start
//!
//! ```no_run
//! use interpose::{Process, Result};
//!
//! fn main() -> Result<()> {
//!     for summary in Process::list()? {
//!         println!("{} {} ({} threads)", summary.pid, summary.name, summary.thread_count);
//!     }
//!
//!     let process = Process::open(std::process::id())?;
//!     println!("{} at {}", process.name(), process.path());
//!
//!     let mut header = [0u8; 2];
//!     process.read_memory(process.query_memory(0x1000)?.base as usize, &mut header)?;
//!     Ok(())
//! }
//! ```
//!
//! ## Platform support
//!
//! The process, module, and memory APIs are only available on 64-bit Windows
//! (x64 and ARM64). On every other platform they return
//! [`ErrorKind::Unsupported`](error::ErrorKind::Unsupported); the PE parser
//! and the error types are portable so they can be tested everywhere.

#![warn(missing_docs)]

#[cfg(all(windows, target_pointer_width = "32"))]
compile_error!("interpose supports 64-bit Windows targets only (x64 / ARM64)");

pub mod error;
#[cfg(windows)]
pub mod handle;
pub mod memory;
pub mod module;
pub mod pe;
pub mod process;

pub use error::{AppError, ErrorKind, Result};
#[cfg(windows)]
pub use handle::Handle;
pub use memory::{MemoryRegion, Protection, RegionState, RegionType};
pub use module::ModuleInfo;
pub use pe::{DataDirectory, PeInfo, SectionInfo};
pub use process::{Access, Process, ProcessDetail, ProcessSummary};
