# Interpose

A small, dependency-free Rust library and CLI for inspecting Windows processes.

Interpose enumerates running processes, opens them through RAII handles, lists
the modules they have loaded, walks their virtual memory regions, reads and
writes process memory, and parses PE headers.

> **Platform support:** the process, module, and memory APIs require **64-bit
> Windows** (x64 or ARM64). The PE parser and error types are portable, so the
> crate still builds and tests on Linux/macOS — the Windows-only operations
> return `ErrorKind::Unsupported` there.

## Features

- **Process API** — list processes, open by PID or by name, read details
  (path, parent, threads, priority, timestamps, CPU time, working set, private
  bytes, page faults, exit code), refresh, liveness check.
- **Module API** — enumerate loaded modules, main module, lookup by name, range
  helpers (`base`, `end`, `contains`).
- **Memory Query API** — walk every virtual region of a process
  (`VirtualQueryEx`), query a single address, typed `Protection`,
  `RegionState`, and `RegionType` wrappers.
- **Memory Read / Write API** — partial-read aware `read_memory` /
  `write_memory`, plus `read_bytes`, `write_bytes`, `read_c_string`,
  `read_wide_string`, and `protect` (`VirtualProtectEx`).
- **PE Parser** — COFF header, optional header (PE32 and PE32+), data
  directories, section table, with bounds checks on every field.
- **Error handling** — one `AppError` type with an `ErrorKind`, the original
  Win32 code when applicable, symbolic Win32 names, and `std::error::Error`.
- **Handle RAII** — a `Handle` wrapper closes its handle exactly once on drop.
- **FFI layout guards** — compile-time assertions pin the size of every Win32
  structure the crate mirrors.

## Repository layout

```text
crates/interpose/lib   the library crate (`interpose`)
crates/interpose/cli   command-line front end (`interpose-cli`)
test-target            long-running helper binary used for manual testing
test-library           tiny cdylib used for manual module-loading tests
test-client            small consumer of the library
```

## Requirements

- Windows 10 or newer, 64-bit (x64 / ARM64)
- Rust 1.85 or newer (edition 2024)

## Build and test

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace
cargo build --workspace --release
cargo test --workspace
```

The Windows-only tests live in `crates/interpose/lib/tests/` and are compiled
out on other platforms.

## Library usage

```rust
use interpose::{Access, Process, Result, module};

fn main() -> Result<()> {
    // Enumerate processes
    for process in Process::list()? {
        println!("{} {} ({} threads)", process.pid, process.name, process.thread_count);
    }

    // Open the current process by PID
    let process = Process::open(std::process::id())?;
    println!("{} at {}", process.name(), process.path());

    // Modules
    let main = module::main_module(process.pid())?;
    println!("main module: {} @ 0x{:X}", main.name, main.base);

    // Memory regions
    let regions = process.memory_regions()?;
    println!("{} regions", regions.len());

    // Read memory
    let mut header = [0u8; 2];
    process.read_memory(main.base as usize, &mut header)?;

    // Writes require write access
    let _writable = Process::open_with(std::process::id(), Access::READ_WRITE)?;

    // PE headers
    let info = interpose::pe::parse_pe(std::path::Path::new(&process.path()))?;
    println!("{} sections", info.number_of_sections);

    Ok(())
}
```

### API at a glance

| Area | Items |
| --- | --- |
| Process | `Process::list`, `open`, `open_with`, `from_name`, `from_name_with`, `refresh`, `is_alive`, `detail`, `handle`, `pid`, `name`, `path` |
| Process detail | `process::get_process_detail`, `ProcessSummary`, `ProcessDetail` |
| Modules | `module::list`, `main_module`, `find`, `ModuleInfo::{end, contains}`, `Process::modules` |
| Memory query | `memory::regions`, `memory::query`, `Process::memory_regions`, `query_memory`, `MemoryRegion`, `Protection`, `RegionState`, `RegionType` |
| Memory access | `Process::{read_memory, read_bytes, read_c_string, read_wide_string, write_memory, write_bytes, protect}` |
| PE | `pe::parse_pe`, `pe::parse_pe_bytes`, `PeInfo`, `SectionInfo`, `DataDirectory` |
| Errors | `AppError`, `ErrorKind`, `Result<T>`, `win32_error_name` |
| Handle | `Handle::{from_raw, as_raw, into_raw, is_invalid, is_valid}` |

## Command-line usage

```text
interpose process list                          List running processes
interpose process info <PID>                    Show detailed information for a process
interpose module list <PID>                     List modules loaded by a process
interpose memory regions <PID>                  List virtual memory regions of a process
interpose memory read <PID> <ADDRESS> <LENGTH>  Dump bytes from process memory
interpose pe info <PATH>                        Show metadata from a PE file
interpose help                                  Show this help
interpose version                               Show the version
```

`<ADDRESS>` and `<LENGTH>` accept decimal or `0x`-prefixed hexadecimal values.

```text
interpose-cli process list
interpose-cli process info 4321
interpose-cli memory read 4321 0x7ff6b000 64
interpose-cli pe info C:\Windows\System32\notepad.exe
```

Build the CLI with `cargo build --release -p interpose-cli`; the binary is
`target/release/interpose-cli.exe`.

## Examples

```bash
cargo run -p interpose --example list_processes
cargo run -p interpose --example inspect_process -- notepad.exe
cargo run -p interpose --example read_memory -- 1234
cargo run -p interpose --example pe_info -- C:\Windows\System32\notepad.exe
```

## Dependencies and feature flags

- **Dependencies:** none. The library and CLI use only `std` and direct Win32
  FFI declarations, so there is no supply chain to audit.
- **Feature flags:** none. Everything is always compiled; the crate is split
  into modules instead of feature-gated parts.

## Design notes

- **FFI layouts** — every structure mirrored from the Windows headers
  (`PROCESSENTRY32W`, `MODULEENTRY32W`, `PROCESS_MEMORY_COUNTERS_EX`,
  `MEMORY_BASIC_INFORMATION`, `FILETIME`) has a `const` size assertion so an
  accidental layout change fails the build instead of misreading memory.
- **32-bit processes** — module enumeration retries with
  `TH32CS_SNAPMODULE32` when the first snapshot fails with
  `ERROR_PARTIAL_COPY` / `ERROR_BAD_LENGTH`.
- **Partial reads** — `read_memory` and `write_memory` return the number of
  bytes transferred; a range that crosses into an inaccessible page yields the
  readable prefix instead of failing the whole call.
- **Handle ownership** — `Process` and every toolhelp snapshot own their handle
  through `Handle`, so handles cannot leak; `Handle::into_raw` is the single
  escape hatch.

## License

MIT — see [LICENSE](LICENSE).
