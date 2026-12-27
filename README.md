# Interpose

**A Rust-based toolkit for Windows application inspection, process analysis, and reverse engineering.**

Interpose is a lightweight Windows-focused project exploring application internals through process inspection, module analysis, memory inspection, and PE (Portable Executable) analysis.

The project is built with Rust and organized as a Cargo workspace, with separate packages for the main application and controlled test components.

## Overview

Interpose aims to provide a small collection of tools for inspecting and understanding Windows applications.

The project focuses on:

- Process and module inspection.
- Virtual memory analysis.
- PE file format analysis.
- Windows application internals.
- Experimental instrumentation in controlled environments.

## Project Structure

```text
interpose/
├── Cargo.toml
│
├── crates/
│   └── interpose/
│       ├── Cargo.toml
│       └── src/
│           ├── main.rs
│           ├── cli.rs
│           ├── process.rs
│           ├── module.rs
│           ├── memory.rs
│           ├── pe.rs
│           └── output.rs
│
├── test-target/
│   ├── Cargo.toml
│   └── src/
│       └── main.rs
│
└── test-library/
    ├── Cargo.toml
    └── src/
        └── lib.rs
```

## Components

| Component | Description |
|---|---|
| `interpose` | Main command-line application |
| `test-target` | Controlled Windows test application |
| `test-library` | Test dynamic library (DLL) |

## Technology

- **Language:** Rust
- **Build system:** Cargo
- **Platform:** Windows

## Building

Clone the repository:

```bash
git clone https://github.com/pvbinhminh/Interpose.git
cd Interpose
```

Build the entire workspace:

```bash
cargo build --workspace
```

Build optimized binaries:

```bash
cargo build --workspace --release
```

Run tests:

```bash
cargo test --workspace
```

Format the source:

```bash
cargo fmt --all
```

## Development Status

Interpose is currently in early development.

Features and interfaces are subject to change. The initial priority is establishing a clean project structure and reliable Windows inspection primitives.

## Scope and Responsible Use

Interpose is intended for educational purposes, Windows internals research, and reverse engineering in authorized environments.

Use the tools only with applications and processes you own or have permission to inspect.

## License

This project is licensed under the [MIT License](LICENSE).