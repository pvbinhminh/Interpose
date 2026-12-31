# Interpose

**A Rust-based toolkit for Windows process inspection and reverse engineering.**

Interpose is a lightweight Windows-focused toolkit for exploring application internals through process inspection, module enumeration, virtual memory analysis, and PE (Portable Executable) parsing.

The project is built with Rust and organized as a Cargo workspace, separating the reusable library from the command-line interface and controlled test components.

## Overview

Interpose aims to provide a small, modular foundation for inspecting and understanding Windows applications.

The project focuses on:

- Process and thread information.
- Loaded module enumeration.
- Virtual memory region inspection.
- PE file format analysis.
- Reusable inspection APIs.
- Experimental instrumentation in controlled environments.

## Project Structure

```text
Interpose/
├── Cargo.toml
│
├── crates/
│   └── interpose/
│       ├── cli/
│       │   ├── Cargo.toml
│       │   └── src/
│       │       ├── main.rs
│       │       ├── cli.rs
│       │       └── output.rs
│       │
│       └── lib/
│           ├── Cargo.toml
│           └── src/
│               ├── lib.rs
│               ├── error.rs
│               ├── memory.rs
│               ├── module.rs
│               ├── pe.rs
│               └── process.rs
│
├── test-target/
│   ├── Cargo.toml
│   └── src/
│       └── main.rs
│
├── test-library/
│   ├── Cargo.toml
│   └── src/
│       └── lib.rs
│
└── test-client/
    ├── Cargo.toml
    └── src/
        └── main.rs
```

## Components

| Component | Description |
|---|---|
| `interpose` | Reusable Rust library providing inspection functionality |
| `interpose-cli` | Command-line application built on top of the library |
| `test-target` | Controlled Windows test application |
| `test-library` | Test dynamic library (DLL) |
| `test-client` | Test application consuming the Interpose library |

## Technology

- **Language:** Rust
- **Build system:** Cargo
- **Platform:** Windows
- **Library outputs:** Rust library (`rlib`) and C-compatible dynamic library (`cdylib`)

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

Build individual components:

```bash
cargo build -p interpose
cargo build -p interpose-cli
cargo build -p test-target
cargo build -p test-library
cargo build -p test-client
```

## Development Status

**Early development**

Interpose is currently under active development. Interfaces and features may change as the project evolves.

The initial priority is establishing a clean architecture and reliable Windows inspection primitives before expanding into more advanced functionality.

## Scope and Responsible Use

Interpose is intended for educational purposes, Windows internals research, and reverse engineering in authorized environments.

Use the toolkit only with applications and processes you own or have explicit permission to inspect.

## License

This project is licensed under the [MIT License](LICENSE).