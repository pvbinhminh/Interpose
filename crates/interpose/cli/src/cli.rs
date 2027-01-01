use std::path::PathBuf;

use interpose::{AppError, Result, memory, module, pe, process};

use crate::output;

/// Upper bound for `memory read`, to keep accidental dumps small.
const MAX_DUMP_LENGTH: usize = 1024 * 1024;

const USAGE: &str = "\
interpose - inspect local Windows processes, modules, memory, and PE files

Usage:
  interpose process list                          List running processes
  interpose process info <PID>                    Show detailed information for a process
  interpose module list <PID>                     List modules loaded by a process
  interpose memory regions <PID>                  List virtual memory regions of a process
  interpose memory read <PID> <ADDRESS> <LENGTH>  Dump bytes from process memory
  interpose pe info <PATH>                        Show metadata from a PE file
  interpose help                                  Show this help
  interpose version                               Show the version

<ADDRESS> and <LENGTH> accept decimal or 0x-prefixed hexadecimal values.
";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    ProcessList,
    ProcessInfo(u32),
    ModuleList(u32),
    MemoryRegions(u32),
    MemoryRead {
        pid: u32,
        address: usize,
        length: usize,
    },
    PeInfo(PathBuf),
    Help,
    Version,
}

pub fn run<I>(args: I) -> Result<()>
where
    I: IntoIterator<Item = String>,
{
    let args: Vec<String> = args.into_iter().collect();

    match parse(&args)? {
        Command::Help => {
            println!("{USAGE}");
            Ok(())
        }
        Command::Version => {
            println!("interpose {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::ProcessList => {
            let processes = process::list_processes()?;
            output::print_processes(&processes);
            Ok(())
        }
        Command::ProcessInfo(pid) => {
            let detail = process::get_process_detail(pid)?;
            output::print_process(&detail);
            Ok(())
        }
        Command::ModuleList(pid) => {
            let modules = module::list(pid)?;
            output::print_modules(pid, &modules);
            Ok(())
        }
        Command::MemoryRegions(pid) => {
            let regions = memory::regions(pid)?;
            output::print_memory_regions(pid, &regions);
            Ok(())
        }
        Command::MemoryRead {
            pid,
            address,
            length,
        } => {
            let opened = process::Process::open(pid)?;
            let bytes = opened.read_bytes(address, length)?;
            output::print_memory_bytes(pid, address, &bytes);
            Ok(())
        }
        Command::PeInfo(path) => {
            let info = pe::parse_pe(&path)?;
            output::print_pe(&info);
            Ok(())
        }
    }
}

fn parse(args: &[String]) -> Result<Command> {
    let Some(command) = args.first() else {
        return Err(AppError::new(format!("missing command\n\n{USAGE}")));
    };

    match command.as_str() {
        "help" | "--help" | "-h" => Ok(Command::Help),
        "version" | "--version" => Ok(Command::Version),
        "process" => match args.get(1).map(String::as_str) {
            Some("list") if args.len() == 2 => Ok(Command::ProcessList),
            Some("info") => {
                let pid = parse_pid(args, 2)?;
                ensure_no_extra(args, 3)?;
                Ok(Command::ProcessInfo(pid))
            }
            Some(other) => Err(AppError::new(format!(
                "unknown process subcommand '{other}'\n\n{USAGE}"
            ))),
            None => Err(AppError::new(format!(
                "missing subcommand for 'process'\n\n{USAGE}"
            ))),
        },
        "module" => match args.get(1).map(String::as_str) {
            Some("list") => {
                let pid = parse_pid(args, 2)?;
                ensure_no_extra(args, 3)?;
                Ok(Command::ModuleList(pid))
            }
            Some(other) => Err(AppError::new(format!(
                "unknown module subcommand '{other}'\n\n{USAGE}"
            ))),
            None => Err(AppError::new(format!(
                "missing subcommand for 'module'\n\n{USAGE}"
            ))),
        },
        "memory" => match args.get(1).map(String::as_str) {
            Some("regions") => {
                let pid = parse_pid(args, 2)?;
                ensure_no_extra(args, 3)?;
                Ok(Command::MemoryRegions(pid))
            }
            Some("read") => {
                let pid = parse_pid(args, 2)?;
                let address = parse_number(args, 3, "<ADDRESS>")?;
                let length = parse_number(args, 4, "<LENGTH>")?;
                ensure_no_extra(args, 5)?;
                if length == 0 {
                    return Err(AppError::invalid_argument(
                        "invalid <LENGTH> '0': must be greater than zero",
                    ));
                }
                if length > MAX_DUMP_LENGTH {
                    return Err(AppError::invalid_argument(format!(
                        "invalid <LENGTH> '{length}': must not exceed {MAX_DUMP_LENGTH} bytes"
                    )));
                }
                Ok(Command::MemoryRead {
                    pid,
                    address,
                    length,
                })
            }
            Some(other) => Err(AppError::new(format!(
                "unknown memory subcommand '{other}'\n\n{USAGE}"
            ))),
            None => Err(AppError::new(format!(
                "missing subcommand for 'memory'\n\n{USAGE}"
            ))),
        },
        "pe" => match args.get(1).map(String::as_str) {
            Some("info") => {
                let path = args
                    .get(2)
                    .cloned()
                    .ok_or_else(|| AppError::new(format!("missing <PATH>\n\n{USAGE}")))?;
                ensure_no_extra(args, 3)?;
                Ok(Command::PeInfo(PathBuf::from(path)))
            }
            Some(other) => Err(AppError::new(format!(
                "unknown pe subcommand '{other}'\n\n{USAGE}"
            ))),
            None => Err(AppError::new(format!(
                "missing subcommand for 'pe'\n\n{USAGE}"
            ))),
        },
        other => Err(AppError::new(format!(
            "unknown command '{other}'\n\n{USAGE}"
        ))),
    }
}

fn parse_pid(args: &[String], index: usize) -> Result<u32> {
    let raw = args
        .get(index)
        .ok_or_else(|| AppError::new(format!("missing <PID>\n\n{USAGE}")))?;
    raw.parse::<u32>().map_err(|_| {
        AppError::new(format!(
            "invalid PID '{raw}': expected a 32-bit unsigned integer"
        ))
    })
}

fn parse_number(args: &[String], index: usize, label: &str) -> Result<usize> {
    let raw = args
        .get(index)
        .ok_or_else(|| AppError::new(format!("missing {label}\n\n{USAGE}")))?;

    let parsed = match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        Some(hex) => usize::from_str_radix(hex, 16),
        None => raw.parse::<usize>(),
    };

    parsed.map_err(|_| {
        AppError::invalid_argument(format!(
            "invalid {label} '{raw}': expected a decimal or 0x-prefixed hexadecimal number"
        ))
    })
}

fn ensure_no_extra(args: &[String], index: usize) -> Result<()> {
    match args.get(index) {
        Some(extra) => Err(AppError::new(format!("unexpected argument '{extra}'"))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    #[test]
    fn parses_process_list() {
        assert_eq!(
            parse(&args(&["process", "list"])).unwrap(),
            Command::ProcessList
        );
    }

    #[test]
    fn parses_pid_commands() {
        assert_eq!(
            parse(&args(&["process", "info", "42"])).unwrap(),
            Command::ProcessInfo(42)
        );
        assert_eq!(
            parse(&args(&["module", "list", "7"])).unwrap(),
            Command::ModuleList(7)
        );
        assert_eq!(
            parse(&args(&["memory", "regions", "9"])).unwrap(),
            Command::MemoryRegions(9)
        );
    }

    #[test]
    fn parses_memory_read() {
        assert_eq!(
            parse(&args(&["memory", "read", "42", "0x1000", "64"])).unwrap(),
            Command::MemoryRead {
                pid: 42,
                address: 0x1000,
                length: 64
            }
        );
        assert_eq!(
            parse(&args(&["memory", "read", "42", "4096", "0x40"])).unwrap(),
            Command::MemoryRead {
                pid: 42,
                address: 4096,
                length: 64
            }
        );
    }

    #[test]
    fn rejects_invalid_memory_read_arguments() {
        assert!(parse(&args(&["memory", "read", "1", "0x1000"])).is_err());
        assert!(parse(&args(&["memory", "read", "1", "zzz", "4"])).is_err());
        assert!(parse(&args(&["memory", "read", "1", "0x1000", "0"])).is_err());
        assert!(parse(&args(&["memory", "read", "1", "0x1000", "4", "x"])).is_err());
        assert!(parse(&args(&["memory", "read", "1", "0x1000", "0x200000"])).is_err());
    }

    #[test]
    fn parses_pe_path() {
        let parsed = parse(&args(&["pe", "info", r"C:\path\file.exe"])).unwrap();
        assert!(
            matches!(parsed, Command::PeInfo(path) if path.as_path() == std::path::Path::new(r"C:\path\file.exe"))
        );
    }

    #[test]
    fn rejects_extra_arguments() {
        assert!(parse(&args(&["process", "info", "1", "2"])).is_err());
        assert!(parse(&args(&["module", "list"])).is_err());
        assert!(parse(&args(&["memory", "regions", "1", "extra"])).is_err());
    }

    #[test]
    fn rejects_invalid_pids() {
        assert!(parse(&args(&["process", "info", "not-a-pid"])).is_err());
        assert!(parse(&args(&["process", "info", "4294967296"])).is_err());
    }

    #[test]
    fn rejects_unknown_commands() {
        assert!(parse(&args(&["process", "bogus"])).is_err());
        assert!(parse(&args(&["bogus"])).is_err());
        assert!(parse(&args(&[])).is_err());
    }

    #[test]
    fn parses_help_and_version() {
        assert_eq!(parse(&args(&["help"])).unwrap(), Command::Help);
        assert_eq!(parse(&args(&["--version"])).unwrap(), Command::Version);
    }
}
