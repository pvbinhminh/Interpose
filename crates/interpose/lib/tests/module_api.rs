#![cfg(windows)]

use interpose::{Process, module};

fn current_pid() -> u32 {
    std::process::id()
}

#[test]
fn lists_modules_of_current_process() {
    let modules = module::list(current_pid()).unwrap();

    assert!(
        modules.len() > 1,
        "expected several modules, got {}",
        modules.len()
    );
    assert!(modules.iter().all(|entry| entry.base != 0
        && entry.size > 0
        && !entry.name.is_empty()
        && !entry.path.is_empty()));
    assert!(
        modules
            .iter()
            .any(|entry| entry.name.eq_ignore_ascii_case("ntdll.dll"))
    );
    assert!(
        modules
            .iter()
            .any(|entry| entry.name.eq_ignore_ascii_case("kernel32.dll"))
    );
}

#[test]
fn main_module_matches_running_executable() {
    let exe = std::env::current_exe().unwrap();
    let expected = exe
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap()
        .to_owned();

    let main = module::main_module(current_pid()).unwrap();
    assert!(main.name.eq_ignore_ascii_case(&expected));
    assert!(main.path.to_lowercase().ends_with(&expected.to_lowercase()));
    assert!(main.contains(main.base));
    assert!(main.end() > main.base);
}

#[test]
fn finds_modules_by_name() {
    let kernel32 = module::find(current_pid(), "kernel32.dll").unwrap();
    assert_eq!(kernel32.name.to_lowercase(), "kernel32.dll");

    let error = module::find(current_pid(), "interpose-missing-module-12345.dll").unwrap_err();
    assert_eq!(error.kind(), interpose::ErrorKind::NotFound);
}

#[test]
fn process_exposes_modules() {
    let process = Process::open(current_pid()).unwrap();
    let modules = process.modules().unwrap();
    assert!(!modules.is_empty());
}

#[test]
fn listing_modules_of_missing_process_fails() {
    let error = module::list(0xFFFF_FFF0).unwrap_err();
    assert!(
        error.win32_code().is_some(),
        "expected a Win32 code: {error}"
    );
}
