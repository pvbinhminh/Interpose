#![cfg(windows)]

mod common;

use interpose::{Access, AppError, ErrorKind, Process, process};

fn current_pid() -> u32 {
    std::process::id()
}

#[test]
fn enumerates_processes() {
    let processes = Process::list().unwrap();
    assert!(!processes.is_empty());
    assert!(
        processes.iter().any(|entry| entry.pid == current_pid()),
        "the current process must appear in the snapshot"
    );
    assert!(processes.iter().all(|entry| !entry.name.is_empty()));

    let expected = std::env::current_exe()
        .unwrap()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap()
        .to_owned();
    assert!(
        processes
            .iter()
            .any(|entry| entry.pid == current_pid() && entry.name.eq_ignore_ascii_case(&expected)),
        "the snapshot must list the test executable"
    );
    assert_eq!(process::list_processes().unwrap().len(), processes.len());
}

#[test]
fn process_detail_for_current_process() {
    let detail = process::get_process_detail(current_pid()).unwrap();

    assert_eq!(detail.pid, current_pid());
    assert!(!detail.name.is_empty());
    assert!(
        detail.path.to_lowercase().ends_with(".exe"),
        "unexpected path: {}",
        detail.path
    );
    assert!(detail.create_time.is_some());
    assert!(
        detail.thread_count.unwrap_or(0) >= 1,
        "thread count should be at least one"
    );
    assert!(detail.parent_pid.is_some());
    assert!(detail.working_set.unwrap_or(0) > 0);
    assert!(detail.private_bytes.is_some());
    // Wine reports PROCESS_MEMORY_COUNTERS only, leaving PrivateUsage at zero.
    if !common::running_under_wine() {
        assert!(detail.private_bytes.unwrap_or(0) > 0);
    }
    assert!(detail.page_faults.is_some());
    assert!(detail.priority.is_some());
    assert!(
        detail.exit_code.is_none(),
        "a running process must not report an exit code"
    );
    assert!(detail.kernel_time.is_some());
    assert!(detail.user_time.is_some());
}

#[test]
fn opens_process_by_pid() {
    let process = Process::open(current_pid()).unwrap();
    assert_eq!(process.pid(), current_pid());
    assert_eq!(process.detail().pid, current_pid());
    assert!(process.is_alive().unwrap());
    assert!(process.handle().is_valid());
}

#[test]
fn opens_process_by_name() {
    let detail = process::get_process_detail(current_pid()).unwrap();
    let process = Process::from_name(&detail.name).unwrap();

    assert!(process.name().eq_ignore_ascii_case(&detail.name));
    assert_eq!(process.path(), detail.path);
}

#[test]
fn opens_process_by_unknown_name() {
    let error = Process::from_name("interpose-no-such-process-12345.exe").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotFound);
}

#[test]
fn refresh_keeps_process_readable() {
    let mut process = Process::open(current_pid()).unwrap();
    let created = process.detail().create_time;
    process.refresh().unwrap();
    assert_eq!(process.detail().create_time, created);
    assert_eq!(process.detail().pid, current_pid());
}

#[test]
fn opens_with_write_access() {
    let process = Process::open_with(current_pid(), Access::READ_WRITE).unwrap();
    assert_eq!(process.pid(), current_pid());
    assert!(process.is_alive().unwrap());
}

#[test]
fn opening_unknown_pid_reports_a_win32_error() {
    let error = Process::open(0xFFFF_FFF0).unwrap_err();
    assert!(
        error.win32_code().is_some(),
        "expected a Win32 error code, got: {error}"
    );
    assert!(error.to_string().contains("Win32 error"));
    assert!(matches!(
        error.kind(),
        ErrorKind::InvalidArgument
            | ErrorKind::Win32
            | ErrorKind::AccessDenied
            | ErrorKind::NotFound
    ));
}

#[test]
fn win32_error_kinds_are_classified() {
    assert_eq!(AppError::win32("call", 5).kind(), ErrorKind::AccessDenied);
    assert_eq!(
        AppError::win32("call", 87).kind(),
        ErrorKind::InvalidArgument
    );
    assert_eq!(AppError::win32("call", 2).kind(), ErrorKind::NotFound);
    assert_eq!(AppError::win32("call", 299).kind(), ErrorKind::Win32);
    assert_eq!(AppError::win32("call", 299).win32_code(), Some(299));
}

#[test]
fn unsupported_platform_errors_keep_their_kind() {
    let error = AppError::unsupported("feature");
    assert_eq!(error.kind(), ErrorKind::Unsupported);
}
