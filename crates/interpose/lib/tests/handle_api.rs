#![cfg(windows)]

mod common;

use std::ffi::c_void;
use std::os::windows::raw::HANDLE;
use std::sync::{Mutex, MutexGuard};

use common::handle_is_open;
use interpose::{Handle, Process};

/// Handles are recycled aggressively, so the lifecycle tests must not run
/// concurrently with each other.
static HANDLE_LOCK: Mutex<()> = Mutex::new(());

fn serialize() -> MutexGuard<'static, ()> {
    HANDLE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

unsafe extern "system" {
    fn CreateEventW(
        lp_event_attributes: *const c_void,
        b_manual_reset: i32,
        b_initial_state: i32,
        lp_name: *const u16,
    ) -> HANDLE;
    fn CloseHandle(h_object: HANDLE) -> i32;
}

fn create_event() -> HANDLE {
    let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    assert!(!handle.is_null(), "CreateEventW failed");
    handle
}

#[test]
fn rejects_null_and_invalid_handles() {
    let _guard = serialize();
    assert!(Handle::from_raw(std::ptr::null_mut()).is_none());
    assert!(Handle::from_raw(usize::MAX as HANDLE).is_none());
    assert!(Handle::is_invalid(std::ptr::null_mut()));
    assert!(Handle::is_invalid(usize::MAX as HANDLE));
}

#[test]
fn drop_closes_a_raw_handle() {
    let _guard = serialize();
    let raw = create_event();
    assert!(handle_is_open(raw));

    {
        let handle = Handle::from_raw(raw).unwrap();
        assert!(handle.is_valid());
        assert_eq!(handle.as_raw(), raw);
        assert!(format!("{handle:?}").starts_with("Handle(0x"));
    }

    assert!(
        !handle_is_open(raw),
        "dropping the wrapper must close the handle"
    );
}

#[test]
fn into_raw_transfers_ownership() {
    let _guard = serialize();
    let raw = create_event();
    let handle = Handle::from_raw(raw).unwrap();

    let transferred = handle.into_raw();
    assert_eq!(transferred, raw);
    assert!(
        handle_is_open(transferred),
        "into_raw must not close the handle"
    );

    unsafe {
        assert_ne!(CloseHandle(transferred), 0);
    }
    assert!(!handle_is_open(transferred));
}

#[test]
fn process_handle_is_closed_on_drop() {
    let _guard = serialize();
    let process = Process::open(std::process::id()).unwrap();
    let raw = process.handle().as_raw();
    assert!(handle_is_open(raw));

    drop(process);
    assert!(
        !handle_is_open(raw),
        "Process must close its handle on drop"
    );
}
