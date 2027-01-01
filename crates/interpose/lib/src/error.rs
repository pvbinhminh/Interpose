//! Error types returned by the crate.
//!
//! Every fallible operation returns [`Result<T>`], which is an alias for
//! `std::result::Result<T, AppError>`. [`AppError`] carries a coarse
//! [`ErrorKind`], a human-readable message, and — when the failure came from a
//! Win32 call — the original error code.

use std::fmt;
use std::io;

/// High-level category of an [`AppError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// An I/O error reported by the operating system or the standard library.
    Io,
    /// Input could not be parsed (for example a malformed PE image).
    Parse,
    /// A process, module, or file could not be found.
    NotFound,
    /// The requested operation was denied by Windows.
    AccessDenied,
    /// A Win32 API call failed.
    Win32,
    /// A caller supplied argument was out of range or malformed.
    InvalidArgument,
    /// The operation is not available on the current platform.
    Unsupported,
    /// Any other error.
    Other,
}

impl ErrorKind {
    /// Returns a short, stable description of the kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Io => "io error",
            Self::Parse => "parse error",
            Self::NotFound => "not found",
            Self::AccessDenied => "access denied",
            Self::Win32 => "win32 error",
            Self::InvalidArgument => "invalid argument",
            Self::Unsupported => "unsupported",
            Self::Other => "error",
        }
    }
}

/// Returns the symbolic name of a Win32 error code, or an empty string when
/// the code is not in the built-in table.
pub const fn win32_error_name(code: u32) -> &'static str {
    match code {
        2 => "ERROR_FILE_NOT_FOUND",
        3 => "ERROR_PATH_NOT_FOUND",
        5 => "ERROR_ACCESS_DENIED",
        6 => "ERROR_INVALID_HANDLE",
        8 => "ERROR_NOT_ENOUGH_MEMORY",
        13 => "ERROR_INVALID_DATA",
        18 => "ERROR_NO_MORE_FILES",
        24 => "ERROR_BAD_LENGTH",
        87 => "ERROR_INVALID_PARAMETER",
        116 => "ERROR_GEN_FAILURE",
        122 => "ERROR_INSUFFICIENT_BUFFER",
        123 => "ERROR_INVALID_NAME",
        126 => "ERROR_MOD_NOT_FOUND",
        127 => "ERROR_PROC_NOT_FOUND",
        232 => "ERROR_NO_DATA",
        299 => "ERROR_PARTIAL_COPY",
        487 => "ERROR_INVALID_ADDRESS",
        998 => "ERROR_NOACCESS",
        1005 => "ERROR_FILE_CORRUPT",
        _ => "",
    }
}

/// An error produced by an Interpose operation.
///
/// `AppError` is cheap to construct and implements [`std::error::Error`], so
/// it composes with `?` in callers that return `Box<dyn Error>`.
#[derive(Debug)]
pub struct AppError {
    kind: ErrorKind,
    message: String,
    win32_code: Option<u32>,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl AppError {
    /// Creates an error with [`ErrorKind::Other`] and the given message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Other,
            message: message.into(),
            win32_code: None,
            source: None,
        }
    }

    /// Creates an error with an explicit kind.
    pub fn with_kind(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            win32_code: None,
            source: None,
        }
    }

    /// Creates a parse error.
    pub fn parse(message: impl Into<String>) -> Self {
        Self::with_kind(ErrorKind::Parse, message)
    }

    /// Creates a "not found" error.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::with_kind(ErrorKind::NotFound, message)
    }

    /// Creates an invalid-argument error.
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::with_kind(ErrorKind::InvalidArgument, message)
    }

    /// Creates an "unsupported on this platform" error.
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::with_kind(ErrorKind::Unsupported, message)
    }

    /// Wraps an [`std::io::Error`] with the context in which it happened.
    pub fn io(context: &str, error: io::Error) -> Self {
        Self {
            kind: ErrorKind::Io,
            message: format!("{context}: {error}"),
            win32_code: error.raw_os_error().map(|code| code as u32),
            source: Some(Box::new(error)),
        }
    }

    /// Creates an error for a failed Win32 call.
    ///
    /// The kind is derived from `code` for the common cases
    /// (`ERROR_FILE_NOT_FOUND`, `ERROR_ACCESS_DENIED`,
    /// `ERROR_INVALID_PARAMETER`) and is [`ErrorKind::Win32`] otherwise.
    pub fn win32(context: &str, code: u32) -> Self {
        let kind = match code {
            2 | 3 => ErrorKind::NotFound,
            5 => ErrorKind::AccessDenied,
            87 => ErrorKind::InvalidArgument,
            _ => ErrorKind::Win32,
        };
        let name = win32_error_name(code);
        let message = if name.is_empty() {
            format!("{context} failed (Win32 error {code})")
        } else {
            format!("{context} failed (Win32 error {code}: {name})")
        };
        Self {
            kind,
            message,
            win32_code: Some(code),
            source: None,
        }
    }

    /// Returns the category of the error.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the Win32 error code, when the failure came from Windows.
    pub fn win32_code(&self) -> Option<u32> {
        self.win32_code
    }

    /// Returns the human-readable message without the error kind prefix.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|error| error as &(dyn std::error::Error + 'static))
    }
}

impl From<io::Error> for AppError {
    fn from(error: io::Error) -> Self {
        Self::io("i/o error", error)
    }
}

/// Convenience alias used across the crate.
///
/// The error type defaults to [`AppError`], but callers may override it.
pub type Result<T, E = AppError> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn win32_error_maps_kind_and_message() {
        let error = AppError::win32("OpenProcess", 5);
        assert_eq!(error.kind(), ErrorKind::AccessDenied);
        assert_eq!(error.win32_code(), Some(5));
        let text = error.to_string();
        assert!(text.contains("OpenProcess"));
        assert!(text.contains("Win32 error 5"));
        assert!(text.contains("ERROR_ACCESS_DENIED"));
    }

    #[test]
    fn unknown_win32_code_has_no_symbol() {
        let error = AppError::win32("VirtualQueryEx", 9999);
        assert_eq!(error.kind(), ErrorKind::Win32);
        assert_eq!(
            error.to_string(),
            "VirtualQueryEx failed (Win32 error 9999)"
        );
    }

    #[test]
    fn io_error_keeps_source() {
        let error = AppError::io(
            "failed to read file",
            io::Error::new(io::ErrorKind::NotFound, "nope"),
        );
        assert_eq!(error.kind(), ErrorKind::Io);
        assert!(error.source().is_some());
        assert!(error.to_string().starts_with("failed to read file: "));
    }

    #[test]
    fn helper_constructors_set_kind() {
        assert_eq!(AppError::parse("bad").kind(), ErrorKind::Parse);
        assert_eq!(AppError::not_found("missing").kind(), ErrorKind::NotFound);
        assert_eq!(
            AppError::invalid_argument("zero").kind(),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            AppError::unsupported("linux").kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(AppError::new("plain").kind(), ErrorKind::Other);
    }
}
