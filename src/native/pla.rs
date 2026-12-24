//! Legacy error type retained for source compatibility with provider lookup callers.
use crate::native::TdhNativeError;
use windows::core::{Error, HRESULT};
use windows::Win32::Foundation::{ERROR_INVALID_DATA, ERROR_NOT_ENOUGH_MEMORY};

/// Errors returned by the legacy provider lookup API.
#[derive(Debug, PartialEq, Eq)]
pub enum PlaError {
    /// A provider with the requested name was not found.
    NotFound,
    /// A provider lookup or Windows API error.
    ComError(Error),
}

impl std::fmt::Display for PlaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("provider not found"),
            Self::ComError(error) => write!(f, "provider lookup error: {error}"),
        }
    }
}

impl std::error::Error for PlaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ComError(error) => Some(error),
            Self::NotFound => None,
        }
    }
}

impl From<Error> for PlaError {
    fn from(error: Error) -> Self {
        Self::ComError(error)
    }
}

impl From<TdhNativeError> for PlaError {
    fn from(error: TdhNativeError) -> Self {
        match error {
            TdhNativeError::AllocationError => Self::ComError(Error::from_hresult(
                HRESULT::from_win32(ERROR_NOT_ENOUGH_MEMORY.0),
            )),
            TdhNativeError::IoError(error) => {
                Self::ComError(Error::from_hresult(HRESULT::from_win32(
                    error.raw_os_error().unwrap_or(ERROR_INVALID_DATA.0 as i32) as u32,
                )))
            }
        }
    }
}
