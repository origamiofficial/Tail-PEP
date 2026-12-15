use std::fmt;

pub const EXIT_OK: u8 = 0;
pub const EXIT_ERROR: u8 = 1;
pub const EXIT_HEALTH_FAIL_OPEN: u8 = 2;
pub const EXIT_USAGE: u8 = 64;
pub const EXIT_NOT_IMPLEMENTED: u8 = 69;

#[derive(Debug)]
#[allow(dead_code)] // Populated across upcoming fragments.
pub enum AppError {
    Usage(String),
    Config(String),
    Io(std::io::Error),
    Runtime(String),
    HealthFailOpen(String),
    NotImplemented(&'static str),
}

impl AppError {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => EXIT_USAGE,
            Self::Config(_) | Self::Io(_) | Self::Runtime(_) => EXIT_ERROR,
            Self::HealthFailOpen(_) => EXIT_HEALTH_FAIL_OPEN,
            Self::NotImplemented(_) => EXIT_NOT_IMPLEMENTED,
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "usage error: {msg}"),
            Self::Config(msg) => write!(f, "config error: {msg}"),
            Self::Io(err) => write!(f, "i/o error: {err}"),
            Self::Runtime(msg) => write!(f, "runtime error: {msg}"),
            Self::HealthFailOpen(msg) => write!(f, "health fail-open: {msg}"),
            Self::NotImplemented(cmd) => write!(f, "subcommand not implemented yet: {cmd}"),
        }
    }
}

impl std::error::Error for AppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Self::Io(err) = self {
            Some(err)
        } else {
            None
        }
    }
}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
