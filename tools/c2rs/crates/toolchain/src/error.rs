//! What can go wrong, and what is said to the user on the way.
use std::sync::Mutex;

/// Why a compile, a configuration or a set-up step gave no result. Nothing here prints: the caller does.
#[derive(Clone, Debug, PartialEq)]
pub enum Error {
    /// bad input, or something that is not set up: the message
    Refused(String),
    /// a disk that holds compile output is below the free-space floor: anything written there may be cut short
    DiskFull(String),
    /// cl succeeded and its trace log is cut short
    Truncated(String),
    /// the compile wrote no trace log: what cl printed, and why
    NoLog { output: String, why: String },
    /// ran over its time limit and was ended
    Timeout { what: String, seconds: f64 },
    /// a caller's own way of compiling (Runners) ended the run; the caller knows why
    Stopped,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// The exit status of a program that ends with this error.
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Refused(_) | Error::NoLog { .. } | Error::Timeout { .. } | Error::Stopped => 1,
            Error::Truncated(_) => 2,
            Error::DiskFull(_) => 28, // ENOSPC
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Refused(s) | Error::DiskFull(s) | Error::Truncated(s) => f.write_str(s),
            Error::NoLog { why, .. } => f.write_str(why),
            Error::Timeout { what, seconds } => write!(f, "{} ran over {} s", what, seconds),
            Error::Stopped => f.write_str("stopped"),
        }
    }
}

impl std::error::Error for Error {}

pub fn refused<T>(why: impl Into<String>) -> Result<T> {
    Err(Error::Refused(why.into()))
}

/// An input / output error of the file `path`.
pub fn io<T>(path: impl AsRef<std::path::Path>, r: std::io::Result<T>) -> Result<T> {
    r.map_err(|e| Error::Refused(format!("{}: {}", path.as_ref().display(), e)))
}

/// A line for the user, and where it goes.
#[derive(Clone, Debug, PartialEq)]
pub enum Note {
    Out(String),
    Err(String),
}

/// The lines a run has for the user, in order. The caller writes them (a Python caller through sys.stdout / sys.stderr).
#[derive(Default)]
pub struct Notes(Mutex<Vec<Note>>);

impl Notes {
    pub fn err(&self, s: impl Into<String>) {
        self.0.lock().unwrap().push(Note::Err(s.into()));
    }
    pub fn out(&self, s: impl Into<String>) {
        self.0.lock().unwrap().push(Note::Out(s.into()));
    }
    pub fn take(&self) -> Vec<Note> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
    /// Write them to this process's stdout and stderr.
    pub fn print(&self) {
        for n in self.take() {
            match n {
                Note::Out(s) => println!("{}", s),
                Note::Err(s) => eprintln!("{}", s),
            }
        }
    }
}
