//! Compiles of c2scope's tools: which cl, its environment, the caches, and the traced ones (c2.dll with c2trace.dll in it).
//!
//! `run::Tracer::run(&TraceRequest) -> TraceOutput` is what the other tools use:
//!
//! ```no_run
//! use toolchain::{config::FuncFilter, run::{Runners, TraceRequest, Tracer}, workspace::Workspace, Notes, Result};
//! fn main() -> Result<()> {
//!     let ws = Workspace::here()?;
//!     let notes = Notes::default();
//!     let mut req = TraceRequest::new("t.cpp", &["@Lower@4=s1"], &["/TP"]);
//!     req.func = FuncFilter::Named("C::f".into());
//!     let got = Tracer::new(&ws, Runners::default(), &notes)?.run(&req)?;
//!     println!("{} {}", got.status, got.log);
//!     Ok(())
//! }
//! ```
pub mod builds;
pub mod config;
pub mod error;
pub mod force;
pub mod hash;
pub mod hook;
pub mod image;
pub mod names;
pub mod paths;
pub mod points;
pub mod workspace;
pub use error::{Error, Note, Notes, Result};
pub mod ccache;
pub mod fecache;
pub mod msvc;
pub mod process;
pub mod remote;
pub mod run;
#[cfg(windows)]
pub mod win;
#[cfg(unix)]
pub mod wine;
pub mod pattern;
pub mod unit;
pub mod cli;
pub mod decode;
