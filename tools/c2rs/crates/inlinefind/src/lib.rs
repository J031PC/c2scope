//! tools/inlinefind.py (docs/c2/inlinefind.md): which small known functions are inlined in a function of an original
//! binary. `expr` the expressions of tools/judge.py, `slim` an analysed function, `flow` machine code to values, `index`
//! the functions of an image and their constants, `search` the matching, `listing` a /FAsc listing as a draft, `out` the
//! JSON lines, `text`, `leads` and `expanded` what is printed and written.
pub mod candidates;
pub mod cli;
pub mod code;
pub mod dump;
pub mod expanded;
pub mod expr;
pub mod flow;
pub mod image;
pub mod index;
pub mod leads;
pub mod library;
pub mod listing;
pub mod out;
pub mod pattern;
pub mod report;
pub mod search;
pub mod slim;
pub mod sym;
pub mod text;
