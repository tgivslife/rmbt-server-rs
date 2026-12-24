// The files here mirror `src/` and form one test program, set up in Cargo.toml. Files directly
// in `tests/` and folders are listed below, a folder's files in its `mod.rs`; a file left out
// does not run.

mod config;
mod end_to_end;
mod events;
mod ip_check;
mod protocol;
mod server;
mod stream;
mod support;
mod tls;
mod version;
