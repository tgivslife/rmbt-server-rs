// The files here mirror `src/` and form one test program, set up in Cargo.toml. Files directly
// in `tests/` and folders are listed below, a folder's files in its `mod.rs`; a file left out
// does not run.

// A failed unwrap fails the test, as it should. Times fit into 32 bits until 2106.
#![allow(
    clippy::unwrap_used,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

mod config;
mod end_to_end;
mod events;
mod ip_check;
mod logger;
mod protocol;
mod server;
mod stream;
mod support;
mod tls;
mod version;
