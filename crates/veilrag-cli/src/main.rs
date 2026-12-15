#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::process::ExitCode;

use veilrag_core as _;
use veilrag_extract as _;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);

    let first = args.next();
    let second = args.next();

    match (first.as_deref().and_then(std::ffi::OsStr::to_str), second) {
        (Some("--version" | "-V"), None) => {
            println!("veilrag {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("Usage: veilrag --version");
            ExitCode::from(2)
        }
    }
}
