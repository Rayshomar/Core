//! `rayshomar-cli`, the native command-line client. See `cli/Design.md` and BA-25.

fn main() {
    println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
}
