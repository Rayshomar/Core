//! `rayshomar-cli`, the native command-line client. Design: `wasm/Design.md` §8, BA-25.

fn main() {
    println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
}
