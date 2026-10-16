//! `rayshomar-cli`, the native command-line client. Design: `wasm/Design.md` §8, BA-25.

fn main() {
    print!(concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"), "\n"));
}
