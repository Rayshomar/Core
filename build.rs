//! Rebuild when a migration file is added, so `sqlx::migrate!` embeds the current set.

fn main() {
    println!("cargo:rerun-if-changed=db/migrations");
}
