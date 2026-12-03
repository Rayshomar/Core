//! The injected clock of the scheduler (`workers::scheduler`) and the no-chain board
//! (`bulletin::DbBoard`).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// The current time, Unix seconds.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The system clock.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    })
}
