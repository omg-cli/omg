//! CLI command entry points.

mod completion;
#[cfg(unix)]
mod daemon;
mod history;
mod rollback;
mod stats;
mod status;

pub(crate) use completion::available_package_names;
pub use completion::complete;
#[cfg(unix)]
pub use daemon::{daemon, metrics};
pub use history::history;
pub use rollback::rollback;
pub use stats::stats;
#[cfg(all(unix, feature = "fedora"))]
pub(super) use status::print_system_status;
pub use status::status_sync;

#[cfg(all(test, unix))]
mod daemon_start_tests;
#[cfg(test)]
mod tests;
