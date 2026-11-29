// Keep the upstream modules and tests at the crate root.
#[cfg(target_os = "linux")]
include!("collector.rs");

#[cfg(target_os = "linux")]
pub use capture::lime_header;
#[cfg(target_os = "linux")]
pub use source::PAGE;
#[cfg(target_os = "linux")]
pub const RANGE_RECORD_LIMIT: usize = ledger::RECORD_LIMIT;

#[cfg(target_os = "linux")]
pub use safe_output::{OutputDir, publish_file, remove_owned};

#[cfg(not(target_os = "linux"))]
pub fn run(_output: &std::path::Path, _extended: bool) -> Result<i32, String> {
    Err("collection requires Linux".into())
}
