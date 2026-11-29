#![recursion_limit = "256"]

mod uid;
pub use uid::valid_uid;

// Keep the upstream modules and their tests at the crate root.
#[cfg(target_os = "linux")]
include!("collector.rs");

#[cfg(not(target_os = "linux"))]
pub fn run(_uid: &str, _output: &std::path::Path) -> Result<i32, String> {
    Err("collection requires Linux".into())
}
