// Keep the upstream modules and tests at the crate root.
#[cfg(target_os = "linux")]
include!("collector.rs");

#[cfg(target_os = "linux")]
pub use safe_output::OutputDir;

#[cfg(not(target_os = "linux"))]
pub fn run(_output: &std::path::Path, _extended: bool) -> Result<i32, String> {
    Err("collection requires Linux".into())
}
