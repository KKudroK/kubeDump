use std::path::Path;

pub const BUILD_INFO: &str = include_str!(concat!(env!("OUT_DIR"), "/build_info.json"));

pub fn run(_output: &Path, _extended: bool) -> Result<i32, String> {
    Err("KernelDump collector is not connected".into())
}
