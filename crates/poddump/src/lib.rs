mod identity;

pub use identity::valid_uid;
use std::path::Path;

pub const BUILD_INFO: &str = include_str!(concat!(env!("OUT_DIR"), "/build_info.json"));

pub fn run(_uid: &str, _output: &Path) -> Result<i32, String> {
    Err("PodDump collector is not connected".into())
}
