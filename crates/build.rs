use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn files(root: &Path, path: &Path, into: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(root.join(path)).expect("read build inputs") {
        let entry = entry.expect("read build input entry");
        let child = path.join(entry.file_name());
        if entry.file_type().expect("read build input type").is_dir() {
            files(root, &child, into);
        } else {
            into.push(child);
        }
    }
}

fn read_input(root: &Path, path: &Path) -> Vec<u8> {
    fs::read(root.join(path))
        .unwrap_or_else(|error| panic!("read build input {}: {error}", path.display()))
}

fn track(root: &Path, path: &Path) {
    println!("cargo:rerun-if-changed={}", root.join(path).display());
}

fn main() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let workspace = manifest_dir.parent().unwrap().parent().unwrap();
    let module = manifest_dir.strip_prefix(workspace).unwrap();
    let revision_path = module.join("upstream-revision");
    let revision =
        fs::read_to_string(workspace.join(&revision_path)).expect("read upstream revision");
    let revision = revision.trim();
    assert!(
        revision.len() == 40 && revision.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "expected a full upstream commit hash"
    );

    let mut inputs = vec![
        PathBuf::from("Cargo.toml"),
        PathBuf::from("Cargo.lock"),
        PathBuf::from(".cargo/config.toml"),
        PathBuf::from("crates/build.rs"),
        module.join("Cargo.toml"),
        revision_path,
    ];
    for path in [PathBuf::from("src"), module.join("src")] {
        track(workspace, &path);
        files(workspace, &path, &mut inputs);
    }
    let hashes: BTreeMap<_, _> = inputs
        .iter()
        .map(|path| {
            track(workspace, path);
            let name = path.to_string_lossy().replace('\\', "/");
            let digest = Sha256::digest(read_input(workspace, path));
            (name, format!("{digest:x}"))
        })
        .collect();

    let vendor = Path::new("vendor");
    track(workspace, vendor);
    let mut dependencies = Vec::new();
    files(workspace, vendor, &mut dependencies);
    dependencies.sort();
    let mut dependency_hash = Sha256::new();
    for path in dependencies {
        dependency_hash.update(path.to_string_lossy().replace('\\', "/"));
        dependency_hash.update([0]);
        dependency_hash.update(Sha256::digest(read_input(workspace, &path)));
    }

    let compiler = Command::new(env::var_os("RUSTC").expect("RUSTC"))
        .arg("-Vv")
        .output()
        .expect("read rustc version");
    assert!(compiler.status.success());
    let mut features: Vec<_> = env::vars()
        .filter_map(|(name, _)| {
            name.strip_prefix("CARGO_FEATURE_")
                .map(|feature| feature.to_ascii_lowercase().replace('_', "-"))
        })
        .collect();
    features.sort();
    let info = serde_json::json!({
        "schema": 2,
        "package": env::var("CARGO_PKG_NAME").unwrap(),
        "version": env::var("CARGO_PKG_VERSION").unwrap(),
        "upstream_revision": revision,
        "target": env::var("TARGET").unwrap(),
        "profile": env::var("PROFILE").unwrap(),
        "features": features,
        "compiler": String::from_utf8(compiler.stdout).unwrap().trim(),
        "source_sha256": hashes,
        "vendor_tree_sha256": format!("{:x}", dependency_hash.finalize()),
        "binary_hash_semantics": "runtime_executable_sha256 is read from /proc/self/exe at invocation; final binary hash is never embedded in itself"
    });
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("build_info.json");
    fs::write(output, serde_json::to_vec(&info).unwrap()).expect("write build info");
}
