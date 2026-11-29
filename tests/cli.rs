use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

const UID: &str = "12345678-1234-1234-1234-123456789abc";

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kubedump"))
        .args(args)
        .output()
        .expect("run kubedump")
}

fn expect_error(args: &[&str], expected: &str) {
    assert_error(run(args), args, expected);
}

fn assert_error(output: Output, args: &[&str], expected: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
    assert!(output.stdout.is_empty(), "{args:?}: unexpected stdout");
    assert!(stderr.contains(expected), "{args:?}: {stderr}");
}

#[test]
fn help_and_version_describe_the_public_cli() {
    let help = run(&["--help"]);
    let usage = String::from_utf8(help.stdout).unwrap();
    assert!(help.status.success());
    assert!(usage.contains("kubedump --pod <POD_UID> --output <NEW_DIR> [--extended]"));
    assert!(!usage.contains("__pod"));
    assert!(!usage.contains("__kernel"));

    let version = run(&["--version"]);
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim_end(),
        concat!("kubedump ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn rejects_required_invalid_and_mode_specific_arguments() {
    expect_error(&["--output", "unused"], "--pod is required");
    expect_error(&["--pod", UID], "--output is required");
    expect_error(&["__pod", "--output", "unused"], "--pod is required");
    expect_error(&["__kernel"], "--output is required");
    expect_error(&["--pod", "invalid", "--output", "unused"], "full UUID");
    expect_error(&["--pod", UID, "--output"], "missing value: --output");
    expect_error(&["--pod", UID, "--output", ""], "invalid value: --output");
    expect_error(
        &["--pod", UID, "--output", "--extended"],
        "invalid value: --output",
    );
    expect_error(&["--pod", UID, "--pod", UID], "duplicate option: --pod");
    expect_error(
        &["--output", "one", "--output=two"],
        "duplicate option: --output",
    );
    expect_error(
        &["--extended", "--extended"],
        "duplicate option: --extended",
    );
    expect_error(&["__pod", "--extended"], "unknown option: --extended");
    expect_error(&["__kernel", "--pod", UID], "unknown option: --pod");
    expect_error(&["--extended=yes"], "unknown option: --extended=yes");
}

#[test]
fn validates_output_and_reaches_distinct_entrypoints() {
    let dir = std::env::temp_dir().join(format!("kubedump-cli-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let _guard = RemoveDirectory(dir.clone());
    let existing_file = dir.join("file");
    fs::write(&existing_file, b"keep").unwrap();
    for path in [&dir, &existing_file] {
        expect_error(
            &["--pod", UID, "--output", path.to_str().unwrap()],
            "output path already exists",
        );
    }
    assert_eq!(fs::read(existing_file).unwrap(), b"keep");

    #[cfg(unix)]
    {
        let link = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("absent"), &link).unwrap();
        expect_error(
            &["--pod", UID, "--output", link.to_str().unwrap()],
            "output path already exists",
        );
    }

    let new = dir.join("new");
    let output = new.to_str().unwrap();
    let nested = new.join("run");
    let public_args = [
        "--pod",
        UID,
        "--output",
        nested.to_str().unwrap(),
        "--extended",
    ];
    #[cfg(target_os = "linux")]
    expect_error(&public_args, "create output directory");
    #[cfg(not(target_os = "linux"))]
    expect_error(&public_args, "collection requires Linux");
    let pod_arg = format!("--pod={UID}");
    let output_arg = format!("--output={output}");
    let args = ["__pod", &pod_arg, &output_arg];
    #[cfg(target_os = "linux")]
    {
        let cgroup = dir.join("cgroup");
        let pod_root = cgroup.join("kubepods").join(format!("pod{UID}"));
        fs::create_dir_all(&pod_root).unwrap();
        fs::write(cgroup.join("cgroup.controllers"), b"").unwrap();
        fs::write(pod_root.join("cgroup.procs"), b"").unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_kubedump"))
            .args(args)
            .env("PODDUMP_CGROUP_ROOT", cgroup)
            .env("PODDUMP_RUNTIME_DIR", dir.join("runtime"))
            .output()
            .unwrap();
        assert_error(result, &args, "PodDump: Pod cgroup has no live processes");
    }
    #[cfg(not(target_os = "linux"))]
    expect_error(&args, "PodDump: collection requires Linux");
    let kernel_output = new.join("kernel");
    let kernel_args = [
        "__kernel",
        "--output",
        kernel_output.to_str().unwrap(),
        "--extended",
    ];
    #[cfg(target_os = "linux")]
    expect_error(&kernel_args, "kerneldump: No such file or directory");
    #[cfg(not(target_os = "linux"))]
    expect_error(&kernel_args, "kerneldump: collection requires Linux");
    assert!(!new.exists());
}

struct RemoveDirectory(PathBuf);

impl Drop for RemoveDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
