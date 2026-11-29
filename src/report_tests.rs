use super::*;
use std::{fs, os::unix::process::ExitStatusExt, process::ExitStatus};

pub fn temp_root() -> (PathBuf, OutputDir) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "kubedump-report-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let root = OutputDir::create(&path).unwrap();
    (path, root)
}

fn status(
    pod: &Outcome,
    pod_manifest: Value,
    kernel: &Outcome,
    kernel_manifest: Value,
    captured: bool,
    cancelled: Option<i32>,
) -> RunStatus {
    let manifests = [Some(pod_manifest), Some(kernel_manifest)];
    let stages = [
        Stage {
            kind: "pod",
            outcome: pod,
            artifact: &manifests[0],
        },
        Stage {
            kind: "kernel",
            outcome: kernel,
            artifact: &manifests[1],
        },
    ];
    result(&stages, || captured, || cancelled)
}

fn exited(code: i32) -> Outcome {
    Some(Ok(ExitStatus::from_raw(code << 8)))
}

#[test]
fn decides_outcome_using_both_workers_and_preserved_memory() {
    let partial = json!({"status":"partial"});
    let pod_complete = json!({"status":"complete"});
    let kernel_complete = json!({"status":"complete_for_policy"});
    for (pod, p, kernel, k, captured, expected) in [
        (
            exited(0),
            pod_complete.clone(),
            exited(0),
            kernel_complete.clone(),
            false,
            RunStatus::Complete,
        ),
        (
            exited(0),
            pod_complete.clone(),
            exited(2),
            partial.clone(),
            false,
            RunStatus::Partial,
        ),
        (
            exited(1),
            Value::Null,
            exited(0),
            kernel_complete,
            false,
            RunStatus::Partial,
        ),
        (
            exited(2),
            partial.clone(),
            exited(2),
            partial.clone(),
            true,
            RunStatus::Partial,
        ),
        (
            exited(2),
            partial,
            exited(1),
            Value::Null,
            false,
            RunStatus::Failed,
        ),
        (
            exited(2),
            pod_complete,
            exited(0),
            Value::Null,
            false,
            RunStatus::Failed,
        ),
    ] {
        assert_eq!(status(&pod, p, &kernel, k, captured, None), expected);
    }
}

#[test]
fn distinguishes_parent_cancellation_and_worker_errors() {
    let pod_manifest = json!({"status":"complete"});
    let pod = exited(0);
    let signal = libc::SIGTERM;
    assert_eq!(
        status(
            &pod,
            pod_manifest.clone(),
            &None,
            Value::Null,
            true,
            Some(signal)
        ),
        RunStatus::Cancelled(signal)
    );
    let launch = Some(Err(WorkerError::Launch(io::Error::other("spawn"))));
    assert_eq!(
        status(&pod, pod_manifest, &launch, Value::Null, true, None),
        RunStatus::Failed
    );
    let signalled = Some(Ok(ExitStatus::from_raw(libc::SIGKILL)));
    let stage = Stage {
        kind: "pod",
        outcome: &signalled,
        artifact: &None,
    };
    assert_eq!(stage.json()["signal"], libc::SIGKILL);
    assert_eq!(stage.json()["status"], "signalled");
    assert_eq!(
        Stage {
            outcome: &exited(3),
            ..stage
        }
        .json()["status"],
        "already_running"
    );
}

#[test]
fn report_publication_preserves_an_existing_result() {
    let (path, root) = temp_root();
    fs::write(path.join("run.json"), b"existing").unwrap();
    assert!(save(&root, &mut json!({}), RunStatus::Complete, || root.sync()).is_err());
    assert_eq!(fs::read(path.join("run.json")).unwrap(), b"existing");
    assert!(!path.join("run.json.partial").exists());
    fs::remove_dir_all(path).unwrap();
}

fn elf_with_load(dir: &Path, name: &str, extended: bool) -> fs::File {
    let mut elf = [0u8; 120];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[16..18].copy_from_slice(&4u16.to_le_bytes());
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    let count = if extended { u16::MAX } else { 1 };
    elf[56..58].copy_from_slice(&count.to_le_bytes());
    elf[64..68].copy_from_slice(&1u32.to_le_bytes());
    elf[72..80].copy_from_slice(&4096u64.to_le_bytes());
    elf[80..88].copy_from_slice(&8192u64.to_le_bytes());
    elf[96..104].copy_from_slice(&4096u64.to_le_bytes());
    elf[104..112].copy_from_slice(&4096u64.to_le_bytes());
    let mut file = fs::File::create(dir.join(name)).unwrap();
    if extended {
        let shoff = 256u64;
        elf[40..48].copy_from_slice(&shoff.to_le_bytes());
        file.write_all(&elf).unwrap();
        let mut section = [0u8; 64];
        section[44..48].copy_from_slice(&1u32.to_le_bytes());
        use std::os::unix::fs::FileExt;
        file.write_all_at(&section, shoff).unwrap();
        file.set_len(8192).unwrap();
    } else {
        file.write_all(&elf).unwrap();
    }
    file
}

#[test]
fn pod_memory_requires_preserved_load_bytes_and_partial_coverage() {
    let (dir, _root) = temp_root();
    let final_core = elf_with_load(&dir, "1_2.core", false);
    assert!(!has_pod_memory(&dir, None));
    final_core.set_len(8192).unwrap();
    assert!(has_pod_memory(&dir, None));
    fs::remove_file(dir.join("1_2.core")).unwrap();

    let partial = elf_with_load(&dir, "1_2.core.partial", true);
    assert!(!has_pod_memory(&dir, None));
    let mut evidence = json!({"processes":[{
        "partial_file":"1_2.core.partial",
        "details":{"coverage":{"captured_runs":[{"start":8192,"end":12288,"file_offset":4096}]}}
    }]});
    assert!(has_pod_memory(&dir, Some(&evidence)));
    use std::os::unix::fs::FileExt;
    partial.write_all_at(&[1], 4096).unwrap();
    assert!(has_pod_memory(&dir, None));
    evidence["processes"][0]["details"]["coverage"]["captured_runs"][0]["file_offset"] = json!(0);
    assert!(!has_pod_memory(&dir, Some(&evidence)));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn kernel_memory_requires_readable_payload_matching_the_ledger() {
    use sha2::{Digest, Sha256};
    let (dir, _root) = temp_root();
    let payload = [0u8; 4096];
    let header = kerneldump::lime_header(0x2000, payload.len() as u64).unwrap();
    let ledger = json!({
        "status":"selected","bytes":payload.len(),"physical_start":0x2000,"file_offset":0,
        "sha256":format!("{:x}", Sha256::digest(payload))
    });
    fs::write(dir.join("ranges.jsonl"), format!("{ledger}\n{{truncated")).unwrap();
    assert!(!has_kernel_memory(&dir, None));
    let mut image = fs::File::create(dir.join("memory.lime.partial")).unwrap();
    image.write_all(&header).unwrap();
    assert!(!has_kernel_memory(&dir, None));
    image
        .set_len((header.len() + payload.len()) as u64)
        .unwrap();
    assert!(has_kernel_memory(&dir, None));
    assert!(!has_kernel_memory(&dir, Some(&json!({"artifact":null}))));
    image.write_all(&[1]).unwrap();
    assert!(!has_kernel_memory(&dir, None));
    let mut short = ledger;
    short["bytes"] = json!(1);
    short["sha256"] = json!(format!("{:x}", Sha256::digest([1u8])));
    let mut data = kerneldump::lime_header(0x2000, 1).unwrap().to_vec();
    data.push(1);
    fs::write(dir.join("memory.lime.partial"), data).unwrap();
    fs::write(dir.join("ranges.jsonl"), format!("{short}\n")).unwrap();
    assert!(!has_kernel_memory(&dir, None));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn durability_failure_rolls_back_only_the_new_report() {
    let (path, root) = temp_root();
    let error = save(&root, &mut json!({}), RunStatus::Complete, || {
        assert!(path.join("run.json").is_file());
        Err(io::Error::other("sync failed"))
    })
    .unwrap_err();
    assert_eq!(error.to_string(), "sync failed");
    assert!(!path.join("run.json").exists());
    assert!(!path.join("run.json.partial").exists());
    fs::remove_dir_all(path).unwrap();
}
