use crate::{
    CollectionRequest,
    console::{Console, diagnostic},
    evidence::{has_kernel_memory, has_pod_memory, open_file},
    supervisor::{self, Outcome, WorkerError},
};
use kerneldump::{OutputDir, publish_file, remove_owned};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{self, BufReader, Seek, Write},
    os::unix::{fs::OpenOptionsExt, process::ExitStatusExt},
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunStatus {
    Complete,
    Partial,
    Failed,
    Cancelled(i32),
}

impl RunStatus {
    fn name(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Cancelled(_) => "cancelled",
        }
    }

    fn code(self) -> i32 {
        match self {
            Self::Complete => 0,
            Self::Partial => 2,
            Self::Failed => 1,
            Self::Cancelled(signal) => 128 + signal,
        }
    }
}

struct Stage<'a> {
    kind: &'static str,
    outcome: &'a Outcome,
    artifact: &'a Option<Value>,
}

impl Stage<'_> {
    fn original_status(&self) -> Option<&str> {
        self.artifact.as_ref()?.get("status")?.as_str()
    }

    fn complete(&self) -> bool {
        matches!(
            (self.kind, self.original_status()),
            ("pod", Some("complete")) | ("kernel", Some("complete_for_policy"))
        ) && matches!(self.outcome, Some(Ok(status)) if status.success())
    }

    fn json(&self) -> Value {
        let (executed, fallback, exit_code, signal, error) = match self.outcome {
            None => (false, "not_run", None, None, None),
            Some(Err(WorkerError::Launch(error) | WorkerError::Output(error))) => (
                false,
                "failed",
                None,
                None,
                Some(format!("launch: {error}")),
            ),
            Some(Err(WorkerError::Wait(error))) => {
                (true, "failed", None, None, Some(format!("wait: {error}")))
            }
            Some(Ok(status)) => (
                true,
                match (status.code(), status.signal()) {
                    (_, Some(_)) => "signalled",
                    (Some(2), _) => "partial",
                    (Some(3), _) if self.kind == "pod" => "already_running",
                    (Some(0), _) => "unknown",
                    _ => "failed",
                },
                status.code(),
                status.signal(),
                None,
            ),
        };
        if let Some(error) = &error {
            diagnostic(format_args!("kubedump: {}: {error}\n", self.kind));
        }
        json!({
            "executed": executed,
            "status": self.original_status().unwrap_or(fallback),
            "exit_code": exit_code,
            "signal": signal,
            "manifest": self.artifact.as_ref().map(|_| format!("{}/manifest.json", self.kind)),
            "error": error,
        })
    }
}

fn worker_dir(root: &Path, kind: &str) -> Option<PathBuf> {
    let path = root.join(kind);
    fs::symlink_metadata(&path).ok()?.is_dir().then_some(path)
}

fn manifest(dir: Option<&Path>) -> Option<Value> {
    let file = open_file(&dir?.join("manifest.json")).ok()?;
    // Preserve the path even when the published file cannot be decoded.
    Some(serde_json::from_reader(BufReader::new(file)).unwrap_or(Value::Null))
}

fn result(
    stages: &[Stage],
    has_memory: impl FnOnce() -> bool,
    cancellation: impl Fn() -> Option<i32>,
) -> RunStatus {
    if let Some(signal) = cancellation() {
        return RunStatus::Cancelled(signal);
    }
    let status = if stages
        .iter()
        .any(|stage| matches!(stage.outcome, Some(Err(_))))
    {
        RunStatus::Failed
    } else {
        let complete = stages.iter().filter(|stage| stage.complete()).count();
        if complete == stages.len() && complete > 0 {
            RunStatus::Complete
        } else if complete > 0 || has_memory() {
            RunStatus::Partial
        } else {
            RunStatus::Failed
        }
    };
    cancellation().map_or(status, RunStatus::Cancelled)
}

fn save(
    root: &OutputDir,
    report: &mut Value,
    mut status: RunStatus,
    sync: impl FnOnce() -> io::Result<()>,
) -> io::Result<RunStatus> {
    root.verify_location()?;
    let directory = root.path();
    let staging = directory.join("run.json.partial");
    let destination = directory.join("run.json");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)?;
    let saved = (|| {
        loop {
            report["status"] = json!(status.name());
            report["cancel_signal"] = match status {
                RunStatus::Cancelled(signal) => json!(signal),
                _ => Value::Null,
            };
            serde_json::to_writer_pretty(&mut file, report)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            if let Some(signal) = supervisor::finalize_cancellation()
                && status != RunStatus::Cancelled(signal)
            {
                status = RunStatus::Cancelled(signal);
                file.set_len(0)?;
                file.rewind()?;
                continue;
            }
            break;
        }
        publish_file(&staging, &destination, &file)?;
        if let Err(error) = sync() {
            if remove_owned(&destination, &file).is_ok() {
                let _ = root.sync();
            }
            return Err(error);
        }
        Ok(status)
    })();
    if saved.is_err() {
        let _ = remove_owned(&staging, &file);
    }
    saved
}

fn manifest_status(dir: Option<&Path>) -> Option<Value> {
    // Keep only the status and the presence of the manifest in the report.
    manifest(dir).map(|value| json!({ "status": value.get("status").and_then(Value::as_str) }))
}

fn executed(outcome: &Outcome) -> bool {
    matches!(outcome, Some(Ok(_) | Err(WorkerError::Wait(_))))
}

fn make_report(
    request: &CollectionRequest,
    collection: &supervisor::Collection,
) -> (Value, RunStatus) {
    let directory = collection.root.path();
    let legacy = request.pods.len() == 1 && request.kernel;
    let pod_dirs = request
        .pods
        .iter()
        .zip(&collection.pods)
        .map(|(uid, outcome)| {
            if !executed(outcome) {
                return None;
            }
            if legacy {
                worker_dir(&directory, "pod")
            } else {
                collection
                    .pods_dir
                    .as_ref()
                    .and_then(|root| worker_dir(&root.path(), uid))
            }
        })
        .collect::<Vec<_>>();
    let pod_manifests = pod_dirs
        .iter()
        .map(|dir| manifest_status(dir.as_deref()))
        .collect::<Vec<_>>();
    let kernel_dir = collection
        .kernel
        .as_ref()
        .filter(|outcome| executed(outcome))
        .and_then(|_| worker_dir(&directory, "kernel"));
    let kernel_manifest = manifest_status(kernel_dir.as_deref());
    let mut stages = collection
        .pods
        .iter()
        .zip(&pod_manifests)
        .map(|(outcome, artifact)| Stage {
            kind: "pod",
            outcome,
            artifact,
        })
        .collect::<Vec<_>>();
    if let Some(outcome) = &collection.kernel {
        stages.push(Stage {
            kind: "kernel",
            outcome,
            artifact: &kernel_manifest,
        });
    }
    let status = result(
        &stages,
        || {
            // Read the full evidence only when no requested stage completed.
            pod_dirs
                .iter()
                .flatten()
                .any(|dir| has_pod_memory(dir, manifest(Some(dir)).as_ref()))
                || kernel_dir
                    .as_deref()
                    .is_some_and(|dir| has_kernel_memory(dir, manifest(Some(dir)).as_ref()))
        },
        supervisor::cancellation,
    );
    let mut rows = stages.iter().map(Stage::json).collect::<Vec<_>>();
    let kernel = if request.kernel {
        rows.pop().unwrap()
    } else {
        Value::Null
    };
    let report = if legacy {
        json!({
            "schema": 1,
            "pod_uid": request.pods[0],
            "extended": request.extended,
            "pod": rows.pop().unwrap(),
            "kernel": kernel,
        })
    } else {
        for (row, uid) in rows.iter_mut().zip(&request.pods) {
            row["pod_uid"] = json!(uid);
            if !row["manifest"].is_null() {
                row["manifest"] = json!(format!("pods/{uid}/manifest.json"));
            }
        }
        json!({
            "schema": 2,
            "pods": rows,
            "extended": request.extended,
            "kernel": kernel,
        })
    };
    (report, status)
}

fn replay_pod_output(
    spool: &OutputDir,
    entries: &[supervisor::SpoolEntry],
    request: &CollectionRequest,
) {
    let dir = spool.path();
    for (stream, fd) in [
        ("stdout", libc::STDOUT_FILENO),
        ("stderr", libc::STDERR_FILENO),
    ] {
        let mut console = Console::new(fd, true).ok();
        for entry in entries.iter().filter(|entry| entry.stream == stream) {
            let uid = &request.pods[entry.index];
            let path = dir.join(format!("{uid}.{stream}"));
            let Ok(mut file) = open_file(&path) else {
                continue;
            };
            if !entry.owns(&file) {
                continue;
            }
            if let Some(destination) = &mut console
                && file.metadata().is_ok_and(|metadata| metadata.len() > 0)
                && writeln!(destination, "PodDump {uid}")
                    .and_then(|()| io::copy(&mut file, destination).map(|_| ()))
                    .is_err()
            {
                console = None;
            }
            if let Err(error) = remove_owned(&path, &file) {
                diagnostic(format_args!("kubedump: remove Pod output spool: {error}\n"));
            }
        }
    }
    let path = request.output.join(supervisor::POD_OUTPUT_DIR);
    if let Err(error) = spool.verify_location().and_then(|()| fs::remove_dir(path)) {
        diagnostic(format_args!(
            "kubedump: remove Pod output directory: {error}\n"
        ));
    }
}

pub fn run(request: &CollectionRequest) -> Result<i32, String> {
    let collection = supervisor::collect(
        &request.pods,
        &request.output,
        request.kernel,
        request.extended,
    )?;
    let (mut report, status) = make_report(request, &collection);
    let root = &collection.root;
    let saved = save(root, &mut report, status, || {
        if let Some(pods_dir) = &collection.pods_dir {
            pods_dir.sync()?;
        }
        root.sync()
    });
    // A failed save can precede the usual cancellation boundary. Seal it
    // before any replay so signals during display can stop output.
    supervisor::finalize_cancellation();
    supervisor::begin_display();
    if let Some(spool) = &collection.spool {
        replay_pod_output(spool, &collection.spool_entries, request);
    }
    let path = request.output.join("run.json");
    let status = match &saved {
        Ok(status) => *status,
        Err(error) => {
            diagnostic(format_args!("kubedump: save {}: {error}\n", path.display()));
            RunStatus::Failed
        }
    };
    if let Ok(mut output) = Console::new(libc::STDOUT_FILENO, true) {
        let _ = writeln!(
            output,
            "kubeDump Result: {}",
            status.name().to_ascii_uppercase()
        );
        if saved.is_ok() {
            let _ = writeln!(output, "Run: {}", path.display());
        }
    }
    Ok(status.code())
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
