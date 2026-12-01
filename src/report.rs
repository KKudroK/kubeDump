use crate::{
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
            eprintln!("kubedump: {}: {error}", self.kind);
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
    stages: &[Stage; 2],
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
        match (stages[0].complete(), stages[1].complete()) {
            (true, true) => RunStatus::Complete,
            (true, false) | (false, true) => RunStatus::Partial,
            (false, false) if has_memory() => RunStatus::Partial,
            (false, false) => RunStatus::Failed,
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

pub fn run(uid: &String, output: &Path, extended: bool) -> Result<i32, String> {
    let collection = supervisor::collect(std::slice::from_ref(uid), output, true, extended)?;
    let root = collection.root;
    let kernel_outcome = collection.kernel.unwrap();
    let directory = root.path();
    let pod_dir = worker_dir(&directory, "pod");
    let kernel_dir = worker_dir(&directory, "kernel");
    let pod = manifest(pod_dir.as_deref());
    let kernel = manifest(kernel_dir.as_deref());
    let stages = [
        Stage {
            kind: "pod",
            outcome: &collection.pods[0],
            artifact: &pod,
        },
        Stage {
            kind: "kernel",
            outcome: &kernel_outcome,
            artifact: &kernel,
        },
    ];
    let status = result(
        &stages,
        || {
            pod_dir
                .as_deref()
                .is_some_and(|dir| has_pod_memory(dir, pod.as_ref()))
                || kernel_dir
                    .as_deref()
                    .is_some_and(|dir| has_kernel_memory(dir, kernel.as_ref()))
        },
        supervisor::cancellation,
    );
    let mut report = json!({
        "schema": 1,
        "pod_uid": uid,
        "extended": extended,
        "pod": stages[0].json(),
        "kernel": stages[1].json(),
    });
    match save(&root, &mut report, status, || root.sync()) {
        Ok(status) => {
            println!("kubeDump Result: {}", status.name().to_ascii_uppercase());
            println!("Run: {}", output.join("run.json").display());
            Ok(status.code())
        }
        Err(error) => {
            println!("kubeDump Result: FAILED");
            Err(format!(
                "save {}: {error}",
                output.join("run.json").display()
            ))
        }
    }
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
