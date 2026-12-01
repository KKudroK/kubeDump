use kerneldump::OutputDir;
use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::{Child, Command, ExitStatus},
    sync::atomic::{AtomicBool, AtomicI32, Ordering},
    thread,
    time::Duration,
};

const MAX_POD_CHILDREN: usize = 4;
const FINALIZING: i32 = -1;
static CANCELLED_BY: AtomicI32 = AtomicI32::new(0);
static DISPLAY_ACTIVE: AtomicBool = AtomicBool::new(false);
static DISPLAY_INTERRUPTED: AtomicBool = AtomicBool::new(false);
pub(crate) const POD_OUTPUT_DIR: &str = ".pod-output";

extern "C" fn cancel(signal: i32) {
    let _ = CANCELLED_BY.compare_exchange(0, signal, Ordering::SeqCst, Ordering::Relaxed);
    if DISPLAY_ACTIVE.load(Ordering::Relaxed) {
        DISPLAY_INTERRUPTED.store(true, Ordering::Relaxed);
    }
}

fn install_signals() -> io::Result<()> {
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = cancel as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        for signal in [libc::SIGINT, libc::SIGTERM] {
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

pub(crate) fn begin_display() {
    DISPLAY_ACTIVE.store(true, Ordering::Relaxed);
}

pub(crate) fn display_interrupted() -> bool {
    DISPLAY_INTERRUPTED.load(Ordering::Relaxed)
}

pub fn cancellation() -> Option<i32> {
    match CANCELLED_BY.load(Ordering::SeqCst) {
        0 | FINALIZING => None,
        signal => Some(signal),
    }
}

/// Claim completion after staging is durable, before publishing the result.
pub fn finalize_cancellation() -> Option<i32> {
    seal_cancellation(&CANCELLED_BY)
}

fn seal_cancellation(value: &AtomicI32) -> Option<i32> {
    match value.compare_exchange(0, FINALIZING, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) | Err(FINALIZING) => None,
        Err(signal) => Some(signal),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Worker {
    Pod,
    Kernel,
}

#[derive(Debug)]
pub enum WorkerError {
    Launch(io::Error),
    Output(io::Error),
    Wait(io::Error),
}

pub type Outcome = Option<Result<ExitStatus, WorkerError>>;

struct Outcomes {
    pub pod: Outcome,
    pub kernel: Outcome,
}

fn collect_in_order(
    cancelled: impl Fn() -> bool,
    mut launch: impl FnMut(Worker) -> Outcome,
) -> Outcomes {
    let mut next = |worker| {
        if cancelled() { None } else { launch(worker) }
    };
    let pod = next(Worker::Pod);
    let kernel = if prevents_launch(&pod) {
        None
    } else {
        next(Worker::Kernel)
    };
    Outcomes { pod, kernel }
}

fn prevents_launch(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Some(Err(WorkerError::Wait(_) | WorkerError::Output(_)))
    )
}

struct ActiveChild {
    index: usize,
    child: Child,
    forwarded: Option<i32>,
}

fn poll(child: &mut Child) -> io::Result<Option<ExitStatus>> {
    loop {
        match child.try_wait() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn run_children(
    count: usize,
    limit: usize,
    mut start: impl FnMut(usize) -> Option<Result<Child, WorkerError>>,
    cancelled: impl Fn() -> Option<i32>,
) -> Vec<Outcome> {
    let mut outcomes = (0..count).map(|_| None).collect::<Vec<_>>();
    let mut active: Vec<ActiveChild> = Vec::new();
    let mut next = 0;
    let mut abort = false;
    let mut stop = false;
    loop {
        active.retain_mut(|worker| {
            let outcome = match poll(&mut worker.child) {
                Ok(None) => return true,
                Ok(Some(status)) => Ok(status),
                Err(error) => {
                    // An unrecoverable wait error leaves this worker's lifetime unknown.
                    // Do not signal its PID or start another collection phase.
                    abort = true;
                    Err(WorkerError::Wait(error))
                }
            };
            outcomes[worker.index] = Some(outcome);
            false
        });
        if let Some(signal) = cancelled().or(abort.then_some(libc::SIGTERM)) {
            stop = true;
            for worker in &mut active {
                if worker.forwarded == Some(signal) {
                    continue;
                }
                worker.forwarded = Some(signal);
                // We still own the waitable child and have not reaped its PID.
                if unsafe { libc::kill(worker.child.id() as i32, signal) } != 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::ESRCH) {
                        crate::console::diagnostic(format_args!(
                            "kubedump: forward cancellation: {error}\n"
                        ));
                    }
                }
            }
        }
        if active.is_empty() && (next == count || stop) {
            return outcomes;
        }

        let mut spawned = false;
        while !stop && active.len() < limit && next < count {
            let index = next;
            next += 1;
            match start(index) {
                Some(Ok(child)) => {
                    active.push(ActiveChild {
                        index,
                        child,
                        forwarded: None,
                    });
                    spawned = true;
                }
                Some(Err(error)) => {
                    outcomes[index] = Some(Err(error));
                    abort = prevents_launch(&outcomes[index]);
                    stop = abort;
                }
                None => stop = true,
            }
            if cancelled().is_some() {
                stop = true;
            }
        }
        if !spawned && !active.is_empty() {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn start_if_active<T>(
    cancelled: impl Fn() -> bool,
    announce: impl FnOnce(),
    start: impl FnOnce() -> T,
) -> Option<T> {
    if cancelled() {
        return None;
    }
    announce();
    if cancelled() { None } else { Some(start()) }
}

fn run_one(mut start: impl FnMut() -> Option<Result<Child, WorkerError>>) -> Outcome {
    run_children(1, 1, |_| start(), cancellation)
        .pop()
        .flatten()
}

pub struct Collection {
    pub root: OutputDir,
    pub pods_dir: Option<OutputDir>,
    pub spool: Option<OutputDir>,
    pub spool_entries: Vec<SpoolEntry>,
    pub pods: Vec<Outcome>,
    pub kernel: Option<Outcome>,
}

impl Collection {
    fn verify_location(&self) -> io::Result<()> {
        self.root.verify_location()?;
        for directory in self.pods_dir.iter().chain(&self.spool) {
            directory.verify_location()?;
        }
        Ok(())
    }
}

pub struct SpoolEntry {
    pub index: usize,
    pub stream: &'static str,
    dev: u64,
    ino: u64,
}

impl SpoolEntry {
    pub fn owns(&self, file: &File) -> bool {
        file.metadata()
            .is_ok_and(|metadata| metadata.dev() == self.dev && metadata.ino() == self.ino)
    }
}

fn spool_file(
    spool: &OutputDir,
    entries: &mut Vec<SpoolEntry>,
    index: usize,
    uid: &str,
    stream: &'static str,
) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(spool.path().join(format!("{uid}.{stream}")))?;
    let metadata = file.metadata()?;
    entries.push(SpoolEntry {
        index,
        stream,
        dev: metadata.dev(),
        ino: metadata.ino(),
    });
    Ok(file)
}

pub fn collect(
    pods: &[String],
    output: &Path,
    kernel: bool,
    extended: bool,
) -> Result<Collection, String> {
    install_signals().map_err(|error| format!("install cancellation handlers: {error}"))?;
    let root = OutputDir::create(output)
        .map_err(|error| format!("create output directory {}: {error}", output.display()))?;
    let legacy = pods.len() == 1 && kernel;
    let mut collection = Collection {
        root,
        pods_dir: None,
        spool: None,
        spool_entries: Vec::new(),
        pods: Vec::new(),
        kernel: None,
    };
    let setup = (|| {
        if !legacy && !pods.is_empty() {
            collection.pods_dir = Some(OutputDir::create(&output.join("pods"))?);
        }
        if pods.len() > 1 {
            collection.spool = Some(OutputDir::create(&output.join(POD_OUTPUT_DIR))?);
        }
        Ok::<(), io::Error>(())
    })();
    if let Err(error) = setup {
        collection.pods = (0..pods.len()).map(|_| None).collect();
        collection.pods[0] = Some(Err(WorkerError::Output(error)));
        collection.kernel = kernel.then_some(None);
        return Ok(collection);
    }
    let total = pods.len() + usize::from(kernel);
    let mut launch = |worker: Worker, index: usize| {
        let label = match worker {
            Worker::Pod if pods.len() > 1 => format!("PodDump {}", pods[index]),
            Worker::Pod => "PodDump".into(),
            Worker::Kernel => "KernelDump".into(),
        };
        let build = start_if_active(
            || cancellation().is_some(),
            || {
                crate::console::diagnostic(format_args!("[{}/{}] {label}\n", index + 1, total));
            },
            || {
                collection.verify_location().map_err(WorkerError::Output)?;
                let mut command = Command::new("/proc/self/exe");
                match worker {
                    Worker::Pod => {
                        let uid = pods[index].as_str();
                        let dir = if legacy {
                            output.join("pod")
                        } else {
                            output.join("pods").join(uid)
                        };
                        command
                            .args(["__pod", "--pod", uid])
                            .arg("--output")
                            .arg(dir);
                        if let Some(spool) = &collection.spool {
                            command
                                .stdout(
                                    spool_file(
                                        spool,
                                        &mut collection.spool_entries,
                                        index,
                                        uid,
                                        "stdout",
                                    )
                                    .map_err(WorkerError::Launch)?,
                                )
                                .stderr(
                                    spool_file(
                                        spool,
                                        &mut collection.spool_entries,
                                        index,
                                        uid,
                                        "stderr",
                                    )
                                    .map_err(WorkerError::Launch)?,
                                );
                        }
                    }
                    Worker::Kernel => {
                        command
                            .args(["__kernel", "--output"])
                            .arg(output.join("kernel"));
                        if extended {
                            command.arg("--extended");
                        }
                    }
                }
                Ok(command)
            },
        )?;
        if cancellation().is_some() {
            return None;
        }
        Some(build.and_then(|mut command| command.spawn().map_err(WorkerError::Launch)))
    };

    if legacy {
        let outcomes = collect_in_order(
            || cancellation().is_some(),
            |worker| {
                let index = usize::from(worker == Worker::Kernel);
                run_one(|| launch(worker, index))
            },
        );
        collection.pods = vec![outcomes.pod];
        collection.kernel = Some(outcomes.kernel);
    } else {
        let outcomes = run_children(
            pods.len(),
            MAX_POD_CHILDREN,
            |index| launch(Worker::Pod, index),
            cancellation,
        );
        collection.kernel = kernel.then(|| {
            if outcomes.iter().any(prevents_launch) {
                None
            } else {
                run_one(|| launch(Worker::Kernel, pods.len()))
            }
        });
        collection.pods = outcomes;
    }
    Ok(collection)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, os::unix::process::ExitStatusExt};

    #[test]
    fn cancellation_and_result_commit_have_a_single_boundary() {
        let pending = AtomicI32::new(libc::SIGINT);
        assert_eq!(seal_cancellation(&pending), Some(libc::SIGINT));
        let open = AtomicI32::new(0);
        assert_eq!(seal_cancellation(&open), None);
        assert_eq!(
            open.compare_exchange(0, libc::SIGTERM, Ordering::SeqCst, Ordering::SeqCst),
            Err(FINALIZING)
        );
    }

    #[test]
    fn kernel_runs_after_pod_error_and_signal() {
        for pod_status in [
            ExitStatus::from_raw(1 << 8),
            ExitStatus::from_raw(libc::SIGKILL),
        ] {
            let mut order = Vec::new();
            let outcomes = collect_in_order(
                || false,
                |worker| {
                    order.push(worker);
                    Some(Ok(match worker {
                        Worker::Pod => pod_status,
                        Worker::Kernel => ExitStatus::from_raw(0),
                    }))
                },
            );
            assert_eq!(order, [Worker::Pod, Worker::Kernel]);
            assert_eq!(outcomes.pod.unwrap().unwrap(), pod_status);
            assert!(outcomes.kernel.unwrap().unwrap().success());
        }
    }

    #[test]
    fn cancellation_during_pod_leaves_kernel_unstarted() {
        let cancelled = Cell::new(false);
        let outcomes = collect_in_order(
            || cancelled.get(),
            |worker| {
                assert_eq!(worker, Worker::Pod);
                cancelled.set(true);
                Some(Ok(ExitStatus::from_raw(2 << 8)))
            },
        );
        assert_eq!(outcomes.pod.unwrap().unwrap().code(), Some(2));
        assert!(outcomes.kernel.is_none());
    }

    #[test]
    fn cancellation_before_launch_leaves_both_unstarted() {
        let outcomes = collect_in_order(|| true, |_| panic!("worker started after cancellation"));
        assert!(outcomes.pod.is_none());
        assert!(outcomes.kernel.is_none());
    }

    #[test]
    fn failed_wait_prevents_overlapping_workers() {
        let outcomes = collect_in_order(
            || false,
            |worker| {
                assert_eq!(worker, Worker::Pod);
                Some(Err(WorkerError::Wait(io::Error::other("wait failed"))))
            },
        );
        assert!(outcomes.kernel.is_none());
    }

    #[test]
    fn cancellation_during_announcement_prevents_spawn() {
        let cancelled = Cell::new(false);
        assert!(
            start_if_active(
                || cancelled.get(),
                || cancelled.set(true),
                || panic!("worker started after cancellation during its announcement"),
            )
            .is_none()
        );
    }
}
