use kerneldump::OutputDir;
use std::{
    io,
    path::Path,
    process::{Child, Command, ExitStatus},
    sync::atomic::{AtomicI32, Ordering},
    thread,
    time::Duration,
};

const FINALIZING: i32 = -1;
static CANCELLED_BY: AtomicI32 = AtomicI32::new(0);

extern "C" fn cancel(signal: i32) {
    let _ = CANCELLED_BY.compare_exchange(0, signal, Ordering::SeqCst, Ordering::Relaxed);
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
    Wait(io::Error),
}

pub type Outcome = Option<Result<ExitStatus, WorkerError>>;

pub struct Outcomes {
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
    let kernel = if matches!(pod, Some(Err(WorkerError::Wait(_)))) {
        None
    } else {
        next(Worker::Kernel)
    };
    Outcomes { pod, kernel }
}

fn wait_for(mut child: Child) -> io::Result<ExitStatus> {
    let mut forwarded = false;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => (),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
        if !forwarded && let Some(signal) = cancellation() {
            forwarded = true;
            // Only signal the child while it is still ours to reap.
            if unsafe { libc::kill(child.id() as i32, signal) } != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    eprintln!("kubedump: forward cancellation: {error}");
                }
            }
        }
        thread::sleep(Duration::from_millis(10));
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

pub fn collect(uid: &str, output: &Path, extended: bool) -> Result<(OutputDir, Outcomes), String> {
    install_signals().map_err(|error| format!("install cancellation handlers: {error}"))?;
    let root = OutputDir::create(output)
        .map_err(|error| format!("create output directory {}: {error}", output.display()))?;
    let outcomes = collect_in_order(
        || cancellation().is_some(),
        |worker| {
            if let Err(error) = root.verify_location() {
                return Some(Err(WorkerError::Launch(error)));
            }
            let mut command = Command::new("/proc/self/exe");
            let label = match worker {
                Worker::Pod => {
                    command.args(["__pod", "--pod", uid]);
                    command.arg("--output").arg(output.join("pod"));
                    "[1/2] PodDump"
                }
                Worker::Kernel => {
                    command
                        .arg("__kernel")
                        .arg("--output")
                        .arg(output.join("kernel"));
                    if extended {
                        command.arg("--extended");
                    }
                    "[2/2] KernelDump"
                }
            };
            start_if_active(
                || cancellation().is_some(),
                || eprintln!("{label}"),
                || {
                    command
                        .spawn()
                        .map_err(WorkerError::Launch)
                        .and_then(|child| wait_for(child).map_err(WorkerError::Wait))
                },
            )
        },
    );
    Ok((root, outcomes))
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
