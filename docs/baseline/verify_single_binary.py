"""Verify the release on the dedicated K3s node with the baseline fixture running."""

import argparse
import errno
import json
import os
from pathlib import Path
import platform
import pty
import random
import shutil
import signal
import struct
import subprocess
import time

from verify import load, sha256, verify_kernel, verify_pod


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def fixture():
    k = ("k3s", "kubectl", "-n", "kubedump-baseline")
    pod = json.loads(output(*k, "get", "pod", "memory-fixture", "-o", "json"))
    _, cid = pod["status"]["containerStatuses"][0]["containerID"].split("://", 1)
    pid = json.loads(output("k3s", "crictl", "inspect", cid))["info"]["pid"]
    return json.loads(output(*k, "logs", "memory-fixture")), {
        "uid": pod["metadata"]["uid"],
        "container_id": cid,
        "pid": pid,
    }


def children(parent):
    try:
        pids = Path(f"/proc/{parent}/task/{parent}/children").read_text().split()
    except FileNotFoundError:
        return {}
    workers = {}
    for pid in pids:
        try:
            args = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        except FileNotFoundError:
            continue
        if len(args) > 1 and args[1] in (b"__pod", b"__kernel"):
            workers[args[1].decode()] = int(pid)
    return workers


def drain_pty(master, log):
    while True:
        try:
            chunk = os.read(master, 65536)
        except BlockingIOError:
            return
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            return
        if not chunk:
            return
        log.write(chunk)


def run(binary, root, name, uid, *, extended=False, terminal=False, interrupt=None, checkpoint=None):
    directory = root / name
    args = [binary, "--pod", uid, "--output", directory]
    if extended:
        args.append("--extended")
    stdout_path = directory.with_suffix(".stdout")
    stderr_path = directory.with_suffix(".stderr")
    observed = {}
    with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
        master, slave = pty.openpty() if terminal else (-1, -1)
        if terminal:
            os.set_blocking(master, False)
        process = subprocess.Popen(args, stdout=stdout, stderr=slave if terminal else stderr)
        if terminal:
            os.close(slave)
        try:
            deadline = time.monotonic() + 120
            interrupted = False
            while process.poll() is None:
                if terminal:
                    drain_pty(master, stderr)
                current = children(process.pid)
                assert len(current) < 2, f"overlapping collection workers: {current}"
                for stage, pid in current.items():
                    assert observed.setdefault(stage, pid) == pid
                if not interrupted and interrupt:
                    stage, send_to_parent, sig = interrupt
                    if stage in current and (checkpoint is None or (directory / checkpoint).exists()):
                        os.kill(process.pid if send_to_parent else current[stage], sig)
                        interrupted = True
                assert time.monotonic() < deadline, f"{name} did not finish"
                time.sleep(0.003)
            if terminal:
                drain_pty(master, stderr)
            assert not interrupt or interrupted, f"{name} missed the signal checkpoint"
        finally:
            if terminal:
                os.close(master)
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=45)
    stdout = stdout_path.read_text()
    stderr = stderr_path.read_text()
    report = load(directory / "run.json")
    assert stdout.splitlines()[-2:] == [
        f"kubeDump Result: {report['status'].upper()}", f"Run: {directory}/run.json"
    ]
    assert set(report) == {"schema", "pod_uid", "extended", "status", "cancel_signal", "pod", "kernel"}
    assert report["schema"] == 1 and report["pod_uid"] == uid and report["extended"] is extended
    assert stderr.count("[1/2] PodDump") == 1
    if report["kernel"]["executed"]:
        assert stderr.count("[2/2] KernelDump") == 1
        assert stderr.index("[1/2]") < stderr.index("[2/2]")
    return directory, report, process.returncode, stdout, stderr, tuple(observed)


def verify_success(results, binary, fixture_data, identity, extended, terminal):
    directory, report, code, stdout, stderr, observed = results
    mode = "extended" if extended else "default"
    assert code == 0 and report["status"] == "complete"
    assert report["cancel_signal"] is None
    assert observed == ("__pod", "__kernel"), observed
    pod = load(directory / "pod/manifest.json")
    kernel = load(directory / "kernel/manifest.json")
    # These clocks are measured on the same node with CLOCK_MONOTONIC.
    assert pod["end_ns"] < kernel["start_ns"]
    for stage, expected in (("pod", "complete"), ("kernel", "complete_for_policy")):
        assert report[stage] == {
            "status": expected, "exit_code": 0, "signal": None, "executed": True,
            "manifest": f"{stage}/manifest.json", "error": None,
        }
    lines = stdout.splitlines()
    assert any(line == f"Pod: {identity['uid']}" for line in lines)
    assert any("Container: " in line for line in lines)
    assert any(f"PID {identity['pid']} " in line and "[OK]" in line for line in lines)
    assert any(line.startswith("Result: COMPLETE") for line in lines)
    verdict = json.loads(lines[-3])
    assert verdict["status"] == "complete_for_policy" and verdict["verified"] is True
    assert Path(verdict["manifest"]) == directory / "kernel/manifest.json"
    assert ("PFN scan:" in stderr) is terminal
    assert ("Acquisition synced:" in stderr) is terminal

    pod_result = verify_pod(directory / "pod", fixture_data, identity, binary,
                            random.Random(43102).randbytes(4096))
    kernel_result = verify_kernel(directory / "kernel", mode, binary, identity["pid"],
                                  random.Random(43103).randbytes(4096))
    assert (kernel_result["linked_tmpfs_matches"] > 0) is extended
    return {"exit": code, "status": report["status"], "stderr_is_tty": terminal,
            "observed_worker_order": observed, "pod": pod_result, "kernel": kernel_result}


def check_static_elf(binary):
    elf = binary.read_bytes()
    assert elf[:7] == b"\x7fELF\x02\x01\x01"
    assert struct.unpack_from("<H", elf, 18) == (62,)
    offset, entry_size, count = struct.unpack_from("<Q14xHH", elf, 32)
    assert entry_size == 56 and count > 0
    for i in range(count):
        kind, _, position, _, _, size, _, _ = struct.unpack_from(
            "<IIQQQQQQ", elf, offset + i * entry_size
        )
        assert kind != 3, "unexpected PT_INTERP"
        if kind == 2:
            assert all(tag != 1 for tag, _ in struct.iter_unpack("<qQ", elf[position:position + size])), (
                "unexpected DT_NEEDED"
            )


def main(binary, root):
    assert not any(shutil.which(tool) for tool in ("poddump", "kerneldump"))
    assert not any((binary.parent / name).exists() for name in ("poddump", "kerneldump"))
    check_static_elf(binary)
    root.mkdir(mode=0o700)
    fixture_data, identity = fixture()
    uid = identity["uid"]
    modes = {
        mode: verify_success(
            run(binary, root, mode, uid, extended=extended, terminal=terminal),
            binary, fixture_data, identity, extended, terminal
        )
        for mode, extended, terminal in (("default", False, False), ("extended", True, True))
    }

    _, partial, exit_code, stdout, stderr, _ = run(
        binary, root, "missing-pod", "00000000-0000-0000-0000-000000000000"
    )
    assert exit_code == 2 and partial["status"] == "partial"
    assert "PodDump: Pod UID cgroup matches: 0" in stderr and "PodDump: " not in stdout
    assert partial["pod"]["exit_code"] == 1
    assert partial["kernel"]["status"] == "complete_for_policy"

    directory, interrupted, exit_code, _, _, _ = run(
        binary, root, "signalled-kernel", uid, interrupt=("__kernel", False, signal.SIGKILL)
    )
    assert exit_code == 2 and interrupted["status"] == "partial"
    assert interrupted["pod"]["status"] == "complete" and interrupted["kernel"]["signal"] == signal.SIGKILL
    verify_pod(directory / "pod", fixture_data, identity, binary, random.Random(43102).randbytes(4096))

    _, signalled_pod, exit_code, _, _, _ = run(
        binary, root, "signalled-pod", uid, interrupt=("__pod", False, signal.SIGKILL)
    )
    assert exit_code == 2 and signalled_pod["status"] == "partial"
    assert signalled_pod["pod"]["signal"] == signal.SIGKILL
    assert signalled_pod["kernel"]["status"] == "complete_for_policy"

    _, partial_pod, exit_code, stdout, stderr, _ = run(
        binary, root, "partial-pod", uid, interrupt=("__pod", False, signal.SIGTERM),
        checkpoint="pod/manifest_reserve"
    )
    assert exit_code == 2 and partial_pod["status"] == "partial"
    assert partial_pod["pod"]["status"] == "partial" and partial_pod["pod"]["exit_code"] == 2
    warning = "Warning: Collection was cancelled."
    assert warning in stdout and warning not in stderr
    assert partial_pod["kernel"]["status"] == "complete_for_policy"

    _, cancelled, exit_code, _, stderr, _ = run(
        binary, root, "cancelled-pod", uid, interrupt=("__pod", True, signal.SIGINT)
    )
    assert exit_code == 130 and cancelled["status"] == "cancelled"
    assert cancelled["cancel_signal"] == signal.SIGINT and not cancelled["kernel"]["executed"]
    assert "[2/2]" not in stderr

    directory, cancelled_after_pod, exit_code, _, _, _ = run(
        binary, root, "cancelled-kernel", uid, interrupt=("__kernel", True, signal.SIGTERM)
    )
    assert exit_code == 143 and cancelled_after_pod["status"] == "cancelled"
    assert cancelled_after_pod["cancel_signal"] == signal.SIGTERM
    assert cancelled_after_pod["pod"]["status"] == "complete"
    verify_pod(directory / "pod", fixture_data, identity, binary, random.Random(43102).randbytes(4096))

    return {
        "environment": {"arch": platform.machine(), "kernel": platform.release(),
                        "k3s": output("k3s", "--version").splitlines()[0],
                        "storage": output("findmnt", "-no", "FSTYPE", "--target", root)},
        "executable": {"target": "x86_64-unknown-linux-musl", "sha256": sha256(binary),
                       "bytes": binary.stat().st_size, "has_interpreter": False,
                       "has_needed_libraries": False, "standalone_collectors_in_path": False},
        "modes": modes,
        "regressions": {
            "missing_pod": {"exit": 2, "report": partial},
            "signalled_kernel": {"exit": 2, "report": interrupted},
            "signalled_pod": {"exit": 2, "report": signalled_pod},
            "partial_pod": {"exit": 2, "report": partial_pod},
            "cancelled_pod": {"exit": 130, "report": cancelled},
            "cancelled_kernel": {"exit": 143, "report": cancelled_after_pod},
        },
    }


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run verification with Python assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("new_output_root", type=Path)
    options = parser.parse_args()
    print(json.dumps(main(options.binary.resolve(), options.new_output_root.resolve()), indent=2))
