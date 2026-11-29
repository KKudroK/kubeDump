"""Time baseline and integrated collectors on the same dedicated K3s fixture."""

import argparse
import json
from pathlib import Path
import subprocess
import time

from verify import load, sha256


GNU_TIME = "/usr/bin/time"
FORMAT = "%e %U %S %M"


def timed(name, args):
    with name.with_suffix(".stdout").open("wb") as stdout, name.with_suffix(".stderr").open("wb") as stderr:
        subprocess.run([GNU_TIME, "-f", FORMAT, "-o", name.with_suffix(".time"), *args],
                       stdout=stdout, stderr=stderr, check=True, timeout=120)
    elapsed, user_cpu, sys_cpu, rss = name.with_suffix(".time").read_text().split()
    return {"elapsed_s": float(elapsed), "user_cpu_s": float(user_cpu),
            "system_cpu_s": float(sys_cpu), "max_rss_kib": int(rss)}


def states(directory):
    pod = load(directory / "pod/manifest.json")
    kernel = load(directory / "kernel/manifest.json")
    assert pod["status"] == "complete" and kernel["status"] == "complete_for_policy"
    return {
        "pod_status": pod["status"],
        "pod_captured_bytes": sum(row["details"]["coverage"]["captured_bytes"]
                                  for row in pod["processes"]),
        "kernel_status": kernel["status"],
        "kernel_payload_bytes": kernel["payload_bytes"],
    }


def pair(directory, pod_cmd, kernel_cmd, uid, extended):
    directory.mkdir()
    begin = time.perf_counter()
    pod = timed(directory / "pod", [*pod_cmd, "--pod", uid, "--output", directory / "pod"])
    kernel = timed(directory / "kernel", [*kernel_cmd, "--output", directory / "kernel", *extended])
    total = time.perf_counter() - begin
    return {"pod": pod, "kernel": kernel, "elapsed_s": round(total, 3), **states(directory)}


def main(kubedump, poddump, kerneldump, root):
    root.mkdir(mode=0o700)
    uid = subprocess.check_output(
        ["k3s", "kubectl", "-n", "kubedump-baseline", "get", "pod", "memory-fixture",
         "-o", "jsonpath={.metadata.uid}"], text=True
    )
    results = {}
    for mode in ("default", "extended"):
        directory = root / mode
        directory.mkdir()
        extended = [] if mode == "default" else ["--extended"]
        baseline = pair(directory / "baseline", [poddump], [kerneldump], uid, extended)
        workers = pair(directory / "workers", [kubedump, "__pod"], [kubedump, "__kernel"],
                       uid, extended)
        public = directory / "public"
        whole = timed(public, [kubedump, "--pod", uid, "--output", public, *extended])
        assert load(public / "run.json")["status"] == "complete"
        results[mode] = {"baseline_sequential": baseline, "integrated_workers_sequential": workers,
                         "public_cli": {**whole, **states(public)}}
    return {
        "samples_per_mode": 1,
        "stage_timer": "GNU time %e %U %S %M",
        "sequential_pair_total_timer": "Python time.perf_counter around both GNU time invocations",
        "public_cli_timer": "GNU time on the full public invocation",
        "execution_order_per_mode": ["baseline_sequential", "integrated_workers_sequential",
                                     "public_cli"],
        "limits": ["one sample per mode", "no cache reset", "live kernel payload sizes may vary"],
        "sha256": {"kubedump": sha256(kubedump), "poddump": sha256(poddump),
                   "kerneldump": sha256(kerneldump)},
        "modes": results,
    }


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run measurement with Python assertions enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kubedump", "poddump", "kerneldump", "new_output_root"):
        parser.add_argument(name, type=Path)
    options = parser.parse_args()
    print(json.dumps(main(options.kubedump.resolve(), options.poddump.resolve(),
                          options.kerneldump.resolve(), options.new_output_root.resolve()), indent=2))
