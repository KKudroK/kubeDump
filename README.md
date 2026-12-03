# kubeDump
<h1 align="center">
  <img src="assets/kubeDump-Logo.png" width="420" alt="kubeDump">
</h1>

English | [한국어](README.ko.md)

**kubeDump** collects live memory for Kubernetes incident response and forensics. It is designed to substantially reduce collection overhead on live nodes through selective kernel page capture, sparse output, and shared resource limits for Pod workers. Run the `kubedump` executable on a Linux Kubernetes node to capture process memory from selected Pods, selected physical memory from the node, or both.

## Architecture and execution flow

![kubeDump architecture showing the supervisor, PodDump and KernelDump workers, and their output files](assets/Architecture.png)

1. The supervisor validates the collection request and creates a new output directory.
2. The supervisor starts one **PodDump** worker per requested Pod UID, with up to four Pod workers active at a time. Each worker identifies the local processes, captures their thread registers and mapped memory, and writes per-process ELF cores and a manifest.
3. **KernelDump** runs once on the local node when kernel collection is requested. It starts after all Pod workers have exited, or immediately for a kernel-only run. It checks the host, selects physical pages, writes a sparse LiME image, and validates the structure of the image and its range ledger.
4. The supervisor writes `run.json` with the overall result and each worker's status, exit code or signal, and manifest path when available.

## Features

- **Three collection modes.** Collect one or more Pods, the local node's kernel memory, or both with the same executable.
- **Pod forensics.** Preserve process identities, thread context, captured memory ranges, and gaps in ELF cores and the Pod manifest.
- **Kernel forensics.** Preserve selected physical pages and their capture status in a sparse LiME image and a JSON Lines range ledger.
- **Per-target results.** Store each worker's artifacts separately and inspect complete or partial results through `run.json` and the per-target manifests.

## Requirements

- **Host.** An `x86_64` Linux Kubernetes node with 4 KiB pages. Run on the node hosting the requested Pods. Use the full Pod UID for each target.
- **Pod collection.** Host privileges to access the host cgroup hierarchy, attach to the target processes with `ptrace`, and read their memory. The examples use `sudo` on the node.
- **Kernel collection.** Read access to `/proc/kcore`, `/proc/kpageflags`, `/proc/iomem`, `/proc/kallsyms`, `/sys/kernel/notes`, and the running kernel's BTF at `/sys/kernel/btf/vmlinux`. Kernel symbol addresses and System RAM ranges must be visible.
- **Storage.** A new output path under an existing, writable parent, with no symbolic links in the path. Use a filesystem that supports file and directory syncing and atomic renames that fail if the destination exists. Kernel collection checks for free space of at least 1 GiB or 10% of detected System RAM, whichever is greater. Plan for actual usage to vary with the captured data.

## Usage

### 1. Identify the target worker from your cluster management machine

For Pod collection, run this command in a terminal where `kubectl` can access the cluster. Replace the namespace and Pod name with your own values.

```sh
NAMESPACE='example'
POD_NAME='example-pod'
kubectl -n "$NAMESPACE" get pod "$POD_NAME" \
  -o 'custom-columns=UID:.metadata.uid,NODE:.spec.nodeName'
```

Use `UID` in the collection command and `NODE` to identify the worker to connect to. To collect multiple Pods in one run, record each UID and check that all Pods have the same `NODE`. For kernel-only collection, skip the lookup and choose the worker you want to collect from.

### 2. Install on the target worker

Open a host shell on the selected worker using your environment's access method, such as SSH or AWS Systems Manager Session Manager. Place `kubedump-linux-x86_64` and `SHA256SUMS` from the [v0.2.0 release](https://github.com/KKudroK/kubeDump/releases/tag/v0.2.0) in the same directory on that worker. Run the following commands from that directory.

```sh
sha256sum -c SHA256SUMS &&
  install -m 0755 kubedump-linux-x86_64 ./kubedump &&
  ./kubedump --version
```

<details>
<summary>Build from source on a build machine</summary>

Use a terminal on the build machine. If you cloned the repository with Git, check out the v0.2.0 tag from the repository root.

```sh
git switch --detach v0.2.0
```

From the v0.2.0 source root, build with a Rust toolchain managed by `rustup`. Cargo uses the dependencies in `vendor/`.

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release --locked --offline --target x86_64-unknown-linux-musl
```

Copy `target/x86_64-unknown-linux-musl/release/kubedump` to the target worker. Continue in the worker's host shell, in the directory containing the copied `kubedump` executable.

</details>

### 3. Run the collection on the target worker

Use the worker's host shell in the directory containing `./kubedump`. For Pod collection, replace the example UIDs below with the values from step 1 and set them in this shell.

```sh
POD_A='12345678-1234-1234-1234-123456789abc'
POD_B='abcdef12-1234-1234-1234-123456789abc'
```

Run one of the following commands in the same shell. The `--output` path is local to the worker. Choose a new path for each run.

**One Pod and kernel memory**

```sh
sudo ./kubedump --pod "$POD_A" --output /var/tmp/kubedump-combined
```

**Multiple Pods only**

```sh
sudo ./kubedump --pod "$POD_A" --pod "$POD_B" --kernel none --output /var/tmp/kubedump-pods
```

**Kernel memory only**

```sh
sudo ./kubedump --pod none --output /var/tmp/kubedump-kernel
```

To collect multiple Pods and kernel memory together, repeat `--pod` without `--kernel none`. Use `./kubedump --help` for the full CLI reference. Remove `--extended` when updating a command from an earlier release.

### 4. Read the results on the target worker

The terminal on the worker where you ran kubeDump displays the collector output and the overall result. Multi-Pod output is displayed by UID in input order after collection. When the report is saved, open `run.json` on that worker at the path printed on the `Run:` line.

| Path under the output directory | Contents |
| --- | --- |
| `pod/` | ELF cores and manifest when a single Pod and the kernel are requested together |
| `pods/<POD_UID>/` | ELF cores and manifest per Pod for Pod-only or multi-Pod requests |
| `kernel/memory.lime` | Selected physical memory in LiME format |
| `kernel/ranges.jsonl` | Physical memory ranges and their capture status |
| `kernel/manifest.json` | Kernel collection policy, outcome, and artifact metadata |
| `run.json` | Overall status and each requested worker's result |

A single Pod combined with kernel collection produces report schema 1 (`pod_uid`, `pod`, and `kernel`). Other combinations produce schema 2 (`pods` and `kernel`), with `pods` in input order. For kernel-only runs `pods` is empty, and for Pod-only runs `kernel` is `null`. A requested worker cancelled before launch has `executed: false` and `status: "not_run"`. Partial artifacts can have a `.partial` suffix.

| Exit code | Overall status | Meaning |
| --- | --- | --- |
| `0` | `complete` | All requested collections completed and the run report was saved. |
| `2` | `partial` | At least one requested collection is incomplete, and another completed or the tool confirmed saved memory data. |
| `1` | `failed` | No collection completed and saved memory could not be confirmed, or the supervisor or report saving failed. |
| `130` / `143` | `cancelled` | The run received `SIGINT` or `SIGTERM`, respectively. |

## Safeguards

### Pod process memory collector

1. **Duplicate capture prevention.** A per-UID open file description (OFD) lock allows one active capture of a Pod at a time. If another capture holds the lock, the worker waits before attaching. It discovers processes after acquiring the lock so that it uses current PIDs.
2. **Process identity checks.** PodDump checks the process start time and cgroup membership alongside the PID. It rechecks the identity after stopping the threads and around opening the process memory file. If the identity changes, for example after the process exits and its PID is reused, PodDump stops that process capture and records the error.
3. **Buffered capture to shorten thread pauses.** When memory fits in the reserved buffer, PodDump reads it into memory, detaches from the target threads, then writes and syncs the ELF core. Captures that exceed the buffer can stream directly to disk. In that mode, write I/O takes place while the threads are stopped.
4. **Time budget and cleanup.** The path that stops and captures a process has a default five-second time budget. The collector checks for cancellation and deadlines during capture and attempts to detach on error. A blocking kernel I/O call can extend the observed pause beyond the budget.
5. **Shared resource reservations.** Participating PodDump workers reserve a capture slot, snapshot buffer space, and pending-write capacity before stopping threads. Defaults are four concurrent captures, 512 MiB of snapshot buffers, and 1 GiB of pending-write capacity. A large capture can reserve the full write budget, so others wait until it releases that reservation. Core file syncs are serialized.
6. **Avoiding unnecessary reads and writes.** PodDump skips memory reads for eligible unpopulated anonymous pages when `pagemap` identifies them as zero-filled. Verified zero ranges become sparse holes in the ELF core, reducing physical writes. The manifest records read errors and uncaptured ranges separately.

### Kernel memory collector

1. **Physical page selection.** KernelDump uses System RAM ranges and page flags to select data under a kernel-focused policy. The range ledger shows which ranges were captured and why others were omitted.
2. **Bounded discovery of extra pages.** Executable-page discovery and resource discovery, such as socket queues and file cache, each have a five-second time budget. The collector checks deadlines during discovery and selects at most 131,072 additional candidate pages. These budgets apply to discovery stages, whose completion can be delayed by blocking kernel calls.
3. **Bounded buffering and sparse writes.** The LiME payload is processed in 4 MiB chunks through a queue of depth two to limit how much data accumulates between reading and writing. Verified zero ranges are written as sparse holes to reduce physical writes.
4. **Free-space preflight.** Capture starts when the output location has at least 1 GiB or 10% of detected System RAM free, whichever is greater. This check measures free space at startup. Actual disk use depends on selected pages and how they are written.
5. **Structural verification.** KernelDump verifies the saved LiME headers, the range ledger hash, and payload sizes and offsets. The worker returns success when collection completes under its policy and structural verification passes.

### kubeDump supervisor

1. **Collection concurrency.** One invocation runs up to four Pod workers at a time. When both collectors are requested, the kernel worker starts after all Pod workers exit to avoid overlapping the two types of collection within that invocation.
2. **Per-target failure isolation.** Each worker uses a separate child process and output path. An individual Pod capture can fail while other requested collections proceed, and other targets' artifacts remain available. The supervisor records each target's status, exit code or signal, and available manifest path in `run.json`.
3. **Cancellation propagation.** The supervisor forwards `SIGINT` or `SIGTERM` to active workers and stops launching pending ones. When the report is saved, it records requested workers cancelled before launch as `not_run`.
4. **Output path protection.** Each invocation creates a fresh output directory and rejects symbolic-link path components. The supervisor writes and syncs `run.json` through a temporary file before publishing it without replacing existing files. Store dumps with restricted access because they can contain sensitive data.

## Experiment

On Amazon EKS, we measured how memory collection with kubeDump v0.2.0 affects service availability and latency, along with the collector's resource usage.

### Environment

| Item | Specification |
|---|---|
| Cluster | Amazon EKS 1.35.9 in Seoul (`ap-northeast-2`), across three Availability Zones |
| Workers | Six `m6i.2xlarge` instances, two per zone, with 8 vCPUs and 32 GiB of RAM per worker |
| Operating system | Amazon Linux 2023 `x86_64`, Linux `6.12.115-140.210.amzn2023.x86_64` |
| Load generator | Separate `m6i.xlarge` EC2 instance issuing requests through an internal HTTPS ALB |
| Application | AWS Retail Store v1.6.3, with six replicas each of UI, Catalog, Carts, Checkout, and Orders |
| Data layer | Aurora MySQL, Aurora PostgreSQL, DynamoDB, ElastiCache, and Amazon MQ |
| Collection storage | Dedicated encrypted 200 GiB EBS gp3 per worker, XFS, 3,000 IOPS, and 125 MiB/s |

### Design and measurements

The workload included product browsing, cart operations, and checkout Journeys. The steady load issued four Journeys per second, and the peak load issued 16. Each load had 30 rounds. The three conditions in each round used the same worker and request seed. Each Availability Zone hosted 10 rounds per load, and each of the six possible condition orders was used five times per load.

| Condition | Scope | Steady | Peak | Total |
|---|---|---:|---:|---:|
| No collection | Service workload and measurement | 30 | 30 | 60 |
| 1 Pod + kernel | UI Pod and kernel on the target worker | 30 | 30 | 60 |
| 4 Pods + kernel | UI, Catalog, Checkout, and Orders Pods and kernel on the target worker | 30 | 30 | 60 |
| **Total** | | **90** | **90** | **180** |

Each observation window lasted 120 seconds. Collection started 15 seconds into the window and had a 60-second timeout. The deadline was three seconds for each HTTP request and 15 seconds for each Journey.

- **Verified Journey rate.** The share of scheduled Journeys that returned the expected response before the deadline. Checkout Journeys also required the response ID and the order, product, and quantity in Aurora to match.
- **Service latency and timeouts.** We calculated per-trial p95 and p99 from the scheduled start to completion of verified Journeys. We also measured the share of HTTP requests that returned a valid response within 100 ms and counted requests that exceeded the three-second deadline. Direct probes ran once per second against the target UI, Carts on the same worker, and UI on another worker.
- **Collector cost and integrity.** External instrumentation recorded elapsed time, user and system CPU time, max individual-process RSS, and collector cgroup memory peak. We cross-checked `run.json` against the per-stage manifests and verified ELF core and LiME image structure along with the kernel range ledgers.

### Service availability and latency

All 216,000 scheduled Journeys were issued, and 215,452 were verified. Verified Journey rates use scheduled Journeys as the denominator. The rate of valid HTTP responses within 100 ms uses issued HTTP requests as the denominator. Each latency value is the median of the per-trial p95 or p99 across 30 trials per load and condition.

![Verified Journey rates and p99 latency for the three conditions under steady and peak load](assets/benchmark/v0.2.0-service.png)

| Load | Condition | Verified Journeys | Rate | p95 (ms) | p99 (ms) | Valid HTTP within 100 ms | HTTP timeouts |
|---|---|---:|---:|---:|---:|---:|---:|
| Steady | No collection | 14,388 / 14,400 | 99.917% | 178.6 | 194.5 | 99.961% | 0 |
| Steady | 1 Pod + kernel | 14,381 / 14,400 | 99.868% | 180.4 | 274.1 | 99.623% | 13 |
| Steady | 4 Pods + kernel | 14,333 / 14,400 | 99.535% | 181.6 | 262.2 | 99.517% | 60 |
| Peak | No collection | 57,553 / 57,600 | 99.918% | 186.5 | 204.4 | 99.950% | 0 |
| Peak | 1 Pod + kernel | 57,447 / 57,600 | 99.734% | 189.1 | 247.0 | 99.535% | 99 |
| Peak | 4 Pods + kernel | 57,350 / 57,600 | 99.566% | 189.0 | 261.6 | 99.468% | 216 |

For 4 Pods + kernel, the median within-round change in verified Journey rate relative to no collection was −0.417 percentage points under steady load and −0.313 percentage points under peak load. The median paired p99 increase ranged from 44.1 to 86.8 ms across the collection conditions.

All 388 HTTP timeouts came from requests issued during collection. At the 950 ms deadline, direct probes timed out 120 times out of 7,200 for the target UI in 1 Pod + kernel and 168 times out of 7,200 in 4 Pods + kernel. All 7,200 target UI probes in the no-collection condition, 21,600 same-worker Carts probes, and 21,600 other-worker UI probes succeeded.

### Collector resource usage

These measurements cover the 120 trials that ran the collector. Values in the table and chart are medians over 30 trials per load and condition. Total, user, and system CPU medians were calculated separately. The collector cgroup memory peak includes file cache charged to that cgroup.

![Elapsed time, CPU time, max individual-process RSS, and collector cgroup memory peak](assets/benchmark/v0.2.0-collector.png)

| Load | Condition | Elapsed (s) | Total CPU (s) | User CPU (s) | System CPU (s) | Max process RSS (MiB) | Cgroup memory peak (GiB) |
|---|---|---:|---:|---:|---:|---:|---:|
| Steady | 1 Pod + kernel | 17.77 | 6.89 | 5.04 | 1.86 | 68.6 | 0.505 |
| Steady | 4 Pods + kernel | 22.89 | 8.20 | 5.98 | 2.28 | 155.3 | 0.754 |
| Peak | 1 Pod + kernel | 17.65 | 7.29 | 5.49 | 1.91 | 71.0 | 0.509 |
| Peak | 4 Pods + kernel | 23.29 | 8.64 | 6.24 | 2.35 | 156.5 | 0.761 |
