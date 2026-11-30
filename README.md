# kubeDump

English | [한국어](README.ko.md)

**kubeDump** is a memory acquisition tool for Kubernetes forensics. One `kubedump` executable collects process memory from a selected Pod and kernel memory from the node that hosts it.

## Features

- **Pod memory:** Finds processes by Pod UID and writes an ELF core for each captured process. The Pod manifest records process identities, captured ranges, and gaps.
- **Kernel memory:** Selects pages across the node using a kernel-focused policy. It writes a sparse LiME image and a range ledger. `--extended` adds resident pages from discovered linked tmpfs files.
- **Separate collection results:** Runs PodDump first, then KernelDump in a separate child process. KernelDump can proceed after a Pod collection failure. Each stage writes its own artifacts, and `run.json` records the overall outcome and both stage results.

## Requirements

- An `x86_64` Linux Kubernetes node with 4 KiB memory pages. The target Pod must be running on that node.
- Host privileges to attach to the Pod's processes and read their memory, plus access to the host cgroup hierarchy. The examples use `sudo` on the node.
- Access to `/proc/kcore`, `/proc/kpageflags`, `/proc/iomem`, `/proc/kallsyms`, `/sys/kernel/notes`, and the running kernel's BTF data at `/sys/kernel/btf/vmlinux`. The kernel stage requires visible kernel symbol addresses and System RAM ranges.
- An existing, writable parent directory. Use a new output path with no symbolic-link components. The filesystem must support file and directory syncing and atomic renames without replacement. At the start of the kernel stage, kubeDump checks for free space of at least the greater of 1 GiB and 10% of detected System RAM. Actual disk use depends on the captured data.

## Running kubeDump

### Build the executable

Build from the repository root with a Rust toolchain managed by `rustup`. Cargo uses the dependencies included in `vendor/`.

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release --locked --offline --target x86_64-unknown-linux-musl
```

Copy `target/x86_64-unknown-linux-musl/release/kubedump` to the collection node.

### Collect from a Pod and its node

1. From a machine with Kubernetes access, look up the Pod UID and node name.

2. Run the following from the directory containing `kubedump`.

   ```sh
   POD_UID='12345678-1234-1234-1234-123456789abc'
   sudo ./kubedump --pod "$POD_UID" --output /var/tmp/kubedump-run
   ```

   To use extended kernel collection, pass `--extended` and specify a new output directory.

   ```sh
   sudo ./kubedump --pod "$POD_UID" --output /var/tmp/kubedump-extended --extended
   ```

Run `./kubedump --help` to see the available options.

### Inspect the results

The terminal shows the Pod process tree, the kernel validation summary, and the overall result. `Run:` gives the path to `run.json` once it has been saved.

| Path under the output directory | Contents |
| --- | --- |
| `pod/*.core` | Per-process ELF core files |
| `pod/manifest.json` | Pod capture status and coverage per process |
| `kernel/memory.lime` | Selected node memory in LiME format |
| `kernel/ranges.jsonl` | Physical ranges and their capture status |
| `kernel/manifest.json` | Kernel collection policy, status, and artifact metadata |
| `run.json` | Overall status, each stage's exit code or signal, and manifest paths when available |

Retained partial artifacts may have a `.partial` suffix. Each stage captures the live system at a different point in time.

| Exit code | Overall status | Meaning |
| --- | --- | --- |
| `0` | `complete` | Both stages completed and the run report was saved. |
| `2` | `partial` | Exactly one stage completed, or recorded memory was confirmed despite both stages being incomplete. |
| `1` | `failed` | Neither stage completed and recorded memory could not be confirmed, or a supervisor or report-saving error occurred. |
| `130` / `143` | `cancelled` | The run was interrupted by `SIGINT` / `SIGTERM`, respectively. |

## Live Maple Tree VMA Traversal Hardening

Live kernel virtual memory area (VMA) discovery during `kubedump` no longer degrades into false-positive `partial` failures (`Maple pivot bounds`, exit code `2`) under concurrent memory mapping churn.

Under concurrent VMA churn on Linux `6.12.118`, pre-PR #8 (`0c75b2a`) failed with `partial` (`rc = 2`) in `16.7%` (`5/30`, including `3/30` `Maple pivot bounds`; `2/15` / `13.3%` in a 15-run stress set), and `c2b271c` (traversal buffer reuse) failed in `16.7%` (`5/30`, including `4/30` `Maple pivot bounds`; `4/15` / `26.7%` in the 15-run stress set). Replacing scattered 8-byte reads with stack-buffered scalar reads, double 256-byte node snapshots validated after reading, ancestor-chain mutation confirmation, pointer-tag fixes, and `live_drift` classification eliminated all Maple Tree errors: `30/30` runs completed cleanly (`rc = 0`, 0 issues) in kernel stress tests, and Pod+Kernel stress runs had `0` Maple Tree failures with `-55.4%` fewer `file_cache.read_calls`.

### Root Causes

1. **Self-induced VMA churn from per-read heap allocations (`Live::read`)**
   Every scalar read (`Live::uint`, `Live::physical_uint`, `Scan::value`) previously allocated `vec![0; n]` on the heap. Under musl, tens of thousands of 8-byte `pread64` reads caused `kubedump` itself to emit thousands of `mmap`/`munmap` calls (`3,378` / `3,639` on Linux `6.12.118`; `33,121` / `35,696` under WSL2 `strace`). Reusing only the traversal `children` vector (`c2b271c`) left `kubedump`'s own `mm_mt` Maple Tree mutating continuously during discovery.

2. **Inverted dead-node check and RCU union overwrites (`struct maple_node`)**
   In Linux's `256`-byte `maple_node`, `rcu` (`offset +8..+24`: `rcu.next` at `+8`, `rcu.func` at `+16`) overlaps `mr64.pivot[0..1]` and `ma64.pivot[0..1]`. When retiring a node (`mas_wr_node_store` -> `mte_set_node_dead` -> `call_rcu(..., mt_free_rcu)`), the kernel sets `parent` to the node's own address and overwrites `rcu.next`/`rcu.func`. Previously, `maple_node_meta` read `parent` *before* up to ~34 separate 8-byte `pread64` reads (opposite of the kernel's post-read `mte_dead_node()` check after `smp_rmb()`).

   Live `/proc/kcore` double-read captures on Linux `6.12.118` (`3,003` node polls; `142` dead nodes observed) directly caught this transition on `node_va = 0xffff8a390584c800`: the first snapshot held `parent = 0xffff8a3902b4260e` and `pivot[0..2] = [0x7f026ed7cfff, 0x7f026ee0cfff, 0x7f026ee9cfff]`; the immediate follow-up snapshot showed `parent = 0xffff8a390584c800` (self-dead marker), `rcu.next = 0x0` at `+8`, and `rcu.func = 0xffffffffada4ba90` (matching `mt_free_rcu` in `/proc/kallsyms`) at `+16` over `mr64.pivot[1]`, causing `pivot[1] > pivot[2]` (`0xffffffffada4ba90 > 0x7f026ee9cfff`) and triggering `"Maple pivot bounds"`.

3. **In-place live writes without a dead marker and SLAB reuse**
   Kernel operations such as `mas_wr_slot_store` and `mas_wr_append` modify slots, pivots, and `meta.end` in place without setting `parent == node_va`. The same Linux `6.12.118` `/proc/kcore` trace observed `158` live in-place mutations without any dead marker (for example, `node_va = 0xffff8a3902b42600` changed at offset `168` while `parent` stayed `0xffff8a3905bed841`), alongside SLAB (`maple_node_cache`) reuse across subtrees. Because the old reader did not check ancestor stability or before/after consistency, it surfaced mixed-generation node bytes as static `"Maple pivot bounds"` errors.

4. **Static pointer-tag and union-layout bugs**
   - `mt_mk_node()` tags non-root internal child entries with bit `2` (`0x4`) while leaving bits `0..1` zero (`(entry & 3) == 0`; observed in `/proc/kcore`: `ma_root = 0xffff8a39b9ae251e` has `& 3 == 2`, child slot `0xffff8a390240181c` has `& 3 == 0`). Checking `(entry & 2) != 0` uniformly misclassified non-root children as well as `XA_RETRY_ENTRY` (`0x402`), `XA_ZERO_ENTRY` (`0x406`), and odd value entries (`(entry & 1) == 1`).
   - Child `parent` pointers carry slot index metadata in the low byte (observed: `0xffff8a39b9ae2506`), not a fixed `| 1` root flag.
   - `mr64.meta` (`+248..+250`) aliases `mr64.slot[15]` (`+248..+256`), requiring strict `meta.end` bounds (`< 15`, and `< 14` when `hi != 0`) whenever `pivot[14] == 0`.
   - When `count < max`, the trailing end pivot (`pivots[count - 1]`) was unchecked, and `vma_at_maple` lacked leaf-pointer validation and staged `attempt_checks`.

### Fix Architecture

- **Zero-allocation scalar reads (`crates/kerneldump/src/resources.rs`)**: Added `Live::read_into` backed by stack `[0u8; 8]` buffers in `Live::uint`, `Live::physical_uint`, and `Scan::value`, and hoisted all `collect_mm_vmas_maple` work vectors across retries.
- **Double `256`-byte node snapshots (`crates/kerneldump/src/resources/cache.rs`, `read_maple_node`)**: Reads `node_size` bytes twice (`before` and `after`) in two `pread64` syscalls, then checks post-read dead markers (`(parent & !255) == address`), `maple_routing_equal` (comparing `parent`, `meta.end`, `pivots`, and `slots` while ignoring `ma64.gap`/`meta.gap` metadata), and `maple_parent_matches` (`Root`: `(parent & 1) != 0 && (parent & !1) == mt_addr`; `Child`: `(parent & 1) == 0 && (parent & !255) == parent_addr`).
- **Ancestor re-verification and `live_drift` classification (`confirm_maple_mutation`, `Resources::is_live_discovery_drift`)**: Re-checks `mm_mt.ma_root`, cached ancestors, and the current node before emitting any static parse error; retries bounded live mutations up to `MAX_MAPLE_RETRIES = 8` (depth cap `MAX_MAPLE_DEPTH = 16`) and reports unresolved concurrent mutations (`"retired Maple node"`, `"Maple tree changed during discovery"`) as `live_drift`.
- **Structural and pointer-tag validation (`collect_mm_vmas_maple`, `vma_at_maple`)**: Distinguishes root (`(entry & 3) == 2`) vs non-root (`(entry & 1) == 0`) node pointers, handles `XA_RETRY_ENTRY`/`XA_ZERO_ENTRY`/odd entries, validates `mr64.meta.end` union bounds and `[lo, hi)` monotonic + trailing pivots, and stages `attempt_checks` in `vma_at_maple`.

### Empirical Evaluation

Measured on an isolated Linux `6.12.118+deb13-cloud-amd64` KVM `-snapshot` VM (`3` vCPU, `3` GiB RAM) using interleaved round-robin execution across three release musl builds: `0c75b2a` (pre-PR #8), `c2b271c` (PR #8), and `fixed`. Stress workloads run two 4-thread `vma_churn` processes (`8` concurrent threads creating, splitting, and merging `1,024` VMAs plus shared `memfd`).

#### 1. Complete-Run Syscall Profile (`ptrace` counter, `n = 3` per build, quiescent `__kernel --extended`)

All runs completed with `rc = 0` (`complete_for_policy`). Medians shown:

| Metric (median) | `0c75b2a` | `c2b271c` | `fixed` | Change vs `c2b271c` |
| --- | ---: | ---: | ---: | ---: |
| Total `pread64` calls | 30,314 | 29,990 | **25,077** | **-16.4%** |
| 8-byte `pread64` calls | 19,509 | 19,366 | **12,128** | **-37.4%** |
| 256-byte `pread64` node snapshots | 14 | 14 | **624** | Whole-node snapshot path |
| `mmap` / `munmap` calls | 3,378 / 3,371 | 3,639 / 3,632 | **3,300 / 3,293** | **-9.3% / -9.3%** |

#### 2. Linux `6.12.118` VM Interleaved Benchmarks

| Workload | Build | Trials | Complete (`rc=0`) | `Maple pivot bounds` failures | `file_cache.read_calls` median | `file_cache` ms median / p95 | Wall ms median / p95 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Workload 1: Quiescent `__kernel --extended`** | `0c75b2a` | 20 | 19 / 20 | 0 | 21,038.0 | 11.623 / 30.009 | 1,398.0 / 2,453.7 |
| | `c2b271c` | 20 | 16 / 20 | 0 | 21,038.0 | 11.343 / 50.987 | 1,620.4 / 2,262.6 |
| | **`fixed`** | 20 | 18 / 20 | **0** | **8,956.5** (-57.4%) | **6.999** / 60.568 | **1,364.8** / 2,192.0 |
| **Workload 2: Stress `__kernel --extended`** | `0c75b2a` | 30 | 25 / 30 | 3 (`file_cache` & `mm_vma`) | 23,698.5 | 10.066 / 45.405 | 1,766.0 / 3,662.1 |
| | `c2b271c` | 30 | 25 / 30 | 4 (`file_cache` & `mm_vma`) | 24,011.5 | 10.747 / 39.141 | 1,757.8 / 6,103.4 |
| | **`fixed`** | 30 | **30 / 30** | **0** | **11,415.5** (-52.5%) | **7.703 / 14.130** | 1,832.8 / **2,279.1** |
| **Workload 3: Stress `--pod <UID> --extended`** | `0c75b2a` | 15 | 11 / 15 | 2 (`file_cache` 1, `mm_vma` 2) | 30,019.0 | 15.364 / 475.327 | 2,273.1 / 7,101.8 |
| | `c2b271c` | 15 | 12 / 15 | 1 (`file_cache` 1, `mm_vma` 1) | 32,132.0 | 18.447 / 144.798 | 2,018.7 / 5,881.4 |
| | **`fixed`** | 15 | **14 / 15** | **0** | **14,341.0** (-55.4%) | **9.711 / 43.502** | **1,918.6 / 4,784.6** |

> Note: Median `file_cache.requested_bytes` increases on `fixed` (`189,669 B` -> `723,974 B` in Workload 2) because two `256`-byte full-node snapshots (`512` bytes/node) replace numerous `8`-byte field syscalls. The remaining rare `rc = 2` outcomes on `fixed` (Workload 1 `2/20`, Workload 3 `1/15`) came solely from unrelated live `file_cache_index` `page cache owner mismatch` events, with `0` Maple Tree issues across all workloads. Rather than suppressing concurrent kernel changes, unresolved traversal drift is bounded and recorded as `live_drift` (`26/30` runs in Workload 2, median `2`, p95 `10.2`, max `15`) instead of misreporting a static parse error.

#### 3. Secondary Environments and Unit/Fault-Injection Verification

- **WSL2 (`6.18.33.2-microsoft-standard-WSL2`)**: Interleaved idle (`n = 15`) and stress (`n = 30`) benchmarks reduced median `file_cache.read_calls` from `131,130` (`c2b271c`) to **`105,626`** (idle) and `123,989` to **`102,376.5`** (stress), while reducing idle runs with `live_drift` from `15/15` to **`3/15`**.
- **Linux `5.15.0-203-generic` (`mm_rb` red-black tree fallback)**: `3/3` VMA traversals completed with `0` tree errors (`rc = 2` caused only by `--extended` `BTF type unavailable: folio` on `5.15`).
- **Workspace regression & lint suite**: Added `6` deterministic fault-injection/structural tests covering dead-node RCU transitions, SLAB reallocation, in-place mutation, `XA_RETRY_ENTRY`/`XA_ZERO_ENTRY`, non-root `| 0x4` tags, `mr64.meta.end` bounds, and `vma_at_maple` self-VMA churn. All `205` workspace tests (`111` `kerneldump`, `94` `poddump`), `cargo fmt --check`, and `cargo clippy -- -D warnings` (host + `x86_64-unknown-linux-musl`) pass with `0` warnings.
