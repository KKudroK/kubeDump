# kubeDump

English | [한국어](README.ko.md)

**kubeDump** is a memory acquisition tool for Kubernetes forensics. One `kubedump` executable collects process memory from one or more Pods, kernel memory from the local node, or both.

## Features

- **Pod memory** Finds processes by Pod UID and writes an ELF core for each captured process. The Pod manifest records process identities, captured ranges, and gaps.
- **Kernel memory** Selects pages across the node using a kernel-focused policy. It writes a sparse LiME image and a range ledger. It also captures resident pages from discovered linked tmpfs files.
- **Separate collection results** Runs each Pod collector in its own child process, with up to four Pod children active per invocation. When both kinds are requested, the kernel collector runs once after all Pod children exit. Other requested collections continue after an individual Pod fails. Each result is recorded in `run.json`.

## Requirements

- An `x86_64` Linux Kubernetes node with 4 KiB memory pages. For Pod collection, all target Pods must be running on that node.
- Pod collection requires host privileges to attach to the Pod's processes and read their memory, plus access to the host cgroup hierarchy. The examples use `sudo` on the node.
- Kernel collection requires access to `/proc/kcore`, `/proc/kpageflags`, `/proc/iomem`, `/proc/kallsyms`, `/sys/kernel/notes`, and the running kernel's BTF data at `/sys/kernel/btf/vmlinux`. The kernel stage requires visible kernel symbol addresses and System RAM ranges.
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

### Select what to collect

For Pod collection, look up the full Pod UIDs and run kubeDump on the node that hosts them. Repeat `--pod` to select multiple Pods on that node.

```sh
POD_A='12345678-1234-1234-1234-123456789abc'
POD_B='abcdef12-1234-1234-1234-123456789abc'

# Kernel only
sudo ./kubedump --pod none --output /var/tmp/kubedump-kernel

# Pods only
sudo ./kubedump --pod "$POD_A" --pod "$POD_B" --kernel none --output /var/tmp/kubedump-pods

# Pods and kernel
sudo ./kubedump --pod "$POD_A" --pod "$POD_B" --output /var/tmp/kubedump-combined
```

Omitting `--kernel` includes kernel collection. Kernel collection uses the extended policy. Remove `--extended` from existing scripts that pass it. Run `./kubedump --help` for the available options.

### Inspect the results

The terminal shows the collectors’ output and the overall result. When multiple Pods are requested, their output appears by UID in input order after collection. Kernel output appears as it runs and can precede the Pod output. `Run:` gives the path to `run.json` once it has been saved.

| Path under the output directory | Contents |
| --- | --- |
| `pod/` | ELF cores and Pod manifest when one Pod and the kernel are requested together |
| `pods/<POD_UID>/` | ELF cores and manifest per Pod for Pods-only or multiple-Pod requests |
| `kernel/memory.lime` | Selected node memory in LiME format |
| `kernel/ranges.jsonl` | Physical ranges and their capture status |
| `kernel/manifest.json` | Kernel collection policy, status, and artifact metadata |
| `run.json` | Overall status, each stage's exit code or signal, and manifest paths when available |

Requests for one Pod and the kernel use schema 1 with `pod_uid`, `pod`, and `kernel`. The other combinations use schema 2 with a `pods` array and a `kernel` field. In schema 2, `pods` follows input order and is empty for kernel-only runs. For Pods-only runs, `kernel` is `null`. A requested stage cancelled before launch is recorded as `executed: false` and `status: "not_run"`.

In both schemas, `extended` is `true` when kernel collection is requested and `false` for Pods-only requests.

Retained partial artifacts may have a `.partial` suffix. Capture times can differ across processes and between the Pod and kernel collections.

| Exit code | Overall status | Meaning |
| --- | --- | --- |
| `0` | `complete` | All requested collections completed and the run report was saved. |
| `2` | `partial` | Some requested collections completed, or recorded memory was confirmed without any completed collection. |
| `1` | `failed` | There were no completed collections or confirmed memory data, or the supervisor or report saving failed. |
| `130` / `143` | `cancelled` | The run was interrupted by `SIGINT` / `SIGTERM`, respectively. |
