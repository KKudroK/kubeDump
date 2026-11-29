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
