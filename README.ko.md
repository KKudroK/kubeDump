# kubeDump

한국어 | [English](README.md)

**kubeDump**는 쿠버네티스 환경에서 메모리 포렌식을 수행하기 위해 메모리를 수집하는 도구입니다. `kubedump` 실행 파일 하나로 지정한 Pod의 프로세스 메모리와 그 Pod가 실행 중인 노드의 커널 메모리를 수집합니다.

## 기능

- **Pod 메모리 수집:** Pod UID로 프로세스를 찾아 프로세스별 ELF 코어를 저장합니다. Pod manifest에는 프로세스 식별 정보, 확보한 메모리 범위, 누락 범위가 기록됩니다.
- **커널 메모리 수집:** 커널 중심 정책에 따라 노드 전체에서 수집할 페이지를 선별합니다. 희소 LiME 이미지와 물리 메모리 범위 기록을 저장합니다. `--extended`를 지정하면 발견된 링크된 tmpfs 파일의 상주 페이지를 추가로 수집합니다.
- **단계별 결과 보존:** PodDump가 종료된 후 별도 자식 프로세스에서 KernelDump를 실행합니다. Pod 수집이 실패해도 커널 수집을 진행할 수 있습니다. 각 단계는 산출물을 독립적으로 저장하고, `run.json`에는 각 단계와 전체 실행의 결과를 기록합니다.

## 요구사항

- 메모리 페이지 크기가 4 KiB인 `x86_64` Linux 쿠버네티스 노드가 필요합니다. 대상 Pod는 해당 노드에서 실행 중이어야 합니다.
- 대상 프로세스에 연결해 메모리를 읽고 호스트 cgroup 계층에 접근할 권한이 필요합니다. 실행 예시는 노드에서 `sudo`를 사용합니다.
- `/proc/kcore`, `/proc/kpageflags`, `/proc/iomem`, `/proc/kallsyms`, `/sys/kernel/notes` 및 실행 중인 커널의 BTF 데이터인 `/sys/kernel/btf/vmlinux`를 읽을 수 있어야 합니다. 커널 단계는 커널 심볼 주소와 System RAM 범위를 확인할 수 있어야 실행됩니다.
- 쓰기 가능한 기존 상위 디렉터리 아래에 새 출력 경로를 지정합니다. 경로에는 심볼릭 링크가 없어야 합니다. 파일시스템은 파일과 디렉터리 동기화 및 기존 파일을 덮어쓰지 않는 원자적 이름 변경을 지원해야 합니다. 커널 단계는 시작 시 1 GiB와 감지한 System RAM의 10% 중 큰 값 이상의 여유 공간을 확인합니다. 실제 디스크 사용량은 수집량에 따라 달라집니다.

## 실행 방법

### 실행 파일 빌드

저장소 루트에서 `rustup`으로 관리하는 Rust 도구 체인으로 빌드합니다. Cargo는 `vendor/`에 포함된 의존성을 사용합니다.

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release --locked --offline --target x86_64-unknown-linux-musl
```

`target/x86_64-unknown-linux-musl/release/kubedump`를 수집 노드로 복사합니다.

### Pod와 노드 메모리 수집

1. 쿠버네티스에 접근할 수 있는 환경에서 Pod UID와 노드 이름을 확인합니다.

2.  `kubedump`가 있는 디렉터리에서 다음 명령을 실행합니다.
  ```sh
  POD_UID='12345678-1234-1234-1234-123456789abc'
  sudo ./kubedump --pod "$POD_UID" --output /var/tmp/kubedump-run
  ```
  커널 확장 수집은 `--extended`를 추가하고 새 출력 디렉터리를 지정합니다.

  ```sh
  sudo ./kubedump --pod "$POD_UID" --output /var/tmp/kubedump-extended --extended
  ```

지원 옵션은 `./kubedump --help`로 확인할 수 있습니다.

### 결과 확인

터미널에는 Pod 프로세스 트리, 커널 검증 요약, 전체 결과가 표시됩니다. `Run:`에는 저장된 `run.json` 경로가 표시됩니다.

| 출력 디렉터리 아래 경로 | 내용 |
| --- | --- |
| `pod/*.core` | 프로세스별 ELF 코어 파일 |
| `pod/manifest.json` | Pod 수집 상태와 프로세스별 수집 범위 |
| `kernel/memory.lime` | LiME 형식으로 저장한 노드 메모리 |
| `kernel/ranges.jsonl` | 물리 메모리 범위와 범위별 수집 상태 |
| `kernel/manifest.json` | 커널 수집 정책, 결과 상태와 산출물 메타데이터 |
| `run.json` | 전체 상태, 단계별 종료 코드 또는 신호, 생성된 manifest 경로 |

부분 수집 파일은 `.partial` 확장자로 남을 수 있습니다. 각 단계는 실행 중인 시스템의 메모리를 서로 다른 시점에 수집합니다.

| 종료 코드 | 전체 상태 | 의미 |
| --- | --- | --- |
| `0` | `complete` | 두 단계가 모두 완료됐고 실행 보고서를 저장했습니다. |
| `2` | `partial` | 한 단계만 완료됐거나, 두 단계가 미완료여도 기록된 메모리를 확인했습니다. |
| `1` | `failed` | 두 단계가 미완료이고 기록된 메모리를 확인할 수 없었거나, 중앙 실행부나 보고서 저장에서 오류가 발생했습니다. |
| `130` / `143` | `cancelled` | 각각 `SIGINT` / `SIGTERM`으로 전체 실행이 취소됐습니다. |
