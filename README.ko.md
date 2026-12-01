# kubeDump

한국어 | [English](README.md)

**kubeDump**는 쿠버네티스 환경에서 메모리 포렌식을 수행하기 위해 메모리를 수집하는 도구입니다. `kubedump` 실행 파일 하나로 지정한 하나 이상의 Pod에서 프로세스 메모리를 수집하거나, 실행 중인 노드에서 커널 메모리를 수집하거나, 두 가지를 함께 수집할 수 있습니다.

## 기능

- **Pod 메모리 수집** Pod UID로 프로세스를 찾아 프로세스별 ELF 코어를 저장합니다. Pod manifest에는 프로세스 식별 정보, 확보한 메모리 범위, 누락 범위가 기록됩니다.
- **커널 메모리 수집** 커널 중심 정책에 따라 노드 전체에서 수집할 페이지를 선별합니다. 희소 LiME 이미지와 물리 메모리 범위 기록을 저장합니다. 발견된 링크된 tmpfs 파일의 상주 페이지도 수집합니다.
- **단계별 결과 보존** Pod마다 별도 자식 프로세스에서 수집하며, 한 실행에서 최대 4개 Pod 자식이 동시에 동작합니다. 두 가지를 함께 요청하면 모든 Pod 자식이 종료된 뒤 커널 수집을 한 번 시작합니다. 일부 Pod 수집이 실패해도 다른 대상을 계속 수집하고 각 결과를 `run.json`에 남깁니다.

## 요구사항

- 메모리 페이지 크기가 4 KiB인 `x86_64` Linux 쿠버네티스 노드가 필요합니다. Pod 수집을 요청하면 대상 Pod가 모두 해당 노드에서 실행 중이어야 합니다.
- Pod 수집에는 대상 프로세스에 연결해 메모리를 읽고 호스트 cgroup 계층에 접근할 권한이 필요합니다. 실행 예시는 노드에서 `sudo`를 사용합니다.
- 커널 수집에는 `/proc/kcore`, `/proc/kpageflags`, `/proc/iomem`, `/proc/kallsyms`, `/sys/kernel/notes` 및 실행 중인 커널의 BTF 데이터인 `/sys/kernel/btf/vmlinux`를 읽을 수 있어야 합니다. 커널 단계는 커널 심볼 주소와 System RAM 범위를 확인할 수 있어야 실행됩니다.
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

### 수집 대상 지정

Pod 수집을 요청할 때는 전체 Pod UID를 확인하고 해당 노드에서 실행합니다. `--pod`를 반복하면 같은 노드의 여러 Pod를 지정할 수 있습니다.

```sh
POD_A='12345678-1234-1234-1234-123456789abc'
POD_B='abcdef12-1234-1234-1234-123456789abc'

# 커널만 수집
sudo ./kubedump --pod none --output /var/tmp/kubedump-kernel

# Pod만 수집
sudo ./kubedump --pod "$POD_A" --pod "$POD_B" --kernel none --output /var/tmp/kubedump-pods

# Pod와 커널을 함께 수집
sudo ./kubedump --pod "$POD_A" --pod "$POD_B" --output /var/tmp/kubedump-combined
```

`--kernel`을 생략하면 커널 수집을 포함합니다. 커널은 확장 정책으로 수집합니다. 이전 스크립트에서 `--extended`를 전달했다면 해당 인자를 제거하세요. 사용할 수 있는 옵션은 `./kubedump --help`에서 확인하세요.

### 결과 확인

터미널에는 실행한 수집기의 출력과 전체 결과가 표시됩니다. 여러 Pod를 요청하면 수집이 끝난 뒤 Pod 출력이 UID별로 입력 순서에 따라 표시됩니다. 커널 출력은 실행 중에 표시되므로 그보다 먼저 나올 수 있습니다. `Run:`에는 저장된 `run.json` 경로가 표시됩니다.

| 출력 디렉터리 아래 경로 | 내용 |
| --- | --- |
| `pod/` | 단일 Pod와 커널을 함께 요청했을 때의 ELF 코어와 Pod manifest |
| `pods/<POD_UID>/` | Pod만 요청하거나 여러 Pod를 요청했을 때 각 Pod의 ELF 코어와 manifest |
| `kernel/memory.lime` | LiME 형식으로 저장한 노드 메모리 |
| `kernel/ranges.jsonl` | 물리 메모리 범위와 범위별 수집 상태 |
| `kernel/manifest.json` | 커널 수집 정책, 결과 상태와 산출물 메타데이터 |
| `run.json` | 전체 상태, 단계별 종료 코드 또는 신호, 생성된 manifest 경로 |

단일 Pod와 커널을 함께 요청하면 기존 스키마 1의 `pod_uid`, `pod`, `kernel` 필드를 사용합니다. 다른 조합은 스키마 2의 `pods` 배열과 `kernel` 필드를 사용합니다. 스키마 2의 `pods`는 입력 순서이며, 커널만 요청하면 빈 배열입니다. Pod만 요청하면 `kernel`은 `null`입니다. 요청했지만 시작 전 취소된 단계는 `executed: false`와 `status: "not_run"`으로 기록합니다.

두 스키마의 `extended`는 커널 수집 요청 시 `true`, Pod 전용 요청 시 `false`입니다.

부분 수집 파일은 `.partial` 확장자로 남을 수 있습니다. 수집 시점은 대상 프로세스마다 달라질 수 있으며 Pod와 커널 수집도 서로 다른 시점에 이루어집니다.

| 종료 코드 | 전체 상태 | 의미 |
| --- | --- | --- |
| `0` | `complete` | 요청한 수집이 모두 완료됐고 실행 보고서를 저장했습니다. |
| `2` | `partial` | 일부 수집만 완료됐거나, 완료된 수집 없이도 기록된 메모리를 확인했습니다. |
| `1` | `failed` | 완료된 수집과 기록된 메모리를 확인할 수 없었거나, 중앙 실행부 또는 보고서 저장에서 오류가 발생했습니다. |
| `130` / `143` | `cancelled` | 각각 `SIGINT` / `SIGTERM`으로 전체 실행이 취소됐습니다. |
