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

## 라이브 메이플 트리 VMA 순회 안정화

`kubedump`가 실행 중인 커널의 가상 메모리 구간(VMA, 프로세스가 사용하는 주소 범위)을 읽을 때 발생하던 부분 수집(`status: "partial"`, 종료 코드 `2`, `Maple pivot bounds`) 문제를 수정했습니다.

이전 구현(`0c75b2a`)과 `c2b271c`(순회 버퍼 재사용)에서는 리눅스 `6.12.118` VM의 VMA 생성·해제 경합 스트레스에서 각각 최대 `16.7%`(5/30, `Maple pivot bounds` 3/30 및 별도 15회 측정 2/15)와 `26.7%`(별도 15회 측정 4/15, 30회 측정 5/30 중 `Maple pivot bounds` 4/30)의 부분 수집(`rc = 2`) 실패가 발생했습니다. 수정 후에는 256바이트 노드 일괄 스냅샷, 읽기 후 무결성 검증, 조상 체인 재검증, 스칼라 읽기 힙 할당 제거, 포인터 태그·공용체 경계 보완을 통해 VMA 경합 스트레스 30회 실행에서 `30/30` 완전 수집(메이플 트리 오류 0건), 동시 Pod+커널 수집 15회에서 메이플 트리 오류 0건(`file_cache.read_calls` 중앙값 `-55.4%`)을 달성했습니다.

### 원인 분석

메이플 트리(Maple Tree)는 리눅스 6.1 이후 커널이 프로세스의 VMA를 빠르게 찾기 위해 256바이트 노드들로 구성한 트리 자료구조입니다. 커널은 잠금 없이 읽기(RCU)를 허용하는 대신 노드를 수정하거나 폐기할 때 특정 순서로 메모리를 덮어씁니다. 기존 순회기에는 동시성 3가지와 정적 구조 해석 1가지를 포함해 4가지 결함이 겹쳐 있었습니다.

1. **스칼라 읽기의 힙 할당이 유발한 자기 VMA 변이 (`Live::read`)**
   기존 `Live::read`는 8바이트 포인터·피벗 하나를 읽을 때마다 `vec![0; n]`으로 힙 메모리를 할당했다가 해제했습니다. 정적 `kubedump` 바이너리 내부의 musl 할당자가 8바이트 `pread64` 호출을 수만 번 실행하는 동안 수천 회의 `mmap`/`munmap` 시스템 콜이 함께 발생했습니다. 따라서 순회 버퍼를 재사용한 `c2b271c`에서도 수집기 자신의 메모리 지도가 계속 바뀌어 자기 VMA 트리를 읽는 시점에 변이를 일으켰습니다.

2. **잠금 없는 RCU 해제와 뒤집힌 `parent` 검사 순서**
   `struct maple_node`(256바이트)에서 RCU 해제 대기(다른 읽기 흐름이 끝날 때까지 메모리 해제를 미루는 절차)용 `rcu` 필드(`+8..+24`)는 `mr64.pivot[0..1]`·`ma64.pivot[0..1]`과 같은 메모리 주소를 공유합니다. 커널이 노드를 폐기할 때는 먼저 `parent`에 자기 노드 주소를 기록(`mte_set_node_dead`)하고 `call_rcu(..., mt_free_rcu)`를 호출해 `+8`에 `rcu.next`, `+16`에 `mt_free_rcu` 함수 주소를 씁니다. 그러나 기존 `maple_node_meta`는 `parent`를 먼저 읽은 뒤 노드 하나당 최대 약 34번의 8바이트 `pread64`로 슬롯과 피벗(각 칸이 담당하는 끝 주소 경계)을 따로 읽었습니다. 그 사이에 커널이 노드를 폐기하면 `rcu.func` 커널 주소가 사용자 공간 피벗 값보다 커지면서 단조 증가 검사가 깨져 `Maple pivot bounds`로 실패했습니다.

   리눅스 `6.12.118` `/proc/kcore`에서 VMA 경합 프로세스를 추적한 실측(`3,003`회 이중 읽기 폴링 중 폐기 노드 `142`건 관측)에서도 이 전이가 직접 확인됐습니다. 노드 `0xffff8a390584c800`에서 첫 읽기에는 `parent = 0xffff8a3902b4260e`, `pivot[0..2] = [0x7f026ed7cfff, 0x7f026ee0cfff, 0x7f026ee9cfff]`였으나, 직후 읽기에서 `parent = 0xffff8a390584c800`으로 자기 주소를 가리키고 `pivot[0]`이 `0x0`(`rcu.next`), `pivot[1]`이 `0xffffffffada4ba90`(`/proc/kallsyms`의 `mt_free_rcu` 주소)로 바뀌어 `pivot[1] > pivot[2]`(`0x7f026ee9cfff`) 역전이 발생했습니다.

3. **폐기 표시 없는 제자리 갱신과 SLAB 재사용**
   `mas_wr_slot_store`나 `mas_wr_append` 같은 제자리(in-place) 갱신은 `parent`에 자기 주소를 기록하지 않은 채 슬롯·피벗·`meta.end`를 수정합니다. 같은 `/proc/kcore` 폴링에서 폐기 표시 없이 두 256바이트 읽기가 달라진 제자리 변이가 `158`건 관측됐습니다(예: 노드 `0xffff8a3902b42600`은 `parent = 0xffff8a3905bed841`이 유지된 상태에서 오프셋 `168` 값이 변경됨). 또한 SLAB 재사용(해제된 256바이트 공간을 다른 노드에 다시 할당하는 일)이 일어나면 이전 읽기 시점의 피벗과 새 노드의 슬롯이 섞입니다. 기존 코드는 제자리 변이를 감지해 재시도하지 않고 오류를 확정했습니다.

4. **정적 구조·포인터 태그 및 공용체 해석 오류**
   동시 경합이 없어도 잘못 해석하던 4가지 정적 결함을 함께 발견해 고쳤습니다.
   - 리눅스 커널 `mt_mk_node()`가 만드는 비루트(non-root) 자식 포인터는 `(entry & 3) == 0`이며 비트 2(`0x4`)가 켜집니다(`/proc/kcore` 실측 `ma_root = 0xffff8a39b9ae251e`는 `& 3 == 2`, 자식 슬롯 `0xffff8a390240181c`는 `& 3 == 0`). 기존 코드는 `(entry & 2) != 0`만 노드 포인터로 취급해 비루트 자식을 잘못 판별하거나 `XA_RETRY_ENTRY`(`0x402`), `XA_ZERO_ENTRY`(`0x406`), 홀수 값 엔트리(`(entry & 1) == 1`)를 노드로 오인할 수 있었습니다.
   - 자식 노드의 `parent` 하위 8비트는 고정값 `1`이 아니라 부모 내 슬롯 메타데이터를 포함합니다(실측 `0xffff8a39b9ae2506`).
   - `mr64.meta`(`+248..+250`)는 마지막 슬롯 `mr64.slot[15]`(`+248..+256`)와 겹치므로 `pivot[14] == 0`일 때 `meta.end` 유효 범위(`meta.end < 15`, `hi != 0`이면 `meta.end < 14`)를 검사해야 합니다.
   - `count < max`일 때 마지막 칸의 끝 피벗(`pivots[count - 1]`)이 `0` 또는 `hi`인지 확인하지 않았고, `vma_at_maple` 단건 조회에도 리프 포인터 검증이 빠져 있었습니다.

### 수정 내용

- **스택 버퍼 기반 제로 할당 스칼라 읽기 (`crates/kerneldump/src/resources.rs`)**: `Live::read_into`를 추가하고 `Live::uint`, `Live::physical_uint`, `Scan::value`가 `[u8; 8]` 스택 버퍼를 사용하도록 바꿔 수만 회의 8바이트 힙 할당과 자체 `mmap` 유발을 제거했습니다. 순회용 `children`, `stack`, `ancestors`, `seen_nodes`, `seen_vmas` 버퍼는 함수 시작 시 한 번 확보해 재시도 간 재사용합니다.
- **노드 단위 이중 스냅샷과 순서 고정 (`crates/kerneldump/src/resources/cache.rs`, `read_maple_node`)**: 256바이트 `maple_node` 전체를 `before`/`after` 두 번의 단일 `pread64`로 읽은 뒤 다음을 순서대로 검증합니다.
  1. `before`와 `after` 모두에서 `(parent & !255) == address`가 아니면 폐기 노드가 아님을 확인합니다.
  2. `maple_routing_equal`로 `parent`, `meta.end`, `pivots`, `slots`가 두 스냅샷 사이에 완전히 일치하는지 확인합니다(`ma64.gap`과 `meta.gap` 힌트 변화는 라우팅 무결성에 영향이 없으므로 제외).
  3. `maple_parent_matches`로 루트 노드는 `(parent & 1) != 0 && (parent & !1) == mt_addr`, 자식 노드는 `(parent & 1) == 0 && (parent & !255) == parent_addr`인지 확인합니다.
- **조상 체인 재검증 및 `live_drift` 분류 (`confirm_maple_mutation`, `Resources::is_live_discovery_drift`)**: 피벗·슬롯 범위 이상이 보이면 즉시 정적 오류를 내지 않고 `mm_mt.ma_root`와 현재까지 내려온 모든 조상 노드, 현재 노드를 다시 읽어 변이 여부를 확정합니다. 확인된 동시 변이(`"retired Maple node"`, `"Maple tree changed during discovery"`)는 최대 8회(`MAX_MAPLE_RETRIES`) 재시도한 뒤에도 남으면 정적 파싱 오류가 아닌 `live_drift`로 분류합니다.
- **정적 구조·포인터 태그 보완 (`collect_mm_vmas_maple`, `vma_at_maple`)**: 깊이에 따라 루트(`(entry & 3) == 2`)와 비루트(`(entry & 1) == 0`)를 구분하고, `XA_RETRY_ENTRY`/`XA_ZERO_ENTRY`/홀수 엔트리 처리, `mr64` 공용체 `meta.end` 상한 검증, `[lo, hi)` 단조 피벗 및 끝 피벗 검증, `vma_at_maple`의 단계별 `attempt_checks` 적재를 적용했습니다.

### 검증 결과

리눅스 `6.12.118+deb13-cloud-amd64` KVM `-snapshot` VM(3 vCPU, 3 GiB RAM)에서 수정 전(`0c75b2a`), 버퍼 재사용 패치(`c2b271c`), 수정 후(`fixed`) 3개 릴리스 musl 바이너리를 라운드 로빈 교차 실행으로 비교했습니다. 부하 워크로드는 1,024개 VMA를 생성·분할·병합하고 공유 `memfd`를 유지하는 4스레드 C 프로그램 `vma_churn` 2개(총 8스레드)를 사용했습니다.

#### 1. 정적 커널 수집 시 시스템 콜 프로파일 (`ptrace` 기반, 각 `n = 3`)

유휴 상태 `kubedump __kernel --output <dir> --extended` 전체 실행(모두 `rc = 0`, `complete_for_policy`)의 중앙값입니다.

| 지표 (중앙값) | `0c75b2a` (기존) | `c2b271c` (버퍼 재사용) | `fixed` (수정 후) | `c2b271c` 대비 변화 |
| --- | ---: | ---: | ---: | ---: |
| `pread64` 전체 호출 수 | 30,314 | 29,990 | **25,077** | **-16.4%** |
| `pread64` 8바이트 호출 수 | 19,509 | 19,366 | **12,128** | **-37.4%** |
| `pread64` 256바이트 노드 일괄 읽기 | 14 | 14 | **624** | 일괄 노드 스냅샷 전환 |
| `mmap` / `munmap` 호출 수 | 3,378 / 3,371 | 3,639 / 3,632 | **3,300 / 3,293** | **-9.3% / -9.3%** |

#### 2. Linux `6.12.118` VM 교차 벤치마크 (유휴 · VMA 경합 · Pod+커널 통합)

| 워크로드 | 버전 | 실행 수 | 완료(`rc=0`) | `Maple pivot bounds` 실패 | `file_cache.read_calls` 중앙값 | `file_cache` 시간 중앙값 / p95 (ms) | 전체 벽시계 시간 중앙값 / p95 (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Workload 1: 유휴 `__kernel --extended`** | `0c75b2a` | 20 | 19 / 20 | 0건 | 21,038.0 | 11.623 / 30.009 | 1,398.0 / 2,453.7 |
| | `c2b271c` | 20 | 16 / 20 | 0건 | 21,038.0 | 11.343 / 50.987 | 1,620.4 / 2,262.6 |
| | **`fixed`** | 20 | 18 / 20 | **0건** | **8,956.5** (-57.4%) | **6.999** / 60.568 | **1,364.8** / 2,192.0 |
| **Workload 2: VMA 경합 `__kernel --extended`** | `0c75b2a` | 30 | 25 / 30 | 3건 (단계별 각 3) | 23,698.5 | 10.066 / 45.405 | 1,766.0 / 3,662.1 |
| | `c2b271c` | 30 | 25 / 30 | 4건 (단계별 각 4) | 24,011.5 | 10.747 / 39.141 | 1,757.8 / 6,103.4 |
| | **`fixed`** | 30 | **30 / 30** | **0건** | **11,415.5** (-52.5%) | **7.703 / 14.130** | 1,832.8 / **2,279.1** |
| **Workload 3: VMA 경합 `--pod <UID> --extended`** | `0c75b2a` | 15 | 11 / 15 | 2건 (`file_cache` 1, `mm_vma` 2) | 30,019.0 | 15.364 / 475.327 | 2,273.1 / 7,101.8 |
| | `c2b271c` | 15 | 12 / 15 | 1건 (`file_cache` 1, `mm_vma` 1) | 32,132.0 | 18.447 / 144.798 | 2,018.7 / 5,881.4 |
| | **`fixed`** | 15 | **14 / 15** | **0건** | **14,341.0** (-55.4%) | **9.711 / 43.502** | **1,918.6 / 4,784.6** |

> 참고: `fixed`에서 `file_cache.requested_bytes` 중앙값이 증가하는 이유(예: Workload 2 기준 `189,669 B` → `723,974 B`)는 노드 하나당 8바이트 필드 읽기를 반복하는 대신 256바이트 노드 전체를 두 번(`512 B`) 일괄 읽기 때문입니다. Workload 1(`2/20`)과 Workload 3(`1/15`)에서 `fixed`가 `rc = 2`로 끝난 소수 사례는 모두 메이플 트리가 아닌 백그라운드 파일 페이지 캐시의 `page cache owner mismatch`(`file_cache_index` 단계) 때문이며, 메이플 트리 관련 오류는 전 워크로드에서 0건입니다. 또한 `file_cache` 단계와 프로세스 간 동시성 특성상 `live_drift` 자체를 0건으로 없애지는 않고(Workload 2 기준 실행 26/30회에서 중앙값 2건, p95 10.2건, 최대 15건의 `live_drift` 관측), 이를 정적 파싱 실패(`rc = 2`)로 오인하지 않도록 분리합니다.

#### 3. 추가 환경 및 회귀 테스트 검증

- **WSL2 리눅스 `6.18.33.2-microsoft-standard-WSL2`**: 유휴(`n = 15`) 및 VMA 경합(`n = 30`) 교차 측정에서 `file_cache.read_calls` 중앙값이 유휴 `131,130`(`c2b271c`) → **`105,626`**(`fixed`), 경합 `123,989` → **`102,376.5`**로 감소했습니다. 유휴 상태에서 `live_drift`가 발생한 실행 비율은 `15/15` → **`3/15`**로 낮아졌습니다.
- **리눅스 `5.15.0-203-generic` (`mm_rb` 레드-블랙 트리 폴백 경로)**: VMA 탐색 `3/3` 실행에서 트리 관련 오류 `0`건을 확인했습니다(`rc = 2`는 `--extended`의 `BTF type unavailable: folio` 때문).
- **단위·결함 주입 테스트 및 정적 검사**: 동시 노드 폐기, RCU 재할당, 제자리 변이, `XA_RETRY_ENTRY`/`XA_ZERO_ENTRY`, 비루트 `| 0x4` 포인터 태그, `mr64.meta.end` 경계, 자기 VMA 경합(`vma_at_maple`)을 검증하는 결정적 테스트 6종을 추가해 작업공간 전체 `205`개 테스트(`kerneldump` 111개, `poddump` 94개)와 호스트·`x86_64-unknown-linux-musl` 대상 `cargo clippy -- -D warnings`, `cargo fmt --check`를 경고 0건으로 통과했습니다.
