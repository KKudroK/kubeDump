# 원본 수집기 기준선

`kubeDump` 이식 전의 단독 수집기 빌드와 검증 결과다. 비교 기준 커밋, 빌드 대상, 실행 파일 SHA-256, 테스트 수, CLI 종료 코드는 [results.json](results.json)에 기록한다.

| 원본 수집기 | 커밋 | 버전 | 기존 테스트 |
|---|---|---|---|
| PodDump | `75035bb0825788e7a7aff68ec61a767334364ce8` | 0.5.0 | 94개 통과 |
| KernelDump | `50a3e6d0ff62ad32bc75cc7cdf122a68d787de4b` | 1.4.0 | 105개 통과 |

macOS ARM64에서 각 저장소의 vendor 파일 체크섬을 확인하고 Rust 1.97.1로 교차 빌드했다. 두 바이너리의 ELF 헤더와 동적 섹션을 확인해 x86-64 정적 실행 파일임을 검증했다. 테스트와 수집은 QEMU x86-64의 Ubuntu 게스트, Linux 6.8.0-142, K3s v1.36.5+k3s1, ext4에서 실행했다. PodDump의 실제 UID 및 PID를 요구하는 `live_identity_negative_controls` 테스트도 합성 Pod를 기동한 뒤 별도로 통과했다.

## 수집 결과와 비교 기준

- **PodDump**는 애플리케이션과 샌드박스의 ELF Core 2개를 발행하고 코드 `0`으로 종료했다. 두 코어의 SHA-256을 manifest와 대조했다. 애플리케이션이 보고한 가상 주소를 ELF `PT_LOAD` 파일 오프셋으로 변환해 고정 시드로 생성한 4,096바이트가 전부 일치함을 확인했다. 표준 출력은 컨테이너 및 PID 트리와 `Result: COMPLETE`, `Processes: 2/2`, `Output`, `Manifest`를 포함했다.
- **KernelDump 기본 및 확장 모드**는 모두 `complete_for_policy`와 코드 `0`을 반환했다. 미처리 및 읽기 불가 바이트는 양쪽 모두 0이었다. LiME의 헤더·주소·오프셋·바이트 수와 `ranges.jsonl`을 대조하고 각 범위, 전체 LiME, 범위 기록의 SHA-256을 확인했다. 확장 모드에서는 `extended_linked_tmpfs` 참조가 가리키는 물리 주소에서 합성 파일의 4,096바이트가 일치했다.
- **CLI**의 도움말과 버전은 코드 `0`으로 표준 출력에 나왔다. 누락·잘못된 인자, 이미 존재하는 출력 경로, 미발견 Pod는 코드 `1`과 표준 오류 메시지를 반환했다. 커널 기본 모드는 리다이렉션에서 진행률 줄 없이 최종 JSON을 내보냈다. 확장 모드에서는 최종 JSON을 파일에 리다이렉션하고 표준 오류를 의사 터미널에 연결해 `PFN scan`과 `Acquisition synced`를 확인했다. 두 최종 JSON 모두 `verified: true`, `verification_mode: fast_structural`, `payload_hash_verified: false`를 보고했다. 전체 해시 대조는 수집 후 [검증 스크립트](verify.py)에서 수행했다.
- **부분 수집**은 원본에 포함된 고정 입력 테스트로 확인했다. 예를 들어 PodDump의 `durable_elf_with_read_gaps_is_partial_and_keeps_partial_name`은 읽기 누락이 있는 ELF를 `.core.partial`로 보존하는지 검증한다. 라이브 회차에서는 정상 완료를 관측했다.

이식 후에는 동일한 고정 입력의 검사 결과, 산출물 스키마, 수집기별 출력 채널과 종료 코드를 비교한다. 라이브 수집에서는 확인된 메모리 패턴과 참조, 수집 정책, 산출물 구조를 비교한다. 라이브 실행마다 PID, 주소, 범위 수, 총 바이트 수와 해시는 달라질 수 있다.

## PodDump 이식 검증

같은 x86-64 K3s 노드에서 합성 Pod를 원본 `poddump`와 내부 작업자 `kubedump __pod`로 순서대로 수집했다. 두 실행 모두 코드 `0`과 코어 2개를 반환했다. Pod와 컨테이너 식별 정보, PID 및 시작 시각, 매핑 선택, 누락 판정, 고정 메모리 패턴 4,096바이트가 일치했다. 경과 시간과 출력 경로를 제외한 결과 트리도 일치했다.

이식한 원본 테스트 94개를 Linux에서 실행했다. 실제 UID와 PID를 넘긴 식별 테스트 및 읽기 누락을 주입한 부분 코어 테스트를 별도로 통과했다. 작업자의 manifest는 PodDump의 기준 리비전과 실제 `kubedump`의 SHA-256을 기록했다.

## 재현

각 원본 저장소의 고정 커밋에서 다음을 실행한다. macOS ARM64에서 교차 빌드할 때는 설치된 `x86_64-unknown-linux-musl` 타깃과 `CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld`를 사용했다.

```sh
python3 scripts/build_release.py --check-vendor
cargo build --release --offline --locked --target x86_64-unknown-linux-musl
cargo test --release --offline --locked --target x86_64-unknown-linux-musl --no-run
```

지원 Linux 노드로 실행 파일과 마지막 명령이 출력한 테스트 바이너리를 복사한다. 테스트는 해당 노드에서 두 바이너리를 각각 `sudo <테스트 실행 파일> --test-threads=1`로 실행한다. 수집용 작업 폴더에는 `bin/poddump`, `bin/kerneldump`, `bin/poddump-tests`, `evidence/`를 준비한다. 합성 Pod를 배치하고 준비된 Pod에서 다음 정보를 얻는다. [fixture.yaml](fixture.yaml)

```sh
sudo k3s kubectl apply -f fixture.yaml
k() { sudo k3s kubectl -n kubedump-baseline "$@"; }
k wait --for=condition=Ready pod/memory-fixture --timeout=180s
uid=$(k get pod memory-fixture -o jsonpath='{.metadata.uid}')
cid=$(k get pod memory-fixture -o jsonpath='{.status.containerStatuses[0].containerID}')
cid=${cid#containerd://}
pid=$(sudo k3s crictl inspect "$cid" | python3 -c 'import json,sys; print(json.load(sys.stdin)["info"]["pid"])')
k logs memory-fixture > evidence/fixture-log.json
python3 -c 'import json,sys; print(json.dumps(dict(uid=sys.argv[1], pid=int(sys.argv[2]), container_id=sys.argv[3])))' \
    "$uid" "$pid" "$cid" > evidence/fixture-identity.json
sudo env PODDUMP_TEST_UID="$uid" PODDUMP_TEST_PID="$pid" \
    ./bin/poddump-tests --exact identity::tests::live_identity_negative_controls
sudo ./bin/poddump --pod "$uid" --output evidence/pod
sudo ./bin/kerneldump --output evidence/kernel-default
sudo ./bin/kerneldump --output evidence/kernel-extended --extended
```

각 수집 명령의 표준 출력, 표준 오류, 종료 코드를 기록한다. 산출물과 실행 파일을 함께 보관한 작업 폴더를 인자로 주면 Python 3.11 이상에서 해시, 파일 구조와 합성 바이트를 검증할 수 있다.

```sh
python3 docs/baseline/verify.py /path/to/baseline-workdir
```
