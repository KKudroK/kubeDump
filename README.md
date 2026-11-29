# kubeDump
A Pod-centric memory acquisition tool for memory forensics in Kubernetes

## Linux 빌드

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release --offline --locked --target x86_64-unknown-linux-musl
```

실행 파일은 `target/x86_64-unknown-linux-musl/release/kubedump`에 생성됩니다. 현재 빌드는 공개 CLI의 인자 검증과 Pod·커널 수집 모드 진입까지 지원합니다. 수집 이식 검증에는 [원본 수집기 기준선](docs/baseline/README.md)을 사용합니다.
