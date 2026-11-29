# kubeDump
A Pod-centric memory acquisition tool for memory forensics in Kubernetes

## Linux 빌드

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release --offline --locked --target x86_64-unknown-linux-musl
```

실행 파일은 `target/x86_64-unknown-linux-musl/release/kubedump`에 생성됩니다. PodDump는 Linux에서 내부 Pod 작업자 모드로 실행할 수 있습니다. 이식 결과는 [원본 수집기 기준선](docs/baseline/README.md)과 비교합니다.
