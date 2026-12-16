# ouroboros-ring

A local shared-memory message ring between separate programs on one host. One
**host** owns the memory, admits clients and routes typed events; each admitted
**client** maps only its own queue pair and a shared payload arena. It is a
contract first: anyone may implement it in any language. It stands on its own:
nothing here builds, tests or runs against another project.
[aimee](https://github.com/RakuenSoftware/aimee), where it began, is one consumer
and pins a release of it like any other.

- **The contract** is [`spec/`](spec/README.md) plus the frozen numbers in
  [`vectors/`](vectors/). It states what every implementation must do, with
  numbered requirements (R1 to R6).
- **The reference implementations** below are usable as they are and are held
  to the contract by the same vectors and conformance checks a new
  implementation would be. None links, imports or generates from another.
- **The documentation** in [`docs/`](docs/README.md) explains how it works:
  the [architecture](docs/architecture.md), attach and admission, routing and
  flow control, module calls, arena payloads, capture, telemetry, conformance,
  versions, performance and configuration. What each release changed is in the
  [changelog](CHANGELOG.md).

## Implementations

| Path | Language | What it is | Proven by |
|---|---|---|---|
| [`c/`](c/) | C11, POSIX/Linux, macOS, Windows | Five modular C11 libraries: `libouroboros-ring` / `libouroboros-ring-client` (Linux shared-memory ring, host, client, module runtime, conformance host), `libouroboros-codec` (Base64, SHA-256, FNV-1a, Merkle, diff, gzip, PKCE, semver, shlex, SSE, URL, RFC 3339 time), `libouroboros-connection` (TCP/TLS/mTLS/HTTP/1.1/WebSocket/OIDC/PKI/envelope/OTLP/breaker/throttle/KEK cache), `libouroboros-platform` (IPC, process/PTY, event loop, thread pool, sandbox, blob store, hook tokens, runtime secrets, PAM/PKCS#11/libsecret/TPM2), and `libouroboros-audit` (WORM hash-chained audit log and Merkle witness verification) | `c/tests/` (47 test suites, also under ASan/UBSan and TSan); dispatch overhead within `c/bench/baseline.json` |
| [`go/`](go/) | Go, no cgo | Client, module caller and module runtime: `github.com/RakuenSoftware/ouroboros-ring/go/ring` | `go test ./...` with `CGO_ENABLED=0`; `scripts/check_go_no_cgo.sh` |
| [`go/cmd/ouroboros-ring-otlp/`](go/cmd/ouroboros-ring-otlp/) | Go | The reference telemetry exporter (D16): the one process a host grants its telemetry ring, sending every record to an OTLP collector. In the Go module, so a consumer builds it at the ring release it already pins; the `ring` package imports none of its OpenTelemetry dependencies | `go test -race`; `TestExportFromCHost` against the C host; `scripts/check_go_no_cgo.sh` keeps OpenTelemetry out of `go/ring` |
| [`rust/`](rust/) | Rust 2024 | Client, module caller and module runtime: crate `ouroboros-ring`, depending only on `libc` | `cargo test`; `rust/tests/c_host_conformance.rs` against the C host |

The host exists only in C. The Go and Rust implementations are clients
(`scripts/check_single_host.sh`), so their agreement with the C host is evidence
about the contract rather than one codebase agreeing with itself.

## Versions

`VERSION` is the release of this repository, in semver: within 0.x a minor bump
may break consumers, from 1.0 only a major bump may. A change to `VERSION` on
`main` is tested and tagged `v<VERSION>` (and `go/v<VERSION>` for the Go module)
by `.github/workflows/release.yml`; a tag is never moved. Consumers name a
release or a compatible range, never a commit. The contract carries its own
versions, frozen in `vectors/layout_vectors.tsv`: `version.spec`,
`version.layout`, `version.wire` and `version.amod`. A host and client negotiate
the wire version at attach.

## Building and testing

```sh
# C: libraries, the conformance host and the tests
cmake -S c -B build/c && cmake --build build/c && ctest --test-dir build/c
cmake -S c -B build/c-tsan -DOURO_TSAN=ON && cmake --build build/c-tsan && ctest --test-dir build/c-tsan -R arena_tsan

# Go
(cd go && CGO_ENABLED=0 go test ./...)
scripts/check_go_no_cgo.sh

# Rust, then the Rust client against the C host
(cd rust && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test)
(cd rust && OURO_CONFORMANCE_HOST=$PWD/../build/c/ouroboros-ring-conformance-host \
    cargo test --test c_host_conformance -- --ignored --test-threads=1)

# Dispatch overhead against the committed ceiling (needs an optimized build)
scripts/check_perf_budget.sh build/c

# The contract's own checks
python3 vectors/check_vectors_current.py
scripts/check_single_host.sh
```

Unix socket paths are limited to 108 bytes; run the tests with a short `TMPDIR`.

## Using it

- **C:** `cmake --install` provides `ouroboros-ring`, `ouroboros-ring-client`,
  `ouroboros-codec`, `ouroboros-connection`, `ouroboros-platform`, and
  `ouroboros-audit` as CMake packages (`find_package(ouroboros-ring)`, targets
  `ouroboros::...`) and pkg-config files (`ouroboros-*.pc`). See
  [`examples/c-find-package/`](examples/c-find-package/) for a minimal
  standalone consumer. Individual libraries and optional backends can be
  toggled via CMake options (`OURO_BUILD_RING`, `OURO_BUILD_CODEC`,
  `OURO_BUILD_CONNECTION`, `OURO_BUILD_PLATFORM`, `OURO_BUILD_AUDIT`,
  `OURO_WITH_OPENSSL`, `OURO_WITH_NATIVE_TLS`, `OURO_WITH_PAM`,
  `OURO_WITH_LIBSECRET`, `OURO_WITH_PKCS11`, `OURO_WITH_TPM2`,
  `OURO_WITH_SQLITE3`). Headers are `<ouroboros/*.h>` (all C++-safe with
  `extern "C"`); every public name is prefixed `ouro_` / `OURO_`. A host that
  runs some of its own clients attaches them with `ouro_host_attach_local`
  (`<ouroboros/local_attach.h>`), can persist a capture stream with
  `ouro_capture_flush_fd`, and can make many module calls at once over a pool
  of those clients (`ouro_module_client_pool_*` in
  `<ouroboros/module_client.h>`). Large payloads:
  [`docs/arena-payloads.md`](docs/arena-payloads.md).
- **Go:** `go get github.com/RakuenSoftware/ouroboros-ring/go@v<VERSION>`, then
  import `github.com/RakuenSoftware/ouroboros-ring/go/ring`.
- **Rust:** `ouroboros-ring = { git = "https://github.com/RakuenSoftware/ouroboros-ring", tag = "v<VERSION>" }`
  (crate path `rust/`).

## License

Apache-2.0. See [LICENSE](LICENSE).
