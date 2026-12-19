# Changelog

What each release changed for a consumer. Every release is tagged `v<VERSION>`
and `go/v<VERSION>`, and the pull requests named here carry the full evidence.
Within 0.x a minor release may break consumers
([versions and releases](docs/versions-and-releases.md)).

## 0.16.1 (2026-12-19)

Suppress stderr log spam for bare expected control statuses in the Go module
runtime. The C libraries, wire, layout, and contract versions are unchanged.

- **Fixed, Go.**
  - `go/ring` `runHandler` no longer logs `"module stage ... failed with status ...: no detail"`
    when a handler returns bare `ModuleStatusCancelled` or
    `ModuleStatusCapabilityAbsent` with an empty detail body (ordinary control
    flow such as idle long-poll completion or unserved capabilities). Non-empty
    detail bodies and all failure statuses continue to be logged.

## 0.16.0 (2026-12-16)

Native C D16 OTLP telemetry exporter, shared-library/version ABI support, and
pure-reference Go module cleanup (#34). The ring wire, layout, and contract
versions are unchanged.

- **Added, C.**
  - Native C D16 OTLP/HTTP JSON `/v1/logs` telemetry exporter library
    (`<ouroboros/telemetry_otlp.h>`, `ouro_telemetry_otlp_build_json`,
    `ouro_telemetry_otlp_drain`, `ouro_telemetry_otlp_run`) and standalone
    `ouroboros-ring-otlp` C CLI binary (`c/tools/ouroboros_ring_otlp.c`).
  - `<ouroboros/version.h>` (`OURO_VERSION_MAJOR/MINOR/PATCH/STRING`,
    `ouro_version_string()`), `<ouroboros/export.h>` (`OURO_API`), and
    standard CMake `BUILD_SHARED_LIBS` support with `VERSION`/`SOVERSION`.
- **Breaking, Go.**
  - Removed non-ring utility packages `go/sse`, `go/supervisor`, and the Go
    `go/otlpexport` + `go/cmd/ouroboros-ring-otlp` exporter (replaced by the
    native C `ouroboros-ring-otlp`). `go/` is now strictly the pure-Go
    `go/ring` reference client depending only on `golang.org/x/sys`.

## 0.15.0 (2026-12-16)

Hardening, CMake packaging fixes, typedef collision resolution, deduplication,
and instance-handle APIs across the C libraries (#33). The ring wire, layout,
and contract versions are unchanged.

- **Breaking, C API.**
  - Renamed `ouro_event_t` in `<ouroboros/platform/event.h>` to
    `ouro_evloop_event_t` so `<ouroboros/client.h>` and
    `<ouroboros/platform/event.h>` can be included together.
  - Renamed `ouro_http1_read_fn` in `<ouroboros/connection/http1_server.h>` to
    `ouro_http1_server_read_fn` so `<ouroboros/connection/http1.h>` and
    `<ouroboros/connection/http1_server.h>` can be included together.
  - Changed the default DNS resolver helper name in `http_client.c` from
    `"aimee-kb-resolver"` to `"ouroboros-dns-resolver"` (consumers using a
    custom helper already override it via `ouro_http_client_set_resolver_helper`).
- **Fixed, C.**
  - Fixed `#ifdef WITH_TPM2` -> `#ifdef OURO_WITH_TPM2` in `platform/tpm2.c`
    (which previously left the ESAPI implementation dead code) and split the
    disabled-build stub into `platform/tpm2_stub.c`.
  - Fixed `ouroboros-ring-config.cmake.in` to call `find_dependency(Threads)`,
    `ZLIB`, and `PkgConfig` (`libsecret-1`, `tss2-*`), added
    `POSITION_INDEPENDENT_CODE ON` to `ouroboros-ring` and
    `ouroboros-ring-client`, and updated `ouroboros-{codec,platform,audit}.pc.in`.
  - Added full RFC 8259 JSON string escaping in `connection/otel.c` for
    service/scope/span names and attribute keys/values, and control-character
    escaping in `platform/thread_pool.c`.
  - Hardened `connection/ws.c` (`SIGPIPE`-safe writes via `ouro_socket_write_all`),
    `connection/conn_io.c` (C11 `_Atomic(SSL *)` + `EINTR`/`MSG_NOSIGNAL`),
    `platform/log.c` (`_Atomic int` level), `platform/forensics.c`
    (`_Thread_local` path buffer), `platform/blob_store.c` and
    `platform/hook_token.c` (random hex temp-file suffixes + `O_EXCL`).
- **Added, C.**
  - Non-breaking opaque instance-handle APIs (`*_create`/`*_destroy` + instance
    methods) for `ouro_kek_cache_t`, `ouro_login_throttle_t`,
    `ouro_hook_token_registry_t`, and `ouro_runtime_secret_store_t`; existing
    process-global functions remain as thin wrappers.
  - Added `#ifdef __cplusplus extern "C" { #endif` guards to all 16 top-level
    `<ouroboros/*.h>` ring headers.
  - Added `examples/c-find-package/` demonstrating external `find_package(ouroboros-ring)`.
- **Refactored, C.**
  - Deduplicated `audit/worm_chain.c` onto `ouroboros-codec` SHA-256/HMAC,
    extracted `audit/witness_internal.h`, deduplicated EKU check in
    `connection/mtls_client.c`, and split `connection/pki.c` (`pki_rsa.c`) and
    `connection/http_client.c` (`http_client_parser.c`).
- **Rust.** Aligned `rust/Cargo.toml` crate version with `VERSION` (`0.15.0`).

## 0.14.0 (2026-12-15)

Added portable work-queue thread pool, RFC 6455 WebSocket client, and OIDC
login/PKCE/JWT-ID-token helper (#32).

- **Added, C.** `<ouroboros/platform/thread_pool.h>`, `<ouroboros/connection/ws.h>`,
  and `<ouroboros/connection/oidc_login.h>`.

## 0.13.0 (2026-12-13)

Added Merkle audit witness verification, egress guard, PKI/CSR/mTLS helpers,
TPM2/PKCS#11/libsecret/PAM platform custody, and expanded codec utilities (#30).

- **Added, C.** `ouroboros-audit` witness record/checkpoint/proof/export/offline
  verifier; `ouroboros-connection` `egress_guard`, `http_client`, `http_resolver`,
  `jwt_rsa`, `kek_cache`, `login_throttle`, `mtls_client`, `otel`, `pki`,
  `witness_signer`; `ouroboros-platform` `blob_store`, `event`, `forensics`,
  `pam`, `pkcs11`, `sandbox`, `secret_store`, `tpm2`; `ouroboros-codec` `diff`,
  `merkle`, `pkce`, `schedule`, `shlex`.

## 0.6.0 – 0.12.0 (2026-11-29 – 2026-12-12)

Incremental extraction of portable C11 utilities from `aimee` into
`ouroboros-codec`, `ouroboros-connection`, `ouroboros-platform`, and
`ouroboros-audit` (#21–#29).

- **Added, C.** `ouroboros-platform` (IPC, path, process, proc_mgr, PTY, random,
  log, hook_token, runtime_secret, tcp_forwarder) and `ouroboros-audit` (WORM
  hash-chained log); `ouroboros-codec` (dstr, fnv, gzip, opt, semver, sha256,
  sse, text, time, url); `ouroboros-connection` (breaker, conn_io, envelope,
  http1_server, proxy, retry, server_tls, tcp_listener).

## 0.5.1 (2026-11-28)

Fixes a C linker symbol collision when linking both `libouroboros-ring.a` and
`libouroboros-connection.a` in the same binary.

- **Fixed, C.** Renamed connection deadline/cancellation helpers from
  `ouro_control_{init,init_timeout,check,remaining_ms}` to
  `ouro_io_control_{init,init_timeout,check,remaining_ms}` so
  `ouro_control_init` no longer collides with the ring control region
  initializer in `libouroboros-ring.a`, and added a combined `link_all` test.

## 0.5.0 (2026-11-28)

Adds the portable C11 `ouroboros-codec` and `ouroboros-connection` libraries
alongside the Linux shared-memory ring (#20). The ring wire, layout and
contract versions and the `ouroboros-ring` / `ouroboros-ring-client` C ABIs are
unchanged.

- **Added, C.** `ouroboros-codec` (strict/compat Base64) and
  `ouroboros-connection` (portable TCP/DNS, monotonic deadline/cancellation
  control, HTTP/1, Bearer auth, OpenSSL and native TLS/mTLS backends for Linux,
  macOS and Windows), exported as `ouroboros::ouroboros-codec` and
  `ouroboros::ouroboros-connection` with `ouroboros-codec.pc` and
  `ouroboros-connection.pc`.
- **Portable builds.** `OURO_BUILD_RING` defaults to `ON` on Linux and `OFF` on
  macOS/Windows so cross-platform consumers can build codec and connection from
  the same release.

## 0.4.1 (2026-11-21)

A Rust runtime fix (#18) and a new license (#17). The wire, layout and
contract versions and the C ABI are unchanged.

- **Fixed, Rust.** A stage thread releases its handler before it reports, so
  once `run_module_client` returns, nothing the handler captured is still
  alive. Before, an in-process host that reopened a store right after shutdown
  could find it still held, seen as an intermittent `EAGAIN` on a store lock
  under load. The C runtime joins its handler threads and Go does not tie
  resource lifetime to the handler, so neither was affected.
- **License.** The ring is now Apache-2.0; it was AGPL-3.0.

## 0.4.0 (2026-10-31)

The telemetry consumer is paced, so a busy host no longer wakes it once per
pump (#15).

- **Pacing.** The telemetry region publishes `drain_interval_ns` and
  `idle_after_ns`, taken from reserved space. A consumer that found records
  recently drains on the interval without asking to be woken; an idle one
  sleeps on the doorbell. Defaults 10 µs and 1 ms, set with
  `OURO_TELEMETRY_DRAIN_INTERVAL_US`, `OURO_TELEMETRY_IDLE_AFTER_US` or
  `ouro_host_telemetry_pacing`. The C and Go readers follow them, and so does
  the exporter, unchanged.
- **Cost.** On a Threadripper 3970X with pinned threads, telemetry now adds 5–6
  ns per event instead of 17–30, and the host rings the doorbell 0–2 times in
  2 million events instead of about 30,000.
- **Breaking, C ABI.** `ouro_telemetry_reader_t` gained a field. The wire,
  layout and contract versions are unchanged, and a 0.3.0 host's zeroed fields
  give 0.3.0 behaviour.
- **Gated.** `scripts/check_perf_budget.sh` holds the doorbell-write count of a
  busy consumer under 400. The bench pins its threads and prints
  `telemetry_wakes=`; the host counts `telemetry_wakes`.
- **Fixed.** A `Release` build defined `NDEBUG`, which compiled every `assert`
  out of the C tests and harnesses. They now keep their assertions, and CI
  builds and runs `Release` too.

## 0.3.0 (2026-10-30)

Every event the host stamps is described off the host the moment it is stamped
([D16](spec/decisions.md#d16-tap-telemetry-leaves-the-host-the-moment-an-event-is-stamped), #14).

- **The record and region.** A 128-byte, content-free record per stamped event,
  written before the tap and routing into a ring in its own region. A full ring
  is counted and reported by a gap record, never by blocking.
- **The grant.** `ouro_host_telemetry_enable`, `ouro_host_grant_telemetry`, and
  `telemetry=yes` in a runtime grant file. Attach capability bit 2 hands one
  slot two more descriptors.
- **Readers.** C `ouro_client_attach_telemetry` and `ouro_telemetry_*`; Go
  `ring.AttachTelemetry`, `ConnectTelemetry` and `TelemetryReader`. Rust holds
  the layout only.
- **The reference exporter.** `go/cmd/ouroboros-ring-otlp`, with its core in
  `go/otlpexport`, sends OTLP/HTTP logs and releases records only once the
  collector accepts them. `go/ring` still depends on nothing beyond the
  standard library and `golang.org/x/sys`.
- **Compatibility.** `layout_version` stays 1. A grant file whose `telemetry`
  value is neither `yes` nor `no` is now refused as malformed.

Also: the module-call docs say a service stop must interrupt the client (#13).

## 0.2.0 (2026-10-30)

An idle ring makes no wakeups (#12).

- **Doorbells ([D13](spec/decisions.md#d13-doorbells-idle-ends-sleep-in-the-kernel)).**
  Each end of a queue pair sleeps on an `eventfd` and is signalled only while
  asleep. `ouro_host_wait` (split into `_begin` and `_end` for a locked
  embedding), `ouro_client_wait`, `Client.Wait` and `Client::wait`. The module
  runtimes and callers in all three languages sleep on them, and the runtime's
  accept loop blocks in `poll(2)`.
- **Notifications ([D14](spec/decisions.md#d14-notifications-reach-module-processes-and-callers)).**
  Module processes and concurrent callers deliver subscribed notifications and
  `overflow` to handlers, and can publish on their own slot. The Go concurrent
  caller takes per-kind overflow handlers.
- **Liveness ([D15](spec/decisions.md#d15-liveness-is-the-process-not-a-timer)).**
  A host holding a pidfd on a client releases its slot when the process exits
  and grants it process liveness, so it need not heartbeat. Detach is announced.
  A client watches the host's process too.
- **Compatibility.** The attach request grew to 20 bytes with a `capabilities`
  word, negotiated so either side may be older. `layout_version` stays 1.

## 0.1.3 (2026-10-29)

- **Module client pool.** `ouro_module_client_pool_*` makes many module calls
  at once over a pool of attached clients, waiting no longer than each call's
  deadline (#10). A convenience of the C implementation, not part of the
  contract.
- **Documentation.** `docs/`, with the architecture and a page for each part of
  the ring (#9, #11).

## 0.1.2 (2026-10-28)

Machinery aimee had built on top of the ring moved into it (#8).

- **`ouro_host_attach_local`** attaches a client to a host in the same process.
- **`ouro_capture_flush_fd`** appends a capture stream to a file.
- **Flow-control tests** for block, shed, `control_lost` and `producer_reaped`,
  which until then were tested only in aimee.
- **The dispatch budget:** `c/bench/dispatch.c`, `c/bench/baseline.json` and
  `scripts/check_perf_budget.sh`, now run in CI.

## 0.1.1 (2026-10-27)

- **GCC workaround.** The ring's own build turns off GCC's IPA bit-CP pass,
  which in GCC 15.2 was observed to pass a live count as 0 in a consumer built
  `-Os -flto` (#7). A consumer using the ring's CMake build gets this without
  knowing about it.

## 0.1.0 (2026-10-27)

The ring moved out of aimee as a contract with three reference implementations
held to it (#1).

- **The contract.** `spec/` (requirements R1 to R6, decisions D1 to D12) and
  `vectors/`, generated from the spec and checked against every
  implementation.
- **C.** The host, the client and the module runtime, as `libouroboros-ring`
  and `libouroboros-ring-client`, with an installed CMake package and
  pkg-config files. Owned in-process module services (#3).
- **Go and Rust.** Clients, module callers and module runtimes; pure Go with no
  cgo, and Rust depending only on `libc`.
- **Releases** are cut from `VERSION` on `main` (#6). Nothing in the repository
  builds, tests or runs against another project (#5).
