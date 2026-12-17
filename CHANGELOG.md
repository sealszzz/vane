# Changelog

## 0.2.11

- Reserve PROXY v2 headroom on listeners that use it. A selected header no longer moves the buffered ClientHello.
- Reject direct listener self-targets during configuration validation.
- Default new installations to TCP port 443. Keep existing configurations and provide a combined TCP/UDP example.
- Fix QUIC first-flight ordering and misdelivery of standalone 0-RTT on reused tuples. Rejected probe packets no longer refresh pending activity.

## 0.2.10

- Drain bytes already queued on a failed TCP socket across relay buffer limits (`EPOLLERR` / write failure), then finish the surviving write half while keeping the surviving read half bounded until its peer closes or the half-close idle timeout expires.
- Select the configured TCP fallback as soon as the bytes disprove a suspected ClientHello (including `VANE_PROBE_MALFORMED` before the declared TLS record length arrives), preventing random prefix collisions on encrypted non-TLS protocols such as Snell.

## 0.2.9

### UDP / QUIC PMTU fidelity

- Use `IP_PMTUDISC_PROBE` and `IPV6_PMTUDISC_PROBE` on public and upstream
  UDP sockets, including IPv4-mapped traffic on dual-stack sockets. Probe
  mode avoids cached path MTU limits for forwarded probes. Use `DO` when
  the kernel rejects the probe option.
- Treat `EMSGSIZE` as loss of the oversized datagram and keep the upstream
  socket even before the first reply. Continue sending queued datagrams
  after a PMTU drop, including a short final segment from a GRO aggregate.
- Check socket modes and PMTU error handling in the UDP regression tests.

## 0.2.8

### Release integrity fixes
- Corrected GRO zero-copy receive staging for large segment sizes: the sender
  and receiver now use one shared per-train capacity calculation, and a GRO
  packet spanning multiple output slots is staged along with its successors
  before the downstream queue can overwrite input buffers.
- Allowed release-version headings in CHANGELOG.md while keeping VERSION as
  the sole release-version source in application code and other release files.

### UDP / QUIC Performance & Reliability
- Rewrote upstream UDP receive hot path (`udp_receive_upstream`) to use zero-copy batched `recvmmsg()` directly into `down_storage` with connected-socket metadata (`IP_RECVTOS` / `IPV6_RECVTCLASS` + `UDP_GRO` without unused `IP_PKTINFO`) and level-triggered `EPOLLIN`, counting all consumed datagrams (including truncated ones) against `UDP_UPSTREAM_RECEIVE_QUANTUM` to preserve per-flow fairness while eliminating per-packet `recvmsg()`, per-packet `vane_monotonic_ms()`, and every-64-packet `epoll_ctl(EPOLL_CTL_MOD)` overhead.
- Removed `EMSGSIZE` from `udp_gso_error_disables()` so a single low-MTU client falls back per datagram instead of permanently disabling GSO for the entire worker/flow (preserving 0.2.7 default PMTU discovery policy).
- Aligned `rx_storage` / `down_storage` slot stride to `65536` bytes (`UDP_PACKET_STRIDE`), skipped zero-value `IP_TOS`/`IPV6_TCLASS` control messages, avoided redundant `memset(mmsg)` in `prepare_down_message()`, checked `flow->gso_enabled` before rebatching, checked `pending_limit` before capacity reclaim and removed side-effectful `O(N)` unconfirmed-flow eviction in `udp_flow_insert()` (keeping expiry-based reclamation and capacity rejection; non-Initial 5-tuple floods still consume `udp_flow_limit`), and fixed `udp_next_power_of_two()` high-bit overflow.
- Added lightweight QUIC v1/v2 0-RTT ingress recognition (`vane_quic_looks_like_zero_rtt()`) when protocol rules are active so reordered 0-RTT packets arriving before Initial enter `PENDING` probe (within `pending_limit`, byte/slot, and timeout bounds) instead of falling back immediately, and prioritized QUIC Initial packets in `udp_probe_append()` by evicting buffered non-Initial datagrams when probe slots or bytes are full.

### Protocol, TCP & Runtime Hardening
- Validated QUIC Initial `(version, dcid, scid, token)` context in `collect_datagram()` before key derivation/AEAD decryption to block coalesced multi-DCID CPU amplification, read Initial frame types as RFC 9000 varints, rejected empty Initial payloads and forbidden `0x1d` frames, verified reserved bits post-AEAD, and cleansed remaining temporary key/AAD/stream buffers.
- Rejected leading-dot and consecutive-dot SNI labels in `tls_parser.c` and started wildcard matching at index 1 in `route.c`; added null-pointer checks in `vane_tls_parse_records()`; validated `vane_proxy_transport` enum in `proxy_protocol.c`.
- Ignored `SIGPIPE` at startup, removed hardcoded `mallopt(M_ARENA_MAX, 2)`, added `EAGAIN` retry and 108-byte abstract socket support in `notify_ready()`, guarded TCP `accept4()` and upstream `socket()` against `EMFILE`/`ENFILE`/unopened `idle_fd` spin via temporary listener pause with 200ms backoff, masked `EPOLLRDHUP` during TCP buffer backpressure, and hardened `parse_port()`, `config.c` SNI/target validation (rejecting `"*."` wildcard rules), `json_validate.c` capacity doubling, and `log.c`.

## Current release

- Keep control-only QUIC Initials on the established upstream when a client
  uses a rotated destination connection ID. Check the packet against the
  active Initial keys before forwarding the datagram.

## Previous TCP and UDP forwarding fixes

- Start the TCP half-close timer when FIN arrives, including after a long
  idle period. Read the clock for relay activity only after half-close and
  read the original destination address only for PROXY v2 targets.
- Preserve datagram boundaries across the unsent portion of a UDP GRO train
  when upstream GSO fails, including short tails and per-datagram PROXY v2.
- Reuse the UDP flow lookup across classification and rebatching. Use small
  iovec arrays for individual upstream datagrams.
- Document ECH outer-name routing and put route precedence in one table.
- Route short non-TLS TCP prefixes as soon as the available bytes rule out
  TLS. Read each endpoint once per readiness event, including half-close.
- Receive upstream UDP data directly into a downstream batch slot, moving
  only split trains when needed. Reuse public receive descriptors across calls.
- Parse a single contiguous QUIC CRYPTO frame from the decrypted payload.
- Recognize QUIC v2 Retry, Initial and Retry with a cleared QUIC Bit, and
  Initial packets after other length-bearing packets in a coalesced datagram.
  Retain the negotiated v1 or v2 version on the observed server Initial CID
  alias and batch packets up to the next receive-side classification point.
- Keep the socket, source port, and error history when UDP reclassification
  resolves to the same upstream address and PROXY v2 setting. Release the
  completed probe slot even if forwarding its buffered datagrams fails.
- Preserve UDP DSCP and ECN when an upstream uses IPv4-mapped IPv6 notation.

## Previous TCP and QUIC routing fixes

- Preserve TCP ET read progress when a full probe buffer transitions to
  upstream connect, before PROXY headroom changes the logical buffer limit.
- Enforce the logical TCP read limit even when an earlier probe allocation
  is larger, preserving bounded relay work and buffer accounting.
- Track the first observed server Initial SCID as well as the first Retry
  SCID, preserving legitimate QUIC v1/v2 Initial continuations on the same
  upstream socket. Retire both aliases when a new connection takes over.
- Ignore later conflicting server Initial/Retry CID updates; arbitrary
  unobserved client DCID changes still require classification.
- Avoid redundant flow hashing for adjacent equal-key UDP datagrams during
  worker-local rebatching.
- Add no-new-write TCP probe-transition tests and process-level QUIC CID
  continuation tests, including Retry and GRO/rebatch paths.

## Previous maintenance release

- Flush TCP relay data in the current readiness callback; request EPOLLOUT only
  for queued data, and recheck ET read readiness after draining a full buffer.
- Share the relay flushing and half-close transition path between endpoints.
- Bound each upstream UDP receive turn to 64 receive results or 1 MiB and rearm
  ET readiness before yielding, preserving progress without another packet.
- Extract only new QUIC CRYPTO frames during a pending probe and reuse its
  contiguous assembly buffer; sparse gaps do not enlarge that buffer.
- Validate contiguous overlapping CRYPTO frames before accepting ClientHello.
- Allocate cross-record TLS assembly only after complete record payloads cover
  the declared handshake, avoiding repeated allocations on partial input.
- Add fragmentation, conflicting overlap, ET quantum, and large TCP backpressure
  regressions, including stripped release and cross-architecture packaging gates.
- Keep the configuration schema, routing policy, capacity tiers, UDP PROXY v2,
  installer, uninstaller, and immutable release workflow unchanged.

## Previous maintenance release

- Fixed installation rollback so failures before old files are backed up never
  remove the previous installation; incomplete restores retain their backups.
- Announce systemd readiness only after every listener worker initializes, and
  wait for that notification before committing an activated upgrade.
- Drop unrelated new Initial candidates while a UDP side probe is pending.
- Keep four retired QUIC Initial identities for up to two minutes per flow so
  recent delayed handshakes cannot revert a completed target switch.
- Continue draining UDP responses after recoverable receive errors, with a
  bounded error budget and explicit epoll rearming when yielding.
- Preserve ordinary sendmmsg batching after GSO compatibility fallback, including
  short tail segments, partial sends, and backpressure handling.
- Reject IPv4-mapped IPv6 listener notation instead of accepting overlapping
  aliases of an IPv4 listener.
- Added targeted rollback, readiness, reclassification, receive-error, and
  downstream batching regressions.

## Previous maintenance

- Made published releases immutable: publishing is restricted to the default
  branch, existing tags may only be reused at the same source commit, and an
  existing GitHub release is never edited or overwritten.
- Removed the UDP integration-test startup race by probing the complete UDP
  forwarding path before running assertions.
- Added the project MIT license, third-party notices, exact dependency revision
  manifests, and upstream license files to release packages.
- Extended release consistency and package verification gates to enforce the
  new publication and licensing invariants.

## Previous release

- Kept UDP upstream error history across successful local `sendmsg` calls;
  only a real upstream response or a deliberate upstream replacement clears the
  error state, preventing asynchronous `ECONNREFUSED` storms from defeating
  warning suppression when a previously healthy UDP backend restarts.
- Added client, target, and local source addresses to unconfirmed UDP upstream
  failure logs so a refused backend can be distinguished from SNI routing errors.
- Bounded public TCP accept and UDP receive work per event-loop turn while
  keeping established relay sockets edge-triggered, preventing admission storms
  from monopolizing a worker.
- Switched only public admission sockets to level-triggered epoll so bounded
  work can safely yield without losing an edge.
- Made QUIC Initial probing incremental: each newly buffered datagram is
  decrypted once while Initial protection, packet-number state, and decrypted
  payloads live for the bounded probe lifetime; reassembly uses those retained
  plaintext payloads without repeating cryptography.
- Rejected RFC-invalid sub-1200-byte client Initial datagrams before expensive
  QUIC cryptographic processing.
- Changed the installed systemd service to `Restart=always` so an external
  SIGTERM from a resource guard is followed by automatic service recovery.
- Fixed persistent UDP fallback misclassification when a non-Initial datagram
  arrived before a delayed or reordered QUIC Initial.
- Added a reversible active-flow QUIC reprobe state that keeps the established
  upstream socket and forwards unrelated old-connection traffic while matching
  candidate long-header packets are classified.
- Tracked exact QUIC Initial connection identity and observed server Retry
  packets so legitimate Retry continuations stay on the established path
  without treating arbitrary same-SCID connections as equivalent.
- Swapped upstream sockets only after the replacement socket was fully opened,
  connected, and registered with epoll; stale events are rejected by a new
  generation token.
- Covered ordinary receive, recvmmsg rebatching, and UDP GRO aggregate paths so
  no active-flow fast path can bypass reclassification.
- Preserved the old flow after malformed, incomplete, timed-out, denied,
  unroutable, or resource-limited reprobes instead of letting untrusted packets
  tear it down.
- Added unit and process-level regressions for fallback recovery, same-tuple SNI
  changes, denied and malformed Initial rollback, and QUIC connection identity
  handling.

## Earlier release

- Preserved the worker-owned epoll architecture and wire behavior.
- Deferred client FIN propagation until a nonblocking upstream TCP connect had
  completed.
- Disabled UDP GSO after path or kernel compatibility failures instead of
  retrying the same failing offload on every packet batch.
- Treated UDP `ENOBUFS` as backpressure without an unnecessary per-datagram
  retry pass.
- Reused QUIC Initial protection keys across datagrams in one probe.
- Removed the same-version release replacement path and the build-time
  pkg-config dependency.
- Added focused UDP GSO fallback tests.

## Initial release

- Added pass-through TCP TLS and UDP QUIC SNI routing for Linux.
- Added exact, wildcard, `none`, `any`, fallback, and drop routes.
- Added strict JSON configuration validation and optional PROXY protocol v2.
- Added QUIC v1/v2 Initial parsing with bounded CRYPTO reassembly.
- Added worker-owned epoll data paths, UDP GRO/GSO, and bounded flow capacity.
- Added connected UDP flow preservation across short idle periods.
- Added correct bidirectional TCP half-close handling and inactive half-close
  cleanup.
- Added AMD64 x86-64-v3 and ARM64 release builds with static AWS-LC and json-c.
- Added package checksum verification, embedded source archives, and a hardened
  systemd installer with rollback support.
