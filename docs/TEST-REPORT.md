# Test Report — shadowpass stage 1 and phase 3

All commands run in the worktree with `RUSTC_WRAPPER=$HOME/.local/bin/sccache`
(rustc 1.103.0-nightly). Final gate summaries are kept in
`experiments/evidence/gates-stage1-fix.log`; e2e, stability, negative-proof
and perf outputs are in `experiments/evidence/e2e-stage1-fix.log`,
`experiments/evidence/e2e-stability.log`,
`experiments/evidence/e2e-negative-proxy-exclusion.log` and
`experiments/evidence/perf-results-stage1.json`. Phase 3 (domain failure records,
JSONL persistence, `cache export`) adds `experiments/evidence/gates-phase3.log`,
`experiments/evidence/e2e-phase3.log`, and refreshed podman logs
(`experiments/evidence/podman-e2e.log`, `experiments/evidence/podman-e2e-negative.log`).
Phase 4a (plaintext HTTP/1.x first-packet probe, safe first-byte replay gate,
`proto=http` export records) adds `experiments/evidence/gates-phase4a.log`,
`experiments/evidence/e2e-phase4a.log`, `experiments/evidence/e2e-phase4a-negative.log`,
and refreshes `experiments/evidence/podman-e2e.log`.

## 1. Quality gates

| Gate | Command | Result | Evidence |
| --- | --- | --- | --- |
| Formatting | `cargo fmt --all -- --check` | PASS | exit 0, no diff |
| Lint | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | PASS | exit 0 |
| Tests (debug) | `cargo test --workspace` | PASS | 127 lib unit + 4 `cli_firewall` integration + 20 `integration` = 151 tests; 0 failed |
| Tests (release) | `cargo test --workspace --release` | PASS | same 151 tests; 0 failed |
| Release build | `cargo build --workspace --release` | PASS | exit 0; `target/release/shadowpass`, `target/release/sp-mock` |
| Dependencies unused | `cargo machete` | SKIP | `error: no such command: machete`; tool is not installed on this host and is not claimed as passed |
| Netns e2e (release) | `bash scripts/e2e-netns.sh` | PASS | exit 0; `E2E SUMMARY: PASS=21 FAIL=0 SKIP_OPTIONAL=2` (19 cases + SIGTERM table cleanup + control-socket cleanup); phase-4a log `experiments/evidence/e2e-phase4a.log` |
| Netns e2e stability (release) | 5 consecutive `bash scripts/e2e-netns.sh` runs | PASS (5/5, stage 1) | every run RC 0 with `E2E SUMMARY: PASS=19 FAIL=0 SKIP_OPTIONAL=2`; summary and per-run logs in `experiments/evidence/e2e-stability.log`. Phase 3 re-ran the extended suite once (`PASS=20 FAIL=0`, `experiments/evidence/e2e-phase3.log`); phase 4a re-ran the extended suite once (`PASS=21 FAIL=0`, `experiments/evidence/e2e-phase4a.log`) plus the bounded negative HTTP replay proof; the stability loop was not repeated for the new case. |
| Podman e2e (default runtime) | `bash scripts/podman-e2e.sh` | SKIP (rc=77) | host crun 1.14.4 cannot create containers (relative-mount bug); image build passes, container probe exits 127; recorded in `experiments/evidence/podman-e2e.log` |
| Podman e2e (runtime override) | `SP_PODMAN_RUNTIME=$HOME/.cache/crun-1.21 bash scripts/podman-e2e.sh` | PASS | `SUMMARY pass=32 fail=0`, `PODMAN_E2E OK host_checks=4 container_pass=32 container_fail=0`, host state unchanged; same log |
| Podman e2e negative proof | temporary copy with `capture_ports = [18081]`, same runtime override | PASS (bounded negative) | exit 1, `SUMMARY pass=18 fail=14`, `FAIL direct-accepted-delta`, `PODMAN_E2E FAIL pass=3 fail=1`; `experiments/evidence/podman-e2e-negative.log` |
| Proxy outbound exclusion negative proof | `SP_E2E_NEGATIVE_PROXY_EXCLUDE=1 bash scripts/e2e-netns.sh` | PASS (bounded negative) | with proxy deliberately running as uid 0 (exclusion removed), one request yields `NEGATIVE-PROOF: proxy_uid=0 no_exclude_match accepted_delta=2 curl_rc=0 body=PROXY_TARGET_OK`, proving case 17's `accepted_delta==1` assertion detects re-capture; no storm due bounded single request; log `experiments/evidence/e2e-negative-proxy-exclusion.log` |
| Performance run (release) | `bash scripts/perf-netns.sh --repeats 3 --latency-samples 30 --bulk-seconds 1.0 --conn-seconds 1.0 --concurrency 1,10,100,500` | PASS (measurement; target analysis in PERFORMANCE-REPORT) | exit 0; all groups `verify=True`; results committed at `experiments/evidence/perf-results-stage1.json` |
| Optional Mihomo coexistence | `scripts/e2e-netns.sh` | SKIP | `mihomo not installed (optional per handoff)` |
| UID exclusion live test | `scripts/e2e-netns.sh` case 16 | PASS | maps a second UID (1000) from the user's `/etc/subuid` range with `unshare --user --map-users` + `setpriv`; excluded-UID real traffic bypasses daemon (accepted delta 0, origin OK), root control traffic is captured; conditionally SKIPs only with real environment reason if subuid/`setpriv`/`--map-users` is unavailable |
| cgroup exclusion live test | `scripts/e2e-netns.sh` | SKIP | cgroup exclusion is not implemented in stage 1; not falsely claimed as verified |

`cargo test --workspace` totals: 127 lib unit tests + 4 `tests/cli_firewall.rs`
+ 20 `tests/integration.rs` = 151 tests, 0 failed, in both debug and release
profiles. (`cargo test --list` exact counts: cache 22, cli 4, config 12,
firewall 19, http 6, mock 1, observability 8, platform 6, relay 6, session 14, tls 14,
transparent 3, upstream 12 = 127 unit; `cli_firewall` 4; `integration` 20.)

E2e release tail:

```text
PASS 1 transparent-capture-plain-curl
PASS 2 direct-success-no-proxy
PASS 3 connect-failure-fallback
PASS 4 client-hello-rst-fallback-once
PASS 5 client-hello-fragmentation
PASS 6 early-record-not-duplicated
PASS 7 first-byte-rst-no-fallback
PASS 8 non-tls-behavior
PASS 9 fallback-non200-fail-fast
PASS 10 cache-ttl-reprobe
PASS 11 ipv4-ipv6
PASS 12 bypass-rules
PASS 13 concurrency-close-halfclose-no-leak
PASS 14 duplicate-start-reload-restart
PASS 15 owned-priority-drift-refused-remove-install
PASS 16 uid-exclusion-real-traffic
PASS 17 fallback-proxy-outbound-not-recaptured
PASS 18 domain-cache-export-persist
export sample: {"failure":{..."domain":"http-case19.example.test","target":"198.51.100.30:18095","failure":"reset","proto":"http","last_fallback_ok":true,"cached":true...},"domain":{..."events":1...}}
PASS 19 http-first-packet-fallback-safe-replay
PASS cleanup-sigterm-removes-table
PASS cleanup-removes-control-socket
SKIP optional-mihomo-coexistence: mihomo not installed (optional per handoff)
SKIP optional-cgroup-exclusion: cgroup exclusion is not implemented in this MVP (skuid and SO_MARK only)
E2E SUMMARY: PASS=21 FAIL=0 SKIP_OPTIONAL=2
```

Case 13 flake root cause and harness fixes (review round 4, blocker B3):
- Original flake: `scripts/mock_http_origin.py` used `ThreadingHTTPServer` with the default listen backlog of 5. Case 13 sends 12 concurrent direct requests plus 12 concurrent fallback requests to that Python origin, so occasional accept/connect failures made direct requests fail (`curl (52)`, `requests_delta` 9/10/11). The daemon then safely fell back to the mock proxy, whose outbound socket to `198.51.100.10:18080` had no UID/mark exclusion and was re-captured by the same capture rules, producing a recursive CONNECT storm in the mock proxy statistics. Other cases hid this because proxy mappings pointed to uncaptured ports.
- Harness fix: mock origin server now uses `request_queue_size = 512`, `daemon_threads = true`, `allow_reuse_address = true` (`V4Server`/`V6Server`), so the 12+12 concurrent requests complete 12/12 with zero curl failures and strict assertions unchanged.
- Anti-loop fix/proof: the production model requires the external upstream proxy (e.g. Mihomo) to run under its own UID listed in `firewall.exclude_uids`; the firewall emits `meta skuid 1000 counter return` before capture rules. The mock proxy in e2e now runs as mapped test UID 1000 (same rootless subuid `setpriv` mechanism as case 16), and case 17 routes a fallback request through proxy mapping `198.51.100.30:18091=198.51.100.20:18080` while `198.51.100.30:18091` stays inside the captured CIDR/port set. Assertions require fallback success, daemon accepted delta 1 (client only), direct attempt/connect-failure/fallback attempt/fallback success all delta 1, proxy connect delta 1, target origin requests delta 1, `meta skuid 1000` return counter increasing, and proxy process UID 1000. This proves the proxy outbound connection bypassed capture and did not recurse into the listener.
- Negative validation: with `SP_E2E_NEGATIVE_PROXY_EXCLUDE=1` the proxy runs as uid 0 (no exclusion match); one bounded request to the same target returns `PROXY_TARGET_OK` but daemon `accepted` delta is 2 (recaptured outbound), which would fail case 17's strict `accepted_delta == 1` assertion. `experiments/evidence/e2e-negative-proxy-exclusion.log` records the output; no storm is created because only one request is sent and timeout is bounded.
- Stability: five consecutive release runs all returned `E2E SUMMARY: PASS=19 FAIL=0 SKIP_OPTIONAL=2`; logs and summary are saved in `experiments/evidence/e2e-stability.log`. Optional skips remain Mihomo coexistence (not installed) and cgroup exclusion (not implemented); proxy UID mapping skips conditionally with a real reason only when the second-UID mapping is unavailable.

The netns script re-executes itself under a rootless user+network namespace:
when `/etc/subuid` has a range for the user, `setpriv` exists and
`unshare --user --map-users=0:<uid>:1 --map-users=1000:<subuid>:1 --net` works,
it maps a second UID `1000` for excluded-UID traffic (case 16) and for the mock proxy process itself (case 17); otherwise it falls back to
`unshare -Urn` and records a real environment SKIP reason. It creates/destroys its own peer netns, veth pair, mock servers,
processes and nftables tables under `trap` cleanup. It does not modify the
host network namespace, host routing/nftables/Mihomo config; after the run
the isolated netns is destroyed and no test table remains there. All test
traffic uses loopback and documentation ranges (`198.51.100.0/24`,
`2001:db8::/32`, plus root-loopback `127.0.0.1`/`10.0.0.0/8` deliberately
captured then bypassed inside the test netns).

## 2. Module / test matrix

| Area | Test count | Status | Test names |
| --- | ---: | --- | --- |
| Config | 12 | PASS | `cache_history_and_persistence_defaults`, `rejects_relative_persist_path_and_zero_history`, `defaults_fill_missing_optional_sections`, `parses_valid_example`, `priority_text_roundtrip`, `rejects_bad_priority`, `rejects_bad_table_names_and_capture_rules`, `rejects_bad_upstream_kind_and_auth`, `rejects_invalid_listener`, `rejects_missing_required_fields`, `rejects_port_conflict_between_listener_and_capture`, `rejects_timeouts_zero_and_limits` |
| CLI | 4 | PASS | `config_summary_is_printable_json`, `export_table_renders_domains_and_redacts_on_request`, `parses_required_cli_commands`, `rejects_unknown_commands_and_bad_paths` |
| Platform / original destination | 6 | PASS | `default_excluded_classes`, `original_destination_bad_fd_returns_error_not_panic`, `parse_rejects_short_or_wrong_family`, `parse_v4_sockaddr`, `parse_v6_sockaddr`, `set_mark_bad_fd_returns_error_not_panic` |
| Firewall manager | 19 | PASS | `auto_priority_fails_when_no_safe_value`, `auto_priority_must_be_earlier_than_mihomo`, `auto_priority_prefers_minus_100`, `auto_priority_skips_occupied_and_stays_after_minus_150`, `descriptor_equivalence_accepts_bare_host_addresses_from_nft`, `detects_foreign_table_without_comment`, `fixed_priority_validation`, `generated_ruleset_contains_anti_loop_exclusions_and_capture`, `generated_ruleset_replace_starts_with_delete_and_scopes_cidrs`, `legacy_output_rules_mark_100_and_mihomo`, `lower_bound_tracks_route_chains_and_legacy_nat`, `mihomo_below_dynamic_floor_reports_no_safe_priority`, `occupied_priorities_and_mihomo`, `owned_priority_drift_is_rejected_by_plan_install_and_matching_priority_replaces`, `owned_table_priority_does_not_block_reinstall`, `parses_table_comment_and_output_chains`, `rejects_bad_json`, `spec_from_config_matches_config`, `structure_validation_rejects_external_chain_rule_and_priority_drift` |
| Transparent listener | 3 | PASS | `bind_two_loopback_listeners_and_release_fds`, `classify_redirect_non_redirect_and_rejected`, `non_redirected_getsockopt_returns_listener_addr` |
| TLS parser | 14 | PASS | `detects_ech_and_unknown_extensions_without_sni`, `early_data_record_after_client_hello_stays_trailing`, `glued_client_hello_and_extra_record_yields_prefix`, `malformed_client_hello_bodies`, `malformed_record_header_cases`, `parses_single_record_with_sni`, `parses_without_sni`, `partial_stream_never_panics_and_needs_more_or_malformed`, `plaintext_is_not_tls`, `record_headers_splits_glued_records_and_stops_on_truncation`, `sni_extension_rejects_trailing_bytes_after_hostname`, `sni_ext_length_overflow_is_malformed`, `splits_client_hello_across_records_at_every_boundary`, `truncation_and_overflow_handling` |
| HTTP request-header parser | 6 | PASS | `idempotent_replay_gate`, `needs_more_until_header_terminator`, `parses_all_methods_and_optional_host`, `parses_simple_get_with_host`, `rejects_non_http_and_overlong_headers`, `strips_port_and_keeps_ipv6_brackets` |
| Session state machine | 14 | PASS | `bypass_reasons_cover_self_proxy_ports_cidrs`, `client_hello_probe_failure_after_trailing_data_sent_is_unsafe`, `client_hello_probe_failure_replays_once_with_kind`, `direct_connect_failure_always_allows_single_fallback`, `direct_probe_failure_before_client_hello_suppressed`, `fallback_flow_reaches_relay_only_after_commit`, `http_get_probe_failure_before_first_byte_falls_back_once`, `http_post_probe_failure_is_suppressed_without_replay`, `http_server_byte_commits_direct_and_forbids_fallback`, `http_timeout_commits_direct_without_fallback`, `ipv6_self_and_capture_bypass`, `legal_and_illegal_transition_table_is_exact`, `non_tls_flush_marks_app_data_and_commits_direct`, `server_first_byte_commit_forbids_fallback_forever` |
| Direct / HTTP CONNECT connectors | 12 | PASS | `authority_formats_ipv4_and_ipv6`, `direct_connect_success_and_refused`, `direct_connect_timeout`, `http_connect_200_sends_authority_and_returns_stream`, `http_connect_407_reports_auth_unsupported`, `http_connect_eof_before_headers_is_bad_response`, `http_connect_header_overflow`, `http_connect_non_200_reports_status`, `http_connect_refused_is_connect_failed`, `http_connect_timeout`, `ipv6_connect_via_proxy`, `parses_status_lines` |
| Relay | 6 | PASS | `backpressure_small_buffers_and_tail_data`, `bidirectional_large_transfer_no_loss`, `half_close_keeps_reverse_direction_open`, `idle_timeout_fires_when_no_activity`, `shutdown_interrupts_idle_relay`, `upstream_error_reports_direction` |
| Failure cache | 22 | PASS | `clear_and_remove`, `clear_history_truncates_persisted_file`, `domain_hits_inherit_deadline_and_expire_on_the_original_window`, `domain_lookup_matches_across_targets`, `domain_lookup_respects_ttl_and_unknown_domains`, `evicts_lru_when_full`, `expired_lookup_removes_and_counts`, `export_aggregates_failures_and_domains`, `export_keeps_history_after_ttl_expiry`, `export_since_filter_and_history_bound`, `ipv6_and_ipv4_targets_are_distinct_keys`, `lookup_miss_then_hit`, `persistence_compacts_when_file_exceeds_bound`, `persistence_round_trip_ignores_corrupt_and_partial_lines`, `persistence_unwritable_path_is_fail_safe`, `re_record_updates_kind_and_ttl`, `record_inherited_rejects_expired_deadlines`, `reset_and_timeout_ttls_are_distinct`, `snapshot_sorted_and_remaining_ms`, `success_clears_entry`, `success_domain_clears_matching_sni_entries`, `white_box_purge_on_record` |
| Observability / mock helper | 9 | PASS | mock: `parse_authority_handles_ipv4_and_bracketed_ipv6`; observability: `active_connections_saturating`, `counters_increment_and_snapshot`, `latency_histogram_buckets_and_summary`, `latency_histograms_are_independent`, `redaction_defaults_off`, `snapshot_has_all_expected_fields`, `snapshot_roundtrip_serde`, `zero_increment_is_noop` |
| CLI/daemon firewall integration (`tests/cli_firewall.rs`) | 4 | PASS | `bad_control_socket_path_fails_fast_with_error_log`, `firewall_remove_refuses_owned_table_with_external_structure_drift`, `install_verify_failure_rolls_back_table_and_reports_compound_error`, `second_daemon_with_same_config_is_rejected_while_first_keeps_running` |
| Integration tests (`tests/integration.rs`) | 20 | PASS | `failure_cache_domain_hit_skips_client_hello_on_second_target`, `failure_history_persists_across_restart_and_flush_clears_it`, `unwritable_persist_path_degrades_without_breaking_forwarding`, `direct_non_tls_echo_bypasses_proxy_and_relays_once`, `direct_large_payload_is_relayed_without_duplication_or_loss`, `direct_connect_failure_falls_back_via_http_connect`, `client_hello_reset_on_direct_falls_back_and_replays_hello_once_without_early_dup`, `client_hello_fragmentation_one_two_five_and_arbitrary_reassembles`, `server_first_byte_then_reset_commits_direct_without_fallback_or_replay`, `non_tls_app_data_then_reset_does_not_fallback_or_replay`, `non_tls_connect_failure_falls_back_and_sends_app_data_once`, `fallback_non_200_status_fails_fast_without_recursion`, `failure_cache_skips_direct_for_ttl_then_reprobes`, `ipv6_direct_and_fallback_use_bracketed_authority`, `bypass_rules_skip_self_excluded_port_and_cidr`, `concurrent_fallback_sessions_complete_and_release_connections`, `http_get_reset_before_first_byte_falls_back_and_replays_header_once`, `http_post_reset_before_first_byte_suppresses_replay`, `http_after_first_server_byte_does_not_fallback_or_replay`, `http_host_cache_key_falls_back_on_host_hit_not_on_other_host` |

Latency histogram / B1 coverage is exercised in `tests/integration.rs`:
direct asserts `direct_connect_latency.count=1` and
`relay_duration_latency.count=1` (sum_us > 0); fallback replay asserts
`direct_connect_latency=1`, `fallback_connect_latency=1`,
`tls_handshake_latency=1`, `ttfb_latency=1`, `relay_duration_latency=1`.
Observation tests cover bucket boundaries and summary (count/sum/avg), plus
snapshot JSON field presence/round-trip. `tls_handshake_latency` measures
session start to first server byte for TLS sessions (not pure TLS protocol
handshake completion); it shares the first-server-byte instant with TLS TTFB.

## 3. Netns end-to-end stage matrix (19 cases + cleanup + optional skips)

Release `target/release/shadowpass` and `target/release/sp-mock`, real `curl`
without `--proxy`, Python mock origins, rootless `unshare -Urn` with veth
between root netns (client/daemon/mock proxy) and peer netns (origins).

| # | Case | Status | What was exercised / asserted |
| ---: | --- | --- | --- |
| 1 | Transparent capture with plain `curl` (no `--proxy`) | PASS | Plain `curl` to captured document-range IP hit mock origin via nft OUTPUT nat REDIRECT + listener; counters accepted/direct success/non-TLS and no proxy use. |
| 2 | Direct success does not use proxy | PASS | Direct origin received request; mock proxy connect/traffic delta 0; direct-success counter increased. |
| 3 | TCP connect failure falls back | PASS | Unreachable target direct connect failed; fallback CONNECT succeeded via mock proxy; response verified. |
| 4 | ClientHello then RST falls back and replays once | PASS | Direct origin RST after ClientHello; proxy CONNECT delta 1; TLS request to fallback succeeded; business request counted once; ClientHello bytes exactly once; early data not duplicated. |
| 5 | ClientHello fragmentation 1/2/5/arbitrary | PASS | 1, 2, 5 and 13-byte fragmentation/reassembly on fallback-after-RST target; HTTPS response once. |
| 6 | Early TLS record / 0-RTT trailing not duplicated | PASS | Proxy c2o bytes == ClientHello length + early record length exactly; origin application bytes == early record payload exactly once. |
| 7 | Server first byte then RST does not fall back/replay | PASS | TLS probe to direct origin writing `0x5a` then RST: client byte 5a, `first_byte_committed_direct` +1, fallback attempts/replays 0, proxy connect delta 0, direct origin app bytes 0. |
| 8 | Non-TLS behavior | PASS | Direct echo succeeds; non-TLS app data then reset does not fallback/replay; non-TLS connect failure falls back and sends app data once. |
| 9 | Fallback non-200 / failure fails fast without recursion | PASS | Mock proxy 403: client fails fast, daemon `http_connect_status_non200`, fallback attempts 1; second daemon/table `shadowpass2` runtime priority -101 installed and removed cleanly. |
| 10 | Failure cache TTL expiry re-probes | PASS | Cache hit skips direct within TTL; after TTL expiry (e2e cache TTLs are 2 s) next session attempts direct again then fallback. |
| 11 | IPv4 and IPv6 | PASS | IPv4 and IPv6 (`[2001:db8:1::10]` / `[2001:db8:1::20]`) direct and fallback paths; original-destination extraction; bracketed authority. |
| 12 | Bypass rules (real traffic + counters) | PASS | Real traffic: loopback origin `127.0.0.1:18080` and private origin `10.0.0.1:18080` (capture_cidrs explicitly include `127.0.0.0/8`, `10.0.0.0/8` in this netns) bypass daemon with accepted delta 0 and origin request delta 1. Excluded CIDR `198.51.100.99:18080` and excluded port `198.51.100.10:18084` bypass with origin body OK. Self-listener `127.0.0.1:17890` connection is accepted by listener, then rejected as non-redirected (accepted delta 1, non_redirected delta 1, direct attempts delta 0, proxy delta 0 — no recursion). Fallback listener `127.0.0.1:17891` traffic accepted delta 0 and proxy CONNECT delta 0. Nft rules show `meta mark 0x00005350 ... return`, skuid/write returns, loopback/private/default exclusions and capture. |
| 13 | Concurrency, close, half-close, upstream EOF, no leak/hang | PASS (stable after harness fix) | 12 concurrent direct + 12 concurrent fallback sessions completed 12/12; active connections returned 0; origin/proxy counts and byte counters exact; half-close echo and abrupt client close handled; upstream-active EOF/RST client test (18083) leaves active_connections delta 0 after EOF cleanup. Previously flaked because the Python mock origin backlog was 5 and recaptured fallback-proxy outbound caused recursive CONNECT storm; fixed by `request_queue_size = 512` in `scripts/mock_http_origin.py` and proxy UID exclusion; 5/5 consecutive release runs pass. |
| 14 | Duplicate start / reload / restart safety | PASS | Same-config second daemon exits nonzero (explicitly rejects rc=124 timeout and rc=0) with stderr matching `another shadowpass instance|control socket lock`; first daemon keeps running; first daemon's table remains healthy and captured curl returns DIRECT_OK. `shadowpass firewall install` reload succeeds leaving table + traffic working; SIGTERM removes table; restart re-installs table and captured traffic works again. |
| 15 | Owned table priority drift refused on remove and reinstall | PASS | CLI installs `shadowpass_drift` (priority -100), test deletes it and re-applies the returned script with chain priority rewritten to -99 via real nft. `firewall remove` exits nonzero with `priority is`/`expected` diagnostic, table remains with identical nft JSON hash; `firewall install` also exits nonzero with diagnostic, table remains hash-identical and is not overwritten back to -100; no control socket/lock touched. |
| 16 | UID exclusion real traffic (second mapped UID) | PASS | User namespace maps host uid 0 and mapped test uid 1000 from `/etc/subuid`; `exclude_uids = [1000]` emits `meta skuid 1000 ... return`. `setpriv --reuid=1000` curl to captured direct target succeeds directly (`DIRECT_OK`) with daemon `accepted` delta 0 and origin requests +1 (bypass proves exclusion; control flow would be intercepted). Root control curl is captured (accepted +1, origin requests +1) and returns `DIRECT_OK`, proving the case has detection power. |
| 17 | Fallback proxy outbound is not re-captured (UID exclusion) | PASS | Mock proxy runs as mapped test UID 1000; it receives CONNECT for captured target `198.51.100.30:18091` (mapped to `198.51.100.20:18080`) after direct connect failure. Proxy outbound socket matches `meta skuid 1000 counter return` before capture rules; assertions: body `PROXY_TARGET_OK`, daemon accepted delta 1 (client only), direct attempts/connect failures/fallback attempts/fallback successes each delta 1, proxy CONNECT total +1 and target count +1, target origin HTTP requests +1, skuid return counter increases, proxy process UID 1000. Negative proof with `SP_E2E_NEGATIVE_PROXY_EXCLUDE=1` gives accepted delta 2 (re-captured) and would fail case 17, showing detection power without a storm. |
| 18 | Domain cache records, export and persistence | PASS | Two different CDN targets behind one SNI (`198.51.100.10:18451` then `198.51.100.30:18452`, both mapped to the same TLS origin, cache TTLs 2 s): first target falls back after ClientHello reset; second target hits the domain cache without sending the ClientHello to DIRECT (origin B `client_hello_bytes` delta 0, `cache_records` delta 0 because the inherited entry is not a probe record) and its exported `remaining_ms` is at most the first entry's; after the original deadline the third request re-probes DIRECT (`direct_attempts` delta 1, `cache_hits` delta 0, `cache_records` delta 1), proving the window is fixed and not refreshed. `cache export` JSON reports the domain once with `events=3`, `cache_hits=1`, `targets=2`, `persist_configured=true`; `--format table` and `--redact` (domain replaced by `<redacted>`) render correctly. After a daemon SIGTERM restart, export still lists the domain from the persisted JSONL history with `cached=false`. |
| 19 | Plaintext HTTP first-packet fallback and safe replay | PASS | GET `http://198.51.100.30:18095/resolve?host=http-case19.example.test` (Host `http-case19.example.test`) to direct origin that resets after client data with zero server bytes: daemon buffered the HTTP header, `http_requests`/`retry_allowed`/`fallback_attempts`/`fallback_successes` each +1, proxy target +1 with bytes, body `FALLBACK_OK`, `cache export` failure row `domain=http-case19.example.test`, `proto=http`, `last_fallback_ok=true`, `cached=true`. POST to `198.51.100.10:18096` (Host `post-case19.example.test`) with the same reset behavior: curl fails, `retry_suppressed_unsafe_replay` +1, fallback attempts/successes/proxy delta 0, export failure row `proto=http`, `last_fallback_ok=false`, `cached=false`. Bounded negative proof `SP_E2E_NEGATIVE_HTTP_REPLAY=1` (config3 with `replay_non_idempotent=true`, POST to `198.51.100.30:18097`): fallback_delta=1/suppressed_delta=0/proxy_delta=1, so case 19's suppressed assertion would fail — detection power confirmed. |
| — | SIGTERM cleanup removes only own table | PASS | Stopping daemon removes `inet shadowpass` (ownership/structure validated); other table `shadowpass2` not touched; isolated netns is destroyed by trap. |
| — | Control socket cleanup | PASS | `/run/...` control socket removed on graceful shutdown; lock/control tests cover bad socket path. |
| — | Optional Mihomo coexistence | SKIP | Mihomo is not installed on this host; not verified live and explicitly marked unverified. |
| — | Optional live UID / proxy UID exclusion | PASS | Real mapped second-UID traffic ran in case 16 (excluded UID bypass, root control captured) and the mock proxy itself runs as mapped UID 1000 in case 17 (its outbound captured-target connection bypasses capture). Conditional SKIP only if subuid/setpriv/`--map-users` unavailable (prints `optional-uid-exclusion`/`optional-proxy-uid-exclusion` with real reason). |
| — | Optional cgroup exclusion | SKIP | cgroup exclusion not implemented in stage 1 (traffic bypass uses skuid/mark only); not claimed. Two optional skips total (Mihomo absent, cgroup unimplemented); UID runs live. |

Config generated per run; all processes, peer netns, veth, tables, mock files
and socket/lock files are removed by `trap` cleanup. Host network/routing/
nftables/Mihomo unchanged.

## 4. Scope verification matrix

| Requirement area | Status | Evidence |
| --- | --- | --- |
| Config parsing/validation, loopback listener, built-in exclusions, reject DNS port 53, reject capture containing upstream port | PASS | 10 config unit tests + e2e cases 11/12 |
| CLI commands (`check-config`, `status`, `stats`, `cache list`, `cache flush`, `cache export`, `firewall check/install/remove`) | PASS | CLI unit tests (incl. export table/redact), `tests/cli_firewall.rs`, e2e status/stats/firewall/cache export usage |
| nftables owned table, runtime priority probing (dynamic lower bound from negative host route chains/legacy nat; non-route filter negative chains excluded and reported in `priority_lower_bound_scope`), atomic batch install/replace/rollback, structure validation before replace/remove with expected priority always enforced, ownership guard | PASS | 19 firewall tests, 4 `cli_firewall` tests, e2e cases 9/12/14/15 + cleanup; verify-failure rollback proven with fake `nft` on PATH; external chain/rule/priority drift refused on remove and install (e2e case 15 proves table hash unchanged and no overwrite); table remains after refused removal |
| Original destination getsockopt v4/v6, non-redirect guard, fail-closed | PASS | 6 platform tests + e2e transparent/IPv6 cases; pure parse/socket bad-fd tests |
| TLS incremental parser (fragmentation, cross-record, glued, malformed, overflow, ECH/no-SNI, trailing SNI bytes rejection, limits) | PASS | 14 TLS tests + e2e cases 4–7 |
| Session state machine and safe replay rules, latency recording, dead code removed | PASS | 14 session tests + 20 integration tests (incl. latency counts) + e2e cases 3–8/19 |
| Plaintext HTTP first-packet detection, Host cache key, replay safety gate (`http.max_header_bytes`, `http.replay_non_idempotent`) | PASS | 6 HTTP parser tests + 4 HTTP session tests + 4 HTTP integration tests (incl. host cache key) + e2e case 19 + bounded negative proof with `replay_non_idempotent=true`; `cache_success` removed from direct-connect and NonTls pre-marking, only recorded on first server byte or normal relay end |
| Direct/HTTP CONNECT connectors, timeouts, status handling, auth unsupported | PASS | 12 upstream tests + integration + e2e cases 3/9 |
| Relay correctness/backpressure/half-close/idle/shutdown + first-byte metric + upstream EOF cleanup | PASS | 6 relay tests + integration concurrency + e2e case 13 upstream EOF |
| Anti-loop: daemon SO_MARK + nft return, external proxy UID exclusion for captured targets | PASS | Ruleset unit tests + e2e case 12 (self/fallback listeners, excluded CIDR/port) + e2e case 17 (proxy running as excluded UID connects to a captured target after fallback without re-capture; accepted delta 1, proxy only 1 CONNECT) + bounded negative proof (`accepted_delta=2` without UID exclusion). Mihomo live coexistence still unverified (not installed); production prerequisite documented. |
| Failure cache TTL/capacity/concurrency, domain (SNI) index, bounded JSONL history, `cache export`, fail-safe persistence | PASS | 22 cache tests + 20 integration tests (domain hit across targets, restart persistence, unwritable path degradation, HTTP host failure records with `proto=http`) + e2e cases 10/18/19 |
| Observability counters/latency histograms/redaction; stats JSON matches fields | PASS | 8 observability tests; snapshot includes five latency histograms and no removed dead fields; latency counts asserted in integration; `tls_handshake_latency` documented as session start to first server byte (TLS TTFB instant), not pure handshake completion |
| Control socket sync bind/errors/permissions + single-instance lock | PASS | `tests/cli_firewall.rs` bad socket path fails fast with ERROR log; duplicate daemon rejected while first stays healthy; socket mode 0600, parent dir 0750; successful shutdown logs task exit and removes socket |
| Independent mock proxy + mock origin (no Mihomo) | PASS | `src/mock.rs`, `scripts/mock_http_origin.py`, `scripts/raw_tls_probe.py`, `scripts/tls_https_client.py`; used by all integration/e2e/perf tests |
| Systemd unit, example config, nftables install/cleanup docs | PASS (deliverables; not installed live) | `deploy/shadowpass.service` (now with `StateDirectory=shadowpass` for the failure history), `config/shadowpass.example.toml`, `README.md`; CLI install/remove exercised in netns; no live host systemd install claimed |
| Performance report with full metrics/env/targets/limitations/next steps | PASS (target miss documented) | `docs/PERFORMANCE-REPORT.md`, raw artifact `experiments/evidence/perf-results-stage1.json`, reproducible command in report; direct/baseline ratio target misses at conc 1/500 documented honestly |
| Mihomo coexistence | SKIP | No Mihomo binary installed; optional per handoff; unit tests cover priority ordering/ownership. |
| UID exclusion / cgroup exclusion | PASS / SKIP | UID exclusion live real-traffic e2e case 16 PASS (mapped second UID via subuid, excluded UID bypass, root control captured); cgroup exclusion not implemented (explicit SKIP). |
| `cargo machete` | SKIP | Tool not installed; reported as skipped. |
