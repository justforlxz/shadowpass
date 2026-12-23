# Test Report — shadowpass stage 1

## 1. Quality gates

All Rust commands were run with `RUSTC_WRAPPER=$HOME/.local/bin/sccache` on rustc 1.103.0-nightly. Logs were captured under `~/.cache/shadowpass/gates/` during the run.

| Gate | Command | Result | Evidence |
| --- | --- | --- | --- |
| Formatting | `cargo fmt --all -- --check` | PASS | exit 0, empty diff |
| Lint | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | PASS | exit 0, `Finished dev profile` |
| Unit + integration tests (debug) | `cargo test --workspace` | PASS | 94 lib unit tests passed; 13 integration tests passed; 0 failed |
| Unit + integration tests (release) | `cargo test --workspace --release` | PASS | 94 lib unit tests passed; 13 integration tests passed; 0 failed |
| Release build | `cargo build --workspace --release` | PASS | exit 0; binaries `shadowpass`, `sp-mock` |
| Dependency unused check | `cargo machete` | SKIP (tool unavailable) | `error: no such command: machete`; tool is not installed on the build host and was not claimed as passed |
| Netns end-to-end (release bins) | `bash scripts/e2e-netns.sh` | PASS | exit 0; `E2E SUMMARY: PASS=15 FAIL=0 SKIP_OPTIONAL=1` |
| Optional Mihomo coexistence | part of e2e script | SKIP | `mihomo not installed (optional per handoff)` |
| Performance run (release bins) | `bash scripts/perf-netns.sh --repeats 3 --latency-samples 30 --bulk-seconds 1.0 --conn-seconds 1.0 --concurrency 1,10,100,500` | PASS (measurement collected; target analysis in PERFORMANCE-REPORT) | exit 0; all four groups `verify=True` |

Log excerpts:

- `cargo test --workspace`: `test result: ok. 94 passed; 0 failed; 0 ignored` and `test result: ok. 13 passed; 0 failed; 0 ignored`.
- `cargo test --workspace --release`: same counts (0.12 s unit / 1.18 s integration).
- `scripts/e2e-netns.sh` tail:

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
PASS cleanup-sigterm-removes-table
PASS cleanup-removes-control-socket
SKIP optional-mihomo-coexistence: mihomo not installed (optional per handoff)
E2E SUMMARY: PASS=15 FAIL=0 SKIP_OPTIONAL=1
```

The e2e script re-executes itself under `unshare -Urn` (rootless network namespace) and creates/destroys its own veth pair, nftables tables (`shadowpass`, `shadowpass2`), processes, and mock servers under `trap` cleanup. It never modifies host networking, routing, nftables, or Mihomo configuration; all test traffic uses loopback and document ranges (`198.51.100.0/24`, `2001:db8::/32`).

## 2. Module / test matrix

| Area | Test count | Status | Test names |
| --- | ---: | --- | --- |
| Config | 10 | PASS | `defaults_fill_missing_optional_sections`, `parses_valid_example`, `priority_text_roundtrip`, `rejects_bad_priority`, `rejects_bad_table_names_and_capture_rules`, `rejects_bad_upstream_kind_and_auth`, `rejects_invalid_listener`, `rejects_missing_required_fields`, `rejects_port_conflict_between_listener_and_capture`, `rejects_timeouts_zero_and_limits` |
| CLI | 3 | PASS | `config_summary_is_printable_json`, `parses_required_cli_commands`, `rejects_unknown_commands_and_bad_paths` |
| Platform / original destination | 6 | PASS | `default_excluded_classes`, `original_destination_bad_fd_returns_error_not_panic`, `parse_rejects_short_or_wrong_family`, `parse_v4_sockaddr`, `parse_v6_sockaddr`, `set_mark_bad_fd_returns_error_not_panic` |
| Firewall manager | 14 | PASS | `auto_priority_fails_when_no_safe_value`, `auto_priority_must_be_earlier_than_mihomo`, `auto_priority_prefers_minus_100`, `auto_priority_skips_occupied_and_stays_after_minus_150`, `detects_foreign_table_without_comment`, `fixed_priority_validation`, `generated_ruleset_contains_anti_loop_exclusions_and_capture`, `generated_ruleset_replace_starts_with_delete_and_scopes_cidrs`, `legacy_output_rules_mark_100_and_mihomo`, `occupied_priorities_and_mihomo`, `owned_table_priority_does_not_block_reinstall`, `parses_table_comment_and_output_chains`, `rejects_bad_json`, `spec_from_config_matches_config` |
| Transparent listener | 3 | PASS | `bind_two_loopback_listeners_and_release_fds`, `classify_redirect_non_redirect_and_rejected`, `non_redirected_getsockopt_returns_listener_addr` |
| TLS parser | 13 | PASS | `detects_ech_and_unknown_extensions_without_sni`, `early_data_record_after_client_hello_stays_trailing`, `glued_client_hello_and_extra_record_yields_prefix`, `malformed_client_hello_bodies`, `malformed_record_header_cases`, `parses_single_record_with_sni`, `parses_without_sni`, `partial_stream_never_panics_and_needs_more_or_malformed`, `plaintext_is_not_tls`, `record_headers_splits_glued_records_and_stops_on_truncation`, `sni_ext_length_overflow_is_malformed`, `splits_client_hello_across_records_at_every_boundary`, `truncation_and_overflow_handling` |
| Session state machine | 10 | PASS | `bypass_reasons_cover_self_proxy_ports_cidrs`, `client_hello_probe_failure_after_trailing_data_sent_is_unsafe`, `client_hello_probe_failure_replays_once_with_kind`, `direct_connect_failure_always_allows_single_fallback`, `direct_probe_failure_before_client_hello_suppressed`, `fallback_flow_reaches_relay_only_after_commit`, `ipv6_self_and_capture_bypass`, `legal_and_illegal_transition_table_is_exact`, `non_tls_flush_marks_app_data_and_commits_direct`, `server_first_byte_commit_forbids_fallback_forever` |
| Direct / HTTP CONNECT connectors | 12 | PASS | `authority_formats_ipv4_and_ipv6`, `direct_connect_success_and_refused`, `direct_connect_timeout`, `http_connect_200_sends_authority_and_returns_stream`, `http_connect_407_reports_auth_unsupported`, `http_connect_eof_before_headers_is_bad_response`, `http_connect_header_overflow`, `http_connect_non_200_reports_status`, `http_connect_refused_is_connect_failed`, `http_connect_timeout`, `ipv6_connect_via_proxy`, `parses_status_lines` |
| Relay | 6 | PASS | `backpressure_small_buffers_and_tail_data`, `bidirectional_large_transfer_no_loss`, `half_close_keeps_reverse_direction_open`, `idle_timeout_fires_when_no_activity`, `shutdown_interrupts_idle_relay`, `upstream_error_reports_direction` |
| Failure cache | 10 | PASS | `clear_and_remove`, `evicts_lru_when_full`, `expired_lookup_removes_and_counts`, `ipv6_and_ipv4_targets_are_distinct_keys`, `lookup_miss_then_hit`, `re_record_updates_kind_and_ttl`, `reset_and_timeout_ttls_are_distinct`, `snapshot_sorted_and_remaining_ms`, `success_clears_entry`, `white_box_purge_on_record` |
| Observability / mock helper | 1 + 6 | PASS | `parse_authority_handles_ipv4_and_bracketed_ipv6`; `active_connections_saturating`, `counters_increment_and_snapshot`, `redaction_defaults_off`, `snapshot_has_all_expected_fields`, `snapshot_roundtrip_serde`, `zero_increment_is_noop` |
| Integration tests (`tests/integration.rs`) | 13 | PASS | `direct_non_tls_echo_bypasses_proxy_and_relays_once`, `direct_large_payload_is_relayed_without_duplication_or_loss`, `direct_connect_failure_falls_back_via_http_connect`, `client_hello_reset_on_direct_falls_back_and_replays_hello_once_without_early_dup`, `client_hello_fragmentation_one_two_five_and_arbitrary_reassembles`, `server_first_byte_then_reset_commits_direct_without_fallback_or_replay`, `non_tls_app_data_then_reset_does_not_fallback_or_replay`, `non_tls_connect_failure_falls_back_and_sends_app_data_once`, `fallback_non_200_status_fails_fast_without_recursion`, `failure_cache_skips_direct_for_ttl_then_reprobes`, `ipv6_direct_and_fallback_use_bracketed_authority`, `bypass_rules_skip_self_excluded_port_and_cidr`, `concurrent_fallback_sessions_complete_and_release_connections` |

`cargo test --workspace` totals: 94 unit + 13 integration = 107 tests, 0 failed, in both debug and release profiles.

## 3. Netns end-to-end stage matrix (13 required cases + cleanup)

The e2e script uses `target/release/shadowpass` and `target/release/sp-mock` by default, real `curl` without `--proxy` for transparent-capture cases, Python mock origins, and `unshare -Urn` rootless networking. It does not touch the host network namespace.

| # | Case | Status | What was exercised / asserted |
| ---: | --- | --- | --- |
| 1 | Transparent capture with plain `curl` (no `--proxy`) | PASS | Plain `curl` to a captured document-range IP reached the mock origin through the nftables OUTPUT nat REDIRECT + transparent listener; daemon counters show accepted/direct success and no proxy use. |
| 2 | Direct success does not use proxy | PASS | Direct origin received the request; mock proxy total traffic/connect count unchanged; daemon direct-success counter increased. |
| 3 | TCP connect failure falls back | PASS | Connection to an address with no origin failed direct connect; fallback CONNECT succeeded through mock proxy; response body verified. |
| 4 | ClientHello then RST falls back and replays once | PASS | Direct origin sent RST after parsed ClientHello; CONNECT count delta = 1; TLS request to fallback origin succeeded; business HTTP request counted once; ClientHello bytes forwarded exactly once; early data not duplicated. |
| 5 | ClientHello fragmentation 1/2/5/arbitrary | PASS | Fragmented ClientHello chunks (1, 2, 5 bytes, and mixed arbitrary chunks via `raw_tls_probe.py`) on the fallback-on-RST target all parsed/replayed successfully and HTTPS request returned once. |
| 6 | Early TLS record / 0-RTT trailing data is not duplicated | PASS | ClientHello + trailing TLS application record: proxy c2o byte delta equals ClientHello length + trailing record length exactly and origin application bytes equal trailing record data once. |
| 7 | Server first byte then RST does not fall back or replay | PASS | TLS probe to direct origin that writes one byte then RST: client observed first byte `0x5a`, `first_byte_committed_direct` +1, fallback attempts/replays 0, proxy connect delta 0, direct origin application bytes 0 (only ClientHello). |
| 8 | Non-TLS behavior | PASS | Non-TLS direct echo succeeds; non-TLS app data followed by reset does not fall back/replay; non-TLS connect failure falls back and sends app data once. |
| 9 | Fallback non-200 / failure fails fast without recursion | PASS | Mock proxy returning 403: client gets failure fast (no loop), daemon reports `http_connect_status_non200`, fallback attempt count 1; second daemon config with table `shadowpass2` confirms runtime priority selection (`-101`) and clean table removal on stop. |
| 10 | Failure cache TTL expiry re-probes | PASS | Failure cache skips DIRECT during TTL (cache hit), then after reset TTL expires the next attempt performs another direct attempt and fallback. |
| 11 | IPv4 and IPv6 | PASS | IPv4 and IPv6 (`2001:db8:1::/64`) direct and fallback paths work; original-destination extraction and bracketed `[ip]:port` HTTP CONNECT authority verified. |
| 12 | Bypass rules | PASS | Excluded CIDR, excluded port, and loopback/private/self rules bypass transparent capture; excluded traffic reaches direct origin without proxy; nftables table shows `meta mark 0x00005350 ... return` and capture rules; immediate exclusion rules present. |
| 13 | Concurrency, close, half-close, no task leak / no hang | PASS | Concurrent direct and fallback sessions (12 each) all completed; active connections returned to 0; origin/proxy request counts and byte counters exact; half-close echo and abrupt close handled without hangs. |
| — | SIGTERM cleanup removes only own table | PASS | Stopping the daemon removed table `inet shadowpass` (ownership comment checked) and left host ruleset untouched. |
| — | Control socket cleanup | PASS | Control UNIX socket removed on graceful shutdown. |
| — | Optional Mihomo coexistence | SKIP | Mihomo is not installed on this host; coexistence was not tested and is explicitly marked unverified. |

Note on configuration of e2e cases: the script generates temporary configs during the run and tears down all processes, namespaces, veth links, and tables on exit. All addresses used are documentation ranges or loopback.

## 4. Stage / scope verification

| Requirement area | Status | Evidence |
| --- | --- | --- |
| Config parsing/validation, loopback listener, built-in exclusions | PASS | 10 config unit tests + e2e cases 11/12 |
| CLI commands (`check-config`, `status`, `stats`, `cache list`, `cache flush`, `firewall check/install/remove`) | PASS | CLI unit tests; control-socket responses exercised by e2e script |
| nftables owned table, runtime priority probing, atomic batch, rollback, external ownership guard | PASS | 14 firewall tests; e2e cases 9/12 and cleanup; `nft -f -` atomic batch |
| Original destination `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST`, non-redirect guard, fail-closed | PASS | platform tests + e2e transparent/IPv6 cases |
| TLS incremental parser (fragmentation, cross-record, glued, malformed, overflow, ECH/no-SNI, limits) | PASS | 13 TLS unit tests + e2e cases 4–7 |
| Session state machine and safe replay rules | PASS | 10 session unit tests + 13 integration tests + e2e cases 3–8 |
| Direct and HTTP CONNECT connectors, timeouts, status handling, auth unsupported | PASS | 12 upstream tests + integration tests + e2e cases 3/9 |
| Relay correctness, backpressure, half-close, idle/shutdown | PASS | 6 relay tests + integration concurrency test + e2e case 13 |
| Failure cache TTL/capacity/concurrency | PASS | 10 cache tests + integration cache test + e2e case 10 |
| Observability counters/redaction | PASS | 6 observability tests |
| Independent mock proxy + mock origin (no Mihomo) | PASS | `src/mock.rs`, `scripts/mock_http_origin.py`, `scripts/raw_tls_probe.py`, `scripts/tls_https_client.py`; used by all integration/e2e/perf tests |
| Systemd unit, example config, nftables install/removal workflow | PASS (documented) | `deploy/shadowpass.service`, `config/shadowpass.example.toml`, `README.md`; `shadowpass firewall install/remove` verified in e2e; unit file syntax not installed on host (no live systemd install claimed) |
| Performance report | PASS (measured, target miss documented) | `docs/PERFORMANCE-REPORT.md`; targets and honest delta analysis in §6 there |
| Mihomo coexistence | SKIP | No Mihomo binary installed; read-only CLI behavior and table ownership logic tested by unit tests, not live Mihomo integration |
| `cargo machete` | SKIP | Tool not installed on host |
