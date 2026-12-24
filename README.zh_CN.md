# shadowpass

[English](README.md)

`shadowpass` 是 Linux 上的透明 TCP 代理服务。它通过 nftables 的 `inet` 表接管指定端口和目标网段的连接，默认先尝试直连原始目标。直连失败时，服务会根据已发送的数据判断能否安全地通过上游 HTTP CONNECT 代理重试。

第一阶段仅支持 Linux。服务不解密 TLS，不安装本地 CA，不提供或劫持 DNS，不接管 UDP、QUIC 和 HTTP/3，也没有通用规则引擎。

## 仓库结构

- `src/` 包含 Rust 实现，涵盖配置、命令行、防火墙、Linux 接口、透明监听、TLS 解析、会话、上游代理、转发、缓存、监控和运行时管理。
- `src/bin/sp-mock.rs` 提供独立的模拟 HTTP CONNECT 代理和源站，测试无需安装 Mihomo。
- `tests/integration.rs` 使用模拟服务做模块集成测试。
- `scripts/` 包含网络命名空间端到端测试、性能测试、Python 模拟服务和 TLS/HTTP 探针。
- `deploy/shadowpass.service` 是经过安全加固的 systemd 单元。
- `deploy/Containerfile` 包含 `builder`、默认的 `runtime` 和测试用的 `e2e` 三个阶段。
- [Podman 部署指南](deploy/podman.md) 介绍镜像构建、隔离测试及宿主机透明代理的注意事项。`scripts/podman-e2e.sh` 和 `scripts/podman-e2e-inner.sh` 分别在宿主机和容器内执行测试。
- [示例配置](config/shadowpass.example.toml) 给出了各配置项的说明。
- [网络路径调查](docs/NETWORK-PATH-INVESTIGATION.md) 介绍第 0 阶段的网络架构和限制。
- [测试报告](docs/TEST-REPORT.md)、[性能报告](docs/PERFORMANCE-REPORT.md) 和[自查记录](docs/SELF-REVIEW.md) 分别列出了测试矩阵、基准数据和已知限制。

## 构建与安装

需要支持 nftables 的 Linux 内核、`nft` 命令和 Rust 工具链。测试脚本还会用到 `curl`、`jq`、`python3` 和 `nsenter`。直接运行 `cargo build --workspace --release` 即可构建。如果已安装 `sccache`，也可以使用以下命令。

```sh
RUSTC_WRAPPER="$HOME/.local/bin/sccache" cargo build --workspace --release
```

首次安装时，以 root 身份执行以下命令。已有部署请先备份配置，跳过创建已有用户和覆盖配置的步骤。

```sh
install -Dm0755 target/release/shadowpass /usr/bin/shadowpass
install -Dm0755 target/release/sp-mock /usr/bin/sp-mock   # test helper; optional in production
install -Dm0644 config/shadowpass.example.toml /etc/shadowpass/config.toml
install -Dm0644 deploy/shadowpass.service /etc/systemd/system/shadowpass.service
useradd --system --no-create-home --shell /usr/sbin/nologin shadowpass
systemctl daemon-reload
systemctl enable --now shadowpass
```

服务需要 `CAP_NET_ADMIN` 来管理 nftables 表并在上游套接字上设置 `SO_MARK`。默认监听端口无需 `CAP_NET_BIND_SERVICE`。systemd 单元仅通过 ambient capabilities 授予 `CAP_NET_ADMIN`，同时启用 `NoNewPrivileges=yes` 和文件系统访问限制。

## 配置

从[示例配置](config/shadowpass.example.toml)开始。默认不接管任何流量。启用时须设置 `firewall.enabled = true` 并填写非空的 `capture_ports`，还可以用 `capture_cidrs` 限定目标网段。

内置排除规则先于接管规则生效，覆盖回环、私有、链路本地、组播、广播、未指定地址、`198.18.0.0/15` 和 `100.64.0.0/10` 等。监听端点、上游代理地址和端口，以及 `exclude_*` 指定的流量也会绕过接管。

```toml
[listener]
address = "127.0.0.1:17890"       # loopback only; IPv6 uses [::1]:same-port unless set
max_connections = 4096

[upstream]
kind = "http-connect"
address = "127.0.0.1:17891"        # HTTP CONNECT proxy
connect_timeout_ms = 3000
response_timeout_ms = 3000
max_response_bytes = 8192

[firewall]
enabled = true
table = "shadowpass"               # owned table, comment managed-by=shadowpass
chain = "output"
priority = "auto"                  # runtime-probed; or fixed integer > derived lower bound (see firewall check)
capture_protocols = ["tcp"]
capture_ports = [18080, 18444]
capture_cidrs = []
exclude_uids = []
exclude_cidrs = []
exclude_ports = []

[probe]
connect_timeout_ms = 1000          # direct connect timeout
client_hello_timeout_ms = 800
max_client_hello_bytes = 16384
server_first_byte_timeout_ms = 1000
max_early_data_bytes = 65536

[cache]
enabled = true
max_entries = 1024
reset_ttl_seconds = 300
timeout_ttl_seconds = 60

[logging]
level = "info"
log_targets = false                # opt in to connection addresses and debug SNI

[control]
socket_path = "/run/shadowpass/control.sock"

[limits]
relay_idle_timeout_ms = 0          # 0 disables idle timeout
```

配置校验会拒绝 `[listener]` 中的非回环地址、端口冲突（包括接管上游代理端口）、不支持的上游类型或认证方式、DNS 端口 53、非 TCP 协议、非法表名或链名，以及不安全的超时或资源限制。

`priority = "auto"` 会扫描 nftables 各地址族的 output 钩子及传统 iptables 规则。优先级下界从内核 NAT 下限 `-200` 开始，按非 Mihomo 的负优先级 `route` 或 mangle 输出链取最大值（例如 `-150`）。传统 nat OUTPUT 有自定义规则时，下界至少为 `-100`。服务会避开已占用的位置，选择高于下界、又先于已识别的 Mihomo 链执行的优先级。负优先级的非路由 `filter` 链不参与下界计算。若无安全位置，服务会报错退出。只读命令 `firewall check` 会显示下界、计算范围 `priority_lower_bound_scope` 和选定的优先级。

### 手动开启连接日志

**连接日志默认关闭。** 省略 `log_targets` 或保持 `false` 均不记录连接明细。排障时，编辑 `/etc/shadowpass/config.toml` 中已有的 `[logging]` 段，设置 `level = "info"` 和 `log_targets = true`，然后执行 `sudo systemctl restart shadowpass`。用 `sudo journalctl -u shadowpass -f -g 'intercepted TCP connection'` 查看新记录。

每条重定向连接记录一次。`ingress` 标明入口（`local` 为本机，`gateway` 为下游），`src_ip` 和 `src_port` 标明来源，`dst_ip` 和 `dst_port` 标明重定向前的原始目标。该事件不包含报文内容，也不能说明连接是否成功。启用此开关后，`debug` 和 `trace` 级别还可记录 TLS SNI。排障结束后，将 `log_targets` 改回 `false` 并重启。关闭连接日志不影响服务启动和错误日志，也不会删除历史记录。

### 可选的 IPv4 透明网关

先让下游设备通过这台 Linux 主机路由，再添加以下配置。将接口、来源网段和监听地址换成实际值。监听地址应使用该接口的主 IPv4 地址和空闲 TCP 端口。只接管一台设备可用 `/32`。省略整个 `[gateway]` 段时仅接管本机流量。

```toml
[gateway]
interface = "lan0"
source = "10.77.0.0/24"
address = "10.77.0.1:27891"
probe_ports = [80, 443, 7824, 8080, 993]
connect_ports = []
```

网关接管的端口是 `firewall.capture_ports` 和两个可选列表的并集。若只想在本机接管 HTTPS，在下游接管示例中的五个端口，请将已有 `[firewall]` 段中的 `capture_ports` 改为 `[443]`，并保持 `enabled = true`。

- `probe_ports` 优先直连，忽略普通失败缓存。可以安全重放的 TLS ClientHello 可经 CONNECT 重试。应用数据不会重放。如果直连已发送首批应用数据，在收到任何响应前遇到上游重置，服务会关闭当前连接。启用缓存时还会写入 `gateway_reset`，让同一目标 IP 和端口的后续网关连接走 CONNECT，直到 `cache.reset_ttl_seconds` 到期或 CONNECT 失败。该记录不影响本机连接。
- `connect_ports` 直接通过上游 HTTP CONNECT 建立隧道。例如，若 `7824` 必须立即走代理，将它从 `probe_ports` 移到 `connect_ports`。两个列表不能重叠。
- 仅从 `capture_ports` 继承且不在上述列表中的端口使用普通失败缓存。两个列表都不改变本机 OUTPUT 规则。

NAT 链 `prerouting` 的优先级为 `-101`。它匹配入口接口和 IPv4 来源网段，跳过发往网关本机的连接，并遵守目标网段和端口排除规则。UID 排除仅适用于 OUTPUT。宿主机输入防火墙须放行到绑定该接口的监听端口的重定向连接。监听器会再次检查来源网段。网关不接管 IPv6、UDP 或 DNS。

修改托管规则前，先用旧配置停止服务，以便清理旧表。用 `check-config` 校验新配置后再启动。下游发起连接时，用 `sudo nft list chain inet shadowpass prerouting` 检查规则，如有自定义表名请相应替换。

## 运行

校验配置，此命令不会更改网络或防火墙。

```sh
shadowpass --config /etc/shadowpass/config.toml check-config
```

在前台启动服务。

```sh
sudo shadowpass --config /etc/shadowpass/config.toml run
```

启用防火墙后，服务启动时会准备控制套接字目录（0750），对 `<control_socket>.lock` 获取非阻塞独占 `flock`，同步绑定控制套接字（0600）、两个回环 TCP 监听器和可选的网关监听器。随后检查 `SO_MARK` 权限，失败则记录错误并退出。检查通过后，服务通过一次 `nft -f -` 原子批处理安装规则表，并将优先级写入日志和状态信息。

配置校验、加锁或绑定失败时，程序在修改防火墙前以非零状态退出。相同配置的第二个实例不会影响正在运行的实例及其规则。收到 SIGTERM 或 SIGINT 后，服务会等待连接结束，验证表的归属和结构，清理自己管理的表并删除控制套接字。锁文件描述符关闭后释放锁。服务不会删除或覆盖其他程序创建的同名表。

### 命令行

```sh
shadowpass --config /etc/shadowpass/config.toml status
shadowpass --config /etc/shadowpass/config.toml stats
shadowpass --config /etc/shadowpass/config.toml cache list
shadowpass --config /etc/shadowpass/config.toml cache flush
shadowpass --config /etc/shadowpass/config.toml firewall check
shadowpass --config /etc/shadowpass/config.toml firewall install
shadowpass --config /etc/shadowpass/config.toml firewall remove
```

- `status`、`stats`、`cache list` 和 `cache flush` 通过 Unix 控制套接字访问运行中的服务，输出 JSON。套接字默认仅限服务用户及 root 访问。
- `firewall check` 只读检查表归属、计划和当前优先级、已占用的输出优先级、传统 iptables 使用情况、下界计算范围及冲突。它不会修改 nftables 或 Mihomo。
- `firewall install` 探测优先级并原子安装规则，遇到外部同名表会拒绝操作。`firewall remove` 校验归属后删除托管表，表不存在时也可安全执行。

## 防火墙与 nftables 规则管理

服务只管理带有 `managed-by=shadowpass` 注释的 `inet <table>` 表，默认表名为 `shadowpass`。它不会清空全局规则集。

替换或删除前，服务会核对 OUTPUT 链和可选的 PREROUTING 链，包括 NAT 类型、钩子、accept 策略、优先级和 CIDR 规范化后的完整规则顺序。如果多出链或规则，或任何结构与预期不符，服务会报告差异并保留原表。安装和删除都会校验 OUTPUT 优先级。自动计算时会忽略当前托管表。例如，外部将优先级从 `-100` 改为 `-99` 后，两种操作都会报告期望值和实际值，原表保持不变（端到端用例 15）。

OUTPUT 首条规则 `meta mark 0x5350 counter return` 匹配服务在所有上游套接字上设置的 `SO_MARK`，防止连接再次被接管。后续依次处理 UID 排除、内置排除、自定义排除、监听器和上游代理豁免，最后将匹配的连接重定向到回环监听器。

**在本机运行外部代理时，必须排除代理进程的 UID。** `SO_MARK` 只标记 shadowpass 自己的套接字。为 Mihomo 等代理分配独立用户，并把 UID 加入 `firewall.exclude_uids`，使 `meta skuid <uid> counter return` 在接管规则前生效。端到端用例 17 验证了只有一次接入和一次 CONNECT，取消 UID 排除的反例会出现两次接入。目前尚不支持按 cgroup 排除。

安装和替换均使用单个原子批次。已有托管表时先删后建，表不存在时只添加。安装后会回读并核对归属、链优先级和规则顺序。校验失败时会尝试删除刚安装的表并报告错误。服务退出时仅在结构校验通过后删除表。systemd 单元还通过 `ExecStopPost` 在异常退出后尝试执行同样的安全清理。

默认不接管流量。UDP、DNS（端口 53）、回退监听器流量、自身监听端口和上游代理连接均不接管。

## 使用 Podman

构建镜像并运行非特权隔离测试，不更改宿主机网络和 nftables 规则。

```sh
podman build -f deploy/Containerfile -t shadowpass:local .
bash scripts/podman-e2e.sh
```

默认 `runtime` 阶段包含 `/usr/bin/shadowpass`、`/usr/bin/sp-mock`、`/etc/shadowpass/config.toml` 和 `nftables`。`e2e` 阶段额外安装 `curl`、`python3`、`iproute2` 和容器内测试脚本。

脚本在 `--network=none --cap-add=NET_ADMIN` 容器中启动模拟源站、`sp-mock` HTTP CONNECT 代理和服务，用未指定 `--proxy` 的 `curl` 访问直连及回退端口，检查 `inet shadowpass` 表、统计增量和回退路径。运行前后会对比宿主机的 `ip rule`、路由、链路、地址和有权读取时的 `nft list ruleset` 快照。缺少 Podman 或 OCI 运行时无法创建容器时返回 77，表示跳过。

参考主机的 crun 1.14.4 存在相对挂载问题，默认命令能构建镜像，但运行时探测返回 77。通过 `SP_PODMAN_RUNTIME` 指定 crun 1.21 后测试通过。二进制来源、SHA-256 和架构见 [Podman 部署指南](deploy/podman.md)。

**接管宿主机流量需要以 root 身份运行 Podman。** 非特权容器即使设置 `--network=host`，在宿主机网络命名空间中也没有 `CAP_NET_ADMIN`。两种模式默认使用独立的镜像存储。先准备宿主机配置，按需启用接管并排除代理 UID，再以 root 身份构建或导入镜像。已有配置时跳过第一条安装命令。

```sh
sudo install -Dm0644 config/shadowpass.example.toml /etc/shadowpass/config.toml
sudo podman build -f deploy/Containerfile -t shadowpass:local .
# or reuse the rootless build: podman save shadowpass:local | sudo podman load
sudo podman run -d --name shadowpass --network=host --cap-add=NET_ADMIN \
  --security-opt no-new-privileges \
  -v /etc/shadowpass/config.toml:/etc/shadowpass/config.toml:ro \
  --tmpfs /run/shadowpass:rw,mode=0750 \
  shadowpass:local run
```

`meta skuid` 在宿主机网络命名空间中匹配宿主机 UID。隔离测试不覆盖宿主机接管或真实 Mihomo 共存场景。有关 `/run/shadowpass` 控制套接字、访问 `status` 和 `stats`、JSON 表注释所需的 nftables 1.1.x（Debian trixie）及未验证项，见 [Podman 部署指南](deploy/podman.md)。

## 故障排查

- **配置校验失败**。检查 `[listener]` 是否使用回环地址、`[gateway]` 是否使用局域网地址。启用防火墙时 `capture_ports` 不能为空，也不能包含 0、53、监听端口或上游端口。检查是否使用了不支持的配置项、认证或协议。
- **缺少 `SO_MARK` 权限**。按 systemd 单元授予 `CAP_NET_ADMIN`。仅运行本地模拟测试时可设置 `firewall.enabled = false`，关闭接管。
- **表归属、结构或优先级冲突**。用 `nft list ruleset` 检查同名表、外部改动及 Mihomo 链之前的可用优先级。确认后再指定固定优先级或处理冲突表，切勿清空全局规则。
- **流量未被接管**。检查防火墙开关、端口列表、目标是否在 `capture_cidrs` 范围内及是否命中排除规则。结合 `firewall check`、`status`、`stats` 和 `nft list table inet shadowpass` 判断。
- **HTTPS/TLS**。服务只解析 ClientHello 以判断能否安全回退，不解密 TLS。SNI 仅辅助缓存和日志，默认隐藏。
- **回退立即失败或出现循环**。407 表示上游要求认证，当前不支持。其他非 200 响应会记录经过清理的原因并计入统计。若出现 CONNECT 递归，用 `nft list chain inet shadowpass output` 检查本机上游代理的 UID 是否已排除。
- **延迟指标**。执行 `shadowpass stats | jq '.stats'` 查看 `direct_connect_latency`、`fallback_connect_latency`、`tls_handshake_latency`、`ttfb_latency` 和 `relay_duration_latency`。直方图包含微秒级分桶边界、桶计数、`count`、`sum_us` 和 `avg_us`。`tls_handshake_latency` 从 TLS 会话开始计到收到服务端首字节，直连时与 TLS 首字节时间相同，不能单独衡量 TLS 握手耗时。
- **并发限制**。`max_connections` 默认允许 4096 个活跃会话，超限连接会被拒绝并计数。在本地 veth 基准测试中，500 并发时单进程模拟代理出现 CONNECT 响应超时。`http_connect_timeouts` 和 `fallback_failures` 与客户端重置次数一致，已完成隧道的字节数准确。详见[性能报告](docs/PERFORMANCE-REPORT.md)和[自查记录](docs/SELF-REVIEW.md)。

## 与 Mihomo 配合使用

shadowpass 可以独立运行，不会修改 Mihomo 配置。它会读取 nftables 和传统 iptables 规则，选择先于已识别 Mihomo 链执行的安全输出优先级，无法安全共存时拒绝启动。

将 `[upstream]` 中的 `address` 指向 Mihomo 已有的 HTTP CONNECT 监听地址。服务自动排除上游端点。若 Mihomo 运行在本机，请为它设置独立 UID 并加入 `firewall.exclude_uids`。放行流量前，用 `shadowpass firewall check` 确认优先级探测结果，并用 `nft list chain inet shadowpass output` 确认存在 `meta skuid <mihomo-uid> ... return`。

参考测试环境未安装 Mihomo，因此没有验证真实共存场景。第一阶段不覆盖接管上游连接、UDP、DNS 或 Mihomo 回退监听器的场景。

## 测试与性能

```sh
# Module unit + integration tests (no root required)
cargo test --workspace
cargo test --workspace --release

# Gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo build --workspace --release

# Netns end-to-end (rootless unshare -Urn; creates/destroys its own namespace, veth, tables, processes)
bash scripts/e2e-netns.sh

# Isolated podman smoke test (rootless; --network=none, host state snapshotted read-only)
bash scripts/podman-e2e.sh

# Performance harness (release binaries; local netns/veth topology; results JSON under ~/.cache/shadowpass/)
bash scripts/perf-netns.sh --repeats 3 --latency-samples 30 --bulk-seconds 1.0 --conn-seconds 1.0 --concurrency 1,10,100,500
```

如果无法执行 `unshare -Urn`，端到端脚本返回 77，表示跳过。模块、模拟集成、CLI 和防火墙测试可在非 root 下运行。真实 UID 排除测试要求 `/etc/subuid` 中有可用范围，并能用 `setpriv` 和 `unshare --user --map-users` 映射第二个 UID。用例 16 验证 UID 1000 的流量会绕过接管，用例 17 以该 UID 运行模拟代理，验证其出站连接不会再次被接管。映射不可用时脚本会说明跳过原因。

参考环境的 release 端到端测试连续 5 次得到 `PASS=19 FAIL=0 SKIP_OPTIONAL=2`，包含 17 个用例和 2 项清理检查，跳过项为未安装的 Mihomo 和尚未实现的 cgroup 排除。关闭代理 UID 排除后，接入计数增加 2，未满足用例 17 要求的增量 1。用例 13 曾因模拟源站监听队列过小和代理递归而偶发失败，现已将队列从 5 调到 512 并排除代理 UID。相关记录见 `experiments/evidence/e2e-stability.log` 和 `experiments/evidence/e2e-negative-proxy-exclusion.log`。

参考主机未安装 `cargo machete`，该项跳过。[测试报告](docs/TEST-REPORT.md)列出了 119 项测试。[性能报告](docs/PERFORMANCE-REPORT.md)记录了吞吐量、延迟和开销。最终一轮中，并发数为 1 和 500 时直连吞吐量未达到基线的 90%。第 4 轮没有变更转发逻辑，因此未重跑性能测试。

参考环境使用非特权 Podman 5.2.5 和 crun 1.21 的隔离测试结果为 `SUMMARY pass=32 fail=0`、`host-state-unchanged` 和 `PODMAN_E2E OK host_checks=4 container_pass=32 container_fail=0`，见 `experiments/evidence/podman-e2e.log`。以 root 身份运行 Podman 接管宿主机流量的步骤仅有文档说明，未在该测试中执行。
