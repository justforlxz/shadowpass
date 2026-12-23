# Shadowpass 阶段 0：网络路径调查与拦截点决策

- 调查主机：`<host>`（UOS Desktop 25 Professional）
- 调查日期：2026-12-23
- 范围：仅阶段 0（网络路径、original destination、priority、拦截点决策）
- 实验代码：`experiments/`；原始证据：`experiments/evidence/*.log`
- 复现：`./experiments/run-all.sh`

本文所有结论都来自本机实测或明确标注来源的文档；没有实测的部分写“未验证”，不把文档推断写成已验证事实。

## 0. 结论摘要

1. **拦截点选“应用原始连接层”**：在本机 `OUTPUT` 的 `nat` hook 上用独立 `inet` table、独立 base chain 执行 `redirect to :PORT`。不选“Mihomo DIRECT 出站层”，因为无法在不依赖 Mihomo 内部实现的前提下可靠区分 Mihomo 的 DIRECT socket 与远端节点 socket。
2. **original destination 在“本机 OUTPUT + nat REDIRECT + conntrack”场景下可用**：IPv4 `SO_ORIGINAL_DST`、IPv6 `IP6T_SO_ORIGINAL_DST` 在 accept 后立即读取均返回正确原始目标；500 并发、快速 RST 场景均未出现错误。**但必须 accept 后立即读取并缓存**：conntrack 条目过期后 `getsockopt` 返回 `ENOENT`。
3. **priority 不硬编码**：nat chain 的 priority 必须大于 `-200`（conntrack 的位置）；数值越小越早执行；相同 priority 顺序未定义。启动时用 `nft -j` 读取运行时 ruleset，选一个未被占用且大于 `-200` 的 priority；无可用值就失败并给出诊断。
4. **只管理自己的 `inet` table**：table 创建时写 ownership comment；重载用 `delete table + add table/chain/rule` 的单次 `nft -f` batch 原子替换；停止只删自己的 table；禁止 `nft flush ruleset`。
5. **未在真实 Mihomo 上实测**：本机没有安装/运行 Mihomo，无法记录其版本、配置和 base chain。Mihomo 相关结论仅为文档依据 + 生产主机待核实项。

## 1. 环境与版本

`experiments/evidence/host-facts.log` 的 `versions` 段原始输出：

| 项目 | 实测值 |
|---|---|
| 内核 | `Linux <host> 6.6.0-amd64-desktop #25.00.2503.004 SMP PREEMPT_DYNAMIC Wed Dec 16 11:19:38 CST 2026 x86_64 GNU/Linux` |
| 发行版 | `PRETTY_NAME="UOS Desktop 25 Professional"`, `ID=uos`, `VERSION_ID="25"`, `VERSION_CODENAME=snipe` |
| nftables | `nftables v1.1.3 (Commodore Bullmoose #4)` |
| rustc | `rustc 1.103.0-nightly (bd0fb336e 2026-12-21)`（`~/.cargo/bin/rustc`） |
| cargo | `cargo 1.103.0-nightly (27b02cce6 2026-12-18)`（`~/.cargo/bin/cargo`） |
| sccache | `sccache 0.21.0`（`~/.local/bin/sccache`） |

### 1.1 权限与实验隔离

- `sudo -n true` 返回 `sudo: 需要密码`，rc=1；本机没有免密 sudo。
- 非 root 读取宿主 nftables 失败：

```text
$ nft -a list ruleset
Operation not permitted (you must be root)
netlink: Error: cache initialization failed: Operation not permitted
rc=1
```

因此**宿主的完整 nftables ruleset 在本阶段无法读取**，这是阶段 0 的一个已知缺口；生产部署必须以 root 重新采集（见 §9）。

- `unshare -Urn` 在本机可用（rc=0）。所有会修改网络状态的实验（nftables、veth、路由、`ip rule`）都在**新的 rootless user+network namespace** 中执行，退出即销毁；没有修改宿主路由、`ip rule`、nftables、DNS 或 Mihomo 配置。
- 内核已加载 `nft_tproxy`、`nf_tproxy_v4/v6`、`nft_redir`、`nft_chain_nat`、`nf_nat`、`nf_conntrack`、`nf_defrag_ipv4/6`、`nft_compat`、`nf_tables` 等模块（`host-facts.log` 的 `kernel-modules` 段）。

## 2. 实测网络状态

### 2.1 `ip rule`

`host-facts.log` 的 `ip-rule` 段：

```text
$ ip rule show
0:      from all lookup local
220:    from all lookup 220
2500:   from all to 10.0.x.x/16 lookup main
2500:   from all to 10.10.x.x/16 lookup main
2500:   from all to 10.20.x.x/16 lookup main
2500:   from all to 10.30.x.x/16 lookup main
5210:   from all fwmark 0x80000/0xff0000 lookup main
5230:   from all fwmark 0x80000/0xff0000 lookup default
5250:   from all fwmark 0x80000/0xff0000 unreachable
5270:   from all lookup 52
32766:  from all lookup main
32767:  from all lookup default
```

IPv6 规则没有 `2500: ... to 10.x/16 lookup main` 这组规则，其余规则相同。

关键事实：

- 存在 `fwmark 0x80000/0xff0000` 的 Tailscale 规则；Smart Proxy 自用 mark 必须避开这个掩码。
- `5270: from all lookup 52` 会让大量目标先查 table 52，而不是 main。
- `table 220` 被规则引用，但 `ip route show table 220` 返回 `Error: ipv4: FIB table does not exist.`（rc=2）。

### 2.2 路由

`host-facts.log` 的 `routes` 段（已脱敏 Tailscale CGNAT peer 地址）：

```text
$ ip route show
default via 10.20.x.x dev wlp1s0 proto dhcp src 10.20.x.x metric 600
10.20.x.x/23 dev wlp1s0 proto kernel scope link src 10.20.x.x metric 600

$ ip -6 route show
240e:x dev wlp1s0 proto kernel metric 600 pref medium
240e:x/112 dev wlp1s0 proto ra metric 600 pref medium
fd7a:115c:a1e0::x dev tailscale0 proto kernel metric 256 pref medium
fe80::/64 dev tailscale0 proto kernel metric 256 pref medium
fe80::/64 dev wlp1s0 proto kernel metric 1024 pref medium
default via fe80::x dev wlp1s0 proto ra metric 600 pref medium
```

`ip route get` 的差异说明了为什么不能只看 main：

```text
$ ip route get 223.5.5.5
223.5.5.5 via 10.20.x.x dev wlp1s0 src 10.20.x.x uid <uid>

$ ip route get 1.1.1.1
1.1.1.1 dev tailscale0 table 52 src 100.x.x.x uid <uid>

$ ip route get 8.8.8.8
8.8.8.8 dev tailscale0 table 52 src 100.x.x.x uid <uid>

$ ip route get 198.18.0.1
198.18.0.1 dev tailscale0 table 52 src 100.x.x.x uid <uid>

$ ip route get 10.20.x.x
10.20.x.x dev wlp1s0 src 10.20.x.x uid <uid>
```

`table 52` 是 Tailscale 的 fake-IP / 分流表（约 57 行），包含 `1.1.1.1`、`8.8.8.8`、Telegram 网段、`10.42.x.x/24`、`100.x.x.x/10` peer 地址、以及 **`198.18.0.0/16`、`198.19.0.0/16`**。这几个网段与 Smart Proxy 的默认排除范围直接相关。

### 2.3 nftables 能力（rootless netns）

`nft-basics.log`、`priority-order.log`、`batch-lifecycle.log` 的关键结果：

```text
$ nft add table inet sp
$ nft add chain inet sp out "{ type nat hook output priority -100; policy accept; }"
$ nft add rule inet sp out tcp dport 8080 redirect to :17890
$ nft list ruleset
table inet sp {
    chain out {
        type nat hook output priority dstnat; policy accept;
        tcp dport 8080 redirect to :17890
    }
}
```

- `priority -100` 在 `list ruleset` 中显示为 `dstnat`；`redirect to :PORT` 在本机内核上可用。
- `add table`、`add chain` 是幂等的（重复执行 rc=0）；**`add rule` 不幂等**，重复执行会插入两条相同规则。因此规则安装不能用无脑重复 `add rule`。
- table 和 chain 都支持 `comment`；`nft -j list ruleset` 中能读到 `comment`、`type`、`hook`、`prio`。
- `nft -j` 的链元数据示例：

```json
{"chain":{"family":"inet","table":"sp2","name":"out","handle":1,
          "comment":"managed-by=shadowpass","type":"nat","hook":"output",
          "prio":-100,"policy":"accept"}}
```

### 2.4 Mihomo 现状

`host-facts.log` 的 `mihomo-presence` 段：

- `command -v mihomo` / `command -v clash`：`none found`
- `pgrep -af mihomo`：只匹配到执行 `pgrep` 的 shell 自身
- `~/.config/mihomo-party/profiles`：目录存在但为空
- 用户 systemd：没有 `mihomo`/`clash` unit
- 系统 `ip-rule.service`：`loaded/inactive (dead)`，描述为 “Add custom IP rule and iptables for Tailscale/Clash”，最近一次退出状态 0/SUCCESS

因此本机：

- **无法记录 Mihomo 版本、关键配置、TUN 配置、base chain、priority 和 mark**；
- **未在真实 Mihomo 上实测**；
- 也**没有**为了本阶段在 podman/独立 netns 中临时启动 Mihomo（按任务约定，不把未做的实验写成已验证）。

Owner 的裁决是：本项目只依赖标准 nftables 能力 + 一个 HTTP CONNECT 上游；Mihomo 只是生产环境的一种上游实现，不作为硬依赖。Mihomo 相关的部署前提见 §7，全部标注为“文档依据 + 待生产主机现场核实”。

## 3. 两个候选拦截点

### 3.1 候选 A：应用原始连接层（本机 OUTPUT nat REDIRECT）

在本机应用发起 `connect()` 后、Mihomo 处理之前，用 `inet` table 的 `nat` OUTPUT base chain 对选定 TCP 流量 `redirect to :PORT`，由 Smart Proxy 的透明 listener 接管。

- 优点：
  - 只依赖标准 nftables + original-destination socket option，不依赖 Mihomo 内部实现。
  - 不要求 Mihomo 在场；测试可用 mock HTTP CONNECT 上游。
  - 可以在自己的 table 内精确控制捕获/排除条件。
  - original destination 已实测可靠（见 §4）。
- 代价：
  - 被捕获的连接**不会继续走用户原有的 Mihomo 分流规则**（包括 `GEOIP,CN,DIRECT` 等），这是明确的行为改变，必须通过“默认不接管 + 显式配置 + 精确捕获范围”来约束。
  - DIRECT 失败后要送到 Mihomo 的专用 listener 时，必须确保该 listener 使用固定 `proxy` 出站，避免再次命中 DIRECT 规则（见 §7）。
  - 需要处理 Smart Proxy 自身出站流量，避免递归捕获。

### 3.2 候选 B：Mihomo DIRECT 出站层

只拦截 Mihomo 已经判定为 DIRECT 的上游连接。

- 这个方案必须先证明“如何区分 Mihomo 的 DIRECT socket 与它到远端代理节点的 socket”。
- 仅按 Mihomo UID 一刀切不行：同一个 Mihomo 进程既创建 DIRECT socket，也创建到代理节点的 socket。
- 要精确区分，只能依赖 Mihomo 内部行为（socket mark、cgroup、连接表、私有 API 等），这些不是稳定的公开契约，也把 Smart Proxy 绑定到特定 Mihomo 版本/实现。
- Mihomo listener 的 `routing-mark` 文档字段只是“给监听 socket 设置 mark”，不能证明其出站 DIRECT socket 带有可区分的标记；未在真实 Mihomo 上验证。
- 即使能区分，仍然要处理原始目标获取、自排除、回退 listener、Mihomo 重载后的重新识别，复杂度不低于候选 A，却多了一层版本耦合。

### 3.3 比较与决策

| 维度 | 候选 A：应用原始连接层 | 候选 B：Mihomo DIRECT 出站层 |
|---|---|---|
| 依赖 | 标准 nftables + original-dst socket option | 依赖 Mihomo 内部实现/版本 |
| 能否区分 DIRECT 与代理节点 socket | 不需要区分 | 必须证明；仅 UID 不可行 |
| 无 Mihomo 时可测试 | 可以（mock HTTP CONNECT） | 不行 |
| 对用户 Mihomo 规则的影响 | 被捕获流量绕开原规则（需显式声明/收窄范围） | 保留原规则，但只在 Mihomo 存在时有效 |
| original destination | 已实测可靠（§4） | 取决于 Mihomo 提供的连接信息，未验证 |
| Smart Proxy 自排除 | mark/UID/cgroup 可精确控制 | 还要避免误排/漏排 Mihomo 自身 socket |
| 实现风险 | 中（conntrack 依赖、priority 探测） | 高（版本耦合、不可验证） |

**决策：采用候选 A。** 理由：

1. 它是唯一能在“本机无 Mihomo”的测试环境里完整验证的方案；
2. 它不要求 Smart Proxy 理解 Mihomo 的内部分流；
3. original destination 的关键风险已通过实验量化并有明确的规避方式（accept 时立即读取）；
4. 候选 B 的核心前提（可靠区分 DIRECT/代理节点 socket）在本机无法验证，也不能仅凭文档假设。

**影响声明**：候选 A 会改变被捕获流量的既有分流行为。实现必须默认不接管、只在配置明确列出的目标/端口范围内接管，并把这些影响写进状态输出；不得静默改变用户的 Mihomo 策略。

## 4. original destination 实验

### 4.1 方法

实验全部在 rootless netns 中：

1. 创建 `inet sp` 的 nat OUTPUT chain，priority `-100`（`dstnat`），规则 `tcp dport 8080 redirect to :17890`。
2. listener 绑定 `127.0.0.1:17890`（IPv4）或 `[::1]:17890`（IPv6）。
3. 客户端连接任意目标 `:8080`：`192.0.2.1`（/32 加在 lo）、`198.51.100.7`（veth 路由）、`2001:db8::1`（/128 加在 lo）、`2001:db8:1::7`（veth 路由）。
4. accept 后对 accepted socket 调用 `getsockopt(SOL_IP, SO_ORIGINAL_DST=80, 16 bytes)` 或 `getsockopt(SOL_IPV6=41, IP6T_SO_ORIGINAL_DST=80, 28 bytes)`。

`experiments/origdst-probe.rs` 直接用 `extern "C"` 声明 `getsockopt`/`setsockopt`，不依赖 `libc` crate；由 `lib.sh` 用 sccache 编译。

### 4.2 实测结果

`experiments/evidence/origdst.log`：

| 场景 | 结果 |
|---|---|
| IPv4 loopback 目标 `192.0.2.1:8080` | `accepted=5 ok=5 wrong=0 errors=0`，`sample=orig=192.0.2.1:8080` |
| IPv4 veth 路由目标 `198.51.100.7:8080` | `accepted=5 ok=5 wrong=0 errors=0`，`sample=orig=198.51.100.7:8080` |
| IPv6 loopback 目标 `[2001:db8::1]:8080` | `accepted=5 ok=5 wrong=0 errors=0`，`sample=orig=2001:db8::1:8080` |
| IPv6 veth 路由目标 `[2001:db8:1::7]:8080` | `accepted=5 ok=5 wrong=0 errors=0`，`sample=orig=2001:db8:1::7:8080` |
| 非重定向直连 `127.0.0.1:17890` | `accepted=3 ok=3`，但 `orig=127.0.0.1:17890`（listener 自身地址，**不是错误**） |
| 50 个快速连接 + RST（accept 前 RST） | `accepted=50 ok=50 wrong=0`，`sample=orig=192.0.2.1:8080` |
| 500 并发连接 | `requested=500 connected=500 errors=0 accepted=500 ok=500 wrong=0 opt_err=0` |

关键结论：

- accepted socket 的本地地址被改写成 listener 地址，原始目标由 original-dst socket option 提供；
- IPv4 的 `sockaddr_in` 为 16 字节，IPv6 的 `sockaddr_in6` 为 28 字节；
- **非重定向连接不会报错**，而是返回 listener 自身地址/端口。因此必须做 guard：如果 original dst 与 listener 地址相同（或落在明确排除的 loopback/listener 上），按“非捕获连接”处理，不能当成原始目标。

### 4.3 get/setsockopt 边界

`origdst.log` 的 `getsockopt-buffer-size-boundaries`：

- IPv4：8、12 字节返回 `EINVAL`；16 字节成功；20 字节也成功（多出的字节为未使用/填充）。
- IPv6：8、12、16、20 字节均 `EINVAL`；28 字节成功。

因此实现缓冲区必须分别按 `sockaddr_in`（16）和 `sockaddr_in6`（28）分配，不能共用 16 字节缓冲区处理 IPv6。

### 4.4 conntrack 依赖与竞态

这是本阶段最重要的风险实验。把 netns 内的 `nf_conntrack_tcp_timeout_established` 设为 2 秒，建立重定向连接，accept 后**等待 4 秒**再读取 original dst：

```text
IPv4: RESULT mode=v4-single local=127.0.0.1:17890 orig=ERROR sleep_before_orig=4 err=No such file or directory (os error 2)
IPv6: RESULT mode=v6-single local=[::1]:17890  orig=ERROR sleep_before_orig=4 err=No such file or directory (os error 2)
```

同一实验在立即读取时返回正确的 `192.0.2.1:8080` / `[2001:db8::1]:8080`。结论：

- original destination 依赖 conntrack 条目存在；
- 条目过期/被驱逐后 `getsockopt` 返回 `ENOENT`；
- **必须在 accept 之后立即读取并缓存**，之后的会话状态机只使用缓存值；
- 读取失败时必须 fail-closed：关闭连接并记录错误，不能猜测目标或回退到 listener 地址。

这也对应 Linux 透明代理文档中关于 REDIRECT 改写目标、原始目标恢复存在竞态限制的说明。本实验能证明“连接存活期间立即读取可靠”，但不能证明在极端 conntrack 压力/驱逐下永远成功；实现必须保留失败路径。

### 4.5 TPROXY / mark / policy routing 的实测代价

`experiments/evidence/tproxy-output-limit.log`：

1. `tproxy` 在 nat OUTPUT 和 filter OUTPUT 上都被内核拒绝：

```text
Error: Could not process rule: Operation not supported
add rule inet t natout tcp dport 8080 tproxy to :17890
nat_output_tproxy_rc=1

Error: Could not process rule: Operation not supported
add rule inet t fout tcp dport 8080 tproxy to :17890
filter_output_tproxy_rc=1
```

在 `filter hook prerouting priority mangle` 上可以安装（`prerouting_tproxy_rc=0`），但这不覆盖本机 OUTPUT 的初始路径。

2. OUTPUT 中 `meta mark set 0x1` + `ip rule fwmark 0x1 lookup 100` + `ip route add local 198.51.100.0/24 dev lo table 100`：

```text
connect: ERROR TimeoutError('timed out')
meta mark set 0x1 tcp dport 8080 counter packets 1 bytes 60
prerouting ... counter packets 0 bytes 0 tproxy to :17890
```

即：mark 规则命中了 1 个包，但 prerouting 的 TPROXY 计数器仍为 0，连接超时；本机生成的流量没有被该组合捕获。

3. 直接在 socket 上设置 `SO_MARK=0x1`：

```text
$ ip route get 198.51.100.7 mark 1
local 198.51.100.7 dev lo table 100 src 198.51.100.7 mark 1 uid <uid>

$ connect(...)
connect ERROR OSError(101, 'Network is unreachable')
```

路由查找与 socket connect 的行为不一致，进一步说明该方案不可作为稳定拦截路径。

代价汇总：

- 需要额外的 `ip rule`、路由表、local 路由，甚至 `IP_TRANSPARENT` 权限；
- 与现有 Tailscale 的 `fwmark 0x80000/0xff0000` / `table 52` 规则存在冲突面；
- 仍不能在 OUTPUT 上可靠捕获本机生成的 TCP；
- 对 original destination 的获取没有带来收益（反而更复杂）。

**结论：不采用 TPROXY/mark/policy-routing。采用 OUTPUT nat REDIRECT + accept 时立即读取 original dst。**

## 5. priority 选择结论

`experiments/evidence/priority-order.log` 与 `nft-basics.log`：

1. **nat chain 的 priority 必须大于 -200**。`-201` 和 `-200` 都被拒绝：

```text
Error: Chains of type "nat" must have a priority value above -200
priority=-201 rc=1
priority=-200 rc=1
priority=-199 rc=0
priority=-150 rc=0
priority=-100 rc=0
priority=0 rc=0
priority=50 rc=0
priority=100 rc=0
```

conntrack 位于 `-200`，所以任何合法的 nat priority 都在 conntrack 之后，满足“NAT hook 在 conntrack 建立之后”的要求。

2. **数值越小越早执行**：链 `b=-50`、`c=0`、`a=10` 的 trace 顺序是 `b -> c -> a`。

3. **相同 priority 顺序未定义**：两个链 `x`、`y` 都是 priority 5，实测执行为 `y -> x`（y 后创建）。这个顺序不能依赖，nftables 文档也明确相同 priority 的顺序未定义。

4. `nft -j list ruleset` 能读到每条链的数值 `prio`，可用于启动时探测：

```json
{"family":"inet","table":"shadowpass","name":"output","type":"nat",
 "hook":"output","prio":-155,"policy":"accept"}
```

5. 在干净 netns 中，priority `-155` 的 probe chain 可以在一个 batch 中插入/删除（`probe_add_rc=0`、`probe_remove_rc=0`）。

**选择算法（实现约束）**：

1. 以 root 读取 `nft -j list ruleset`；
2. 收集所有 `family=inet` 且 `hook=output` 的链的 `prio`（包括可能的 Mihomo 链）；
3. 从一组候选值中选第一个“不在已占用集合中且大于 -200”的值；
4. 如果没有可用值，启动失败并输出已占用 priority 列表和诊断；
5. 安装后把实际使用的 priority 写入状态输出/日志；运行期间不修改已有链。

**不把 `-155`、`-151` 或任何未验证值写死。** `-155` 只是本实验用来证明“可以在空闲 priority 插入 chain”的示例；它不是本项目的最终选择，因为本机没有 Mihomo，无法证明该值在真实生产 ruleset 中空闲。

**残余风险**：Mihomo 可能在 Smart Proxy 启动后重载并插入相同 priority 的链。相同 priority 顺序未定义，无法在启动时完全消除。实现必须在启动时拒绝已知冲突，并在文档/状态中提示生产主机在 Mihomo 重载后重新检查；不能通过猜测避开未知的未来链。

## 6. 规则生命周期、幂等性与异常退出

`experiments/evidence/batch-lifecycle.log`：

1. **`nft -f` batch 是原子的**：v1 安装 `dport 8080 -> :17890`；v2bad batch 同时包含 `delete table`、新规则和一条非法规则，整体返回 rc=1，旧 v1 table/rule 完整保留；换成合法 v2 batch 后 rc=0，规则原子替换为 `8081 -> :17891`。
2. `nft delete table inet does_not_exist` 返回 rc=1（`No such file or directory`），不是静默成功；实现不能把“删除不存在”当成成功。
3. **ownership comment 必须在创建 table 时写入**：`add table inet sp { comment "managed-by=shadowpass"; }` 后 `nft list ruleset` 能读到 comment；对已存在的 table 再次 `add table ... { comment "different-comment"; }` 返回 rc=0，但原 comment **不会更新**。因此：
   - 创建时写 comment；
   - 修改前先读 comment/结构，只有匹配预期 ownership 才允许 delete/replace；
   - 不能通过重新 `add table` 来“修复” comment。
4. 重载/重复启动：`install.nft` 首次安装 rc=0；连续执行两次原子 replace batch（`delete table + add table/chain/rule`）均 rc=0，最终只有 1 条规则。
5. 异常退出：后台进程安装规则后被 `kill -9`，table 仍在内核中（nftables 状态不随进程退出自动清理）。
6. 清理：`nft delete table inet sp` rc=0，只删除自己的 table，ruleset 为空。

实现约束：

- 安装：先检查 table 是否存在/ownership；不存在则 `add table`（带 comment）+ chain + rule 一次 batch；存在则在一个 batch 内 `delete table` + 重新创建，避免半成品。
- 禁止 `nft flush ruleset`；禁止删除/重建非自己的 table。
- 异常退出后规则会残留：下次启动必须能识别并安全替换；停止/升级必须显式清理自己的 table（systemd `ExecStopPost` 或 `shadowpass firewall cleanup`）。
- 重复启动不能重复插入规则；`add rule` 本身不幂等，必须走 replace/精确 handle 删除。

## 7. Mihomo 对接前提（文档依据，待生产主机核实）

本节全部为**文档依据 + 待核实项**，本机没有 Mihomo，未在真实 Mihomo 上实测。

### 7.1 专用 HTTP CONNECT listener（固定出站）

Mihomo 的 listener 通用字段（<https://wiki.metacubex.one/en/config/inbound/listeners/>）包括 `name`、`type`、`listen`、`port`、`routing-mark`、`rule`、`proxy`。其中：

- `proxy`：非空时直接使用指定出站代理/代理组；为空时使用 `rules`。
- `routing-mark`：Linux only，给监听 socket 设置 mark。

HTTP listener（<https://wiki.metacubex.one/en/config/inbound/listeners/http/>）配置形态：

```yaml
listeners:
  - name: shadowpass-fallback
    type: http
    listen: 127.0.0.1
    port: 17891
    proxy: shadowpass-upstream   # 必须是非空、固定的出站
```

生产部署前提：

- 给 Smart Proxy 的回退连接使用**专用 listener**，并显式设置 `proxy` 为固定的代理/代理组；
- 不能留空 `proxy`，否则会再次走 `rules`，可能再次命中 `DIRECT`，形成“回退又直连”的循环/语义错误；
- listener 只监听 loopback，Smart Proxy 需要排除该 loopback 目标，避免再次被自己的 REDIRECT 捕获。

### 7.2 TUN / auto-redirect 的规则

Mihomo TUN 文档（<https://wiki.metacubex.one/en/config/inbound/tun/>）说明：

- `auto-route`：自动设置全局路由，把流量导入 TUN；
- `auto-redirect`：Linux only，自动配置 iptables/nftables 重定向 TCP，依赖 `auto-route` 开启；
- `iproute2-table-index` 默认 `2022`，`iproute2-rule-index` 默认 `9000`；
- `route-address` / `route-exclude-address` 控制进入 TUN 的网段；
- `strict-route` 在 Linux 上会让不支持的网络不可达，并阻止地址泄漏。

这些字段会在生产主机上创建真实的 ip rule/路由表/nftables 链。**具体版本、实际 chain family/hook/type/priority/mark 必须现场用 `nft -a list ruleset`、`ip rule`、`ip route show table all` 采集**，不能照抄文档默认值。

### 7.3 与 Tailscale 的冲突面

本机已存在：

- `198.18.0.0/16`、`198.19.0.0/16` → `tailscale0`（table 52）；
- `fwmark 0x80000/0xff0000` 的 ip rule；
- `100.x.x.x/10` 的 Tailscale peer 地址；
- `10.20.x.x/16` 等内网直连路由。

因此 Smart Proxy 的默认排除范围必须覆盖：loopback、链路本地、组播/广播、未指定地址、Tailscale fake-IP `198.18.0.0/15`、`100.x.x.x/10`、以及配置的内网 CIDR。自用 mark 选定为 `0x5350`，不落入 `0x80000/0xff0000` 掩码。

### 7.4 生产主机现场核实清单

在有 Mihomo 的生产主机上，部署前必须记录并核对：

1. Mihomo 版本、实际生效的 TUN/listener 配置；
2. `ip rule`、`ip route show table all`、`nft -a list ruleset`；
3. Mihomo 在 OUTPUT/PREROUTING 上的 family/hook/type/priority/mark；
4. 是否与 Smart Proxy 选定的 priority 冲突；
5. 专用 fallback listener 是否真的使用固定 `proxy` 出站；
6. Smart Proxy 自身出站流量是否被 Mihomo TUN 再次接管（必要时用 Mihomo 的 `exclude-uid`/`include-uid` 或 Smart Proxy 的 mark 配合排除）；
7. fallback listener 的 loopback 流量是否被 Smart Proxy 自己的 REDIRECT 捕获。

## 8. 最终架构决策

```text
Application
    |
    | TCP connect(original dst)
    v
inet shadowpass / nat OUTPUT chain
    |  priority: runtime-probed, > -200, free, never equal to existing output priority
    |  redirect to 127.0.0.1:<transparent port>
    v
Smart Proxy transparent listener
    |
    +--> accept 后立即 getsockopt(SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST)，失败则 fail-closed
    |
    +--> bypass/exclude 检查
    |
    +--> DIRECT 上游（自身 socket 打 mark 0x5350，绕过 REDIRECT）
           |
           +--> connect 失败 / TLS ClientHello 后、服务端首字节前 RST/超时
                    |
                    v
              HTTP CONNECT 到 Mihomo 专用 listener（固定 proxy 出站）
```

实现约束：

- 只管理自己的 `inet` table（建议 `shadowpass`），table/chain 带 ownership comment；
- nat OUTPUT chain priority 运行时探测，大于 `-200`、不等于任何现有 output 链的 priority；无可用值则启动失败；
- accept 后立即读取并缓存 original dst；IPv4 16 字节、IPv6 28 字节；读取失败关闭连接；
- guard：original dst 等于 listener 地址/端口、落在 loopback/排除网段时，不当成捕获目标；
- Smart Proxy 的 DIRECT/HTTP CONNECT 出站 socket 设置 `SO_MARK=0x5350`，nft 规则首条 `meta mark 0x5350 return`；mark 不落入 Tailscale 的 `0x80000/0xff0000`；
- 默认不接管；只接管配置明确列出的 CIDR/端口；默认排除 loopback、链路本地、组播/广播、未指定地址、`198.18.0.0/15`、`100.x.x.x/10`、内网 CIDR；
- 回退目标排除 loopback/listener；
- 安装/重载使用单次 `nft -f` 原子 batch；停止只删除自己的 table；禁止 `nft flush ruleset`；
- 本阶段**不实现**完整 Rust 项目、不写系统级规则安装代码；以上是阶段 1+ 的实现契约。

## 9. 未解决风险与遗留问题

1. **没有真实 Mihomo 实测**：本机无 Mihomo，无法验证其版本、TUN 配置、base chain、priority、mark、auto-redirect 行为；§7 全部是文档依据，生产主机必须现场核实。
2. **宿主 nftables 无法读取（非 root）**：本阶段无法记录宿主现有链；生产部署必须以 root 采集并检查冲突。
3. **conntrack 驱逐风险**：original dst 依赖 conntrack；条目过期后 `getsockopt` 返回 `ENOENT`。已用“accept 后立即读”规避，但极端压力/驱逐下仍可能失败；失败必须关闭连接，不能猜测。
4. **相同 priority 顺序未定义**：Mihomo 可能在 Smart Proxy 启动后重载并插入相同 priority 的链；启动探测无法覆盖未来变化。需要在生产主机上把“Mihomo 重载后重新检查 priority”列入运维检查，或与 Mihomo 配置协同固定优先级（未验证）。
5. **捕获范围与 Mihomo 分流的行为改变**：候选 A 会让被捕获流量绕开用户原有的 Mihomo 规则；必须默认不接管、显式配置范围，并在状态/日志中声明。
6. **Tailscale 冲突**：`198.18.0.0/15` fake-IP、`100.x.x.x/10`、`fwmark 0x80000/0xff0000`、table 52 都可能与捕获范围/自排除冲突；默认排除已列出，但生产环境仍需逐项核对。
7. **规则残留**：进程异常退出后 nftables 规则仍在；需要下次启动识别、停止时清理，并防止重复插入。
8. **IPv6 双栈 listener**：std `TcpListener` 在 bind 后不能可靠设置 `IPV6_V6ONLY`（实验得到 `EINVAL`）；必须分别绑定 `127.0.0.1` 和 `[::1]`，或在 bind 前用 socket2 设置。
9. **rootless netns 与宿主差异**：所有 nft/路由实验在 rootless netns 中完成，内核版本相同，但宿主已有 Tailscale 规则/路由会影响实际路径；生产必须在真实宿主上复测。
10. **性能未测**：本阶段不包含性能测试；REDIRECT 的吞吐/延迟代价在阶段 1+ 评估。

## 10. 复现方式与证据索引

```bash
cd <repo>
./experiments/run-all.sh
```

- `host-facts.sh`：只读宿主信息；输出 `experiments/evidence/host-facts.log`
- `nft-basics.sh`：netns 内的 nat/redirect、幂等性、comment、priority 边界；`nft-basics.log`
- `priority-order.sh`：priority 顺序、相同 priority、probe chain；`priority-order.log`
- `batch-lifecycle.sh`：原子 batch、ownership、重载/重复启动/异常退出；`batch-lifecycle.log`
- `origdst.sh`：IPv4/IPv6 original dst、RST、conntrack 过期、缓冲区、500 并发；`origdst.log`
- `tproxy-output-limit.sh`：OUTPUT TPROXY 不支持、mark/policy-routing 不捕获；`tproxy-output-limit.log`
- `mark-exclusion.sh`：Smart Proxy mark 绕过 REDIRECT；`mark-exclusion.log`

所有会修改网络状态的脚本都在 `unshare -Urn` 内运行；退出后 netns 销毁，未触碰宿主规则。