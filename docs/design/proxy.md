# 带端口敲门的 SOCKS5 / HTTP(S) 正向代理：设计与可行性报告

> 状态：已实现并注册为 `proxy` 模块（`internal/modules/proxy`，构建标签 `no_proxy`），页面为「正向代理」/ `/proxy`。
> 本文保留探索阶段的结论与取舍；早期原型的路径已迁移，当前行为以代码与测试为准。
> 结论：Gately 现有的四层转发、来源准入（iplist）、敲门授权（knockgate）与出站代理（proxyx）
> 足够支撑该能力，不需要新增系统依赖；真正的成本在「同一端口既要收敲门报文又要被防火墙拦截」的
> 互斥处理、前端页面与 10 语言文案。

## 1. 需求

在 Gately 里增加一个正向代理，让浏览器或其他客户端把 Gately 当作出口：

- 支持 SOCKS5（浏览器的「SOCKS5 代理」、`curl -x socks5h://`、rclone/ssh 等）；
- 支持 HTTP 代理，包括 HTTPS 站点常用的 `CONNECT` 隧道（`curl -x http://`、系统代理设置）；
- **未经过端口敲门的来源不能使用代理**：敲门成功后才允许建立代理连接；
- 尽量不新增依赖、不开新攻击面，配置与审计沿用 Gately 的既有方式。

## 2. 可复用的现有能力

| 能力 | 位置 | 在本功能中的用途 |
| --- | --- | --- |
| TCP 监听、连接上限、单来源上限、封禁表、统计 | `internal/l4proxy` | 每个代理端口直接复用 `Server.ServeTCP` |
| 来源名单与敲门判定 | `internal/iplist` | 规则嵌入 `Access`，连接建立前用 `Filter.Reason` 判断 |
| 敲门授权登记表 | `internal/knockgate` | `Allowed` 按来源查授权；`SetSPAPorts` 登记接收 TCP 敲门报文的端口；`SetUsers` 登记引用 |
| 在同一 TCP 端口识别敲门报文 | `internal/modules/protoroute`（`sniff.go`、`runner.go`） | 首字节/前缀识别方式可照搬，实现在 `poc/proxy/spa.go` |
| 敲门规则的防火墙拦截 | `internal/modules/knock` | 规则开启 `Firewall` 后由 nftables/iptables 丢弃未授权 SYN |
| 出站代理（http/https/socks5） | `internal/proxyx` | 连接目标可再经上游代理，目标域名由代理解析 |
| 本机转发链路识别 | `internal/hops` | 目标在本机时登记一跳，管理界面能显示访问路径 |
| 自动放行防火墙 | `internal/fwopen` | 与端口转发一致，按规则放行监听端口 |
| 规则列表 REST / 分组 / 启停 / 复制 | `internal/crud` | `Collection[Rule]` 直接得到一套管理接口 |

没有现成的正向代理服务端代码（`proxyx` 只是出站客户端），需要新写 SOCKS5 与 HTTP 代理的协议部分。

## 3. 总体结构

```
                    ┌─────────────── 进程内准入 ───────────────┐
client ──TCP──▶ 监听器 ▶ banlist + iplist.Filter(名单/拒绝名单/敲门)
  │                │                                              │
  │                ├─ 0x05 …………… SOCKS5：协商 → 认证 → CONNECT
  │                ├─ "CONNECT/GET …" HTTP：认证 → CONNECT / 绝对 URI 转发
  │                └─ base64 串 ……… 敲门报文 → knockgate.Submit（不回复）
  │                                                               │
  └───────────────────────────────┬───────────────────────────────┘
                                  ▼
                     proxyx.DialUpstream（直连或上游代理）
                                  ▼
                          目标；本机目标登记 hops
```

每条规则一组监听端口，同一端口按**首字节**分流：

- `0x05` → SOCKS5；
- 前 16 字节含空格/换行 → HTTP（请求行）；
- 全部是 base64 字符且规则开启 `SPAPort` → 敲门报文；
- 其他 → 断开并记 debug 日志。

先读首字节再判断，因此未敲门的连接也会被读走一点数据；这与「内核直接 DROP」不同，见第 6 节。

## 4. 协议实现范围

### SOCKS5（RFC 1928 / 1929）

- 方法协商：配置了账号只接受 `0x02`（用户名/密码），否则接受 `0x00`（无认证）；
- 认证失败返回 `0x01` 并断开；用户名不存在时也做一次 bcrypt 比较，避免按耗时枚举账号；
- `CONNECT` 支持 IPv4、IPv6、域名三种地址；`BIND`、`UDP ASSOCIATE` 返回 `0x07`（命令不支持）；
- 成功应答带回本端连接地址与端口；失败按错误映射为「连接被拒绝 / 主机不可达」；
- 之后用 `netpipe.Join` 双向转发，两端都是原生 TCP 时可走 splice 零拷贝。

### HTTP 代理

- `CONNECT host:port`：拨号成功后回 `200 Connection Established`，随后透传（TLS 由客户端与目标协商）；
- 绝对 URI 请求（`GET http://…`）：用 `http.Transport` 转发，去掉 `Proxy-Authorization`、
  `Proxy-Connection` 等逐跳头部，响应写回后关闭连接；
- 配置账号时要求 `Proxy-Authorization: Basic …`，否则返回 `407` 并带 `Proxy-Authenticate`；
- 每个连接处理一个请求（响应 `Connection: close`），实现简单、无请求走私风险；keep-alive 留作后续优化。

### 暂不支持

- SOCKS5 UDP ASSOCIATE（DNS、QUIC、WireGuard 等依赖 UDP 的场景）；
- 代理自身以 TLS 监听（`https://` 代理 URL）；需要复用证书模块与 SNI，作为第二阶段；
- HTTP/2、HTTP/3 代理语义（CONNECT 隧道内不受影响）。

## 5. 认证与出站

- 账号按规则配置，密码以 bcrypt 保存；接口输出时清空，修改时留空表示沿用原密码（`Merge`/`Copy` 钩子）；
- 账号为空时不认证，**必须**配合来源白名单或敲门规则，否则就是开放代理（总览页会给出警告）；
- 出站使用 `proxyx.Dial`（实现用 `DialUpstream`）：代理本身是显式转发路径，目标多在内网或由上游代理解析，
  因此不套用全局「限制出站访问内网」；
- 禁止连接代理自身（目标端口属于本规则监听端口且地址为回环/监听地址），避免连接环。

## 6. 端口敲门准入（核心）

### 6.1 模式 A：进程内放行（推荐，默认）

- 代理规则引用敲门规则（`Access.Knock = 规则 key`）；
- 每个新 TCP 连接在握手前调用 `iplist.Filter.Reason`，没有有效授权直接断开；
- 已建立的隧道不因授权到期而中断（与端口转发 TCP 行为一致，避免传大文件时被切断）；
- 不需要 root / NET_ADMIN，进程退出后不残留任何拦截规则；未编译敲门模块时登记表为空，选择敲门的规则拒绝全部连接；
- 若在规则端口开启 `SPAPort`，敲门报文可以直接发到代理端口，**只开一个端口**：

```bash
# 客户端：向代理端口本身发 TCP 敲门报文，申请放行 tcp/1080
fwknop -A tcp/1080 -P tcp -p 1080 -R -D proxy.example.com \
  --use-hmac --key-base64-rijndael <ENC_KEY> --key-base64-hmac <HMAC_KEY>

# 敲门成功后（默认 60 秒）再使用代理
curl -x http://proxy.example.com:1080 https://example.com/
curl -x socks5h://proxy.example.com:1080 https://example.com/
```

实现要点：未授权连接也要先读首字节，否则敲门报文自己会被准入逻辑拒掉（原型第一版踩过这个坑）；
识别为敲门报文后读取到对端关闭或 2 秒超时，用 `spa.Prefilter` 做长度/字符集预检，再 `knockgate.Submit`。

### 6.2 模式 B：防火墙拦截（更强，需要特权）

- 敲门规则开启 `Firewall`，`Ports` 包含 `tcp/1080`；由 nftables/iptables 在 DNAT 之前丢弃未授权 SYN；
- 代理规则**不要**开 `SPAPort`（该端口一旦登记为 TCP 敲门入口，敲门模块会把它排除出拦截范围）；
- 客户端改用敲门模块的 UDP 端口（默认 62201）敲门，`-A tcp/1080`；授权后内核放行该来源；
- 需要 root/CAP_NET_ADMIN 与 Linux nft 或 iptables+ipset；Docker bridge + userland-proxy 会改写来源，
  建议 host 网络或配合 `-R`/`-a` 与 `RequireAddr`；
- 已建立连接只拦 SYN，授权到期不会切断正在使用的隧道。

### 6.3 互斥与校验

| 组合 | 结果 |
| --- | --- |
| `SPAPort=true` + 端口被防火墙拦截 | **不允许**：保存时拒绝（`knockgate.Protected` 检查） |
| `SPAPort=true` + 敲门规则 `Firewall=false` | 允许：同端口 TCP 敲门 + 进程内放行 |
| `SPAPort=false` + 敲门规则 `Firewall=true` | 允许：UDP 敲门 + 内核拦截 + 进程内二次校验 |
| `SPAPort=false` + `Firewall=false` | 允许：只能从别的通道（敲门 UDP 端口或协议分流的 SPA 端口）敲门 |

模块启动/保存时通过 `knockgate.SetSPAPorts` 发布接收敲门报文的端口，敲门模块重算防火墙规则时会排除它们。

## 7. 配置模型

`proxy.json`：

```json
{
  "settings": {
    "enable": true,
    "defaultMaxConnections": 256,
    "defaultMaxConnsPerSource": 0,
    "perSourceExempt": [],
    "dialTimeout": 10,
    "firstDataTimeout": 60
  },
  "rules": [
    {
      "key": "k3f9",
      "name": "家用代理",
      "enable": true,
      "group": "默认",
      "listenAddress": "",
      "listenPorts": "1080",
      "protocols": ["socks5", "http"],
      "autoFirewall": true,
      "maxConnections": 0,
      "maxConnsPerSource": 0,
      "dialTimeout": 0,
      "firstDataTimeout": 0,
      "upstreamProxy": "",
      "users": [{"name": "alice", "password": "$2a$10$…"}],
      "spaPort": true,
      "ipMode": "", "ipList": [], "ipSets": [], "ipDenyList": [], "ipDenySets": [],
      "knock": "k1",
      "remark": ""
    }
  ]
}
```

要点：`listenPorts` 支持 `1080`、`1080,8080`、`1080-1082`，单规则最多 16 个；`protocols` 留空表示两种都开；
`users` 非空即要求认证；`knock` 非空即要求敲门授权；`spaPort` 决定是否在该端口接收 TCP 敲门报文。

## 8. 管理接口

由 `crud.Collection` 自动得到：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/proxy/rules` | 列表（带运行状态、统计、`anonymous` 标记） |
| POST | `/api/proxy/rules` | 新增 |
| PUT | `/api/proxy/rules/{key}` | 修改（密码留空沿用） |
| DELETE | `/api/proxy/rules/{key}` | 删除 |
| PUT | `/api/proxy/rules/{key}/enable` | 启停 |
| PUT | `/api/proxy/rules-order` | 排序 |
| PUT | `/api/proxy/rules-group` | 批量分组 |
| GET/PUT | `/api/proxy/settings` | 全局设置 |

保存时还会检查：同一端口不被两条启用规则重复监听、`SPAPort` 与防火墙拦截不冲突、引用的敲门规则与 IP 列表存在。

## 9. 安全设计

- **默认不由本模块兜底成开放代理**：没有账号、没有名单、没有敲门时界面标记 `anonymous`，总览页给出警告；
  正式版建议在保存时要求至少一种准入（或显式勾选「我确认这是内网开放代理」）；
- 认证失败、没有敲门授权都只记 debug 日志，不向客户端泄露「账号是否存在」；用户名不存在也做一次 bcrypt 比较；
- 密码只保存 bcrypt 哈希；接口不回显；复用掩码约定；
- 目标限制：拒绝连接代理自身；是否默认拒绝 `169.254.169.254` 等云元数据地址、以及回环目标，需要产品决策
  （代理的常见用途正是访问内网，不能一律拒绝）；
- 暴力破解：目前没有失败计数与封禁联动；正式版应把连续认证失败喂给 `banlist`（参考入侵防护的登录失败处理）；
- 审计：正式版建议记录「谁在什么时间通过哪条规则访问了哪个目标」，并纳入访问日志归档；
- 传输：代理本身不终止 TLS，CONNECT 隧道端到端加密；HTTP 明文请求与普通代理一致，不做额外保护。

## 10. 性能与限制

- TCP 隧道走 `netpipe.Join`，两端都是 `*net.TCPConn` 时 Linux 上使用 splice，不复制到用户态；
- 每个连接两个协程 + 连接上限，和端口转发同一套模型；
- bcrypt 只在握手时执行，成本与登录页一致（约 85 ms），无认证时无此开销；
- HTTP 普通请求每连接一个请求，短连接会放大小站点的连接数；keep-alive 是后续优化项；
- 规则变更整条重启（已建立连接断开）；热更新可参考端口转发的 `canUpdate/update` 模式；
- IPv6 双栈监听由 `net.Listen("tcp", ":1080")` 提供，单来源限制按 /64 合并。

## 11. 测试与验证

单元测试（`go test ./internal/modules/proxy/`，含分流匹配、上游选择、失败直连、内网免敲门与环路校验）：

- 规则校验：协议白名单、端口、密码最短长度、bcrypt 只哈希一次、留空沿用；
- SOCKS5：无认证 CONNECT 回显、错误密码拒绝、正确密码通过；
- HTTP：CONNECT 隧道回显、绝对 URI 转发、未认证返回 407；
- 敲门：无授权连接立即断开且计入 `denied`，登记授权后放行；
- SPA：开启 `SPAPort` 时 base64 报文被完整交给 `knockgate.Submit`（来源地址与通道说明正确）；
- 冲突：端口被防火墙拦截时不允许在该端口接收敲门报文；
- 模块生命周期：加载配置、启动监听、摘要统计。

端到端验证（`TestEndToEndSPAAdmission`，真实启动敲门模块 + 代理模块，经非回环地址连接）：

```
1) 未敲门直接访问:
   curl 退出错误=exit status 52 输出="curl: (52) Empty reply from server"
[info] [代理敲门] 敲门成功：放行 10.0.1.86 访问 tcp/34165 60 秒，用户 demo，经 TCP 演示代理
2) 发送 TCP 敲门报文后:
   curl 退出错误=<nil> 输出="hello from origin"
3) SOCKS5 访问: 错误=<nil> 输出="hello from origin"
```

说明：敲门模块拒绝放行回环地址，因此演示程序自动选择本机非回环 IPv4；SPA 报文由 `spa.Encode` 生成，
与 fwknop 客户端格式一致。

## 12. 正式集成清单（把 PoC 变成产品功能）

### 12.1 后端注册

1. 把 `poc/proxy` 移回 `internal/modules/proxy`；包名不变，导入路径改为 `internal/modules/proxy`。
2. `internal/modules/registry/catalog.go` 插入 `{ID: "proxy", Title: "正向代理"}`（建议排在 `protoroute` 之后）。
3. 新增 `internal/modules/registry/mod_proxy.go`，首行必须是 `//go:build !no_proxy`，`init` 中：
   `register(part{id: proxy.ID, order: order(proxy.ID), create: func(*wiring) module.Module { return proxy.New() }})`。
4. 本模块只依赖 `knockgate`/`iplist` 全局能力，**不直接 import 敲门模块**，所以不需要 `requires` 与 `depcheck_proxy.go`；
   未编译敲门模块时行为与端口转发一致（选择敲门的规则拒绝全部连接）。
5. `modules.json` 增加模块项：`group: "network"`、`core: false`、`tag: "no_proxy"`、`title/desc` 三种语言、`sizeKB`；
   体积用 `go run ./tools/custombuild measure -write` 实测写回（会重建 web/dist 并交叉编译，较慢，发版前跑）。

### 12.2 后端文案与 i18n

6. 运行 `go run ./internal/i18n/cmd/i18nsync -root .` 把新增中文字面量写入 9 种语言的 JSON（值为空），
   逐条翻译后重新生成 `.json.gz`；`go test ./internal/i18n` 会检查缺译与格式动词。
   当前 PoC 约 52 条文案。注意：仓库现有 6 条与本功能无关的缺译（DNS 认证参数、压缩编码等），需一并在同一次
   同步中补齐，否则 i18n 测试仍会失败。
7. 若接口返回新的用户可见字段名，按需登记到 `internal/i18n/http.go` 的 `messageKeys`。

### 12.3 前端

8. `web/src/nav.ts`：network 分组增加 `{ path: '/proxy', titleKey: 'nav.items.proxy.title', icon: Waypoints,
   moduleId: 'proxy', descKey: 'nav.items.proxy.desc' }`。
9. `web/src/router.ts`：Layout children 增加懒加载 `views/Proxy.vue`。
10. 新页面复用现有模式：`GroupedList` + `useGroupedList`（base `/api/proxy/rules`）、`EntityCard`、`ModuleBanner`、
    `IPAccessEditor`（直接绑定 `ipMode/ipList/ipSets/denyList/denySets/knock`）、`ProxyInput`（出站代理）、`LogCard`；
    认证账号表格参考文件服务的共享用户表单；保存调用 `/api/proxy/rules/{key}`，新增/复制用 `copyDraft`。
11. `web/src/paletteFeatures.ts` 增加同义词；如需全局搜索规则，再扩展 `palette.ts` 与 `CommandPalette.vue`。
12. 文案：10 种语言 `nav.json` 的 `items.proxy.title/desc` + 新命名空间 `proxy.json`；
    `cd web && node scripts/check-i18n.mjs de es fr ja ko pt-BR ru zh-TW` 校验。
13. `web/tests/navRoutes.test.mjs` 硬编码了导航项数量（items=47 / sidebar=29）与路由清单，新增页面后同步调整。
14. 若代理规则写操作可能切断当前管理访问，再考虑把 `/api/proxy/` 加入 `configConfirm.ts` 的受保护写与
    `accessPath.ts` 的访问路径说明；否则不要加，避免误拦截。

### 12.4 文档与 API 文档

15. 网站模块页：`website/docs/modules/proxy.md`（简中）+ `website/<lang>/docs/modules/proxy.md`（9 种语言），
    在 `website/.vitepress/i18n/structure.ts` 加 slug、各语言 `sidebar.modules` 加标题、`modules/index.md` 加入口。
16. `README.md`、`README.zh-CN.md`、`docs/readme/README.<lang>.md` 的功能表各加一行。
17. 路由与 `module.Doc` 已随 `crud` 注册；补充 `internal/app/apicatalog.go` 中面向用户的接口说明后，
    运行 `make api-docs` 重新生成 `docs/api/`。

### 12.5 CI

18. 必过：`gofmt -l .`、`go vet ./...`、`go test -race ./...`、交叉编译、前端 `pnpm typecheck/test/build`、
    `i18n` 全语言、`custombuild resolve` 的 `-tags no_proxy` 构建。
19. 核心构建检查 `go list -deps` 只允许 portforward/ssl/webservice/registry，`proxy` 只能出现在 `!no_proxy` 文件里。

## 13. 分阶段计划与工作量

| 阶段 | 内容 | 预估 |
| --- | --- | --- |
| P0（已完成） | 可行性调研、协议与敲门时序验证、后端原型、10 个单测、真实敲门 + curl 端到端 | 2～3 人日 |
| P1 后端产品化 | 移入 internal、注册表/modules.json、密码与失败封禁、审计日志、规则热更新、UDP ASSOCIATE、TLS 监听（复用证书模块） | 5～8 人日 |
| P2 前端与文案 | Proxy.vue、导航/路由/命令面板、10 语言文案、访问控制编辑器接入、导航测试 | 3～4 人日 |
| P3 文档与发版 | 10 语言模块页、README、API 文档、体积测量、CI 全绿、安全复核 | 2～3 人日 |

## 14. 风险与未决问题

1. **开放代理滥用**：没有账号/名单/敲门时必须显式确认，正式版建议默认拒绝保存；
2. **SSRF / 云元数据**：代理天然能访问内网与 `169.254.169.254`，是否需要黑名单（可配置）需产品决策；
3. **防火墙模式的平台限制**：非 Linux、无 NET_ADMIN、Docker bridge 改写来源时不可用或行为不同；
4. **UDP 缺口**：只支持 TCP 会让依赖 UDP 的应用（DNS over SOCKS5、QUIC、游戏）不可用；
5. **TLS 监听**：`https://` 代理 URL 需要证书选择与热更新，和证书模块的耦合方式待定；
6. **HTTP keep-alive**：短连接会放大上游连接数，正式版应支持 keep-alive 并处理请求走私边界；
7. **敲门授权到期**：只影响新连接，已有隧道继续可用；若要求「到期即断」，需要额外的定时检查；
8. **文案体量**：52 条 × 9 语言，且必须与现有缺译一起补齐，否则 i18n 测试不绿。