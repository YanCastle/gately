# 防火墙管理

防火墙管理模块（内部名称 `firewall`）用于在同一界面查看与修改操作系统的包过滤规则。它是可选编译模块，使用构建标签 `no_firewall` 可以排除；与 `guard`、`knock` 同级，在 `modules.json` 中归入 `network` 分组。界面入口在「安全」分组，页面路径 `/firewall`，接口前缀 `/api/firewall`。

所有接口都需要登录。模块只操作本机防火墙，不提供跨主机管理；规则数据来自后端命令的实时读取，不缓存为 Gately 自己的配置。

## 功能概述

打开 `/firewall` 后，页面首先显示当前检测到的后端、是否可写及最近一次快照时间。可查看的内容包括：

- 表、链与规则：按后端原生层次展示规则列表，包含结构化字段与无法解析时的原始规则文本；
- 集合：nftables 命名集合、fw4 ipset、iptables + ipset 的 ipset 名称与成员；
- 命中计数：规则的数据包数与字节数。是否所有后端都能读到计数视版本而定，可在规则详情的「原始视图」中确认是否有 counter 语句；
- 原始视图：与结构化视图并列显示后端命令返回的原始规则文本，便于核对未支持的语句。

可修改的内容包括：

- 规则：新增、编辑、删除与调整顺序；结构化字段无法表达的规则仍可查看，但编辑时会退化为原始文本（视后端而定，见兼容矩阵）；
- 集合：新增、编辑、删除集合，以及增删集合成员；
- 持久化：把当前配置写入系统持久化路径；
- 刷新：重新执行后端读取命令，更新快照。

只读环境下所有查看功能可用，写操作由服务端拒绝，页面会把相关按钮置灰并提示原因。

## 兼容矩阵

| 后端 | 读取 | 写入 | 集合 | 持久化 | 定位方式 | 备注 |
| --- | --- | --- | --- | --- | --- | --- |
| nftables（默认） | 完整读取 `nft -j list ruleset`，支持规则、集合与命中计数 | 支持规则增删改、排序；`nft -f -` 批量提交 | nft 命名集合（set），支持成员增删 | 写入 `/etc/nftables.conf`；写入前备份 | 规则句柄（handle），删除后必须重新读取 | 备注以 nft `comment` 语句保存；版本差异见下文 |
| fw4（OpenWrt 22.03+） | 运行时 `table inet fw4` 只读展示；配置来源为 `/etc/config/firewall` 的 `config rule` / `redirect` / `nat` / `ipset` 段 | 直接读写 UCI 配置，不直接改运行时 nft 表 | UCI `ipset` 段生成的命名集合；成员在段内维护 | UCI 配置本身即持久化；`fw4 check` 通过后 `fw4 reload` 生效 | UCI 段与字段；页面展示运行时规则供对照 | 备注写入 UCI 段的 `name` 字段；已有字段语义以设备上的 UCI 为准 |
| iptables + ipset | 读取 `iptables-save`、`ip6tables-save` 与 `ipset save` | `iptables -I/-A/-R/-D` 与 `ipset create/add/del/flush/destroy` | ipset 集合；属性修改需要重建 | `iptables-save` 输出到系统持久化路径，通常配合 `netfilter-persistent`（视发行版而定） | 链内序号；并发修改后按规则签名兜底匹配 | 备注用 `comment` 扩展，是否可用视内核模块与 iptables 版本而定 |

后端检测顺序固定为 fw4 → nftables → iptables。检测到 fw4 时即使系统同时有 `nft` 命令也优先使用 fw4，避免修改会被 `fw4 reload` 覆盖的运行时表。只读环境（非 root、无 `NET_ADMIN`）仍可查看，但不能修改。

## 快速开始

1. 确认模块已编译进程序且未禁用。默认构建包含 firewall；使用 `no_firewall` 标签编译时模块不注册，菜单与接口均不可用。
2. 登录管理后台，在左侧「安全」分组点击「防火墙」，或直接访问 `/firewall`。
3. 首次打开会自动执行一次快照读取。页面顶部显示后端类型（fw4 / nftables / iptables）、可写状态与命令版本；规则与集合列表随即填充。若当前后端只读，顶部会出现「只读模式」提示，并说明当前用户或容器权限不足。
4. 首次使用写操作前，建议先点「刷新」确认快照是最新的，再新增或修改规则；写操作完成后页面自动重新读取。

只读提示的常见解决办法：

- 原生部署：以 root 运行 Gately，或给服务进程授予 `CAP_NET_ADMIN`；仅读取不需要特权，但写入需要。
- Docker 部署：容器必须能看到宿主网络命名空间并具备修改防火墙的能力，例如：

```bash
docker run --network host --cap-add NET_ADMIN ... vanjayak/gately:latest
```

`--network host` 让容器看到宿主规则，`--cap-add NET_ADMIN` 允许修改。二者缺一时页面仍可查看，但写入会被系统拒绝。也可以按需再加 `--cap-add NET_RAW`，具体取决于发行版的 iptables 实现。

## 后端读写原理与注意事项

### nftables

读取执行 `nft -j list ruleset`，写入通过 `nft -f -` 提交结构化生成的规则片段。规则定位使用 nft 的句柄（handle），因此新增、删除或移动后页面会立即重新读取，避免使用失效的句柄。删除操作同样按句柄提交，提交后重新读取快照。

持久化会生成当前规则集的文本并写入 `/etc/nftables.conf`，写入前先备份原文件（保留最近一份）。该操作会覆盖文件中原有注释与格式，建议先在目标机器上手工执行 `nft list ruleset > nftables.conf.bak`  额外备份；与其他工具共管时不要随意使用持久化。

nft 版本兼容：检测到系统 `nft` 为 1.1.x 且已知存在崩溃问题时，模块改用镜像或程序自带的较新 `nft` 执行读取与写入；执行路径显示在页面顶部。「视版本而定」的行为包括 `comment` 语句支持、集合类型语法与 `nft -j` 字段细节，确认方法是执行 `nft --version` 并用 `nft -j list ruleset` 对比原始视图。

### fw4

OpenWrt 22.03+ 的 fw4 运行时表 `table inet fw4` 由 `/etc/config/firewall` 通过 `fw4 check` 与 `fw4 reload` 重建；直接改 nft 表会在下一次 reload 时丢失。因此本模块只把运行时规则作为只读展示，所有修改都落在 UCI 配置上。

字段映射按 UCI 段类型进行：`config rule` 对应普通过滤规则，结构化字段中的地址族、源/目的地址、协议、源/目的端口、入/出网卡、连接状态、动作与备注映射到该段的对应 option；`config redirect` 对应 DNAT / SNAT / masquerade / redirect 等动作，额外映射转换地址、转换端口与目标链。集合映射到 `config ipset` 段，成员是该段的 `list entry`。具体 option 名与取值以设备上 `uci show firewall` 的输出为准，本文不列举可能因 OpenWrt 版本变化的字段。

修改流程是：先写 UCI 配置 → 执行 `fw4 check` → 通过后执行 `fw4 reload` → 重新读取快照；若 `fw4 check` 失败，自动恢复修改前的 UCI 配置，不执行 reload。若 reload 失败，页面提示手工检查 `/etc/config/firewall` 与系统日志，不会因为一次失败自动删除已写入的配置。

### iptables + ipset

读取分别执行 `iptables-save`、`ip6tables-save` 与 `ipset save`，写入使用 `iptables -I/-A/-R/-D` 与 `ipset create/add/del/flush/destroy`。规则按链内序号定位；序号在并发修改后会变化，写操作前会按规则签名（协议、地址、端口、动作与备注等结构化字段的组合）再次核对，签名不匹配时拒绝操作并提示刷新，避免改错规则。

ipset 集合的 type、hashsize、maxelem、timeout 等属性不能直接修改，变更属性时必须删除集合后重建；删除前模块会检查是否仍被规则引用，被引用时拒绝删除。

iptables-legacy 使用内核老的 `iptables` 表，iptables-nft 通过 nf_tables 兼容层实现同样的命令；两者规则不共享，页面顶部显示当前实际使用的实现。持久化路径与方式视发行版而定：常见做法是 `iptables-save > /etc/iptables/rules.v4`、`ip6tables-save > /etc/iptables/rules.v6` 并启用 `netfilter-persistent`，Debian/Ubuntu 可核对 `/etc/iptables/rules.v4`，其他系统需要确认自己的持久化服务。

## API 参考

所有接口均需登录会话或 API 令牌。统一错误码：`400` 参数错误（含无可用后端）；`403` 模块设置为只读、演示模式或当前环境没有写权限；`404` 规则、集合或 ID 不存在；`500` 后端命令执行失败（响应 `error` 字段给出命令与原始 stderr）。除 `GET` 外，所有会修改规则、集合或设置的接口都要求写权限。

### GET /api/firewall/status

返回当前后端状态，`Status` 字段直接展开，并附带模块设置。示例中 `writable=false`、`reason=permission` 表示命令可用但没有修改权限；`reason` 取值为 `os`、`missing`、`permission`、`readonly`、`demo`、`error`。

```json
{"backend":"nftables","version":"nftables v1.0.9","available":true,"writable":false,"reason":"permission","error":"没有修改防火墙的权限（需要 root；Docker 部署需要 host 网络与 cap_add: NET_ADMIN）","backends":[{"kind":"fw4","available":false},{"kind":"nftables","version":"nftables v1.0.9","available":true,"writable":false,"error":"没有修改防火墙的权限"}],"tables":1,"chains":2,"rules":1,"sets":1,"persistHint":"nft list ruleset > /etc/nftables.conf","checkedAt":"2026-12-14T11:30:00+08:00","readOnly":false,"autoPersist":false,"refreshSeconds":10,"demo":false}
```

### GET /api/firewall/snapshot

返回一次读取到的完整快照。结构为扁平的 `tables`、`chains`、`rules`、`sets` 四个数组，不是 `tables[].chains[].rules[]` 的嵌套结构；无法结构化的规则同时出现在 `raw` 中。

```json
{"backend":"nftables","version":"nftables v1.0.9","tables":[{"family":"inet","name":"filter","chains":1,"sets":1,"rules":1}],"chains":[{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","prio":0,"policy":"accept","rules":1,"builtin":true}],"rules":[{"id":"inet:filter:input:5","backend":"nftables","family":"inet","table":"filter","chain":"input","handle":"5","pos":1,"spec":{"family":"inet","table":"filter","chain":"input","action":"accept","proto":"tcp","dstPort":"22","comment":"sshd"},"raw":"tcp dport 22 counter accept comment \"gately:sshd\"","packets":3,"bytes":180,"managed":true,"editable":true,"signature":"inet|filter|input|accept||tcp||22|||22|"}],"sets":[{"id":"inet:filter:blocklist","backend":"nftables","family":"inet","table":"filter","name":"blocklist","type":"ipv4_addr","flags":["interval"],"count":1,"refs":0,"members":[{"value":"203.0.113.0/24"}],"editable":true}],"readAt":"2026-12-14T11:30:00+08:00","warnings":[]}
```

规则 ID：nftables / iptables 为 `family:table:chain:handle`（iptables 的 `handle` 是链内序号）；fw4 配置规则为 `fw4:cfg:<段名>`。集合 ID：nftables / ipset 为 `family:table:name`；fw4 为 `fw4:cfg:<段名>`。`pos` 从 1 开始，`signature` 用于规则被其他程序改动后的兜底定位。

### GET /api/firewall/settings

读取模块设置：

```json
{"readOnly":false,"autoPersist":false,"refreshSeconds":10}
```

`readOnly=true` 时所有写接口返回 `403`；`autoPersist=true` 时每次修改后自动执行持久化；`refreshSeconds` 是页面自动刷新间隔，单位为秒，`0` 表示不刷新。

### PUT /api/firewall/settings

保存模块设置。请求体与响应体都是同一结构，响应返回保存后的设置：

```json
{"readOnly":false,"autoPersist":true,"refreshSeconds":10}
```

### POST /api/firewall/rules

新增规则。请求体统一包装在 `spec` 中；`insertPos` 是整数，从 1 开始，`0` 表示追加到链尾。

```json
{"spec":{"family":"inet","table":"filter","chain":"input","action":"accept","proto":"tcp","dstPort":"22","comment":"allow ssh"}}
```

响应返回写入后的规则，结构与 `snapshot` 中的规则一致：

```json
{"rule":{"id":"inet:filter:input:6","backend":"nftables","family":"inet","table":"filter","chain":"input","handle":"6","pos":3,"spec":{"family":"inet","table":"filter","chain":"input","action":"accept","proto":"tcp","dstPort":"22","comment":"allow ssh"},"raw":"tcp dport 22 accept comment \"gately:allow ssh\"","editable":true,"signature":"inet|filter|input|accept||tcp||22|||22|"}}
```

### PUT /api/firewall/rules/{id}

修改一条规则，保持原位置。请求体同样是 `{"spec":{...}}`，`id` 来自快照或新增响应：

```json
{"spec":{"family":"inet","table":"filter","chain":"input","action":"drop","proto":"tcp","src":"192.0.2.0/24","dstPort":"22","comment":"limit ssh"}}
```

响应示例：`{"rule":{"id":"inet:filter:input:6","pos":3,"editable":true}}`（精简）。

### DELETE /api/firewall/rules/{id}

删除规则。无请求体。响应示例：`{}`。

### POST /api/firewall/rules/{id}/move

调整规则在链中的位置。请求体中的 `pos` 从 1 开始：

```json
{"pos":1}
```

响应示例：`{}`。

### POST /api/firewall/sets

新建集合。请求体统一包装在 `spec` 中：

```json
{"spec":{"family":"inet","table":"filter","name":"blocked","type":"ipv4_addr","flags":["interval"],"timeout":3600,"maxElem":65536,"comment":"manual ban","members":["198.51.100.7"]}}
```

响应示例：`{}`。属性变更可能导致集合重建，引用该集合的规则需要在重建后重新核对。

### PUT /api/firewall/sets/{id}

修改集合属性或成员。请求体与新建集合相同，也是 `{"spec":{...}}`：

```json
{"spec":{"family":"inet","table":"filter","name":"blocked","type":"ipv4_addr","flags":["interval"],"timeout":3600,"maxElem":65536,"comment":"manual ban","members":["198.51.100.7","198.51.100.8"]}}
```

响应示例：`{}`。

### DELETE /api/firewall/sets/{id}

删除集合。若仍被规则引用，返回 `400` 并给出引用位置；无请求体。响应示例：`{}`。

### POST /api/firewall/sets/{id}/members

添加、删除或清空集合成员。`action` 取 `add`、`del` 或 `flush`：`add` 的成员可带 `timeout`（秒），`del` 的成员用 `value` 即可，`flush` 的 `members` 可为空数组。

```json
{"action":"add","members":[{"value":"1.2.3.4","timeout":600}]}
```

响应示例：`{}`。

### POST /api/firewall/persist

把当前后端配置写入持久化路径。无请求体。nftables 会备份 `/etc/nftables.conf` 后写入；fw4 的 UCI 配置本身即持久化数据；iptables 的持久化方式视发行版而定。`autoPersist=true` 时每次修改后自动调用同样的持久化逻辑。

```json
{"message":"已备份 /etc/nftables.conf 并写入当前规则"}
```

### POST /api/firewall/refresh

重新探测后端并返回与 `GET /api/firewall/status` 相同的结构，同时清空快照缓存：

```json
{"backend":"nftables","version":"nftables v1.0.9","available":true,"writable":false,"reason":"permission","error":"没有修改防火墙的权限（需要 root；Docker 部署需要 host 网络与 cap_add: NET_ADMIN）","backends":[{"kind":"fw4","available":false},{"kind":"nftables","version":"nftables v1.0.9","available":true,"writable":false,"error":"没有修改防火墙的权限"}],"tables":1,"chains":2,"rules":1,"sets":1,"persistHint":"nft list ruleset > /etc/nftables.conf","checkedAt":"2026-12-14T11:31:00+08:00","readOnly":false,"autoPersist":false,"refreshSeconds":10,"demo":false}
```

## 规则字段说明

规则使用结构化字段，未列出的语句只读展示在 `raw` 中。

| 字段 | 说明 |
| --- | --- |
| `family` / `table` / `chain` | 地址族、表与链；不同后端的取值以快照为准 |
| `action` | `accept`、`drop`、`reject`、`return`、`jump`、`goto`、`log`、`snat`、`dnat`、`masquerade`、`redirect` |
| `targetChain` | `jump`、`goto` 等动作的目标链 |
| `protocol` | 协议名，例如 `tcp`、`udp`、`tcp+udp`（视后端而定） |
| `srcAddresses` / `dstAddresses` | 源/目的地址，支持 CIDR 与多个值 |
| `srcSets` / `dstSets` | 源/目的集合引用 |
| `srcPorts` / `dstPorts` | 源/目的端口，支持单个、范围（如 `8000-8080`）与列表 |
| `inInterface` / `outInterface` | 入/出网卡 |
| `connectionState` | 连接状态，如 `established`、`related`、`new` |
| `comment` | 备注；nftables 与 iptables 写入对应 comment 扩展，fw4 写入 UCI 段的 `name` |
| `logPrefix` / `logLevel` | 日志前缀与级别；是否所有后端都支持视版本而定，可用 `nft --version`、`iptables -h` 确认 |
| `natAddress` / `natPort` | NAT 转换地址与端口，用于 snat / dnat / redirect 等动作 |
| `Extra` | 附加语句，原样提交给后端；语法随后端命令版本而定，建议先在命令行验证 |
| `position` | 插入位置：链首、链尾或相对某条规则；取值以接口返回的提示为准 |

## 典型场景示例

以下示例以 nftables 后端为例；fw4 场景改为 UCI `config rule` / `redirect`，iptables 场景把集合换成 ipset。

### 放行一个端口

`POST /api/firewall/rules`：

```json
{
  "family": "inet",
  "table": "filter",
  "chain": "INPUT",
  "action": "accept",
  "protocol": "tcp",
  "dstPorts": ["8080"],
  "comment": "allow app 8080",
  "position": { "where": "end" }
}
```

### 按来源网段限制某端口

只放 `192.0.2.0/24` 访问 `8080`，其余由后续默认规则处理：

```json
{
  "family": "inet",
  "table": "filter",
  "chain": "INPUT",
  "action": "accept",
  "protocol": "tcp",
  "srcAddresses": ["192.0.2.0/24"],
  "dstPorts": ["8080"],
  "comment": "allow lan to app"
}
```

### 用集合批量封禁一组 IP

先 `POST /api/firewall/sets` 建集合，再 `POST /api/firewall/sets/{id}/members` 加成员，最后新增引用集合的 drop 规则：

```json
{
  "family": "inet",
  "table": "filter",
  "name": "banned",
  "type": "ipv4_addr",
  "members": ["192.0.2.10", "198.51.100.23"],
  "comment": "manual ban list"
}
```

```json
{
  "family": "inet",
  "table": "filter",
  "chain": "INPUT",
  "action": "drop",
  "srcSets": ["banned"],
  "comment": "drop banned IPs"
}
```

### 把 80 端口 DNAT 到内网主机

fw4 使用 `config redirect`，nftables / iptables 使用 dnat 动作：

```json
{
  "family": "inet",
  "table": "nat",
  "chain": "prerouting",
  "action": "dnat",
  "protocol": "tcp",
  "dstPorts": ["80"],
  "natAddress": "10.0.0.10",
  "natPort": "8080",
  "comment": "publish web"
}
```

### 查看某条规则的命中次数

`GET /api/firewall/snapshot` 中每条规则的 `pkts` 与 `bytes` 即命中数据包数与字节数。`counterAvailable` 为 false 或 `raw` 中没有 counter 语句时表示该规则未启用计数；是否默认启用计数视版本而定，可在规则上添加 `Extra` 或检查后端配置后刷新。

## 安全与限制

- 写操作需要 root 或 `CAP_NET_ADMIN`；无法获得特权时模块自动进入只读模式。演示模式（`-demo`）同样只读。
- 不建议在 firewalld、ufw 或其他防火墙管理工具同时运行时直接用本模块改规则：双方可能覆盖对方写入的表或持久化文件，规则可能在服务重启或工具重载时消失；更严重的是规则顺序冲突可能意外放行本应拒绝的流量。需要共存时，先明确各自管理的表/链，并只在本模块中维护独立区域。
- 规则编辑不做跨命令事务回滚：写入中途失败时已提交的部分保持原样，需根据错误提示检查快照。例外是 fw4 的 `fw4 check` 失败，此时自动恢复修改前的 UCI 配置。
- 原始视图中的语句不一定都有结构化字段；包含未知语句的规则可以查看，修改前请确认后端命令支持。

## 常见问题

- **nft 命令存在但报 Operation not permitted**：当前进程缺少 `CAP_NET_ADMIN` 或没有 root 权限，读取通常仍可成功，写入会失败；原生部署用 root 运行，Docker 加 `--cap-add NET_ADMIN`。
- **Docker 容器里看不到宿主规则**：容器不在宿主网络命名空间，添加 `--network host` 后刷新；使用 Docker Desktop 或 Kubernetes 时需要确认 Pod/虚拟机实际使用的网络命名空间。
- **fw4 环境提示缺少 fw4 命令**：fw4 只在 OpenWrt 22.03+ 存在；在普通 Linux 上即使有 nft 也不会被识别为 fw4，请确认检测到的后端；如果确实在 OpenWrt 上缺少 `fw4`，检查固件是否完整。
- **集合删除失败（仍被引用）**：先编辑引用它的规则，移除 `srcSets` / `dstSets` 中的集合名，再删除集合。
- **规则序号变化导致编辑失败**：iptables 后端按链内序号定位，并发修改后序号可能改变；页面会按签名兜底核对，签名也不匹配时点「刷新」重新读取后重试。

## 视版本而定与确认方法

以下内容依赖系统组件版本，文档中不假定固定行为：

- `comment` 扩展、日志级别选项、集合类型语法与 `nft -j` 字段：用 `nft --version` 与 `nft -j list ruleset` 对照原始视图；
- `iptables-legacy` 与 `iptables-nft` 的持久化路径与 `netfilter-persistent` 配置：用 `iptables --version`、`systemctl status netfilter-persistent` 与 `/etc/iptables/rules.v4` 确认；
- fw4 的 UCI option 名与 `config redirect` 字段：用 `uci show firewall` 与 `fw4 check` 的输出确认；
- 命中计数是否默认启用：查看规则原始视图中是否有 counter 语句。