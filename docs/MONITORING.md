# 监控指标（Prometheus / Grafana）

Gately 在 `/api/metrics` 以 Prometheus 文本格式（0.0.4）导出全局指标，覆盖进程状态、端口转发、STUN、DDNS、证书与 Web 服务。

## 抓取配置

1. 在「API 令牌」页创建一个令牌，只勾选「监控指标」的只读权限（`metrics:read`），该令牌无法访问其他接口。
2. 在 Prometheus 的 `scrape_configs` 中加入：

```yaml
scrape_configs:
  - job_name: gately
    metrics_path: /api/metrics
    scheme: http
    authorization:
      credentials: gtl_xxxx
    static_configs:
      - targets: ["gately.example.lan:16680"]
```

## 指标一览

| 指标 | 类型 | 说明 |
| --- | --- | --- |
| `gately_build_info{version,commit,goversion}` | gauge | 构建信息，值恒为 1 |
| `gately_uptime_seconds` | gauge | 进程运行时长 |
| `gately_goroutines` / `gately_memory_alloc_bytes` | gauge | 协程数与堆内存 |
| `gately_cert_days_remaining{cert}` | gauge | 证书剩余天数 |
| `gately_cert_expiry_timestamp_seconds{cert}` | gauge | 证书到期时间 |
| `gately_ddns_record_up{task,record,type}` | gauge | 最近一次同步是否成功（1 成功） |
| `gately_ddns_last_update_timestamp_seconds{...}` | gauge | 记录最近一次被更新的时间 |
| `gately_stun_up{rule}` | gauge | STUN 规则是否已获得有效映射 |
| `gately_stun_connections_total{rule}` | counter | STUN 内置转发处理的连接数 |
| `gately_portforward_active_connections{rule}` | gauge | 端口转发当前连接数 |
| `gately_portforward_connections_total{rule}` | counter | 端口转发累计连接数 |
| `gately_portforward_bytes_total{rule,direction}` | counter | 端口转发累计流量（`in` 为客户端到目标） |
| `gately_protoroute_active_connections{rule}` | gauge | 协议分流当前连接数 |
| `gately_protoroute_connections_total{rule}` | counter | 协议分流累计连接数 |
| `gately_protoroute_bytes_total{rule,direction}` | counter | 协议分流累计流量（`in` 为客户端到目标） |
| `gately_protoroute_route_connections_total{rule,route}` | counter | 协议分流各路由累计连接数，`route` 为路由名称（未命名时为序号），默认目标为 `default` |
| `gately_site_requests_total{listener,site}` | counter | 站点累计请求数 |
| `gately_site_responses_total{listener,site,class}` | counter | 按状态类别（2xx/3xx/4xx/5xx）的响应数 |
| `gately_site_response_status_total{listener,site,status}` | counter | 按精确状态码（如 200、404、444）的响应数 |
| `gately_site_response_bytes_total` / `gately_site_errors_total` / `gately_site_active_requests` | counter / counter / gauge | 站点响应字节数、后端错误数、进行中请求数 |
| `gately_site_blocked_total{listener,site,reason}` | counter | 按原因（`ban`、`ip`、`country`、`rateLimit`、`waf`）统计的拦截次数 |
| `gately_site_billable_requests_total{listener,site,status}` | counter | 按响应状态码统计的计费请求数（不含管理员、被拦截、断开连接与未匹配域名的请求） |
| `gately_site_billable_bytes_total{listener,site,status}` | counter | 按响应状态码统计的计费字节：本层压缩时为压缩前正文长度，上游已压缩时按线缆字节 ×3 估算 |
| `gately_billing_dropped_total` / `gately_billing_failed_total` | counter | 计费记录因队列满被丢弃、写入 OpenObserve 失败的条数（开启计费日志时导出） |
| `gately_site_request_duration_seconds{listener,site,le}` | histogram | 站点首字节延迟直方图（秒），`le` 取 0.005 到 60 共 13 档；不含 WebSocket 等协议升级与被断开的请求 |
| `gately_upstream_up{listener,site,upstream[,route]}` | gauge | 后端是否健康；分路径与按用户分流的后端另带 `route` 标签（路径前缀或 `@用户列表`） |
| `gately_upstream_requests_total{listener,site,upstream[,route]}` | counter | 转发到后端的累计请求数 |
| `gately_upstream_response_bytes_total{listener,site,upstream[,route]}` | counter | 后端返回的累计响应体字节数（不含 WebSocket 升级后的数据） |
| `gately_listener_requests_total{listener,action}` | counter | 监听层直接处理的请求：`https_redirect` 明文跳转 HTTPS，`not_found` 未匹配站点的 404 |
| `gately_host_cpu_usage_percent` / `gately_host_memory_used_percent` / `gately_host_disk_used_percent` / `gately_host_load1` | gauge | 最近一次采样的主机 CPU、内存、配置目录所在分区的使用率与 1 分钟负载（性能监控模块开启时导出，取不到的项不导出） |
| `gately_process_cpu_usage_percent` / `gately_process_resident_memory_bytes` / `gately_process_open_fds` | gauge | 最近一次采样的 Gately 进程 CPU（占整机算力的比例）、常驻内存与打开的文件描述符数（性能监控模块开启时导出） |
| `gately_perf_alerts_firing{rule}` | gauge | 各条已启用的性能告警规则当前处于告警中的对象数 |
| `gately_guard_banned` | gauge | 当前处于封禁中的 IP 地址或网段 |
| `gately_guard_firewall_active` | gauge | 入侵防护的防火墙规则（nftables 或 iptables）是否已生效（1 为已生效） |
| `gately_guard_dropped_packets_total{rule}` | counter | 防火墙规则丢弃的数据包数，按规则统计 |
| `gately_guard_jail_matches_total{jail}` | counter | 各条日志规则匹配到的日志行数 |
| `gately_guard_jail_bans_total{jail}` | counter | 各条日志规则触发的封禁次数 |
| `gately_knock_packets_total{result}` | counter | 按结果统计的敲门数据包（`accepted`、`rejected`、`ignored`） |
| `gately_knock_grants` | gauge | 当前持有敲门授权的来源地址数 |
| `gately_knock_firewall_active` | gauge | 端口敲门的防火墙拦截规则是否已生效（1 为已生效） |
| `gately_knock_firewall_dropped_total` | counter | 被防火墙丢弃的、指向受保护端口的新连接数 |

## 告警示例

```yaml
groups:
  - name: gately
    rules:
      - alert: GatelyCertExpiring
        expr: gately_cert_days_remaining < 14
        for: 1h
      - alert: GatelyDDNSFailing
        expr: gately_ddns_record_up == 0
        for: 15m
      - alert: GatelyUpstreamDown
        expr: gately_upstream_up == 0
        for: 2m
      - alert: GatelySiteSlow
        expr: histogram_quantile(0.95, sum by (le, listener, site) (rate(gately_site_request_duration_seconds_bucket[5m]))) > 2
        for: 5m
```

## Grafana 面板

在 Grafana 中选择 Import，上传 [deploy/grafana/gately-dashboard.json](../deploy/grafana/gately-dashboard.json)，并选择你的 Prometheus 数据源。

## 健康检查

`GET /api/health` 无需登录，供 keepalived、负载均衡器与容器健康检查判断本机能否继续提供服务：正常时返回 200 与 `{"status":"ok"}`，否则返回 503 与 `{"status":"unavailable"}`，响应中不含其他信息。

- 默认检查 Web 服务、端口转发与协议分流（未开启的模块跳过），任一模块有监听启动失败即为不可用；
- `?modules=webservice,portforward` 改为检查列出的模块，列出的模块未开启或不存在时为不可用；`?modules=` 留空只检查进程与管理界面能否响应。未登录时只能列出 `webservice`、`portforward`、`protoroute`，其他模块返回 400；带任意有效的 API 令牌或登录会话时可以列出任意模块（如 `?modules=webservice,frp`）；
- 封禁、仅限内网访问与隐藏管理端口照常生效；设置了安全入口时，请求需带任意有效的 API 令牌（`Authorization: Bearer gtl_xxxx`）。

```bash
curl -fsS http://127.0.0.1:16680/api/health
```

两台 Gately 配合 keepalived 做主备的完整步骤见 [主备部署](https://gately.cn/docs/guide/high-availability)。

## Web 访问计费日志（OpenObserve）

站点可以按域名把访客流量写入 OpenObserve，用于按客户结算；未开启的站点没有额外开销。

1. 「设置 → 可观测」或 Web 服务设置里的「计费日志（OpenObserve）」填写地址（例如 `http://10.0.1.1:5080`）、组织（默认 `default`）、流（默认 `gately_web_billing`）、账号与摄入令牌。
2. 在站点「基本」页打开「计费日志」，或在站点列表中批量开启。

每条记录写入 `{地址}/api/{组织}/{流}/_json`，字段名即 OpenObserve 的列名：

### 确认配置是否生效

「设置 → 可观测」的计费日志卡片提供两处检查：

- **测试连接**：用表单里当前的值（不必先保存）向配置的流写入一条 `site=gately-test` 的记录，成功后可以在 OpenObserve 里搜到它；失败会直接显示原因，例如认证失败（HTTP 401）、组织或流不存在（HTTP 404）、连接失败（带具体地址与错误）。密码留空或仍是掩码时沿用已保存的密码。
- **写入状态**：显示开启计费日志的站点数、已写入 / 失败 / 丢弃的条数，以及最近一次失败的原始错误与时间。**站点数为 0 时不会有任何数据写入**——地址配好后还要在站点上打开「计费日志」。

配置正确但仍看不到数据时，依次检查：站点是否开启「计费日志」、站点是否有流量、监听是否已启动、OpenObserve 的组织与流是否存在。导出失败会以 `Billing log` 为来源写进 Web 服务日志（每分钟最多一条，避免刷屏；恢复时记一条恢复日志），可在「日志」页按来源筛选查看，也可用 `GET /api/webservice/settings/billing/status` 读取同样的状态。

| 字段 | 说明 |
| --- | --- |
| `_timestamp` | 请求开始时间（微秒） |
| `request_id` | 本次请求的跟踪号，取访客的 `X-Request-ID`（不合规时重新生成），并回写响应头 `X-Gately-Request-Id` |
| `visitor_id` / `visitor_source` | 访客标识，暂为预留（当前 `visitor_source=none`） |
| `tenant_id` | 客户标识，预留给域名到客户的映射 |
| `site` / `site_key` / `listener` / `domain` | 站点名称、站点 key、监听 key、访客请求的域名 |
| `client_ip` / `ip_version` / `country` | 访客地址、4 或 6、GeoIP 国家（未加载数据库时为空） |
| `method` / `path` / `status` | 请求方法、重写前的路径（不含查询串）、响应状态码 |
| `proto` / `transport` / `tls_version` | HTTP/1.1、HTTP/2.0、HTTP/3.0，传输层 `tcp`/`quic`，TLS 版本（明文为空） |
| `device_type` / `platform` / `network_type` / `user_agent` | 设备类型（desktop/mobile/tablet/bot/api）、平台、网络类型（多数浏览器不带，为 unknown）、User-Agent |
| `bytes_in` / `bytes_in_declared` / `bytes_in_source` | 请求体字节：实际读到量（`counted`）、Content-Length（`declared`）或拿不到（`none`） |
| `bytes_out_wire` / `bytes_out_raw` / `bytes_out_billable` / `bytes_out_source` | 线缆字节、压缩前正文长度、计费字节与来源（`raw`/`wire`/`estimated_x3`/`excluded`） |
| `duration_ms` / `ttfb_ms` | 请求总耗时与首字节延迟（毫秒） |
| `upstream` / `cache` / `deny` / `user` | 后端、缓存、拦截原因、管理员用户名（仅作上下文，不参与计费） |
| `billable` / `exclude_reason` | 是否计费；不计费时为 `admin`、`deny`、`closed`、`unmatched` |

计费口径：

| 场景 | `bytes_out_billable` | `bytes_out_source` |
| --- | --- | --- |
| 本站压缩（br/gzip） | 压缩前正文长度 | `raw` |
| 未压缩、无 Content-Encoding | 线缆字节 | `wire` |
| 有 Content-Encoding 但不是本站压缩（上游压缩、预压缩文件） | 线缆字节 ×3 | `estimated_x3` |
| HEAD、204、205、304、101 | 0（只计请求） | `wire` |
| 管理员、被拦截、444/499、未匹配域名的默认站点 | 0 | `excluded` |

导出是尽力而为的：队列最多 8192 条，每 500 条或 1 秒发一批（gzip + Basic 认证），OpenObserve 不可达时先退避重试（约 200ms、1s、3s），仍失败才丢弃并计入上表中的失败指标，不写本地文件、不阻塞转发。

### 集成测试

```bash
GATELY_OO_URL=http://10.0.1.1:5080 \
GATELY_OO_USER=gately@tsyun.fun \
GATELY_OO_PASSWORD='摄入令牌或密码' \
go test ./internal/modules/webservice/ -run TestBillingOpenObserve -count=1 -v
```

测试会为每个用例建独立的流（`GATELY_OO_STREAM` 前缀加随机后缀），覆盖本站压缩、未压缩、上游已压缩估算、请求体字节、访问控制拦截五条路径；未设置环境变量时自动跳过，普通 `go test ./...` 不依赖 OpenObserve。加 `GATELY_OO_CLEANUP=1` 会在每个用例结束时删除它的流。

## 监控数据导出（站点访问、端口转发、主机、运行时、安全）

计费日志是按请求逐条写入，适合对账；监控数据是按间隔汇总的增量，适合看趋势与健康状态，
两类数据分开配置、写入不同的流：

1. 在「设置 → 可观测」的计费日志卡片里填写 OpenObserve 地址、组织与凭据（两类数据共用同一个连接）。
2. 在「监控数据导出」卡片启用，勾选需要的类别与采样间隔（5~3600 秒，默认 30），保存后立即生效。

各类别写入独立的流，字段以 `kind` 区分行类型：

| 流（默认） | `kind` | 字段 |
| --- | --- | --- |
| `gately_web_access` | `site` | `listener`、`site`、`site_key`、`domains`、`requests`、`bytes`、`s2xx`/`s3xx`/`s4xx`/`s5xx`、`ttfb_ms_avg`（本间隔增量） |
| `gately_port_forward` | `rule` | `rule`、`protocol`（tcp/udp/tcp+udp）、`active_conns`（瞬时）、`total_conns`、`bytes_in`、`bytes_out`（本间隔增量） |
| `gately_host` | `host`/`nic` | 主机行：`cpu_usage`、`load1/5/15`、`mem_total/used/available`、`swap_*`、`disk_*`、`uptime_seconds`；网卡行：`iface`、`mtu`、`rx_bytes`/`tx_bytes`（累计）、`rx_rate`/`tx_rate`（字节/秒） |
| `gately_runtime` | `runtime` | `goroutines`、`heap_alloc`/`heap_sys`/`heap_objects`、`num_gc`、`gc_pause_total_ns`/`gc_pause_last_ns`、`gc_cpu_fraction`、`sys` |
| `gately_security` | `event` | `type`、`level`、`source`（来源模块）、`count`（本间隔发生次数，按三元组聚合） |

要点：

- **站点访问覆盖全部站点**，与是否开启计费日志无关；每个间隔一行，首轮只建立基线，所以启用后的第一行是 0，之后才反映流量。
- 端口转发的 `active_conns` 是采样时的瞬时值，其余为增量；规则被删除后不再上报。
- 安全事件来自事件总线（WAF 拦截、认证失败与封禁、入侵防护封禁、敲门结果、新地址登录等），只上报聚合计数，不保存事件正文。
- 队列满或写入失败只影响监控数据，不影响转发；各类别的已写入/失败/丢弃与最近错误在设置页的「导出状态」里显示，也可用 `GET /api/webservice/settings/telemetry/status` 读取。
