// TelemetrySettings 对应设置接口中的 telemetry 字段：每 interval 秒导出启用的数据类型。
// 五类数据都写入计费日志卡片配置的同一个 OpenObserve 连接。
export interface TelemetrySettings {
  enable: boolean
  interval: number
  access: boolean
  portForward: boolean
  host: boolean
  runtime: boolean
  security: boolean
}

// KindStatus 是某一类监控数据的写入结果，kind 与 TelemetrySettings 的布尔字段同名。
export interface KindStatus {
  kind: string
  stream: string
  sent: number
  failed: number
  dropped: number
  lastError?: string
  lastErrorAt?: string
}

// TelemetryStatus 对应 GET /api/webservice/settings/telemetry/status。
export interface TelemetryStatus {
  enabled: boolean
  interval: number
  connectionConfigured: boolean
  running: boolean
  sources: string[]
  kinds: KindStatus[]
  lastRun?: string
}

// TelemetryKinds 是界面上五类开关与状态行的固定顺序。
export const TelemetryKinds = ['access', 'portForward', 'host', 'runtime', 'security'] as const
