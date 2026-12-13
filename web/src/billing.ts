// BillingSettings 是 Web 访问计费日志写入 OpenObserve 的连接设置，
// 与后端 Settings.billing 对应，password 已保存时为脱敏占位符。
export interface BillingSettings {
  enable: boolean
  url: string
  org: string
  stream: string
  user: string
  password: string
}

// BillingStatus 是计费日志的运行状态（GET /api/webservice/settings/billing/status），
// sites 为开启计费日志的站点数，为 0 时即使连接正常也不会有数据写入；
// lastError 为最近一次写入失败的说明，成功后清空。
export interface BillingStatus {
  enabled: boolean
  sites: number
  url?: string
  org?: string
  stream?: string
  sent: number
  failed: number
  dropped: number
  lastError?: string
  lastErrorAt?: string
}
