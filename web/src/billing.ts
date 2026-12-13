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
