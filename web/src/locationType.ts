// 分路径后端的类型：type 为 static 时提供静态文件，其余情况（含未设置）都是反向代理。
// 保存反向代理时不写 type 字段，保持旧配置不变。

export interface LocationKind {
  prefix: string
  type?: string | null
  targets?: string[] | null
  stripPrefix: boolean
  requestHeaders?: string[] | null
  upstreamH2c?: boolean | null
  root?: string
  listDir?: boolean
  cleanUrls?: boolean
  spaFallback?: boolean
  notFoundPage?: string
}

export type LocationType = 'proxy' | 'static'

// locationType 把路径的 type 转成界面取值；未设置、null 与未知值都视为反向代理
export function locationType(loc: LocationKind): LocationType {
  return loc.type === 'static' ? 'static' : 'proxy'
}

// isStaticLocation 判断这条路径是否提供静态文件
export function isStaticLocation(loc: LocationKind): boolean {
  return locationType(loc) === 'static'
}

// setLocationType 切换类型时清理不再使用的字段，并补齐目标类型所需的默认值；
// 反向代理不写 type，保证保存后的 JSON 与旧配置保持一致。
export function setLocationType(loc: LocationKind, type: string): void {
  if (type === 'static') {
    loc.type = 'static'
    loc.targets = []
    loc.requestHeaders = []
    delete loc.upstreamH2c
    // 静态文件字段补齐默认值，输入框可直接编辑
    loc.root = ''
    loc.listDir = false
    loc.cleanUrls = false
    // spaFallback 为单页应用回退，默认关闭
    loc.spaFallback = false
    loc.notFoundPage = ''
    return
  }
  // 未知取值按反向代理处理，保存时不写 type 字段
  delete loc.type
  delete loc.root
  delete loc.listDir
  delete loc.cleanUrls
  delete loc.spaFallback
  delete loc.notFoundPage
  if (!Array.isArray(loc.targets)) {
    loc.targets = []
  }
  if (!Array.isArray(loc.requestHeaders)) {
    loc.requestHeaders = []
  }
}
