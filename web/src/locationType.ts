// 分路径后端的类型：static 提供静态文件，text 返回固定内容，其余情况（含未设置）都是反向代理。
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
  text?: string
  contentType?: string
  statusCode?: number
}

export type LocationType = 'proxy' | 'static' | 'text'

// locationType 把路径的 type 转成界面取值；未设置、null 与未知值都视为反向代理
export function locationType(loc: LocationKind): LocationType {
  if (loc.type === 'static' || loc.type === 'text') return loc.type
  return 'proxy'
}

// isStaticLocation 判断这条路径是否提供静态文件
export function isStaticLocation(loc: LocationKind): boolean {
  return locationType(loc) === 'static'
}

// isTextLocation 判断这条路径是否返回固定内容
export function isTextLocation(loc: LocationKind): boolean {
  return locationType(loc) === 'text'
}

// setLocationType 切换类型时清理不再使用的字段，并补齐目标类型所需的默认值；
// 反向代理不写 type，保证保存后的 JSON 与旧配置保持一致。
export function setLocationType(loc: LocationKind, type: string): void {
  const next = locationType({ ...loc, type })
  if (next === 'static') {
    loc.type = 'static'
    loc.targets = []
    loc.requestHeaders = []
    delete loc.upstreamH2c
    delete loc.text
    delete loc.contentType
    delete loc.statusCode
    // 静态文件字段补齐默认值，输入框可直接编辑
    loc.root = ''
    loc.listDir = false
    loc.cleanUrls = false
    // spaFallback 为单页应用回退，默认关闭
    loc.spaFallback = false
    loc.notFoundPage = ''
    return
  }
  if (next === 'text') {
    loc.type = 'text'
    loc.targets = []
    loc.requestHeaders = []
    delete loc.upstreamH2c
    loc.root = ''
    loc.listDir = false
    loc.cleanUrls = false
    loc.spaFallback = false
    loc.notFoundPage = ''
    loc.text ??= ''
    loc.contentType ??= ''
    loc.statusCode ??= 200
    return
  }
  // 反向代理与未知取值不写 type，保证保存后的 JSON 与旧配置保持一致
  delete loc.type
  delete loc.root
  delete loc.listDir
  delete loc.cleanUrls
  delete loc.spaFallback
  delete loc.notFoundPage
  delete loc.text
  delete loc.contentType
  delete loc.statusCode
  if (!Array.isArray(loc.targets)) {
    loc.targets = []
  }
  if (!Array.isArray(loc.requestHeaders)) {
    loc.requestHeaders = []
  }
}
