// 分路径类型切换的单元测试：node --test tests/
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { locationType, isStaticLocation, isTextLocation, setLocationType } from '../src/locationType.ts'

test('未设置、null 与未知类型都视为反向代理，static 与 text 分别为静态文件和固定内容', () => {
  const base = { prefix: '/', targets: [], stripPrefix: false, requestHeaders: [] }
  assert.equal(locationType(base), 'proxy')
  assert.equal(locationType({ ...base, type: null }), 'proxy')
  assert.equal(locationType({ ...base, type: 'bogus' }), 'proxy')
  assert.equal(locationType({ ...base, type: 'static' }), 'static')
  assert.equal(locationType({ ...base, type: 'text' }), 'text')
  assert.equal(isStaticLocation({ ...base, type: 'static' }), true)
  assert.equal(isStaticLocation(base), false)
  assert.equal(isTextLocation({ ...base, type: 'text' }), true)
  assert.equal(isTextLocation(base), false)
})

test('切换为静态文件时清理后端字段并补齐静态默认值', () => {
  const loc = { prefix: '/assets/', type: 'proxy', targets: ['http://127.0.0.1:8080'], stripPrefix: true, requestHeaders: ['X-Test: 1'], upstreamH2c: false }
  setLocationType(loc, 'static')
  assert.equal(locationType(loc), 'static')
  assert.deepEqual(loc.targets, [])
  assert.deepEqual(loc.requestHeaders, [])
  assert.ok(!('upstreamH2c' in loc))
  assert.equal(loc.root, '')
  assert.equal(loc.listDir, false)
  assert.equal(loc.cleanUrls, false)
  assert.equal(loc.spaFallback, false)
  assert.equal(loc.notFoundPage, '')
})

test('切换回反向代理时清理静态字段，JSON 中不出现 type 字段', () => {
  const loc = { prefix: '/assets/', type: 'static', targets: [], stripPrefix: true, requestHeaders: [], root: '/data/www', listDir: true, cleanUrls: true, spaFallback: true, notFoundPage: '404.html' }
  setLocationType(loc, 'proxy')
  assert.ok(!('type' in loc))
  assert.ok(!('root' in loc))
  assert.ok(!('listDir' in loc))
  assert.ok(!('cleanUrls' in loc))
  assert.ok(!('spaFallback' in loc))
  assert.ok(!('notFoundPage' in loc))
  assert.deepEqual(loc.targets, [])
  assert.deepEqual(loc.requestHeaders, [])
  assert.equal(JSON.stringify(loc), '{"prefix":"/assets/","targets":[],"stripPrefix":true,"requestHeaders":[]}')
})

test('切换为固定内容时清理后端字段并补齐状态码与内容类型默认值', () => {
  const loc = { prefix: '/token.txt', type: 'proxy', targets: ['http://127.0.0.1:8080'], stripPrefix: true, requestHeaders: ['X-Test: 1'], upstreamH2c: false }
  setLocationType(loc, 'text')
  assert.equal(locationType(loc), 'text')
  assert.equal(isTextLocation(loc), true)
  assert.deepEqual(loc.targets, [])
  assert.deepEqual(loc.requestHeaders, [])
  assert.ok(!('upstreamH2c' in loc))
  assert.equal(loc.root, '')
  assert.equal(loc.listDir, false)
  assert.equal(loc.cleanUrls, false)
  assert.equal(loc.spaFallback, false)
  assert.equal(loc.notFoundPage, '')
  assert.equal(loc.text, '')
  assert.equal(loc.contentType, '')
  assert.equal(loc.statusCode, 200)
})

test('从固定内容切回反向代理或静态文件时清理 text 字段', () => {
  const toProxy = { prefix: '/token.txt', type: 'text', targets: [], stripPrefix: false, requestHeaders: [], text: 'token', contentType: 'text/plain', statusCode: 201 }
  setLocationType(toProxy, 'proxy')
  assert.ok(!('type' in toProxy))
  assert.ok(!('text' in toProxy))
  assert.ok(!('contentType' in toProxy))
  assert.ok(!('statusCode' in toProxy))

  const toStatic = { prefix: '/token.txt', type: 'text', targets: [], stripPrefix: false, requestHeaders: [], text: 'token', contentType: 'text/plain', statusCode: 201 }
  setLocationType(toStatic, 'static')
  assert.equal(locationType(toStatic), 'static')
  assert.ok(!('text' in toStatic))
  assert.ok(!('contentType' in toStatic))
  assert.ok(!('statusCode' in toStatic))
})

test('未知取值按反向代理处理并保证数组字段可编辑', () => {
  const loc = { prefix: '/api/', type: 'bogus', targets: null, stripPrefix: false, requestHeaders: null }
  setLocationType(loc, 'bogus')
  assert.equal(locationType(loc), 'proxy')
  assert.ok(!('type' in loc))
  assert.deepEqual(loc.targets, [])
  assert.deepEqual(loc.requestHeaders, [])
  assert.ok(!('root' in loc))
})
