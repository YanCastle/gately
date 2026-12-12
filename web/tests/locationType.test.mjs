// 分路径类型切换的单元测试：node --test tests/
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { locationType, isStaticLocation, setLocationType } from '../src/locationType.ts'

test('未设置、null 与未知类型都视为反向代理，仅 static 为静态文件', () => {
  const base = { prefix: '/', targets: [], stripPrefix: false, requestHeaders: [] }
  assert.equal(locationType(base), 'proxy')
  assert.equal(locationType({ ...base, type: null }), 'proxy')
  assert.equal(locationType({ ...base, type: 'bogus' }), 'proxy')
  assert.equal(locationType({ ...base, type: 'static' }), 'static')
  assert.equal(isStaticLocation({ ...base, type: 'static' }), true)
  assert.equal(isStaticLocation(base), false)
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

test('未知取值按反向代理处理并保证数组字段可编辑', () => {
  const loc = { prefix: '/api/', type: 'bogus', targets: null, stripPrefix: false, requestHeaders: null }
  setLocationType(loc, 'bogus')
  assert.equal(locationType(loc), 'proxy')
  assert.ok(!('type' in loc))
  assert.deepEqual(loc.targets, [])
  assert.deepEqual(loc.requestHeaders, [])
  assert.ok(!('root' in loc))
})
