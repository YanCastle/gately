<template>
  <div class="g-card">
    <div class="g-card-head">
      <div class="g-card-title"><Database :size="16" />{{ t('web.billingDivider') }}</div>
      <el-tag v-if="loaded" size="small" :type="billing.enable ? 'success' : 'info'">
        {{ billing.enable ? t('common.enabled') : t('common.disabled') }}
      </el-tag>
    </div>
    <div class="g-card-body">
      <el-skeleton v-if="!loaded && !loadError" :rows="3" animated />
      <el-alert v-else-if="loadError" :title="loadError" type="error" show-icon :closable="false" />
      <el-form v-else :model="billing" label-width="150px" :label-position="labelPosition">
        <OpenObserveForm :model-value="billing" @patch="patch" />
        <div class="form-actions">
          <el-button type="primary" :loading="saving" @click="save">{{ t('common.save') }}</el-button>
          <el-button :loading="testing" @click="testConnection">{{ t('web.billingTest') }}</el-button>
          <el-button link :loading="statusLoading" @click="loadStatus">{{ t('common.refresh') }}</el-button>
        </div>
        <!-- 测试结果留在页面上：失败时要能看清是哪一步不通，不能一闪而过 -->
        <el-alert
          v-if="test"
          class="test-result"
          :type="test.ok ? 'success' : 'error'"
          :title="test.ok ? t('web.billingTestOK', { id: test.id }) : t('web.billingTestFailed')"
          :description="test.message"
          show-icon
          :closable="true"
          @close="test = null"
        />
        <!-- 运行状态：写着写着失败时这里能看到原因，不用去翻日志 -->
        <div v-if="status" class="billing-status">
          <div class="billing-status-title">{{ t('web.billingStatus') }}</div>
          <div>{{ status.sites ? t('web.billingStatusSites', { sites: status.sites }) : t('web.billingStatusNone') }}</div>
          <div v-if="status.enabled">{{ t('web.billingStatusCounts', { sent: status.sent, failed: status.failed, dropped: status.dropped }) }}</div>
          <div v-if="status.lastError" class="billing-status-error">
            {{ t('web.billingStatusError', { error: status.lastError }) }}<span v-if="status.lastErrorAt"> · {{ status.lastErrorAt }}</span>
          </div>
        </div>
      </el-form>
    </div>
  </div>
  <TelemetrySettings :billing="billing" />
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Database } from 'lucide-vue-next'
import { api } from '../api'
import { useFormLayout } from '../composables/useIsMobile'
import type { BillingSettings, BillingStatus } from '../billing'
import OpenObserveForm from './OpenObserveForm.vue'
import TelemetrySettings from './TelemetrySettings.vue'

// 设置页的计费日志连接卡片：先取回完整的 Web 服务设置，只替换 billing 再整体保存，
// 避免把其他设置（可信代理、认证用户等）改回默认值。
// 除保存外还提供「测试连接」（用表单里尚未保存的值写一条测试记录）与运行状态，
// 这样配置错了能立刻看到明确原因，而不是等站点没有数据才发现。
const empty: BillingSettings = { enable: false, url: '', org: '', stream: '', user: '', password: '' }

const { t } = useI18n()
const { labelPosition } = useFormLayout()
const billing = ref<BillingSettings>({ ...empty })
const loaded = ref(false)
const loadError = ref('')
const saving = ref(false)
const testing = ref(false)
const statusLoading = ref(false)
const status = ref<BillingStatus | null>(null)
// test 保存最近一次连接测试的结果，ok 为 false 时 message 是可照着排查的说明
const test = ref<{ ok: boolean; id?: string; message: string } | null>(null)

function patch(key: keyof BillingSettings, value: string | boolean) {
  billing.value = { ...billing.value, [key]: value }
}

async function load() {
  loadError.value = ''
  try {
    const s = await api.get<{ billing?: Partial<BillingSettings> }>('/api/webservice/settings')
    billing.value = { ...empty, ...(s.billing ?? {}) }
    loaded.value = true
    void loadStatus()
  } catch (e) {
    loadError.value = (e as Error).message
  }
}

async function loadStatus() {
  statusLoading.value = true
  try {
    status.value = await api.get<BillingStatus>('/api/webservice/settings/billing/status')
  } catch {
    // 状态取不到不影响配置：保留上一次的结果，不打扰用户
  } finally {
    statusLoading.value = false
  }
}

async function save() {
  saving.value = true
  try {
    const full = await api.get<Record<string, unknown>>('/api/webservice/settings')
    full.billing = { ...billing.value }
    await api.put('/api/webservice/settings', full)
    ElMessage.success(t('common.saved'))
    void loadStatus()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

// testConnection 用表单里的值（不必先保存）写入一条 site=gately-test 的测试记录。
// 密码省略时服务端沿用已保存的密码，所以只改组织或流也能测试。
async function testConnection() {
  testing.value = true
  test.value = null
  try {
    const r = await api.post<{ ok: boolean; requestId: string }>('/api/webservice/settings/billing/test', { ...billing.value })
    test.value = { ok: true, id: r.requestId, message: '' }
    void loadStatus()
  } catch (e) {
    test.value = { ok: false, message: (e as Error).message }
  } finally {
    testing.value = false
  }
}

// 每 20 秒刷新一次状态：写入开始失败时页面上能自己看到，不必一直点刷新
let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  void load()
  timer = setInterval(() => {
    if (loaded.value) {
      void loadStatus()
    }
  }, 20000)
})
onUnmounted(() => {
  if (timer) {
    clearInterval(timer)
  }
})
</script>

<style scoped>
.form-actions {
  display: flex;
  align-items: center;
  gap: 12px;
  padding-top: 4px;
  flex-wrap: wrap;
}
.test-result {
  margin-top: 12px;
}
.billing-status {
  margin-top: 12px;
  padding: 10px 12px;
  border-radius: 6px;
  background: var(--el-fill-color-light);
  font-size: 13px;
  line-height: 1.8;
}
.billing-status-title {
  font-weight: 600;
  margin-bottom: 2px;
}
.billing-status-error {
  color: var(--el-color-danger);
}

.g-card + .g-card {
  margin-top: 16px;
}
</style>