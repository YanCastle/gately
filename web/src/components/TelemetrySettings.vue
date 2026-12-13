<template>
  <div class="g-card">
    <div class="g-card-head">
      <div class="g-card-title"><Activity :size="16" />{{ t('web.telemetryTitle') }}</div>
      <el-tag v-if="loaded" size="small" :type="telemetry.enable ? 'success' : 'info'">
        {{ telemetry.enable ? t('common.enabled') : t('common.disabled') }}
      </el-tag>
    </div>
    <div class="g-card-body">
      <el-skeleton v-if="!loaded && !loadError" :rows="3" animated />
      <el-alert v-else-if="loadError" :title="loadError" type="error" show-icon :closable="false" />
      <el-form v-else :model="telemetry" label-width="150px" :label-position="labelPosition">
        <el-form-item :label="t('web.telemetryEnable')">
          <el-switch v-model="telemetry.enable" />
        </el-form-item>
        <div class="telemetry-help">{{ t('web.telemetryHelp') }}</div>
        <el-form-item :label="t('web.telemetryInterval')">
          <el-input-number v-model="telemetry.interval" :min="5" :max="3600" :step="5" controls-position="right" />
        </el-form-item>
        <el-form-item :label="t('web.telemetryAccess')">
          <el-switch v-model="telemetry.access" />
        </el-form-item>
        <el-form-item :label="t('web.telemetryPortForward')">
          <el-switch v-model="telemetry.portForward" />
        </el-form-item>
        <el-form-item :label="t('web.telemetryHost')">
          <el-switch v-model="telemetry.host" />
        </el-form-item>
        <el-form-item :label="t('web.telemetryRuntime')">
          <el-switch v-model="telemetry.runtime" />
        </el-form-item>
        <el-form-item :label="t('web.telemetrySecurity')">
          <el-switch v-model="telemetry.security" />
        </el-form-item>
        <div class="form-actions">
          <el-button type="primary" :loading="saving" @click="save">{{ t('common.save') }}</el-button>
          <el-button link :loading="statusLoading" @click="loadStatus">{{ t('common.refresh') }}</el-button>
        </div>
        <div v-if="telemetryStatus" class="telemetry-status">
          <div class="telemetry-status-title">{{ t('web.telemetryStatus') }}</div>
          <div v-if="!telemetryStatus.connectionConfigured" class="telemetry-status-warning">{{ t('web.telemetryNoConnection') }}</div>
          <div v-for="item in statusKinds" :key="item.kind" class="telemetry-kind">
            <div>
              <strong>{{ t(kindLabels[item.kind]) }}</strong>
              <span class="telemetry-stream">{{ t('web.telemetryStream') }}: {{ item.stream }}</span>
            </div>
            <div class="telemetry-stats">{{ t('web.telemetryStats', { sent: item.sent, failed: item.failed, dropped: item.dropped }) }}</div>
            <div v-if="item.lastError" class="telemetry-error">{{ item.lastError }}<span v-if="item.lastErrorAt"> · {{ item.lastErrorAt }}</span></div>
          </div>
          <div v-if="telemetryStatus.lastRun" class="telemetry-last-run">{{ t('web.telemetryLastRun', { time: telemetryStatus.lastRun }) }}</div>
        </div>
      </el-form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Activity } from 'lucide-vue-next'
import { api } from '../api'
import { useFormLayout } from '../composables/useIsMobile'
import type { BillingSettings } from '../billing'
import { TelemetryKinds, type KindStatus, type TelemetrySettings, type TelemetryStatus } from '../observability'

// 设置页的监控数据导出卡片：保存时取回完整设置，只替换 telemetry 后整体 PUT，
// 与计费卡片的做法一致，避免覆盖其他设置字段。
const empty: TelemetrySettings = { enable: false, interval: 30, access: false, portForward: false, host: false, runtime: false, security: false }
const kindLabels: Record<string, string> = {
  access: 'web.telemetryAccess',
  portForward: 'web.telemetryPortForward',
  host: 'web.telemetryHost',
  runtime: 'web.telemetryRuntime',
  security: 'web.telemetrySecurity',
}
const { t } = useI18n()
const { labelPosition } = useFormLayout()
const props = defineProps<{ billing: BillingSettings }>()
const telemetry = ref<TelemetrySettings>({ ...empty })
const loaded = ref(false)
const loadError = ref('')
const saving = ref(false)
const statusLoading = ref(false)
const telemetryStatus = ref<TelemetryStatus | null>(null)
const statusKinds = ref<KindStatus[]>([])

function orderedKinds(status: TelemetryStatus | null): KindStatus[] {
  const found = new Map((status?.kinds ?? []).map((item) => [item.kind, item]))
  return TelemetryKinds.map((kind) => found.get(kind) ?? { kind, stream: '', sent: 0, failed: 0, dropped: 0 })
}

async function load() {
  loadError.value = ''
  try {
    const s = await api.get<{ telemetry?: Partial<TelemetrySettings> }>('/api/webservice/settings')
    telemetry.value = { ...empty, ...(s.telemetry ?? {}) }
    loaded.value = true
    void loadStatus()
  } catch (e) {
    loadError.value = (e as Error).message
  }
}

async function loadStatus() {
  statusLoading.value = true
  try {
    telemetryStatus.value = await api.get<TelemetryStatus>('/api/webservice/settings/telemetry/status')
    statusKinds.value = orderedKinds(telemetryStatus.value)
  } catch {
    // 状态取不到不影响配置：保留上一次的结果
  } finally {
    statusLoading.value = false
  }
}

async function save() {
  saving.value = true
  try {
    const full = await api.get<Record<string, unknown>>('/api/webservice/settings')
    full.billing = { ...props.billing }
    full.telemetry = { ...telemetry.value }
    await api.put('/api/webservice/settings', full)
    ElMessage.success(t('common.saved'))
    void loadStatus()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  void load()
  timer = setInterval(() => {
    if (loaded.value) void loadStatus()
  }, 20000)
})
onUnmounted(() => {
  if (timer) clearInterval(timer)
})
</script>

<style scoped>
.telemetry-help,
.telemetry-status { font-size: 13px; line-height: 1.8; }
.telemetry-help { margin: -4px 0 12px 150px; color: var(--el-text-color-secondary); }
.form-actions { display: flex; align-items: center; gap: 12px; padding-top: 4px; flex-wrap: wrap; }
.telemetry-status { margin-top: 12px; padding: 10px 12px; border-radius: 6px; background: var(--el-fill-color-light); }
.telemetry-status-title { font-weight: 600; margin-bottom: 2px; }
.telemetry-status-warning,
.telemetry-error { color: var(--el-color-danger); }
.telemetry-kind { border-top: 1px solid var(--el-border-color-lighter); padding: 4px 0; }
.telemetry-stream { margin-left: 12px; color: var(--el-text-color-secondary); }
.telemetry-stats { color: var(--el-text-color-regular); }
.telemetry-last-run { margin-top: 4px; color: var(--el-text-color-secondary); }
</style>