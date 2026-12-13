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
        </div>
      </el-form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Database } from 'lucide-vue-next'
import { api } from '../api'
import { useFormLayout } from '../composables/useIsMobile'
import type { BillingSettings } from '../billing'
import OpenObserveForm from './OpenObserveForm.vue'

// 设置页的计费日志连接卡片：先取回完整的 Web 服务设置，只替换 billing 再整体保存，
// 避免把其他设置（可信代理、认证用户等）改回默认值。
const empty: BillingSettings = { enable: false, url: '', org: '', stream: '', user: '', password: '' }

const { t } = useI18n()
const { labelPosition } = useFormLayout()
const billing = ref<BillingSettings>({ ...empty })
const loaded = ref(false)
const loadError = ref('')
const saving = ref(false)

function patch(key: keyof BillingSettings, value: string | boolean) {
  billing.value = { ...billing.value, [key]: value }
}

async function load() {
  loadError.value = ''
  try {
    const s = await api.get<{ billing?: Partial<BillingSettings> }>('/api/webservice/settings')
    billing.value = { ...empty, ...(s.billing ?? {}) }
    loaded.value = true
  } catch (e) {
    loadError.value = (e as Error).message
  }
}

async function save() {
  saving.value = true
  try {
    const full = await api.get<Record<string, unknown>>('/api/webservice/settings')
    full.billing = { ...billing.value }
    await api.put('/api/webservice/settings', full)
    ElMessage.success(t('common.saved'))
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.form-actions {
  display: flex;
  align-items: center;
  gap: 12px;
  padding-top: 4px;
  flex-wrap: wrap;
}
</style>
