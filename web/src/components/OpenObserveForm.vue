<template>
  <div>
    <el-form-item :label="t('web.billingEnable')">
      <el-switch :model-value="modelValue.enable" @update:model-value="(v: string | number | boolean) => emit('patch', 'enable', !!v)" />
      <div class="form-help">{{ t('web.billingHelp') }}</div>
    </el-form-item>
    <template v-if="modelValue.enable">
      <el-form-item :label="t('web.billingUrl')">
        <el-input :model-value="modelValue.url" class="mono" :placeholder="t('web.billingUrlPlaceholder')" @update:model-value="(v: string) => emit('patch', 'url', v)" />
      </el-form-item>
      <el-form-item :label="t('web.billingOrg')">
        <el-input :model-value="modelValue.org" placeholder="default" @update:model-value="(v: string) => emit('patch', 'org', v)" />
      </el-form-item>
      <el-form-item :label="t('web.billingStream')">
        <el-input :model-value="modelValue.stream" placeholder="gately_web_billing" @update:model-value="(v: string) => emit('patch', 'stream', v)" />
      </el-form-item>
      <el-form-item :label="t('web.billingUser')">
        <el-input :model-value="modelValue.user" autocomplete="off" @update:model-value="(v: string) => emit('patch', 'user', v)" />
      </el-form-item>
      <el-form-item :label="t('web.billingPassword')">
        <el-input
          :model-value="modelValue.password"
          type="password"
          show-password
          autocomplete="new-password"
          @update:model-value="(v: string) => emit('patch', 'password', v)"
        />
      </el-form-item>
    </template>
  </div>
</template>

<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import type { BillingSettings } from '../billing'

// 计费日志写入 OpenObserve 的连接设置表单，Web 服务设置与「设置 › 可观测」共用。
// 按字段回传改动（而不是回传整份对象），连续修改多个字段时不会用旧值覆盖新值；
// 保存由各自的页面负责（Web 服务设置随对话框保存，设置页单独保存）。
defineProps<{ modelValue: BillingSettings }>()
const emit = defineEmits<{ patch: [key: keyof BillingSettings, value: string | boolean] }>()
const { t } = useI18n()
</script>
