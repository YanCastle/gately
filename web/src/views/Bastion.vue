<template>
  <div>
    <PageHeader :title="t('bastion.title')" :desc="t('bastion.desc')" :icon="Server">
      <CompactToggle v-model="compact" />
      <el-button :icon="Settings2" @click="openSettings">{{ t('bastion.globalSettings') }}</el-button>
      <el-button type="primary" :icon="Plus" @click="openUserEditor()">{{ t('bastion.users.add') }}</el-button>
    </PageHeader>

    <ModuleBanner v-if="settings && !settings.enable" :title="t('bastion.moduleOffTitle')" :loading="enabling" @enable="enableModule" />
    <el-alert v-if="settings" type="info" :closable="false" show-icon :title="t('bastion.loginHint')" :description="loginHintText" class="block-gap" />

    <div class="g-card section-card">
      <div class="g-card-head">
        <div class="g-card-title"><Server :size="16" />{{ t('bastion.hosts.title') }} <span class="g-card-desc">{{ t('bastion.hosts.count', { count: hostGL.total.value }) }}</span></div>
        <div class="head-actions">
          <ListTools :gl="hostGL" :placeholder="t('bastion.hosts.filterPlaceholder')" size="small" />
          <el-button size="small" :icon="Plus" @click="openHostEditor()">{{ t('bastion.hosts.add') }}</el-button>
        </div>
      </div>
      <div class="g-card-body">
        <GroupedList :gl="hostGL" :error="hostError" @retry="loadHosts" :compact="compact" :empty-text="t('bastion.hosts.empty')" grid>
          <template #item="{ it, item: h, sorting, bind }">
            <EntityCard v-bind="bind" :compact="compact || sorting" :off="!h.enable || moduleOff">
              <template #lead>
                <SortCheck v-if="sorting" :gl="hostGL" :id="it.id" />
                <el-switch v-else :model-value="h.enable" :aria-label="t('common.toggleItem', { name: h.name || '-' })" @change="(v: string | number | boolean) => toggleHost(h, Boolean(v))" />
              </template>
              <template #title><span>{{ h.name || t('bastion.hosts.unnamed') }}</span></template>
              <template v-if="h.remark" #sub>{{ h.remark }}</template>
              <template #status><StatusBadge :type="h.enable ? 'ok' : 'off'" :text="h.enable ? t('bastion.hosts.statusOn') : t('bastion.hosts.statusOff')" /></template>
              <Field :label="t('bastion.hosts.address')" mono>{{ h.address }}:{{ h.port }}</Field>
              <Field :label="t('bastion.hosts.account')" mono>{{ h.account || '-' }}</Field>
              <Field :label="t('bastion.hosts.authType')">{{ authText(h.authType) }}</Field>
              <Field v-if="h.hostKey" :label="t('bastion.hosts.fingerprint')" mono wide>{{ h.hostKey }}</Field>
              <template v-if="sorting" #actions><SortMoves :gl="hostGL" :it="it" /></template>
              <template v-else #actions>
                <el-button text size="small" :icon="Pencil" @click="openHostEditor(h)">{{ t('common.edit') }}</el-button>
                <el-button text size="small" :icon="CopyPlus" @click="openHostEditor(h, true)">{{ t('common.duplicate') }}</el-button>
                <el-popconfirm :title="t('bastion.hosts.deleteConfirm')" @confirm="removeHost(h)">
                  <template #reference>
                    <el-button text size="small" type="danger" :icon="Trash2">{{ t('common.delete') }}</el-button>
                  </template>
                </el-popconfirm>
              </template>
            </EntityCard>
          </template>
        </GroupedList>
      </div>
    </div>

    <div class="g-card section-card">
      <div class="g-card-head">
        <div class="g-card-title"><UserRound :size="16" />{{ t('bastion.users.title') }} <span class="g-card-desc">{{ t('bastion.users.count', { count: userGL.total.value }) }}</span></div>
        <div class="head-actions">
          <ListTools :gl="userGL" :placeholder="t('bastion.users.filterPlaceholder')" size="small" />
          <el-button size="small" :icon="Plus" @click="openUserEditor()">{{ t('bastion.users.add') }}</el-button>
        </div>
      </div>
      <div class="g-card-body">
        <GroupedList :gl="userGL" :error="userError" @retry="loadUsers" :compact="compact" :empty-text="t('bastion.users.empty')" grid>
          <template #item="{ it, item: u, sorting, bind }">
            <EntityCard v-bind="bind" :compact="compact || sorting" :off="!u.enable || moduleOff">
              <template #lead>
                <SortCheck v-if="sorting" :gl="userGL" :id="it.id" />
                <el-switch v-else :model-value="u.enable" :aria-label="t('common.toggleItem', { name: u.name || '-' })" @change="(v: string | number | boolean) => toggleUser(u, Boolean(v))" />
              </template>
              <template #title><span>{{ u.name || t('bastion.users.unnamed') }}</span></template>
              <template v-if="u.remark" #sub>{{ u.remark }}</template>
              <template #status><StatusBadge :type="u.enable ? 'ok' : 'off'" :text="u.enable ? t('bastion.users.statusOn') : t('bastion.users.statusOff')" /></template>
              <Field :label="t('bastion.users.account')" mono>{{ u.account || '-' }}</Field>
              <Field :label="t('bastion.users.auth')">{{ userAuthText(u) }}</Field>
              <Field :label="t('bastion.users.accessibleHosts')" wide>{{ hostNames(u.hostKeys) || t('bastion.users.none') }}</Field>
              <Field v-if="u.ipList.length || u.ipDenyList.length" :label="t('bastion.users.ipAllow')" wide>
                <span v-if="u.ipList.length">{{ u.ipList.join(', ') }}</span>
                <span v-else class="muted">{{ t('bastion.users.none') }}</span>
                <div v-if="u.ipDenyList.length" class="muted">{{ t('bastion.users.ipDeny') }}: {{ u.ipDenyList.join(', ') }}</div>
              </Field>
              <template v-if="sorting" #actions><SortMoves :gl="userGL" :it="it" /></template>
              <template v-else #actions>
                <el-button text size="small" :icon="Pencil" @click="openUserEditor(u)">{{ t('common.edit') }}</el-button>
                <el-button text size="small" :icon="CopyPlus" @click="openUserEditor(u, true)">{{ t('common.duplicate') }}</el-button>
                <el-popconfirm :title="t('bastion.users.deleteConfirm')" @confirm="removeUser(u)">
                  <template #reference>
                    <el-button text size="small" type="danger" :icon="Trash2">{{ t('common.delete') }}</el-button>
                  </template>
                </el-popconfirm>
              </template>
            </EntityCard>
          </template>
        </GroupedList>
      </div>
    </div>

    <div class="g-card section-card">
      <div class="g-card-head">
        <div class="g-card-title"><Activity :size="16" />{{ t('bastion.sessions.title') }} <span class="g-card-desc">{{ t('bastion.sessions.total', { total: sessionTotal }) }} · {{ t('bastion.sessions.online', { count: sessionOnline }) }}</span></div>
        <div class="head-actions">
          <el-button size="small" :icon="RefreshCw" :loading="sessionLoading" @click="loadSessions">{{ t('bastion.refresh') }}</el-button>
          <el-button size="small" type="danger" plain :icon="Trash2" :disabled="!sessionTotal" @click="clearSessions">{{ t('bastion.clearSessions') }}</el-button>
        </div>
      </div>
      <div class="g-card-body">
        <div class="toolbar session-toolbar">
          <el-select v-model="filterUser" clearable class="w-160" :placeholder="t('bastion.sessions.filterUser')">
            <el-option :label="t('bastion.sessions.all')" value="" />
            <el-option v-for="o in userOptions" :key="o.value" :label="o.label" :value="o.value" />
          </el-select>
          <el-select v-model="filterHost" clearable class="w-160" :placeholder="t('bastion.sessions.filterHost')">
            <el-option :label="t('bastion.sessions.all')" value="" />
            <el-option v-for="o in hostOptions" :key="o.value" :label="o.label" :value="o.value" />
          </el-select>
          <el-select v-model="filterStatus" clearable class="w-140" :placeholder="t('bastion.sessions.filterStatus')">
            <el-option :label="t('bastion.sessions.all')" value="" />
            <el-option :label="t('bastion.sessions.status.online')" value="online" />
            <el-option :label="t('bastion.sessions.status.closed')" value="closed" />
            <el-option :label="t('bastion.sessions.status.failed')" value="failed" />
          </el-select>
          <el-input v-model="filterIP" clearable class="w-180 mono" :placeholder="t('bastion.sessions.filterIP')" />
        </div>
        <el-alert v-if="sessionsError" type="error" :title="sessionsError" :closable="false" show-icon class="block-gap" />
        <el-table v-loading="sessionLoading" :data="sessions" row-key="id" class="session-table" @row-click="openDetail">
          <el-table-column prop="status" :label="t('bastion.sessions.col.status')" width="100">
            <template #default="{ row }"><StatusBadge v-bind="sessionBadge(row.status)" /></template>
          </el-table-column>
          <el-table-column prop="userName" :label="t('bastion.sessions.col.user')" min-width="130" />
          <el-table-column prop="hostName" :label="t('bastion.sessions.col.host')" min-width="130" />
          <el-table-column prop="clientIP" :label="t('bastion.sessions.col.ip')" min-width="140" class-name="mono" />
          <el-table-column :label="t('bastion.sessions.col.started')" min-width="160">
            <template #default="{ row }">{{ formatTime(row.startedAt) }}</template>
          </el-table-column>
          <el-table-column :label="t('bastion.sessions.col.ended')" min-width="150">
            <template #default="{ row }">{{ durationText(row) }}</template>
          </el-table-column>
          <el-table-column prop="commandCount" :label="t('bastion.sessions.col.commands')" width="110" align="right" />
          <template #empty>
            <el-empty :description="t('bastion.sessions.noData')" :image-size="60" />
          </template>
        </el-table>
        <div v-if="sessionTotal > sessionSize" class="pager-row">
          <el-pagination
            v-model:current-page="sessionPage"
            v-model:page-size="sessionSize"
            :page-sizes="[10, 20, 50, 100]"
            :total="sessionTotal"
            layout="total, sizes, prev, pager, next"
            background
            @current-change="loadSessions"
            @size-change="changeSessionSize"
          />
        </div>
      </div>
    </div>

    <el-dialog v-model="hostEditorVisible" :title="hostEditing.key ? t('bastion.hosts.edit') : t('bastion.hosts.add')" width="620px" :fullscreen="isMobile">
      <CopyHint :from="copyFrom" />
      <el-form :model="hostEditing" label-width="130px" :label-position="labelPosition" @submit.prevent>
        <el-form-item :label="t('common.name')">
          <el-input v-model="hostEditing.name" :placeholder="t('bastion.hosts.namePlaceholder')" />
        </el-form-item>
        <GroupInput v-model="hostEditing.group" :groups="hostGL.groupNames.value" />
        <el-form-item :label="t('bastion.hosts.address')">
          <el-input v-model="hostEditing.address" class="mono" :placeholder="t('bastion.hosts.addressPlaceholder')" />
        </el-form-item>
        <el-form-item :label="t('bastion.hosts.listenPort')">
          <el-input-number v-model="hostEditing.port" :min="1" :max="65535" />
        </el-form-item>
        <el-form-item :label="t('bastion.hosts.account')">
          <el-input v-model="hostEditing.account" class="mono" :placeholder="t('bastion.hosts.accountPlaceholder')" />
        </el-form-item>
        <el-form-item :label="t('bastion.hosts.authType')">
          <el-select v-model="hostEditing.authType" class="w-180">
            <el-option :label="t('bastion.hosts.authPassword')" value="password" />
            <el-option :label="t('bastion.hosts.authKey')" value="key" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="hostEditing.authType === 'password'" :label="t('bastion.hosts.password')">
          <el-input v-model="hostEditing.password" type="password" show-password autocomplete="new-password" />
          <div class="form-help">{{ t('bastion.hosts.secretHelp') }}</div>
        </el-form-item>
        <template v-else>
          <el-form-item :label="t('bastion.hosts.privateKey')">
            <el-input v-model="hostEditing.privateKey" type="textarea" :rows="5" class="mono" autocomplete="off" />
            <div class="form-help">{{ t('bastion.hosts.secretHelp') }}</div>
          </el-form-item>
          <el-form-item :label="t('bastion.hosts.passphrase')">
            <el-input v-model="hostEditing.passphrase" type="password" show-password autocomplete="new-password" />
          </el-form-item>
        </template>
        <el-form-item :label="t('bastion.hosts.hostKey')">
          <el-input v-model="hostEditing.hostKey" class="mono" />
        </el-form-item>
        <el-form-item :label="t('common.enable')"><el-switch v-model="hostEditing.enable" /></el-form-item>
        <el-form-item :label="t('common.remark')"><el-input v-model="hostEditing.remark" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="hostEditorVisible = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" :loading="saving" @click="saveHost">{{ t('common.save') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="userEditorVisible" :title="userEditing.key ? t('bastion.users.edit') : t('bastion.users.add')" width="640px" :fullscreen="isMobile">
      <CopyHint :from="copyFrom" />
      <el-form :model="userEditing" label-width="140px" :label-position="labelPosition" @submit.prevent>
        <el-form-item :label="t('common.name')">
          <el-input v-model="userEditing.name" :placeholder="t('bastion.users.namePlaceholder')" />
        </el-form-item>
        <GroupInput v-model="userEditing.group" :groups="userGL.groupNames.value" />
        <el-form-item :label="t('bastion.users.account')">
          <el-input v-model="userEditing.account" class="mono" :placeholder="t('bastion.users.accountPlaceholder')" />
        </el-form-item>
        <el-form-item :label="t('bastion.users.password')">
          <el-input v-model="userEditing.password" type="password" show-password autocomplete="new-password" />
          <div class="form-help">{{ t('bastion.users.passwordHelp') }}</div>
        </el-form-item>
        <el-form-item :label="t('bastion.users.publicKeys')">
          <ListInput v-model="userEditing.publicKeys" type="textarea" :rows="4" class="mono" :placeholder="t('bastion.users.publicKeysPlaceholder')" />
          <div class="form-help">{{ t('bastion.users.publicKeysHelp') }}</div>
        </el-form-item>
        <el-form-item :label="t('bastion.users.accessibleHosts')">
          <el-select v-model="userEditing.hostKeys" multiple filterable class="w-full" :placeholder="t('bastion.users.hostKeysPlaceholder')" :no-data-text="t('bastion.users.hostKeysEmpty')">
            <el-option v-for="o in hostOptions" :key="o.value" :label="o.label" :value="o.value" />
          </el-select>
          <div class="form-help">{{ accessHint }}</div>
        </el-form-item>
        <el-form-item :label="t('bastion.users.ipList')">
          <ListInput v-model="userEditing.ipList" type="textarea" :rows="3" class="mono" :placeholder="t('bastion.users.ipListPlaceholder')" />
        </el-form-item>
        <el-form-item :label="t('bastion.users.ipDenyList')">
          <ListInput v-model="userEditing.ipDenyList" type="textarea" :rows="3" class="mono" :placeholder="t('bastion.users.ipDenyListPlaceholder')" />
        </el-form-item>
        <el-form-item :label="t('common.enable')"><el-switch v-model="userEditing.enable" /></el-form-item>
        <el-form-item :label="t('common.remark')"><el-input v-model="userEditing.remark" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="userEditorVisible = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" :loading="saving" @click="saveUser">{{ t('common.save') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="detailVisible" :title="t('bastion.sessions.detailTitle', { id: detail?.session.id || '' })" width="620px" :fullscreen="isMobile">
      <div v-loading="detailLoading">
        <el-alert v-if="detailError" type="error" :title="detailError" :closable="false" show-icon class="block-gap" />
        <template v-if="detail">
          <div class="detail-title">{{ t('bastion.sessions.meta') }}</div>
          <div class="detail-grid">
            <Field :label="t('bastion.sessions.col.status')"><StatusBadge v-bind="sessionBadge(detail.session.status)" /></Field>
            <Field :label="t('bastion.sessions.col.user')">{{ detail.session.userName || detail.session.account }}</Field>
            <Field :label="t('bastion.sessions.col.host')">{{ detail.session.hostName || detail.session.hostKey }}</Field>
            <Field :label="t('bastion.sessions.col.ip')" mono>{{ detail.session.clientIP }}</Field>
            <Field :label="t('bastion.sessions.col.started')">{{ formatTime(detail.session.startedAt) }}</Field>
            <Field :label="t('bastion.sessions.duration')">{{ durationText(detail.session) }}</Field>
            <Field v-if="detail.session.error" :label="t('bastion.sessions.error')" wide>{{ detail.session.error }}</Field>
          </div>
          <div class="detail-title">{{ t('bastion.sessions.commands') }}</div>
          <ol v-if="detail.commands.length" class="commands mono"><li v-for="(cmd, i) in detail.commands" :key="i">{{ cmd }}</li></ol>
          <el-empty v-else :description="t('bastion.sessions.noCommands')" :image-size="60" />
        </template>
      </div>
    </el-dialog>

    <el-dialog v-model="settingsVisible" :title="t('bastion.settings.title')" width="620px" :fullscreen="isMobile">
      <el-form v-if="settingsForm" :model="settingsForm" label-width="200px" :label-position="labelPosition" @submit.prevent>
        <el-form-item :label="t('bastion.settings.enable')"><el-switch v-model="settingsForm.enable" /></el-form-item>
        <el-form-item :label="t('bastion.settings.listenAddress')">
          <el-input v-model="settingsForm.listenAddress" class="mono" placeholder="0.0.0.0" />
        </el-form-item>
        <el-form-item :label="t('bastion.settings.listenPort')">
          <el-input-number v-model="settingsForm.listenPort" :min="1" :max="65535" />
        </el-form-item>
        <el-form-item :label="t('bastion.settings.maxSessions')">
          <el-input-number v-model="settingsForm.maxSessions" :min="1" />
        </el-form-item>
        <el-form-item :label="t('bastion.settings.idleTimeout')">
          <el-input-number v-model="settingsForm.idleTimeout" :min="0" />
          <span class="unit">{{ t('bastion.settings.minutes') }}</span>
          <div class="form-help">{{ t('bastion.settings.idleTimeoutHelp') }}</div>
        </el-form-item>
        <el-form-item :label="t('bastion.settings.hostKeyPolicy')">
          <el-select v-model="settingsForm.hostKeyPolicy" class="w-200">
            <el-option :label="t('bastion.settings.policyTofu')" value="tofu" />
            <el-option :label="t('bastion.settings.policyStrict')" value="strict" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('bastion.settings.recordLimit')">
          <el-input-number v-model="settingsForm.recordLimit" :min="0" />
        </el-form-item>
        <el-form-item :label="t('bastion.settings.hostKeyFingerprint')">
          <el-input :model-value="settingsForm.hostKeyFingerprint || ''" readonly class="mono" />
          <div class="form-help">{{ t('bastion.settings.hostKeyFingerprintHelp') }}</div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="settingsVisible = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" :loading="saving" @click="saveSettings">{{ t('common.save') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Activity, CopyPlus, Pencil, Plus, RefreshCw, Server, Settings2, Trash2, UserRound } from 'lucide-vue-next'
import { api, errorText, formatDuration } from '../api'
import PageHeader from '../components/PageHeader.vue'
import ModuleBanner from '../components/ModuleBanner.vue'
import CompactToggle from '../components/CompactToggle.vue'
import GroupedList from '../components/GroupedList.vue'
import EntityCard from '../components/EntityCard.vue'
import Field from '../components/Field.vue'
import GroupInput from '../components/GroupInput.vue'
import ListInput from '../components/ListInput.vue'
import ListTools from '../components/ListTools.vue'
import SortCheck from '../components/SortCheck.vue'
import SortMoves from '../components/SortMoves.vue'
import CopyHint from '../components/CopyHint.vue'
import StatusBadge, { type StatusType } from '../components/StatusBadge.vue'
import { useGroupedList } from '../composables/useGroupSort'
import { useCompactView } from '../composables/useCompactView'
import { useFormLayout } from '../composables/useIsMobile'
import { usePolling } from '../composables/usePolling'
import { cloneItem, createItem, uniqueName, type CopySource } from '../copyDraft'

interface Host {
  key?: string
  name: string
  group?: string
  address: string
  port: number
  account: string
  authType: 'password' | 'key'
  password?: string
  privateKey?: string
  passphrase?: string
  hostKey?: string
  enable: boolean
  remark: string
}

interface User {
  key?: string
  name: string
  // 账号列表也按分组展示，group 非接口文档中的必填字段；缺失时归入未分组
  group?: string
  account: string
  password?: string
  publicKeys: string[]
  hostKeys: string[]
  ipList: string[]
  ipDenyList: string[]
  enable: boolean
  remark: string
}

interface Session {
  id: string
  userKey: string
  userName: string
  account: string
  hostKey: string
  hostName: string
  clientIP: string
  startedAt: string
  endedAt?: string
  status: 'online' | 'closed' | 'failed'
  commandCount: number
  error?: string
}

interface SessionDetail {
  session: Session
  commands: string[]
}

interface SessionsReply {
  items: Session[] | null
  total: number
  online: number
}

interface Settings {
  enable: boolean
  listenAddress: string
  listenPort: number
  maxSessions: number
  idleTimeout: number
  hostKeyPolicy: 'tofu' | 'strict'
  recordLimit: number
  hostKeyFingerprint?: string
}

const { t, locale } = useI18n()
const { isMobile, labelPosition } = useFormLayout()
const compact = useCompactView('bastion')

const hosts = ref<Host[]>([])
const users = ref<User[]>([])
const sessions = ref<Session[]>([])
const settings = ref<Settings>()
const settingsForm = ref<Settings>()

const hostError = ref('')
const userError = ref('')
const sessionsError = ref('')
const saving = ref(false)
const enabling = ref(false)
const hostEditorVisible = ref(false)
const userEditorVisible = ref(false)
const settingsVisible = ref(false)
const detailVisible = ref(false)
const detailLoading = ref(false)
const detailError = ref('')
const detail = ref<SessionDetail>()
const copyFrom = ref<CopySource | null>(null)

const hostEditing = ref<Host>(emptyHost())
const userEditing = ref<User>(emptyUser())

const filterUser = ref('')
const filterHost = ref('')
const filterStatus = ref('')
const filterIP = ref('')
const sessionPage = ref(1)
const sessionSize = ref(20)
const sessionTotal = ref(0)
const sessionOnline = ref(0)
const sessionLoading = ref(false)

const moduleOff = computed(() => settings.value?.enable === false)
const hostOptions = computed(() => hosts.value.filter((h) => !!h.key).map((h) => ({ value: h.key as string, label: h.name || t('bastion.hosts.unnamed') })))
const userOptions = computed(() => users.value.filter((u) => !!u.key).map((u) => ({ value: u.key as string, label: u.name || t('bastion.users.unnamed') })))
const loginAddress = computed(() => {
  const addr = settings.value?.listenAddress || ''
  if (!addr || addr === '0.0.0.0' || addr === '::' || addr === '[::]') {
    return window.location.hostname || addr || '*'
  }
  return addr
})
const loginHintText = computed(() => t('bastion.loginHintDetail', {
  format: t('bastion.users.loginFormat'),
  address: loginAddress.value,
  port: settings.value?.listenPort || 2222,
}))
const accessHint = computed(() => {
  const keys = userEditing.value.hostKeys
  if (!keys.length) {
    return t('bastion.users.noHostsHint')
  }
  if (keys.length === 1) {
    return t('bastion.users.oneHostHint', { name: hostName(keys[0]) })
  }
  return t('bastion.users.manyHostsHint')
})

const hostGL = useGroupedList<Host>({
  storageKey: 'bastion.hosts.groups',
  items: () => hosts.value,
  base: '/api/bastion/hosts',
  reload: loadHosts,
  matches: (h, q) => [h.name, h.group ?? '', h.address, String(h.port), h.account, h.authType, h.remark].join('\n').toLowerCase().includes(q),
})
const userGL = useGroupedList<User>({
  storageKey: 'bastion.users.groups',
  items: () => users.value,
  base: '/api/bastion/users',
  reload: loadUsers,
  matches: (u, q) => [u.name, u.group ?? '', u.account, ...(u.publicKeys ?? []), ...(u.ipList ?? []), u.remark].join('\n').toLowerCase().includes(q),
})

function emptyHost(): Host {
  return { name: '', group: '', address: '', port: 22, account: '', authType: 'password', password: '', privateKey: '', passphrase: '', hostKey: '', enable: true, remark: '' }
}

function emptyUser(): User {
  return { name: '', group: '', account: '', password: '', publicKeys: [], hostKeys: [], ipList: [], ipDenyList: [], enable: true, remark: '' }
}

function normalizeHost(h: Partial<Host>): Host {
  return { ...emptyHost(), ...h, key: h.key || '', password: h.password ?? '', privateKey: h.privateKey ?? '', passphrase: h.passphrase ?? '', hostKey: h.hostKey ?? '' }
}

function normalizeUser(u: Partial<User>): User {
  return {
    ...emptyUser(),
    ...u,
    key: u.key || '',
    password: u.password ?? '',
    publicKeys: u.publicKeys ?? [],
    hostKeys: u.hostKeys ?? [],
    ipList: u.ipList ?? [],
    ipDenyList: u.ipDenyList ?? [],
  }
}

function authText(v: string) {
  return v === 'key' ? t('bastion.hosts.authKey') : t('bastion.hosts.authPassword')
}

function userAuthText(u: User) {
  return u.publicKeys.length ? t('bastion.users.authKey') : t('bastion.users.authPassword')
}

function hostName(key: string) {
  return hosts.value.find((h) => h.key === key)?.name || key || '-'
}

function hostNames(keys: string[]) {
  return (keys ?? []).map(hostName).join(', ')
}

function formatTime(v?: string) {
  if (!v) {
    return '-'
  }
  const d = new Date(v)
  return Number.isNaN(d.getTime()) ? v : d.toLocaleString(locale.value)
}

function durationText(s: Session) {
  if (!s.endedAt || s.status === 'online') {
    return '-'
  }
  const ms = Date.parse(s.endedAt) - Date.parse(s.startedAt)
  if (!Number.isFinite(ms)) {
    return '-'
  }
  return formatDuration(Math.max(0, ms / 1000))
}

function sessionBadge(status: Session['status']): { type: StatusType; text: string } {
  if (status === 'online') {
    return { type: 'running', text: t('bastion.sessions.status.online') }
  }
  if (status === 'failed') {
    return { type: 'error', text: t('bastion.sessions.status.failed') }
  }
  return { type: 'off', text: t('bastion.sessions.status.closed') }
}

async function loadHosts() {
  try {
    hosts.value = ((await api.get<Host[] | null>('/api/bastion/hosts')) ?? []).map(normalizeHost)
    hostError.value = ''
  } catch (e) {
    hostError.value = errorText(e)
  }
}

async function loadUsers() {
  try {
    users.value = ((await api.get<User[] | null>('/api/bastion/users')) ?? []).map(normalizeUser)
    userError.value = ''
  } catch (e) {
    userError.value = errorText(e)
  }
}

async function loadSettings() {
  try {
    settings.value = await api.get<Settings>('/api/bastion/settings')
  } catch {
    // 设置读取失败时保留模块入口，保存对话框会再次请求并提示错误
  }
}

async function loadSessions() {
  sessionLoading.value = true
  try {
    const params = new URLSearchParams()
    if (filterUser.value) {
      params.set('user', filterUser.value)
    }
    if (filterHost.value) {
      params.set('host', filterHost.value)
    }
    if (filterStatus.value) {
      params.set('status', filterStatus.value)
    }
    if (filterIP.value.trim()) {
      params.set('ip', filterIP.value.trim())
    }
    params.set('limit', String(sessionSize.value))
    params.set('offset', String((sessionPage.value - 1) * sessionSize.value))
    const r = await api.get<SessionsReply>('/api/bastion/sessions?' + params.toString())
    sessions.value = r.items ?? []
    sessionTotal.value = r.total ?? 0
    sessionOnline.value = r.online ?? 0
    sessionsError.value = ''
  } catch (e) {
    sessionsError.value = errorText(e)
  } finally {
    sessionLoading.value = false
  }
}

async function loadAll() {
  await Promise.all([loadSettings(), loadHosts(), loadUsers(), loadSessions()])
}

const polling = usePolling(loadSessions, 5000)

watch([filterUser, filterHost, filterStatus, filterIP], () => {
  sessionPage.value = 1
  void loadSessions()
})

function changeSessionSize() {
  sessionPage.value = 1
  void loadSessions()
}

function openHostEditor(row?: Host, copy = false) {
  copyFrom.value = null
  if (row && copy && row.key) {
    const draft = normalizeHost(cloneItem(row))
    draft.key = ''
    draft.name = uniqueName(draft.name, hosts.value.map((h) => h.name))
    copyFrom.value = { key: row.key, name: row.name }
    hostEditing.value = draft
  } else {
    hostEditing.value = row ? (copy ? normalizeHost(cloneItem(row)) : normalizeHost(row)) : emptyHost()
  }
  hostEditorVisible.value = true
}

function openUserEditor(row?: User, copy = false) {
  copyFrom.value = null
  if (row && copy && row.key) {
    const draft = normalizeUser(cloneItem(row))
    draft.key = ''
    draft.name = uniqueName(draft.name, users.value.map((u) => u.name))
    copyFrom.value = { key: row.key, name: row.name }
    userEditing.value = draft
  } else {
    userEditing.value = row ? (copy ? normalizeUser(cloneItem(row)) : normalizeUser(row)) : emptyUser()
  }
  userEditorVisible.value = true
}

async function saveHost() {
  saving.value = true
  try {
    const { key, ...body } = hostEditing.value
    if (key) {
      await api.put('/api/bastion/hosts/' + encodeURIComponent(key), body)
    } else {
      await createItem('/api/bastion/hosts', body, copyFrom.value)
    }
    hostEditorVisible.value = false
    ElMessage.success(t('common.saved'))
    await loadHosts()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function saveUser() {
  saving.value = true
  try {
    const { key, ...body } = userEditing.value
    if (key) {
      await api.put('/api/bastion/users/' + encodeURIComponent(key), body)
    } else {
      await createItem('/api/bastion/users', body, copyFrom.value)
    }
    userEditorVisible.value = false
    ElMessage.success(t('common.saved'))
    await Promise.all([loadUsers(), loadSessions()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function toggleHost(row: Host, enable: boolean) {
  if (!row.key) {
    return
  }
  try {
    await api.put('/api/bastion/hosts/' + encodeURIComponent(row.key) + '/enable', { enable })
    await loadHosts()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function toggleUser(row: User, enable: boolean) {
  if (!row.key) {
    return
  }
  try {
    await api.put('/api/bastion/users/' + encodeURIComponent(row.key) + '/enable', { enable })
    await loadUsers()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function removeHost(row: Host) {
  if (!row.key) {
    return
  }
  try {
    await api.del('/api/bastion/hosts/' + encodeURIComponent(row.key))
    ElMessage.success(t('common.saved'))
    await Promise.all([loadHosts(), loadUsers(), loadSessions()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function removeUser(row: User) {
  if (!row.key) {
    return
  }
  try {
    await api.del('/api/bastion/users/' + encodeURIComponent(row.key))
    ElMessage.success(t('common.saved'))
    await Promise.all([loadUsers(), loadSessions()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function openDetail(row: Session) {
  detail.value = undefined
  detailError.value = ''
  detailVisible.value = true
  detailLoading.value = true
  try {
    const d = await api.get<SessionDetail>('/api/bastion/sessions/' + encodeURIComponent(row.id))
    detail.value = { session: d.session, commands: d.commands ?? [] }
  } catch (e) {
    detailError.value = errorText(e)
  } finally {
    detailLoading.value = false
  }
}

async function clearSessions() {
  try {
    await ElMessageBox.confirm(t('bastion.sessions.clearConfirm'), t('bastion.sessions.clearTitle'), {
      type: 'warning',
      confirmButtonText: t('bastion.sessions.clearOk'),
      cancelButtonText: t('common.cancel'),
      confirmButtonClass: 'el-button--danger',
    })
  } catch {
    return
  }
  try {
    await api.del('/api/bastion/sessions')
    ElMessage.success(t('common.saved'))
    sessionPage.value = 1
    await loadSessions()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function openSettings() {
  try {
    settings.value = await api.get<Settings>('/api/bastion/settings')
    settingsForm.value = settings.value ? { ...settings.value } : undefined
    settingsVisible.value = true
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function saveSettings() {
  if (!settingsForm.value) {
    return
  }
  saving.value = true
  try {
    await api.put('/api/bastion/settings', settingsForm.value)
    settingsVisible.value = false
    ElMessage.success(t('common.saved'))
    await loadAll()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    saving.value = false
  }
}

async function enableModule() {
  if (!settings.value) {
    return
  }
  enabling.value = true
  try {
    await api.put('/api/bastion/settings', { ...settings.value, enable: true })
    ElMessage.success(t('common.saved'))
    await loadAll()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    enabling.value = false
  }
}

onMounted(() => {
  void loadAll().finally(() => polling.start())
})
</script>

<style scoped>
.block-gap {
  margin-bottom: 16px;
}
.section-card {
  margin-bottom: 16px;
}
.head-actions,
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.session-toolbar {
  margin-bottom: 12px;
}
.w-160 {
  width: 160px;
}
.w-140 {
  width: 140px;
}
.w-180 {
  width: 180px;
}
.w-200 {
  width: 200px;
}
.w-full {
  width: 100%;
}
.unit {
  margin-left: 8px;
  color: var(--el-text-color-secondary);
}
.muted {
  color: var(--el-text-color-secondary);
}
.session-table {
  cursor: pointer;
}
.pager-row {
  display: flex;
  justify-content: flex-end;
  margin-top: 12px;
}
.detail-title {
  margin: 12px 0 8px;
  font-size: 13px;
  font-weight: 600;
}
.detail-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(180px, 1fr));
  gap: 12px 16px;
}
.commands {
  margin: 0;
  padding-left: 24px;
  line-height: 1.7;
  word-break: break-all;
}
@media (max-width: 767.98px) {
  .w-160, .w-140, .w-180, .w-200 {
    width: 100%;
  }
}
</style>