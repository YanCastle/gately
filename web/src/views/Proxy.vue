<template>
  <div>
    <PageHeader :title="t('proxy.title')" :desc="t('proxy.desc')" :icon="Network">
      <el-button :icon="SlidersHorizontal" @click="openSettings">{{ t('proxy.globalSettings') }}</el-button>
    </PageHeader>

    <ModuleBanner v-if="settings && !settings.enable" :title="t('proxy.moduleOffTitle')" :loading="enabling" @enable="enableModule" />

    <div class="g-card proxy-section">
      <div class="g-card-head">
        <div class="g-card-title"><View :size="16" />{{ t('proxy.listeners.title') }}</div>
        <CompactToggle v-model="compact" />
        <ListTools :gl="listenerGl" :placeholder="t('proxy.listeners.filterPlaceholder')" size="small" />
        <el-button type="primary" :icon="Plus" size="small" @click="openRuleEditor()">{{ t('proxy.listeners.add') }}</el-button>
      </div>
      <div class="g-card-body">
        <GroupedList :gl="listenerGl" :error="ruleLoadError" @retry="loadRules" :loading="rulesLoading" :compact="compact" :empty-text="t('proxy.listeners.empty')" :count-text="(n: number) => t('proxy.listeners.groupCount', { count: n })">
          <template #item="{ it, sorting, bind }">
            <EntityCard v-bind="bind" :compact="compact || sorting" :off="!it.item.enable || moduleOff">
              <template #lead>
                <SortCheck v-if="sorting" :gl="listenerGl" :id="it.id" />
                <el-switch v-else :model-value="it.item.enable" :aria-label="t('common.toggleItem', { name: it.item.name || '-' })" @change="(v: string | number | boolean) => toggleRule(it.item, Boolean(v))" />
              </template>
              <template #title>
                <span>{{ it.item.name || t('proxy.listeners.unnamed') }}</span>
                <el-tag v-for="p in it.item.protocols" :key="p" size="small" effect="plain" class="mono">{{ protoLabel(p) }}</el-tag>
                <el-tag v-if="it.item.anonymous" size="small" type="success" effect="plain">{{ t('proxy.listeners.anonymous') }}</el-tag>
              </template>
              <template v-if="it.item.remark" #sub>{{ it.item.remark }}</template>
              <template #status>
                <el-tooltip v-if="it.item.details?.length && it.item.enable" placement="top">
                  <template #content><div v-for="d in it.item.details" :key="d">{{ d }}</div></template>
                  <TriangleAlert :size="16" class="detail" />
                </el-tooltip>
                <StatusBadge v-bind="ruleStatus(it.item)" />
              </template>
              <Field :label="t('proxy.listeners.listen')" mono>{{ listenText(it.item) }}</Field>
              <Field v-if="it.item.upstreamProxy" :label="t('proxy.listeners.upstream')" mono>{{ it.item.upstreamProxy }}</Field>
              <Field v-if="it.item.users?.length" :label="t('proxy.listeners.users')">{{ it.item.users.map((u: ProxyUser) => u.name).join(', ') }}</Field>
              <Field v-if="it.item.spaPort" :label="t('proxy.listeners.spaPort')">{{ t('common.yes') }}</Field>
              <Field v-if="it.item.ipMode" :label="t('ipAccessEditor.title')">{{ ipModeText(it.item.ipMode) }}</Field>
              <Field v-if="it.item.knock" :label="t('ipAccessEditor.knock')">{{ knockRuleName(it.item.knock) }}</Field>
              <Field v-if="it.item.firewall" :label="t('common.firewallTag')">{{ it.item.firewall }}</Field>
              <Field :label="t('proxy.listeners.connections')">{{ t('proxy.listeners.connectionsValue', { active: it.item.stats?.activeConns ?? 0, total: it.item.stats?.totalConns ?? 0 }) }}</Field>
              <Field :label="t('proxy.listeners.traffic')">↑ {{ formatBytes(it.item.stats?.bytesOut ?? 0) }} · ↓ {{ formatBytes(it.item.stats?.bytesIn ?? 0) }}</Field>
              <template v-if="sorting" #actions><SortMoves :gl="listenerGl" :it="it" /></template>
              <template v-else #actions>
                <el-button text size="small" :icon="Pencil" @click="openRuleEditor(it.item)">{{ t('common.edit') }}</el-button>
                <el-button text size="small" :icon="CopyPlus" @click="openRuleEditor(it.item, true)">{{ t('common.duplicate') }}</el-button>
                <el-popconfirm :title="t('proxy.listeners.deleteConfirm')" @confirm="removeRule(it.item)">
                  <template #reference><el-button text size="small" type="danger" :icon="Trash2">{{ t('common.delete') }}</el-button></template>
                </el-popconfirm>
              </template>
            </EntityCard>
          </template>
        </GroupedList>
      </div>
    </div>

    <div class="g-card proxy-section">
      <div class="g-card-head">
        <div class="g-card-title"><Split :size="16" />{{ t('proxy.routes.title') }}</div>
        <ListTools :gl="routeGl" :placeholder="t('proxy.routes.filterPlaceholder')" size="small" />
        <el-button type="primary" :icon="Plus" size="small" @click="openRouteEditor()">{{ t('proxy.routes.add') }}</el-button>
      </div>
      <div class="g-card-body">
        <GroupedList :gl="routeGl" :error="routeLoadError" @retry="loadRoutes" :loading="routesLoading" :compact="compact" :empty-text="t('proxy.routes.empty')" :toolbar="false">
          <template #item="{ it, sorting, bind }">
            <EntityCard v-bind="bind" :compact="compact || sorting" :off="!it.item.enable || moduleOff">
              <template #lead>
                <el-switch v-if="!sorting" :model-value="it.item.enable" :aria-label="t('common.toggleItem', { name: it.item.name || '-' })" @change="(v: string | number | boolean) => toggleRoute(it.item, Boolean(v))" />
                <GripVertical v-else :size="16" class="grip" />
              </template>
              <template #title><span>{{ it.item.name || t('proxy.routes.unnamed') }}</span></template>
              <template v-if="it.item.remark" #sub>{{ it.item.remark }}</template>
              <template #status>
                <el-tag v-if="it.item.stats?.errors" size="small" type="danger">{{ t('proxy.routes.errors', { count: it.item.stats.errors }) }}</el-tag>
                <el-tag size="small" effect="plain">{{ t('proxy.routes.hits', { hits: it.item.stats?.hits ?? 0 }) }}</el-tag>
              </template>
              <Field :label="t('proxy.routes.domains')" wide>
                <span v-for="d in it.item.domains" :key="d" class="tag mono">{{ d }}</span>
                <span v-if="!it.item.domains?.length">-</span>
              </Field>
              <Field :label="t('proxy.routes.ipList')" wide><span v-for="ip in it.item.ipList" :key="ip" class="tag mono">{{ ip }}</span><span v-if="!it.item.ipList?.length">-</span></Field>
              <Field :label="t('proxy.routes.ports')" mono>{{ it.item.ports || t('proxy.routes.anyPort') }}</Field>
              <Field :label="t('proxy.routes.upstream')" mono>{{ it.item.upstream }}</Field>
              <Field :label="t('proxy.routes.onFailure')">{{ onFailureLabel(it.item.onFailure) }}</Field>
              <template v-if="sorting" #actions><SortMoves :gl="routeGl" :it="it" /></template>
              <template v-else #actions>
                <el-button text size="small" :icon="Pencil" @click="openRouteEditor(it.item)">{{ t('common.edit') }}</el-button>
                <el-popconfirm :title="t('proxy.routes.deleteConfirm')" @confirm="removeRoute(it.item)">
                  <template #reference><el-button text size="small" type="danger" :icon="Trash2">{{ t('common.delete') }}</el-button></template>
                </el-popconfirm>
              </template>
            </EntityCard>
          </template>
        </GroupedList>
      </div>
    </div>

    <LogCard url="/api/proxy/logs" clearable />

    <el-dialog v-model="ruleVisible" :title="editingRule.key ? t('proxy.listeners.edit') : t('proxy.listeners.add')" width="760px" :fullscreen="isMobile" destroy-on-close>
      <CopyHint :from="ruleCopyFrom" />
      <el-form ref="ruleFormRef" :model="editingRule" :rules="ruleFormRules" label-width="130px" :label-position="labelPosition">
        <el-form-item :label="t('common.name')" prop="name"><el-input v-model="editingRule.name" :placeholder="t('proxy.listeners.namePlaceholder')" /></el-form-item>
        <GroupInput v-model="editingRule.group" :groups="listenerGl.groupNames.value" />
        <el-form-item :label="t('proxy.listeners.protocols')" prop="protocols">
          <el-checkbox-group v-model="editingRule.protocols">
            <el-checkbox v-for="p in PROTOCOLS" :key="p" :value="p">{{ protoLabel(p) }}</el-checkbox>
          </el-checkbox-group>
        </el-form-item>
        <el-form-item :label="t('proxy.listeners.listenAddress')"><el-input v-model="editingRule.listenAddress" :placeholder="t('proxy.listeners.listenAddressPlaceholder')" /></el-form-item>
        <el-form-item :label="t('proxy.listeners.listenPorts')" prop="listenPorts"><el-input v-model="editingRule.listenPorts" :placeholder="t('proxy.listeners.portsPlaceholder')" /></el-form-item>
        <el-form-item :label="t('proxy.listeners.maxConnections')"><el-input-number v-model="editingRule.maxConnections" :min="0" /><span class="help">{{ t('proxy.useGlobalDefault') }}</span></el-form-item>
        <el-form-item :label="t('proxy.listeners.maxConnsPerSource')"><el-input-number v-model="editingRule.maxConnsPerSource" :min="0" /><span class="help">{{ t('proxy.useGlobalDefault') }}</span></el-form-item>
        <el-form-item :label="t('proxy.listeners.dialTimeout')"><el-input-number v-model="editingRule.dialTimeout" :min="0" /><span class="help">{{ t('proxy.useGlobalDefault') }}</span></el-form-item>
        <el-form-item :label="t('proxy.listeners.firstDataTimeout')"><el-input-number v-model="editingRule.firstDataTimeout" :min="0" /><span class="help">{{ t('proxy.useGlobalDefault') }}</span></el-form-item>
        <el-form-item :label="t('proxy.listeners.upstream')"><ProxyInput v-model="editingRule.upstreamProxy" :owner="editingRule" /></el-form-item>
        <el-form-item :label="t('proxy.listeners.users')">
          <div class="user-table">
            <div v-for="(u, i) in editingRule.users" :key="i" class="user-row">
              <el-input v-model="u.name" :placeholder="t('proxy.listeners.userNamePlaceholder')" />
              <el-input v-model="u.password" type="password" show-password :placeholder="t('proxy.listeners.passwordPlaceholder')" autocomplete="new-password" />
              <el-button text type="danger" :icon="Trash2" :aria-label="t('common.delete')" @click="editingRule.users.splice(i, 1)" />
            </div>
            <el-button :icon="Plus" size="small" @click="editingRule.users.push({ name: '', password: '' })">{{ t('proxy.listeners.addUser') }}</el-button>
          </div>
          <div class="form-help">{{ t('proxy.listeners.usersHelp') }}</div>
        </el-form-item>
        <el-form-item :label="t('proxy.listeners.spaPort')">
          <el-switch v-model="editingRule.spaPort" />
          <div class="form-help">{{ t('proxy.listeners.spaPortHelp') }}</div>
        </el-form-item>
        <el-form-item :label="t('proxy.listeners.knockPublicOnly')">
          <el-switch v-model="editingRule.knockPublicOnly" />
          <div class="form-help">{{ t('proxy.listeners.knockPublicOnlyHelp') }}</div>
        </el-form-item>
        <IPAccessEditor v-model:mode="editingRule.ipMode" v-model:list="editingRule.ipList" v-model:sets="editingRule.ipSets" v-model:deny-list="editingRule.ipDenyList" v-model:deny-sets="editingRule.ipDenySets" v-model:knock="editingRule.knock" :note="t('proxy.listeners.ipAccessNote')" />
        <el-form-item :label="t('common.autoFirewall')"><el-switch v-model="editingRule.autoFirewall" /></el-form-item>
        <el-form-item :label="t('common.remark')"><el-input v-model="editingRule.remark" /></el-form-item>
        <el-form-item :label="t('common.enable')"><el-switch v-model="editingRule.enable" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="ruleVisible = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" :loading="ruleSaving" @click="saveRule">{{ t('common.save') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="routeVisible" :title="editingRoute.key ? t('proxy.routes.edit') : t('proxy.routes.add')" width="650px" :fullscreen="isMobile" destroy-on-close>
      <el-form ref="routeFormRef" :model="editingRoute" :rules="routeFormRules" label-width="130px" :label-position="labelPosition">
        <el-form-item :label="t('common.name')"><el-input v-model="editingRoute.name" :placeholder="t('proxy.routes.namePlaceholder')" /></el-form-item>
        <el-form-item :label="t('proxy.routes.domains')"><el-input v-model="domainsText" type="textarea" :rows="3" :placeholder="t('proxy.routes.domainsPlaceholder')" /><div class="form-help">{{ t('proxy.routes.domainsHelp') }}</div></el-form-item>
        <el-form-item :label="t('proxy.routes.ipList')"><el-input v-model="ipText" type="textarea" :rows="3" :placeholder="t('proxy.routes.ipListPlaceholder')" /></el-form-item>
        <el-form-item :label="t('proxy.routes.ports')"><el-input v-model="editingRoute.ports" :placeholder="t('proxy.routes.portsPlaceholder')" /></el-form-item>
        <el-form-item :label="t('proxy.routes.upstream')" prop="upstream"><ProxyInput v-model="editingRoute.upstream" :owner="editingRoute" /></el-form-item>
        <el-form-item :label="t('proxy.routes.onFailure')">
          <el-select v-model="editingRoute.onFailure">
            <el-option value="reject" :label="t('proxy.routes.failureReject')" />
            <el-option value="direct" :label="t('proxy.routes.failureDirect')" />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('common.remark')"><el-input v-model="editingRoute.remark" /></el-form-item>
        <el-form-item :label="t('common.enable')"><el-switch v-model="editingRoute.enable" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="routeVisible = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" :loading="routeSaving" @click="saveRoute">{{ t('common.save') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="settingsVisible" :title="t('proxy.settings.title')" width="560px" :fullscreen="isMobile">
      <el-form v-if="settingsForm" :model="settingsForm" label-width="180px" :label-position="labelPosition">
        <el-form-item :label="t('proxy.settings.enableModule')"><el-switch v-model="settingsForm.enable" /></el-form-item>
        <el-form-item :label="t('proxy.settings.defaultMaxConnections')"><el-input-number v-model="settingsForm.defaultMaxConnections" :min="1" /></el-form-item>
        <el-form-item :label="t('proxy.settings.defaultMaxConnsPerSource')"><el-input-number v-model="settingsForm.defaultMaxConnsPerSource" :min="0" /></el-form-item>
        <el-form-item :label="t('proxy.settings.perSourceExempt')"><el-select v-model="settingsForm.perSourceExempt" multiple filterable allow-create default-first-option :reserve-keyword="false" class="w-full" /></el-form-item>
        <el-form-item :label="t('proxy.settings.dialTimeout')"><el-input-number v-model="settingsForm.dialTimeout" :min="0" /></el-form-item>
        <el-form-item :label="t('proxy.settings.firstDataTimeout')"><el-input-number v-model="settingsForm.firstDataTimeout" :min="0" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="settingsVisible = false">{{ t('common.cancel') }}</el-button>
        <el-button type="primary" @click="saveSettings">{{ t('common.save') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, type FormInstance, type FormRules } from 'element-plus'
import { CopyPlus, GripVertical, Network, Pencil, Plus, SlidersHorizontal, Split, Trash2, TriangleAlert, View } from 'lucide-vue-next'
import { api, errorText, formatBytes } from '../api'
import CompactToggle from '../components/CompactToggle.vue'
import CopyHint from '../components/CopyHint.vue'
import EntityCard from '../components/EntityCard.vue'
import Field from '../components/Field.vue'
import GroupInput from '../components/GroupInput.vue'
import GroupedList from '../components/GroupedList.vue'
import IPAccessEditor from '../components/IPAccessEditor.vue'
import ListTools from '../components/ListTools.vue'
import LogCard from '../components/LogCard.vue'
import ModuleBanner from '../components/ModuleBanner.vue'
import PageHeader from '../components/PageHeader.vue'
import ProxyInput from '../components/ProxyInput.vue'
import SortCheck from '../components/SortCheck.vue'
import SortMoves from '../components/SortMoves.vue'
import StatusBadge, { type StatusType } from '../components/StatusBadge.vue'
import { knockRuleName, useKnockRules } from '../composables/useKnockRules'
import { useCompactView } from '../composables/useCompactView'
import { useFormLayout } from '../composables/useIsMobile'
import { validateForm } from '../composables/useFormValidate'
import { flatten, type Section } from '../groupSort'
import { useGroupedList } from '../composables/useGroupSort'
import { usePolling } from '../composables/usePolling'
import { createItem, uniqueName, type CopySource } from '../copyDraft'

interface ProxyUser { name: string; password: string }

interface ListenerRule {
  key?: string
  name: string
  enable: boolean
  group?: string
  listenAddress: string
  listenPorts: string
  protocols: string[]
  autoFirewall?: boolean
  maxConnections: number
  maxConnsPerSource: number
  dialTimeout: number
  firstDataTimeout: number
  upstreamProxy: string
  users: ProxyUser[]
  spaPort: boolean
  knockPublicOnly: boolean
  ipMode: string
  ipList: string[]
  ipSets: string[]
  ipDenyList: string[]
  ipDenySets: string[]
  knock: string
  remark: string
}

interface ListenerView extends ListenerRule {
  running?: boolean
  error?: string
  details?: string[]
  firewall?: string
  firewallFailed?: boolean
  anonymous?: boolean
  stats?: { activeConns?: number; totalConns?: number; bytesIn?: number; bytesOut?: number; denied?: number }
}

interface ProxyRoute {
  key?: string
  name: string
  enable: boolean
  domains: string[]
  ipList: string[]
  ports: string
  upstream: string
  onFailure: 'reject' | 'direct'
  remark: string
  stats?: { hits?: number; active?: number; errors?: number }
}

interface Settings {
  enable: boolean
  defaultMaxConnections: number
  defaultMaxConnsPerSource: number
  perSourceExempt: string[] | null
  dialTimeout: number
  firstDataTimeout: number
}

const PROTOCOLS = ['socks5', 'http']
const RULE_BASE = '/api/proxy/rules'
const ROUTE_BASE = '/api/proxy/routes'

const { t } = useI18n()
const { isMobile, labelPosition } = useFormLayout()
const compact = useCompactView('proxy')
useKnockRules()

const rules = ref<ListenerView[]>([])
const routes = ref<ProxyRoute[]>([])
const settings = ref<Settings>()
const settingsForm = ref<Settings>()
const rulesLoading = ref(true)
const routesLoading = ref(true)
const ruleLoadError = ref('')
const routeLoadError = ref('')
const ruleVisible = ref(false)
const routeVisible = ref(false)
const settingsVisible = ref(false)
const ruleSaving = ref(false)
const routeSaving = ref(false)
const enabling = ref(false)
const editingRule = ref<ListenerRule>(emptyRule())
const editingRoute = ref<ProxyRoute>(emptyRoute())
const ruleCopyFrom = ref<CopySource | null>(null)
const ruleFormRef = ref<FormInstance>()
const routeFormRef = ref<FormInstance>()
const domainsText = ref('')
const ipText = ref('')
const polling = usePolling(loadAll, 3000)

const moduleOff = computed(() => settings.value?.enable === false)

const listenerGl = useGroupedList<ListenerView>({
  storageKey: 'proxy.rules.groups',
  items: () => rules.value,
  base: RULE_BASE,
  reload: loadRules,
  matches: (r, q) => [r.name, r.group ?? '', r.remark, listenText(r), ...(r.protocols ?? []), ...(r.users ?? []).map((u) => u.name)].join('\n').toLowerCase().includes(q),
})

const routeGl = useGroupedList<ProxyRoute>({
  storageKey: 'proxy.routes.groups',
  items: () => routes.value,
  reload: loadRoutes,
  batch: false,
  matches: (r, q) => [r.name, r.remark, r.ports, r.upstream, ...(r.domains ?? []), ...(r.ipList ?? [])].join('\n').toLowerCase().includes(q),
  save: async (next: Section<ProxyRoute>[]) => {
    const order = flatten(next).map((r) => r.key ?? '')
    await api.put('/api/proxy/routes-order', { keys: order })
  },
})

const ruleFormRules = computed<FormRules>(() => ({
  name: [{ required: true, whitespace: true, message: t('proxy.listeners.nameRequired'), trigger: 'blur' }],
  protocols: [{ type: 'array', required: true, min: 1, message: t('proxy.listeners.protocolRequired'), trigger: 'change' }],
  listenPorts: [{ required: true, whitespace: true, message: t('proxy.listeners.portsRequired'), trigger: 'blur' }],
}))
const routeFormRules = computed<FormRules>(() => ({
  upstream: [{ required: true, whitespace: true, message: t('proxy.routes.upstreamRequired'), trigger: 'blur' }],
}))

function emptyRule(): ListenerRule {
  return { name: '', enable: true, group: '', listenAddress: '', listenPorts: '', protocols: ['socks5'], autoFirewall: false, maxConnections: 0, maxConnsPerSource: 0, dialTimeout: 0, firstDataTimeout: 0, upstreamProxy: '', users: [], spaPort: false, knockPublicOnly: true, ipMode: '', ipList: [], ipSets: [], ipDenyList: [], ipDenySets: [], knock: '', remark: '' }
}

function emptyRoute(): ProxyRoute {
  return { name: '', enable: true, domains: [], ipList: [], ports: '', upstream: '', onFailure: 'reject', remark: '' }
}

function listenText(r: ListenerRule) {
  const host = r.listenAddress ? (r.listenAddress.includes(':') ? `[${r.listenAddress}]` : r.listenAddress) : '*'
  return `${host}:${r.listenPorts}`
}

function protoLabel(p: string) {
  return p === 'socks5' ? 'SOCKS5' : p.toUpperCase()
}

function ipModeText(mode: string) {
  return mode === 'whitelist' ? t('ipAccessEditor.whitelist') : t('ipAccessEditor.blacklist')
}

function onFailureLabel(v: string) {
  return v === 'direct' ? t('proxy.routes.failureDirect') : t('proxy.routes.failureReject')
}

function ruleStatus(r: ListenerView): { type: StatusType; text: string; title?: string } {
  if (moduleOff.value) return { type: 'off', text: t('proxy.status.moduleOff') }
  if (!r.enable) return { type: 'off', text: t('proxy.status.off') }
  if (r.error) return { type: 'error', text: r.error, title: r.error }
  if (r.running) return { type: 'running', text: t('common.running') }
  return { type: 'warn', text: t('proxy.status.notRunning') }
}

async function loadRules() {
  try {
    rules.value = await api.get<ListenerView[]>(RULE_BASE)
    ruleLoadError.value = ''
  } catch (e) {
    ruleLoadError.value = errorText(e)
  } finally {
    rulesLoading.value = false
  }
}

async function loadRoutes() {
  try {
    routes.value = await api.get<ProxyRoute[]>(ROUTE_BASE)
    routeLoadError.value = ''
  } catch (e) {
    routeLoadError.value = errorText(e)
  } finally {
    routesLoading.value = false
  }
}

async function loadSettings() {
  settings.value = await api.get<Settings>('/api/proxy/settings')
}

async function loadAll() {
  await Promise.all([loadRules(), loadRoutes()])
}

function normalizeRule(r: ListenerRule) {
  r.ipMode = r.ipMode ?? ''
  r.ipList = r.ipList ?? []
  r.ipSets = r.ipSets ?? []
  r.ipDenyList = r.ipDenyList ?? []
  r.ipDenySets = r.ipDenySets ?? []
  r.knock = r.knock ?? ''
  r.users = (r.users ?? []).map((u) => ({ ...u, password: u.password ?? '' }))
  r.knockPublicOnly = r.knockPublicOnly !== false
}

function openRuleEditor(row?: ListenerView, copy = false) {
  ruleCopyFrom.value = null
  if (row) {
    const { running: _running, error: _error, details: _details, stats: _stats, firewall: _firewall, firewallFailed: _firewallFailed, anonymous: _anonymous, ...rule } = row
    editingRule.value = JSON.parse(JSON.stringify(rule))
    if (copy) {
      ruleCopyFrom.value = { key: row.key ?? '', name: row.name }
      editingRule.value.key = ''
      editingRule.value.name = uniqueName(row.name, rules.value.map((r) => r.name))
    }
  } else {
    editingRule.value = emptyRule()
  }
  normalizeRule(editingRule.value)
  ruleVisible.value = true
}

async function saveRule() {
  if (!(await validateForm(ruleFormRef.value))) return
  ruleSaving.value = true
  try {
    const { key, ...body } = editingRule.value
    if (key) await api.put(`${RULE_BASE}/${key}`, body)
    else await createItem(RULE_BASE, body, ruleCopyFrom.value)
    ruleVisible.value = false
    ElMessage.success(t('common.saved'))
    await loadRules()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    ruleSaving.value = false
  }
}

async function toggleRule(row: ListenerView, enable: boolean) {
  try {
    await api.put(`${RULE_BASE}/${row.key}/enable`, { enable })
    await loadRules()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function removeRule(row: ListenerView) {
  try {
    await api.del(`${RULE_BASE}/${row.key}`)
    await loadRules()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

function openRouteEditor(row?: ProxyRoute) {
  editingRoute.value = row ? JSON.parse(JSON.stringify(row)) : emptyRoute()
  domainsText.value = (editingRoute.value.domains ?? []).join('\n')
  ipText.value = (editingRoute.value.ipList ?? []).join('\n')
  editingRoute.value.onFailure = editingRoute.value.onFailure === 'direct' ? 'direct' : 'reject'
  routeVisible.value = true
}

async function saveRoute() {
  editingRoute.value.domains = domainsText.value.split(/[\n,]/).map((s) => s.trim()).filter(Boolean)
  editingRoute.value.ipList = ipText.value.split(/[\n,]/).map((s) => s.trim()).filter(Boolean)
  if (!(await validateForm(routeFormRef.value))) return
  routeSaving.value = true
  try {
    const { key, stats: _stats, ...body } = editingRoute.value
    if (key) await api.put(`${ROUTE_BASE}/${key}`, body)
    else await api.post(ROUTE_BASE, body)
    routeVisible.value = false
    ElMessage.success(t('common.saved'))
    await loadRoutes()
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    routeSaving.value = false
  }
}

async function toggleRoute(row: ProxyRoute, enable: boolean) {
  try {
    await api.put(`${ROUTE_BASE}/${row.key}/enable`, { enable })
    await loadRoutes()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function removeRoute(row: ProxyRoute) {
  try {
    await api.del(`${ROUTE_BASE}/${row.key}`)
    await loadRoutes()
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function openSettings() {
  await loadSettings()
  settingsForm.value = JSON.parse(JSON.stringify(settings.value))
  if (settingsForm.value) settingsForm.value.perSourceExempt ??= []
  settingsVisible.value = true
}

async function saveSettings() {
  try {
    await api.put('/api/proxy/settings', settingsForm.value)
    settingsVisible.value = false
    ElMessage.success(t('proxy.settings.saved'))
    await Promise.all([loadSettings(), loadAll()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  }
}

async function enableModule() {
  if (!settings.value) return
  enabling.value = true
  try {
    await api.put('/api/proxy/settings', { ...settings.value, enable: true })
    ElMessage.success(t('proxy.settings.enabled'))
    await Promise.all([loadSettings(), loadAll()])
  } catch (e) {
    ElMessage.error((e as Error).message)
  } finally {
    enabling.value = false
  }
}

onMounted(() => {
  void loadAll()
  void loadSettings()
  polling.start()
})
</script>

<style scoped>
.proxy-section {
  margin-bottom: 16px;
}
.proxy-section :deep(.g-card-head) {
  gap: 8px;
  flex-wrap: wrap;
}
.proxy-section :deep(.g-card-head .g-card-title) {
  margin-right: auto;
}
.user-table {
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 100%;
}
.user-row {
  display: flex;
  gap: 8px;
  align-items: center;
}
.user-row .el-button + .el-button {
  margin-left: 0;
}
.tag {
  display: inline-block;
  margin: 0 6px 4px 0;
  padding: 0 6px;
  border-radius: 4px;
  background: var(--el-fill-color-light);
  font-size: 12px;
}
.help {
  margin-left: 8px;
  color: var(--el-text-color-secondary);
  font-size: 12px;
}
.grip {
  color: var(--el-text-color-secondary);
}
.detail {
  color: var(--el-color-warning);
}
.w-full {
  width: 100%;
}
@media (max-width: 767.98px) {
  .user-row {
    flex-wrap: wrap;
  }
}
</style>
