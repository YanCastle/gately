<template>
  <div v-loading="loading">
    <PageHeader :title="t('firewall.title')" :desc="t('firewall.desc')" :icon="Flame">
      <el-button :icon="Settings2" @click="openSettings">{{ t('firewall.settings.button') }}</el-button>
      <el-button :icon="RefreshCw" :loading="loading" @click="forceRefresh">{{ t('common.refresh') }}</el-button>
      <el-button :icon="FolderInput" :loading="persisting" @click="persist">{{ t('firewall.status.persist') }}</el-button>
    </PageHeader>

    <div v-if="status" class="g-card status-card">
      <div class="g-card-head">
        <div class="g-card-title"><Flame :size="16" />{{ t('firewall.status.title') }}</div>
        <div class="head-actions">
          <el-tag size="small" effect="dark" :type="backendTag">{{ backendText }}</el-tag>
          <el-tag v-if="status.version" size="small" effect="plain" class="mono">{{ status.version }}</el-tag>
          <el-tag size="small" effect="plain" :type="status.writable ? 'success' : 'danger'">{{ status.writable ? t('firewall.status.writable') : t('firewall.status.readonly') }}</el-tag>
        </div>
      </div>
      <div class="g-card-body">
        <el-alert v-if="reasonProblem" :type="reasonProblem.type" :title="reasonProblem.title" :closable="false" show-icon class="status-alert">
          <div>{{ reasonProblem.hint }}</div>
          <div v-if="status.error" class="mono err-detail">{{ status.error }}</div>
        </el-alert>
        <div class="status-rows">
          <div class="status-row"><span class="status-label">{{ t('firewall.status.detected') }}</span>
            <template v-if="status.backends.length">
              <el-tag v-for="(b, i) in status.backends" :key="i" size="small" effect="plain" :type="b.available ? 'success' : 'info'" :title="b.error || ''">
                {{ b.kind }}<span v-if="b.version"> · {{ b.version }}</span><span v-if="!b.available"> · {{ t('firewall.status.unavailable') }}</span>
              </el-tag>
            </template>
            <span v-else class="muted">-</span>
          </div>
          <div class="status-row"><span class="status-label">{{ t('firewall.status.stats') }}</span>
            <span class="muted">{{ t('firewall.status.counts', { tables: status.tables, chains: status.chains, rules: status.rules, sets: status.sets }) }}</span>
          </div>
          <div v-if="status.persistHint" class="status-row"><span class="status-label">{{ t('firewall.status.persistHint') }}</span><span class="muted">{{ status.persistHint }}</span></div>
          <div class="status-row"><span class="status-label">{{ t('firewall.status.checkedAt') }}</span><span class="muted">{{ formatTime(status.checkedAt) }}</span></div>
        </div>
      </div>
    </div>

    <el-tabs v-model="activeTab" class="firewall-tabs">
      <el-tab-pane :label="t('firewall.tabs.rules')" name="rules">
        <div ref="ruleBar" class="toolbar g-sticky-bar">
          <el-select v-model="chainFilter" clearable filterable class="filter-select" :placeholder="t('firewall.rules.chainFilter')"><el-option v-for="c in chainOptions" :key="c.value" :label="c.label" :value="c.value" /></el-select>
          <el-select v-model="actionFilter" clearable class="filter-select" :placeholder="t('firewall.rules.actionFilter')"><el-option v-for="a in actionOptions" :key="a" :label="actionLabel(a)" :value="a" /></el-select>
          <el-input v-model="keyword" clearable :prefix-icon="Search" class="search" :placeholder="t('firewall.rules.search')" />
          <el-button type="primary" :icon="Plus" :disabled="!canWrite" @click="openRule()">{{ t('firewall.rules.add') }}</el-button>
        </div>
        <div v-if="!filteredRules.length" class="empty-hint">{{ t('firewall.rules.empty') }}</div>
        <template v-else>
          <div v-for="group in groupedRules" :key="group.key" class="fw-group">
            <div class="fw-group-head">
              <el-button text class="group-toggle" @click="toggleGroup(group.key)">
                <ChevronRight v-if="collapsedGroups.has(group.key)" :size="16" /><ChevronDown v-else :size="16" />
                {{ group.family }} / {{ group.table }} / {{ group.chain }}
              </el-button>
              <span class="muted">{{ t('firewall.rules.count', { count: group.rules.length }) }}</span>
            </div>
            <div v-if="!collapsedGroups.has(group.key)" class="fw-group-body">
              <el-table :data="group.rules" size="small" row-key="id">
                <el-table-column :label="t('firewall.rules.pos')" width="72" align="center"><template #default="{ row }">{{ row.pos }}</template></el-table-column>
                <el-table-column :label="t('firewall.rules.action')" width="110"><template #default="{ row }"><el-tag size="small" :type="actionTag(row.spec.action)" effect="plain">{{ actionLabel(row.spec.action) }}</el-tag></template></el-table-column>
                <el-table-column :label="t('firewall.rules.match')" min-width="320"><template #default="{ row }"><span class="match-text">{{ ruleMatch(row.spec) }}</span></template></el-table-column>
                <el-table-column :label="t('firewall.rules.comment')" min-width="160" show-overflow-tooltip><template #default="{ row }">{{ row.spec.comment || '-' }}</template></el-table-column>
                <el-table-column :label="t('firewall.rules.hits')" min-width="170"><template #default="{ row }"><span class="mono">{{ formatCount(row.packets) }} / {{ formatBytes(row.bytes ?? 0) }}</span></template></el-table-column>
                <el-table-column :label="t('firewall.rules.source')" width="110"><template #default="{ row }"><el-tag v-if="row.managed" size="small" type="success" effect="plain">{{ t('firewall.rules.managed') }}</el-tag><span v-else class="muted">-</span></template></el-table-column>
                <el-table-column :label="t('common.actions')" width="230" align="center" fixed="right">
                  <template #default="{ row }">
                    <template v-if="row.editable">
                      <el-button text size="small" type="primary" :icon="Pencil" @click="openRule(row)">{{ t('common.edit') }}</el-button>
                      <el-button text size="small" :icon="ArrowUp" :title="t('firewall.rules.moveUp')" @click="moveRule(row, -1)" />
                      <el-button text size="small" :icon="ArrowDown" :title="t('firewall.rules.moveDown')" @click="moveRule(row, 1)" />
                      <el-popconfirm :title="t('firewall.rules.deleteConfirm')" width="260" @confirm="deleteRule(row)"><template #reference><el-button text size="small" type="danger" :icon="Trash2">{{ t('common.delete') }}</el-button></template></el-popconfirm>
                    </template>
                    <el-tooltip v-else :content="editableReason(row.editableReason)" placement="top"><span class="lock"><Lock :size="15" />{{ t('firewall.rules.locked') }}</span></el-tooltip>
                  </template>
                </el-table-column>
              </el-table>
            </div>
          </div>
          <ListPager :pager="rulePager" :anchor="ruleBar" />
        </template>
      </el-tab-pane>

      <el-tab-pane :label="t('firewall.tabs.sets')" name="sets">
        <div class="toolbar g-sticky-bar"><el-input v-model="setKeyword" clearable :prefix-icon="Search" class="search" :placeholder="t('firewall.sets.search')" /><el-button type="primary" :icon="Plus" :disabled="!canWrite" @click="openSet()">{{ t('firewall.sets.add') }}</el-button></div>
        <el-table :data="setPager.rows.value" size="small" row-key="id" :empty-text="t('firewall.sets.empty')">
          <el-table-column type="expand">
            <template #default="{ row }">
              <div class="member-panel">
                <div class="member-toolbar">
                  <el-input v-model="memberInputs[row.id]" class="member-input" :placeholder="t('firewall.sets.membersPlaceholder')" />
                  <el-button size="small" type="primary" :icon="Plus" :disabled="!canWrite || !row.editable" :loading="memberSaving === row.id" @click="addMembers(row)">{{ t('firewall.sets.memberAdd') }}</el-button>
                  <el-popconfirm :title="t('firewall.sets.memberFlushConfirm')" @confirm="flushMembers(row)"><template #reference><el-button size="small" type="danger" :icon="Delete" :disabled="!canWrite || !row.editable">{{ t('firewall.sets.memberFlush') }}</el-button></template></el-popconfirm>
                </div>
                <div class="member-help">{{ t('firewall.sets.membersHelp') }}</div>
                <el-table :data="getMemberPager(row).rows.value" size="small">
                  <el-table-column :label="t('firewall.sets.memberValue')" prop="value" min-width="180" />
                  <el-table-column :label="t('firewall.sets.memberTimeout')" min-width="110"><template #default="{ row: m }">{{ m.timeout ?? '-' }}</template></el-table-column>
                  <el-table-column :label="t('firewall.sets.memberExpires')" min-width="150"><template #default="{ row: m }">{{ m.expires ? formatTime(m.expires) : '-' }}</template></el-table-column>
                  <el-table-column :label="t('firewall.sets.memberHits')" min-width="160"><template #default="{ row: m }"><span class="mono">{{ formatCount(m.packets) }} / {{ formatBytes(m.bytes ?? 0) }}</span></template></el-table-column>
                  <el-table-column :label="t('common.actions')" width="90" align="center"><template #default="{ row: m }"><el-button text size="small" type="danger" :icon="Trash2" :disabled="!canWrite || !row.editable" @click="deleteMember(row, m.value)">{{ t('common.delete') }}</el-button></template></el-table-column>
                </el-table>
                <ListPager :pager="getMemberPager(row)" compact />
              </div>
            </template>
          </el-table-column>
          <el-table-column :label="t('firewall.sets.name')" prop="name" min-width="180" />
          <el-table-column :label="t('firewall.sets.type')" prop="type" min-width="150" />
          <el-table-column :label="t('firewall.sets.family')" prop="family" width="100" />
          <el-table-column :label="t('firewall.sets.table')" prop="table" width="120" />
          <el-table-column :label="t('firewall.sets.count')" width="100" align="center"><template #default="{ row }">{{ row.count }}</template></el-table-column>
          <el-table-column :label="t('firewall.sets.timeout')" width="110"><template #default="{ row }">{{ row.timeout ?? '-' }}</template></el-table-column>
          <el-table-column :label="t('firewall.sets.refs')" width="100" align="center"><template #default="{ row }">{{ row.refs?.length ?? 0 }}</template></el-table-column>
          <el-table-column :label="t('common.actions')" width="180" align="center" fixed="right">
            <template #default="{ row }">
              <template v-if="row.editable">
                <el-button text size="small" type="primary" :icon="Pencil" @click="openSet(row)">{{ t('common.edit') }}</el-button>
                <el-popconfirm :title="t('firewall.sets.deleteConfirm')" width="260" @confirm="deleteSet(row)"><template #reference><el-button text size="small" type="danger" :icon="Trash2">{{ t('common.delete') }}</el-button></template></el-popconfirm>
              </template>
              <el-tooltip v-else :content="editableReason(row.editableReason)"><span class="lock"><Lock :size="15" />{{ t('firewall.sets.locked') }}</span></el-tooltip>
            </template>
          </el-table-column>
        </el-table>
        <ListPager :pager="setPager" />
      </el-tab-pane>

      <el-tab-pane :label="t('firewall.tabs.raw')" name="raw">
        <div class="toolbar"><span class="help">{{ t('firewall.raw.help') }}</span><el-button :icon="Copy" @click="copyRaw">{{ t('firewall.raw.copy') }}</el-button></div>
        <div v-if="warnings.length" class="warnings"><div v-for="(w, i) in warnings" :key="i" class="warning">{{ w }}</div></div>
        <pre ref="rawRef" class="raw-view">{{ rawText || t('firewall.raw.empty') }}</pre>
      </el-tab-pane>
    </el-tabs>

    <el-dialog v-model="ruleDialog" :title="ruleForm.id ? t('firewall.ruleDialog.edit') : t('firewall.ruleDialog.add')" width="760px" :fullscreen="isMobile">
      <el-form :model="ruleForm" label-width="140px" :label-position="labelPosition">
        <el-form-item :label="t('firewall.fields.family')"><el-select v-model="ruleForm.family"><el-option v-for="f in families" :key="f" :label="f" :value="f" /></el-select></el-form-item>
        <el-form-item :label="t('firewall.fields.table')"><el-input v-model="ruleForm.table" /></el-form-item>
        <el-form-item :label="t('firewall.fields.chain')"><el-input v-model="ruleForm.chain" /></el-form-item>
        <el-form-item :label="t('firewall.fields.action')"><el-select v-model="ruleForm.action"><el-option v-for="a in actionOptions" :key="a" :label="actionLabel(a)" :value="a" /></el-select></el-form-item>
        <el-form-item v-if="isJumpAction" :label="t('firewall.fields.target')"><el-input v-model="ruleForm.target" /></el-form-item>
        <template v-if="isNatAction"><el-form-item :label="t('firewall.fields.toAddr')"><el-input v-model="ruleForm.toAddr" /></el-form-item><el-form-item :label="t('firewall.fields.toPort')"><el-input v-model="ruleForm.toPort" /></el-form-item></template>
        <el-form-item :label="t('firewall.fields.proto')"><el-input v-model="ruleForm.proto" :placeholder="t('firewall.fields.protoPlaceholder')" /></el-form-item>
        <el-form-item :label="t('firewall.fields.src')"><el-input v-model="ruleForm.src" class="mono" :placeholder="t('firewall.fields.addrPlaceholder')" /></el-form-item>
        <el-form-item :label="t('firewall.fields.dst')"><el-input v-model="ruleForm.dst" class="mono" :placeholder="t('firewall.fields.addrPlaceholder')" /></el-form-item>
        <el-form-item :label="t('firewall.fields.srcPort')"><el-input v-model="ruleForm.srcPort" :placeholder="t('firewall.fields.portPlaceholder')" /></el-form-item>
        <el-form-item :label="t('firewall.fields.dstPort')"><el-input v-model="ruleForm.dstPort" :placeholder="t('firewall.fields.portPlaceholder')" /></el-form-item>
        <el-form-item :label="t('firewall.fields.inIface')"><el-input v-model="ruleForm.inIface" /></el-form-item>
        <el-form-item :label="t('firewall.fields.outIface')"><el-input v-model="ruleForm.outIface" /></el-form-item>
        <el-form-item :label="t('firewall.fields.ctState')"><el-select v-model="ruleForm.ctState" multiple filterable allow-create default-first-option><el-option v-for="s in ctStates" :key="s" :label="s" :value="s" /></el-select></el-form-item>
        <el-form-item :label="t('firewall.fields.srcSet')"><el-select v-model="ruleForm.srcSet" clearable filterable><el-option v-for="s in sets" :key="s.id" :label="setLabel(s)" :value="s.name" /></el-select></el-form-item>
        <el-form-item :label="t('firewall.fields.dstSet')"><el-select v-model="ruleForm.dstSet" clearable filterable><el-option v-for="s in sets" :key="s.id" :label="setLabel(s)" :value="s.name" /></el-select></el-form-item>
        <el-form-item :label="t('firewall.fields.comment')"><el-input v-model="ruleForm.comment" /></el-form-item>
        <el-form-item v-if="!ruleForm.id" :label="t('firewall.fields.insertPos')"><el-input-number v-model="ruleForm.insertPos" :min="1" :controls="false" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="ruleDialog = false">{{ t('common.cancel') }}</el-button><el-button type="primary" :loading="saving" @click="saveRule">{{ t('common.save') }}</el-button></template>
    </el-dialog>

    <el-dialog v-model="setDialog" :title="setForm.id ? t('firewall.setDialog.edit') : t('firewall.setDialog.add')" width="680px" :fullscreen="isMobile">
      <el-form :model="setForm" label-width="140px" :label-position="labelPosition">
        <el-form-item :label="t('firewall.fields.name')"><el-input v-model="setForm.name" /></el-form-item>
        <el-form-item :label="t('firewall.fields.family')"><el-select v-model="setForm.family"><el-option v-for="f in families" :key="f" :label="f" :value="f" /></el-select></el-form-item>
        <el-form-item :label="t('firewall.sets.type')"><el-select v-model="setForm.type" filterable allow-create default-first-option><el-option v-for="ty in setTypes" :key="ty" :label="ty" :value="ty" /></el-select></el-form-item>
        <el-form-item :label="t('firewall.fields.table')"><el-input v-model="setForm.table" /></el-form-item>
        <el-form-item :label="t('firewall.sets.timeout')"><el-input-number v-model="setForm.timeout" :min="0" :controls="false" /></el-form-item>
        <el-form-item :label="t('firewall.sets.maxElem')"><el-input-number v-model="setForm.maxElem" :min="0" :controls="false" /></el-form-item>
        <el-form-item :label="t('firewall.fields.comment')"><el-input v-model="setForm.comment" /></el-form-item>
        <el-form-item :label="t('firewall.sets.members')"><el-input v-model="setForm.membersText" type="textarea" :rows="4" :placeholder="t('firewall.sets.membersPlaceholder')" /></el-form-item>
      </el-form>
      <template #footer><el-button @click="setDialog = false">{{ t('common.cancel') }}</el-button><el-button type="primary" :loading="saving" @click="saveSet">{{ t('common.save') }}</el-button></template>
    </el-dialog>

    <el-dialog v-model="settingsDialog" :title="t('firewall.settings.title')" width="520px" :fullscreen="isMobile">
      <el-form :model="settingsForm" label-width="150px" :label-position="labelPosition">
        <el-form-item :label="t('firewall.settings.readOnly')"><el-switch v-model="settingsForm.readOnly" /></el-form-item>
        <el-form-item :label="t('firewall.settings.autoPersist')"><el-switch v-model="settingsForm.autoPersist" /></el-form-item>
        <el-form-item :label="t('firewall.settings.refreshSeconds')"><el-select v-model="settingsForm.refreshSeconds"><el-option v-for="v in refreshOptions" :key="v" :label="v === 0 ? t('firewall.settings.refreshOff') : t('firewall.settings.refreshEvery', { n: v })" :value="v" /></el-select></el-form-item>
      </el-form>
      <template #footer><el-button @click="settingsDialog = false">{{ t('common.cancel') }}</el-button><el-button type="primary" :loading="saving" @click="saveSettings">{{ t('common.save') }}</el-button></template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { ArrowDown, ArrowUp, ChevronDown, ChevronRight, Copy, Delete, Flame, FolderInput, Lock, Pencil, Plus, RefreshCw, Search, Settings2, Trash2 } from 'lucide-vue-next'
import { api, errorText, formatBytes } from '../api'
import { copyText } from '../composables/useClipboard'
import { useFormLayout } from '../composables/useIsMobile'
import { usePager, type Pager } from '../composables/usePager'
import PageHeader from '../components/PageHeader.vue'
import ListPager from '../components/ListPager.vue'

interface FWBackend { kind: string; version?: string; available: boolean; writable: boolean; error?: string }
interface FWStatus { backend: string; version?: string; available: boolean; writable: boolean; readOnly: boolean; autoPersist: boolean; refreshSeconds: number; demo: boolean; reason?: 'os'|'missing'|'permission'|'demo'|'readonly'|'error'; error?: string; backends: FWBackend[]; tables: number; chains: number; rules: number; sets: number; persistHint?: string; checkedAt: string }
interface FirewallSettings { readOnly: boolean; autoPersist: boolean; refreshSeconds: number }
interface RuleSpec { family: string; table: string; chain: string; action: string; target?: string; proto?: string; src?: string; dst?: string; srcSet?: string; dstSet?: string; srcPort?: string; dstPort?: string; inIface?: string; outIface?: string; ctState?: string[]; comment?: string; logPrefix?: string; logLevel?: string; toAddr?: string; toPort?: string; extra?: string; insertPos?: number }
interface Rule { id: string; backend?: string; family: string; table: string; chain: string; handle?: string; pos: number; spec: RuleSpec; raw: string; packets?: number; bytes?: number; managed?: boolean; editable: boolean; editableReason?: string; signature?: string }
interface SetMember { value: string; timeout?: number; expires?: string; packets?: number; bytes?: number }
interface FWSet { id: string; backend?: string; family: string; table: string; name: string; type: string; flags?: string[]; timeout?: number; maxElem?: number; comment?: string; count: number; refs?: unknown[]; members?: SetMember[]; editable: boolean; editableReason?: string }
interface FWTable { family: string; name: string; comment?: string; chains: number; sets: number; rules: number }
interface FWChain { family: string; table: string; name: string; type?: string; hook?: string; prio?: number; policy?: string; packets?: number; bytes?: number; rules: number; comment?: string; builtin: boolean }
interface Snapshot { backend: string; version?: string; tables: FWTable[]; chains: FWChain[]; rules: Rule[]; sets: FWSet[]; readAt: string; warnings?: string[] }
interface RuleForm extends RuleSpec { id?: string }
interface SetForm { id?: string; name: string; family: string; table: string; type: string; timeout?: number; maxElem?: number; comment?: string; membersText: string }

const { t } = useI18n()
const { isMobile, labelPosition } = useFormLayout()
const loading = ref(false)
const saving = ref(false)
const persisting = ref(false)
const memberSaving = ref('')
const activeTab = ref('rules')
const status = ref<FWStatus>()
const snapshot = shallowRef<Snapshot>({ backend: '', tables: [], chains: [], rules: [], sets: [], readAt: '' })
const collapsedGroups = reactive(new Set<string>())
const ruleBar = ref<HTMLElement | null>(null)
const rawRef = ref<HTMLElement | null>(null)
const chainFilter = ref('')
const actionFilter = ref('')
const keyword = ref('')
const setKeyword = ref('')
const memberInputs = reactive<Record<string, string>>({})
const memberPagerCache = new Map<string, Pager<SetMember>>()
const ruleDialog = ref(false)
const setDialog = ref(false)
const settingsDialog = ref(false)
const settingsForm = reactive<FirewallSettings>({ readOnly: false, autoPersist: false, refreshSeconds: 0 })
const families = ['ip', 'ip6', 'inet', 'arp', 'bridge', 'netdev']
const actionOptions = ['accept', 'drop', 'reject', 'jump', 'goto', 'return', 'log', 'dnat', 'snat', 'masquerade', 'redirect', 'queue', 'mark']
const setTypes = ['ipv4_addr', 'ipv6_addr', 'inet_service', 'ipv4_addr,ipv6_addr', 'ether_addr', 'ifname', 'mark']
const ctStates = ['new', 'established', 'related', 'invalid', 'untracked']
const refreshOptions = [0, 5, 10, 30, 60]
const rulesPerPage = 50
const setsPerPage = 20
const membersPerPage = 20
let refreshTimer: number | undefined

function emptyRule(): RuleForm { return { family: 'ip', table: 'filter', chain: 'INPUT', action: 'accept', ctState: [], insertPos: 1 } }
function emptySet(): SetForm { return { name: '', family: 'ip', table: 'filter', type: 'ipv4_addr', membersText: '' } }
const ruleForm = reactive<RuleForm>(emptyRule())
const setForm = reactive<SetForm>(emptySet())

const canWrite = computed(() => status.value?.writable === true && !status.value?.readOnly && !status.value?.demo)
const sets = computed(() => snapshot.value.sets)
const warnings = computed(() => snapshot.value.warnings ?? [])
const backendText = computed(() => status.value ? backendLabel(status.value.backend) : '-')
const backendTag = computed((): ''|'success'|'danger'|'warning'|'info' => status.value?.writable ? 'success' : status.value?.available ? 'warning' : 'danger')
const reasonProblem = computed(() => {
  const s = status.value
  if (!s || s.writable) return null
  if (s.reason === 'readonly') return { type: 'warning' as const, title: t('firewall.reason.readonly.title'), hint: t('firewall.reason.readonly.hint') }
  if (s.reason === 'permission') return { type: 'warning' as const, title: t('firewall.reason.permission.title'), hint: t('firewall.reason.permission.hint') }
  if (s.reason === 'demo') return { type: 'info' as const, title: t('firewall.reason.demo.title'), hint: t('firewall.reason.demo.hint') }
  if (s.reason === 'os') return { type: 'info' as const, title: t('firewall.reason.os.title'), hint: t('firewall.reason.os.hint') }
  if (s.reason === 'missing') return { type: 'warning' as const, title: t('firewall.reason.missing.title'), hint: t('firewall.reason.missing.hint') }
  return { type: 'error' as const, title: t('firewall.reason.error.title'), hint: t('firewall.reason.error.hint') }
})
const chainOptions = computed(() => {
  const m = new Map<string, string>()
  for (const c of snapshot.value.chains) { const value = `${c.family}:${c.table}:${c.name}`; m.set(value, `${c.family}/${c.table}/${c.name}`) }
  return Array.from(m, ([value, label]) => ({ value, label }))
})
const filteredRules = computed(() => {
  const q = keyword.value.trim().toLowerCase()
  const chain = chainFilter.value
  const action = actionFilter.value
  return snapshot.value.rules.filter(r => {
    if (chain && `${r.family}:${r.table}:${r.chain}` !== chain) return false
    if (action && r.spec.action !== action) return false
    if (!q) return true
    return `${r.family} ${r.table} ${r.chain} ${r.spec.action} ${r.spec.comment ?? ''} ${r.spec.src ?? ''} ${r.spec.dst ?? ''} ${r.spec.proto ?? ''} ${r.raw}`.toLowerCase().includes(q)
  })
})
const rulePager = usePager(() => filteredRules.value, { storageKey: 'firewall.rules', defaultSize: rulesPerPage, sizes: [rulesPerPage, 100, 200], resetOn: [chainFilter, actionFilter, keyword] })
const groupedRules = computed(() => {
  const groups = new Map<string, { key: string; family: string; table: string; chain: string; rules: Rule[] }>()
  for (const r of rulePager.rows.value) {
    const key = `${r.family}:${r.table}:${r.chain}`
    let g = groups.get(key)
    if (!g) { g = { key, family: r.family, table: r.table, chain: r.chain, rules: [] }; groups.set(key, g) }
    g.rules.push(r)
  }
  return Array.from(groups.values())
})
const filteredSets = computed(() => {
  const q = setKeyword.value.trim().toLowerCase()
  if (!q) return snapshot.value.sets
  return snapshot.value.sets.filter(s => `${s.name} ${s.type} ${s.family} ${s.table} ${s.comment ?? ''}`.toLowerCase().includes(q))
})
const setPager = usePager(() => filteredSets.value, { storageKey: 'firewall.sets', defaultSize: setsPerPage, sizes: [20, 50, 100], resetOn: setKeyword })
const isJumpAction = computed(() => ruleForm.action === 'jump' || ruleForm.action === 'goto')
const isNatAction = computed(() => ['dnat', 'snat', 'redirect'].includes(ruleForm.action))
const rawText = computed(() => rawSnapshot(snapshot.value))
watch(() => ruleForm.action, (action) => {
  if (action !== 'jump' && action !== 'goto') ruleForm.target = ''
  if (!['dnat', 'snat', 'redirect'].includes(action)) { ruleForm.toAddr = ''; ruleForm.toPort = '' }
})
watch(() => [status.value?.refreshSeconds ?? 0, status.value?.checkedAt], () => scheduleRefresh())

function backendLabel(kind: string): string { return ['nftables', 'fw4', 'iptables'].includes(kind) ? kind : t('firewall.status.none') }
function actionLabel(action: string): string { return t(`firewall.action.${action}`, action) }
function actionTag(action: string): ''|'success'|'danger'|'primary'|'warning'|'info' {
  if (action === 'accept') return 'success'
  if (action === 'drop' || action === 'reject') return 'danger'
  if (['jump', 'goto', 'return'].includes(action)) return 'primary'
  if (['dnat', 'snat', 'masquerade', 'redirect'].includes(action)) return 'warning'
  return 'info'
}
function formatTime(s?: string): string { return s ? new Date(s).toLocaleString() : '-' }
function formatCount(n?: number): string { return n === undefined ? '-' : n.toLocaleString() }
function setLabel(s: FWSet): string { return `${s.family}/${s.table}/${s.name}` }
function editableReason(reason?: string): string {
  if (!reason) return t('firewall.rules.readOnly')
  const known = ['readonly', 'permission', 'demo', 'os', 'missing', 'error']
  return known.includes(reason) ? t(`firewall.reason.${reason}`, reason) : reason
}
function splitValues(v?: string): string[] { return (v ?? '').split(/[\s,]+/).map(x => x.trim()).filter(Boolean) }
function validAddr(v: string): boolean {
  if (/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(v)) return v.split('.').slice(0, 4).every(p => Number(p.split('/')[0]) >= 0 && Number(p.split('/')[0]) <= 255)
  if (/^[0-9a-fA-F:]+(\/\d{1,3})?$/.test(v) && v.includes(':')) return true
  return false
}
function validPort(v: string): boolean {
  const parts = v.split('-')
  return parts.every(p => /^\d+$/.test(p) && Number(p) >= 0 && Number(p) <= 65535) && (parts.length === 1 || Number(parts[0]) <= Number(parts[1]))
}
function ruleMatch(spec: RuleSpec): string {
  const parts: string[] = []
  if (spec.src) parts.push(`${t('firewall.fields.src')}=${spec.src}`)
  if (spec.dst) parts.push(`${t('firewall.fields.dst')}=${spec.dst}`)
  if (spec.srcSet) parts.push(`${t('firewall.fields.srcSet')}=${spec.srcSet}`)
  if (spec.dstSet) parts.push(`${t('firewall.fields.dstSet')}=${spec.dstSet}`)
  if (spec.proto) parts.push(`${t('firewall.fields.proto')}=${spec.proto}`)
  if (spec.srcPort) parts.push(`${t('firewall.fields.srcPort')}=${spec.srcPort}`)
  if (spec.dstPort) parts.push(`${t('firewall.fields.dstPort')}=${spec.dstPort}`)
  if (spec.inIface) parts.push(`${t('firewall.fields.inIface')}=${spec.inIface}`)
  if (spec.outIface) parts.push(`${t('firewall.fields.outIface')}=${spec.outIface}`)
  if (spec.ctState?.length) parts.push(`${t('firewall.fields.ctState')}=${spec.ctState.join(',')}`)
  return parts.length ? parts.join(' · ') : '-'
}
function rawSnapshot(s: Snapshot): string {
  const lines: string[] = []
  for (const tbl of s.tables) {
    lines.push(`table ${tbl.family} ${tbl.name} {`)
    for (const ch of s.chains.filter(c => c.family === tbl.family && c.table === tbl.name)) {
      lines.push(`  chain ${ch.name} {`)
      for (const r of s.rules.filter(r => r.family === ch.family && r.table === ch.table && r.chain === ch.name)) lines.push(`    ${r.raw}`)
      lines.push('  }')
    }
    lines.push('}')
  }
  return lines.join('\n')
}
function toggleGroup(key: string) { if (collapsedGroups.has(key)) collapsedGroups.delete(key); else collapsedGroups.add(key) }
function getMemberPager(row: FWSet): Pager<SetMember> {
  let p = memberPagerCache.get(row.id)
  if (!p) { p = usePager(() => row.members ?? [], { defaultSize: membersPerPage, sizes: [20, 50, 100] }); memberPagerCache.set(row.id, p) }
  return p
}
function parseMembers(text: string): { value: string; timeout?: number }[] {
  return splitValues(text).map(v => {
    const at = v.lastIndexOf(':')
    if (at > 0 && v.slice(at + 1).match(/^\d+$/)) return { value: v.slice(0, at), timeout: Number(v.slice(at + 1)) }
    return { value: v }
  })
}
function ruleSpecFromForm(): RuleSpec {
  const spec: RuleSpec = {
    family: ruleForm.family, table: ruleForm.table, chain: ruleForm.chain, action: ruleForm.action,
    proto: ruleForm.proto || undefined, src: ruleForm.src || undefined, dst: ruleForm.dst || undefined,
    srcSet: ruleForm.srcSet || undefined, dstSet: ruleForm.dstSet || undefined,
    srcPort: ruleForm.srcPort || undefined, dstPort: ruleForm.dstPort || undefined,
    inIface: ruleForm.inIface || undefined, outIface: ruleForm.outIface || undefined,
    ctState: ruleForm.ctState?.length ? [...ruleForm.ctState] : undefined, comment: ruleForm.comment || undefined,
  }
  if (isJumpAction.value) spec.target = ruleForm.target
  if (isNatAction.value) { spec.toAddr = ruleForm.toAddr || undefined; spec.toPort = ruleForm.toPort || undefined }
  if (!ruleForm.id) spec.insertPos = ruleForm.insertPos ?? 1
  return spec
}
function openRule(rule?: Rule) {
  if (rule) { Object.assign(ruleForm, { id: rule.id }, JSON.parse(JSON.stringify(rule.spec))); ruleForm.ctState = rule.spec.ctState ? [...rule.spec.ctState] : [] }
  else Object.assign(ruleForm, emptyRule())
  ruleDialog.value = true
}
async function saveRule() {
  const spec = ruleSpecFromForm()
  for (const field of ['src', 'dst'] as const) {
    const value = spec[field] ?? ''
    if (!splitValues(value).every(validAddr)) { ElMessage.error(t('firewall.validation.addr')); return }
  }
  for (const field of ['srcPort', 'dstPort', 'toPort'] as const) {
    const value = spec[field]
    if (value && !splitValues(value).every(validPort)) { ElMessage.error(t('firewall.validation.port')); return }
  }
  if (isJumpAction.value && !spec.target) { ElMessage.error(t('firewall.validation.target')); return }
  saving.value = true
  try {
    if (ruleForm.id) await api.put(`/api/firewall/rules/${encodeURIComponent(ruleForm.id)}`, { spec })
    else await api.post('/api/firewall/rules', { spec })
    ruleDialog.value = false
    ElMessage.success(t('firewall.saved'))
    await loadAll()
  } catch (e) { ElMessage.error(errorText(e)) } finally { saving.value = false }
}
async function deleteRule(rule: Rule) { try { await api.del(`/api/firewall/rules/${encodeURIComponent(rule.id)}`); ElMessage.success(t('firewall.deleted')); await loadAll() } catch (e) { ElMessage.error(errorText(e)) } }
async function moveRule(rule: Rule, delta: number) {
  const pos = rule.pos + delta
  if (pos < 1) return
  try { await api.post(`/api/firewall/rules/${encodeURIComponent(rule.id)}/move`, { pos }); ElMessage.success(t('firewall.moved')); await loadAll() } catch (e) { ElMessage.error(errorText(e)) }
}
function openSet(s?: FWSet) {
  if (s) Object.assign(setForm, { id: s.id, name: s.name, family: s.family, table: s.table, type: s.type, timeout: s.timeout, maxElem: s.maxElem, comment: s.comment ?? '' }, { membersText: (s.members ?? []).map(m => m.value).join(', ') })
  else Object.assign(setForm, emptySet())
  setDialog.value = true
}
function setSpecFromForm(): Record<string, unknown> {
  const spec: Record<string, unknown> = { name: setForm.name, family: setForm.family, table: setForm.table, type: setForm.type }
  if (setForm.timeout !== undefined) spec.timeout = setForm.timeout
  if (setForm.maxElem !== undefined) spec.maxElem = setForm.maxElem
  if (setForm.comment) spec.comment = setForm.comment
  if (!setForm.id && setForm.membersText.trim()) spec.members = parseMembers(setForm.membersText)
  return spec
}
async function saveSet() {
  if (!setForm.name.trim()) { ElMessage.error(t('firewall.validation.name')); return }
  saving.value = true
  try {
    if (setForm.id) await api.put(`/api/firewall/sets/${encodeURIComponent(setForm.id)}`, { spec: setSpecFromForm() })
    else await api.post('/api/firewall/sets', { spec: setSpecFromForm() })
    setDialog.value = false
    ElMessage.success(t('firewall.saved'))
    await loadAll()
  } catch (e) { ElMessage.error(errorText(e)) } finally { saving.value = false }
}
async function deleteSet(s: FWSet) { try { await api.del(`/api/firewall/sets/${encodeURIComponent(s.id)}`); ElMessage.success(t('firewall.deleted')); await loadAll() } catch (e) { ElMessage.error(errorText(e)) } }
async function addMembers(row: FWSet) {
  const members = parseMembers(memberInputs[row.id] ?? '')
  if (!members.length) { ElMessage.error(t('firewall.validation.members')); return }
  memberSaving.value = row.id
  try {
    await api.post(`/api/firewall/sets/${encodeURIComponent(row.id)}/members`, { action: 'add', members })
    memberInputs[row.id] = ''
    ElMessage.success(t('firewall.saved'))
    await loadAll()
  } catch (e) { ElMessage.error(errorText(e)) } finally { memberSaving.value = '' }
}
async function deleteMember(row: FWSet, value: string) { try { await api.post(`/api/firewall/sets/${encodeURIComponent(row.id)}/members`, { action: 'del', members: [{ value }] }); ElMessage.success(t('firewall.deleted')); await loadAll() } catch (e) { ElMessage.error(errorText(e)) } }
async function flushMembers(row: FWSet) { try { await api.post(`/api/firewall/sets/${encodeURIComponent(row.id)}/members`, { action: 'flush', members: [] }); ElMessage.success(t('firewall.deleted')); await loadAll() } catch (e) { ElMessage.error(errorText(e)) } }
async function persist() {
  persisting.value = true
  try { const result = await api.post<{ message: string }>('/api/firewall/persist'); ElMessage.success(result.message || t('firewall.saved')) }
  catch (e) { ElMessage.error(errorText(e)) } finally { persisting.value = false }
}
async function copyRaw() { await copyText(rawText.value, { success: t('firewall.raw.copied'), el: rawRef.value }) }
function openSettings() {
  if (!status.value) return
  Object.assign(settingsForm, { readOnly: status.value.readOnly, autoPersist: status.value.autoPersist, refreshSeconds: status.value.refreshSeconds })
  settingsDialog.value = true
}
async function saveSettings() {
  saving.value = true
  try {
    await api.put('/api/firewall/settings', { readOnly: settingsForm.readOnly, autoPersist: settingsForm.autoPersist, refreshSeconds: settingsForm.refreshSeconds })
    settingsDialog.value = false
    ElMessage.success(t('firewall.saved'))
    await loadAll()
  } catch (e) { ElMessage.error(errorText(e)) } finally { saving.value = false }
}
function scheduleRefresh() {
  if (refreshTimer !== undefined) { window.clearInterval(refreshTimer); refreshTimer = undefined }
  const sec = status.value?.refreshSeconds ?? 0
  if (!sec) return
  refreshTimer = window.setInterval(() => { void loadAll(false) }, sec * 1000)
}
async function loadAll(showStatus = true) {
  if (showStatus) loading.value = true
  try {
    const [s, snap] = await Promise.all([api.get<FWStatus>('/api/firewall/status'), api.get<Snapshot>('/api/firewall/snapshot')])
    status.value = s
    snapshot.value = snap
  } catch (e) { ElMessage.error(errorText(e)) } finally { if (showStatus) loading.value = false }
}
// forceRefresh 重新探测后端（命令可能刚安装或权限刚变化），再读取一次状态与快照。
async function forceRefresh() {
  loading.value = true
  try {
    const s = await api.post<FWStatus>('/api/firewall/refresh')
    status.value = s
    await loadAll(false)
  } catch (e) { ElMessage.error(errorText(e)) } finally { loading.value = false }
}
onMounted(loadAll)
onBeforeUnmount(() => { if (refreshTimer !== undefined) window.clearInterval(refreshTimer) })
</script>

<style scoped>
.status-card { margin-bottom: 16px; }
.head-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.status-rows { display: flex; flex-direction: column; gap: 8px; margin-bottom: 8px; }
.status-row { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.status-label { min-width: 96px; color: var(--el-text-color-secondary); font-size: 13px; }
.status-alert { margin-bottom: 12px; }
.err-detail { margin-top: 4px; font-size: 12px; word-break: break-all; }
.muted { color: var(--el-text-color-secondary); font-size: 12px; }
.toolbar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
.filter-select { width: 220px; max-width: 100%; }
.search { width: 260px; max-width: 100%; }
.fw-group { margin-bottom: 12px; border: 1px solid var(--g-border); border-radius: 8px; overflow: hidden; }
.fw-group-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 4px 8px; background: var(--el-fill-color-light); }
.group-toggle { font-weight: 600; }
.match-text { font-size: 12px; word-break: break-word; }
.lock { display: inline-flex; align-items: center; gap: 4px; color: var(--el-text-color-secondary); font-size: 12px; }
.member-panel { padding: 12px; background: var(--el-fill-color-light); }
.member-toolbar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px; }
.member-input { width: 340px; max-width: 100%; }
.member-help { margin-bottom: 8px; color: var(--el-text-color-secondary); font-size: 12px; }
.warnings { margin-bottom: 12px; }
.warning { color: var(--el-color-warning); font-size: 12px; }
.raw-view { margin: 0; padding: 12px; max-height: 65vh; overflow: auto; border-radius: 6px; background: var(--el-fill-color-light); font-size: 12px; line-height: 1.5; white-space: pre; }
@media (max-width: 767.98px) { .filter-select, .search, .member-input { width: 100%; } }
</style>