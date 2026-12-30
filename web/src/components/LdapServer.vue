<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Edit } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('dit')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const certPath = ref('')
const conns = ref([])
const entries = ref([])
const ditFilter = ref('')
const selectedDN = ref('')

const stats = reactive({
  startedAt: '',
  uptimeSec: 0,
  activeConns: 0,
  totalRx: 0,
  totalTx: 0,
  rxBytes: 0,
  txBytes: 0,
  totalErrors: 0,
  droppedFrames: 0,
  rejectedConns: 0,
  faultHits: 0,
  lastSummary: '',
  binds: 0,
  searches: 0,
  modifies: 0,
  adds: 0,
  deletes: 0,
  compares: 0,
  extended: 0,
  startTlsOk: 0,
  badPackets: 0,
})

function defaultGovernance() {
  return {
    maxConnections: 16,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    ipWhitelistText: '127.0.0.1\n::1',
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

const config = reactive({
  host: '0.0.0.0',
  port: 389,
  transport: 'tcp',
  enableLdaps: false,
  ldapsPort: 636,
  enableStartTls: true,
  requireTlsForBind: false,
  allowAnonymous: true,
  allowAnonWrite: false,
  allowUnauthenticatedBind: false,
  baseDN: 'dc=example,dc=com',
  adminDN: 'cn=admin,dc=example,dc=com',
  adminPassword: 'admin123',
  maxSizeLimit: 500,
  certFile: '',
  keyFile: '',
  governance: defaultGovernance(),
})

const opOptions = computed(() => [
  { value: 'BindRequest', label: tr('BindRequest (认证)', 'BindRequest (Auth)') },
  { value: 'SearchRequest', label: tr('SearchRequest (搜索)', 'SearchRequest (Search)') },
  { value: 'AddRequest', label: tr('AddRequest (新增)', 'AddRequest (Add)') },
  { value: 'ModifyRequest', label: tr('ModifyRequest (修改)', 'ModifyRequest (Modify)') },
  { value: 'DelRequest', label: tr('DelRequest (删除)', 'DelRequest (Delete)') },
  { value: 'ModifyDNRequest', label: tr('ModifyDNRequest (改名/移动)', 'ModifyDNRequest (Rename/Move)') },
  { value: 'CompareRequest', label: tr('CompareRequest (比较)', 'CompareRequest (Compare)') },
  { value: 'ExtendedRequest', label: tr('ExtendedRequest (扩展)', 'ExtendedRequest (Extended)') },
])

const errorCodeOptions = computed(() => [
  { value: '1', label: tr('1 operationsError (操作顺序错)', '1 operationsError') },
  { value: '2', label: tr('2 protocolError (协议错)', '2 protocolError') },
  { value: '4', label: tr('4 sizeLimitExceeded (数量超限)', '4 sizeLimitExceeded') },
  { value: '13', label: tr('13 confidentialityRequired (需 TLS)', '13 confidentialityRequired') },
  { value: '32', label: tr('32 noSuchObject (条目不存在)', '32 noSuchObject') },
  { value: '49', label: tr('49 invalidCredentials (凭证无效)', '49 invalidCredentials') },
  { value: '50', label: tr('50 insufficientAccessRights (权限不足)', '50 insufficientAccessRights') },
  { value: '51', label: tr('51 busy (繁忙)', '51 busy') },
  { value: '52', label: tr('52 unavailable (不可用)', '52 unavailable') },
  { value: '53', label: tr('53 unwillingToPerform (拒绝执行)', '53 unwillingToPerform') },
  { value: '80', label: tr('80 other (内部错误)', '80 other') },
])

const extraStats = computed(() => [
  { label: 'Bind', value: stats.binds ?? 0 },
  { label: 'Search', value: stats.searches ?? 0, tone: 'ok' },
  { label: 'Add/Mod/Del', value: (stats.adds ?? 0) + (stats.modifies ?? 0) + (stats.deletes ?? 0) },
  { label: 'Compare', value: stats.compares ?? 0 },
  { label: 'Extended', value: stats.extended ?? 0 },
  { label: tr('StartTLS 成功', 'StartTLS OK'), value: stats.startTlsOk ?? 0, tone: 'ok' },
  { label: tr('异常 BER', 'Bad BER'), value: stats.badPackets ?? 0, tone: (stats.badPackets ?? 0) > 0 ? 'err' : '' },
])

const filteredEntries = computed(() => {
  const kw = ditFilter.value.trim().toLowerCase()
  if (!kw) return entries.value
  return entries.value.filter((e) => {
    if ((e.dn || '').toLowerCase().includes(kw)) return true
    return Object.entries(e.attrs || {}).some(([k, vals]) =>
      k.toLowerCase().includes(kw) || (vals || []).some((v) => String(v).toLowerCase().includes(kw)),
    )
  })
})

const selectedEntry = computed(() => entries.value.find((e) => e.dn === selectedDN.value) || filteredEntries.value[0] || null)

const selectedAttrRows = computed(() => {
  const e = selectedEntry.value
  if (!e || !e.attrs) return []
  return Object.entries(e.attrs).sort(([a], [b]) => a.localeCompare(b)).map(([name, vals]) => ({
    name,
    values: Array.isArray(vals) ? vals : [],
  }))
})

// Entry editor dialog
const editDialog = ref(false)
const editForm = reactive({ dn: '', rows: [] })

function openAddEntry() {
  editForm.dn = `uid=user1,ou=people,${config.baseDN || 'dc=example,dc=com'}`
  editForm.rows = [
    { name: 'objectClass', valuesText: 'top; person; organizationalPerson; inetOrgPerson' },
    { name: 'uid', valuesText: 'user1' },
    { name: 'cn', valuesText: 'User One' },
    { name: 'sn', valuesText: 'One' },
    { name: 'mail', valuesText: 'user1@example.com' },
    { name: 'userPassword', valuesText: 'user123' },
  ]
  editDialog.value = true
}

function openEditEntry(entry) {
  editForm.dn = entry.dn
  editForm.rows = Object.entries(entry.attrs || {}).map(([k, vals]) => ({
    name: k,
    valuesText: (vals || []).join('; '),
  }))
  editDialog.value = true
}

async function saveEntry() {
  if (!editForm.dn.trim()) return ElMessage.warning(tr('DN 不能为空', 'DN is required'))
  const attrs = {}
  for (const r of editForm.rows) {
    const k = String(r.name || '').trim()
    if (!k) continue
    const vals = String(r.valuesText || '').split(';').map((s) => s.trim()).filter(Boolean)
    if (vals.length) attrs[k] = vals
  }
  try {
    applyData(await invoke('upsert_entry', { dn: editForm.dn.trim(), attrs }), false)
    selectedDN.value = editForm.dn.trim()
    editDialog.value = false
    ElMessage.success(tr('条目已保存并持久化', 'Entry saved and persisted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteEntry(dn) {
  try {
    await ElMessageBox.confirm(tr(`确认删除条目 ${dn}？`, `Delete entry ${dn}?`), tr('删除 DIT 条目', 'Delete DIT Entry'), {
      type: 'warning',
      confirmButtonText: tr('确定', 'OK'),
      cancelButtonText: tr('取消', 'Cancel'),
    })
    applyData(await invoke('delete_entry', { dn }), false)
    ElMessage.success(tr('已删除', 'Deleted'))
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function resetDIT() {
  try {
    await ElMessageBox.confirm(tr('确定将目录树重置为默认示例（dc=example,dc=com）？', 'Reset the directory tree to default sample entries (dc=example,dc=com)?'), tr('重置 DIT', 'Reset DIT'), {
      type: 'warning',
      confirmButtonText: tr('确定', 'OK'),
      cancelButtonText: tr('取消', 'Cancel'),
    })
    applyData(await invoke('reset_dit'), false)
    ElMessage.success(tr('DIT 已重置为默认示例', 'DIT reset to default sample'))
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const list = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: list,
    ipWhitelistText: list.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function govPayload() {
  const whitelist = String(config.governance.ipWhitelistText || '')
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: whitelist,
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: [...(config.governance.disabledOps || [])],
    faultRules: (config.governance.faultRules || []).map((r) => ({ ...r })),
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.port) || 389,
    transport: 'tcp',
    enableLdaps: Boolean(config.enableLdaps),
    ldapsPort: Number(config.ldapsPort) || 636,
    enableStartTls: Boolean(config.enableStartTls),
    requireTlsForBind: Boolean(config.requireTlsForBind),
    allowAnonymous: Boolean(config.allowAnonymous),
    allowAnonWrite: Boolean(config.allowAnonWrite),
    allowUnauthenticatedBind: Boolean(config.allowUnauthenticatedBind),
    baseDN: config.baseDN,
    adminDN: config.adminDN,
    adminPassword: config.adminPassword,
    maxSizeLimit: Number(config.maxSizeLimit) || 500,
    certFile: config.certFile,
    keyFile: config.keyFile,
    governance: govPayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.entries)) {
    entries.value = p.entries
    if (!selectedDN.value && p.entries.length) selectedDN.value = p.entries[0].dn
  }
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.certPath !== undefined) certPath.value = p.certPath
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, entries: _e, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('LDAP 配置已保存', 'LDAP config saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', govPayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理 / 异常注入规则已保存并生效', 'Governance & fault rules saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Statistics reset')) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false); ElMessage.success(tr('已断开连接', 'Connection closed')) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 LDAP 配置文件', 'Select LDAP Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('ldap-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认配置', 'Restored default config')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('ldap:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('目录树 (DIT)', 'Directory Tree (DIT)')" name="dit">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('DIT 条目', 'DIT Entries') }}（BaseDN: <span class="mono">{{ config.baseDN }}</span>{{ tr(`，共 ${entries.length} 条`, `, ${entries.length} total`) }}）</span>
          <div class="toolbar-group">
            <el-input v-model="ditFilter" :placeholder="tr('搜索 DN / 属性', 'Search DN / attribute')" clearable style="width: 190px" />
            <el-button size="small" type="primary" :icon="Plus" @click="openAddEntry">{{ tr('新增条目', 'Add Entry') }}</el-button>
            <el-button size="small" @click="resetDIT">{{ tr('重置示例', 'Reset Sample') }}</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
        </div>
        <el-table
          :data="filteredEntries"
          border
          stripe
          size="small"
          max-height="210"
          highlight-current-row
          :empty-text="tr('暂无目录条目', 'No directory entries')"
          @current-change="(row) => { if (row) selectedDN = row.dn }"
        >
          <el-table-column prop="dn" label="Distinguished Name (DN)" min-width="260" class-name="mono" />
          <el-table-column label="objectClass" min-width="180" class-name="mono">
            <template #default="{ row }">{{ (row.attrs?.objectClass || []).join(', ') }}</template>
          </el-table-column>
          <el-table-column :label="tr('属性数', 'Attrs')" width="70" align="center" class-name="mono">
            <template #default="{ row }">{{ Object.keys(row.attrs || {}).length }}</template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="128" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :icon="Edit" @click.stop="openEditEntry(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click.stop="deleteEntry(row.dn)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr('条目属性详情：', 'Entry Attributes: ') }}<span class="mono">{{ selectedEntry?.dn || tr('未选择', 'None selected') }}</span></span>
          <el-button v-if="selectedEntry" size="small" :icon="Edit" @click="openEditEntry(selectedEntry)">{{ tr('编辑此条目', 'Edit Entry') }}</el-button>
        </div>
        <el-table :data="selectedAttrRows" border stripe size="small" max-height="190" :empty-text="tr('点击上方条目查看属性', 'Click an entry above to inspect attributes')">
          <el-table-column prop="name" :label="tr('属性名', 'Attribute')" width="180" class-name="mono" />
          <el-table-column :label="tr('属性值', 'Values')" min-width="280" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-all; line-height: 1.45">{{ row.values.join(' ; ') }}</div>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('绑定身份 (Bound DN)', 'Bound DN')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('DN / OID 或空=全部', 'DN / OID or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (ldap-server.json)', 'Defaults to protocolSim/ldap-server.json next to executable') }}</span></div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">{{ tr('打开', 'Open') }}</el-button>
          <el-button :icon="Download" @click="saveAsCfg">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button @click="resetCfg">{{ tr('恢复默认', 'Reset Default') }}</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr('监听、TLS 与认证策略（RFC 4511 / 4512 / 4513）', 'Listen, TLS & Auth Policy (RFC 4511 / 4512 / 4513)') }}</div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="tcp" label="TCP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item label="Base DN"><el-input v-model="config.baseDN" class="mono" style="width: 220px" /></el-form-item>
          <el-form-item :label="tr('管理员 DN', 'Admin DN')"><el-input v-model="config.adminDN" class="mono" style="width: 240px" /></el-form-item>
          <el-form-item :label="tr('启用 StartTLS', 'Enable StartTLS')"><el-switch v-model="config.enableStartTls" active-text="RFC 4511" /></el-form-item>
          <el-form-item :label="tr('启用 LDAPS', 'Enable LDAPS')"><el-switch v-model="config.enableLdaps" :disabled="running" :active-text="tr('直连 TLS', 'Direct TLS')" /></el-form-item>
          <el-form-item :label="tr('LDAPS 端口', 'LDAPS Port')"><el-input-number v-model="config.ldapsPort" :min="0" :max="65535" :disabled="running || !config.enableLdaps" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('Bind 强制 TLS', 'Require TLS on Bind')"><el-switch v-model="config.requireTlsForBind" /></el-form-item>
          <el-form-item :label="tr('允许匿名绑定', 'Allow Anonymous Bind')"><el-switch v-model="config.allowAnonymous" /></el-form-item>
          <el-form-item :label="tr('允许匿名写入', 'Allow Anon Write')"><el-switch v-model="config.allowAnonWrite" /></el-form-item>
          <el-form-item :label="tr('允许空密码绑定', 'Allow Unauth Bind')"><el-switch v-model="config.allowUnauthenticatedBind" /></el-form-item>
          <el-form-item :label="tr('最大返回条数', 'Max Size Limit')"><el-input-number v-model="config.maxSizeLimit" :min="1" :max="10000" style="width: 115px" /></el-form-item>
        </el-form>
        <div v-if="certPath" class="muted mono" style="font-size: 11px; margin-bottom: 8px">{{ tr('当前 TLS 自签名证书：', 'Current self-signed TLS cert: ') }}{{ certPath }}</div>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          {{ tr('默认启用 StartTLS（`1.3.6.1.4.1.1466.20037`）与 WhoAmI（`1.3.6.1.4.1.4203.1.11.3`），证书自动持久化至 `protocolSim/ldap-certs/`；预置账户：`cn=admin,dc=example,dc=com` / `admin123`、`uid=alice,ou=people,dc=example,dc=com` / `alice123`、`uid=bob,ou=people,dc=example,dc=com` / `bob123`（日志自动脱敏密码）。', 'StartTLS (1.3.6.1.4.1.1466.20037) and WhoAmI (1.3.6.1.4.1.4203.1.11.3) are enabled by default; certificates persist in protocolSim/ldap-certs/. Seeded accounts: cn=admin,dc=example,dc=com / admin123, uid=alice,ou=people,dc=example,dc=com / alice123, uid=bob,ou=people,dc=example,dc=com / bob123 (passwords masked in logs).') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="editDialog" :title="tr('新增 / 编辑 DIT 条目', 'Add / Edit DIT Entry')" width="620px">
    <el-form label-width="76px">
      <el-form-item label="DN">
        <el-input v-model="editForm.dn" class="mono" :placeholder="tr('例如 uid=carol,ou=people,dc=example,dc=com', 'e.g. uid=carol,ou=people,dc=example,dc=com')" />
      </el-form-item>
    </el-form>
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px">
      <span class="muted" style="font-size: 12px">
        <template v-if="tr('zh', 'en') === 'zh'">多值用英文分号 <code>;</code> 分隔；密码保留 <code>{SSHA256}******</code> 表示不修改</template>
        <template v-else>Separate multiple values with <code>;</code>; keep <code>{SSHA256}******</code> to leave password unchanged</template>
      </span>
      <el-button size="small" :icon="Plus" @click="editForm.rows.push({ name: '', valuesText: '' })">{{ tr('新增属性', 'Add Attribute') }}</el-button>
    </div>
    <el-table :data="editForm.rows" border size="small" max-height="260">
      <el-table-column :label="tr('属性名', 'Attribute')" width="160">
        <template #default="{ row }"><el-input v-model="row.name" class="mono" /></template>
      </el-table-column>
      <el-table-column :label="tr('属性值（; 分隔）', 'Values (; separated)')" min-width="260">
        <template #default="{ row }"><el-input v-model="row.valuesText" class="mono" /></template>
      </el-table-column>
      <el-table-column width="46" align="center">
        <template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="editForm.rows.splice($index, 1)" /></template>
      </el-table-column>
    </el-table>
    <template #footer>
      <el-button @click="editDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="saveEntry">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>
