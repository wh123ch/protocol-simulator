<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Edit } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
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

const opOptions = [
  { value: 'BindRequest', label: 'BindRequest (认证)' },
  { value: 'SearchRequest', label: 'SearchRequest (搜索)' },
  { value: 'AddRequest', label: 'AddRequest (新增)' },
  { value: 'ModifyRequest', label: 'ModifyRequest (修改)' },
  { value: 'DelRequest', label: 'DelRequest (删除)' },
  { value: 'ModifyDNRequest', label: 'ModifyDNRequest (改名/移动)' },
  { value: 'CompareRequest', label: 'CompareRequest (比较)' },
  { value: 'ExtendedRequest', label: 'ExtendedRequest (扩展)' },
]

const errorCodeOptions = [
  { value: '1', label: '1 operationsError (操作顺序错)' },
  { value: '2', label: '2 protocolError (协议错)' },
  { value: '4', label: '4 sizeLimitExceeded (数量超限)' },
  { value: '13', label: '13 confidentialityRequired (需 TLS)' },
  { value: '32', label: '32 noSuchObject (条目不存在)' },
  { value: '49', label: '49 invalidCredentials (凭证无效)' },
  { value: '50', label: '50 insufficientAccessRights (权限不足)' },
  { value: '51', label: '51 busy (繁忙)' },
  { value: '52', label: '52 unavailable (不可用)' },
  { value: '53', label: '53 unwillingToPerform (拒绝执行)' },
  { value: '80', label: '80 other (内部错误)' },
]

const extraStats = computed(() => [
  { label: 'Bind', value: stats.binds ?? 0 },
  { label: 'Search', value: stats.searches ?? 0, tone: 'ok' },
  { label: 'Add/Mod/Del', value: (stats.adds ?? 0) + (stats.modifies ?? 0) + (stats.deletes ?? 0) },
  { label: 'Compare', value: stats.compares ?? 0 },
  { label: 'Extended', value: stats.extended ?? 0 },
  { label: 'StartTLS 成功', value: stats.startTlsOk ?? 0, tone: 'ok' },
  { label: '异常 BER', value: stats.badPackets ?? 0, tone: (stats.badPackets ?? 0) > 0 ? 'err' : '' },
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
  if (!editForm.dn.trim()) return ElMessage.warning('DN 不能为空')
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
    ElMessage.success('条目已保存并持久化')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteEntry(dn) {
  try {
    await ElMessageBox.confirm(`确认删除条目 ${dn}？`, '删除 DIT 条目', { type: 'warning' })
    applyData(await invoke('delete_entry', { dn }), false)
    ElMessage.success('已删除')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function resetDIT() {
  try {
    await ElMessageBox.confirm('确定将目录树重置为默认示例（dc=example,dc=com）？', '重置 DIT', { type: 'warning' })
    applyData(await invoke('reset_dit'), false)
    ElMessage.success('DIT 已重置为默认示例')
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
    ElMessage.success('LDAP 配置已保存')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', govPayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success('治理 / 异常注入规则已保存并生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success('统计已清零') } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false); ElMessage.success('已断开连接') } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile('选择 LDAP 配置文件', '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('ldap-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success('已另存为') } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success('已恢复默认配置') } catch (e) { ElMessage.error(formatError(e)) } }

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
    <el-tab-pane label="目录树 (DIT)" name="dit">
      <div class="section-card">
        <div class="section-title">
          <span>DIT 条目（BaseDN: <span class="mono">{{ config.baseDN }}</span>，共 {{ entries.length }} 条）</span>
          <div class="toolbar-group">
            <el-input v-model="ditFilter" placeholder="搜索 DN / 属性" clearable style="width: 190px" />
            <el-button size="small" type="primary" :icon="Plus" @click="openAddEntry">新增条目</el-button>
            <el-button size="small" @click="resetDIT">重置示例</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
          </div>
        </div>
        <el-table
          :data="filteredEntries"
          border
          stripe
          size="small"
          max-height="210"
          highlight-current-row
          empty-text="暂无目录条目"
          @current-change="(row) => { if (row) selectedDN = row.dn }"
        >
          <el-table-column prop="dn" label="Distinguished Name (DN)" min-width="260" class-name="mono" />
          <el-table-column label="objectClass" min-width="180" class-name="mono">
            <template #default="{ row }">{{ (row.attrs?.objectClass || []).join(', ') }}</template>
          </el-table-column>
          <el-table-column label="属性数" width="70" align="center" class-name="mono">
            <template #default="{ row }">{{ Object.keys(row.attrs || {}).length }}</template>
          </el-table-column>
          <el-table-column label="操作" width="120" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :icon="Edit" @click.stop="openEditEntry(row)">编辑</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click.stop="deleteEntry(row.dn)">删</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>条目属性详情：<span class="mono">{{ selectedEntry?.dn || '未选择' }}</span></span>
          <el-button v-if="selectedEntry" size="small" :icon="Edit" @click="openEditEntry(selectedEntry)">编辑此条目</el-button>
        </div>
        <el-table :data="selectedAttrRows" border stripe size="small" max-height="190" empty-text="点击上方条目查看属性">
          <el-table-column prop="name" label="属性名" width="180" class-name="mono" />
          <el-table-column label="属性值" min-width="280" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-all; line-height: 1.45">{{ row.values.join(' ; ') }}</div>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        identity-label="绑定身份 (Bound DN)"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        target-placeholder="DN / OID 或空=全部"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (ldap-server.json)</span></div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">保存</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">重新加载</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">打开</el-button>
          <el-button :icon="Download" @click="saveAsCfg">另存为</el-button>
          <el-button @click="resetCfg">恢复默认</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">默认路径：{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">监听、TLS 与认证策略（RFC 4511 / 4512 / 4513）</div>
        <el-form inline label-width="115px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="tcp" label="TCP" /></el-select>
          </el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item label="Base DN"><el-input v-model="config.baseDN" class="mono" style="width: 220px" /></el-form-item>
          <el-form-item label="管理员 DN"><el-input v-model="config.adminDN" class="mono" style="width: 240px" /></el-form-item>
          <el-form-item label="启用 StartTLS"><el-switch v-model="config.enableStartTls" active-text="RFC 4511" /></el-form-item>
          <el-form-item label="启用 LDAPS"><el-switch v-model="config.enableLdaps" :disabled="running" active-text="直连 TLS" /></el-form-item>
          <el-form-item label="LDAPS 端口"><el-input-number v-model="config.ldapsPort" :min="0" :max="65535" :disabled="running || !config.enableLdaps" style="width: 105px" /></el-form-item>
          <el-form-item label="Bind 强制 TLS"><el-switch v-model="config.requireTlsForBind" /></el-form-item>
          <el-form-item label="允许匿名绑定"><el-switch v-model="config.allowAnonymous" /></el-form-item>
          <el-form-item label="允许匿名写入"><el-switch v-model="config.allowAnonWrite" /></el-form-item>
          <el-form-item label="允许空密码绑定"><el-switch v-model="config.allowUnauthenticatedBind" /></el-form-item>
          <el-form-item label="最大返回条数"><el-input-number v-model="config.maxSizeLimit" :min="1" :max="10000" style="width: 115px" /></el-form-item>
        </el-form>
        <div v-if="certPath" class="muted mono" style="font-size: 11px; margin-bottom: 8px">当前 TLS 自签名证书：{{ certPath }}</div>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          默认启用 StartTLS（`1.3.6.1.4.1.1466.20037`）与 WhoAmI（`1.3.6.1.4.1.4203.1.11.3`），证书自动持久化至 `protocolSim/ldap-certs/`；预置账户：`cn=admin,dc=example,dc=com` / `admin123`、`uid=alice,ou=people,dc=example,dc=com` / `alice123`、`uid=bob,ou=people,dc=example,dc=com` / `bob123`（日志自动脱敏密码）。
        </div>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="editDialog" title="新增 / 编辑 DIT 条目" width="600px">
    <el-form label-width="76px">
      <el-form-item label="DN">
        <el-input v-model="editForm.dn" class="mono" placeholder="例如 uid=carol,ou=people,dc=example,dc=com" />
      </el-form-item>
    </el-form>
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px">
      <span class="muted" style="font-size: 12px">多值用英文分号 <code>;</code> 分隔；密码保留 <code>{SSHA256}******</code> 表示不修改</span>
      <el-button size="small" :icon="Plus" @click="editForm.rows.push({ name: '', valuesText: '' })">新增属性</el-button>
    </div>
    <el-table :data="editForm.rows" border size="small" max-height="260">
      <el-table-column label="属性名" width="160">
        <template #default="{ row }"><el-input v-model="row.name" class="mono" /></template>
      </el-table-column>
      <el-table-column label="属性值（; 分隔）" min-width="260">
        <template #default="{ row }"><el-input v-model="row.valuesText" class="mono" /></template>
      </el-table-column>
      <el-table-column width="46" align="center">
        <template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="editForm.rows.splice($index, 1)" /></template>
      </el-table-column>
    </el-table>
    <template #footer>
      <el-button @click="editDialog = false">取消</el-button>
      <el-button type="primary" @click="saveEntry">保存</el-button>
    </template>
  </el-dialog>
</template>
