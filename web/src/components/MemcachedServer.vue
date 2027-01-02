<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('kv')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const entries = ref([])
const filterText = ref('')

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
  currItems: 0,
  totalItems: 0,
  itemBytes: 0,
  cmdGet: 0,
  cmdSet: 0,
  cmdDelete: 0,
  cmdTouch: 0,
  cmdFlush: 0,
  getHits: 0,
  getMisses: 0,
  getExpired: 0,
  getFlushed: 0,
  casHits: 0,
  casBadval: 0,
  incrHits: 0,
  decrHits: 0,
  evictions: 0,
  asciiReqs: 0,
  binaryReqs: 0,
  udpReqs: 0,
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
  port: 11211,
  transport: 'both',
  maxValueBytes: 1048576,
  maxItems: 10000,
  idleTimeoutSec: 600,
  udpMaxDatagramBytes: 1400,
  versionString: '1.6.29-protosim',
  allowFlush: true,
  seedDemo: true,
  governance: defaultGovernance(),
})

const editForm = reactive({
  key: '',
  value: '',
  flags: 0,
  exptime: 0,
  isHex: false,
})

const transportOptions = computed(() => [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'both', label: tr('TCP + UDP (双协议)', 'TCP + UDP (Both)') },
])

const effectiveConnTransport = computed(() => (config.transport === 'udp' ? 'udp' : 'tcp'))

const opOptions = computed(() => [
  { value: 'get', label: 'get / gets / GetK' },
  { value: 'set', label: 'set / SetQ' },
  { value: 'add', label: 'add / AddQ' },
  { value: 'replace', label: 'replace / ReplaceQ' },
  { value: 'append', label: 'append / AppendQ' },
  { value: 'prepend', label: 'prepend / PrependQ' },
  { value: 'cas', label: 'cas' },
  { value: 'delete', label: 'delete / DeleteQ' },
  { value: 'incr', label: 'incr / IncrementQ' },
  { value: 'decr', label: 'decr / DecrementQ' },
  { value: 'touch', label: 'touch' },
  { value: 'gat', label: 'gat / gats / GATK' },
  { value: 'stats', label: 'stats / Stat' },
  { value: 'flush_all', label: 'flush_all / FlushQ' },
  { value: 'version', label: 'version' },
  { value: 'noop', label: 'noop (Binary)' },
])

const errorCodeOptions = computed(() => [
  { value: 'SERVER_ERROR injected', label: tr('ASCII: SERVER_ERROR', 'ASCII: SERVER_ERROR') },
  { value: 'CLIENT_ERROR bad request', label: tr('ASCII: CLIENT_ERROR', 'ASCII: CLIENT_ERROR') },
  { value: 'ERROR', label: 'ASCII: ERROR' },
  { value: '0x0001', label: 'Binary 0x0001 (KEY_ENOENT)' },
  { value: '0x0002', label: 'Binary 0x0002 (KEY_EEXISTS)' },
  { value: '0x0003', label: 'Binary 0x0003 (E2BIG)' },
  { value: '0x0004', label: 'Binary 0x0004 (EINVAL)' },
  { value: '0x0005', label: 'Binary 0x0005 (NOT_STORED)' },
  { value: '0x0006', label: 'Binary 0x0006 (DELTA_BADVAL)' },
  { value: '0x0081', label: 'Binary 0x0081 (UNKNOWN_COMMAND)' },
  { value: '0x0082', label: 'Binary 0x0082 (ENOMEM)' },
  { value: '0x0084', label: 'Binary 0x0084 (INTERNAL_ERROR)' },
  { value: '0x0085', label: 'Binary 0x0085 (BUSY)' },
  { value: '0x0086', label: 'Binary 0x0086 (TEMPORARY_FAILURE)' },
])

const filteredEntries = computed(() => {
  const q = String(filterText.value || '').trim().toLowerCase()
  if (!q) return entries.value
  return entries.value.filter((e) => String(e.key || '').toLowerCase().includes(q) || String(e.value || '').toLowerCase().includes(q))
})

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

const extraStats = computed(() => [
  { label: tr('当前条目 / 字节', 'Items / Bytes'), value: `${stats.currItems ?? 0} / ${fmtBytes(stats.itemBytes ?? 0)}`, tone: 'ok' },
  { label: tr('命中 / 未命中', 'Hits / Misses'), value: `${stats.getHits ?? 0} / ${stats.getMisses ?? 0}` },
  { label: tr('过期 / Flush 失效', 'Expired / Flushed'), value: `${stats.getExpired ?? 0} / ${stats.getFlushed ?? 0}` },
  { label: tr('SET / DEL / TOUCH', 'SET / DEL / TOUCH'), value: `${stats.cmdSet ?? 0} / ${stats.cmdDelete ?? 0} / ${stats.cmdTouch ?? 0}` },
  { label: tr('CAS 命中 / 冲突', 'CAS Hits / Badval'), value: `${stats.casHits ?? 0} / ${stats.casBadval ?? 0}`, tone: (stats.casBadval ?? 0) > 0 ? 'warn' : '' },
  { label: tr('INCR / DECR', 'INCR / DECR'), value: `${stats.incrHits ?? 0} / ${stats.decrHits ?? 0}` },
  { label: tr('ASCII / Binary / UDP', 'ASCII / Binary / UDP'), value: `${stats.asciiReqs ?? 0} / ${stats.binaryReqs ?? 0} / ${stats.udpReqs ?? 0}` },
  { label: tr('淘汰次数', 'Evictions'), value: stats.evictions ?? 0 },
])

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const wl = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: wl,
    ipWhitelistText: wl.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildGovernancePayload() {
  const wl = String(config.governance.ipWhitelistText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: wl.length ? wl : ['127.0.0.1', '::1'],
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.port) || 11211,
    transport: config.transport || 'both',
    maxValueBytes: Number(config.maxValueBytes) || 1048576,
    maxItems: Number(config.maxItems) || 10000,
    idleTimeoutSec: Number(config.idleTimeoutSec) || 600,
    udpMaxDatagramBytes: Number(config.udpMaxDatagramBytes) || 1400,
    versionString: config.versionString || '1.6.29-protosim',
    allowFlush: Boolean(config.allowFlush),
    seedDemo: Boolean(config.seedDemo),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.entries)) entries.value = p.entries
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function saveEntry() {
  if (!editForm.key.trim()) {
    ElMessage.warning(tr('请输入键名', 'Please enter a key'))
    return
  }
  try {
    const snap = await invoke('set_entry', {
      key: editForm.key.trim(),
      value: editForm.value,
      flags: Number(editForm.flags) || 0,
      exptime: Number(editForm.exptime) || 0,
      isHex: Boolean(editForm.isHex),
    })
    applyData(snap, false)
    ElMessage.success(tr('已写入缓存条目', 'Entry saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function loadEntryToForm(row) {
  editForm.key = row.key
  editForm.value = row.isBinary ? row.valueHex : row.value
  editForm.flags = row.flags || 0
  editForm.exptime = row.ttlRemaining >= 0 ? row.ttlRemaining : 0
  editForm.isHex = Boolean(row.isBinary)
}

async function deleteEntry(key) {
  try {
    applyData(await invoke('delete_entry', { key }), false)
    ElMessage.success(tr(`已删除 ${key}`, `Deleted ${key}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function flushAll() {
  try {
    await ElMessageBox.confirm(
      tr('确定要清空全部内存缓存条目吗？', 'Flush all in-memory cache entries?'),
      tr('确认清空', 'Confirm Flush'),
      { type: 'warning' },
    )
    applyData(await invoke('flush_all', { delay: 0 }), false)
    ElMessage.success(tr('已清空全部缓存', 'All entries flushed'))
  } catch {}
}

async function seedDemo() {
  try {
    applyData(await invoke('seed_demo'), false)
    ElMessage.success(tr('已补充示例数据', 'Demo entries seeded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGovernance() {
  try {
    applyData(await invoke('save_governance', buildGovernancePayload()), false)
    ElMessage.success(tr('治理与异常规则已应用', 'Governance & fault rules applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success(tr('统计已清零', 'Stats reset'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function disconnectConn(id) {
  try {
    applyData(await invoke('disconnect_conn', { id }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value, config: buildConfigPayload() }), true)
    ElMessage.success(tr('配置已保存', 'Config saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function reloadCfg() {
  try {
    applyData(await invoke('load_config_file', { path: configPath.value }), true)
    ElMessage.success(tr('配置已重新加载', 'Config reloaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function browseCfg() {
  const path = await pickOpenFile(tr('选择 Memcached 配置文件', 'Open Memcached Config'), 'JSON', '*.json')
  if (!path) return
  try {
    applyData(await invoke('load_config_file', { path }), true)
    ElMessage.success(tr('已加载配置文件', 'Config loaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  const path = await pickSaveFile(tr('另存为 Memcached 配置', 'Save Memcached Config As'), configPath.value || 'memcached-server.json', 'JSON', '*.json')
  if (!path) return
  try {
    applyData(await invoke('save_config_file', { path, config: buildConfigPayload() }), true)
    ElMessage.success(tr('配置已另存为', 'Config saved as new file'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认配置', 'Default config restored'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

let timer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('memcached:data', (p) => applyData(p, false)))
  timer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs" style="height: 100%">
    <el-tab-pane :label="tr('KV 存储', 'KV Store')" name="kv">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('新增 / 编辑缓存条目', 'Add / Edit Cache Entry') }}</span>
            <div class="toolbar-group">
              <el-button size="small" @click="seedDemo">{{ tr('加载示例', 'Seed Demo') }}</el-button>
              <el-button size="small" type="danger" plain @click="flushAll">{{ tr('清空全部 (flush_all)', 'Flush All') }}</el-button>
            </div>
          </div>
          <el-form inline label-width="76px">
            <el-form-item :label="tr('键名', 'Key')">
              <el-input v-model="editForm.key" class="mono" style="width: 180px" :placeholder="tr('如 session:1001', 'e.g. session:1001')" />
            </el-form-item>
            <el-form-item :label="tr('值', 'Value')">
              <el-input v-model="editForm.value" class="mono" style="width: 240px" :placeholder="editForm.isHex ? '48 65 6C 6C 6F' : tr('字符串或 JSON', 'Text or JSON')" />
            </el-form-item>
            <el-form-item :label="tr('HEX 模式', 'HEX')">
              <el-switch v-model="editForm.isHex" size="small" />
            </el-form-item>
            <el-form-item :label="tr('标志', 'Flags')">
              <el-input-number v-model="editForm.flags" :min="0" controls-position="right" style="width: 86px" />
            </el-form-item>
            <el-form-item :label="tr('过期(s)', 'TTL(s)')">
              <el-input-number v-model="editForm.exptime" :min="-1" controls-position="right" style="width: 96px" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="Plus" @click="saveEntry">{{ tr('写入', 'Save') }}</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 220px; display: flex; flex-direction: column">
          <div class="section-title">
            <span>{{ tr(`缓存列表 (${filteredEntries.length} / ${entries.length} 条，${fmtBytes(stats.itemBytes)})`, `Entries (${filteredEntries.length} / ${entries.length}, ${fmtBytes(stats.itemBytes)})`) }}</span>
            <div class="toolbar-group">
              <el-input v-model="filterText" size="small" clearable class="mono" style="width: 210px" :placeholder="tr('搜索键名或值', 'Filter key or value')" />
              <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            </div>
          </div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="filteredEntries" height="100%" border stripe size="small" :empty-text="tr('缓存为空', 'Cache is empty')">
              <el-table-column prop="key" :label="tr('键名', 'Key')" min-width="160" class-name="mono" />
              <el-table-column :label="tr('值', 'Value')" min-width="240">
                <template #default="{ row }">
                  <div class="mono" style="white-space: pre-wrap; word-break: break-all; font-size: 12px">
                    <el-tag v-if="row.isBinary" size="small" type="warning" style="margin-right: 4px">BIN</el-tag>{{ row.value }}
                  </div>
                </template>
              </el-table-column>
              <el-table-column prop="size" :label="tr('字节', 'Size')" width="66" align="right" class-name="mono" />
              <el-table-column prop="flags" :label="tr('Flags', 'Flags')" width="68" align="right" class-name="mono" />
              <el-table-column prop="cas" label="CAS" width="66" align="right" class-name="mono" />
              <el-table-column :label="tr('剩余 TTL', 'TTL Left')" width="96" align="right" class-name="mono">
                <template #default="{ row }">
                  <span v-if="row.ttlRemaining < 0" class="muted">{{ tr('永久', 'Never') }}</span>
                  <span v-else>{{ row.ttlRemaining }}s</span>
                </template>
              </el-table-column>
              <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="86" class-name="mono" />
              <el-table-column :label="tr('操作', 'Actions')" width="110" align="center">
                <template #default="{ row }">
                  <el-button link type="primary" size="small" @click="loadEntryToForm(row)">{{ tr('编辑', 'Edit') }}</el-button>
                  <el-button link type="danger" size="small" :icon="Delete" @click="deleteEntry(row.key)">{{ tr('删', 'Del') }}</el-button>
                </template>
              </el-table-column>
            </el-table>
          </div>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="dual"
        :transport="effectiveConnTransport"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('传输 / 协议', 'Transport / Protocol')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="dual"
        :transport="effectiveConnTransport"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('键名/IP 或空=全部', 'Key/IP or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('独立保存为 memcached-server.json', 'Saved independently as memcached-server.json') }}</span>
        </div>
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
        <div class="section-title">
          <span>{{ tr('监听与协议参数（ASCII / Binary / UDP）', 'Listen & Protocol Settings (ASCII / Binary / UDP)') }}</span>
          <el-tag type="success" size="small">{{ tr('自动识别首字节 0x80=Binary', 'Auto-detect 0x80=Binary') }}</el-tag>
        </div>
        <el-form inline label-width="156px">
          <el-form-item :label="tr('监听地址', 'Listen Host')">
            <el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" />
          </el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 175px">
              <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')">
            <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 112px" />
          </el-form-item>
          <el-form-item :label="tr('最大单值字节', 'Max Value (B)')">
            <el-input-number v-model="config.maxValueBytes" :min="64" :step="1024" style="width: 145px" />
          </el-form-item>
          <el-form-item :label="tr('最大条目数', 'Max Items')">
            <el-input-number v-model="config.maxItems" :min="16" :max="1000000" style="width: 130px" />
          </el-form-item>
          <el-form-item :label="tr('空闲超时 (s)', 'Idle Timeout (s)')">
            <el-input-number v-model="config.idleTimeoutSec" :min="10" :max="7200" style="width: 120px" />
          </el-form-item>
          <el-form-item :label="tr('UDP 分片上限 (B)', 'UDP Max Datagram')">
            <el-input-number v-model="config.udpMaxDatagramBytes" :min="128" :max="65000" style="width: 130px" />
          </el-form-item>
          <el-form-item :label="tr('版本字符串', 'Version String')">
            <el-input v-model="config.versionString" class="mono" style="width: 185px" />
          </el-form-item>
          <el-form-item :label="tr('允许 flush_all', 'Allow flush_all')">
            <el-switch v-model="config.allowFlush" />
          </el-form-item>
          <el-form-item :label="tr('启动加载示例数据', 'Seed Demo Data')">
            <el-switch v-model="config.seedDemo" :disabled="running" />
          </el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
