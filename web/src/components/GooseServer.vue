<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete, Edit, Promotion, Lightning } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import L2AdapterBar from './L2AdapterBar.vue'

defineProps({ running: Boolean })
const tab = ref('cbs')
const configPath = ref('')
const listenAddr = ref('')
const cbs = ref([])
const conns = ref([])
const burstCount = ref(0)
const heartbeatCount = ref(0)

const stats = reactive({
  startedAt: '', uptimeSec: 0, activeConns: 0, totalRx: 0, totalTx: 0, rxBytes: 0, txBytes: 0,
  totalErrors: 0, droppedFrames: 0, rejectedConns: 0, faultHits: 0, lastSummary: '',
})

function defaultGovernance() {
  return {
    maxConnections: 16, ipWhitelistEnabled: false, ipWhitelist: ['127.0.0.1', '::1'], ipWhitelistText: '127.0.0.1\n::1',
    responseDelayMs: 0, disabledOps: [], faultRules: [], simRules: [],
  }
}

const config = reactive({
  transport: 'l2',
  host: '127.0.0.1',
  port: 10288,
  l2Adapter: '',
  l2Mac: '',
  controlBlocks: [],
  governance: defaultGovernance(),
})

const dataTypes = computed(() => [
  { value: 'boolean', label: tr('Boolean (布尔)', 'Boolean') },
  { value: 'bitstring', label: tr('BitString (位串/双点)', 'BitString (Dbpos/Q)') },
  { value: 'int', label: tr('Int (有符号整数)', 'Int (Signed)') },
  { value: 'uint', label: tr('Uint (无符号整数)', 'Uint (Unsigned)') },
  { value: 'float', label: 'Float32' },
  { value: 'float64', label: 'Float64' },
  { value: 'octetstring', label: tr('OctetString (HEX)', 'OctetString (HEX)') },
  { value: 'visiblestring', label: tr('VisibleString (ASCII)', 'VisibleString (ASCII)') },
  { value: 'mmsstring', label: tr('MMSString (UTF-8)', 'MMSString (UTF-8)') },
  { value: 'binarytime', label: tr('BinaryTime (4/6B HEX)', 'BinaryTime (4/6B HEX)') },
  { value: 'utctime', label: 'UTCTime (8B)' },
  { value: 'struct', label: tr('Struct (结构体 JSON)', 'Struct (JSON)') },
  { value: 'array', label: tr('Array (数组 JSON)', 'Array (JSON)') },
])

const opOptions = computed(() => [
  { value: 'PUBLISH', label: tr('PUBLISH (全部发布)', 'PUBLISH (All)') },
  { value: 'CHANGE', label: tr('CHANGE (变位突发)', 'CHANGE (State burst)') },
  { value: 'HEARTBEAT', label: tr('HEARTBEAT (稳态重发/心跳)', 'HEARTBEAT (Retrans/HB)') },
])

const errorCodeOptions = computed(() => [
  { value: 'wrong_stnum', label: tr('wrong_stnum (stNum+5 跳号)', 'wrong_stnum (stNum+5 gap)') },
  { value: 'bad_stnum_ooo', label: tr('bad_stnum_ooo (stNum-1 乱序)', 'bad_stnum_ooo (stNum-1 OOO)') },
  { value: 'bad_sqnum', label: tr('bad_sqnum (sqNum+5 跳号)', 'bad_sqnum (sqNum+5 gap)') },
  { value: 'wrong_confrev', label: tr('wrong_confrev (confRev+99)', 'wrong_confrev (confRev+99)') },
  { value: 'simulation', label: tr('simulation (simulation=true)', 'simulation (simulation=true)') },
  { value: 'ndscom', label: tr('ndscom (ndsCom=true)', 'ndscom (ndsCom=true)') },
  { value: 'bad_length', label: tr('bad_length (Length+40)', 'bad_length (Length+40)') },
  { value: 'corrupt_ber', label: tr('corrupt_ber (破坏 BER 载荷)', 'corrupt_ber (Corrupt BER)') },
])

const extraStats = computed(() => [
  { label: tr('控制块总数', 'Control Blocks'), value: cbs.value.length, tone: 'ok' },
  { label: tr('变位突发 (Burst)', 'State Bursts'), value: burstCount.value, tone: 'ok' },
  { label: tr('重发/心跳 (HB)', 'Heartbeats'), value: heartbeatCount.value },
])

const simTargets = computed(() => {
  const out = []
  for (const cb of config.controlBlocks || []) {
    const entries = Array.isArray(cb.entries) ? cb.entries : []
    entries.forEach((dv, idx) => {
      if (['boolean', 'bitstring', 'int', 'uint', 'float', 'float64'].includes(String(dv.type).toLowerCase())) {
        out.push({ value: `${cb.id}:${idx}`, label: `${cb.name || cb.id} [${idx}] ${dv.name || dv.type}` })
      }
    })
  }
  return out
})

const editDialog = ref(false)
const editTargetId = ref('')
const editTargetName = ref('')
const editRows = ref([])
const editTriggerBurst = ref(true)

function fmtAppId(n) {
  return '0x' + Number(n || 0).toString(16).toUpperCase().padStart(4, '0')
}

function syncGovFromServer(gov) {
  const g = gov || {}
  const wl = Array.isArray(g.ipWhitelist) ? g.ipWhitelist : ['127.0.0.1', '::1']
  Object.assign(config.governance, {
    maxConnections: Number(g.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: [...wl],
    ipWhitelistText: wl.join('\n'),
    responseDelayMs: Number(g.responseDelayMs) || 0,
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(g.simRules) ? g.simRules.map((r) => ({ ...r })) : [],
  })
}

function buildGovernancePayload() {
  const g = config.governance
  const wl = String(g.ipWhitelistText ?? '').split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)
  return {
    maxConnections: Number(g.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: wl,
    responseDelayMs: Math.max(0, Number(g.responseDelayMs) || 0),
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(g.simRules) ? g.simRules.map((r) => ({ ...r })) : [],
  }
}

function buildConfigPayload() {
  return {
    transport: config.transport,
    host: config.host,
    port: Number(config.port) || 10288,
    l2Adapter: config.l2Adapter,
    l2Mac: config.l2Mac,
    controlBlocks: (config.controlBlocks || []).map((cb) => ({
      ...cb,
      appId: Number(cb.appId || 0),
      vlanPrio: Number(cb.vlanPrio || 0),
      vlanId: Number(cb.vlanId || 0),
      confRev: Number(cb.confRev || 1),
      minTimeMs: Number(cb.minTimeMs || 50),
      maxTimeMs: Number(cb.maxTimeMs || 1000),
      entries: Array.isArray(cb.entries) ? cb.entries.map((e) => ({ ...e })) : [],
    })),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyCfg(c) {
  if (!c) return
  const { governance, controlBlocks, ...rest } = c
  Object.assign(config, rest)
  config.controlBlocks = Array.isArray(controlBlocks) ? controlBlocks.map((cb) => ({
    ...cb,
    entries: Array.isArray(cb.entries) ? cb.entries.map((e) => ({ ...e })) : [],
  })) : []
  syncGovFromServer(governance)
}

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot')
  if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  cbs.value = Array.isArray(s.controlBlocks) ? s.controlBlocks : []
  conns.value = Array.isArray(s.conns) ? s.conns : []
  burstCount.value = Number(s.burstCount || 0)
  heartbeatCount.value = Number(s.heartbeatCnt || 0)
  if (s.stats) Object.assign(stats, s.stats)
}

async function onTrip(row) {
  try {
    await invoke('trip_cb', { id: row.id, entryIndex: 0 })
    ElMessage.success(tr(`已触发 ${row.name || row.id} 变位突发 (stNum+1, sqNum=0)`, `Triggered state change burst on ${row.name || row.id} (stNum+1, sqNum=0)`))
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onPublishNow(row, bumpStNum) {
  try {
    await invoke('publish_now', { id: row.id, bumpStNum })
    await loadSnapshot(false)
    ElMessage.success(bumpStNum ? tr('已触发新状态突发', 'Triggered new state burst') : tr('已立即重发一帧', 'Sent immediate retransmission'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onToggleEnabled(row, val) {
  try {
    cbs.value = await invoke('set_cb_enabled', { id: row.id, enabled: val })
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onBumpConfRev(row) {
  try {
    const res = await invoke('bump_conf_rev', { id: row.id })
    await loadSnapshot(false)
    ElMessage.success(tr(`confRev 已递增为 ${res?.confRev}`, `confRev bumped to ${res?.confRev}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function openEntryEditor(row) {
  editTargetId.value = row.id
  editTargetName.value = `${row.name || row.id} (${row.gocbRef})`
  editTriggerBurst.value = true
  editRows.value = (row.entries || []).map((dv) => ({
    name: dv.name || '',
    type: dv.type || 'boolean',
    value: dv.value || '',
    quality: dv.quality || '',
    childrenJson: Array.isArray(dv.children) ? JSON.stringify(dv.children, null, 0) : '',
  }))
  editDialog.value = true
}

function addEditEntry() {
  editRows.value.push({ name: `Entry${editRows.value.length}`, type: 'boolean', value: 'false', quality: '', childrenJson: '' })
}

async function saveEntries() {
  try {
    const entries = editRows.value.map((r) => {
      const item = { name: r.name, type: r.type, value: r.value }
      if (r.quality) item.quality = r.quality
      if (r.type === 'struct' || r.type === 'array') {
        item.children = r.childrenJson ? JSON.parse(r.childrenJson) : []
        item.value = ''
      }
      return item
    })
    cbs.value = await invoke('update_cb_entries', {
      id: editTargetId.value,
      entries,
      triggerBurst: editTriggerBurst.value,
    })
    editDialog.value = false
    await loadSnapshot(true)
    ElMessage.success(tr('数据集 allData 已更新', 'allData entries updated'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGovFromServer(s.config.governance)
    if (s?.stats) Object.assign(stats, s.stats)
    ElMessage.success(tr('治理与仿真规则已保存并生效', 'Governance & simulation rules saved and active'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() {
  try {
    const s = await invoke('reset_stats')
    if (s?.stats) Object.assign(stats, s.stats)
    if (Array.isArray(s?.conns)) conns.value = s.conns
    burstCount.value = Number(s?.burstCount || 0)
    heartbeatCount.value = Number(s?.heartbeatCnt || 0)
    ElMessage.success(tr('统计已清零', 'Stats reset'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSave() {
  try {
    await invoke('update_config', buildConfigPayload())
    await loadSnapshot(true)
    ElMessage.success(tr('已保存 goose-server.json', 'Saved goose-server.json'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReset() {
  try {
    applyCfg(await invoke('reset_config'))
    ElMessage.success(tr('已恢复默认配置', 'Default config restored'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addCB() {
  const idx = config.controlBlocks.length + 1
  config.controlBlocks.push({
    id: `cb-${Date.now().toString(36)}`,
    enabled: true,
    name: `GoCB #${idx}`,
    gocbRef: `IED1_LD0/LLN0$GO$gocb${idx}`,
    datSet: `IED1_LD0/LLN0$ds${idx}`,
    goID: `IED1_GOOSE_${idx}`,
    appId: idx,
    dstMac: `01:0C:CD:01:00:${idx.toString(16).toUpperCase().padStart(2, '0')}`,
    useVlan: true,
    vlanPrio: 4,
    vlanId: 0,
    confRev: 1,
    simulation: false,
    ndsCom: false,
    minTimeMs: 50,
    maxTimeMs: 1000,
    entries: [{ name: `Point${idx}`, type: 'boolean', value: 'false' }],
  })
}

function displayEntry(dv) {
  if (dv.type === 'struct') return `{${(dv.children || []).map(displayEntry).join(', ')}}`
  if (dv.type === 'array') return `[${(dv.children || []).map(displayEntry).join(', ')}]`
  if (dv.type === 'bitstring') return `b'${dv.value}'`
  return dv.value
}

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('goose:server_cbs', (l) => { if (Array.isArray(l)) cbs.value = l }))
  timer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('发布控制块 (GoCB)', 'Control Blocks (GoCB)')" name="cbs">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('发布控制块', 'Control Blocks') }}</div><div class="stat-val ok">{{ cbs.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('总发送帧 (TX)', 'Total TX Frames') }}</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('变位突发 / 心跳', 'Bursts / Heartbeats') }}</div><div class="stat-val">{{ burstCount }} / {{ heartbeatCount }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('丢弃 / 故障命中', 'Dropped / Faults') }}</div><div class="stat-val" :class="(stats.droppedFrames || stats.faultHits) ? 'warn' : ''">{{ stats.droppedFrames }} / {{ stats.faultHits }}</div></div>
      </div>

      <div class="toolbar">
        <span class="muted mono">
          {{ tr('通道', 'Channel') }}: {{ listenAddr || (config.transport === 'l2' ? `l2://0x88B8 (${config.l2Adapter || tr('未选网卡', 'no NIC')})` : `udp-sim://${config.host}:${config.port}`) }}
          <el-tag size="small" :type="config.transport === 'l2' ? 'success' : 'warning'" style="margin-left: 6px">
            {{ config.transport === 'l2' ? 'L2 0x88B8 (Npcap)' : tr('UDP 回环仿真', 'UDP Loopback Sim') }}
          </el-tag>
        </span>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
      </div>

      <el-table :data="cbs" border stripe size="small" max-height="360" :empty-text="tr('未配置控制块', 'No control blocks configured')">
        <el-table-column :label="tr('启用', 'On')" width="52" align="center">
          <template #default="{ row }"><el-switch :model-value="row.enabled" size="small" @change="(v) => onToggleEnabled(row, v)" /></template>
        </el-table-column>
        <el-table-column :label="tr('控制块 / gocbRef', 'Control Block / gocbRef')" min-width="195">
          <template #default="{ row }">
            <div style="font-weight: 600">{{ row.name || row.id }}</div>
            <div class="muted mono" style="font-size: 11px">{{ row.gocbRef }}</div>
          </template>
        </el-table-column>
        <el-table-column label="APPID / MAC / VLAN" width="165" class-name="mono">
          <template #default="{ row }">
            <div>{{ fmtAppId(row.appId) }} → {{ row.dstMac }}</div>
            <div class="muted" style="font-size: 11px">{{ row.useVlan ? `VLAN P${row.vlanPrio}/VID=${row.vlanId}` : tr('无 VLAN', 'No VLAN') }}</div>
          </template>
        </el-table-column>
        <el-table-column label="st / sq / rev" width="106" align="center" class-name="mono">
          <template #default="{ row }">{{ row.stNum }} / {{ row.sqNum }} / r{{ row.confRev }}</template>
        </el-table-column>
        <el-table-column label="T1 / T0 / TAL" width="122" align="center" class-name="mono">
          <template #default="{ row }">{{ row.minTimeMs }}/{{ row.maxTimeMs }}/{{ row.lastTalMs || '-' }}ms</template>
        </el-table-column>
        <el-table-column :label="tr('allData 预览', 'allData Preview')" min-width="190">
          <template #default="{ row }">
            <div class="mono" style="font-size: 11px; white-space: normal; word-break: break-all">
              {{ (row.entries || []).slice(0, 4).map((e) => `${e.name ? e.name + '=' : ''}${displayEntry(e)}`).join(' | ') }}
              <span v-if="(row.entries || []).length > 4" class="muted"> (+{{ row.entries.length - 4 }})</span>
            </div>
          </template>
        </el-table-column>
        <el-table-column :label="tr('操作', 'Actions')" width="250" fixed="right">
          <template #default="{ row }">
            <el-button size="small" :type="row.tripped ? 'warning' : 'danger'" :icon="Lightning" @click="onTrip(row)">
              {{ row.tripped ? tr('复归', 'Reset') : tr('跳闸', 'Trip') }}
            </el-button>
            <el-button size="small" :icon="Edit" @click="openEntryEditor(row)">{{ tr('数据', 'Data') }}</el-button>
            <el-button size="small" link type="primary" :icon="Promotion" @click="onPublishNow(row, false)">{{ tr('重发', 'TX') }}</el-button>
            <el-button size="small" link @click="onBumpConfRev(row)">rev++</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="listenAddr || (config.transport === 'l2' ? 'l2://0x88B8' : `udp-sim://${config.host}:${config.port}`)"
        :stats="stats"
        :conns="conns"
        :identity-label="tr('目标组播 MAC / UDP 对端', 'Multicast MAC / UDP Peer')"
        :extra-stats="extraStats"
        :show-access-control="false"
        :can-disconnect="false"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('gocbRef / 0x0001 / MAC 或空=全部', 'gocbRef / 0x0001 / MAC or empty')"
        :sim-targets="simTargets"
        :show-auto-push="true"
        :sim-note="tr('启用 Auto Push 时，数值变化会触发 stNum+1 / sqNum=0 指数突发重发；否则仅更新下一次心跳值。', 'With Auto Push enabled, value changes trigger stNum+1 / sqNum=0 burst retransmission; otherwise updated on next heartbeat.')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar">
        <span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'goose-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" @click="onReset">{{ tr('恢复默认', 'Reset Defaults') }}</el-button>
          <el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button>
        </div>
      </div>

      <div class="section-card">
        <el-form size="small" :inline="true" label-width="115px">
          <el-form-item :label="tr('传输模式', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 210px">
              <el-option value="l2" label="L2 0x88B8 (Npcap)" />
              <el-option value="udp-sim" :label="tr('UDP 回环仿真 (10288)', 'UDP Loopback Sim (10288)')" />
            </el-select>
          </el-form-item>
          <template v-if="config.transport === 'udp-sim'">
            <el-form-item :label="tr('目标地址', 'Target Host')"><el-input v-model="config.host" :disabled="running" style="width: 135px" /></el-form-item>
            <el-form-item :label="tr('仿真端口', 'Sim Port')"><el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" /></el-form-item>
          </template>
          <el-form-item v-if="config.transport === 'udp-sim'" :label="tr('虚拟源 MAC', 'Virtual Src MAC')"><el-input v-model="config.l2Mac" :disabled="running" class="mono" style="width: 155px" placeholder="02:61:85:00:00:01" /></el-form-item>
        </el-form>
        <L2AdapterBar v-if="config.transport === 'l2'" v-model:adapter="config.l2Adapter" v-model:mac="config.l2Mac" :disabled="running" style="margin-top: 6px" />
        <div v-if="config.transport === 'udp-sim'" class="muted" style="margin-top: 6px; font-size: 11px">
          {{ tr('提示：UDP 回环仿真用于无 Npcap 驱动/CI 测试，UDP 载荷内封装完整 Ethernet II / 802.1Q 0x88B8 原始帧。', 'Note: UDP Loopback Sim is for environments without Npcap/CI; UDP payload wraps the full Ethernet II / 802.1Q 0x88B8 frame.') }}
        </div>
      </div>

      <div class="toolbar" style="margin-top: 8px">
        <span class="section-title">{{ tr('GOOSE 控制块列表', 'GOOSE Control Blocks') }}</span>
        <el-button size="small" :icon="Plus" @click="addCB">{{ tr('新增控制块', 'Add CB') }}</el-button>
      </div>
      <el-table :data="config.controlBlocks" border stripe size="small" max-height="260">
        <el-table-column type="index" label="#" width="38" align="center" />
        <el-table-column :label="tr('名称', 'Name')" min-width="115"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column label="gocbRef" min-width="175"><template #default="{ row }"><el-input v-model="row.gocbRef" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="datSet" min-width="145"><template #default="{ row }"><el-input v-model="row.datSet" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="goID" min-width="120"><template #default="{ row }"><el-input v-model="row.goID" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="APPID" width="84"><template #default="{ row }"><el-input-number v-model="row.appId" :min="0" :max="65535" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
        <el-table-column :label="tr('组播 MAC', 'Dst MAC')" width="142"><template #default="{ row }"><el-input v-model="row.dstMac" size="small" class="mono" /></template></el-table-column>
        <el-table-column label="VLAN" width="54" align="center"><template #default="{ row }"><el-checkbox v-model="row.useVlan" /></template></el-table-column>
        <el-table-column label="PCP" width="60"><template #default="{ row }"><el-input-number v-model="row.vlanPrio" :min="0" :max="7" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
        <el-table-column label="VID" width="66"><template #default="{ row }"><el-input-number v-model="row.vlanId" :min="0" :max="4095" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
        <el-table-column label="rev" width="58"><template #default="{ row }"><el-input-number v-model="row.confRev" :min="1" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
        <el-table-column label="T1(ms)" width="70"><template #default="{ row }"><el-input-number v-model="row.minTimeMs" :min="1" :max="60000" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
        <el-table-column label="T0(ms)" width="74"><template #default="{ row }"><el-input-number v-model="row.maxTimeMs" :min="1" :max="60000" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
        <el-table-column label="Sim" width="46" align="center"><template #default="{ row }"><el-checkbox v-model="row.simulation" /></template></el-table-column>
        <el-table-column label="Nds" width="46" align="center"><template #default="{ row }"><el-checkbox v-model="row.ndsCom" /></template></el-table-column>
        <el-table-column width="46" align="center"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.controlBlocks.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="editDialog" :title="`${tr('编辑 allData 数据集', 'Edit allData Entries')} — ${editTargetName}`" width="760px">
    <div class="toolbar">
      <el-checkbox v-model="editTriggerBurst">{{ tr('保存后立即触发变位突发 (stNum+1, sqNum=0)', 'Trigger state-change burst on save (stNum+1, sqNum=0)') }}</el-checkbox>
      <el-button size="small" :icon="Plus" @click="addEditEntry">{{ tr('新增条目', 'Add Entry') }}</el-button>
    </div>
    <el-table :data="editRows" border size="small" max-height="360">
      <el-table-column type="index" label="#" width="38" align="center" />
      <el-table-column :label="tr('名称 (可选)', 'Name (opt.)')" width="150"><template #default="{ row }"><el-input v-model="row.name" size="small" class="mono" /></template></el-table-column>
      <el-table-column :label="tr('类型', 'Type')" width="155">
        <template #default="{ row }">
          <el-select v-model="row.type" size="small" style="width: 100%">
            <el-option v-for="dt in dataTypes" :key="dt.value" :value="dt.value" :label="dt.label" />
          </el-select>
        </template>
      </el-table-column>
      <el-table-column :label="tr('值 / 子节点 JSON', 'Value / Children JSON')" min-width="210">
        <template #default="{ row }">
          <el-input v-if="row.type === 'struct' || row.type === 'array'" v-model="row.childrenJson" size="small" class="mono" placeholder='[{"type":"boolean","value":"true"}]' />
          <el-input v-else v-model="row.value" size="small" class="mono" />
        </template>
      </el-table-column>
      <el-table-column :label="tr('品质 (UTC)', 'Q (UTC)')" width="84"><template #default="{ row }"><el-input v-model="row.quality" size="small" class="mono" placeholder="0x0A" /></template></el-table-column>
      <el-table-column width="44" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="editRows.splice($index, 1)" /></template></el-table-column>
    </el-table>
    <template #footer>
      <el-button @click="editDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="saveEntries">{{ tr('保存并生效', 'Save & Apply') }}</el-button>
    </template>
  </el-dialog>
</template>
