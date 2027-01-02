<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('meters')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const meters = ref([])

const mediumOptions = computed(() => [
  { value: 0x02, label: tr('0x02 电表', '0x02 Electricity') },
  { value: 0x03, label: tr('0x03 燃气表', '0x03 Gas') },
  { value: 0x04, label: tr('0x04 热量表(回水)', '0x04 Heat: Outlet') },
  { value: 0x06, label: tr('0x06 热水表', '0x06 Hot Water') },
  { value: 0x07, label: tr('0x07 水表', '0x07 Water') },
  { value: 0x08, label: tr('0x08 热分配表', '0x08 H.C.A.') },
  { value: 0x0A, label: tr('0x0A 冷量表(回水)', '0x0A Cooling: Outlet') },
  { value: 0x0C, label: tr('0x0C 热量表(供水)', '0x0C Heat: Inlet') },
  { value: 0x16, label: tr('0x16 冷水表', '0x16 Cold Water') },
  { value: 0x18, label: tr('0x18 压力表', '0x18 Pressure') },
])

const difPresetOptions = computed(() => [
  { value: 0x01, label: tr('0x01 int8 (1B)', '0x01 int8 (1B)') },
  { value: 0x02, label: tr('0x02 int16 / CP16日期', '0x02 int16 / CP16 Date') },
  { value: 0x04, label: tr('0x04 int32 / CP32时间', '0x04 int32 / CP32 DT') },
  { value: 0x05, label: tr('0x05 real32 (float)', '0x05 real32 (float)') },
  { value: 0x0A, label: tr('0x0A 4位 BCD (2B)', '0x0A 4-digit BCD (2B)') },
  { value: 0x0C, label: tr('0x0C 8位 BCD (4B)', '0x0C 8-digit BCD (4B)') },
  { value: 0x0D, label: tr('0x0D 变长 ASCII', '0x0D LVAR ASCII') },
])

const opOptions = computed(() => [
  { value: 'SND_NKE', label: tr('SND_NKE 初始化 (0x40)', 'SND_NKE Init (0x40)') },
  { value: 'REQ_UD2', label: tr('REQ_UD2 抄表数据 (0x5B/7B)', 'REQ_UD2 Readout (0x5B/7B)') },
  { value: 'REQ_UD1', label: tr('REQ_UD1 告警状态 (0x5A/7A)', 'REQ_UD1 Alarm (0x5A/7A)') },
  { value: 'SND_UD', label: tr('SND_UD 用户数据 (0x53/73)', 'SND_UD User Data (0x53/73)') },
  { value: 'CI50', label: tr('CI=0x50 应用复位', 'CI=0x50 App Reset') },
  { value: 'CI51', label: tr('CI=0x51 修改主地址', 'CI=0x51 Data Send / Set Addr') },
  { value: 'CI52', label: tr('CI=0x52 二级地址选择', 'CI=0x52 Select Secondary') },
])

const errorCodeOptions = computed(() => [
  { value: '0x00', label: tr('0x00 未指定错误', '0x00 Unspecified') },
  { value: '0x01', label: tr('0x01 未实现 CI 域', '0x01 Unimplemented CI') },
  { value: '0x02', label: tr('0x02 缓冲过长截断', '0x02 Buffer too long') },
  { value: '0x03', label: tr('0x03 记录数过多', '0x03 Too many records') },
  { value: '0x04', label: tr('0x04 记录提前结束', '0x04 Premature end') },
  { value: '0x08', label: tr('0x08 应用忙', '0x08 Application busy') },
  { value: '0x09', label: tr('0x09 抄读次数超限', '0x09 Too many readouts') },
])

function defaultGovernance() {
  return {
    maxConnections: 16,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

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
  broadcastCount: 0,
  addrMismatchCnt: 0,
  csErrCount: 0,
  collisionCount: 0,
})

const config = reactive({
  transport: 'tcp',
  host: '0.0.0.0',
  port: 10001,
  portName: '',
  baudRate: 2400,
  dataBits: 8,
  parity: 'E',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  governance: defaultGovernance(),
})

const simTargets = computed(() => {
  const out = []
  for (const m of meters.value || []) {
    for (const r of m.records || []) {
      if ((r.dif & 0x0F) === 0x0D || (r.vif & 0x7F) === 0x6C || (r.vif & 0x7F) === 0x6D) continue
      out.push({
        value: `${m.primaryAddr}:${r.id}`,
        label: `A=${m.primaryAddr} ${r.id} (${r.name}${r.unit ? ' ' + r.unit : ''})`,
      })
    }
  }
  return out
})

const extraStats = computed(() => [
  { label: tr('表计数量', 'Meters'), value: meters.value.length, tone: 'ok' },
  { label: tr('广播帧', 'Broadcast'), value: stats.broadcastCount ?? 0 },
  { label: tr('地址不匹配', 'Addr Mismatch'), value: stats.addrMismatchCnt ?? 0, tone: (stats.addrMismatchCnt ?? 0) > 0 ? 'warn' : '' },
  { label: tr('校验/帧错', 'CS/Frame Err'), value: stats.csErrCount ?? 0, tone: (stats.csErrCount ?? 0) > 0 ? 'err' : '' },
  { label: tr('冲突模拟', 'Collisions'), value: stats.collisionCount ?? 0, tone: (stats.collisionCount ?? 0) > 0 ? 'warn' : '' },
])

const meterDialogVisible = ref(false)
const editMeter = reactive({
  id: '00000003',
  primaryAddr: 3,
  manufacturer: 'KAM',
  version: 1,
  medium: 0x07,
  accessNo: 0,
  status: 0,
  name: '',
  records: [],
})

function openAddMeter() {
  const nextAddr = (meters.value.reduce((mx, m) => Math.max(mx, Number(m.primaryAddr) || 0), 0) % 250) + 1
  Object.assign(editMeter, {
    id: String(10000000 + nextAddr).padStart(8, '0'),
    primaryAddr: nextAddr,
    manufacturer: 'ABB',
    version: 1,
    medium: 0x07,
    accessNo: 0,
    status: 0,
    name: tr(`新表计 #${nextAddr}`, `Meter #${nextAddr}`),
    records: [
      { id: 'volume', name: tr('累计体积', 'Volume'), dif: 0x0C, vif: 0x13, vife: 0, value: 12.345, textValue: '', unit: 'm³' },
    ],
  })
  meterDialogVisible.value = true
}

function openEditMeter(row) {
  Object.assign(editMeter, {
    id: row.id,
    primaryAddr: row.primaryAddr,
    manufacturer: row.manufacturer,
    version: row.version,
    medium: row.medium,
    accessNo: row.accessNo,
    status: row.status,
    name: row.name,
    records: Array.isArray(row.records) ? row.records.map((r) => ({ ...r })) : [],
  })
  meterDialogVisible.value = true
}

function addRecordRow() {
  editMeter.records.push({
    id: `rec_${editMeter.records.length + 1}`,
    name: tr('新数据项', 'New Record'),
    dif: 0x04,
    vif: 0x2B,
    vife: 0,
    value: 0,
    textValue: '',
    unit: 'W',
  })
}

async function commitMeter() {
  try {
    const payload = {
      ...editMeter,
      primaryAddr: Number(editMeter.primaryAddr) || 1,
      version: Number(editMeter.version) || 0,
      medium: Number(editMeter.medium) || 0,
      accessNo: Number(editMeter.accessNo) || 0,
      status: Number(editMeter.status) || 0,
      records: editMeter.records.map((r) => ({
        ...r,
        dif: Number(r.dif) || 0,
        vif: Number(r.vif) || 0,
        vife: Number(r.vife) || 0,
        value: Number(r.value) || 0,
      })),
    }
    applyData(await invoke('upsert_meter', payload), false)
    meterDialogVisible.value = false
    ElMessage.success(tr('表计已保存', 'Meter saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function deleteMeter(row) {
  try {
    applyData(await invoke('delete_meter', { id: row.id }), false)
    ElMessage.success(tr('表计已删除', 'Meter deleted'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function hexByte(v) {
  return '0x' + Number(v || 0).toString(16).toUpperCase().padStart(2, '0')
}

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist],
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(src.simRules) ? src.simRules.map((r) => ({ ...r })) : [],
  })
}

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 10001,
    baudRate: Number(config.baudRate) || 2400,
    dataBits: Number(config.dataBits) || 8,
    governance: {
      ...config.governance,
      responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    },
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.meters)) meters.value = p.meters
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', {
      path: configPath.value.trim(),
      config: buildConfigPayload(),
      meters: meters.value,
    }), false)
    ElMessage.success(tr('配置已保存并生效', 'Config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理/故障注入/仿真规则已生效', 'Governance/fault/sim rules applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Stats cleared')) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 M-Bus 配置文件', 'Select M-Bus Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('mbus-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload(), meters: meters.value }), false); ElMessage.success(tr('已另存为', 'Saved as')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('mbus:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 6px">
    <div class="muted" style="font-size: 11px; padding: 0 4px">
      {{ tr('M-Bus (EN 13757-2 / -3)：支持标准串口 FT 1.2（默认 2400 8E1）与 M-Bus-over-TCP 透明网关（默认端口 10001）；默认内置热量表 (#1) 与冷水表 (#2)。', 'M-Bus (EN 13757-2 / -3): Dual-mode Serial FT 1.2 (2400 8E1) & transparent TCP gateway (port 10001); preloaded with Heat Meter (#1) & Water Meter (#2).') }}
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('表计与数据记录', 'Meters & Records')" name="meters">
        <div class="section-card" style="margin-bottom: 0; height: 100%; display: flex; flex-direction: column">
          <div class="section-title">
            <span>{{ tr(`从站表计列表 (${meters.length} 块，支持主地址 1..250 与二级地址掩码通配选中)`, `Slave Meters (${meters.length}, primary 1..250 & secondary wildcard select)`) }}</span>
            <div class="toolbar-group">
              <el-button size="small" type="primary" :icon="Plus" @click="openAddMeter">{{ tr('新增表计', 'Add Meter') }}</el-button>
              <el-button size="small" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存配置', 'Save') }}</el-button>
            </div>
          </div>
          <el-table :data="meters" border stripe size="small" row-key="id" max-height="410">
            <el-table-column type="expand">
              <template #default="{ row }">
                <div style="padding: 6px 12px">
                  <el-table :data="row.records" border size="small">
                    <el-table-column prop="id" label="ID" width="96" class-name="mono" />
                    <el-table-column prop="name" :label="tr('名称', 'Name')" min-width="120" />
                    <el-table-column label="DIF" width="68" align="center" class-name="mono"><template #default="{ row: r }">{{ hexByte(r.dif) }}</template></el-table-column>
                    <el-table-column label="VIF" width="68" align="center" class-name="mono"><template #default="{ row: r }">{{ hexByte(r.vif) }}</template></el-table-column>
                    <el-table-column label="VIFE" width="68" align="center" class-name="mono"><template #default="{ row: r }">{{ r.vife ? hexByte(r.vife) : '—' }}</template></el-table-column>
                    <el-table-column :label="tr('当前值', 'Value')" min-width="110" align="right" class-name="mono">
                      <template #default="{ row: r }">{{ (r.dif & 0x0F) === 0x0D ? r.textValue : r.value }}</template>
                    </el-table-column>
                    <el-table-column prop="unit" :label="tr('单位', 'Unit')" width="84" align="center" />
                  </el-table>
                </div>
              </template>
            </el-table-column>
            <el-table-column prop="primaryAddr" :label="tr('主地址', 'Addr')" width="70" align="center" class-name="mono" />
            <el-table-column prop="id" :label="tr('表号 (BCD)', 'ID (BCD)')" width="104" class-name="mono" />
            <el-table-column prop="manufacturer" :label="tr('厂商', 'Mfg')" width="62" align="center" class-name="mono" />
            <el-table-column prop="mediumName" :label="tr('介质', 'Medium')" width="132" show-overflow-tooltip />
            <el-table-column prop="secondaryHex" :label="tr('二级地址 (16H)', 'Secondary (16H)')" min-width="160" class-name="mono" />
            <el-table-column prop="accessNo" :label="tr('访问号', 'Acc#')" width="68" align="center" class-name="mono" />
            <el-table-column :label="tr('选中', 'Sel')" width="64" align="center">
              <template #default="{ row }">
                <el-tag v-if="row.selected" size="small" type="success">{{ tr('已选', 'Yes') }}</el-tag>
                <span v-else class="muted">—</span>
              </template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="120" align="center">
              <template #default="{ row }">
                <el-button link type="primary" size="small" @click="openEditMeter(row)">{{ tr('编辑', 'Edit') }}</el-button>
                <el-button link type="danger" size="small" @click="deleteMeter(row)">{{ tr('删除', 'Delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
        <ServerConnStatsPane
          mode="dual"
          :transport="config.transport"
          :running="running"
          :listen-addr="listenAddr"
          :stats="stats"
          :conns="conns"
          :extra-stats="extraStats"
          :governance="config.governance"
          @reset-stats="resetStats"
          @disconnect-conn="disconnectConn"
          @save-governance="saveGovernance"
        />
      </el-tab-pane>

      <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
        <ServerFaultSimPane
          mode="dual"
          :transport="config.transport"
          :governance="config.governance"
          :op-options="opOptions"
          :error-code-options="errorCodeOptions"
          :sim-targets="simTargets"
          :show-sim="true"
          :target-placeholder="tr('主地址或空=全部', 'Primary addr or blank=all')"
          :sim-note="tr('目标格式为 <主地址>:<记录ID>（如 1:power、2:flow）或记录ID，周期自动更新 DIF/VIF 数值记录。', 'Target format: <primary>:<recordId> (e.g. 1:power, 2:flow) or recordId.')"
          @save-governance="saveGovernance"
        />
      </el-tab-pane>

      <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认 protocolSim/mbus-server.json', 'Default: protocolSim/mbus-server.json') }}</span>
          </div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
            <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
            <el-button :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
            <el-button :icon="FolderOpened" @click="browseCfg">{{ tr('打开', 'Open') }}</el-button>
            <el-button :icon="Download" @click="saveAsCfg">{{ tr('另存为', 'Save As') }}</el-button>
            <el-button @click="resetCfg">{{ tr('恢复默认', 'Restore Default') }}</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('传输通道（标准串口 2400 8E1 / TCP 透明网关默认 10001）', 'Transport (Serial 2400 8E1 / Transparent TCP port 10001)') }}</div>
          <el-form inline label-width="105px" style="margin-bottom: 6px">
            <el-form-item :label="tr('监听地址', 'Listen Addr')">
              <el-input v-model="config.host" :disabled="running || config.transport === 'serial'" style="width: 145px" class="mono" />
            </el-form-item>
            <el-form-item :label="tr('传输层', 'Transport')">
              <el-select v-model="config.transport" :disabled="running" style="width: 122px">
                <el-option value="tcp" label="TCP" />
                <el-option value="serial" :label="tr('串口 Serial', 'Serial')" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="config.transport === 'tcp'" :label="tr('端口', 'Port')">
              <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 112px" />
            </el-form-item>
          </el-form>
          <SerialConfigBar v-if="config.transport === 'serial'" :model-value="config" :disabled="running" show-timeout style="margin-bottom: 10px" />
          <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>

  <el-dialog v-model="meterDialogVisible" :title="tr('编辑 M-Bus 表计与数据记录', 'Edit M-Bus Meter & Records')" width="780px" destroy-on-close>
    <el-form :model="editMeter" label-width="100px" size="small" inline>
      <el-form-item :label="tr('表计名称', 'Name')"><el-input v-model="editMeter.name" style="width: 185px" /></el-form-item>
      <el-form-item :label="tr('主地址', 'Primary')"><el-input-number v-model="editMeter.primaryAddr" :min="0" :max="250" style="width: 96px" /></el-form-item>
      <el-form-item :label="tr('8位表号', 'ID BCD')"><el-input v-model="editMeter.id" maxlength="8" class="mono" style="width: 116px" /></el-form-item>
      <el-form-item :label="tr('厂商码', 'Mfg (3L)')"><el-input v-model="editMeter.manufacturer" maxlength="3" class="mono" style="width: 72px" /></el-form-item>
      <el-form-item :label="tr('介质', 'Medium')">
        <el-select v-model="editMeter.medium" style="width: 165px">
          <el-option v-for="o in mediumOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('版本', 'Version')"><el-input-number v-model="editMeter.version" :min="0" :max="255" style="width: 84px" /></el-form-item>
      <el-form-item :label="tr('状态字节', 'Status')"><el-input-number v-model="editMeter.status" :min="0" :max="255" style="width: 84px" /></el-form-item>
    </el-form>

    <div class="section-title" style="margin-top: 8px">
      <span>{{ tr('可变数据记录 (DIF / VIF / VIFE)', 'Variable Data Records (DIF / VIF / VIFE)') }}</span>
      <el-button size="small" :icon="Plus" @click="addRecordRow">{{ tr('新增记录', 'Add Record') }}</el-button>
    </div>
    <el-table :data="editMeter.records" border size="small" max-height="260">
      <el-table-column label="ID" width="90"><template #default="{ row }"><el-input v-model="row.id" size="small" class="mono" /></template></el-table-column>
      <el-table-column :label="tr('名称', 'Name')" width="110"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
      <el-table-column label="DIF" width="132">
        <template #default="{ row }">
          <el-select v-model="row.dif" size="small" filterable allow-create default-first-option style="width: 100%" @change="(v) => { row.dif = Number(v) }">
            <el-option v-for="p in difPresetOptions" :key="p.value" :value="p.value" :label="p.label" />
          </el-select>
        </template>
      </el-table-column>
      <el-table-column label="VIF (dec)" width="82"><template #default="{ row }"><el-input-number v-model="row.vif" :min="0" :max="255" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
      <el-table-column label="VIFE" width="66"><template #default="{ row }"><el-input-number v-model="row.vife" :min="0" :max="255" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
      <el-table-column :label="tr('数值 / 文本', 'Value / Text')" min-width="110">
        <template #default="{ row }">
          <el-input v-if="(row.dif & 0x0F) === 0x0D" v-model="row.textValue" size="small" />
          <el-input-number v-else v-model="row.value" :controls="false" size="small" style="width: 100%" />
        </template>
      </el-table-column>
      <el-table-column :label="tr('单位', 'Unit')" width="68"><template #default="{ row }"><el-input v-model="row.unit" size="small" /></template></el-table-column>
      <el-table-column width="44" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="editMeter.records.splice($index, 1)" /></template></el-table-column>
    </el-table>

    <template #footer>
      <el-button @click="meterDialogVisible = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="commitMeter">{{ tr('保存表计', 'Save Meter') }}</el-button>
    </template>
  </el-dialog>
</template>
