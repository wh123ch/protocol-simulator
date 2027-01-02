<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Refresh, DocumentChecked, FolderOpened, Download, Delete, Warning } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('luminaires')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const initMode = ref(false)
const searchAddr = ref('0x000000')
const conns = ref([])
const luminaires = ref([])
const device = reactive({
  shortAddr: 0,
  name: 'PushButton Panel (Part 103)',
  version: 2,
  numberOfInstances: 2,
  dtr0: 0,
  dtr1: 0,
  dtr2: 0,
  randomAddr: 0,
  resetState: false,
  powerCycleSeen: true,
  inputError: false,
  appCtrlError: false,
})

const opOptions = computed(() => [
  { value: 'DAPC', label: tr('DAPC 直接弧光亮度控制', 'DAPC Direct Arc Power') },
  { value: 'OFF', label: tr('OFF 关灯', 'OFF') },
  { value: 'RECALL_MAX', label: tr('RECALL_MAX 最大亮度', 'RECALL_MAX') },
  { value: 'RECALL_MIN', label: tr('RECALL_MIN 最小亮度', 'RECALL_MIN') },
  { value: 'GOTO_SCENE', label: tr('GOTO_SCENE 切换场景', 'GOTO_SCENE') },
  { value: 'RESET', label: tr('RESET 复位', 'RESET') },
  { value: 'SET_SCENE', label: tr('SET_SCENE 设置场景', 'SET_SCENE') },
  { value: 'ADD_GROUP', label: tr('ADD_GROUP 加入组', 'ADD_GROUP') },
  { value: 'QUERY_STATUS', label: tr('QUERY_STATUS 状态查询', 'QUERY_STATUS') },
  { value: 'QUERY_ACTUAL', label: tr('QUERY_ACTUAL 当前亮度', 'QUERY_ACTUAL') },
  { value: 'QUERY_MAX', label: tr('QUERY_MAX 最大亮度', 'QUERY_MAX') },
  { value: 'QUERY_MIN', label: tr('QUERY_MIN 最小亮度', 'QUERY_MIN') },
  { value: 'QUERY_PRESENT', label: tr('QUERY_PRESENT 在线查询', 'QUERY_PRESENT') },
  { value: 'INITIALISE', label: tr('INITIALISE 初始化编址', 'INITIALISE') },
  { value: 'COMPARE', label: tr('COMPARE 随机地址比较', 'COMPARE') },
  { value: 'P103_Q_STATUS', label: tr('Part 103 设备状态查询', 'Part 103 Query Device Status') },
])

const errorCodeOptions = computed(() => [
  { value: '0xFF', label: tr('0xFF (YES / MASK)', '0xFF (YES / MASK)') },
  { value: '0xEE', label: tr('0xEE 自定义异常字节', '0xEE Custom Fault Byte') },
  { value: '0x02', label: tr('0x02 模拟光源故障位', '0x02 Lamp Failure Bit') },
  { value: '0x00', label: tr('0x00 空字节', '0x00 Zero Byte') },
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
  cmdCount: 0,
  queryCount: 0,
  collisionCnt: 0,
  twiceDropCnt: 0,
  csErrCnt: 0,
})

const config = reactive({
  transport: 'tcp',
  host: '0.0.0.0',
  port: 50200,
  portName: '',
  baudRate: 9600,
  dataBits: 8,
  parity: 'N',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  strictSendTwice: true,
  sendTwiceWindowMs: 100,
  governance: defaultGovernance(),
})

const simTargets = computed(() => {
  const out = []
  for (const l of luminaires.value || []) {
    out.push({ value: l.id, label: `${l.name} (A=${l.shortAddr >= 0 ? l.shortAddr : 'Unaddr'})` })
    out.push({ value: `fail:${l.id}`, label: tr(`光源故障 ${l.name}`, `Lamp Fail ${l.name}`) })
  }
  return out
})

const extraStats = computed(() => [
  { label: tr('控制 / 查询', 'Cmd / Query'), value: `${stats.cmdCount ?? 0} / ${stats.queryCount ?? 0}` },
  { label: tr('编址模式', 'Init Mode'), value: initMode.value ? tr('进行中', 'Active') : tr('空闲', 'Idle'), tone: initMode.value ? 'ok' : '' },
  { label: tr('多机碰撞', 'Collisions'), value: stats.collisionCnt ?? 0, tone: (stats.collisionCnt ?? 0) > 0 ? 'warn' : '' },
  { label: tr('发两次拦截', 'Send-Twice Wait'), value: stats.twiceDropCnt ?? 0 },
  { label: tr('校验/帧错', 'XOR / Line Err'), value: stats.csErrCnt ?? 0, tone: (stats.csErrCnt ?? 0) > 0 ? 'err' : '' },
])

const editDialog = ref(false)
const editLum = reactive({
  id: '',
  name: '',
  shortAddr: 0,
  deviceType: 6,
  actualLevel: 128,
  maxLevel: 254,
  minLevel: 1,
  physicalMin: 1,
  powerOnLevel: 254,
  systemFailureLevel: 254,
  fadeTime: 3,
  fadeRate: 7,
  randomAddr: 0x112233,
  groups: [],
  scenes: Array(16).fill(255),
})

function openAddLuminaire() {
  const next = luminaires.value.length
  Object.assign(editLum, {
    id: `lum-${Date.now().toString(36)}`,
    name: tr(`新灯具 ${next + 1}`, `Luminaire ${next + 1}`),
    shortAddr: Math.min(next, 63),
    deviceType: 6,
    actualLevel: 128,
    maxLevel: 254,
    minLevel: 1,
    physicalMin: 1,
    powerOnLevel: 254,
    systemFailureLevel: 254,
    fadeTime: 3,
    fadeRate: 7,
    randomAddr: Math.floor(Math.random() * 0xFFFFFF),
    groups: [0],
    scenes: Array(16).fill(255),
  })
  editDialog.value = true
}

function openEditLuminaire(row) {
  Object.assign(editLum, {
    ...row,
    groups: Array.isArray(row.groups) ? [...row.groups] : [],
    scenes: Array.isArray(row.scenes) ? [...row.scenes] : Array(16).fill(255),
  })
  editDialog.value = true
}

async function commitLuminaire() {
  try {
    applyData(await invoke('upsert_luminaire', { ...editLum }), false)
    editDialog.value = false
    ElMessage.success(tr('灯具已保存', 'Luminaire saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function deleteLuminaire(row) {
  try {
    applyData(await invoke('delete_luminaire', { id: row.id }), false)
    ElMessage.success(tr('灯具已删除', 'Luminaire deleted'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function setLevel(row, lvl) {
  try {
    applyData(await invoke('set_luminaire_level', { id: row.id, level: Number(lvl) }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function toggleFail(row) {
  try {
    applyData(await invoke('toggle_lamp_failure', { id: row.id, failed: !row.lampFailure }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function toggleGroup(row, g) {
  const member = !row.groups?.includes(g)
  try {
    applyData(await invoke('set_luminaire_group', { id: row.id, group: g, member }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function setScene(row, s, val) {
  try {
    applyData(await invoke('set_luminaire_scene', { id: row.id, scene: s, level: Number(val) }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function randomiseAll() {
  try {
    applyData(await invoke('randomise_addresses'), false)
    ElMessage.success(tr('已重新生成全部 24 位随机地址', 'Randomised all 24-bit search addresses'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function bulbStyle(row) {
  if (row.lampFailure) {
    return { background: '#fee2e2', borderColor: '#ef4444', boxShadow: 'none' }
  }
  const pct = row.lampOn ? Math.max(0, Math.min(100, row.brightnessPct || 0)) : 0
  if (pct <= 0) {
    return { background: '#1f2937', borderColor: '#4b5563', boxShadow: 'none' }
  }
  const alpha = (0.25 + (pct / 100) * 0.75).toFixed(2)
  const glow = Math.round((pct / 100) * 18)
  return {
    background: `rgba(253, 224, 71, ${alpha})`,
    borderColor: '#eab308',
    boxShadow: `0 0 ${glow}px rgba(250, 204, 21, ${alpha})`,
  }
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
    port: Number(config.port) || 50200,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    sendTwiceWindowMs: Number(config.sendTwiceWindowMs) || 100,
    governance: {
      ...config.governance,
      maxConnections: Number(config.governance.maxConnections) || 16,
      responseDelayMs: Number(config.governance.responseDelayMs) || 0,
      ipWhitelist: (config.governance.ipWhitelistText || '').split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean),
    },
  }
}
defineExpose({ buildConfigPayload })

function applyData(d, includeConfig = false) {
  if (!d) return
  if (d.listenAddr !== undefined) listenAddr.value = d.listenAddr
  if (d.configPath !== undefined) configPath.value = d.configPath
  if (d.defaultConfigPath !== undefined) defaultConfigPath.value = d.defaultConfigPath
  if (d.initMode !== undefined) initMode.value = Boolean(d.initMode)
  if (d.searchAddr !== undefined) searchAddr.value = d.searchAddr
  if (Array.isArray(d.conns)) conns.value = d.conns
  if (Array.isArray(d.luminaires)) luminaires.value = d.luminaires
  if (d.device) Object.assign(device, d.device)
  if (d.stats) Object.assign(stats, d.stats)
  if (includeConfig && d.config) {
    Object.assign(config, { ...d.config, governance: defaultGovernance() })
    syncGov(d.config.governance)
    config.governance.ipWhitelistText = (config.governance.ipWhitelist || []).join('\n')
  }
}

async function saveConfigFile(targetPath = '') {
  try {
    const payload = buildConfigPayload()
    applyData(await invoke('save_config_file', {
      path: targetPath,
      config: payload,
      luminaires: luminaires.value,
      device: { ...device },
    }), true)
    ElMessage.success(tr('配置已保存并应用', 'Config saved & applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveConfigAs() {
  try {
    const p = await pickSaveFile(tr('另存 DALI-2 配置', 'Save DALI-2 Config As'), 'dali2-server.json')
    if (p) await saveConfigFile(p)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function openConfigFile() {
  try {
    const p = await pickOpenFile(tr('打开 DALI-2 配置', 'Open DALI-2 Config'))
    if (!p) return
    applyData(await invoke('load_config_file', { path: p }), true)
    ElMessage.success(tr('已加载配置', 'Config loaded'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function reloadConfigFile() {
  try {
    applyData(await invoke('load_config_file', { path: configPath.value }), true)
    ElMessage.success(tr('已重新加载配置', 'Config reloaded'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetConfigDefault() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认配置', 'Reset to default config'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveGovernance() {
  try {
    const payload = buildConfigPayload().governance
    applyData(await invoke('save_governance', payload), false)
    ElMessage.success(tr('治理与仿真配置已应用', 'Governance & simulation applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success(tr('统计已清零', 'Stats reset'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function disconnectConn(id) {
  try {
    applyData(await invoke('disconnect_conn', { id }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

let timer = null
const unsubs = []
async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch {}
}

onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('dali2:server_data', (d) => applyData(d, false)))
  timer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
  unsubs.forEach((u) => u?.())
})
watch(() => props.running, () => loadSnapshot(false))
</script>

<template>
  <el-tabs v-model="tab" class="full-tabs">
    <el-tab-pane :label="tr('虚拟灯具总线', 'Luminaires Bus')" name="luminaires">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0; padding: 8px 12px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px">
          <div class="toolbar-group">
            <span class="status-pill" :class="{ running: initMode }">
              <span class="dot"></span>
              {{ initMode ? tr('编址模式激活 (INITIALISE)', 'Init Mode Active') : tr('正常调光模式', 'Normal Mode') }}
            </span>
            <span class="muted mono" style="font-size: 12px">SEARCHADDR: {{ searchAddr }}</span>
            <span class="muted mono" style="font-size: 12px">Part 103: A={{ device.shortAddr }} ({{ device.numberOfInstances }} inst)</span>
          </div>
          <div class="toolbar-group">
            <el-button size="small" :icon="Refresh" @click="randomiseAll">{{ tr('随机化 24 位地址', 'Randomise 24-bit') }}</el-button>
            <el-button size="small" type="primary" :icon="Plus" @click="openAddLuminaire">{{ tr('新增灯具', 'Add Luminaire') }}</el-button>
          </div>
        </div>

        <div class="lum-grid">
          <div v-for="row in luminaires" :key="row.id" class="lum-card">
            <div class="lum-head">
              <div class="lum-bulb" :style="bulbStyle(row)"></div>
              <div style="flex: 1; min-width: 0">
                <div class="lum-name">{{ row.name }}</div>
                <div class="muted mono" style="font-size: 11px">
                  {{ row.shortAddr >= 0 ? `A=${row.shortAddr}` : tr('未编址', 'Unaddr') }} · RND {{ row.randomAddrHex }}
                </div>
              </div>
              <el-tag size="small" :type="row.lampFailure ? 'danger' : row.lampOn ? 'warning' : 'info'">
                {{ row.lampFailure ? tr('故障', 'FAIL') : row.lampOn ? `${row.brightnessPct}%` : 'OFF' }}
              </el-tag>
            </div>
            <div style="display: flex; align-items: center; gap: 8px">
              <el-slider :model-value="row.actualLevel" :min="0" :max="254" size="small" style="flex: 1" @change="(v) => setLevel(row, v)" />
              <span class="mono" style="width: 34px; text-align: right; font-size: 12px">{{ row.actualLevel }}</span>
            </div>
            <div class="muted mono" style="font-size: 11px; display: flex; justify-content: space-between; gap: 6px; flex-wrap: wrap">
              <span>Min/Max: {{ row.minLevel }}/{{ row.maxLevel }}</span>
              <span>G: {{ (row.groups || []).length ? row.groups.map((g) => `G${g}`).join(',') : '—' }}</span>
              <span>ST: {{ row.statusByteHex }}</span>
            </div>
            <div class="toolbar-group" style="justify-content: flex-end">
              <el-button size="small" :type="row.lampFailure ? 'danger' : 'default'" :icon="Warning" @click="toggleFail(row)">
                {{ row.lampFailure ? tr('清除故障', 'Clear Fail') : tr('模拟故障', 'Lamp Fail') }}
              </el-button>
              <el-button size="small" @click="openEditLuminaire(row)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button size="small" type="danger" link :icon="Delete" @click="deleteLuminaire(row)" />
            </div>
          </div>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('组 / 场景矩阵', 'Groups & Scenes')" name="matrix">
      <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('组归属矩阵 (G0..G7)', 'Group Membership (G0..G7)') }}</span></div>
          <el-table :data="luminaires" border stripe size="small">
            <el-table-column prop="name" :label="tr('灯具', 'Luminaire')" min-width="150" />
            <el-table-column prop="shortAddr" :label="tr('短地址', 'Addr')" width="70" align="center" class-name="mono" />
            <el-table-column v-for="g in 8" :key="g - 1" :label="`G${g - 1}`" width="54" align="center">
              <template #default="{ row }">
                <el-checkbox :model-value="(row.groups || []).includes(g - 1)" @change="() => toggleGroup(row, g - 1)" />
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('场景亮度表 (S0..S5，255 = MASK 未加入)', 'Scene Levels (S0..S5, 255 = MASK)') }}</span></div>
          <el-table :data="luminaires" border stripe size="small">
            <el-table-column prop="name" :label="tr('灯具', 'Luminaire')" min-width="140" />
            <el-table-column v-for="s in 6" :key="s - 1" :label="`S${s - 1}`" width="90" align="center">
              <template #default="{ row }">
                <el-input-number
                  :model-value="row.scenes?.[s - 1] ?? 255"
                  :min="0"
                  :max="255"
                  :controls="false"
                  size="small"
                  style="width: 68px"
                  @change="(v) => setScene(row, s - 1, v)"
                />
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="gov">
      <ServerConnStatsPane
        mode="dual"
        :transport="config.transport"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :identity-label="tr('对端角色', 'Peer Role')"
        :extra-stats="extraStats"
        :governance="config.governance"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Config')" name="config">
      <div class="section-card" style="max-width: 820px">
        <div class="section-title">
          <span>{{ tr('DALI-2 网关监听与规范参数', 'DALI-2 Gateway & Spec Options') }}</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="DocumentChecked" @click="saveConfigFile('')">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
            <el-button size="small" :icon="Refresh" @click="reloadConfigFile">{{ tr('重载', 'Reload') }}</el-button>
            <el-button size="small" :icon="FolderOpened" @click="openConfigFile">{{ tr('打开...', 'Open...') }}</el-button>
            <el-button size="small" :icon="Download" @click="saveConfigAs">{{ tr('另存为...', 'Save As...') }}</el-button>
            <el-button size="small" @click="resetConfigDefault">{{ tr('恢复默认', 'Default') }}</el-button>
          </div>
        </div>
        <div class="muted mono" style="font-size: 11px; margin-bottom: 10px">{{ tr('配置文件：', 'Config file: ') }}{{ configPath || defaultConfigPath }}</div>
        <div class="muted" style="font-size: 11px; margin-bottom: 12px">
          {{ tr('边界说明：纯软件不含 1200 bps 曼彻斯特双线电平收发器；TCP 模式使用 0xAA <bits> <data...> <xor> 二进制网关帧，串口模式使用 ASCII HEX 行。', 'Boundary: No physical 1200 bps Manchester bus transceiver in software; TCP uses 0xAA <bits> <data...> <xor> binary gateway framing, Serial uses ASCII HEX lines.') }}
        </div>
        <el-form label-width="160px" size="small">
          <el-form-item :label="tr('监听地址', 'Listen Host')">
            <el-input v-model="config.host" :disabled="running || config.transport === 'serial'" class="mono" style="width: 180px" />
          </el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 180px">
              <el-option value="tcp" label="TCP (0xAA Gateway)" />
              <el-option value="serial" :label="tr('串口 Serial (ASCII HEX)', 'Serial (ASCII HEX)')" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="config.transport === 'tcp'" :label="tr('TCP 端口', 'TCP Port')">
            <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" />
          </el-form-item>
          <el-form-item v-else :label="tr('串口参数', 'Serial Params')">
            <SerialConfigBar :model-value="config" :disabled="running" />
          </el-form-item>
          <el-form-item :label="tr('严格 100ms 发两次', 'Strict Send-Twice')">
            <el-switch v-model="config.strictSendTwice" />
            <span class="muted" style="margin-left: 10px; font-size: 12px">{{ tr('窗口(ms):', 'Window(ms):') }}</span>
            <el-input-number v-model="config.sendTwiceWindowMs" :min="50" :max="5000" :step="50" style="width: 100px; margin-left: 6px" />
          </el-form-item>
        </el-form>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Sim & Faults')" name="fault">
      <ServerFaultSimPane
        mode="dual"
        :transport="config.transport"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('短地址/G0/BC/空=全部', 'Addr/G0/BC/empty=all')"
        :sim-targets="simTargets"
        :sim-note="tr('仿真规则可驱动灯具亮度 (0..254) 或光源故障开关 (fail:lum-0)。', 'Sim rules drive luminaire arc level (0..254) or lamp failure (fail:lum-0).')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="editDialog" :title="tr('编辑虚拟灯具', 'Edit Luminaire')" width="460px">
    <el-form label-width="130px" size="small">
      <el-form-item :label="tr('名称', 'Name')"><el-input v-model="editLum.name" /></el-form-item>
      <el-form-item :label="tr('短地址 (-1 未编址)', 'Short Addr (-1 Unaddr)')"><el-input-number v-model="editLum.shortAddr" :min="-1" :max="63" /></el-form-item>
      <el-form-item :label="tr('当前亮度', 'Actual Level')"><el-input-number v-model="editLum.actualLevel" :min="0" :max="254" /></el-form-item>
      <el-form-item :label="tr('最小 / 最大亮度', 'Min / Max Level')">
        <el-input-number v-model="editLum.minLevel" :min="1" :max="254" style="width: 100px" />
        <span style="margin: 0 6px">/</span>
        <el-input-number v-model="editLum.maxLevel" :min="1" :max="254" style="width: 100px" />
      </el-form-item>
      <el-form-item :label="tr('淡变时间 / 速率', 'Fade Time / Rate')">
        <el-input-number v-model="editLum.fadeTime" :min="0" :max="15" style="width: 100px" />
        <span style="margin: 0 6px">/</span>
        <el-input-number v-model="editLum.fadeRate" :min="1" :max="15" style="width: 100px" />
      </el-form-item>
      <el-form-item :label="tr('所属组 (0..15)', 'Groups (0..15)')">
        <el-select v-model="editLum.groups" multiple style="width: 100%">
          <el-option v-for="g in 16" :key="g - 1" :value="g - 1" :label="`G${g - 1}`" />
        </el-select>
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="editDialog = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="commitLuminaire">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.lum-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
  gap: 10px;
}
.lum-card {
  border: 1px solid var(--el-border-color);
  border-radius: 8px;
  padding: 10px 12px;
  background: var(--el-bg-color);
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.lum-head {
  display: flex;
  align-items: center;
  gap: 10px;
}
.lum-bulb {
  width: 28px;
  height: 28px;
  border-radius: 50%;
  border: 2px solid;
  flex-shrink: 0;
  transition: all 0.2s ease;
}
.lum-name {
  font-weight: 600;
  font-size: 13px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
</style>
