<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, FolderOpened, DocumentChecked } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

defineProps({
  running: Boolean,
})

const tab = ref('points')
const kindFilter = ref('__ALL__')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')

const KIND_LABELS = {
  bi: 'BI (G1/G2)',
  dbi: 'DBI (G3/G4)',
  bo: 'BO (G10/G12)',
  counter: 'CNT (G20-23)',
  ai: 'AI (G30-33)',
  ao: 'AO (G40/G41)',
}

const config = reactive({
  host: '0.0.0.0',
  port: 20000,
  localAddr: 10,
  masterAddr: 0,
  strictAddr: true,
  maxConnections: 16,
  maxEventBuffer: 100,
  sboTimeoutMs: 10000,
  unsolicitedEnabled: false,
  unsolicitedDelayMs: 300,
  responseDelayMs: 0,
  ipWhitelistEnabled: false,
  ipWhitelist: ['127.0.0.1', '::1'],
  simRules: [],
})
const whitelistText = ref('127.0.0.1\n::1')
const points = ref([])
const conns = ref([])
const stats = reactive({
  activeConns: 0,
  totalRx: 0,
  totalTx: 0,
  totalUnsol: 0,
  totalErrors: 0,
  rejectedConns: 0,
  class1Events: 0,
  class2Events: 0,
  class3Events: 0,
  eventOverflow: false,
  unsolEnabled: false,
  deviceRestart: true,
  needTime: true,
  timeOffsetMs: 0,
})

const pointDlg = ref(false)
const pointForm = reactive({
  kind: 'ai',
  index: 0,
  name: '',
  class: 3,
  staticVar: 5,
  eventVar: 7,
  boolVal: false,
  dbiVal: 1,
  uintVal: 0,
  floatVal: 0,
  emitEvent: true,
})

const filteredPoints = computed(() => {
  if (kindFilter.value === '__ALL__') return points.value
  return points.value.filter((p) => p.kind === kindFilter.value)
})

function formatPointVal(p) {
  if (!p) return '-'
  if (p.kind === 'bi' || p.kind === 'bo') return p.boolVal ? 'ON (1)' : 'OFF (0)'
  if (p.kind === 'dbi') return [tr('中间态(0)', 'Intermediate(0)'), tr('分位(1)', 'Open(1)'), tr('合位(2)', 'Closed(2)'), tr('故障(3)', 'Fault(3)')][p.dbiVal & 3]
  if (p.kind === 'counter') return String(p.uintVal ?? 0)
  if (p.kind === 'ai') return p.staticVar >= 1 && p.staticVar <= 4 ? String(Math.trunc(p.floatVal || 0)) : Number(p.floatVal || 0).toFixed(3)
  if (p.kind === 'ao') return p.staticVar === 1 || p.staticVar === 2 ? String(Math.trunc(p.floatVal || 0)) : Number(p.floatVal || 0).toFixed(3)
  return String(p.floatVal ?? '')
}

function buildConfigPayload() {
  return {
    ...config,
    ipWhitelist: whitelistText.value.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean),
    simRules: (config.simRules || []).map((r) => ({ ...r })),
  }
}
defineExpose({ buildConfigPayload })

function applySnapshot(snap) {
  if (!snap) return
  if (snap.config) {
    Object.assign(config, snap.config)
    whitelistText.value = (snap.config.ipWhitelist || []).join('\n')
    config.simRules = Array.isArray(snap.config.simRules) ? snap.config.simRules.map((r) => ({ ...r })) : []
  }
  configPath.value = snap.configPath || ''
  defaultConfigPath.value = snap.defaultConfigPath || ''
  listenAddr.value = snap.listenAddr || ''
  points.value = Array.isArray(snap.points) ? snap.points : []
  conns.value = Array.isArray(snap.conns) ? snap.conns : []
  if (snap.stats) Object.assign(stats, snap.stats)
}

async function loadSnapshot() {
  try {
    applySnapshot(await invoke('get_snapshot'))
  } catch (e) {
    ElMessage.error(tr(`加载 DNP3 服务端状态失败: ${formatError(e)}`, `Failed to load DNP3 server state: ${formatError(e)}`))
  }
}

async function refreshPoints() {
  try {
    points.value = (await invoke('list_points')) || []
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function openNewPoint() {
  Object.assign(pointForm, {
    kind: kindFilter.value === '__ALL__' ? 'ai' : kindFilter.value,
    index: points.value.filter((p) => p.kind === (kindFilter.value === '__ALL__' ? 'ai' : kindFilter.value)).length,
    name: '',
    class: 1,
    staticVar: 0,
    eventVar: 0,
    boolVal: false,
    dbiVal: 1,
    uintVal: 0,
    floatVal: 0,
    emitEvent: true,
  })
  pointDlg.value = true
}

function openEditPoint(row) {
  Object.assign(pointForm, {
    kind: row.kind,
    index: row.index,
    name: row.name || '',
    class: row.class ?? 1,
    staticVar: row.staticVar || 0,
    eventVar: row.eventVar || 0,
    boolVal: Boolean(row.boolVal),
    dbiVal: row.dbiVal ?? 1,
    uintVal: row.uintVal ?? 0,
    floatVal: row.floatVal ?? 0,
    emitEvent: true,
  })
  pointDlg.value = true
}

async function submitPoint() {
  try {
    const res = await invoke('upsert_point', {
      point: {
        kind: pointForm.kind,
        index: Number(pointForm.index),
        name: pointForm.name.trim(),
        class: Number(pointForm.class),
        staticVar: Number(pointForm.staticVar || 0),
        eventVar: Number(pointForm.eventVar || 0),
        boolVal: Boolean(pointForm.boolVal),
        dbiVal: Number(pointForm.dbiVal || 0),
        uintVal: Number(pointForm.uintVal || 0),
        floatVal: Number(pointForm.floatVal || 0),
      },
      emitEvent: Boolean(pointForm.emitEvent),
    })
    points.value = Array.isArray(res) ? res : points.value
    pointDlg.value = false
    ElMessage.success(tr('点位已保存', 'Point saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDeletePoint(row) {
  try {
    await ElMessageBox.confirm(
      tr(`确认删除点位 ${row.kind.toUpperCase()}[${row.index}] "${row.name}"？`, `Delete point ${row.kind.toUpperCase()}[${row.index}] "${row.name}"?`),
      tr('确认', 'Confirm'),
      { type: 'warning', confirmButtonText: tr('确定', 'OK'), cancelButtonText: tr('取消', 'Cancel') },
    )
    points.value = (await invoke('delete_point', { kind: row.kind, index: row.index })) || []
  } catch {}
}

async function onLoadDemo() {
  try {
    points.value = (await invoke('load_demo_points')) || []
    ElMessage.success(tr('已加载 DNP3 示例点表 (15 点覆盖全部 6 类对象)', 'Loaded DNP3 demo points (15 points across all 6 object types)'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onClearEvents() {
  try {
    await invoke('clear_events')
    ElMessage.success(tr('已清空事件缓冲区', 'Event buffer cleared'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDisconnectConn(id) {
  try {
    await invoke('disconnect_conn', { id })
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addSimRule() {
  config.simRules.push({
    id: `sim-${Date.now()}`,
    enabled: true,
    kind: 'ai',
    index: 2,
    mode: 'sine',
    min: 215,
    max: 225,
    step: 0.5,
    intervalMs: 2000,
  })
}

async function saveSimRules() {
  try {
    await invoke('set_sim_rules', config.simRules)
    ElMessage.success(tr('仿真规则已应用并保存', 'Simulation rules applied and saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onApplyConfig() {
  try {
    const updated = await invoke('update_config', buildConfigPayload())
    if (updated) {
      Object.assign(config, updated)
      whitelistText.value = (updated.ipWhitelist || []).join('\n')
      config.simRules = Array.isArray(updated.simRules) ? updated.simRules.map((r) => ({ ...r })) : []
    }
    ElMessage.success(tr('配置已应用并保存至 dnp3-server.json', 'Config applied and saved to dnp3-server.json'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfigFile() {
  try {
    const res = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(tr(`已保存配置: ${configPath.value}`, `Config saved: ${configPath.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReloadConfigFile() {
  try {
    applySnapshot(await invoke('load_config_file', { path: configPath.value.trim() }))
    ElMessage.success(tr('已重新加载配置文件', 'Config file reloaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onBrowseConfigFile() {
  try {
    const p = await pickOpenFile(tr('打开 DNP3 服务端配置文件', 'Open DNP3 Server Config File'), '*.json')
    if (!p) return
    applySnapshot(await invoke('load_config_file', { path: p }))
    ElMessage.success(tr(`已切换配置: ${p}`, `Switched config: ${p}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveAsConfigFile() {
  try {
    const p = await pickSaveFile('dnp3-server.json', '*.json')
    if (!p) return
    const res = await invoke('save_config_file', { path: p, config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(tr(`已另存为: ${p}`, `Saved as: ${p}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfigPath() {
  try {
    applySnapshot(await invoke('reset_config_path'))
    ElMessage.success(tr('已恢复默认配置文件', 'Default config file restored'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('dnp3:points', (list) => { if (Array.isArray(list)) points.value = list }))
  unsubs.push(onEvent('dnp3:conns', (payload) => {
    if (!payload) return
    conns.value = Array.isArray(payload.conns) ? payload.conns : []
    if (payload.stats) Object.assign(stats, payload.stats)
  }))
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: Point Database -->
    <el-tab-pane :label="tr(`点位数据表 (${points.length})`, `Point Table (${points.length})`)" name="points">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="toolbar" style="margin-bottom: 0">
          <div class="toolbar-group">
            <span class="muted">{{ tr('对象类型:', 'Object Type:') }}</span>
            <el-select v-model="kindFilter" style="width: 155px">
              <el-option value="__ALL__" :label="tr('全部点位', 'All Points')" />
              <el-option v-for="(label, k) in KIND_LABELS" :key="k" :value="k" :label="label" />
            </el-select>
            <el-button :icon="Refresh" @click="refreshPoints">{{ tr('刷新', 'Refresh') }}</el-button>
            <el-button @click="onLoadDemo">{{ tr('加载示例点表', 'Load Demo Points') }}</el-button>
            <el-button @click="onClearEvents">{{ tr(`清空事件 (${stats.class1Events + stats.class2Events + stats.class3Events})`, `Clear Events (${stats.class1Events + stats.class2Events + stats.class3Events})`) }}</el-button>
          </div>
          <div class="toolbar-group">
            <el-tag size="small" :type="stats.deviceRestart ? 'warning' : 'success'">RESTART={{ stats.deviceRestart ? 1 : 0 }}</el-tag>
            <el-tag size="small" :type="stats.needTime ? 'warning' : 'success'">NEED_TIME={{ stats.needTime ? 1 : 0 }}</el-tag>
            <el-button type="primary" :icon="Plus" @click="openNewPoint">{{ tr('新增点位', 'Add Point') }}</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="filteredPoints" height="100%" border stripe size="small" :empty-text="tr('暂无点位', 'No points')">
            <el-table-column :label="tr('对象组', 'Object Group')" width="130" class-name="mono">
              <template #default="{ row }">{{ KIND_LABELS[row.kind] || row.kind }}</template>
            </el-table-column>
            <el-table-column prop="index" label="Index" width="66" align="right" class-name="mono" />
            <el-table-column prop="name" :label="tr('名称', 'Name')" min-width="150" />
            <el-table-column label="Class" width="68" align="center" class-name="mono">
              <template #default="{ row }"><el-tag size="small" type="info">C{{ row.class }}</el-tag></template>
            </el-table-column>
            <el-table-column :label="tr('静态/事件变体', 'Static/Event Var')" width="130" align="center" class-name="mono">
              <template #default="{ row }">V{{ row.staticVar }} / V{{ row.eventVar || '-' }}</template>
            </el-table-column>
            <el-table-column :label="tr('当前值', 'Value')" min-width="130" class-name="mono">
              <template #default="{ row }">{{ formatPointVal(row) }}</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Actions')" width="150" align="center">
              <template #default="{ row }">
                <el-button link type="primary" @click="openEditPoint(row)">{{ tr('修改/变位', 'Edit/Toggle') }}</el-button>
                <el-button link type="danger" @click="onDeletePoint(row)">{{ tr('删除', 'Delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Connections & Stats -->
    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('活跃主站', 'Active Masters') }}</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('接收链路帧', 'RX Link Frames') }}</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('发送链路帧', 'TX Link Frames') }}</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('主动上报', 'Unsolicited') }}</div><div class="stat-val">{{ stats.totalUnsol }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('事件缓存 C1/C2/C3', 'Event Buffer C1/C2/C3') }}</div><div class="stat-val">{{ stats.class1Events }}/{{ stats.class2Events }}/{{ stats.class3Events }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('事件溢出', 'Event Overflow') }}</div><div class="stat-val" :class="stats.eventOverflow ? 'err' : ''">{{ mapStatus(stats.eventOverflow ? '是' : '否') }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('错误', 'Errors') }}</div><div class="stat-val warn">{{ stats.totalErrors }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('拒绝连接', 'Rejected Conns') }}</div><div class="stat-val err">{{ stats.rejectedConns }}</div></div>
      </div>
      <div class="section-title">
        <span>{{ tr(`已连接主站 (${conns.length})`, `Connected Masters (${conns.length})`) }}</span>
        <span v-if="listenAddr" class="muted mono">{{ tr(`当前监听: ${listenAddr}`, `Listening: ${listenAddr}`) }}</span>
      </div>
      <div class="table-scroll">
        <el-table :data="conns" height="100%" border stripe size="small" :empty-text="tr('暂无主站连接', 'No master connections')">
          <el-table-column prop="id" label="ID" width="56" align="center" class-name="mono" />
          <el-table-column prop="remoteAddr" :label="tr('主站地址', 'Master Addr')" min-width="155" class-name="mono" />
          <el-table-column prop="masterAddr" :label="tr('链路源址', 'Link Src')" width="92" align="center" class-name="mono" />
          <el-table-column prop="connectedAt" :label="tr('连接时间', 'Connected At')" width="110" class-name="mono" />
          <el-table-column prop="lastActive" :label="tr('最后活动', 'Last Active')" width="100" class-name="mono" />
          <el-table-column prop="rxFrames" label="RX" width="70" align="right" class-name="mono" />
          <el-table-column prop="txFrames" label="TX" width="70" align="right" class-name="mono" />
          <el-table-column prop="unsolSent" :label="tr('上报', 'Unsol')" width="70" align="right" class-name="mono" />
          <el-table-column prop="errors" :label="tr('错误', 'Errors')" width="70" align="right" class-name="mono" />
          <el-table-column :label="tr('操作', 'Actions')" width="96" align="center">
            <template #default="{ row }"><el-button type="danger" link @click="onDisconnectConn(row.id)">{{ tr('断开', 'Disconnect') }}</el-button></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Simulation Rules -->
    <el-tab-pane :label="tr('自动仿真与事件生成', 'Auto Simulation & Events')" name="sim">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('点位自动仿真（变更自动写入 Class 1/2/3 事件缓冲）', 'Auto Simulation (changes auto-enqueue to Class 1/2/3 event buffers)') }}</span>
          <div class="toolbar-group">
            <el-button :icon="Plus" @click="addSimRule">{{ tr('新增规则', 'Add Rule') }}</el-button>
            <el-button type="primary" @click="saveSimRules">{{ tr('应用仿真规则', 'Apply Rules') }}</el-button>
          </div>
        </div>
        <el-table :data="config.simRules" border size="small" :empty-text="tr('暂无仿真规则', 'No simulation rules')">
          <el-table-column :label="tr('启用', 'Enabled')" width="72" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
          <el-table-column :label="tr('对象组', 'Group')" width="110">
            <template #default="{ row }">
              <el-select v-model="row.kind" style="width: 100%">
                <el-option value="bi" label="BI" />
                <el-option value="dbi" label="DBI" />
                <el-option value="counter" label="Counter" />
                <el-option value="ai" label="AI" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="Index" width="78"><template #default="{ row }"><el-input-number v-model="row.index" :min="0" :max="65535" controls-position="right" style="width: 100%" /></template></el-table-column>
          <el-table-column :label="tr('模式', 'Mode')" width="114">
            <template #default="{ row }">
              <el-select v-model="row.mode" style="width: 100%">
                <el-option value="sine" :label="tr('正弦波', 'Sine')" />
                <el-option value="ramp" :label="tr('递增', 'Ramp')" />
                <el-option value="random" :label="tr('随机', 'Random')" />
                <el-option value="toggle" :label="tr('翻转', 'Toggle')" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="Min" width="84"><template #default="{ row }"><el-input-number v-model="row.min" controls-position="right" style="width: 100%" /></template></el-table-column>
          <el-table-column label="Max" width="84"><template #default="{ row }"><el-input-number v-model="row.max" controls-position="right" style="width: 100%" /></template></el-table-column>
          <el-table-column label="Step" width="78"><template #default="{ row }"><el-input-number v-model="row.step" controls-position="right" style="width: 100%" /></template></el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval (ms)')" width="112"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" controls-position="right" style="width: 100%" /></template></el-table-column>
          <el-table-column width="50" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.simRules.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Config -->
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (dnp3-server.json)，启动不存在自动生成', 'Stored in protocolSim/dnp3-server.json next to the app; auto-created if missing on startup') }}</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 280px" />
            <el-button type="primary" :icon="DocumentChecked" @click="onSaveConfigFile">{{ tr('保存', 'Save') }}</el-button>
            <el-button :icon="Refresh" @click="onReloadConfigFile">{{ tr('重新加载', 'Reload') }}</el-button>
            <el-button :icon="FolderOpened" @click="onBrowseConfigFile">{{ tr('打开其他配置', 'Open Other Config') }}</el-button>
            <el-button :icon="Download" @click="onSaveAsConfigFile">{{ tr('另存为', 'Save As') }}</el-button>
            <el-button @click="onResetConfigPath">{{ tr('恢复默认', 'Reset Default') }}</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px">{{ tr(`默认路径：${defaultConfigPath}`, `Default Path: ${defaultConfigPath}`) }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('监听与 Outstation 参数', 'Listener & Outstation Parameters') }}</div>
          <el-form label-width="195px" style="max-width: 900px">
            <el-row :gutter="16">
              <el-col :span="12"><el-form-item :label="tr('监听地址', 'Bind Address')"><el-input v-model="config.host" :disabled="running" class="mono" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" :disabled="running" style="width: 110px"><el-option value="TCP" label="TCP" /></el-select></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('从站链路地址', 'Outstation Link Addr')"><el-input-number v-model="config.localAddr" :min="0" :max="65519" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('主站源址过滤(0=任意)', 'Master Addr Filter (0=Any)')"><el-input-number v-model="config.masterAddr" :min="0" :max="65519" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('严格地址校验', 'Strict Addr Check')"><el-switch v-model="config.strictAddr" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('初始开启主动上报', 'Enable Unsolicited Init')"><el-switch v-model="config.unsolicitedEnabled" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('最大并发连接', 'Max Connections')"><el-input-number v-model="config.maxConnections" :min="1" :max="256" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('每类事件缓存上限', 'Max Event Buffer/Class')"><el-input-number v-model="config.maxEventBuffer" :min="10" :max="5000" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('SBO 超时(ms)', 'SBO Timeout (ms)')"><el-input-number v-model="config.sboTimeoutMs" :min="500" :max="60000" :step="500" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('应答延时(ms)', 'Response Delay (ms)')"><el-input-number v-model="config.responseDelayMs" :min="0" :max="10000" :step="50" /></el-form-item></el-col>
            </el-row>
            <el-form-item :label="tr('IP 访问控制白名单', 'IP Whitelist')">
              <div style="display: flex; flex-direction: column; gap: 6px; width: 100%">
                <el-switch v-model="config.ipWhitelistEnabled" :active-text="tr('启用白名单', 'Enable Whitelist')" />
                <el-input v-if="config.ipWhitelistEnabled" v-model="whitelistText" type="textarea" :rows="3" class="mono" />
              </div>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">{{ tr('应用配置并保存', 'Apply & Save Config') }}</el-button>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="pointDlg" :title="tr('编辑 DNP3 点位', 'Edit DNP3 Point')" width="480px">
    <el-form label-width="120px">
      <el-form-item :label="tr('对象类型', 'Object Type')">
        <el-select v-model="pointForm.kind" style="width: 100%">
          <el-option v-for="(label, k) in KIND_LABELS" :key="k" :value="k" :label="label" />
        </el-select>
      </el-form-item>
      <el-form-item label="Index"><el-input-number v-model="pointForm.index" :min="0" :max="65535" /></el-form-item>
      <el-form-item :label="tr('名称', 'Name')"><el-input v-model="pointForm.name" /></el-form-item>
      <el-form-item :label="tr('事件 Class', 'Event Class')"><el-select v-model="pointForm.class" style="width: 100%"><el-option :value="0" :label="tr('Class 0 (仅静态)', 'Class 0 (Static Only)')" /><el-option :value="1" label="Class 1" /><el-option :value="2" label="Class 2" /><el-option :value="3" label="Class 3" /></el-select></el-form-item>
      <el-form-item v-if="pointForm.kind === 'bi' || pointForm.kind === 'bo'" :label="tr('开关值', 'Binary Value')"><el-switch v-model="pointForm.boolVal" active-text="ON (1)" inactive-text="OFF (0)" /></el-form-item>
      <el-form-item v-else-if="pointForm.kind === 'dbi'" :label="tr('双点状态', 'Double-bit State')">
        <el-select v-model="pointForm.dbiVal" style="width: 100%">
          <el-option :value="0" :label="tr('中间态 (0)', 'Intermediate (0)')" />
          <el-option :value="1" :label="tr('分位 (1)', 'Open (1)')" />
          <el-option :value="2" :label="tr('合位 (2)', 'Closed (2)')" />
          <el-option :value="3" :label="tr('故障 (3)', 'Fault (3)')" />
        </el-select>
      </el-form-item>
      <el-form-item v-else-if="pointForm.kind === 'counter'" :label="tr('计数值', 'Counter Value')"><el-input-number v-model="pointForm.uintVal" :min="0" /></el-form-item>
      <el-form-item v-else :label="tr('数值', 'Value')"><el-input-number v-model="pointForm.floatVal" :precision="3" /></el-form-item>
      <el-form-item v-if="pointForm.kind !== 'bo' && pointForm.kind !== 'ao'" :label="tr('产生事件', 'Emit Event')"><el-switch v-model="pointForm.emitEvent" :active-text="tr('写入对应 Class 事件缓冲', 'Enqueue to matching Class buffer')" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="pointDlg = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="submitPoint">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>
