<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, FolderOpened, DocumentChecked } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'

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
  if (p.kind === 'dbi') return ['中间态(0)', '分位(1)', '合位(2)', '故障(3)'][p.dbiVal & 3]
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
    ElMessage.error(`加载 DNP3 服务端状态失败: ${formatError(e)}`)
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
    ElMessage.success('点位已保存')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDeletePoint(row) {
  try {
    await ElMessageBox.confirm(`确认删除点位 ${row.kind.toUpperCase()}[${row.index}] "${row.name}"？`, '确认', { type: 'warning' })
    points.value = (await invoke('delete_point', { kind: row.kind, index: row.index })) || []
  } catch {}
}

async function onLoadDemo() {
  try {
    points.value = (await invoke('load_demo_points')) || []
    ElMessage.success('已加载 DNP3 示例点表 (15 点覆盖全部 6 类对象)')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onClearEvents() {
  try {
    await invoke('clear_events')
    ElMessage.success('已清空事件缓冲区')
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
    ElMessage.success('仿真规则已应用并保存')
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
    ElMessage.success('配置已应用并保存至 dnp3-server.json')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfigFile() {
  try {
    const res = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(`已保存配置: ${configPath.value}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReloadConfigFile() {
  try {
    applySnapshot(await invoke('load_config_file', { path: configPath.value.trim() }))
    ElMessage.success('已重新加载配置文件')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onBrowseConfigFile() {
  try {
    const p = await pickOpenFile('打开 DNP3 服务端配置文件', '*.json')
    if (!p) return
    applySnapshot(await invoke('load_config_file', { path: p }))
    ElMessage.success(`已切换配置: ${p}`)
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
    ElMessage.success(`已另存为: ${p}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfigPath() {
  try {
    applySnapshot(await invoke('reset_config_path'))
    ElMessage.success('已恢复默认配置文件')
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
    <el-tab-pane :label="`点位数据表 (${points.length})`" name="points">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="toolbar" style="margin-bottom: 0">
          <div class="toolbar-group">
            <span class="muted">对象类型:</span>
            <el-select v-model="kindFilter" style="width: 155px">
              <el-option value="__ALL__" label="全部点位" />
              <el-option v-for="(label, k) in KIND_LABELS" :key="k" :value="k" :label="label" />
            </el-select>
            <el-button :icon="Refresh" @click="refreshPoints">刷新</el-button>
            <el-button @click="onLoadDemo">加载示例点表</el-button>
            <el-button @click="onClearEvents">清空事件 ({{ stats.class1Events + stats.class2Events + stats.class3Events }})</el-button>
          </div>
          <div class="toolbar-group">
            <el-tag size="small" :type="stats.deviceRestart ? 'warning' : 'success'">RESTART={{ stats.deviceRestart ? 1 : 0 }}</el-tag>
            <el-tag size="small" :type="stats.needTime ? 'warning' : 'success'">NEED_TIME={{ stats.needTime ? 1 : 0 }}</el-tag>
            <el-button type="primary" :icon="Plus" @click="openNewPoint">新增点位</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="filteredPoints" height="100%" border stripe size="small" empty-text="暂无点位">
            <el-table-column label="对象组" width="126" class-name="mono">
              <template #default="{ row }">{{ KIND_LABELS[row.kind] || row.kind }}</template>
            </el-table-column>
            <el-table-column prop="index" label="Index" width="66" align="right" class-name="mono" />
            <el-table-column prop="name" label="名称" min-width="150" />
            <el-table-column label="Class" width="68" align="center" class-name="mono">
              <template #default="{ row }"><el-tag size="small" type="info">C{{ row.class }}</el-tag></template>
            </el-table-column>
            <el-table-column label="静态/事件变体" width="110" align="center" class-name="mono">
              <template #default="{ row }">V{{ row.staticVar }} / V{{ row.eventVar || '-' }}</template>
            </el-table-column>
            <el-table-column label="当前值" min-width="130" class-name="mono">
              <template #default="{ row }">{{ formatPointVal(row) }}</template>
            </el-table-column>
            <el-table-column label="操作" width="108" align="center">
              <template #default="{ row }">
                <el-button link type="primary" @click="openEditPoint(row)">修改/变位</el-button>
                <el-button link type="danger" @click="onDeletePoint(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Connections & Stats -->
    <el-tab-pane label="连接与统计" name="conns">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">活跃主站</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">接收链路帧</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">发送链路帧</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
        <div class="stat-card"><div class="stat-label">主动上报</div><div class="stat-val">{{ stats.totalUnsol }}</div></div>
        <div class="stat-card"><div class="stat-label">事件缓存 C1/C2/C3</div><div class="stat-val">{{ stats.class1Events }}/{{ stats.class2Events }}/{{ stats.class3Events }}</div></div>
        <div class="stat-card"><div class="stat-label">事件溢出</div><div class="stat-val" :class="stats.eventOverflow ? 'err' : ''">{{ stats.eventOverflow ? '是' : '否' }}</div></div>
        <div class="stat-card"><div class="stat-label">错误</div><div class="stat-val warn">{{ stats.totalErrors }}</div></div>
        <div class="stat-card"><div class="stat-label">拒绝连接</div><div class="stat-val err">{{ stats.rejectedConns }}</div></div>
      </div>
      <div class="section-title">
        <span>已连接主站 ({{ conns.length }})</span>
        <span v-if="listenAddr" class="muted mono">当前监听: {{ listenAddr }}</span>
      </div>
      <div class="table-scroll">
        <el-table :data="conns" height="100%" border stripe size="small" empty-text="暂无主站连接">
          <el-table-column prop="id" label="ID" width="56" align="center" class-name="mono" />
          <el-table-column prop="remoteAddr" label="主站地址" min-width="155" class-name="mono" />
          <el-table-column prop="masterAddr" label="链路源址" width="84" align="center" class-name="mono" />
          <el-table-column prop="connectedAt" label="连接时间" width="88" class-name="mono" />
          <el-table-column prop="lastActive" label="最后活动" width="88" class-name="mono" />
          <el-table-column prop="rxFrames" label="RX" width="70" align="right" class-name="mono" />
          <el-table-column prop="txFrames" label="TX" width="70" align="right" class-name="mono" />
          <el-table-column prop="unsolSent" label="上报" width="70" align="right" class-name="mono" />
          <el-table-column prop="errors" label="错误" width="70" align="right" class-name="mono" />
          <el-table-column label="操作" width="70" align="center">
            <template #default="{ row }"><el-button type="danger" link @click="onDisconnectConn(row.id)">断开</el-button></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Simulation Rules -->
    <el-tab-pane label="自动仿真与事件生成" name="sim">
      <div class="section-card">
        <div class="section-title">
          <span>点位自动仿真（变更自动写入 Class 1/2/3 事件缓冲）</span>
          <div class="toolbar-group">
            <el-button :icon="Plus" @click="addSimRule">新增规则</el-button>
            <el-button type="primary" @click="saveSimRules">应用仿真规则</el-button>
          </div>
        </div>
        <el-table :data="config.simRules" border size="small" empty-text="暂无仿真规则">
          <el-table-column label="启用" width="56" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="对象组" width="110">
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
          <el-table-column label="模式" width="102">
            <template #default="{ row }">
              <el-select v-model="row.mode" style="width: 100%">
                <el-option value="sine" label="正弦波" />
                <el-option value="ramp" label="递增" />
                <el-option value="random" label="随机" />
                <el-option value="toggle" label="翻转" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column label="Min" width="84"><template #default="{ row }"><el-input-number v-model="row.min" controls-position="right" style="width: 100%" /></template></el-table-column>
          <el-table-column label="Max" width="84"><template #default="{ row }"><el-input-number v-model="row.max" controls-position="right" style="width: 100%" /></template></el-table-column>
          <el-table-column label="Step" width="78"><template #default="{ row }"><el-input-number v-model="row.step" controls-position="right" style="width: 100%" /></template></el-table-column>
          <el-table-column label="周期(ms)" width="96"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" controls-position="right" style="width: 100%" /></template></el-table-column>
          <el-table-column width="50" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.simRules.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Config -->
    <el-tab-pane label="服务配置" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>配置文件</span>
            <span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (dnp3-server.json)，启动不存在自动生成</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 280px" />
            <el-button type="primary" :icon="DocumentChecked" @click="onSaveConfigFile">保存</el-button>
            <el-button :icon="Refresh" @click="onReloadConfigFile">重新加载</el-button>
            <el-button :icon="FolderOpened" @click="onBrowseConfigFile">打开其他配置</el-button>
            <el-button :icon="Download" @click="onSaveAsConfigFile">另存为</el-button>
            <el-button @click="onResetConfigPath">恢复默认</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px">默认路径：{{ defaultConfigPath }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">监听与 Outstation 参数</div>
          <el-form label-width="145px" style="max-width: 820px">
            <el-row :gutter="16">
              <el-col :span="12"><el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" class="mono" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="传输层协议"><el-select model-value="TCP" :disabled="running" style="width: 110px"><el-option value="TCP" label="TCP" /></el-select></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="从站链路地址"><el-input-number v-model="config.localAddr" :min="0" :max="65519" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="主站源址过滤(0=任意)"><el-input-number v-model="config.masterAddr" :min="0" :max="65519" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="严格地址校验"><el-switch v-model="config.strictAddr" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="初始开启主动上报"><el-switch v-model="config.unsolicitedEnabled" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="最大并发连接"><el-input-number v-model="config.maxConnections" :min="1" :max="256" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="每类事件缓存上限"><el-input-number v-model="config.maxEventBuffer" :min="10" :max="5000" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="SBO 超时(ms)"><el-input-number v-model="config.sboTimeoutMs" :min="500" :max="60000" :step="500" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="应答延时(ms)"><el-input-number v-model="config.responseDelayMs" :min="0" :max="10000" :step="50" /></el-form-item></el-col>
            </el-row>
            <el-form-item label="IP 访问控制白名单">
              <div style="display: flex; flex-direction: column; gap: 6px; width: 100%">
                <el-switch v-model="config.ipWhitelistEnabled" active-text="启用白名单" />
                <el-input v-if="config.ipWhitelistEnabled" v-model="whitelistText" type="textarea" :rows="3" class="mono" />
              </div>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">应用配置并保存</el-button>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="pointDlg" title="编辑 DNP3 点位" width="460px">
    <el-form label-width="96px">
      <el-form-item label="对象类型">
        <el-select v-model="pointForm.kind" style="width: 100%">
          <el-option v-for="(label, k) in KIND_LABELS" :key="k" :value="k" :label="label" />
        </el-select>
      </el-form-item>
      <el-form-item label="Index"><el-input-number v-model="pointForm.index" :min="0" :max="65535" /></el-form-item>
      <el-form-item label="名称"><el-input v-model="pointForm.name" /></el-form-item>
      <el-form-item label="事件 Class"><el-select v-model="pointForm.class" style="width: 100%"><el-option :value="0" label="Class 0 (仅静态)" /><el-option :value="1" label="Class 1" /><el-option :value="2" label="Class 2" /><el-option :value="3" label="Class 3" /></el-select></el-form-item>
      <el-form-item v-if="pointForm.kind === 'bi' || pointForm.kind === 'bo'" label="开关值"><el-switch v-model="pointForm.boolVal" active-text="ON (1)" inactive-text="OFF (0)" /></el-form-item>
      <el-form-item v-else-if="pointForm.kind === 'dbi'" label="双点状态">
        <el-select v-model="pointForm.dbiVal" style="width: 100%">
          <el-option :value="0" label="中间态 (0)" />
          <el-option :value="1" label="分位 (1)" />
          <el-option :value="2" label="合位 (2)" />
          <el-option :value="3" label="故障 (3)" />
        </el-select>
      </el-form-item>
      <el-form-item v-else-if="pointForm.kind === 'counter'" label="计数值"><el-input-number v-model="pointForm.uintVal" :min="0" /></el-form-item>
      <el-form-item v-else label="数值"><el-input-number v-model="pointForm.floatVal" :precision="3" /></el-form-item>
      <el-form-item v-if="pointForm.kind !== 'bo' && pointForm.kind !== 'ao'" label="产生事件"><el-switch v-model="pointForm.emitEvent" active-text="写入对应 Class 事件缓冲" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="pointDlg = false">取消</el-button>
      <el-button type="primary" @click="submitPoint">保存</el-button>
    </template>
  </el-dialog>
</template>
