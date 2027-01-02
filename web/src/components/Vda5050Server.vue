<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })

const tab = ref('fleet')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const agvs = ref([])
const retained = ref([])
const history = ref([])
const selectedKey = ref('')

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
  agvCount: 0,
  onlineCount: 0,
  brokenCount: 0,
  ordersSent: 0,
  actionsSent: 0,
  statesRecv: 0,
  lwtFired: 0,
  retainedCount: 0,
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
  port: 1883,
  transport: 'tcp',
  interfaceName: 'uagv',
  majorVersion: 'v2',
  version: '2.1.0',
  allowAnonymous: true,
  users: [],
  keepAliveTimeoutSec: 30,
  defaultMapId: 'factory-floor-1',
  governance: defaultGovernance(),
})

const orderForm = reactive({
  manufacturer: 'ProtoSim',
  serialNumber: 'AGV-001',
  orderId: 'ORD-001',
  orderUpdateId: 0,
  mapId: 'factory-floor-1',
  maxSpeed: 2.0,
  nodes: [
    { nodeId: 'N0', x: 0, y: 0, theta: 0, released: true, actionType: '', blockingType: 'NONE' },
    { nodeId: 'N1', x: 6, y: 0, theta: 0, released: true, actionType: 'pick', blockingType: 'SOFT' },
    { nodeId: 'N2', x: 6, y: 4, theta: 1.57, released: true, actionType: 'drop', blockingType: 'SOFT' },
    { nodeId: 'N3', x: 0, y: 4, theta: 3.14, released: true, actionType: '', blockingType: 'NONE' },
  ],
})

const initPoseForm = reactive({ x: 0, y: 0, theta: 0, mapId: 'factory-floor-1', lastNodeId: 'N0' })

const opOptions = computed(() => [
  { value: 'order', label: 'order' },
  { value: 'instantActions', label: 'instantActions' },
  { value: 'CONNECT', label: 'CONNECT' },
  { value: 'PUBLISH', label: 'PUBLISH' },
  { value: 'SUBSCRIBE', label: 'SUBSCRIBE' },
  { value: 'PINGREQ', label: 'PINGREQ' },
])

const errorCodeOptions = computed(() => [
  { value: '0x04', label: tr('0x04 — 用户名/密码错 (CONNACK)', '0x04 — Bad User/Pass (CONNACK)') },
  { value: '0x05', label: tr('0x05 — 未授权 (CONNACK)', '0x05 — Not Authorized (CONNACK)') },
  { value: 'malformed_json', label: tr('malformed_json — 损坏 JSON 载荷', 'malformed_json — Corrupt JSON Payload') },
])

const blockingOptions = computed(() => [
  { value: 'NONE', label: 'NONE' },
  { value: 'SOFT', label: 'SOFT' },
  { value: 'HARD', label: 'HARD' },
])

const actionTypeOptions = computed(() => [
  { value: '', label: tr('（无动作）', '(None)') },
  { value: 'pick', label: 'pick' },
  { value: 'drop', label: 'drop' },
  { value: 'detectObject', label: 'detectObject' },
  { value: 'startCharging', label: 'startCharging' },
  { value: 'stopCharging', label: 'stopCharging' },
  { value: 'finePositioning', label: 'finePositioning' },
])

const extraStats = computed(() => [
  { label: tr('在线 / 异常 AGV', 'Online / Broken'), value: `${stats.onlineCount} / ${stats.brokenCount}`, tone: stats.brokenCount > 0 ? 'err' : 'ok' },
  { label: tr('订单 / 即时动作', 'Orders / Actions'), value: `${stats.ordersSent} / ${stats.actionsSent}` },
  { label: tr('收到状态 / 遗嘱', 'States / LWT'), value: `${stats.statesRecv} / ${stats.lwtFired}`, tone: stats.lwtFired > 0 ? 'warn' : '' },
  { label: tr('保留消息', 'Retained'), value: stats.retainedCount },
])

const selectedAGV = computed(() => agvs.value.find((a) => a.key === selectedKey.value) || agvs.value[0] || null)

function connTagType(st) {
  if (st === 'ONLINE') return 'success'
  if (st === 'CONNECTIONBROKEN') return 'danger'
  return 'info'
}

function fmtPos(pos) {
  if (!pos) return '-'
  return `(${Number(pos.x || 0).toFixed(2)}, ${Number(pos.y || 0).toFixed(2)})`
}

function fmtJSON(v) {
  if (!v) return ''
  try { return JSON.stringify(v, null, 2) } catch { return String(v) }
}

// Compute SVG fleet map projection from selected AGV's order, trail, and position.
const mapView = computed(() => {
  const pts = []
  const agv = selectedAGV.value
  const nodes = agv?.lastOrder?.nodes || orderForm.nodes.map((n, i) => ({
    nodeId: n.nodeId,
    sequenceId: i * 2,
    released: n.released,
    nodePosition: { x: Number(n.x) || 0, y: Number(n.y) || 0 },
  }))
  const edges = agv?.lastOrder?.edges || []
  for (const n of nodes) {
    if (n.nodePosition) pts.push({ x: n.nodePosition.x, y: n.nodePosition.y })
  }
  const trail = agv?.trail || []
  for (const p of trail) pts.push({ x: p.x, y: p.y })
  const pos = agv?.visualization?.agvPosition || agv?.state?.agvPosition
  if (pos) pts.push({ x: pos.x, y: pos.y })
  if (!pts.length) pts.push({ x: 0, y: 0 }, { x: 6, y: 4 })

  let minX = Math.min(...pts.map((p) => p.x)) - 1.5
  let maxX = Math.max(...pts.map((p) => p.x)) + 1.5
  let minY = Math.min(...pts.map((p) => p.y)) - 1.5
  let maxY = Math.max(...pts.map((p) => p.y)) + 1.5
  if (maxX - minX < 4) { minX -= 2; maxX += 2 }
  if (maxY - minY < 4) { minY -= 2; maxY += 2 }

  const W = 420
  const H = 220
  const pad = 22
  const sx = (W - pad * 2) / (maxX - minX)
  const sy = (H - pad * 2) / (maxY - minY)
  const s = Math.min(sx, sy)
  const offX = pad + ((W - pad * 2) - (maxX - minX) * s) / 2
  const offY = pad + ((H - pad * 2) - (maxY - minY) * s) / 2
  const proj = (x, y) => ({ x: offX + (x - minX) * s, y: H - (offY + (y - minY) * s) })

  const nodeMap = {}
  const svgNodes = nodes.filter((n) => n.nodePosition).map((n) => {
    const p = proj(n.nodePosition.x, n.nodePosition.y)
    nodeMap[n.nodeId] = p
    return { id: n.nodeId, x: p.x, y: p.y, released: n.released, rawX: n.nodePosition.x, rawY: n.nodePosition.y }
  })

  const svgEdges = []
  if (edges.length) {
    for (const e of edges) {
      const a = nodeMap[e.startNodeId]
      const b = nodeMap[e.endNodeId]
      if (a && b) svgEdges.push({ id: e.edgeId, x1: a.x, y1: a.y, x2: b.x, y2: b.y, released: e.released })
    }
  } else {
    for (let i = 0; i < svgNodes.length - 1; i++) {
      svgEdges.push({
        id: `E${i}`,
        x1: svgNodes[i].x,
        y1: svgNodes[i].y,
        x2: svgNodes[i + 1].x,
        y2: svgNodes[i + 1].y,
        released: svgNodes[i].released && svgNodes[i + 1].released,
      })
    }
  }

  const trailStr = trail.map((p) => { const q = proj(p.x, p.y); return `${q.x.toFixed(1)},${q.y.toFixed(1)}` }).join(' ')
  const agvPt = pos ? {
    ...proj(pos.x, pos.y),
    deg: -((pos.theta || 0) * 180) / Math.PI,
    label: agv?.serialNumber || '',
    bat: agv?.state?.batteryState?.batteryCharge ?? null,
    broken: agv?.connectionState === 'CONNECTIONBROKEN',
  } : null

  return { W, H, svgNodes, svgEdges, trailStr, agvPt }
})

function syncGov(gov) {
  const g = gov || defaultGovernance()
  const wl = Array.isArray(g.ipWhitelist) ? g.ipWhitelist : ['127.0.0.1', '::1']
  config.governance = {
    maxConnections: Number(g.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: wl,
    ipWhitelistText: wl.join('\n'),
    responseDelayMs: Number(g.responseDelayMs) || 0,
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildGovernancePayload() {
  const wl = String(config.governance.ipWhitelistText || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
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
    port: Number(config.port) || 1883,
    transport: 'tcp',
    interfaceName: config.interfaceName || 'uagv',
    majorVersion: config.majorVersion || 'v2',
    version: config.version || '2.1.0',
    allowAnonymous: Boolean(config.allowAnonymous),
    users: config.users.map((u) => ({ username: u.username, password: u.password, role: u.role || 'agv' })),
    keepAliveTimeoutSec: Number(config.keepAliveTimeoutSec) || 0,
    defaultMapId: config.defaultMapId || 'factory-floor-1',
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.agvs)) {
    agvs.value = p.agvs
    if (!selectedKey.value && p.agvs.length) {
      selectedKey.value = p.agvs[0].key
      orderForm.manufacturer = p.agvs[0].manufacturer
      orderForm.serialNumber = p.agvs[0].serialNumber
    }
  }
  if (Array.isArray(p.retained)) retained.value = p.retained
  if (Array.isArray(p.history)) history.value = p.history
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, users, ...rest } = p.config
    Object.assign(config, rest)
    config.users = Array.isArray(users) ? users.map((u) => ({ ...u })) : []
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

function selectAGVRow(row) {
  if (!row) return
  selectedKey.value = row.key
  orderForm.manufacturer = row.manufacturer
  orderForm.serialNumber = row.serialNumber
}

function addNode() {
  const idx = orderForm.nodes.length
  const last = orderForm.nodes[idx - 1]
  orderForm.nodes.push({
    nodeId: `N${idx}`,
    x: last ? Number(last.x) + 2 : 0,
    y: last ? Number(last.y) : 0,
    theta: 0,
    released: true,
    actionType: '',
    blockingType: 'NONE',
  })
}

async function sendOrder() {
  if (!props.running) return ElMessage.warning(tr('请先启动服务端', 'Start the server first'))
  if (!orderForm.nodes.length) return ElMessage.warning(tr('至少需要 1 个节点', 'At least 1 node is required'))
  const ts = Date.now() % 100000
  const nodes = orderForm.nodes.map((n, i) => ({
    nodeId: n.nodeId.trim() || `N${i}`,
    sequenceId: i * 2,
    released: Boolean(n.released),
    nodePosition: {
      x: Number(n.x) || 0,
      y: Number(n.y) || 0,
      theta: Number(n.theta) || 0,
      mapId: orderForm.mapId || 'factory-floor-1',
    },
    actions: n.actionType ? [{
      actionId: `act-${n.nodeId}-${ts}-${i}`,
      actionType: n.actionType,
      blockingType: n.blockingType || 'NONE',
    }] : [],
  }))
  const edges = []
  for (let i = 0; i < nodes.length - 1; i++) {
    edges.push({
      edgeId: `E${i}_${nodes[i].nodeId}_${nodes[i + 1].nodeId}`,
      sequenceId: i * 2 + 1,
      released: nodes[i].released && nodes[i + 1].released,
      startNodeId: nodes[i].nodeId,
      endNodeId: nodes[i + 1].nodeId,
      maxSpeed: Number(orderForm.maxSpeed) || 2.0,
      actions: [],
    })
  }
  try {
    const snap = await invoke('send_order', {
      interfaceName: config.interfaceName || 'uagv',
      majorVersion: config.majorVersion || 'v2',
      manufacturer: orderForm.manufacturer.trim(),
      serialNumber: orderForm.serialNumber.trim(),
      orderId: orderForm.orderId.trim() || `ORD-${ts}`,
      orderUpdateId: Number(orderForm.orderUpdateId) || 0,
      nodes,
      edges,
    })
    applyData(snap, false)
    ElMessage.success(tr(`已下发订单 ${orderForm.orderId}`, `Order ${orderForm.orderId} dispatched`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendInstant(actionType, params = []) {
  if (!props.running) return ElMessage.warning(tr('请先启动服务端', 'Start the server first'))
  try {
    const snap = await invoke('send_instant_action', {
      interfaceName: config.interfaceName || 'uagv',
      majorVersion: config.majorVersion || 'v2',
      manufacturer: orderForm.manufacturer.trim(),
      serialNumber: orderForm.serialNumber.trim(),
      actionType,
      blockingType: 'NONE',
      actionParameters: params,
    })
    applyData(snap, false)
    ElMessage.success(tr(`已下发即时动作 ${actionType}`, `Sent instantAction ${actionType}`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendInitPosition() {
  await sendInstant('initPosition', [
    { key: 'x', value: Number(initPoseForm.x) || 0 },
    { key: 'y', value: Number(initPoseForm.y) || 0 },
    { key: 'theta', value: Number(initPoseForm.theta) || 0 },
    { key: 'mapId', value: initPoseForm.mapId || 'factory-floor-1' },
    { key: 'lastNodeId', value: initPoseForm.lastNodeId || '' },
  ])
}

async function removeAGV(key) {
  try { applyData(await invoke('remove_agv', { key }), false) } catch (e) { ElMessage.error(formatError(e)) }
}

function addUser() { config.users.push({ username: '', password: '', role: 'agv' }) }

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('VDA 5050 配置已保存并应用', 'VDA 5050 config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('连接控制与异常注入已保存', 'Connection controls & fault rules saved'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Stats reset')) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyData(await invoke('disconnect_conn', { id }), false) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 VDA 5050 配置文件', 'Select VDA 5050 Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('vda5050-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认配置', 'Restored default config')) } catch (e) { ElMessage.error(formatError(e)) } }

watch(() => props.running, () => loadSnapshot(false))

let timer = null
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('vda5050:server', (p) => applyData(p, false)))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('车队与调度', 'Fleet & Dispatch')" name="fleet">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
        <div class="stat-grid">
          <div class="stat-card"><div class="stat-label">{{ tr('在线 AGV', 'Online AGVs') }}</div><div class="stat-val ok">{{ stats.onlineCount }} / {{ stats.agvCount }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('异常断线 (LWT)', 'Broken (LWT)') }}</div><div class="stat-val" :class="stats.brokenCount > 0 ? 'err' : ''">{{ stats.brokenCount }} ({{ stats.lwtFired }})</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('已发订单', 'Orders Sent') }}</div><div class="stat-val">{{ stats.ordersSent }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('即时动作', 'InstantActions') }}</div><div class="stat-val">{{ stats.actionsSent }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('收到状态帧', 'States Recv') }}</div><div class="stat-val ok">{{ stats.statesRecv }}</div></div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <div style="display: flex; align-items: center; gap: 8px">
              <span>{{ tr('车队 AGV / AMR 列表', 'Fleet AGVs / AMRs') }}</span>
              <span class="muted mono" style="font-size: 11px">{{ listenAddr || `${config.host}:${config.port}` }}</span>
            </div>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
          <el-table :data="agvs" border stripe size="small" max-height="150" highlight-current-row @row-click="selectAGVRow" :empty-text="tr('等待 AGV 接入并发布 connection/state', 'Waiting for AGVs to connect')">
            <el-table-column prop="key" label="AGV" min-width="135" class-name="mono" />
            <el-table-column :label="tr('连接状态', 'Connection')" width="142" align="center">
              <template #default="{ row }"><el-tag size="small" :type="connTagType(row.connectionState)">{{ row.connectionState }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="version" :label="tr('版本', 'Ver')" width="68" class-name="mono" />
            <el-table-column :label="tr('电量', 'Bat')" width="78" align="right" class-name="mono">
              <template #default="{ row }">{{ row.state ? `${row.state.batteryState.batteryCharge.toFixed(1)}%` : '-' }}</template>
            </el-table-column>
            <el-table-column :label="tr('位置 (x, y)', 'Pos (x, y)')" width="118" class-name="mono">
              <template #default="{ row }">{{ fmtPos(row.visualization?.agvPosition || row.state?.agvPosition) }}</template>
            </el-table-column>
            <el-table-column :label="tr('模式 / 状态', 'Mode / State')" width="145" class-name="mono">
              <template #default="{ row }">{{ row.state ? `${row.state.operatingMode} ${row.state.paused ? 'PAUSED' : (row.state.driving ? 'DRV' : 'IDLE')}` : '-' }}</template>
            </el-table-column>
            <el-table-column :label="tr('当前订单 / 末节点', 'Order / LastNode')" min-width="140" class-name="mono">
              <template #default="{ row }">{{ row.state ? `${row.state.orderId || '-'} / ${row.state.lastNodeId || '-'}` : '-' }}</template>
            </el-table-column>
            <el-table-column prop="lastSeen" :label="tr('最近上报', 'Seen')" width="84" class-name="mono" />
            <el-table-column :label="tr('操作', 'Act')" width="60" align="center">
              <template #default="{ row }"><el-button link type="danger" size="small" :icon="Delete" @click.stop="removeAGV(row.key)" /></template>
            </el-table-column>
          </el-table>
        </div>

        <div style="display: grid; grid-template-columns: minmax(300px, 1fr) minmax(380px, 1.35fr); gap: 8px">
          <div class="section-card" style="margin-bottom: 0; display: flex; flex-direction: column; gap: 6px">
            <div class="section-title">
              <span>{{ tr('2D 车队轨迹与节点图', '2D Fleet Map & Order Graph') }}</span>
              <span class="muted mono" style="font-size: 11px">{{ selectedAGV ? selectedAGV.key : tr('预览', 'Preview') }}</span>
            </div>
            <svg :viewBox="`0 0 ${mapView.W} ${mapView.H}`" style="width: 100%; height: 220px; background: var(--bg-soft, #f7f9fc); border: 1px solid var(--border, #dcdfe6); border-radius: 6px">
              <line v-for="e in mapView.svgEdges" :key="e.id" :x1="e.x1" :y1="e.y1" :x2="e.x2" :y2="e.y2"
                :stroke="e.released ? '#409EFF' : '#909399'" :stroke-dasharray="e.released ? '' : '5,4'" stroke-width="2.5" />
              <polyline v-if="mapView.trailStr" :points="mapView.trailStr" fill="none" stroke="#67C23A" stroke-width="2" opacity="0.8" />
              <g v-for="n in mapView.svgNodes" :key="n.id">
                <circle :cx="n.x" :cy="n.y" r="6" :fill="n.released ? '#409EFF' : '#fff'" :stroke="n.released ? '#1d4ed8' : '#909399'" stroke-width="2" />
                <text :x="n.x + 8" :y="n.y - 6" font-size="10" fill="#303133" font-family="monospace">{{ n.id }} ({{ n.rawX }},{{ n.rawY }})</text>
              </g>
              <g v-if="mapView.agvPt" :transform="`translate(${mapView.agvPt.x}, ${mapView.agvPt.y}) rotate(${mapView.agvPt.deg})`">
                <polygon points="12,0 -8,-7 -5,0 -8,7" :fill="mapView.agvPt.broken ? '#F56C6C' : '#E6A23C'" stroke="#303133" stroke-width="1.2" />
              </g>
              <text v-if="mapView.agvPt" :x="mapView.agvPt.x" :y="mapView.agvPt.y + 18" text-anchor="middle" font-size="10" fill="#303133" font-family="monospace">
                {{ mapView.agvPt.label }}{{ mapView.agvPt.bat !== null ? ` ${mapView.agvPt.bat.toFixed(0)}%` : '' }}
              </text>
            </svg>
            <div class="muted" style="font-size: 11px">{{ tr('实线=Base 已放行，虚线=Horizon 展望，绿线=行驶轨迹', 'Solid = Base (released), Dashed = Horizon, Green = Trail') }}</div>

            <div style="border-top: 1px dashed var(--border, #dcdfe6); padding-top: 6px; display: flex; flex-direction: column; gap: 6px">
              <div style="font-size: 12px; font-weight: 600">{{ tr('即时动作 InstantActions', 'InstantActions') }}</div>
              <div style="display: flex; flex-wrap: wrap; gap: 4px">
                <el-button size="small" type="warning" :disabled="!running" @click="sendInstant('startPause')">startPause</el-button>
                <el-button size="small" type="success" :disabled="!running" @click="sendInstant('stopPause')">stopPause</el-button>
                <el-button size="small" type="danger" :disabled="!running" @click="sendInstant('cancelOrder')">cancelOrder</el-button>
                <el-button size="small" :disabled="!running" @click="sendInstant('factsheetRequest')">factsheetRequest</el-button>
                <el-button size="small" :disabled="!running" @click="sendInstant('stateRequest')">stateRequest</el-button>
                <el-button size="small" :disabled="!running" @click="sendInstant('startCharging')">startCharging</el-button>
                <el-button size="small" :disabled="!running" @click="sendInstant('stopCharging')">stopCharging</el-button>
              </div>
              <div style="display: flex; gap: 4px; flex-wrap: wrap; align-items: center">
                <span class="muted" style="font-size: 11px">initPosition:</span>
                <el-input-number v-model="initPoseForm.x" size="small" :controls="false" style="width: 58px" placeholder="x" />
                <el-input-number v-model="initPoseForm.y" size="small" :controls="false" style="width: 58px" placeholder="y" />
                <el-input-number v-model="initPoseForm.theta" size="small" :controls="false" style="width: 58px" placeholder="θ" />
                <el-input v-model="initPoseForm.mapId" size="small" class="mono" style="width: 110px" placeholder="mapId" />
                <el-button size="small" type="primary" :disabled="!running" @click="sendInitPosition">{{ tr('发送', 'Send') }}</el-button>
              </div>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0; display: flex; flex-direction: column; gap: 6px">
            <div class="section-title">
              <span>{{ tr('订单下发构造器 (Order)', 'Order Builder') }}</span>
              <div class="toolbar-group">
                <el-button size="small" :icon="Plus" @click="addNode">{{ tr('加节点', 'Add Node') }}</el-button>
                <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="sendOrder">{{ tr('发送 Order', 'Send Order') }}</el-button>
              </div>
            </div>
            <el-form inline size="small" label-width="64px">
              <el-form-item label="Mfr"><el-input v-model="orderForm.manufacturer" class="mono" style="width: 96px" /></el-form-item>
              <el-form-item label="Serial"><el-input v-model="orderForm.serialNumber" class="mono" style="width: 96px" /></el-form-item>
              <el-form-item label="OrderID"><el-input v-model="orderForm.orderId" class="mono" style="width: 100px" /></el-form-item>
              <el-form-item label="UpdID"><el-input-number v-model="orderForm.orderUpdateId" :min="0" :controls="false" style="width: 56px" /></el-form-item>
              <el-form-item label="Map"><el-input v-model="orderForm.mapId" class="mono" style="width: 112px" /></el-form-item>
              <el-form-item :label="tr('限速', 'vMax')"><el-input-number v-model="orderForm.maxSpeed" :min="0.1" :max="20" :step="0.5" :controls="false" style="width: 56px" /></el-form-item>
            </el-form>
            <el-table :data="orderForm.nodes" border size="small" max-height="220">
              <el-table-column label="NodeID" width="76"><template #default="{ row }"><el-input v-model="row.nodeId" size="small" class="mono" /></template></el-table-column>
              <el-table-column label="X(m)" width="62"><template #default="{ row }"><el-input-number v-model="row.x" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
              <el-table-column label="Y(m)" width="62"><template #default="{ row }"><el-input-number v-model="row.y" :controls="false" size="small" style="width: 100%" /></template></el-table-column>
              <el-table-column :label="tr('放行', 'Rel')" width="48" align="center"><template #default="{ row }"><el-checkbox v-model="row.released" /></template></el-table-column>
              <el-table-column :label="tr('动作', 'Action')" min-width="112">
                <template #default="{ row }">
                  <el-select v-model="row.actionType" size="small" style="width: 100%">
                    <el-option v-for="a in actionTypeOptions" :key="a.value" :value="a.value" :label="a.label" />
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column label="Block" width="76">
                <template #default="{ row }">
                  <el-select v-model="row.blockingType" size="small" style="width: 100%">
                    <el-option v-for="b in blockingOptions" :key="b.value" :value="b.value" :label="b.label" />
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column width="40" align="center">
                <template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="orderForm.nodes.splice($index, 1)" /></template>
              </el-table-column>
            </el-table>
          </div>
        </div>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('状态 / Factsheet / 保留', 'State / Factsheet / Retained')" name="inspect">
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; height: 100%; overflow: auto">
        <div class="section-card" style="margin-bottom: 0; display: flex; flex-direction: column; gap: 6px">
          <div class="section-title"><span>{{ tr('选中 AGV 最新 State JSON', 'Selected AGV Latest State') }}</span></div>
          <pre class="mono" style="margin: 0; font-size: 11px; max-height: 220px; overflow: auto; white-space: pre-wrap">{{ selectedAGV?.state ? fmtJSON(selectedAGV.state) : tr('暂无状态上报', 'No state reported yet') }}</pre>
          <div class="section-title" style="margin-top: 6px"><span>{{ tr('选中 AGV Factsheet', 'Selected AGV Factsheet') }}</span></div>
          <pre class="mono" style="margin: 0; font-size: 11px; max-height: 180px; overflow: auto; white-space: pre-wrap">{{ selectedAGV?.factsheet ? fmtJSON(selectedAGV.factsheet) : tr('暂无 Factsheet', 'No factsheet received yet') }}</pre>
        </div>
        <div class="section-card" style="margin-bottom: 0; display: flex; flex-direction: column; gap: 8px">
          <div class="section-title"><span>{{ tr(`保留消息 Retained (${retained.length})`, `Retained Messages (${retained.length})`) }}</span></div>
          <el-table :data="retained" border stripe size="small" max-height="180" :empty-text="tr('暂无保留消息', 'No retained messages')">
            <el-table-column prop="topic" :label="tr('主题', 'Topic')" min-width="180" class-name="mono" />
            <el-table-column prop="qos" label="QoS" width="52" align="center" />
            <el-table-column prop="updatedAt" :label="tr('更新', 'Time')" width="78" class-name="mono" />
            <el-table-column prop="payload" :label="tr('载荷', 'Payload')" min-width="180" class-name="mono" show-overflow-tooltip />
          </el-table>
          <div class="section-title"><span>{{ tr(`下发历史 (${history.length})`, `Dispatch History (${history.length})`) }}</span></div>
          <el-table :data="history" border stripe size="small" max-height="190" :empty-text="tr('暂无下发记录', 'No dispatches yet')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="78" class-name="mono" />
            <el-table-column prop="kind" :label="tr('类型', 'Kind')" width="110" class-name="mono" />
            <el-table-column prop="agvKey" label="AGV" width="125" class-name="mono" />
            <el-table-column prop="summary" :label="tr('摘要', 'Summary')" min-width="180" class-name="mono" />
          </el-table>
        </div>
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
        :identity-label="tr('ClientID / AGV 状态', 'ClientID / AGV State')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('AGV序列号/ClientID/主题或空=全部', 'Serial/ClientID/Topic or blank=all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('独立保存为 vda5050-server.json', 'Saved independently as vda5050-server.json') }}</span>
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
        <div class="section-title"><span>{{ tr('监听与 Broker 参数（MQTT 3.1.1 / VDA 5050 v2.x）', 'Listen & Broker Parameters (MQTT 3.1.1 / VDA 5050 v2.x)') }}</span></div>
        <el-form inline label-width="148px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px">
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('接口前缀', 'Interface Name')"><el-input v-model="config.interfaceName" class="mono" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('主版本段', 'Major Version')"><el-input v-model="config.majorVersion" class="mono" style="width: 80px" /></el-form-item>
          <el-form-item :label="tr('协议版本', 'Spec Version')"><el-input v-model="config.version" class="mono" style="width: 96px" /></el-form-item>
          <el-form-item :label="tr('默认地图 ID', 'Default Map ID')"><el-input v-model="config.defaultMapId" class="mono" style="width: 150px" /></el-form-item>
          <el-form-item :label="tr('允许匿名连接', 'Allow Anonymous')"><el-switch v-model="config.allowAnonymous" /></el-form-item>
        </el-form>
        <div class="section-title" style="margin-top: 6px">
          <span>{{ tr('鉴权账号（日志与十六进制自动脱敏）', 'Auth Accounts (Redacted in Logs/Hex)') }}</span>
          <el-button size="small" :icon="Plus" @click="addUser">{{ tr('添加账号', 'Add User') }}</el-button>
        </div>
        <el-table :data="config.users" border size="small" max-height="150" style="margin-bottom: 10px" :empty-text="tr('无账号（允许匿名时忽略）', 'No accounts configured')">
          <el-table-column :label="tr('用户名', 'Username')"><template #default="{ row }"><el-input v-model="row.username" size="small" class="mono" /></template></el-table-column>
          <el-table-column :label="tr('密码', 'Password')"><template #default="{ row }"><el-input v-model="row.password" size="small" type="password" show-password class="mono" /></template></el-table-column>
          <el-table-column :label="tr('角色', 'Role')" width="110"><template #default="{ row }"><el-input v-model="row.role" size="small" class="mono" /></template></el-table-column>
          <el-table-column width="50" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="config.users.splice($index, 1)" /></template></el-table-column>
        </el-table>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
