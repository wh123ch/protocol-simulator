<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Warning, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })

const tab = ref('live')

const config = reactive({
  host: '127.0.0.1',
  port: 1883,
  transport: 'tcp',
  clientId: 'protosim-agv-001',
  username: '',
  password: '',
  keepAliveSec: 30,
  interfaceName: 'uagv',
  majorVersion: 'v2',
  version: '2.1.0',
  manufacturer: 'ProtoSim',
  serialNumber: 'AGV-001',
  mapId: 'factory-floor-1',
  initX: 0,
  initY: 0,
  initTheta: 0,
  initBattery: 85,
  maxSpeed: 2.0,
  stateIntervalMs: 1000,
  visIntervalMs: 500,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  lastError: '',
  reconnectAttempts: 0,
})

const vehicleState = ref(null)
const lastOrder = ref(null)
const trail = ref([])
const instantLog = ref([])
const topics = reactive({ order: '', state: '', connection: '' })

const manualForm = reactive({
  batteryCharge: 85,
  charging: false,
  operatingMode: 'AUTOMATIC',
  eStop: 'NONE',
  fieldViolation: false,
  paused: false,
  x: 0,
  y: 0,
  theta: 0,
  mapId: 'factory-floor-1',
})

const errForm = reactive({
  errorType: 'obstacleWarning',
  errorLevel: 'WARNING',
  errorDescription: 'Simulated front lidar obstacle',
  errorHint: 'Clear corridor',
})

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已上线 ONLINE', 'ONLINE')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Stopped')
  }
})

const modeOptions = computed(() => [
  { value: 'AUTOMATIC', label: 'AUTOMATIC' },
  { value: 'SEMIAUTOMATIC', label: 'SEMIAUTOMATIC' },
  { value: 'MANUAL', label: 'MANUAL' },
  { value: 'SERVICE', label: 'SERVICE' },
  { value: 'TEACHIN', label: 'TEACHIN' },
])

const estopOptions = computed(() => [
  { value: 'NONE', label: 'NONE' },
  { value: 'AUTOACK', label: 'AUTOACK' },
  { value: 'MANUAL', label: 'MANUAL' },
  { value: 'REMOTE', label: 'REMOTE' },
])

const errLevelOptions = computed(() => [
  { value: 'WARNING', label: 'WARNING' },
  { value: 'FATAL', label: 'FATAL' },
])

const mapView = computed(() => {
  const pts = []
  const nodes = lastOrder.value?.nodes || []
  const edges = lastOrder.value?.edges || []
  for (const n of nodes) if (n.nodePosition) pts.push({ x: n.nodePosition.x, y: n.nodePosition.y })
  for (const p of trail.value) pts.push({ x: p.x, y: p.y })
  const pos = vehicleState.value?.agvPosition
  if (pos) pts.push({ x: pos.x, y: pos.y })
  if (!pts.length) pts.push({ x: -1, y: -1 }, { x: 6, y: 4 })

  let minX = Math.min(...pts.map((p) => p.x)) - 1.5
  let maxX = Math.max(...pts.map((p) => p.x)) + 1.5
  let minY = Math.min(...pts.map((p) => p.y)) - 1.5
  let maxY = Math.max(...pts.map((p) => p.y)) + 1.5
  if (maxX - minX < 4) { minX -= 2; maxX += 2 }
  if (maxY - minY < 4) { minY -= 2; maxY += 2 }

  const W = 420
  const H = 220
  const pad = 22
  const s = Math.min((W - pad * 2) / (maxX - minX), (H - pad * 2) / (maxY - minY))
  const offX = pad + ((W - pad * 2) - (maxX - minX) * s) / 2
  const offY = pad + ((H - pad * 2) - (maxY - minY) * s) / 2
  const proj = (x, y) => ({ x: offX + (x - minX) * s, y: H - (offY + (y - minY) * s) })

  const nodeMap = {}
  const svgNodes = nodes.filter((n) => n.nodePosition).map((n) => {
    const p = proj(n.nodePosition.x, n.nodePosition.y)
    nodeMap[n.nodeId] = p
    return { id: n.nodeId, x: p.x, y: p.y, released: n.released }
  })
  const svgEdges = edges.map((e) => {
    const a = nodeMap[e.startNodeId]
    const b = nodeMap[e.endNodeId]
    return a && b ? { id: e.edgeId, x1: a.x, y1: a.y, x2: b.x, y2: b.y, released: e.released } : null
  }).filter(Boolean)
  const trailStr = trail.value.map((p) => { const q = proj(p.x, p.y); return `${q.x.toFixed(1)},${q.y.toFixed(1)}` }).join(' ')
  const agvPt = pos ? { ...proj(pos.x, pos.y), deg: -((pos.theta || 0) * 180) / Math.PI } : null
  return { W, H, svgNodes, svgEdges, trailStr, agvPt }
})

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 1883,
    keepAliveSec: Number(config.keepAliveSec) || 0,
    initX: Number(config.initX) || 0,
    initY: Number(config.initY) || 0,
    initTheta: Number(config.initTheta) || 0,
    initBattery: Number(config.initBattery) || 85,
    maxSpeed: Number(config.maxSpeed) || 2.0,
    stateIntervalMs: Number(config.stateIntervalMs) || 1000,
    visIntervalMs: Number(config.visIntervalMs) || 0,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.vehicleState) vehicleState.value = s.vehicleState
  if (s.lastOrder !== undefined) lastOrder.value = s.lastOrder
  if (Array.isArray(s.trail)) trail.value = s.trail
  if (Array.isArray(s.instantLog)) instantLog.value = s.instantLog
  if (s.orderTopic) topics.order = s.orderTopic
  if (s.stateTopic) topics.state = s.stateTopic
  if (s.connTopic) topics.connection = s.connTopic
  if (includeConfig && s.config) {
    Object.assign(config, s.config)
    manualForm.batteryCharge = s.config.initBattery ?? 85
    manualForm.x = s.config.initX ?? 0
    manualForm.y = s.config.initY ?? 0
    manualForm.theta = s.config.initTheta ?? 0
    manualForm.mapId = s.config.mapId || 'factory-floor-1'
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applySnap(await invoke('get_snapshot'), includeConfig) } catch {}
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSimDrop() {
  try { applySnap(await invoke('simulate_unexpected_drop'), false); ElMessage.warning(tr('已触发异常断线（LWT）', 'Triggered unexpected drop (LWT)')) } catch (e) { ElMessage.error(formatError(e)) }
}

async function pubNow(cmd, msg) {
  try { applySnap(await invoke(cmd), false); ElMessage.success(msg) } catch (e) { ElMessage.error(formatError(e)) }
}

async function applyVehicleState() {
  try {
    applySnap(await invoke('set_vehicle_state', {
      batteryCharge: Number(manualForm.batteryCharge),
      charging: Boolean(manualForm.charging),
      operatingMode: manualForm.operatingMode,
      eStop: manualForm.eStop,
      fieldViolation: Boolean(manualForm.fieldViolation),
      paused: Boolean(manualForm.paused),
      x: Number(manualForm.x),
      y: Number(manualForm.y),
      theta: Number(manualForm.theta),
      mapId: manualForm.mapId,
    }), false)
    ElMessage.success(tr('车辆状态已更新并上报', 'Vehicle state updated & published'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function triggerErr() {
  try {
    applySnap(await invoke('trigger_error', { ...errForm }), false)
    ElMessage.warning(tr('已上报错误事件', 'Error reported in state'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearErrs() {
  try { applySnap(await invoke('clear_errors'), false); ElMessage.success(tr('已清除错误列表', 'Errors cleared')) } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('vda5050:client', (s) => applySnap(s, false)))
  timer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (timer) clearInterval(timer)
})
</script>

<template>
  <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
    <div class="section-card" style="margin-bottom: 0">
      <el-form size="small" inline label-width="76px">
        <el-form-item label="Broker"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 118px" /></el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 90px" /></el-form-item>
        <el-form-item label="ClientID"><el-input v-model="config.clientId" :disabled="running" class="mono" style="width: 130px" /></el-form-item>
        <el-form-item :label="tr('用户', 'User')"><el-input v-model="config.username" :disabled="running" class="mono" style="width: 84px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Pass')"><el-input v-model="config.password" :disabled="running" type="password" show-password class="mono" style="width: 96px" /></el-form-item>
        <el-form-item label="Mfr"><el-input v-model="config.manufacturer" :disabled="running" class="mono" style="width: 90px" /></el-form-item>
        <el-form-item label="Serial"><el-input v-model="config.serialNumber" :disabled="running" class="mono" style="width: 90px" /></el-form-item>
        <el-form-item :label="tr('前缀/版本', 'Iface/Ver')">
          <el-input v-model="config.interfaceName" :disabled="running" class="mono" style="width: 60px" />
          <el-input v-model="config.majorVersion" :disabled="running" class="mono" style="width: 44px; margin-left: 4px" />
        </el-form-item>
        <el-form-item :label="tr('车速m/s', 'vMax')"><el-input-number v-model="config.maxSpeed" :min="0.1" :max="20" :step="0.5" :disabled="running" controls-position="right" style="width: 80px" /></el-form-item>
        <el-form-item label="State(ms)"><el-input-number v-model="config.stateIntervalMs" :min="200" :max="30000" :step="200" :disabled="running" controls-position="right" style="width: 88px" /></el-form-item>
        <el-form-item><el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto Reconnect')" /></el-form-item>
        <el-form-item :label="tr('间隔(ms)', 'Retry(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running || !config.autoReconnect" controls-position="right" style="width: 90px" /></el-form-item>
      </el-form>
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding-top: 6px; border-top: 1px dashed var(--border)">
        <div class="toolbar-group">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
          <span class="muted mono" style="font-size: 11px">{{ topics.connection || `${config.interfaceName}/${config.majorVersion}/${config.manufacturer}/${config.serialNumber}/connection` }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :icon="Warning" type="danger" plain :disabled="!running || status.state !== 'connected'" @click="onSimDrop">{{ tr('模拟异常断线 (LWT)', 'Simulate Drop (LWT)') }}</el-button>
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('实时位姿与控制', 'Live Pose & Controls')" name="live">
        <div style="display: grid; grid-template-columns: minmax(300px, 1fr) minmax(320px, 1.1fr); gap: 8px; overflow: auto">
          <div class="section-card" style="margin-bottom: 0; display: flex; flex-direction: column; gap: 6px">
            <div class="section-title">
              <span>{{ tr('AGV 实时位姿地图', 'Live AGV Position Map') }}</span>
              <span v-if="vehicleState?.agvPosition" class="mono muted" style="font-size: 11px">
                ({{ vehicleState.agvPosition.x.toFixed(2) }}, {{ vehicleState.agvPosition.y.toFixed(2) }}) θ={{ vehicleState.agvPosition.theta.toFixed(2) }}
              </span>
            </div>
            <svg :viewBox="`0 0 ${mapView.W} ${mapView.H}`" style="width: 100%; height: 220px; background: var(--bg-soft, #f7f9fc); border: 1px solid var(--border, #dcdfe6); border-radius: 6px">
              <line v-for="e in mapView.svgEdges" :key="e.id" :x1="e.x1" :y1="e.y1" :x2="e.x2" :y2="e.y2"
                :stroke="e.released ? '#409EFF' : '#909399'" :stroke-dasharray="e.released ? '' : '5,4'" stroke-width="2.5" />
              <polyline v-if="mapView.trailStr" :points="mapView.trailStr" fill="none" stroke="#67C23A" stroke-width="2" />
              <g v-for="n in mapView.svgNodes" :key="n.id">
                <circle :cx="n.x" :cy="n.y" r="5.5" :fill="n.released ? '#409EFF' : '#fff'" stroke="#1d4ed8" stroke-width="1.5" />
                <text :x="n.x + 8" :y="n.y - 5" font-size="10" fill="#303133" font-family="monospace">{{ n.id }}</text>
              </g>
              <g v-if="mapView.agvPt" :transform="`translate(${mapView.agvPt.x}, ${mapView.agvPt.y}) rotate(${mapView.agvPt.deg})`">
                <polygon points="12,0 -8,-7 -5,0 -8,7" fill="#E6A23C" stroke="#303133" stroke-width="1.2" />
              </g>
            </svg>
            <div v-if="vehicleState" style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap; font-size: 12px" class="mono">
              <span>Order: <b>{{ vehicleState.orderId || '-' }}</b> (u={{ vehicleState.orderUpdateId }})</span>
              <span>Last: <b>{{ vehicleState.lastNodeId || '-' }}</b></span>
              <span>{{ vehicleState.paused ? 'PAUSED' : (vehicleState.driving ? 'DRIVING' : 'IDLE') }}</span>
              <span v-if="vehicleState.velocity">v={{ vehicleState.velocity.vx.toFixed(2) }} m/s</span>
            </div>
            <el-progress v-if="vehicleState" :percentage="Math.round(vehicleState.batteryState.batteryCharge)" :status="vehicleState.batteryState.charging ? 'success' : (vehicleState.batteryState.batteryCharge < 25 ? 'exception' : '')" />
          </div>

          <div class="section-card" style="margin-bottom: 0; display: flex; flex-direction: column; gap: 8px">
            <div class="section-title">
              <span>{{ tr('手动触发与车辆参数', 'Manual Publish & Vehicle Controls') }}</span>
              <div class="toolbar-group">
                <el-button size="small" :disabled="!running" @click="pubNow('publish_state', tr('已发布 state', 'Published state'))">State</el-button>
                <el-button size="small" :disabled="!running" @click="pubNow('publish_factsheet', tr('已发布 factsheet', 'Published factsheet'))">Factsheet</el-button>
                <el-button size="small" :disabled="!running" @click="pubNow('publish_vis', tr('已发布 visualization', 'Published visualization'))">Vis</el-button>
              </div>
            </div>
            <el-form size="small" inline label-width="64px">
              <el-form-item :label="tr('电量%', 'Bat%')"><el-input-number v-model="manualForm.batteryCharge" :min="0" :max="100" controls-position="right" style="width: 82px" /></el-form-item>
              <el-form-item :label="tr('充电', 'Charge')"><el-switch v-model="manualForm.charging" /></el-form-item>
              <el-form-item :label="tr('暂停', 'Pause')"><el-switch v-model="manualForm.paused" /></el-form-item>
              <el-form-item :label="tr('模式', 'Mode')"><el-select v-model="manualForm.operatingMode" style="width: 122px"><el-option v-for="m in modeOptions" :key="m.value" :value="m.value" :label="m.label" /></el-select></el-form-item>
              <el-form-item label="eStop"><el-select v-model="manualForm.eStop" style="width: 100px"><el-option v-for="e in estopOptions" :key="e.value" :value="e.value" :label="e.label" /></el-select></el-form-item>
              <el-form-item :label="tr('光幕', 'FieldV')"><el-switch v-model="manualForm.fieldViolation" /></el-form-item>
              <el-form-item label="X"><el-input-number v-model="manualForm.x" :controls="false" style="width: 60px" /></el-form-item>
              <el-form-item label="Y"><el-input-number v-model="manualForm.y" :controls="false" style="width: 60px" /></el-form-item>
              <el-form-item label="θ"><el-input-number v-model="manualForm.theta" :controls="false" style="width: 60px" /></el-form-item>
            </el-form>
            <div><el-button size="small" type="primary" :icon="Promotion" @click="applyVehicleState">{{ tr('应用并上报 State', 'Apply & Publish State') }}</el-button></div>

            <div style="border-top: 1px dashed var(--border); padding-top: 6px; display: flex; flex-direction: column; gap: 6px">
              <div style="font-size: 12px; font-weight: 600">{{ tr('错误告警注入 (state.errors)', 'Trigger Error (state.errors)') }}</div>
              <div style="display: flex; gap: 6px; flex-wrap: wrap">
                <el-input v-model="errForm.errorType" size="small" class="mono" style="width: 140px" placeholder="errorType" />
                <el-select v-model="errForm.errorLevel" size="small" style="width: 104px"><el-option v-for="l in errLevelOptions" :key="l.value" :value="l.value" :label="l.label" /></el-select>
                <el-input v-model="errForm.errorDescription" size="small" style="flex: 1; min-width: 140px" :placeholder="tr('错误描述', 'Description')" />
              </div>
              <div class="toolbar-group">
                <el-button size="small" type="warning" :disabled="!running" @click="triggerErr">{{ tr('触发错误', 'Trigger Error') }}</el-button>
                <el-button size="small" :disabled="!running" @click="clearErrs">{{ tr('清除错误', 'Clear Errors') }}</el-button>
              </div>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('节点 / 边 / 动作 / 错误', 'Nodes / Edges / Actions / Errors')" name="states">
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; overflow: auto">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr(`剩余节点 nodeStates (${vehicleState?.nodeStates?.length || 0}) / 边 edgeStates (${vehicleState?.edgeStates?.length || 0})`, `nodeStates (${vehicleState?.nodeStates?.length || 0}) / edgeStates (${vehicleState?.edgeStates?.length || 0})`) }}</span></div>
            <el-table :data="vehicleState?.nodeStates || []" border stripe size="small" max-height="110" :empty-text="tr('空闲', 'Idle')">
              <el-table-column prop="nodeId" label="NodeID" width="90" class-name="mono" />
              <el-table-column prop="sequenceId" label="Seq" width="60" class-name="mono" />
              <el-table-column prop="released" :label="tr('放行', 'Rel')" width="60"><template #default="{ row }">{{ row.released ? 'true' : 'false' }}</template></el-table-column>
              <el-table-column :label="tr('坐标', 'Pos')" min-width="110" class-name="mono"><template #default="{ row }">{{ row.nodePosition ? `(${row.nodePosition.x}, ${row.nodePosition.y})` : '-' }}</template></el-table-column>
            </el-table>
            <el-table :data="vehicleState?.edgeStates || []" border stripe size="small" max-height="90" style="margin-top: 6px" :empty-text="tr('无剩余边', 'No edges')">
              <el-table-column prop="edgeId" label="EdgeID" min-width="120" class-name="mono" />
              <el-table-column prop="sequenceId" label="Seq" width="60" class-name="mono" />
              <el-table-column prop="released" :label="tr('放行', 'Rel')" width="60"><template #default="{ row }">{{ row.released ? 'true' : 'false' }}</template></el-table-column>
            </el-table>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr(`动作状态 actionStates (${vehicleState?.actionStates?.length || 0})`, `actionStates (${vehicleState?.actionStates?.length || 0})`) }}</span></div>
            <el-table :data="vehicleState?.actionStates || []" border stripe size="small" max-height="150" :empty-text="tr('无动作', 'No actions')">
              <el-table-column prop="actionType" :label="tr('类型', 'Type')" width="115" class-name="mono" />
              <el-table-column prop="actionStatus" :label="tr('状态', 'Status')" width="96" class-name="mono" />
              <el-table-column prop="resultDescription" :label="tr('结果', 'Result')" min-width="120" />
            </el-table>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr(`活跃错误 errors (${vehicleState?.errors?.length || 0})`, `errors (${vehicleState?.errors?.length || 0})`) }}</span></div>
            <el-table :data="vehicleState?.errors || []" border stripe size="small" max-height="140" :empty-text="tr('无错误', 'No errors')">
              <el-table-column prop="errorType" label="Type" width="130" class-name="mono" />
              <el-table-column prop="errorLevel" label="Level" width="84" class-name="mono" />
              <el-table-column prop="errorDescription" :label="tr('描述', 'Description')" min-width="140" />
            </el-table>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr(`收到即时动作记录 (${instantLog.length})`, `InstantActions Log (${instantLog.length})`) }}</span></div>
            <pre class="mono" style="margin: 0; font-size: 11px; max-height: 140px; overflow: auto">{{ instantLog.join('\n') || tr('暂无记录', 'None') }}</pre>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
