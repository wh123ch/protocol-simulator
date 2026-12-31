<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Search, Promotion, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 20547,
  transport: 'tcp',
  connectTimeoutMs: 5000,
  requestTimeoutMs: 3000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  queryOnConnect: true,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  lastError: '',
  peer: '',
  lastQueryAt: '',
  totalTx: 0,
  totalRx: 0,
  totalErrors: 0,
  reconnectCount: 0,
  hasDeviceInfo: false,
  headerHex: '',
  deviceInfo: {
    ladderLogicRuntime: '',
    plcType: '',
    projectName: '',
    bootProject: '',
    sourceCode: '',
  },
  lastReplyHex: '',
})

const history = ref([])
const rawHex = ref('CC 01 00 0B 40 02 00 00 47 EE')
const lastRawReply = ref('')

const transportOptions = computed(() => [
  { value: 'tcp', label: 'TCP' },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return mapStatus('已连接')
    case 'reconnecting': return mapStatus('重连中')
    case 'disconnected': return mapStatus('已断开')
    default: return mapStatus('已停止')
  }
})

const infoRows = computed(() => [
  {
    field: tr('Ladder Logic Runtime（梯形图运行时）', 'Ladder Logic Runtime'),
    offset: '12 (Lua 13)',
    value: status.hasDeviceInfo ? status.deviceInfo.ladderLogicRuntime : '—',
  },
  {
    field: tr('PLC Type（控制器型号）', 'PLC Type'),
    offset: '44 (Lua 45)',
    value: status.hasDeviceInfo ? status.deviceInfo.plcType : '—',
  },
  {
    field: tr('Project Name（工程名）', 'Project Name'),
    offset: '77 (Lua 78)',
    value: status.hasDeviceInfo ? status.deviceInfo.projectName : '—',
  },
  {
    field: tr('Boot Project（启动工程）', 'Boot Project'),
    offset: tr('顺序 C 字符串', 'Sequential C-str'),
    value: status.hasDeviceInfo ? status.deviceInfo.bootProject : '—',
  },
  {
    field: tr('Project Source Code（源码状态）', 'Project Source Code'),
    offset: tr('顺序 C 字符串', 'Sequential C-str'),
    value: status.hasDeviceInfo ? status.deviceInfo.sourceCode : '—',
  },
  {
    field: tr('Header [1..11]（未定义头字节）', 'Header [1..11] (unspec)'),
    offset: '1..11 (Lua 2..12)',
    value: status.headerHex || '—',
  },
])

function buildConfigPayload() {
  return {
    host: String(config.host || '127.0.0.1').trim(),
    port: Number(config.port) || 20547,
    transport: 'tcp',
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 3000,
    autoReconnect: Boolean(config.autoReconnect),
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    queryOnConnect: Boolean(config.queryOnConnect),
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) {
    const { deviceInfo, ...rest } = s.status
    Object.assign(status, rest)
    if (deviceInfo) Object.assign(status.deviceInfo, deviceInfo)
  }
  if (Array.isArray(s.history)) history.value = s.history
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function onReconnect() {
  try {
    applySnap(await invoke('reconnect'), false)
    ElMessage.info(tr('已触发立即重连', 'Immediate reconnect triggered'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onQueryInfo() {
  try {
    const res = await invoke('query_info')
    applySnap(res, false)
    ElMessage.success(tr('已完成设备信息查询', 'Device info query completed'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendRaw() {
  try {
    const res = await invoke('send_raw', { hex: rawHex.value })
    applySnap(res, false)
    lastRawReply.value = res?.replyHex || ''
    ElMessage.success(tr('原始 HEX 探测已收到应答', 'Raw HEX probe reply received'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onClearHistory() {
  try {
    applySnap(await invoke('clear_history'), false)
  } catch {}
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('proconos:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; overflow: hidden">
    <div class="section-card" style="padding: 8px 12px; margin-bottom: 0; background: #eff6ff; border-color: #bfdbfe; font-size: 12px; color: #1e40af">
      {{ tr('已知边界：仅支持公开核实的 proconos-info.nse 信息查询子集（TCP 20547）。工程下载、启停控制、变量/内存读写等专有命令未公开且未实现；原始 HEX 探测可用于对目标设备做自定义探测并查看返回字节。', 'Scope boundary: Supports only the publicly verified proconos-info.nse info-query subset (TCP 20547). Proprietary download, RUN/STOP, and variable/memory commands are not public and not implemented; use Raw HEX Probe for custom probes.') }}
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px">
        <div class="toolbar-group">
          <span
            class="status-pill"
            :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"
          >
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <span class="muted mono" style="font-size: 11px">TX={{ status.totalTx }} · RX={{ status.totalRx }} · ERR={{ status.totalErrors }} · REC={{ status.reconnectCount }}</span>
          <span v-if="status.lastQueryAt" class="muted mono" style="font-size: 11px">{{ tr('最近查询:', 'Last query:') }} {{ status.lastQueryAt }}</span>
          <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--el-color-danger)">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" type="primary" :icon="Search" :disabled="!running" @click="onQueryInfo">{{ tr('查询设备信息', 'Query Device Info') }}</el-button>
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="96px">
        <el-form-item :label="tr('服务端地址', 'Server Host')">
          <el-input v-model="config.host" :disabled="running" class="mono" style="width: 132px" />
        </el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 82px">
            <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')">
          <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 102px" />
        </el-form-item>
        <el-form-item :label="tr('连接即查询', 'Query on Conn')">
          <el-checkbox v-model="config.queryOnConnect" :disabled="running" />
        </el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconn')">
          <el-checkbox v-model="config.autoReconnect" :disabled="running" />
        </el-form-item>
        <el-form-item :label="tr('重连间隔(ms)', 'Interval(ms)')">
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 102px" />
        </el-form-item>
      </el-form>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
      <div class="section-title" style="margin-bottom: 6px">
        <span>{{ tr('已核实设备信息解析结果', 'Verified Device Info Result') }}</span>
        <span class="muted mono" style="font-size: 11px">{{ status.peer || '—' }}</span>
      </div>
      <el-table :data="infoRows" border stripe size="small">
        <el-table-column prop="field" :label="tr('字段', 'Field')" min-width="210" />
        <el-table-column prop="offset" :label="tr('字节偏移', 'Offset')" width="135" class-name="mono" />
        <el-table-column prop="value" :label="tr('解析值', 'Value')" min-width="220" class-name="mono" />
      </el-table>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div class="section-title" style="margin-bottom: 6px">
        <span>{{ tr('原始 HEX 探测', 'Raw HEX Probe') }}</span>
        <el-button size="small" text @click="rawHex = 'CC 01 00 0B 40 02 00 00 47 EE'">{{ tr('填入默认查询帧', 'Reset to Info Query') }}</el-button>
      </div>
      <div style="display: flex; gap: 8px">
        <el-input v-model="rawHex" class="mono" :placeholder="tr('输入 HEX 字节，例如 CC 01 00 0B 40 02 00 00 47 EE', 'Enter HEX bytes, e.g. CC 01 00 0B 40 02 00 00 47 EE')" @keyup.enter="onSendRaw" />
        <el-button type="primary" :icon="Promotion" :disabled="!running" @click="onSendRaw">{{ tr('发送探测', 'Send Probe') }}</el-button>
      </div>
      <div v-if="lastRawReply || status.lastReplyHex" class="muted mono" style="font-size: 11px; margin-top: 6px; word-break: break-all">
        {{ tr('最近应答 HEX:', 'Last reply HEX:') }} {{ lastRawReply || status.lastReplyHex }}
      </div>
    </div>

    <div class="section-card" style="flex: 1; min-height: 0; margin-bottom: 0; display: flex; flex-direction: column">
      <div class="section-title" style="margin-bottom: 6px">
        <span>{{ tr(`探测历史 (${history.length})`, `Probe History (${history.length})`) }}</span>
        <el-button size="small" :icon="Delete" @click="onClearHistory">{{ tr('清空', 'Clear') }}</el-button>
      </div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="history" height="100%" border stripe size="small" :empty-text="tr('暂无探测记录', 'No probe records yet')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
          <el-table-column prop="dir" :label="tr('方向', 'Dir')" width="58" align="center" class-name="mono" />
          <el-table-column prop="op" :label="tr('操作', 'Op')" width="108" class-name="mono" />
          <el-table-column prop="summary" :label="tr('摘要', 'Summary')" min-width="170" />
          <el-table-column prop="rawHex" label="HEX" min-width="180" class-name="mono" />
        </el-table>
      </div>
    </div>
  </div>
</template>
