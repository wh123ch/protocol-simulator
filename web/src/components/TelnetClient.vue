<script setup>
import { ref, reactive, computed, nextTick, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Delete, Plus, Upload, Download, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, formatError } from '../api'
import { mergePollResults } from '../utils/polls'
import { tr } from '../i18n'

defineProps({
  running: Boolean,
})

const tab = ref('terminal')
const showAdv = ref(false)
const termRef = ref(null)

const config = reactive({
  host: '127.0.0.1',
  port: 23,
  autoLogin: true,
  username: 'admin',
  password: 'admin123',
  termType: 'xterm-256color',
  cols: 80,
  rows: 24,
  lineEnding: 'crlf',
  connectTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  keepAliveSec: 30,
})

const status = reactive({
  state: 'stopped',
  remoteAddr: '',
  localAddr: '',
  options: [],
  lastError: '',
  bytesSent: 0,
  bytesRecv: 0,
  commands: 0,
  negs: 0,
})

const termOutput = ref('')
const lineInput = ref('')
const cmdHistory = ref([])
const histIdx = ref(-1)
const rawHex = ref('FF F6')
const polls = ref([])

const QUICK_CMDS = ['help', 'show version', 'show status', 'show interfaces', 'show alarms', 'whoami', 'date', 'ping 127.0.0.1']
const IAC_BTNS = [
  { label: 'AYT (246)', code: 246 },
  { label: 'NOP (241)', code: 241 },
  { label: 'IP (244)', code: 244 },
  { label: 'BRK (243)', code: 243 },
  { label: 'AO (245)', code: 245 },
  { label: 'EC (247)', code: 247 },
  { label: 'EL (248)', code: 248 },
]

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function formatBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

function buildConfigPayload() {
  return { ...config }
}
defineExpose({ buildConfigPayload })

function requireConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先点击右上角“启动连接”建立 Telnet 连接', 'Please click "Start" at the top-right to establish a Telnet connection first'))
    return false
  }
  return true
}

function scrollTermBottom() {
  nextTick(() => {
    if (termRef.value) termRef.value.scrollTop = termRef.value.scrollHeight
  })
}

async function loadSnapshot() {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (snap.config) Object.assign(config, snap.config)
    if (snap.status) Object.assign(status, snap.status)
    termOutput.value = snap.output || ''
    polls.value = Array.isArray(snap.polls) ? snap.polls : []
    scrollTermBottom()
  } catch (e) {
    ElMessage.error(tr(`加载 Telnet 客户端状态失败: ${formatError(e)}`, `Failed to load Telnet client status: ${formatError(e)}`))
  }
}

async function onSendLine(preset) {
  if (!requireConnected()) return
  const cmd = preset !== undefined ? String(preset) : lineInput.value
  try {
    await invoke('send_line', { line: cmd })
    if (preset === undefined && cmd) {
      cmdHistory.value.unshift(cmd)
      if (cmdHistory.value.length > 50) cmdHistory.value.pop()
      histIdx.value = -1
      lineInput.value = ''
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function onHistoryKey(dir) {
  if (!cmdHistory.value.length) return
  if (dir === 'up') {
    histIdx.value = Math.min(cmdHistory.value.length - 1, histIdx.value + 1)
    lineInput.value = cmdHistory.value[histIdx.value] || ''
  } else {
    histIdx.value = Math.max(-1, histIdx.value - 1)
    lineInput.value = histIdx.value >= 0 ? cmdHistory.value[histIdx.value] : ''
  }
}

async function onSendIAC(code) {
  if (!requireConnected()) return
  try {
    await invoke('send_cmd', { cmd: code })
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendNAWS() {
  if (!requireConnected()) return
  try {
    await invoke('send_naws', { cols: Number(config.cols), rows: Number(config.rows) })
    ElMessage.success(tr(`已发送窗口大小 NAWS ${config.cols}×${config.rows}`, `Sent window size NAWS ${config.cols}×${config.rows}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendHex() {
  if (!requireConnected()) return
  try {
    await invoke('send_hex', { hex: rawHex.value })
    ElMessage.success(tr('已发送原始字节', 'Raw bytes sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onClearTerm() {
  await invoke('clear_terminal')
  termOutput.value = ''
}

async function onReconnect() {
  try {
    await invoke('reconnect')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addPollTask() {
  polls.value.push({
    id: `telnet-poll-${Date.now()}_${Math.random().toString(36).slice(2, 5)}`,
    name: `${tr('任务', 'Task ')}${polls.value.length + 1}`,
    enabled: true,
    action: 'ayt',
    command: 'show status',
    intervalMs: 3000,
    okCount: 0,
    errCount: 0,
    lastLatencyMs: 0,
    lastValue: '',
    lastError: '',
  })
}

async function savePolls() {
  try {
    polls.value = (await invoke('set_polls', polls.value)) || []
    ElMessage.success(tr('Telnet 轮询任务已保存并生效', 'Telnet polling tasks saved and applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function setAllPolls(enabled) {
  polls.value.forEach((p) => { p.enabled = enabled })
  await savePolls()
}

async function exportPolls() {
  const p = await saveTextFile('telnet-polls.json', JSON.stringify(polls.value, null, 2))
  if (p) ElMessage.success(tr(`已导出: ${p}`, `Exported: ${p}`))
}

async function importPolls() {
  try {
    const raw = await openTextFile(tr('导入 Telnet 轮询任务 JSON', 'Import Telnet Polling Tasks JSON'), '*.json')
    if (!raw) return
    const list = JSON.parse(raw)
    if (!Array.isArray(list)) throw new Error(tr('JSON 必须是数组', 'JSON must be an array'))
    polls.value = (await invoke('set_polls', list)) || []
    ElMessage.success(tr('已导入 Telnet 轮询任务', 'Imported Telnet polling tasks'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('telnet:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('telnet:output', (text) => {
    termOutput.value = typeof text === 'string' ? text : ''
    scrollTermBottom()
  }))
  unsubs.push(onEvent('telnet:polls', (list) => mergePollResults(polls.value, list)))
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: Terminal -->
    <el-tab-pane :label="tr('虚拟终端与连接', 'Terminal & Connection')" name="terminal">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="toolbar" style="margin-bottom: 6px">
            <div class="toolbar-group">
              <span class="muted">{{ tr('服务端', 'Server') }}</span><el-input v-model="config.host" :disabled="running" style="width: 122px" class="mono" />
              <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 76px" />
              <el-checkbox v-model="config.autoLogin" :disabled="running" :label="tr('自动登录', 'Auto Login')" />
              <template v-if="config.autoLogin">
                <el-input v-model="config.username" :disabled="running" :placeholder="tr('用户名', 'Username')" style="width: 90px" class="mono" />
                <el-input v-model="config.password" :disabled="running" show-password :placeholder="tr('密码', 'Password')" style="width: 105px" class="mono" />
              </template>
              <el-checkbox v-model="config.autoReconnect" :disabled="running" :label="tr('自动重连', 'Auto Reconnect')" />
              <el-button link type="primary" @click="showAdv = !showAdv">{{ showAdv ? tr('收起参数', 'Hide Options') : tr('高级参数', 'Advanced') }}</el-button>
            </div>
          </div>

          <div v-if="showAdv" style="padding: 8px 0; border-top: 1px dashed var(--border)">
            <el-form inline label-width="140px">
              <el-form-item :label="tr('终端类型', 'Terminal Type')"><el-input v-model="config.termType" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
              <el-form-item :label="tr('换行模式', 'Line Ending')">
                <el-select v-model="config.lineEnding" style="width: 96px">
                  <el-option value="crlf" label="CR LF" />
                  <el-option value="lf" label="LF" />
                  <el-option value="cr" label="CR NUL" />
                </el-select>
              </el-form-item>
              <el-form-item :label="tr('窗口 (列×行)', 'Window (Cols×Rows)')">
                <el-input-number v-model="config.cols" :min="20" :max="500" controls-position="right" style="width: 78px" />
                <el-input-number v-model="config.rows" :min="5" :max="200" controls-position="right" style="width: 78px; margin-left: 4px" />
                <el-button style="margin-left: 6px" @click="onSendNAWS">{{ tr('发送 NAWS', 'Send NAWS') }}</el-button>
              </el-form-item>
              <el-form-item :label="tr('重连间隔(ms)', 'Reconnect Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" /></el-form-item>
            </el-form>
          </div>

          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding-top: 6px; border-top: 1px dashed var(--border)">
            <div class="toolbar-group">
              <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
                <span class="dot"></span>{{ statusLabel }}
              </span>
              <span v-if="(status.state === 'disconnected' || status.state === 'reconnecting') && status.lastError" class="mono" style="font-size: 11px; color: var(--err)">
                {{ status.lastError }}
              </span>
              <span v-if="status.options?.length" class="muted mono" style="font-size: 11px">{{ tr('选项:', 'Opts:') }} {{ status.options.join(' ') }}</span>
              <span class="muted mono">{{ tr('发/收:', 'TX/RX:') }} {{ formatBytes(status.bytesSent) }}/{{ formatBytes(status.bytesRecv) }}</span>
              <span class="muted mono">{{ tr('协商:', 'Negs:') }} <strong>{{ status.negs }}</strong></span>
            </div>
            <div class="toolbar-group">
              <el-button :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
              <el-button :icon="Delete" @click="onClearTerm">{{ tr('清屏', 'Clear') }}</el-button>
            </div>
          </div>
        </div>

        <!-- Terminal screen -->
        <pre
          ref="termRef"
          class="mono"
          style="flex: 1; min-height: 120px; margin: 0; padding: 10px 12px; background: #0f172a; color: #e2e8f0; border-radius: 6px; overflow: auto; white-space: pre-wrap; word-break: break-word; line-height: 1.45; font-size: 12px"
        >{{ termOutput || tr('连接服务端后在此显示终端输出...', 'Terminal output appears here once connected...') }}</pre>

        <div style="display: flex; gap: 6px; flex-wrap: wrap">
          <el-button v-for="c in QUICK_CMDS" :key="c" size="small" class="mono" @click="onSendLine(c)">{{ c }}</el-button>
        </div>

        <div style="display: flex; gap: 8px">
          <el-input
            v-model="lineInput"
            class="mono"
            :placeholder="tr('输入命令后按回车发送（支持 ↑/↓ 历史记录）', 'Type a command and press Enter (supports ↑/↓ history)')"
            @keyup.enter="onSendLine()"
            @keyup.up="onHistoryKey('up')"
            @keyup.down="onHistoryKey('down')"
          />
          <el-button type="primary" :icon="Promotion" @click="onSendLine()">{{ tr('发送', 'Send') }}</el-button>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: IAC Controls & Raw Hex -->
    <el-tab-pane :label="tr('IAC 控制与原始报文', 'IAC Control & Raw Hex')" name="iac">
      <div style="display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('发送 RFC 854 控制命令 (IAC + Code)', 'Send RFC 854 Control Command (IAC + Code)') }}</div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap">
            <el-button v-for="b in IAC_BTNS" :key="b.code" class="mono" @click="onSendIAC(b.code)">{{ b.label }}</el-button>
          </div>
        </div>
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('发送自定义 NAWS 子协商 (RFC 1073)', 'Send Custom NAWS Subnegotiation (RFC 1073)') }}</div>
          <div style="display: flex; align-items: center; gap: 8px">
            <span class="muted">{{ tr('列 (Cols)', 'Cols') }}</span><el-input-number v-model="config.cols" :min="20" :max="65535" />
            <span class="muted">{{ tr('行 (Rows)', 'Rows') }}</span><el-input-number v-model="config.rows" :min="5" :max="65535" />
            <el-button type="primary" @click="onSendNAWS">{{ tr('发送 IAC SB NAWS', 'Send IAC SB NAWS') }}</el-button>
          </div>
        </div>
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('发送原始十六进制字节', 'Send Raw Hex Bytes') }}</div>
          <div style="display: flex; gap: 8px">
            <el-input v-model="rawHex" class="mono" :placeholder="tr('例如 FF F6 (IAC AYT) 或 FF FB 1F (IAC WILL NAWS)', 'e.g. FF F6 (IAC AYT) or FF FB 1F (IAC WILL NAWS)')" @keyup.enter="onSendHex" />
            <el-button type="primary" @click="onSendHex">{{ tr('发送 Hex', 'Send Hex') }}</el-button>
          </div>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Periodic Polling -->
    <el-tab-pane :label="`${tr('周期轮询', 'Periodic Polling')} (${polls.length})`" name="polls">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-button :icon="Plus" @click="addPollTask">{{ tr('新增任务', 'Add Task') }}</el-button>
          <el-button type="primary" @click="savePolls">{{ tr('保存并生效', 'Save & Apply') }}</el-button>
          <el-button @click="setAllPolls(true)">{{ tr('全部启用', 'Enable All') }}</el-button>
          <el-button @click="setAllPolls(false)">{{ tr('全部暂停', 'Pause All') }}</el-button>
        </div>
        <div class="toolbar-group">
          <el-button :icon="Upload" @click="importPolls">{{ tr('导入JSON', 'Import JSON') }}</el-button>
          <el-button :icon="Download" @click="exportPolls">{{ tr('导出JSON', 'Export JSON') }}</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="polls" height="100%" border stripe size="small" :empty-text="tr('暂无轮询任务，可定时发送 AYT / NOP 保活或周期命令', 'No polling tasks. Schedule AYT / NOP keep-alives or periodic commands.')">
          <el-table-column :label="tr('启用', 'Enabled')" width="74" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
          </el-table-column>
          <el-table-column :label="tr('任务名', 'Task Name')" width="120"><template #default="{ row }"><el-input v-model="row.name" /></template></el-table-column>
          <el-table-column :label="tr('动作', 'Action')" width="136">
            <template #default="{ row }">
              <el-select v-model="row.action" style="width: 100%">
                <el-option value="ayt" label="IAC AYT" />
                <el-option value="nop" label="IAC NOP" />
                <el-option value="command" :label="tr('发送命令', 'Send Cmd')" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column :label="tr('命令内容', 'Command')" min-width="150">
            <template #default="{ row }"><el-input v-model="row.command" :disabled="row.action !== 'command'" class="mono" :placeholder="tr('如 show status', 'e.g. show status')" /></template>
          </el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="112"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :max="60000" :step="500" controls-position="right" style="width: 100%" /></template></el-table-column>
          <el-table-column :label="tr('成功/错误', 'OK / Err')" width="90" align="center" class-name="mono">
            <template #default="{ row }"><span style="color: var(--ok)">{{ row.okCount || 0 }}</span> / <span style="color: var(--err)">{{ row.errCount || 0 }}</span></template>
          </el-table-column>
          <el-table-column :label="tr('延时', 'Latency')" width="78" align="right" class-name="mono">
            <template #default="{ row }">{{ row.lastLatencyMs ? `${row.lastLatencyMs.toFixed(1)}ms` : '-' }}</template>
          </el-table-column>
          <el-table-column :label="tr('最新值 / 错误', 'Latest Value / Error')" min-width="220" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-word; overflow-wrap: anywhere; line-height: 1.45">
                <span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span>
                <span v-else>{{ row.lastValue || '-' }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column width="46" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
