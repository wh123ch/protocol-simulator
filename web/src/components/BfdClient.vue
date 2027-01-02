<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Delete, Connection, Warning } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 3784,
  transport: 'udp',
  sessionMode: 'single-hop',
  echoPort: 3785,
  myDiscriminator: 0x20000001,
  yourDiscriminator: 0,
  detectMult: 3,
  desiredMinTxUs: 1000000,
  requiredMinRxUs: 1000000,
  requiredMinEchoRxUs: 500000,
  controlPlaneIndep: false,
  demandMode: false,
  authType: 0,
  authKeyId: 1,
  authPassword: '',
  logEveryN: 1,
  timeoutMs: 2000,
  jitterEnabled: true,
})

const pollForm = reactive({
  desiredMinTxUs: 250000,
  requiredMinRxUs: 250000,
  detectMult: 3,
})

const status = reactive({
  state: 'stopped',
  lastError: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const session = ref(null)
const echoHistory = ref([])
const lastRawHex = ref('')
const rawHex = ref('')
const busy = ref(false)

const sessionModeOptions = computed(() => [
  { value: 'single-hop', label: tr('单跳 (3784)', 'Single-Hop (3784)') },
  { value: 'multi-hop', label: tr('多跳 (4784)', 'Multi-Hop (4784)') },
])

const authTypeOptions = computed(() => [
  { value: 0, label: tr('0 - 无认证', '0 - None') },
  { value: 1, label: tr('1 - 简单密码', '1 - Simple Password') },
])

const pillLabel = computed(() => {
  if (!props.running) return tr('已停止', 'Stopped')
  if (!session.value) return tr('启动中', 'Starting')
  return mapStatus(session.value.stateName)
})

const canEcho = computed(() => {
  return props.running &&
    config.sessionMode === 'single-hop' &&
    session.value?.state === 3 &&
    Number(session.value?.remoteMinEchoRxUs || 0) > 0
})

function fmtHex32(v) {
  return `0x${(Number(v || 0) >>> 0).toString(16).toUpperCase().padStart(8, '0')}`
}

function fmtUs(us) {
  const n = Number(us || 0)
  if (n === 0) return '0'
  if (n >= 1000) return `${(n / 1000).toFixed(n % 1000 === 0 ? 0 : 1)} ms`
  return `${n} µs`
}

function stateTagType(state) {
  if (state === 3) return 'success'
  if (state === 2) return 'warning'
  if (state === 0) return 'info'
  return 'danger'
}

function onModeChange(mode) {
  if (mode === 'multi-hop') {
    if (config.port === 3784) config.port = 4784
  } else {
    if (config.port === 4784) config.port = 3784
  }
}

function buildConfigPayload() {
  return {
    ...config,
    transport: 'udp',
    port: Number(config.port) || (config.sessionMode === 'multi-hop' ? 4784 : 3784),
    echoPort: Number(config.echoPort) || 3785,
    myDiscriminator: Number(config.myDiscriminator) >>> 0,
    yourDiscriminator: Number(config.yourDiscriminator) >>> 0,
    detectMult: Number(config.detectMult) || 3,
    desiredMinTxUs: Number(config.desiredMinTxUs) || 1000000,
    requiredMinRxUs: Number(config.requiredMinRxUs ?? 1000000),
    requiredMinEchoRxUs: config.sessionMode === 'multi-hop' ? 0 : Number(config.requiredMinEchoRxUs ?? 500000),
    authType: Number(config.authType) || 0,
    authKeyId: Number(config.authKeyId) || 1,
    logEveryN: Number(config.logEveryN) || 1,
    timeoutMs: Number(config.timeoutMs) || 2000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.session !== undefined) session.value = s.session
  if (Array.isArray(s.echoHistory)) echoHistory.value = s.echoHistory
  if (s.lastRawHex !== undefined) lastRawHex.value = s.lastRawHex
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function toggleAdminDown() {
  try {
    const down = session.value?.state !== 0
    applySnap(await invoke('set_admin_down', { down, diag: down ? 7 : 0 }), false)
    ElMessage.success(down ? tr('已进入 AdminDown', 'Entered AdminDown') : tr('已恢复为 Down 并重启三次握手', 'Returned to Down, restarting 3-way handshake'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function resetSession() {
  try {
    applySnap(await invoke('reset_session'), false)
    ElMessage.success(tr('会话已重置', 'Session reset'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function simulateFlap() {
  try {
    applySnap(await invoke('simulate_flap', { durationMs: 1500 }), false)
    ElMessage.warning(tr('已触发 1.5s 链路抖动模拟', 'Triggered 1.5s link flap simulation'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doPollChange() {
  try {
    applySnap(await invoke('poll_change', {
      desiredMinTxUs: Number(pollForm.desiredMinTxUs) || 250000,
      requiredMinRxUs: Number(pollForm.requiredMinRxUs ?? 250000),
      detectMult: Number(pollForm.detectMult) || 3,
    }), false)
    ElMessage.success(tr('已发起 Poll (P=1) 动态参数协商', 'Sent Poll (P=1) parameter renegotiation'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function toggleDemand(val) {
  try {
    applySnap(await invoke('set_demand', { enabled: Boolean(val) }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doEchoTest() {
  busy.value = true
  try {
    const r = await invoke('echo_test', { echoPort: Number(config.echoPort) || 3785 })
    applySnap(r, false)
    if (r?.echoResult?.valid) {
      ElMessage.success(tr(`Echo 回环成功: RTT=${Number(r.echoResult.rttMs).toFixed(3)} ms`, `Echo OK: RTT=${Number(r.echoResult.rttMs).toFixed(3)} ms`))
    } else if (r?.echoResult?.error) {
      ElMessage.warning(r.echoResult.error)
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    busy.value = false
  }
}

async function sendRaw() {
  try {
    applySnap(await invoke('send_raw', { hex: rawHex.value }), false)
    ElMessage.success(tr('原始报文已发送', 'Raw packet sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearHistory() {
  try { applySnap(await invoke('clear_history'), false) } catch {}
}

const unsubs = []
let pollTimer = null
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('bfd:client', (p) => applySnap(p, false)))
  pollTimer = setInterval(async () => {
    try { applySnap(await invoke('get_snapshot'), false) } catch {}
  }, 1000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (pollTimer) clearInterval(pollTimer)
})
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running: running && session?.state === 3 }"><span class="dot"></span>{{ pillLabel }}</span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <span v-if="session?.pollActive" class="muted mono" style="font-size: 12px; color: var(--el-color-warning)">Poll (P=1) {{ tr('协商中', 'active') }}</span>
        <span v-if="session?.flapping" class="muted mono" style="font-size: 12px; color: var(--el-color-danger)">{{ tr('链路抖动模拟中', 'Link flap active') }}</span>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>

      <el-form inline label-width="116px" style="margin-top: 8px">
        <el-form-item :label="tr('对端地址', 'Peer Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')"><el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="udp" label="UDP" /></el-select></el-form-item>
        <el-form-item :label="tr('模式', 'Mode')">
          <el-select v-model="config.sessionMode" :disabled="running" style="width: 148px" @change="onModeChange">
            <el-option v-for="o in sessionModeOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item :label="tr('Echo 端口', 'Echo Port')"><el-input-number v-model="config.echoPort" :min="1" :max="65535" :disabled="running || config.sessionMode === 'multi-hop'" style="width: 92px" /></el-form-item>
        <el-form-item label="My Discr">
          <el-input-number v-model="config.myDiscriminator" :min="0" :max="4294967295" :disabled="running" :controls="false" style="width: 118px" class="mono" />
        </el-form-item>
        <el-form-item label="Your Discr">
          <el-input-number v-model="config.yourDiscriminator" :min="0" :max="4294967295" :disabled="running" :controls="false" style="width: 118px" class="mono" :title="tr('0=动态协商；非0用于 RFC 5883 §4.2 带外预配置', '0=dynamic; nonzero for RFC 5883 §4.2 out-of-band')" />
        </el-form-item>
        <el-form-item label="Detect Mult"><el-input-number v-model="config.detectMult" :min="1" :max="255" :disabled="running" style="width: 82px" /></el-form-item>
        <el-form-item label="Min TX (µs)"><el-input-number v-model="config.desiredMinTxUs" :min="10000" :max="10000000" :step="50000" :disabled="running" :controls="false" style="width: 100px" /></el-form-item>
        <el-form-item label="Min RX (µs)"><el-input-number v-model="config.requiredMinRxUs" :min="0" :max="10000000" :step="50000" :disabled="running" :controls="false" style="width: 100px" /></el-form-item>
        <el-form-item label="Echo RX (µs)"><el-input-number v-model="config.requiredMinEchoRxUs" :min="0" :max="10000000" :step="50000" :disabled="running || config.sessionMode === 'multi-hop'" :controls="false" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('超时(ms)', 'Timeout (ms)')"><el-input-number v-model="config.timeoutMs" :min="100" :max="30000" :step="200" :controls="false" style="width: 78px" /></el-form-item>
        <el-form-item :label="tr('认证 (A)', 'Auth (A)')">
          <el-select v-model="config.authType" :disabled="running" style="width: 140px">
            <el-option v-for="o in authTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="config.authType === 1" label="Key ID"><el-input-number v-model="config.authKeyId" :min="1" :max="255" :disabled="running" style="width: 76px" /></el-form-item>
        <el-form-item v-if="config.authType === 1" :label="tr('密码', 'Password')"><el-input v-model="config.authPassword" :disabled="running" show-password maxlength="16" style="width: 130px" /></el-form-item>
        <el-form-item label="C"><el-checkbox v-model="config.controlPlaneIndep" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('Jitter', 'Jitter')"><el-checkbox v-model="config.jitterEnabled" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('日志每N包', 'Log / N')"><el-input-number v-model="config.logEveryN" :min="1" :max="1000" :controls="false" style="width: 60px" /></el-form-item>
      </el-form>

      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px">
        <el-button type="warning" :disabled="!running" @click="toggleAdminDown">
          {{ session?.state === 0 ? tr('退出 AdminDown', 'Exit AdminDown') : 'AdminDown' }}
        </el-button>
        <el-button :icon="Refresh" :disabled="!running" @click="resetSession">{{ tr('重置会话', 'Reset Session') }}</el-button>
        <el-button type="danger" :icon="Warning" :disabled="!running" @click="simulateFlap">{{ tr('模拟链路抖动', 'Simulate Flap') }}</el-button>
        <el-button type="primary" :icon="Connection" :loading="busy" :disabled="!canEcho" :title="tr('仅单跳 Up 且对端 EchoRX>0 时可用 (RFC 5880 §6.8.9 / 5883 §3)', 'Only available in single-hop Up when remote EchoRX>0')" @click="doEchoTest">
          {{ tr('Echo 探测 (3785)', 'Echo Test (3785)') }}
        </el-button>
        <el-switch :model-value="Boolean(session?.demandMode)" :disabled="!running" :active-text="tr('Demand 按需', 'Demand')" @change="toggleDemand" />
        <span class="muted" style="font-size: 11px; margin-left: 6px">Poll: TX/RX(µs)/Mult</span>
        <el-input-number v-model="pollForm.desiredMinTxUs" :min="10000" :max="10000000" :step="50000" :controls="false" style="width: 82px" />
        <el-input-number v-model="pollForm.requiredMinRxUs" :min="0" :max="10000000" :step="50000" :controls="false" style="width: 82px" />
        <el-input-number v-model="pollForm.detectMult" :min="1" :max="255" :controls="false" style="width: 48px" />
        <el-button :disabled="!running" @click="doPollChange">{{ tr('Poll 变更 (P=1)', 'Poll Change (P=1)') }}</el-button>
      </div>
    </div>

    <div v-if="session" class="section-card" style="margin-bottom: 0; padding: 10px 12px">
      <div class="stat-grid">
        <div class="stat-card">
          <div class="stat-label">{{ tr('本地 / 对端状态', 'Local / Remote State') }}</div>
          <div class="stat-val" style="display: flex; gap: 6px; align-items: center">
            <el-tag :type="stateTagType(session.state)" size="small">{{ mapStatus(session.stateName) }}</el-tag>
            <span class="muted">/</span>
            <el-tag :type="stateTagType(session.remoteState)" size="small">{{ mapStatus(session.remoteStateName) }}</el-tag>
          </div>
          <div class="muted mono" style="font-size: 11px">{{ fmtHex32(session.localDiscr) }} → {{ fmtHex32(session.remoteDiscr) }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('诊断码 (Diag)', 'Diagnostic (Diag)') }}</div>
          <div class="stat-val" :class="session.diag !== 0 ? 'warn' : 'ok'" style="font-size: 13px; white-space: normal">{{ session.diagName }}</div>
          <div class="muted" style="font-size: 11px">{{ tr('对端: ', 'Remote: ') }}{{ session.remoteDiagName }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('协商 TX / 检测时间', 'Effective TX / Detect Time') }}</div>
          <div class="stat-val mono" style="font-size: 14px">{{ fmtUs(session.effectiveTxUs) }} / {{ fmtUs(session.detectionTimeUs) }}</div>
          <div class="muted mono" style="font-size: 11px">Mult={{ session.detectMult }}/{{ session.remoteDetectMult }} EchoRX={{ fmtUs(session.remoteMinEchoRxUs) }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('计数 (TX / RX / 丢弃 / 超时)', 'TX / RX / Drop / Timeout') }}</div>
          <div class="stat-val mono" style="font-size: 14px">{{ session.txCount }} / {{ session.rxCount }} / {{ session.dropCount }} / {{ session.timeoutCount }}</div>
          <div class="muted mono" style="font-size: 11px">Poll={{ session.pollCount }} · {{ session.lastRxAt || '—' }}</div>
        </div>
      </div>
      <div v-if="lastRawHex" class="muted mono" style="font-size: 11px; margin-top: 6px; word-break: break-all">
        {{ tr('当前控制帧 HEX（密码已脱敏）: ', 'Current Control HEX (redacted): ') }}{{ lastRawHex }}
      </div>
    </div>

    <div style="display: grid; grid-template-columns: 1.4fr 1fr; gap: 8px; flex: 1; min-height: 0">
      <div class="section-card" style="margin-bottom: 0; display: flex; flex-direction: column; min-height: 0">
        <div class="section-title">
          <span>{{ tr(`FSM 状态迁移时间线（${session?.timeline?.length || 0}）`, `FSM State Timeline (${session?.timeline?.length || 0})`) }}</span>
          <el-button size="small" :icon="Delete" @click="clearHistory">{{ tr('清空', 'Clear') }}</el-button>
        </div>
        <div class="table-scroll" style="flex: 1">
          <el-table :data="session?.timeline || []" height="100%" border stripe size="small" :empty-text="tr('启动客户端后显示三次握手与状态迁移', 'Start client to inspect 3-way handshake and transitions')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
            <el-table-column :label="tr('状态迁移', 'Transition')" width="136" class-name="mono">
              <template #default="{ row }">{{ row.fromStateName }} → {{ row.toStateName }}</template>
            </el-table-column>
            <el-table-column prop="diagName" :label="tr('Diag', 'Diag')" width="122" class-name="mono" />
            <el-table-column prop="reason" :label="tr('原因', 'Reason')" min-width="150">
              <template #default="{ row }"><span style="white-space: normal; word-break: break-word">{{ row.reason }}</span></template>
            </el-table-column>
          </el-table>
        </div>
      </div>

      <div class="section-card" style="margin-bottom: 0; display: flex; flex-direction: column; min-height: 0">
        <div class="section-title">
          <span>{{ tr(`Echo 探测记录（${echoHistory.length}）`, `Echo Probes (${echoHistory.length})`) }}</span>
        </div>
        <div class="table-scroll" style="flex: 1">
          <el-table :data="echoHistory" height="100%" border stripe size="small" :empty-text="tr('单跳 Up 状态可点击 Echo 探测', 'Click Echo Test when single-hop Up')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="92" class-name="mono" />
            <el-table-column prop="seq" label="Seq" width="54" align="right" class-name="mono" />
            <el-table-column :label="tr('状态', 'Status')" width="72" align="center">
              <template #default="{ row }"><el-tag :type="row.valid ? 'success' : 'danger'" size="small">{{ row.valid ? tr('有效', 'OK') : tr('失败', 'Fail') }}</el-tag></template>
            </el-table-column>
            <el-table-column label="RTT (ms)" width="84" align="right" class-name="mono">
              <template #default="{ row }">{{ Number(row.rttMs || 0).toFixed(3) }}</template>
            </el-table-column>
            <el-table-column :label="tr('说明', 'Note')" min-width="96">
              <template #default="{ row }">{{ row.error || `${row.payloadLen}B` }}</template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </div>

    <div style="display: flex; gap: 8px">
      <el-input v-model="rawHex" class="mono" :placeholder="tr('自定义原始 BFD 控制帧 HEX（如 24B 报文或短包 20400318）', 'Custom raw BFD Control HEX (e.g. 24B frame or short 20400318)')" />
      <el-button :disabled="!running" @click="sendRaw">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
    </div>
  </div>
</template>
