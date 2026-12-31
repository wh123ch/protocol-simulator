<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Plus, Delete, VideoPlay, VideoPause, Warning } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })

const tab = ref('compose')

const config = reactive({
  host: '127.0.0.1',
  port: 1514,
  transport: 'tcp',
  framing: 'octet-counting',
  format: 'rfc5424',
  skipTlsVerify: true,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  connectTimeoutMs: 5000,
  writeTimeoutMs: 5000,
  queueMaxSize: 256,
  hostname: 'protosim-client',
  appName: 'protosim-app',
  procId: '-',
  msgId: 'EV01',
  facility: 16,
  severity: 6,
  includeUtf8Bom: false,
  tag: 'protosim',
  pid3164: '',
})

const status = reactive({
  state: 'stopped',
  connected: false,
  transport: 'tcp',
  framing: 'octet-counting',
  remoteAddr: '',
  localAddr: '',
  tlsActive: false,
  tlsVersion: '',
  tlsCipher: '',
  serverCertSha1: '',
  serverCertSha256: '',
  lastError: '',
  txCount: 0,
  txBytes: 0,
  errCount: 0,
  queueLen: 0,
  queueDropped: 0,
  flushedCount: 0,
})

const queue = ref([])
const periodic = reactive({
  running: false,
  sent: 0,
  queued: 0,
  errors: 0,
  lastSentAt: '',
  lastError: '',
})

const msgDraft = reactive({
  format: 'rfc5424',
  facility: 16,
  severity: 6,
  timestampNil: false,
  hostname: 'protosim-client',
  appName: 'protosim-app',
  procId: '-',
  msgId: 'EV01',
  tag: 'protosim',
  pid3164: '',
  includeUtf8Bom: false,
  rawSd: '',
  msg: 'Syslog test message #{{seq}} from {{host}} at {{now}}',
  sdElements: [],
})

const batchForm = reactive({
  repeatCount: 5,
  intervalMs: 0,
})
const batchTemplates = ref([
  { format: 'rfc5424', facility: 16, severity: 6, msgId: 'BATCH1', msg: 'Batch info #{{seq}}' },
  { format: 'rfc5424', facility: 4, severity: 4, msgId: 'BATCH2', msg: 'Batch warning #{{seq}}' },
  { format: 'rfc3164', facility: 1, severity: 3, tag: 'app', msg: 'Batch BSD error #{{seq}}' },
])

const periodicForm = reactive({
  intervalMs: 1000,
  maxCount: 0,
  randomSeverity: false,
})

const rawForm = reactive({
  rawText: '<134>1 2026-04-07T09:05:01Z host app - - - Custom raw syslog frame',
  useFraming: true,
  framing: '',
  splitBytes: 0,
  splitDelayMs: 50,
})

const lastResultNote = ref('')

const transportOptions = computed(() => [
  { value: 'udp', label: 'UDP' },
  { value: 'tcp', label: 'TCP (RFC 6587)' },
  { value: 'tls', label: 'TLS (RFC 5425)' },
])

const framingOptions = computed(() => [
  { value: 'octet-counting', label: 'Octet-Counting (RFC 6587/5425)' },
  { value: 'non-transparent-lf', label: 'Non-Transparent (LF)' },
  { value: 'non-transparent-nul', label: 'Non-Transparent (NUL)' },
  { value: 'non-transparent-crlf', label: 'Non-Transparent (CRLF)' },
])

const formatOptions = computed(() => [
  { value: 'rfc5424', label: 'RFC 5424' },
  { value: 'rfc3164', label: 'RFC 3164 (BSD)' },
  { value: 'raw', label: tr('原始文本 (Raw)', 'Raw Text') },
])

const facilityOptions = computed(() => [
  { value: 0, label: tr('0 kern (内核)', '0 kern') },
  { value: 1, label: tr('1 user (用户)', '1 user') },
  { value: 2, label: tr('2 mail (邮件)', '2 mail') },
  { value: 3, label: tr('3 daemon (守护)', '3 daemon') },
  { value: 4, label: tr('4 auth (安全认证)', '4 auth') },
  { value: 5, label: tr('5 syslog (内部)', '5 syslog') },
  { value: 6, label: tr('6 lpr (打印)', '6 lpr') },
  { value: 7, label: tr('7 news (新闻)', '7 news') },
  { value: 8, label: '8 uucp' },
  { value: 9, label: tr('9 cron (时钟)', '9 cron') },
  { value: 10, label: tr('10 authpriv (私有认证)', '10 authpriv') },
  { value: 11, label: '11 ftp' },
  { value: 12, label: '12 ntp' },
  { value: 13, label: tr('13 audit (审计)', '13 audit') },
  { value: 14, label: tr('14 alert (告警)', '14 alert') },
  { value: 15, label: '15 clock' },
  { value: 16, label: '16 local0' },
  { value: 17, label: '17 local1' },
  { value: 18, label: '18 local2' },
  { value: 19, label: '19 local3' },
  { value: 20, label: '20 local4' },
  { value: 21, label: '21 local5' },
  { value: 22, label: '22 local6' },
  { value: 23, label: '23 local7' },
])

const severityOptions = computed(() => [
  { value: 0, label: tr('0 Emergency (紧急)', '0 Emergency') },
  { value: 1, label: tr('1 Alert (警报)', '1 Alert') },
  { value: 2, label: tr('2 Critical (严重)', '2 Critical') },
  { value: 3, label: tr('3 Error (错误)', '3 Error') },
  { value: 4, label: tr('4 Warning (警告)', '4 Warning') },
  { value: 5, label: tr('5 Notice (通知)', '5 Notice') },
  { value: 6, label: tr('6 Informational (信息)', '6 Informational') },
  { value: 7, label: tr('7 Debug (调试)', '7 Debug') },
])

const presetButtons = computed(() => [
  { id: 'iana_all_sd', label: tr('IANA 三大 SD 完整示例', 'Full IANA SD Sample') },
  { id: 'rfc5424_no_msg', label: tr('RFC 5424 无 MSG', 'RFC 5424 No MSG') },
  { id: 'rfc3164_std', label: tr('RFC 3164 标准示例', 'RFC 3164 Standard') },
  { id: 'utf8_with_bom', label: tr('中文带 UTF-8 BOM', 'UTF-8 With BOM') },
  { id: 'utf8_no_bom', label: tr('中文无 BOM', 'UTF-8 No BOM') },
  { id: 'sd_escape_test', label: tr('SD 转义与非法 \\x', 'SD Escape & Invalid \\x') },
  { id: 'sd_illegal_space', label: tr('非法 SD 空格 ] [', 'Illegal SD Space ] [') },
  { id: 'bad_pri_00', label: tr('非法前导零 <00>', 'Illegal PRI <00>') },
  { id: 'no_pri_raw', label: tr('缺失 PRI 纯文本', 'Missing PRI Text') },
  { id: 'oversize_480', label: tr('超 480B 报文', 'Oversize >480B') },
  { id: 'oversize_1024', label: tr('超 1024B BSD', 'Oversize >1024B BSD') },
  { id: 'oversize_2048', label: tr('超 2048B 报文', 'Oversize >2048B') },
  { id: 'oversize_9000', label: tr('超 8192B (9000B)', 'Oversize >8192B') },
  { id: 'embedded_lf', label: tr('内嵌 LF (拆错帧)', 'Embedded LF') },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected':
      return status.transport === 'udp' ? tr('UDP 就绪 (无连接)', 'UDP Ready') : tr('已连接', 'Connected')
    case 'reconnecting':
      return tr('重连中', 'Reconnecting')
    case 'disconnected':
      return tr('已断开', 'Disconnected')
    default:
      return tr('未连接', 'Not Connected')
  }
})

const computedPRI = computed(() => Number(msgDraft.facility || 0) * 8 + Number(msgDraft.severity || 0))

const wirePreview = computed(() => {
  if (msgDraft.format === 'raw') return msgDraft.msg
  const pri = computedPRI.value
  if (msgDraft.format === 'rfc3164') {
    const tag = msgDraft.tag || 'protosim'
    const pid = msgDraft.pid3164 ? `[${msgDraft.pid3164}]` : ''
    return `<${pri}>Apr  7 09:05:01 ${msgDraft.hostname || 'localhost'} ${tag}${pid}: ${msgDraft.msg}`
  }
  const ts = msgDraft.timestampNil ? '-' : '2026-04-07T09:05:01.003000Z'
  const sd = msgDraft.rawSd.trim() || (msgDraft.sdElements.length
    ? msgDraft.sdElements
        .filter((e) => e.id?.trim())
        .map((e) => {
          const ps = (e.params || [])
            .filter((p) => p.name?.trim())
            .map((p) => `${p.name}="${String(p.value || '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\]/g, '\\]')}"`)
            .join(' ')
          return ps ? `[${e.id} ${ps}]` : `[${e.id}]`
        })
        .join('')
    : '-')
  const bom = msgDraft.includeUtf8Bom ? '[BOM]' : ''
  return `<${pri}>1 ${ts} ${msgDraft.hostname || '-'} ${msgDraft.appName || '-'} ${msgDraft.procId || '-'} ${msgDraft.msgId || '-'} ${sd}${msgDraft.msg || bom ? ' ' + bom + msgDraft.msg : ''}`
})

watch(() => config.transport, (next) => {
  if (next === 'tls') {
    config.framing = 'octet-counting'
    if (config.port === 1514) config.port = 6514
  } else if (config.port === 6514) {
    config.port = 1514
  }
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || (config.transport === 'tls' ? 6514 : 1514),
    framing: config.transport === 'tls' ? 'octet-counting' : config.framing,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    writeTimeoutMs: Number(config.writeTimeoutMs) || 5000,
    queueMaxSize: Number(config.queueMaxSize) || 256,
  }
}
defineExpose({ buildConfigPayload })

function buildMsgPayload() {
  return {
    format: msgDraft.format,
    facility: Number(msgDraft.facility) || 0,
    severity: Number(msgDraft.severity) || 0,
    timestamp: msgDraft.timestampNil ? '-' : '',
    hostname: msgDraft.hostname,
    appName: msgDraft.appName,
    procId: msgDraft.procId,
    msgId: msgDraft.msgId,
    tag: msgDraft.tag,
    pid3164: msgDraft.pid3164,
    includeUtf8Bom: Boolean(msgDraft.includeUtf8Bom),
    rawSd: msgDraft.rawSd,
    sdElements: msgDraft.sdElements.map((e) => ({
      id: e.id,
      params: (e.params || []).map((p) => ({ name: p.name, value: p.value })),
    })),
    msg: msgDraft.msg,
    rawText: msgDraft.format === 'raw' ? msgDraft.msg : '',
  }
}

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.queue)) queue.value = s.queue
  if (s.periodic) Object.assign(periodic, s.periodic)
  if (includeConfig && s.config) {
    Object.assign(config, s.config)
  }
}

function addSDTemplate(kind) {
  if (kind === 'timeQuality') {
    msgDraft.sdElements.push({
      id: 'timeQuality',
      params: [{ name: 'tzKnown', value: '1' }, { name: 'isSynced', value: '1' }, { name: 'syncAccuracy', value: '100' }],
    })
  } else if (kind === 'origin') {
    msgDraft.sdElements.push({
      id: 'origin',
      params: [{ name: 'ip', value: '127.0.0.1' }, { name: 'software', value: 'ProtoSim' }, { name: 'swVersion', value: '1.0' }],
    })
  } else if (kind === 'meta') {
    msgDraft.sdElements.push({
      id: 'meta',
      params: [{ name: 'sequenceId', value: '{{seq}}' }, { name: 'sysUpTime', value: '12345' }],
    })
  } else {
    msgDraft.sdElements.push({ id: 'custom@32473', params: [{ name: 'key', value: 'value' }] })
  }
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendSingle() {
  try {
    const r = await invoke('send_message', buildMsgPayload())
    applySnap(r, false)
    if (r?.result?.note) {
      lastResultNote.value = r.result.note
      ElMessage.success(r.result.note)
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendBatch() {
  try {
    const r = await invoke('send_batch', {
      messages: batchTemplates.value.map((t) => ({ ...t })),
      repeatCount: Number(batchForm.repeatCount) || 1,
      intervalMs: Number(batchForm.intervalMs) || 0,
    })
    applySnap(r, false)
    const count = Array.isArray(r?.results) ? r.results.length : 0
    ElMessage.success(tr(`已处理 ${count} 条批量日志（无应用层 ACK）`, `Processed ${count} batch messages (no application ACK)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function startPeriodic() {
  try {
    applySnap(await invoke('start_periodic', {
      intervalMs: Number(periodicForm.intervalMs) || 1000,
      maxCount: Number(periodicForm.maxCount) || 0,
      randomSeverity: Boolean(periodicForm.randomSeverity),
      message: buildMsgPayload(),
    }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function stopPeriodic() {
  try { applySnap(await invoke('stop_periodic'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendPreset(id) {
  try {
    const r = await invoke('send_preset', { preset: id })
    applySnap(r, false)
    if (r?.result?.note) {
      lastResultNote.value = r.result.note
      ElMessage.success(r.result.note)
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  try {
    const r = await invoke('send_raw', {
      rawText: rawForm.rawText,
      useFraming: Boolean(rawForm.useFraming),
      framing: rawForm.framing,
      splitBytes: Number(rawForm.splitBytes) || 0,
      splitDelayMs: Number(rawForm.splitDelayMs) || 0,
    })
    applySnap(r, false)
    if (r?.result?.note) {
      lastResultNote.value = r.result.note
      ElMessage.success(r.result.note)
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearQueue() {
  try { applySnap(await invoke('clear_queue'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

let pollTimer = null
const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('syslog:client', (p) => applySnap(p, false)))
  pollTimer = setInterval(async () => {
    try { applySnap(await invoke('get_snapshot'), false) } catch {}
  }, 3000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <el-tag size="small" type="info">{{ tr('单向无 ACK', 'Simplex No-ACK') }}</el-tag>
          <el-tag v-if="status.tlsActive" size="small" type="success">{{ status.tlsVersion || 'TLS' }}</el-tag>
          <span class="muted mono" style="font-size: 12px">
            TX={{ status.txCount }} ({{ status.txBytes }}B) ERR={{ status.errCount }} Q={{ status.queueLen }} DROP={{ status.queueDropped }} FLUSH={{ status.flushedCount }}
          </span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :icon="Refresh" :disabled="!running || config.transport === 'udp'" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="102px" style="margin-top: 8px">
        <el-form-item :label="tr('目标地址', 'Server Host')">
          <el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" />
        </el-form-item>
        <el-form-item :label="tr('传输层协议', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 145px">
            <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')">
          <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 90px" />
        </el-form-item>
        <el-form-item v-if="config.transport !== 'udp'" :label="tr('TCP 分帧', 'Framing')">
          <el-select v-model="config.framing" :disabled="running || config.transport === 'tls'" style="width: 225px">
            <el-option v-for="o in framingOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item v-if="config.transport === 'tls'" :label="tr('跳过校验', 'Skip Verify')">
          <el-checkbox v-model="config.skipTlsVerify" :disabled="running" />
        </el-form-item>
        <el-form-item v-if="config.transport !== 'udp'" :label="tr('自动重连', 'Auto Reconnect')">
          <el-checkbox v-model="config.autoReconnect" :disabled="running" />
        </el-form-item>
        <el-form-item v-if="config.transport !== 'udp'" :label="tr('重连间隔(ms)', 'Interval (ms)')">
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 98px" />
        </el-form-item>
        <el-form-item v-if="config.transport !== 'udp'" :label="tr('断线队列上限', 'Queue Max')">
          <el-input-number v-model="config.queueMaxSize" :min="16" :max="4096" :step="16" :disabled="running" controls-position="right" style="width: 92px" />
        </el-form-item>
      </el-form>
      <div v-if="status.serverCertSha256" class="muted mono" style="font-size: 11px">
        {{ tr('服务端证书指纹：', 'Server Cert Fingerprint: ') }}{{ status.serverCertSha256 }}
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('报文构造与发送', 'Compose & Send')" name="compose">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('报文头与优先级', 'Header & Priority') }}</span>
              <el-tag class="mono" size="small">&lt;PRI={{ computedPRI }}&gt;</el-tag>
            </div>
            <el-form inline label-width="102px">
              <el-form-item :label="tr('格式', 'Format')">
                <el-select v-model="msgDraft.format" style="width: 148px">
                  <el-option v-for="o in formatOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </el-form-item>
              <el-form-item v-if="msgDraft.format !== 'raw'" label="Facility">
                <el-select v-model="msgDraft.facility" style="width: 165px">
                  <el-option v-for="o in facilityOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </el-form-item>
              <el-form-item v-if="msgDraft.format !== 'raw'" label="Severity">
                <el-select v-model="msgDraft.severity" style="width: 175px">
                  <el-option v-for="o in severityOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </el-form-item>
              <el-form-item v-if="msgDraft.format !== 'raw'" label="HOSTNAME">
                <el-input v-model="msgDraft.hostname" class="mono" style="width: 145px" />
              </el-form-item>
              <template v-if="msgDraft.format === 'rfc5424'">
                <el-form-item label="APP-NAME"><el-input v-model="msgDraft.appName" class="mono" style="width: 120px" /></el-form-item>
                <el-form-item label="PROCID"><el-input v-model="msgDraft.procId" class="mono" style="width: 90px" /></el-form-item>
                <el-form-item label="MSGID"><el-input v-model="msgDraft.msgId" class="mono" style="width: 90px" /></el-form-item>
                <el-form-item :label="tr('时间戳=NIL', 'TS=NIL')"><el-switch v-model="msgDraft.timestampNil" /></el-form-item>
                <el-form-item label="UTF-8 BOM"><el-switch v-model="msgDraft.includeUtf8Bom" /></el-form-item>
              </template>
              <template v-if="msgDraft.format === 'rfc3164'">
                <el-form-item label="TAG"><el-input v-model="msgDraft.tag" class="mono" style="width: 120px" /></el-form-item>
                <el-form-item label="PID"><el-input v-model="msgDraft.pid3164" class="mono" style="width: 90px" /></el-form-item>
              </template>
            </el-form>
          </div>

          <div v-if="msgDraft.format === 'rfc5424'" class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('STRUCTURED-DATA 编辑器（自动转义 " \\ ]）', 'STRUCTURED-DATA Editor (auto-escapes " \\ ])') }}</span>
              <div class="toolbar-group">
                <el-button size="small" @click="addSDTemplate('timeQuality')">+ timeQuality</el-button>
                <el-button size="small" @click="addSDTemplate('origin')">+ origin</el-button>
                <el-button size="small" @click="addSDTemplate('meta')">+ meta</el-button>
                <el-button size="small" :icon="Plus" @click="addSDTemplate('custom')">{{ tr('自定义', 'Custom') }}</el-button>
              </div>
            </div>
            <el-input v-model="msgDraft.rawSd" class="mono" size="small" style="margin-bottom: 6px" :placeholder="tr('可选：直接输入原始 SD 文本覆盖上方列表（用于测试畸形 SD）', 'Optional: raw SD override (for testing malformed SD)')" />
            <div v-for="(el, idx) in msgDraft.sdElements" :key="idx" style="display: flex; gap: 6px; align-items: flex-start; margin-bottom: 6px; flex-wrap: wrap">
              <el-input v-model="el.id" class="mono" size="small" style="width: 140px" placeholder="SD-ID" />
              <div style="display: flex; gap: 4px; flex-wrap: wrap; flex: 1">
                <div v-for="(p, pi) in el.params" :key="pi" style="display: flex; gap: 4px; align-items: center">
                  <el-input v-model="p.name" class="mono" size="small" style="width: 96px" placeholder="name" />
                  <span>=</span>
                  <el-input v-model="p.value" class="mono" size="small" style="width: 112px" placeholder="value" />
                  <el-button link type="danger" size="small" :icon="Delete" @click="el.params.splice(pi, 1)" />
                </div>
                <el-button size="small" :icon="Plus" @click="el.params.push({ name: 'k', value: 'v' })" />
              </div>
              <el-button link type="danger" size="small" :icon="Delete" @click="msgDraft.sdElements.splice(idx, 1)" />
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('MSG 正文与实时预览（支持 ', 'MSG Payload & Preview (supports ') }}<span v-pre class="mono">{{seq}} / {{now}} / {{host}}</span>{{ tr('）', ')') }}</span>
              <span v-if="lastResultNote" class="muted" style="font-weight: 400">{{ lastResultNote }}</span>
            </div>
            <div style="display: flex; gap: 8px; margin-bottom: 8px">
              <el-input v-model="msgDraft.msg" :placeholder="tr('输入日志正文', 'Enter log message')" @keyup.enter="sendSingle" />
              <el-button type="primary" :icon="Promotion" :disabled="!running" @click="sendSingle">{{ tr('单条发送', 'Send') }}</el-button>
            </div>
            <el-input :model-value="wirePreview" readonly type="textarea" :rows="2" class="mono" />
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('批量与周期发送', 'Batch & Periodic')" name="batch">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('批量突发发送（间隔 0ms 可实测 TCP 粘包）', 'Batch Burst Send (0ms tests TCP coalescing)') }}</span>
              <div class="toolbar-group">
                <span class="muted">{{ tr('重复次数', 'Repeat') }}</span>
                <el-input-number v-model="batchForm.repeatCount" :min="1" :max="200" size="small" style="width: 88px" />
                <span class="muted">{{ tr('间隔(ms)', 'Gap(ms)') }}</span>
                <el-input-number v-model="batchForm.intervalMs" :min="0" :max="10000" size="small" style="width: 96px" />
                <el-button size="small" :icon="Plus" @click="batchTemplates.push({ format: 'rfc5424', facility: 16, severity: 6, msgId: 'NEW', msg: 'New log #{{seq}}' })">{{ tr('添加模板', 'Add') }}</el-button>
                <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="sendBatch">{{ tr('批量发送', 'Send Batch') }}</el-button>
              </div>
            </div>
            <el-table :data="batchTemplates" border stripe size="small" max-height="190">
              <el-table-column :label="tr('格式', 'Format')" width="110">
                <template #default="{ row }">
                  <el-select v-model="row.format" size="small"><el-option value="rfc5424" label="5424" /><el-option value="rfc3164" label="3164" /></el-select>
                </template>
              </el-table-column>
              <el-table-column label="Fac" width="84">
                <template #default="{ row }"><el-input-number v-model="row.facility" :min="0" :max="23" size="small" :controls="false" style="width: 100%" /></template>
              </el-table-column>
              <el-table-column label="Sev" width="84">
                <template #default="{ row }"><el-input-number v-model="row.severity" :min="0" :max="7" size="small" :controls="false" style="width: 100%" /></template>
              </el-table-column>
              <el-table-column :label="tr('正文模板', 'Template')" min-width="220">
                <template #default="{ row }"><el-input v-model="row.msg" size="small" class="mono" /></template>
              </el-table-column>
              <el-table-column width="50" align="center">
                <template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="batchTemplates.splice($index, 1)" /></template>
              </el-table-column>
            </el-table>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('周期发送（复用上方构造器内容）', 'Periodic Sender (uses Compose draft)') }}</span>
              <span class="muted mono" style="font-weight: 400">
                {{ periodic.running ? tr('运行中', 'Running') : tr('已停止', 'Stopped') }} ·
                sent={{ periodic.sent }} queued={{ periodic.queued }} err={{ periodic.errors }}
                <span v-if="periodic.lastSentAt"> · {{ periodic.lastSentAt }}</span>
              </span>
            </div>
            <el-form inline label-width="110px">
              <el-form-item :label="tr('间隔 (ms)', 'Interval (ms)')">
                <el-input-number v-model="periodicForm.intervalMs" :min="100" :max="60000" :step="100" style="width: 118px" />
              </el-form-item>
              <el-form-item :label="tr('次数 (0=持续)', 'Count (0=inf)')">
                <el-input-number v-model="periodicForm.maxCount" :min="0" :max="100000" style="width: 118px" />
              </el-form-item>
              <el-form-item :label="tr('随机 Severity', 'Random Sev')">
                <el-switch v-model="periodicForm.randomSeverity" />
              </el-form-item>
              <el-form-item>
                <el-button v-if="!periodic.running" type="primary" :icon="VideoPlay" :disabled="!running" @click="startPeriodic">{{ tr('启动周期发送', 'Start') }}</el-button>
                <el-button v-else type="danger" :icon="VideoPause" @click="stopPeriodic">{{ tr('停止', 'Stop') }}</el-button>
              </el-form-item>
            </el-form>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('异常测试与断线队列', 'Anomaly & Queue')" name="raw">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('RFC 规范与异常报文一键测试', 'RFC Conformance & Anomaly Presets') }}</span></div>
            <div style="display: flex; flex-wrap: wrap; gap: 6px">
              <el-button v-for="p in presetButtons" :key="p.id" size="small" :icon="Warning" :disabled="!running" @click="sendPreset(p.id)">
                {{ p.label }}
              </el-button>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('原始发包与 TCP 分段半包测试', 'Raw Send & Half-Packet Split Test') }}</span></div>
            <el-input v-model="rawForm.rawText" type="textarea" :rows="3" class="mono" style="margin-bottom: 8px" />
            <el-form inline label-width="110px">
              <el-form-item :label="tr('包裹分帧', 'Wrap Framing')"><el-switch v-model="rawForm.useFraming" /></el-form-item>
              <el-form-item :label="tr('半包切分字节', 'Split Bytes')">
                <el-input-number v-model="rawForm.splitBytes" :min="0" :max="4096" style="width: 100px" />
              </el-form-item>
              <el-form-item :label="tr('分段间隔(ms)', 'Split Delay(ms)')">
                <el-input-number v-model="rawForm.splitDelayMs" :min="0" :max="5000" style="width: 100px" />
              </el-form-item>
              <el-form-item>
                <el-button type="primary" :icon="Promotion" :disabled="!running" @click="sendRaw">{{ tr('发送原始报文', 'Send Raw') }}</el-button>
              </el-form-item>
            </el-form>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr(`断线优先发送队列（${queue.length}，满时按 RFC 5424 §8.6 优先丢弃低严重度）`, `Offline Priority Queue (${queue.length}, drops lowest severity first)`) }}</span>
              <el-button size="small" :icon="Delete" @click="clearQueue">{{ tr('清空队列', 'Clear Queue') }}</el-button>
            </div>
            <el-table :data="queue" border stripe size="small" max-height="160" :empty-text="tr('当前队列为空', 'Queue is empty')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="84" class-name="mono" />
              <el-table-column prop="format" :label="tr('格式', 'Format')" width="84" class-name="mono" />
              <el-table-column prop="severity" label="Sev" width="58" align="center" class-name="mono" />
              <el-table-column prop="bytesLen" :label="tr('字节', 'Bytes')" width="66" align="right" class-name="mono" />
              <el-table-column prop="preview" :label="tr('预览', 'Preview')" min-width="220" class-name="mono" />
            </el-table>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
