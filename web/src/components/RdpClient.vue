<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Delete, Monitor } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 3389,
  transport: 'tcp',
  skipTlsVerify: true,
  username: 'rdp',
  password: '',
  domain: '',
  clientName: 'PROTOSIM',
  width: 640,
  height: 360,
  bpp: 32,
  requestedChannels: ['cliprdr', 'rdpdr'],
  fastPathInput: true,
  requestNlaOnly: false,
  connectTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const channelsText = ref('cliprdr, rdpdr')

const status = reactive({
  state: 'stopped',
  connected: false,
  lastError: '',
  authPaused: false,
  peer: '',
  selectedProtocol: '',
  tlsVersion: '',
  serverCertFp: '',
  serverCoreVer: '',
  assignedChannels: [],
  serverCaps: [],
  serverFpOut: false,
  serverFpIn: false,
  lastErrInfoCode: 0,
  lastErrInfoText: '',
  fbWidth: 0,
  fbHeight: 0,
  fbSeq: 0,
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
  framesRx: 0,
  rectsRx: 0,
  reconnectCount: 0,
})

const history = ref([])
const canvasRef = ref(null)
const captureKeys = ref(false)
const useFastPath = ref(true)
const textInput = ref('Hello RDP')
const clickX = ref(160)
const clickY = ref(120)
const syncCaps = ref(false)
const syncNum = ref(true)
let lastFrameSeq = 0
let frameTimer = null
let lastMoveSent = 0

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return status.authPaused ? tr('认证/协商失败(已暂停重连)', 'Auth/Neg Failed (Paused)') : tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

const quickKeys = computed(() => [
  { label: 'Enter', code: 0x1C, ext: false },
  { label: 'Tab', code: 0x0F, ext: false },
  { label: 'Esc', code: 0x01, ext: false },
  { label: 'BS', code: 0x0E, ext: false },
  { label: '←', code: 0x4B, ext: true },
  { label: '↑', code: 0x48, ext: true },
  { label: '→', code: 0x4D, ext: true },
  { label: '↓', code: 0x50, ext: true },
])

function buildConfigPayload() {
  const chs = String(channelsText.value || '')
    .split(',')
    .map((s) => s.trim().slice(0, 7))
    .filter(Boolean)
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 3389,
    width: Number(config.width) || 640,
    height: Number(config.height) || 360,
    bpp: 32,
    requestedChannels: chs,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.history)) history.value = s.history
  if (includeConfig && s.config) {
    Object.assign(config, s.config)
    if (Array.isArray(s.config.requestedChannels)) {
      config.requestedChannels = [...s.config.requestedChannels]
      channelsText.value = s.config.requestedChannels.join(', ')
    }
  }
}

function drawPNGDataURL(dataUrl, w, h) {
  const cv = canvasRef.value
  if (!cv || !dataUrl) return
  const img = new Image()
  img.onload = () => {
    if (cv.width !== w || cv.height !== h) {
      cv.width = w
      cv.height = h
    }
    const ctx = cv.getContext('2d')
    if (ctx) ctx.drawImage(img, 0, 0, w, h)
  }
  img.src = dataUrl
}

async function pollFrame() {
  if (!status.connected) return
  try {
    const snap = await invoke('get_frame_snapshot', { lastSeq: lastFrameSeq })
    if (snap && snap.changed && snap.data) {
      lastFrameSeq = snap.seq
      status.fbWidth = snap.width || status.fbWidth
      status.fbHeight = snap.height || status.fbHeight
      drawPNGDataURL(snap.data, snap.width, snap.height)
    }
  } catch {}
}

function canvasCoords(e) {
  const cv = canvasRef.value
  if (!cv || !status.fbWidth || !status.fbHeight) return { x: 0, y: 0 }
  const rect = cv.getBoundingClientRect()
  if (rect.width <= 0 || rect.height <= 0) return { x: 0, y: 0 }
  const x = Math.max(0, Math.min(status.fbWidth - 1, Math.round(((e.clientX - rect.left) * status.fbWidth) / rect.width)))
  const y = Math.max(0, Math.min(status.fbHeight - 1, Math.round(((e.clientY - rect.top) * status.fbHeight) / rect.height)))
  return { x, y }
}

function btnFlag(button) {
  if (button === 0) return 0x1000 // PTRFLAGS_BUTTON1
  if (button === 2) return 0x2000 // PTRFLAGS_BUTTON2
  if (button === 1) return 0x4000 // PTRFLAGS_BUTTON3
  return 0
}

async function onCanvasMove(e) {
  if (!status.connected) return
  const now = Date.now()
  if (now - lastMoveSent < 80) return
  lastMoveSent = now
  const { x, y } = canvasCoords(e)
  try { await invoke('send_mouse', { x, y, flags: 0x0800, useFastPath: useFastPath.value }) } catch {}
}

async function onCanvasDown(e) {
  if (!status.connected) return
  canvasRef.value?.focus()
  const { x, y } = canvasCoords(e)
  clickX.value = x
  clickY.value = y
  const fl = 0x8000 | btnFlag(e.button)
  try { await invoke('send_mouse', { x, y, flags: fl, useFastPath: useFastPath.value }) } catch {}
}

async function onCanvasUp(e) {
  if (!status.connected) return
  const { x, y } = canvasCoords(e)
  const fl = btnFlag(e.button)
  try { await invoke('send_mouse', { x, y, flags: fl, useFastPath: useFastPath.value }) } catch {}
}

async function onCanvasWheel(e) {
  if (!status.connected) return
  e.preventDefault()
  const { x, y } = canvasCoords(e)
  const fl = e.deltaY < 0 ? 0x0278 : 0x0388
  try { await invoke('send_mouse', { x, y, flags: fl, useFastPath: useFastPath.value }) } catch {}
}

const keyScancodeMap = {
  Escape: [0x01, false], '1': [0x02, false], '2': [0x03, false], '3': [0x04, false], '4': [0x05, false],
  '5': [0x06, false], '6': [0x07, false], '7': [0x08, false], '8': [0x09, false], '9': [0x0A, false], '0': [0x0B, false],
  Backspace: [0x0E, false], Tab: [0x0F, false], Enter: [0x1C, false], ' ': [0x39, false],
  q: [0x10, false], w: [0x11, false], e: [0x12, false], r: [0x13, false], t: [0x14, false], y: [0x15, false],
  u: [0x16, false], i: [0x17, false], o: [0x18, false], p: [0x19, false],
  a: [0x1E, false], s: [0x1F, false], d: [0x20, false], f: [0x21, false], g: [0x22, false], h: [0x23, false],
  j: [0x24, false], k: [0x25, false], l: [0x26, false],
  z: [0x2C, false], x: [0x2D, false], c: [0x2E, false], v: [0x2F, false], b: [0x30, false], n: [0x31, false], m: [0x32, false],
  ArrowLeft: [0x4B, true], ArrowUp: [0x48, true], ArrowRight: [0x4D, true], ArrowDown: [0x50, true],
}

async function onCanvasKey(e, down) {
  if (!captureKeys.value || !status.connected) return
  const k = e.key.length === 1 ? e.key.toLowerCase() : e.key
  const hit = keyScancodeMap[k]
  if (!hit) return
  e.preventDefault()
  let flags = down ? 0x4000 : 0x8000
  if (hit[1]) flags |= 0x0100
  try { await invoke('send_key_scancode', { keyCode: hit[0], flags, useFastPath: useFastPath.value }) } catch {}
}

async function onReconnect() {
  try {
    lastFrameSeq = 0
    applySnap(await invoke('reconnect'), false)
    ElMessage.info(tr('已触发立即重连', 'Immediate reconnect triggered'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function tapKey(k) {
  try {
    applySnap(await invoke('send_key_tap', { keyCode: k.code, extended: k.ext, useFastPath: useFastPath.value }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendText() {
  try {
    applySnap(await invoke('send_text', { text: textInput.value, useFastPath: useFastPath.value }), false)
    ElMessage.success(tr('已发送 Unicode 文本', 'Sent Unicode text'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendClick() {
  try {
    const x = Number(clickX.value) || 0
    const y = Number(clickY.value) || 0
    await invoke('send_mouse', { x, y, flags: 0x9000, useFastPath: useFastPath.value })
    applySnap(await invoke('send_mouse', { x, y, flags: 0x1000, useFastPath: useFastPath.value }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendSync() {
  try {
    const fl = (syncNum.value ? 0x02 : 0) | (syncCaps.value ? 0x04 : 0)
    applySnap(await invoke('send_sync', { toggleFlags: fl, useFastPath: useFastPath.value }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendRefreshRect() {
  try {
    applySnap(await invoke('send_refresh_rect'), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendShutdown() {
  try {
    applySnap(await invoke('send_shutdown'), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function clearHistory() {
  try { applySnap(await invoke('clear_history'), false) } catch {}
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('rdp:client', (p) => applySnap(p, false)))
  frameTimer = setInterval(pollFrame, 180)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (frameTimer) clearInterval(frameTimer)
})
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; overflow: auto">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px">
        <div class="toolbar-group">
          <span
            class="status-pill"
            :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"
          >
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <span v-if="status.connected" class="muted mono" style="font-size: 11px">
            {{ status.selectedProtocol }} · {{ status.tlsVersion }} · {{ status.fbWidth }}×{{ status.fbHeight }} · fpOut={{ status.serverFpOut }} fpIn={{ status.serverFpIn }}
          </span>
          <span class="muted mono" style="font-size: 11px">TX={{ status.totalTx }} RX={{ status.totalRx }} FB={{ status.framesRx }} ERR={{ status.totalErr }}</span>
          <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--el-color-danger)">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>

      <el-form inline label-width="92px">
        <el-form-item :label="tr('服务端地址', 'Server Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 100px"><el-option value="tcp" label="TCP/TLS" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('跳过证书校验', 'Skip TLS Verify')"><el-checkbox v-model="config.skipTlsVerify" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="config.username" :disabled="running" class="mono" style="width: 104px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running" show-password class="mono" style="width: 112px" /></el-form-item>
        <el-form-item :label="tr('静态通道', 'Channels')"><el-input v-model="channelsText" :disabled="running" class="mono" style="width: 136px" /></el-form-item>
        <el-form-item :label="tr('仅 NLA 测试', 'NLA-Only Test')"><el-checkbox v-model="config.requestNlaOnly" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconn')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('间隔(ms)', 'Interval')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 98px" /></el-form-item>
      </el-form>
    </div>

    <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: stretch; flex: 1; min-height: 260px">
      <div class="section-card" style="margin-bottom: 0; padding: 10px; flex: 1 1 430px; display: flex; flex-direction: column">
        <div class="section-title" style="margin-bottom: 6px">
          <span>{{ tr(`远端桌面预览 (${status.fbWidth}×${status.fbHeight} · 帧=${status.framesRx})`, `Remote Desktop (${status.fbWidth}×${status.fbHeight} · Frames=${status.framesRx})`) }}</span>
          <div class="toolbar-group">
            <el-checkbox v-model="useFastPath" size="small">Fast-Path</el-checkbox>
            <el-checkbox v-model="captureKeys" size="small">{{ tr('捕获按键', 'Capture Keys') }}</el-checkbox>
            <el-button size="small" :icon="Monitor" :disabled="!status.connected" @click="sendRefreshRect">{{ tr('刷新区域', 'RefreshRect') }}</el-button>
          </div>
        </div>
        <div style="flex: 1; display: flex; align-items: center; justify-content: center; background: #0f172a; border-radius: 4px; overflow: hidden; min-height: 220px">
          <canvas
            ref="canvasRef"
            tabindex="0"
            :width="status.fbWidth || 640"
            :height="status.fbHeight || 360"
            style="max-width: 100%; max-height: 360px; width: auto; height: auto; display: block; outline: none; cursor: crosshair"
            @mousemove="onCanvasMove"
            @mousedown="onCanvasDown"
            @mouseup="onCanvasUp"
            @wheel="onCanvasWheel"
            @keydown="(e) => onCanvasKey(e, true)"
            @keyup="(e) => onCanvasKey(e, false)"
            @contextmenu.prevent
          />
        </div>
        <div v-if="status.serverCertFp" class="muted mono" style="font-size: 11px; margin-top: 6px; word-break: break-all">
          {{ tr('服务端证书 SHA-256:', 'Server Cert SHA-256:') }} {{ status.serverCertFp }}
        </div>
      </div>

      <div style="flex: 0 1 390px; display: flex; flex-direction: column; gap: 8px; min-width: 320px">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="section-title" style="margin-bottom: 6px">
            <span>{{ tr('合成输入控制', 'Synthetic Input') }}</span>
            <el-button size="small" type="danger" plain :disabled="!status.connected" @click="sendShutdown">{{ tr('注销请求', 'Shutdown') }}</el-button>
          </div>
          <div style="display: flex; flex-wrap: wrap; gap: 4px; margin-bottom: 8px">
            <el-button v-for="k in quickKeys" :key="k.label" size="small" :disabled="!status.connected" @click="tapKey(k)">{{ k.label }}</el-button>
          </div>
          <div style="display: flex; gap: 6px; margin-bottom: 8px">
            <el-input v-model="textInput" size="small" class="mono" :placeholder="tr('Unicode 文本', 'Unicode text')" />
            <el-button size="small" type="primary" :icon="Promotion" :disabled="!status.connected" @click="sendText">{{ tr('发送', 'Send') }}</el-button>
          </div>
          <div style="display: flex; gap: 6px; align-items: center; flex-wrap: wrap; margin-bottom: 6px">
            <el-input-number v-model="clickX" size="small" :min="0" :max="1920" :controls="false" style="width: 68px" />
            <el-input-number v-model="clickY" size="small" :min="0" :max="1200" :controls="false" style="width: 68px" />
            <el-button size="small" :disabled="!status.connected" @click="sendClick">{{ tr('左键单击', 'Left Click') }}</el-button>
            <el-checkbox v-model="syncNum" size="small">Num</el-checkbox>
            <el-checkbox v-model="syncCaps" size="small">Caps</el-checkbox>
            <el-button size="small" :disabled="!status.connected" @click="sendSync">Sync</el-button>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="section-title" style="margin-bottom: 6px">
            <span>{{ tr('服务端能力探测 (Demand Active)', 'Capability Probe (Demand Active)') }}</span>
            <span class="muted mono" style="font-size: 11px">{{ status.serverCoreVer || '—' }}</span>
          </div>
          <div v-if="(status.assignedChannels || []).length" class="muted mono" style="font-size: 11px; margin-bottom: 6px">
            {{ tr('静态通道:', 'Channels:') }} {{ status.assignedChannels.map((c) => `${c.name}=${c.channelId}`).join(', ') }}
          </div>
          <el-table :data="status.serverCaps || []" border stripe size="small" max-height="155" :empty-text="tr('连接后显示服务端能力集', 'Connect to inspect server caps')">
            <el-table-column prop="type" :label="tr('能力集', 'Capability')" width="118" class-name="mono" />
            <el-table-column prop="length" label="Len" width="52" align="right" class-name="mono" />
            <el-table-column prop="detail" :label="tr('关键参数', 'Detail')" min-width="140" class-name="mono" />
          </el-table>
        </div>

        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px; flex: 1; min-height: 120px; display: flex; flex-direction: column">
          <div class="section-title" style="margin-bottom: 6px">
            <span>{{ tr('操作记录', 'Action History') }}</span>
            <el-button size="small" :icon="Delete" @click="clearHistory">{{ tr('清空', 'Clear') }}</el-button>
          </div>
          <el-table :data="history" border stripe size="small" max-height="140" :empty-text="tr('暂无操作记录', 'No actions yet')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="72" class-name="mono" />
            <el-table-column prop="op" :label="tr('动作', 'Op')" width="96" class-name="mono" />
            <el-table-column prop="detail" :label="tr('详情', 'Detail')" min-width="110" class-name="mono" />
          </el-table>
        </div>
      </div>
    </div>
  </div>
</template>
