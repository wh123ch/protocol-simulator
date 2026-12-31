<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Delete, Bell } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 5900,
  transport: 'tcp',
  versionMode: 'auto',
  authMode: 'auto',
  password: '',
  shared: true,
  pixelFormatPreset: 'bgrx32_le',
  encodings: [16, 5, 1, 2, 0, -223, -239],
  autoRequest: true,
  requestFps: 4,
  connectTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  lastError: '',
  authPaused: false,
  peer: '',
  protoVersion: '',
  securityType: '',
  desktopName: '',
  pixelFormat: '',
  fbWidth: 0,
  fbHeight: 0,
  fbSeq: 0,
  serverClipboard: '',
  lastBellAt: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
  framesRx: 0,
  rectsRx: 0,
  bellCount: 0,
  reconnectCount: 0,
})

const history = ref([])
const canvasRef = ref(null)
const captureKeys = ref(false)
const cutTextOut = ref('Hello from VNC Client')
const customKeysym = ref('0x0041')
const reqRect = reactive({ x: 0, y: 0, w: 0, h: 0 })
let lastFrameSeq = 0
let frameTimer = null
let lastMoveSent = 0
let mouseMask = 0

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return status.authPaused ? tr('认证失败(已暂停重连)', 'Auth Failed (Paused)') : tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

const pixelFormatOptions = computed(() => [
  { value: 'bgrx32_le', label: '32bpp BGRX LE (CPIXEL=3B)' },
  { value: 'bgrx32_be', label: '32bpp XRGB BE (CPIXEL=3B)' },
  { value: 'rgb565_le', label: '16bpp RGB565 LE' },
  { value: 'rgb565_be', label: '16bpp RGB565 BE' },
  { value: 'rgb332', label: '8bpp RGB332' },
  { value: 'colormap8', label: tr('8bpp ColorMap (调色板)', '8bpp ColorMap (Indexed)') },
])

const encodingOptions = computed(() => [
  { value: 16, label: 'ZRLE (16)' },
  { value: 5, label: 'Hextile (5)' },
  { value: 1, label: 'CopyRect (1)' },
  { value: 2, label: 'RRE (2)' },
  { value: 0, label: 'Raw (0)' },
  { value: -223, label: 'DesktopSize (-223)' },
  { value: -239, label: 'Cursor (-239)' },
])

const quickKeys = computed(() => [
  { label: 'Enter', keysym: 0xFF0D },
  { label: 'Tab', keysym: 0xFF09 },
  { label: 'Esc', keysym: 0xFF1B },
  { label: 'BS', keysym: 0xFF08 },
  { label: '←', keysym: 0xFF51 },
  { label: '↑', keysym: 0xFF52 },
  { label: '→', keysym: 0xFF53 },
  { label: '↓', keysym: 0xFF54 },
])

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 5900,
    requestFps: Number(config.requestFps) || 4,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    encodings: Array.isArray(config.encodings) && config.encodings.length ? [...config.encodings] : [16, 5, 1, 2, 0, -223, -239],
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.history)) history.value = s.history
  if (includeConfig && s.config) {
    Object.assign(config, s.config)
    if (Array.isArray(s.config.encodings)) config.encodings = [...s.config.encodings]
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

function btnBit(button) {
  if (button === 0) return 0x01
  if (button === 1) return 0x02
  if (button === 2) return 0x04
  return 0
}

async function onCanvasMove(e) {
  if (!status.connected) return
  const now = Date.now()
  if (now - lastMoveSent < 60) return
  lastMoveSent = now
  const { x, y } = canvasCoords(e)
  try { await invoke('send_pointer', { mask: mouseMask, x, y }) } catch {}
}

async function onCanvasDown(e) {
  if (!status.connected) return
  canvasRef.value?.focus()
  mouseMask |= btnBit(e.button)
  const { x, y } = canvasCoords(e)
  try { await invoke('send_pointer', { mask: mouseMask, x, y }) } catch {}
}

async function onCanvasUp(e) {
  if (!status.connected) return
  mouseMask &= ~btnBit(e.button)
  const { x, y } = canvasCoords(e)
  try { await invoke('send_pointer', { mask: mouseMask, x, y }) } catch {}
}

async function onCanvasWheel(e) {
  if (!status.connected) return
  e.preventDefault()
  const bit = e.deltaY < 0 ? 0x08 : 0x10
  const { x, y } = canvasCoords(e)
  try {
    await invoke('send_pointer', { mask: mouseMask | bit, x, y })
    await invoke('send_pointer', { mask: mouseMask, x, y })
  } catch {}
}

function mapKeyToKeysym(e) {
  if (e.key.length === 1) return e.key.charCodeAt(0)
  const map = {
    Backspace: 0xFF08, Tab: 0xFF09, Enter: 0xFF0D, Escape: 0xFF1B,
    Home: 0xFF50, ArrowLeft: 0xFF51, ArrowUp: 0xFF52, ArrowRight: 0xFF53, ArrowDown: 0xFF54,
    PageUp: 0xFF55, PageDown: 0xFF56, End: 0xFF57, Insert: 0xFF63, Delete: 0xFFFF,
    Shift: 0xFFE1, Control: 0xFFE3, Alt: 0xFFE9, Meta: 0xFFE7,
    F1: 0xFFBE, F2: 0xFFBF, F3: 0xFFC0, F4: 0xFFC1, F5: 0xFFC2, F6: 0xFFC3,
    F7: 0xFFC4, F8: 0xFFC5, F9: 0xFFC6, F10: 0xFFC7, F11: 0xFFC8, F12: 0xFFC9,
  }
  return map[e.key] || 0
}

async function onCanvasKey(e, down) {
  if (!captureKeys.value || !status.connected) return
  const ks = mapKeyToKeysym(e)
  if (!ks) return
  e.preventDefault()
  try { await invoke('send_key', { down, keysym: ks }) } catch {}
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

async function sendUpdateReq(incremental) {
  try {
    applySnap(await invoke('request_update', {
      incremental,
      x: Number(reqRect.x) || 0,
      y: Number(reqRect.y) || 0,
      w: Number(reqRect.w) || 0,
      h: Number(reqRect.h) || 0,
    }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function applyPixelFormat() {
  try {
    applySnap(await invoke('set_pixel_format', { preset: config.pixelFormatPreset }), false)
    ElMessage.success(tr('已发送 SetPixelFormat 并请求全量刷新', 'Sent SetPixelFormat & full refresh'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function applyEncodings() {
  try {
    applySnap(await invoke('set_encodings', { encodings: [...config.encodings] }), false)
    ElMessage.success(tr('已发送 SetEncodings', 'Sent SetEncodings'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function applyAutoReq() {
  try {
    applySnap(await invoke('set_auto_request', { enabled: config.autoRequest, fps: Number(config.requestFps) || 4 }), false)
  } catch {}
}

async function tapKey(ks) {
  try {
    applySnap(await invoke('send_key_tap', { keysym: ks }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendCtrlAltDel() {
  try {
    await invoke('send_key', { down: true, keysym: 0xFFE3 })
    await invoke('send_key', { down: true, keysym: 0xFFE9 })
    await invoke('send_key', { down: true, keysym: 0xFFFF })
    await invoke('send_key', { down: false, keysym: 0xFFFF })
    await invoke('send_key', { down: false, keysym: 0xFFE9 })
    applySnap(await invoke('send_key', { down: false, keysym: 0xFFE3 }), false)
    ElMessage.success('Ctrl+Alt+Del')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendCustomKey() {
  const raw = String(customKeysym.value || '').trim()
  const ks = raw.startsWith('0x') || raw.startsWith('0X') ? parseInt(raw, 16) : Number(raw)
  if (!Number.isFinite(ks) || ks <= 0) {
    ElMessage.warning(tr('请输入有效 keysym (如 0x0041)', 'Enter a valid keysym (e.g. 0x0041)'))
    return
  }
  await tapKey(ks)
}

async function sendCutText() {
  try {
    applySnap(await invoke('send_cut_text', { text: cutTextOut.value }), false)
    ElMessage.success(tr('已发送 ClientCutText', 'Sent ClientCutText'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function clearHistory() {
  try {
    applySnap(await invoke('clear_history'), false)
  } catch {}
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('vnc:client', (p) => applySnap(p, false)))
  frameTimer = setInterval(pollFrame, 160)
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
          <span v-if="status.protoVersion && status.connected" class="muted mono" style="font-size: 11px">RFB {{ status.protoVersion }} · {{ status.securityType }} · {{ status.pixelFormat }}</span>
          <span v-if="status.fbWidth" class="muted mono" style="font-size: 11px">{{ status.fbWidth }}×{{ status.fbHeight }}</span>
          <span class="muted mono" style="font-size: 11px">TX={{ status.totalTx }} RX={{ status.totalRx }} FB={{ status.framesRx }} ERR={{ status.totalErr }}</span>
          <el-tag v-if="status.bellCount > 0" type="warning" size="small"><el-icon style="vertical-align: middle; margin-right: 2px"><Bell /></el-icon>{{ status.bellCount }} ({{ status.lastBellAt }})</el-tag>
          <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--el-color-danger)">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>

      <el-form inline label-width="92px">
        <el-form-item :label="tr('服务端地址', 'Server Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 80px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('版本', 'Version')">
          <el-select v-model="config.versionMode" :disabled="running" style="width: 96px">
            <el-option value="auto" :label="tr('自动', 'Auto')" />
            <el-option value="3.8" label="3.8" />
            <el-option value="3.7" label="3.7" />
            <el-option value="3.3" label="3.3" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('认证', 'Auth')">
          <el-select v-model="config.authMode" :disabled="running" style="width: 112px">
            <el-option value="auto" :label="tr('自动', 'Auto')" />
            <el-option value="none" label="None (1)" />
            <el-option value="vnc" label="VNC (2)" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running" show-password class="mono" style="width: 116px" :placeholder="tr('可选 ≤8B', 'Optional ≤8B')" /></el-form-item>
        <el-form-item :label="tr('共享桌面', 'Shared')"><el-checkbox v-model="config.shared" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconn')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('间隔(ms)', 'Interval')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 98px" /></el-form-item>
      </el-form>
    </div>

    <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: stretch; flex: 1; min-height: 260px">
      <div class="section-card" style="margin-bottom: 0; padding: 10px; flex: 1 1 430px; display: flex; flex-direction: column">
        <div class="section-title" style="margin-bottom: 6px">
          <span>{{ tr(`实时远端画布 (${status.desktopName || '—'} · ${status.fbWidth}×${status.fbHeight})`, `Live Remote Canvas (${status.desktopName || '—'} · ${status.fbWidth}×${status.fbHeight})`) }}</span>
          <el-checkbox v-model="captureKeys" size="small">{{ tr('捕获画布按键', 'Capture Keys') }}</el-checkbox>
        </div>
        <div style="flex: 1; display: flex; align-items: center; justify-content: center; background: #0f172a; border-radius: 4px; overflow: hidden; min-height: 210px">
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
        <div class="muted" style="font-size: 11px; margin-top: 6px">
          {{ tr('提示：直接在画布移动/点击/滚轮可实时发送 PointerEvent；勾选「捕获画布按键」并聚焦画布后可发送键盘按键。', 'Tip: Move/click/scroll directly on the canvas to send PointerEvent; enable Capture Keys and focus canvas to send KeyEvent.') }}
        </div>
      </div>

      <div style="flex: 1 1 340px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="section-title" style="margin-bottom: 6px">
            <span>{{ tr('帧缓冲更新与编码控制', 'Framebuffer & Encoding Control') }}</span>
            <div class="toolbar-group">
              <el-checkbox v-model="config.autoRequest" size="small" @change="applyAutoReq">{{ tr('自动拉取', 'Auto Poll') }}</el-checkbox>
              <el-input-number v-model="config.requestFps" :min="1" :max="15" size="small" style="width: 72px" @change="applyAutoReq" />
              <span class="muted" style="font-size: 11px">FPS</span>
            </div>
          </div>
          <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
            <el-button size="small" type="primary" :disabled="!status.connected" @click="sendUpdateReq(false)">{{ tr('全量刷新 (inc=0)', 'Full (inc=0)') }}</el-button>
            <el-button size="small" :disabled="!status.connected" @click="sendUpdateReq(true)">{{ tr('增量刷新 (inc=1)', 'Inc (inc=1)') }}</el-button>
            <el-input-number v-model="reqRect.x" :min="0" :controls="false" size="small" style="width: 52px" placeholder="x" />
            <el-input-number v-model="reqRect.y" :min="0" :controls="false" size="small" style="width: 52px" placeholder="y" />
            <el-input-number v-model="reqRect.w" :min="0" :controls="false" size="small" style="width: 52px" placeholder="w" />
            <el-input-number v-model="reqRect.h" :min="0" :controls="false" size="small" style="width: 52px" placeholder="h" />
          </div>
          <div style="display: flex; gap: 6px; align-items: center; margin-bottom: 8px">
            <el-select v-model="config.pixelFormatPreset" size="small" style="flex: 1">
              <el-option v-for="o in pixelFormatOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-button size="small" :disabled="!status.connected" @click="applyPixelFormat">{{ tr('切换像素格式', 'Set PF') }}</el-button>
          </div>
          <div style="display: flex; gap: 6px; align-items: center">
            <el-select v-model="config.encodings" multiple collapse-tags collapse-tags-tooltip size="small" style="flex: 1">
              <el-option v-for="o in encodingOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-button size="small" :disabled="!status.connected" @click="applyEncodings">{{ tr('应用编码', 'Set Enc') }}</el-button>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div class="section-title" style="margin-bottom: 6px"><span>{{ tr('按键与剪贴板交互', 'Keys & Clipboard') }}</span></div>
          <div style="display: flex; gap: 4px; flex-wrap: wrap; margin-bottom: 6px">
            <el-button v-for="qk in quickKeys" :key="qk.label" size="small" :disabled="!status.connected" @click="tapKey(qk.keysym)">{{ qk.label }}</el-button>
            <el-button size="small" type="warning" plain :disabled="!status.connected" @click="sendCtrlAltDel">Ctrl+Alt+Del</el-button>
          </div>
          <div style="display: flex; gap: 6px; margin-bottom: 8px">
            <el-input v-model="customKeysym" class="mono" size="small" style="width: 120px" placeholder="0x0041" />
            <el-button size="small" :disabled="!status.connected" @click="sendCustomKey">{{ tr('发送 Keysym', 'Send Keysym') }}</el-button>
          </div>
          <div style="display: flex; gap: 6px; margin-bottom: 6px">
            <el-input v-model="cutTextOut" class="mono" size="small" :placeholder="tr('ClientCutText (Latin-1)', 'ClientCutText (Latin-1)')" />
            <el-button size="small" type="primary" :icon="Promotion" :disabled="!status.connected" @click="sendCutText">{{ tr('发送剪贴板', 'Send Clip') }}</el-button>
          </div>
          <div class="muted mono" style="font-size: 11px">
            {{ tr('服务端剪贴板:', 'Server Clipboard:') }} {{ status.serverClipboard || tr('(空)', '(empty)') }}
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0; padding: 8px 10px; flex: 1; min-height: 110px; display: flex; flex-direction: column">
          <div class="section-title" style="margin-bottom: 4px">
            <span>{{ tr(`操作记录（${history.length}）`, `Action History (${history.length})`) }}</span>
            <el-button size="small" :icon="Delete" @click="clearHistory">{{ tr('清空', 'Clear') }}</el-button>
          </div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="history" height="100%" border stripe size="small" :empty-text="tr('暂无操作记录', 'No actions yet')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="72" class-name="mono" />
              <el-table-column prop="op" :label="tr('操作', 'Op')" width="118" class-name="mono" />
              <el-table-column prop="detail" :label="tr('详情', 'Detail')" min-width="140" class-name="mono" />
            </el-table>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
