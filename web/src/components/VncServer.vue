<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Bell, Promotion, Picture } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('preview')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const sessions = ref([])
const encStats = ref([])
const fbWidth = ref(640)
const fbHeight = ref(360)
const cutTextInput = ref('Hello from ProtoSim VNC Server')
const canvasRef = ref(null)
let lastFrameSeq = 0
let frameTimer = null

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
  authOkCount: 0,
  authFailCount: 0,
  framesSent: 0,
  rectsSent: 0,
  keyEvents: 0,
  ptrEvents: 0,
  cutTextEvents: 0,
  bellCount: 0,
  compRatio: 1,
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
  port: 5900,
  transport: 'tcp',
  maxVersion: '3.8',
  allowNone: true,
  allowVncAuth: true,
  password: 'protosim',
  desktopName: 'ProtoSim VNC Desktop',
  exclusiveDisconnectOthers: true,
  idleTimeoutSec: 0,
  width: 640,
  height: 360,
  scenario: 'dashboard',
  targetFps: 4,
  allowZrle: true,
  allowHextile: true,
  allowCopyRect: true,
  allowRre: true,
  allowRaw: true,
  allowDesktopSize: true,
  allowCursor: true,
  faultEmptySecurity: false,
  faultEmptySecReason: 'No security types enabled',
  faultForceAuthFail: false,
  faultForceAuthFailNoReason: false,
  faultForceRawOnly: false,
  faultCorruptZrle: false,
  faultOutOfBoundsRect: false,
  governance: defaultGovernance(),
})

const resolutionPresets = computed(() => [
  { label: '320×240', w: 320, h: 240 },
  { label: '640×360', w: 640, h: 360 },
  { label: '640×480', w: 640, h: 480 },
  { label: '800×600', w: 800, h: 600 },
  { label: '1024×768', w: 1024, h: 768 },
])

const sceneOptions = computed(() => [
  { value: 'dashboard', label: tr('仪表盘 (dashboard)', 'Dashboard') },
  { value: 'colorbar', label: tr('彩条校验 (colorbar)', 'Colorbar') },
  { value: 'checker', label: tr('棋盘格 (checker)', 'Checkerboard') },
])

const opOptions = computed(() => [
  { value: 'FB_UPD', label: tr('FB_UPD (帧缓冲更新)', 'FB_UPD (FramebufferUpdate)') },
])

const errorCodeOptions = computed(() => [
  { value: '1', label: tr('1 认证失败', '1 Auth Failed') },
])

const extraStats = computed(() => [
  { label: tr('认证成功', 'Auth OK'), value: stats.authOkCount ?? 0, tone: 'ok' },
  { label: tr('认证失败', 'Auth Fail'), value: stats.authFailCount ?? 0, tone: (stats.authFailCount ?? 0) > 0 ? 'err' : '' },
  { label: tr('已发帧数', 'Frames Sent'), value: stats.framesSent ?? 0, tone: 'ok' },
  { label: tr('已发矩形', 'Rects Sent'), value: stats.rectsSent ?? 0 },
  { label: tr('压缩比', 'Comp Ratio'), value: `${Number(stats.compRatio ?? 1).toFixed(2)}×` },
  { label: tr('按键/指针', 'Key / Ptr'), value: `${stats.keyEvents ?? 0} / ${stats.ptrEvents ?? 0}` },
  { label: tr('剪贴板/振铃', 'Clip / Bell'), value: `${stats.cutTextEvents ?? 0} / ${stats.bellCount ?? 0}` },
])

const selectedRes = computed({
  get: () => `${config.width}x${config.height}`,
  set: (v) => {
    const parts = String(v).split('x')
    if (parts.length === 2) {
      config.width = Number(parts[0]) || 640
      config.height = Number(parts[1]) || 360
    }
  },
})

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const list = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: list,
    ipWhitelistText: list.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildGovernancePayload() {
  const lines = String(config.governance.ipWhitelistText || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: lines,
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    host: String(config.host || '0.0.0.0').trim(),
    port: Number(config.port) || 5900,
    transport: 'tcp',
    maxVersion: config.maxVersion || '3.8',
    allowNone: Boolean(config.allowNone),
    allowVncAuth: Boolean(config.allowVncAuth),
    password: String(config.password || ''),
    desktopName: String(config.desktopName || 'ProtoSim VNC Desktop').trim(),
    exclusiveDisconnectOthers: Boolean(config.exclusiveDisconnectOthers),
    idleTimeoutSec: Number(config.idleTimeoutSec) || 0,
    width: Number(config.width) || 640,
    height: Number(config.height) || 360,
    scenario: config.scenario || 'dashboard',
    targetFps: Number(config.targetFps) || 4,
    allowZrle: Boolean(config.allowZrle),
    allowHextile: Boolean(config.allowHextile),
    allowCopyRect: Boolean(config.allowCopyRect),
    allowRre: Boolean(config.allowRre),
    allowRaw: Boolean(config.allowRaw),
    allowDesktopSize: Boolean(config.allowDesktopSize),
    allowCursor: Boolean(config.allowCursor),
    faultEmptySecurity: Boolean(config.faultEmptySecurity),
    faultEmptySecReason: String(config.faultEmptySecReason || 'No security types enabled'),
    faultForceAuthFail: Boolean(config.faultForceAuthFail),
    faultForceAuthFailNoReason: Boolean(config.faultForceAuthFailNoReason),
    faultForceRawOnly: Boolean(config.faultForceRawOnly),
    faultCorruptZrle: Boolean(config.faultCorruptZrle),
    faultOutOfBoundsRect: Boolean(config.faultOutOfBoundsRect),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.sessions)) sessions.value = p.sessions
  if (Array.isArray(p.encStats)) encStats.value = p.encStats
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.fbWidth) fbWidth.value = p.fbWidth
  if (p.fbHeight) fbHeight.value = p.fbHeight
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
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
  try {
    const snap = await invoke('get_frame_snapshot', { lastSeq: lastFrameSeq })
    if (snap && snap.changed && snap.data) {
      lastFrameSeq = snap.seq
      fbWidth.value = snap.width || fbWidth.value
      fbHeight.value = snap.height || fbHeight.value
      drawPNGDataURL(snap.data, fbWidth.value, fbHeight.value)
    }
  } catch {}
}

async function loadSnapshot(includeConfig = false) {
  try {
    applyData(await invoke('get_snapshot'), includeConfig)
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success(tr('配置已保存并实时生效', 'Config saved and applied live'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('治理与异常注入配置已保存并实时生效', 'Governance & fault injection config saved and applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetStats() {
  try {
    applyData(await invoke('reset_stats'), false)
    ElMessage.success(tr('统计已清零', 'Statistics reset'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function disconnectConn(id) {
  try {
    applyData(await invoke('disconnect_conn', { id }), false)
    ElMessage.success(tr('已断开客户端', 'Client disconnected'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function disconnectAll() {
  try {
    applyData(await invoke('disconnect_all'), false)
    ElMessage.success(tr('已断开全部客户端', 'Disconnected all clients'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendBell() {
  try {
    const r = await invoke('send_bell')
    applyData(r, false)
    ElMessage.success(tr(`已发送 Bell 至 ${r.sent ?? 0} 个客户端`, `Bell sent to ${r.sent ?? 0} client(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function sendCutText() {
  try {
    const r = await invoke('send_cut_text', { text: cutTextInput.value })
    applyData(r, false)
    ElMessage.success(tr(`已推送 ServerCutText 至 ${r.sent ?? 0} 个客户端`, `ServerCutText sent to ${r.sent ?? 0} client(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function switchScene(scene) {
  config.scenario = scene
  try {
    applyData(await invoke('set_scene', { scene }), false)
    lastFrameSeq = 0
    await pollFrame()
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function switchResolution(w, h) {
  config.width = w
  config.height = h
  try {
    applyData(await invoke('set_resolution', { width: w, height: h }), false)
    lastFrameSeq = 0
    await pollFrame()
    ElMessage.success(tr(`分辨率已切换为 ${w}×${h}（已通知 DesktopSize -223）`, `Resolution switched to ${w}×${h} (DesktopSize -223 notified)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function forceFull() {
  try {
    applyData(await invoke('force_full_update'), false)
    lastFrameSeq = 0
    await pollFrame()
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function reloadCfg() {
  try {
    applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true)
    ElMessage.success(tr('已重新加载配置', 'Config reloaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function browseCfg() {
  try {
    const c = await pickOpenFile(tr('选择 VNC 配置文件', 'Select VNC Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('vnc-server.json', '*.json')
    if (c) {
      applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false)
      ElMessage.success(tr('已另存为', 'Saved as new file'))
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function resetCfg() {
  try {
    applyData(await invoke('reset_config_path'), true)
    ElMessage.success(tr('已恢复默认', 'Restored default'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

watch(() => props.running, () => { loadSnapshot(false); pollFrame() })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  await pollFrame()
  unsubs.push(onEvent('vnc:data', (p) => applyData(p, false)))
  frameTimer = setInterval(pollFrame, 250)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (frameTimer) clearInterval(frameTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('画面与会话', 'Preview & Sessions')" name="preview">
      <div class="section-card" style="padding: 8px 12px; margin-bottom: 8px; background: #fffbeb; border-color: #fde68a; font-size: 12px; color: #92400e">
        {{ tr('安全提示 (RFC 6143 §9)：标准 RFB/VNC 不含传输层加密，VNC Auth 为 8B 截断 DES-ECB，仅限本地回环/受控测试网络使用；所有日志均已强制脱敏密码与 16B challenge/response。', 'Security Notice (RFC 6143 §9): Standard RFB/VNC has no transport encryption and uses 8B-truncated DES-ECB. Use only on loopback/controlled test networks. Passwords and 16B challenge/response bytes are redacted in all logs.') }}
      </div>

      <div style="display: flex; gap: 10px; flex-wrap: wrap; align-items: flex-start; margin-bottom: 8px">
        <div class="section-card" style="margin-bottom: 0; padding: 10px; flex: 0 0 auto">
          <div class="section-title" style="margin-bottom: 6px">
            <span>{{ tr(`模拟帧缓冲预览 (${fbWidth}×${fbHeight})`, `Simulated Framebuffer (${fbWidth}×${fbHeight})`) }}</span>
            <el-button size="small" :icon="Picture" @click="forceFull">{{ tr('全屏重传', 'Force Full') }}</el-button>
          </div>
          <canvas
            ref="canvasRef"
            :width="fbWidth"
            :height="fbHeight"
            style="width: 420px; max-width: 100%; height: auto; display: block; border: 1px solid var(--border-strong); border-radius: 4px; background: #0f172a"
          />
          <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-top: 8px; align-items: center">
            <el-select :model-value="config.scenario" size="small" style="width: 145px" @change="switchScene">
              <el-option v-for="s in sceneOptions" :key="s.value" :value="s.value" :label="s.label" />
            </el-select>
            <el-button-group size="small">
              <el-button
                v-for="rp in resolutionPresets"
                :key="rp.label"
                :type="fbWidth === rp.w && fbHeight === rp.h ? 'primary' : 'default'"
                @click="switchResolution(rp.w, rp.h)"
              >{{ rp.label }}</el-button>
            </el-button-group>
          </div>
        </div>

        <div style="flex: 1; min-width: 280px; display: flex; flex-direction: column; gap: 8px">
          <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
            <div class="section-title" style="margin-bottom: 6px">
              <span>{{ tr('主动推送动作 (S2C)', 'Active Server Actions (S2C)') }}</span>
              <el-button size="small" :icon="Bell" :disabled="!running" @click="sendBell">{{ tr('发送 Bell', 'Send Bell') }}</el-button>
            </div>
            <div style="display: flex; gap: 8px; align-items: center">
              <el-input v-model="cutTextInput" class="mono" size="small" :placeholder="tr('ServerCutText 剪贴板文本 (Latin-1)', 'ServerCutText clipboard text (Latin-1)')" />
              <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="sendCutText">{{ tr('推送剪贴板', 'Send CutText') }}</el-button>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
            <div class="section-title" style="margin-bottom: 6px">
              <span>{{ tr('按编码统计', 'Encoding Statistics') }}</span>
              <span class="muted mono" style="font-size: 11px">{{ tr('压缩比:', 'Ratio:') }} {{ Number(stats.compRatio ?? 1).toFixed(2) }}×</span>
            </div>
            <el-table :data="encStats" border stripe size="small" max-height="190">
              <el-table-column prop="name" :label="tr('编码', 'Encoding')" min-width="110" class-name="mono" />
              <el-table-column prop="rects" :label="tr('矩形数', 'Rects')" width="84" align="right" class-name="mono" />
              <el-table-column prop="bytes" :label="tr('线上字节', 'Wire Bytes')" width="110" align="right" class-name="mono" />
            </el-table>
          </div>
        </div>
      </div>

      <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 150px; display: flex; flex-direction: column">
        <div class="section-title">
          <span>{{ tr(`活跃 RFB 会话（${sessions.length}）`, `Active RFB Sessions (${sessions.length})`) }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            <el-button size="small" type="danger" plain :disabled="!sessions.length" @click="disconnectAll">{{ tr('全部踢出', 'Disconnect All') }}</el-button>
          </div>
        </div>
        <div class="table-scroll" style="flex: 1">
          <el-table :data="sessions" height="100%" border stripe size="small" :empty-text="tr('暂无已初始化的 VNC 客户端', 'No initialized VNC clients')">
            <el-table-column prop="remoteAddr" :label="tr('远端地址', 'Remote Addr')" min-width="136" class-name="mono" />
            <el-table-column prop="protoVersion" label="RFB" width="60" align="center" class-name="mono" />
            <el-table-column prop="securityType" :label="tr('安全类型', 'Security')" width="90" align="center" class-name="mono" />
            <el-table-column :label="tr('共享', 'Shared')" width="68" align="center">
              <template #default="{ row }"><el-tag :type="row.shared ? 'success' : 'warning'" size="small">{{ mapStatus(row.shared ? '是' : '否') }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="pixelFormat" :label="tr('像素格式', 'Pixel Format')" min-width="118" class-name="mono" />
            <el-table-column prop="preferredEnc" :label="tr('首选编码', 'Encoding')" width="92" align="center" class-name="mono" />
            <el-table-column :label="tr('帧 / 矩形', 'Frames / Rects')" width="96" align="right" class-name="mono">
              <template #default="{ row }">{{ row.framesSent }} / {{ row.rectsSent }}</template>
            </el-table-column>
            <el-table-column :label="tr('键 / 鼠', 'Key / Ptr')" width="84" align="right" class-name="mono">
              <template #default="{ row }">{{ row.keyEvents }} / {{ row.ptrEvents }}</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="76" align="center">
              <template #default="{ row }"><el-button link type="danger" @click="disconnectConn(row.id)">{{ tr('断开', 'Kick') }}</el-button></template>
            </el-table-column>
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
        :identity-label="tr('协议 / 认证', 'RFB / Auth')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('客户端地址 (空=全部)', 'Client addr (blank = all)')"
        :show-sim="false"
        @save-governance="saveGovernance"
      >
        <template #extra>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('VNC 专项异常注入开关', 'VNC-Specific Fault Injection') }}</span>
              <el-button size="small" type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
            </div>
            <el-form inline label-width="175px">
              <el-form-item :label="tr('返回空安全列表 (count=0)', 'Empty Security List')"><el-switch v-model="config.faultEmptySecurity" /></el-form-item>
              <el-form-item :label="tr('拒绝原因', 'Reject Reason')"><el-input v-model="config.faultEmptySecReason" style="width: 220px" /></el-form-item>
              <el-form-item :label="tr('强制认证失败', 'Force Auth Fail')"><el-switch v-model="config.faultForceAuthFail" /></el-form-item>
              <el-form-item :label="tr('失败不发 reason (模拟 3.3/3.7)', 'No Reason on Fail')"><el-switch v-model="config.faultForceAuthFailNoReason" /></el-form-item>
              <el-form-item :label="tr('强制降级为 Raw', 'Force Raw Only')"><el-switch v-model="config.faultForceRawOnly" /></el-form-item>
              <el-form-item :label="tr('损坏 ZRLE zlib 载荷', 'Corrupt ZRLE Stream')"><el-switch v-model="config.faultCorruptZrle" /></el-form-item>
              <el-form-item :label="tr('发送越界矩形', 'Out-of-Bounds Rect')"><el-switch v-model="config.faultOutOfBoundsRect" /></el-form-item>
            </el-form>
          </div>
        </template>
      </ServerFaultSimPane>
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (vnc-server.json)', 'Defaults to protocolSim/vnc-server.json next to executable') }}</span>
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
        <div class="section-title">{{ tr('监听、版本握手与安全策略 (RFC 6143)', 'Listen, Handshake & Security (RFC 6143)') }}</div>
        <el-form inline label-width="142px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 90px"><el-option value="tcp" label="TCP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('最高通告版本', 'Max Version')">
            <el-select v-model="config.maxVersion" style="width: 110px">
              <el-option value="3.8" label="RFB 3.8" />
              <el-option value="3.7" label="RFB 3.7" />
              <el-option value="3.3" label="RFB 3.3" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('桌面名称', 'Desktop Name')"><el-input v-model="config.desktopName" style="width: 210px" /></el-form-item>
          <el-form-item :label="tr('允许 None (1)', 'Allow None (1)')"><el-switch v-model="config.allowNone" /></el-form-item>
          <el-form-item :label="tr('允许 VNC Auth (2)', 'Allow VNC Auth (2)')"><el-switch v-model="config.allowVncAuth" /></el-form-item>
          <el-form-item :label="tr('VNC 密码 (≤8B)', 'VNC Password (≤8B)')"><el-input v-model="config.password" show-password class="mono" style="width: 150px" /></el-form-item>
          <el-form-item :label="tr('独占踢出旧连接', 'Exclusive Kicks')"><el-switch v-model="config.exclusiveDisconnectOthers" /></el-form-item>
          <el-form-item :label="tr('空闲超时(s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="0" :max="3600" style="width: 105px" /><span class="muted" style="margin-left: 4px; font-size: 11px">{{ tr('0=不限', '0=off') }}</span></el-form-item>
        </el-form>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr('帧缓冲与编码开关', 'Framebuffer & Allowed Encodings') }}</div>
        <el-form inline label-width="142px">
          <el-form-item :label="tr('默认分辨率', 'Resolution')">
            <el-select v-model="selectedRes" style="width: 120px">
              <el-option v-for="rp in resolutionPresets" :key="rp.label" :value="`${rp.w}x${rp.h}`" :label="rp.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('画面场景', 'Scene')">
            <el-select v-model="config.scenario" style="width: 155px">
              <el-option v-for="s in sceneOptions" :key="s.value" :value="s.value" :label="s.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('刷新率 (FPS)', 'Target FPS')"><el-input-number v-model="config.targetFps" :min="1" :max="15" style="width: 96px" /></el-form-item>
        </el-form>
        <div style="display: flex; flex-wrap: wrap; gap: 14px; margin: 6px 0 12px">
          <el-checkbox v-model="config.allowZrle">ZRLE (16)</el-checkbox>
          <el-checkbox v-model="config.allowHextile">Hextile (5)</el-checkbox>
          <el-checkbox v-model="config.allowCopyRect">CopyRect (1)</el-checkbox>
          <el-checkbox v-model="config.allowRre">RRE (2)</el-checkbox>
          <el-checkbox v-model="config.allowRaw">Raw (0)</el-checkbox>
          <el-checkbox v-model="config.allowDesktopSize">DesktopSize (-223)</el-checkbox>
          <el-checkbox v-model="config.allowCursor">Cursor (-239)</el-checkbox>
        </div>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          {{ tr('已知边界：16=Tight、19=VeNCrypt (TLS) 仅作识别与拒绝提示，一期不实现加密隧道；DES 密钥按 rfbproto.rst 执行逐字节 bits.Reverse8。', 'Boundaries: 16=Tight and 19=VeNCrypt (TLS) are recognized only with explicit unsupported messages. VNC Auth applies per-byte bits.Reverse8 per rfbproto.rst.') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
