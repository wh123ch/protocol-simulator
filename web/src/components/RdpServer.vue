<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Picture, Key, Upload } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('preview')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const sessions = ref([])
const inputFeed = ref([])
const fbWidth = ref(640)
const fbHeight = ref(360)
const canvasRef = ref(null)
const showImportCert = ref(false)
const importCertPem = ref('')
const importKeyPem = ref('')
const channelsText = ref('cliprdr, rdpdr')
let lastFrameSeq = 0
let frameTimer = null

const certInfo = reactive({
  certPath: '',
  keyPath: '',
  subject: '',
  fingerprintSha256: '',
  notBefore: '',
  notAfter: '',
  valid: false,
  error: '',
})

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
  totalConns: 0,
  activeOkCount: 0,
  negFailCount: 0,
  authFailCount: 0,
  framesSent: 0,
  tilesSent: 0,
  keyEvents: 0,
  mouseEvents: 0,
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
  port: 3389,
  transport: 'tcp',
  requireAuth: false,
  username: 'rdp',
  password: 'protosim',
  desktopTitle: 'ProtoSim RDP Desktop',
  width: 640,
  height: 360,
  bpp: 32,
  scenario: 'dashboard',
  targetFps: 2,
  fastPathOutput: true,
  staticChannels: ['cliprdr', 'rdpdr'],
  requireNla: false,
  idleTimeoutSec: 0,
  faultNegFailureCode: 0,
  faultBadServerSelectedProto: false,
  faultOmitScNetPadding: false,
  faultSkipSecHeader: false,
  faultBadLicenseCode: 0,
  faultDisableFastPath: false,
  faultDropTilePct: 0,
  faultCorruptTpktLen: false,
  faultIdleTimeoutDisconnect: false,
  governance: defaultGovernance(),
})

const resolutionPresets = computed(() => [
  { label: '320×240', w: 320, h: 240 },
  { label: '640×360', w: 640, h: 360 },
  { label: '800×600', w: 800, h: 600 },
  { label: '1024×768', w: 1024, h: 768 },
])

const sceneOptions = computed(() => [
  { value: 'dashboard', label: tr('仪表盘 (dashboard)', 'Dashboard') },
  { value: 'colorbar', label: tr('彩条校验 (colorbar)', 'Colorbar') },
  { value: 'clock', label: tr('实时时钟 (clock)', 'Live Clock') },
])

const negFailureOptions = computed(() => [
  { value: 0, label: tr('关闭 (正常 TLS)', 'Off (Normal TLS)') },
  { value: 1, label: '1 · SSL_REQUIRED_BY_SERVER' },
  { value: 2, label: '2 · SSL_NOT_ALLOWED_BY_SERVER' },
  { value: 3, label: '3 · SSL_CERT_NOT_ON_SERVER' },
  { value: 4, label: '4 · INCONSISTENT_FLAGS' },
  { value: 5, label: '5 · HYBRID_REQUIRED_BY_SERVER' },
  { value: 6, label: '6 · SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER' },
])

const opOptions = computed(() => [
  { value: 'BITMAP', label: tr('BITMAP (位图更新推送)', 'BITMAP (Bitmap Update Push)') },
])

const errorCodeOptions = computed(() => [
  { value: '0x0001', label: '0x0001 ERRINFO_RPC_INITIATED_DISCONNECT' },
  { value: '0x0003', label: '0x0003 ERRINFO_IDLE_TIMEOUT' },
  { value: '0x0007', label: '0x0007 ERRINFO_SERVER_DENIED_CONNECTION' },
])

const extraStats = computed(() => [
  { label: tr('总接入', 'Total Conns'), value: stats.totalConns ?? 0 },
  { label: tr('成功激活', 'Active OK'), value: stats.activeOkCount ?? 0, tone: 'ok' },
  { label: tr('协商/认证失败', 'Neg / Auth Fail'), value: `${stats.negFailCount ?? 0} / ${stats.authFailCount ?? 0}`, tone: (stats.negFailCount + stats.authFailCount) > 0 ? 'err' : '' },
  { label: tr('帧 / 瓦片', 'Frames / Tiles'), value: `${stats.framesSent ?? 0} / ${stats.tilesSent ?? 0}`, tone: 'ok' },
  { label: tr('键盘 / 鼠标', 'Key / Mouse'), value: `${stats.keyEvents ?? 0} / ${stats.mouseEvents ?? 0}` },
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

function parseChannels() {
  return String(channelsText.value || '')
    .split(',')
    .map((s) => s.trim().slice(0, 7))
    .filter(Boolean)
}

function buildConfigPayload() {
  return {
    host: String(config.host || '0.0.0.0').trim(),
    port: Number(config.port) || 3389,
    transport: 'tcp',
    requireAuth: Boolean(config.requireAuth),
    username: String(config.username || ''),
    password: String(config.password || ''),
    desktopTitle: String(config.desktopTitle || 'ProtoSim RDP Desktop').trim(),
    width: Number(config.width) || 640,
    height: Number(config.height) || 360,
    bpp: 32,
    scenario: config.scenario || 'dashboard',
    targetFps: Number(config.targetFps) || 2,
    fastPathOutput: Boolean(config.fastPathOutput),
    staticChannels: parseChannels(),
    requireNla: Boolean(config.requireNla),
    idleTimeoutSec: Number(config.idleTimeoutSec) || 0,
    faultNegFailureCode: Number(config.faultNegFailureCode) || 0,
    faultBadServerSelectedProto: Boolean(config.faultBadServerSelectedProto),
    faultOmitScNetPadding: Boolean(config.faultOmitScNetPadding),
    faultSkipSecHeader: Boolean(config.faultSkipSecHeader),
    faultBadLicenseCode: Number(config.faultBadLicenseCode) || 0,
    faultDisableFastPath: Boolean(config.faultDisableFastPath),
    faultDropTilePct: Number(config.faultDropTilePct) || 0,
    faultCorruptTpktLen: Boolean(config.faultCorruptTpktLen),
    faultIdleTimeoutDisconnect: Boolean(config.faultIdleTimeoutDisconnect),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (p.cert) Object.assign(certInfo, p.cert)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.sessions)) sessions.value = p.sessions
  if (Array.isArray(p.inputFeed)) inputFeed.value = p.inputFeed
  if (p.listenAddr !== undefined) listenAddr.value = p.listenAddr
  if (p.fbWidth) fbWidth.value = p.fbWidth
  if (p.fbHeight) fbHeight.value = p.fbHeight
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, staticChannels, ...rest } = p.config
    Object.assign(config, rest)
    if (Array.isArray(staticChannels)) {
      config.staticChannels = [...staticChannels]
      channelsText.value = staticChannels.join(', ')
    }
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
    ElMessage.success(tr('治理与异常注入配置已保存并实时生效', 'Governance & fault injection config saved'))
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
    ElMessage.success(tr('已发送断开通知并踢出客户端', 'Disconnect sent & client kicked'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function disconnectAll() {
  try {
    applyData(await invoke('disconnect_all'), false)
    ElMessage.success(tr('已断开全部会话', 'Disconnected all sessions'))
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
    ElMessage.success(tr(`分辨率已切换为 ${w}×${h}`, `Resolution switched to ${w}×${h}`))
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

async function regenCert() {
  try {
    applyData(await invoke('regen_cert'), false)
    ElMessage.success(tr('已重新生成自签 ECDSA P-256 TLS 证书', 'Regenerated self-signed ECDSA P-256 TLS certificate'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function importCert() {
  try {
    applyData(await invoke('import_cert', { certPem: importCertPem.value, keyPem: importKeyPem.value }), false)
    showImportCert.value = false
    importCertPem.value = ''
    importKeyPem.value = ''
    ElMessage.success(tr('已导入自定义 PEM 证书', 'Imported custom PEM certificate'))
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
    const c = await pickOpenFile(tr('选择 RDP 配置文件', 'Select RDP Config File'), '*.json')
    if (c) applyData(await invoke('load_config_file', { path: c }), true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function saveAsCfg() {
  try {
    const c = await pickSaveFile('rdp-server.json', '*.json')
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
  unsubs.push(onEvent('rdp:data', (p) => applyData(p, false)))
  frameTimer = setInterval(pollFrame, 300)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (frameTimer) clearInterval(frameTimer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('画面与会话', 'Preview & Sessions')" name="preview">
      <div class="section-card" style="padding: 8px 12px; margin-bottom: 8px; background: #eff6ff; border-color: #bfdbfe; font-size: 12px; color: #1e40af">
        {{ tr('协议模式：MS-RDPBCGR TLS (PROTOCOL_SSL=0x01) + Uncompressed 32bpp BGRX 64×32 bottom-up Fast-Path。不支持 CredSSP/NLA、RC4/3DES 或 RDPGFX/RemoteFX；实连 xfreerdp 请使用 /sec:tls /cert:ignore -gfx -rfx。', 'Mode: MS-RDPBCGR TLS (PROTOCOL_SSL=0x01) + Uncompressed 32bpp BGRX 64×32 bottom-up Fast-Path. CredSSP/NLA, RC4/3DES, and RDPGFX/RemoteFX are not implemented; connect xfreerdp with /sec:tls /cert:ignore -gfx -rfx.') }}
      </div>

      <div style="display: flex; gap: 10px; flex-wrap: wrap; align-items: flex-start; margin-bottom: 8px">
        <div class="section-card" style="margin-bottom: 0; padding: 10px; flex: 0 0 auto">
          <div class="section-title" style="margin-bottom: 6px">
            <span>{{ tr(`模拟测试桌面 (${fbWidth}×${fbHeight})`, `Simulated Desktop (${fbWidth}×${fbHeight})`) }}</span>
            <el-button size="small" :icon="Picture" @click="forceFull">{{ tr('全屏重传', 'Force Full') }}</el-button>
          </div>
          <canvas
            ref="canvasRef"
            :width="fbWidth"
            :height="fbHeight"
            style="width: 420px; max-width: 100%; height: auto; display: block; border: 1px solid var(--border-strong); border-radius: 4px; background: #0f172a"
          />
          <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-top: 8px; align-items: center">
            <el-select :model-value="config.scenario" size="small" style="width: 150px" @change="switchScene">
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
              <span>{{ tr('最近键鼠输入事件流（最多 100 条）', 'Recent Input Event Stream (max 100)') }}</span>
              <span class="muted mono" style="font-size: 11px">K={{ stats.keyEvents }} · M={{ stats.mouseEvents }}</span>
            </div>
            <el-table :data="inputFeed.slice().reverse()" border stripe size="small" max-height="220" :empty-text="tr('暂无输入事件', 'No input events yet')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="78" class-name="mono" />
              <el-table-column prop="path" :label="tr('路径', 'Path')" width="84" class-name="mono" />
              <el-table-column prop="kind" :label="tr('类型', 'Kind')" width="78" class-name="mono" />
              <el-table-column prop="detail" :label="tr('详情', 'Detail')" min-width="140" class-name="mono" />
            </el-table>
          </div>
        </div>
      </div>

      <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 150px; display: flex; flex-direction: column">
        <div class="section-title">
          <span>{{ tr(`活跃 RDP 会话（${sessions.length}）`, `Active RDP Sessions (${sessions.length})`) }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
            <el-button size="small" type="danger" plain :disabled="!sessions.length" @click="disconnectAll">{{ tr('全部踢出', 'Disconnect All') }}</el-button>
          </div>
        </div>
        <div class="table-scroll" style="flex: 1">
          <el-table :data="sessions" height="100%" border stripe size="small" :empty-text="tr('暂无活跃 RDP 客户端', 'No active RDP clients')">
            <el-table-column prop="remoteAddr" :label="tr('远端地址', 'Remote Addr')" min-width="130" class-name="mono" />
            <el-table-column prop="stage" :label="tr('阶段', 'Stage')" min-width="126" class-name="mono" />
            <el-table-column prop="securityProtocol" :label="tr('安全层', 'Security')" width="110" class-name="mono" />
            <el-table-column prop="clientName" :label="tr('客户端名', 'Client Name')" width="100" class-name="mono" />
            <el-table-column prop="userName" :label="tr('用户', 'User')" width="82" class-name="mono" />
            <el-table-column prop="resolution" :label="tr('分辨率', 'Res')" width="84" class-name="mono" />
            <el-table-column :label="tr('已加通道', 'Channels')" min-width="110" class-name="mono">
              <template #default="{ row }">{{ (row.joinedChannels || []).join(', ') }}</template>
            </el-table-column>
            <el-table-column :label="tr('帧 / 片', 'Frm / Tile')" width="88" align="right" class-name="mono">
              <template #default="{ row }">{{ row.framesSent }} / {{ row.tilesSent }}</template>
            </el-table-column>
            <el-table-column :label="tr('键 / 鼠', 'Key / Mouse')" width="88" align="right" class-name="mono">
              <template #default="{ row }">{{ row.keyEvents }} / {{ row.mouseEvents }}</template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="70" align="center">
              <template #default="{ row }"><el-button link type="danger" @click="disconnectConn(row.id)">{{ tr('踢出', 'Kick') }}</el-button></template>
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
        :identity-label="tr('阶段 / 用户', 'Stage / User')"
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
              <span>{{ tr('RDP 专项异常注入开关', 'RDP-Specific Fault Injection') }}</span>
              <el-button size="small" type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
            </div>
            <el-form inline label-width="195px">
              <el-form-item :label="tr('Stage 1 注入 NEG_FAILURE', 'Stage 1 NEG_FAILURE')">
                <el-select v-model="config.faultNegFailureCode" style="width: 265px">
                  <el-option v-for="o in negFailureOptions" :key="o.value" :value="o.value" :label="o.label" />
                </el-select>
              </el-form-item>
              <el-form-item :label="tr('模拟要求 NLA (HYBRID)', 'Require NLA (HYBRID)')"><el-switch v-model="config.requireNla" /></el-form-item>
              <el-form-item :label="tr('绕过 CS_CORE 协议校验', 'Bypass CS_CORE[212]')"><el-switch v-model="config.faultBadServerSelectedProto" /></el-form-item>
              <el-form-item :label="tr('省略 SC_NET 奇数补零', 'Omit SC_NET Odd Pad')"><el-switch v-model="config.faultOmitScNetPadding" /></el-form-item>
              <el-form-item :label="tr('License 漏发 SEC 头', 'Omit License SEC Hdr')"><el-switch v-model="config.faultSkipSecHeader" /></el-form-item>
              <el-form-item :label="tr('自定义 License 错误码', 'Bad License Code')"><el-input-number v-model="config.faultBadLicenseCode" :min="0" :max="65535" style="width: 120px" /></el-form-item>
              <el-form-item :label="tr('禁用 Fast-Path (强制慢路径)', 'Force Slow-Path Output')"><el-switch v-model="config.faultDisableFastPath" /></el-form-item>
              <el-form-item :label="tr('随机丢弃瓦片 (%)', 'Drop Tile Prob (%)')"><el-input-number v-model="config.faultDropTilePct" :min="0" :max="100" style="width: 100px" /></el-form-item>
              <el-form-item :label="tr('发送畸形 TPKT 长度', 'Malformed TPKT Len')"><el-switch v-model="config.faultCorruptTpktLen" /></el-form-item>
              <el-form-item :label="tr('激活后发空闲超时断开', 'Idle Timeout After Active')"><el-switch v-model="config.faultIdleTimeoutDisconnect" /></el-form-item>
            </el-form>
          </div>
        </template>
      </ServerFaultSimPane>
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('配置文件', 'Config File') }}</span>
          <span class="muted" style="font-weight: 400">{{ tr('默认位于 protocolSim/rdp-server.json', 'Defaults to protocolSim/rdp-server.json') }}</span>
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
        <div class="section-title">{{ tr('监听、认证与桌面参数', 'Listen, Auth & Desktop Parameters') }}</div>
        <el-form inline label-width="142px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 110px">
              <el-option value="tcp" label="TCP/TLS" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item :label="tr('桌面标题', 'Desktop Title')"><el-input v-model="config.desktopTitle" style="width: 210px" /></el-form-item>
          <el-form-item :label="tr('启用账号密码校验', 'Require Auth')"><el-switch v-model="config.requireAuth" /></el-form-item>
          <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="config.username" class="mono" style="width: 130px" /></el-form-item>
          <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" show-password class="mono" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('默认分辨率', 'Resolution')">
            <el-select v-model="selectedRes" style="width: 120px">
              <el-option v-for="rp in resolutionPresets" :key="rp.label" :value="`${rp.w}x${rp.h}`" :label="rp.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('测试场景', 'Scene')">
            <el-select v-model="config.scenario" style="width: 155px">
              <el-option v-for="s in sceneOptions" :key="s.value" :value="s.value" :label="s.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('刷新率 (FPS)', 'Target FPS')"><el-input-number v-model="config.targetFps" :min="1" :max="10" style="width: 96px" /></el-form-item>
          <el-form-item :label="tr('Fast-Path 输出', 'Fast-Path Out')"><el-switch v-model="config.fastPathOutput" /></el-form-item>
          <el-form-item :label="tr('空闲超时(s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="0" :max="3600" style="width: 105px" /><span class="muted" style="margin-left: 4px; font-size: 11px">{{ tr('0=不限', '0=off') }}</span></el-form-item>
          <el-form-item :label="tr('静态虚拟通道', 'Static Channels')"><el-input v-model="channelsText" class="mono" style="width: 240px" placeholder="cliprdr, rdpdr" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>

      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('TLS 证书管理 (rdp-certs/)', 'TLS Certificate (rdp-certs/)') }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Key" @click="regenCert">{{ tr('重新生成证书', 'Regenerate Cert') }}</el-button>
            <el-button size="small" :icon="Upload" @click="showImportCert = true">{{ tr('导入 PEM', 'Import PEM') }}</el-button>
          </div>
        </div>
        <div class="mono" style="font-size: 12px; display: grid; grid-template-columns: 140px 1fr; gap: 4px 10px">
          <span class="muted">{{ tr('状态:', 'Status:') }}</span>
          <span><el-tag :type="certInfo.valid ? 'success' : 'info'" size="small">{{ certInfo.valid ? tr('有效', 'Valid') : tr('启动时自动生成', 'Auto-generated on Start') }}</el-tag></span>
          <span class="muted">{{ tr('主题:', 'Subject:') }}</span><span>{{ certInfo.subject || '—' }}</span>
          <span class="muted">SHA-256:</span><span style="word-break: break-all">{{ certInfo.fingerprintSha256 || '—' }}</span>
          <span class="muted">{{ tr('有效期:', 'Validity:') }}</span><span>{{ certInfo.notBefore ? `${certInfo.notBefore} ~ ${certInfo.notAfter}` : '—' }}</span>
          <span class="muted">{{ tr('证书文件:', 'Cert Path:') }}</span><span style="word-break: break-all">{{ certInfo.certPath || '—' }}</span>
        </div>
      </div>

      <el-dialog v-model="showImportCert" :title="tr('导入自定义 PEM 证书与私钥', 'Import Custom PEM Cert & Key')" width="560px">
        <el-form label-position="top">
          <el-form-item label="Certificate PEM"><el-input v-model="importCertPem" type="textarea" :rows="5" class="mono" /></el-form-item>
          <el-form-item label="Private Key PEM"><el-input v-model="importKeyPem" type="textarea" :rows="5" class="mono" /></el-form-item>
        </el-form>
        <template #footer>
          <el-button @click="showImportCert = false">{{ tr('取消', 'Cancel') }}</el-button>
          <el-button type="primary" @click="importCert">{{ tr('导入', 'Import') }}</el-button>
        </template>
      </el-dialog>
    </el-tab-pane>
  </el-tabs>
</template>
