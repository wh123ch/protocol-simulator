<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, CopyDocument, Edit } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('sas')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const sas = ref([])

const algoOptions = reactive({
  encr: [
    'aes256-gcm16', 'aes192-gcm16', 'aes128-gcm16',
    'aes256-gcm12', 'aes192-gcm12', 'aes128-gcm12',
    'aes256-gcm8', 'aes192-gcm8', 'aes128-gcm8',
    'aes256-ccm16', 'aes192-ccm16', 'aes128-ccm16',
    'aes256-ccm12', 'aes128-ccm12', 'aes256-ccm8', 'aes128-ccm8',
    'chacha20poly1305',
    'aes256-gmac', 'aes192-gmac', 'aes128-gmac',
    'aes256-cbc', 'aes192-cbc', 'aes128-cbc',
    'aes256-ctr', 'aes192-ctr', 'aes128-ctr',
    '3des-cbc', 'des-cbc', 'blowfish-cbc', 'cast128-cbc', 'null',
  ],
  prf: [
    'prf-sha2-256', 'prf-sha2-384', 'prf-sha2-512',
    'prf-sha1', 'prf-md5', 'prf-aes128-xcbc', 'prf-aes128-cmac',
  ],
  integ: [
    'hmac-sha2-256-128', 'hmac-sha2-384-192', 'hmac-sha2-512-256',
    'hmac-sha1-96', 'hmac-sha1-160', 'hmac-md5-96', 'hmac-md5-128',
    'aes-xcbc-96', 'aes-cmac-96',
    'aes128-gmac', 'aes192-gmac', 'aes256-gmac', 'none',
  ],
  ke: [
    'curve25519', 'ecp256', 'ecp384', 'ecp521', 'ecp224',
    'modp2048', 'modp3072', 'modp4096', 'modp6144', 'modp8192',
    'modp1536', 'modp1024', 'modp768',
    'modp1024s160', 'modp2048s224', 'modp2048s256',
    'mlkem768', 'mlkem1024',
  ],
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
})

function defaultGovernance() {
  return {
    maxConnections: 64,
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
  port: 500,
  nattPort: 4500,
  transport: 'udp',
  enableCookie: false,
  halfOpenLimit: 16,
  enablePuzzle: false,
  puzzleDifficulty: 10,
  profiles: [],
  governance: defaultGovernance(),
})

const opOptions = [
  { value: 'IKE_SA_INIT', label: 'IKE_SA_INIT (34)' },
  { value: 'IKE_INTERMEDIATE', label: 'IKE_INTERMEDIATE (43)' },
  { value: 'IKE_AUTH', label: 'IKE_AUTH (35)' },
  { value: 'CREATE_CHILD_SA', label: 'CREATE_CHILD_SA (36)' },
  { value: 'INFORMATIONAL', label: 'INFORMATIONAL (37)' },
  { value: 'MainMode', label: 'IKEv1 主模式 (2)' },
  { value: 'QuickMode', label: 'IKEv1 快速模式 (32)' },
]

const errorCodeOptions = [
  { value: '14', label: 'NO_PROPOSAL_CHOSEN (14)' },
  { value: '17', label: 'INVALID_KE_PAYLOAD (17)' },
  { value: '24', label: 'AUTHENTICATION_FAILED (24)' },
  { value: '36', label: 'TS_UNACCEPTABLE (36)' },
  { value: '7', label: 'INVALID_SYNTAX (7)' },
]

const extraStats = computed(() => {
  const est = sas.value.filter((s) => s.state === 'ESTABLISHED').length
  const children = sas.value.reduce((acc, s) => acc + (Array.isArray(s.children) ? s.children.length : 0), 0)
  return [
    { label: 'IKE SA (已建立)', value: `${est} / ${sas.value.length}`, tone: 'ok' },
    { label: 'Child SA 数量', value: children, tone: 'ok' },
    { label: '策略配置数', value: config.profiles.length },
  ]
})

// --- Profile CRUD Dialog ---
const editVisible = ref(false)
const editIndex = ref(-1)
const draft = reactive(newEmptyProfile())

function newEmptyProfile() {
  return {
    id: `peer-${Date.now().toString(36)}`,
    name: '新对端策略',
    enabled: true,
    ikeVersion: 'ikev2',
    remoteHost: '',
    remotePort: 500,
    nattPort: 4500,
    transport: 'udp',
    forceEncap: false,
    localId: 'server@protosim.local',
    remoteId: '',
    psk: 'ProtoSim-IPsec-PSK-2026!',
    mode: 'tunnel',
    localTs: '10.10.2.0/24',
    remoteTs: '10.10.1.0/24',
    encrAlgs: ['aes256-gcm16', 'aes128-gcm16', 'aes256-cbc'],
    prfAlgs: ['prf-sha2-256', 'prf-sha2-384', 'prf-sha1'],
    integAlgs: ['hmac-sha2-256-128', 'hmac-sha1-96'],
    keGroups: ['curve25519', 'ecp256', 'modp2048'],
    addke1: '',
    pfsGroup: 'ecp256',
    esn: true,
    ikeLifetimeSec: 3600,
    childLifetimeSec: 1200,
    childLifetimeKb: 0,
    dpdIntervalSec: 30,
    enableFrag: true,
    fragSize: 576,
    enableMobike: true,
    enablePpk: false,
    ppkId: 'ppk-default-1',
    ppk: '',
    ppkRequired: false,
    autoReconnect: true,
    reconnectIntervalMs: 3000,
    autoStart: false,
    strongSwanRekey: false,
    requirePuzzle: false,
    puzzleDifficulty: 10,
  }
}

function cloneProfileObj(p) {
  return {
    ...p,
    encrAlgs: Array.isArray(p.encrAlgs) ? [...p.encrAlgs] : [],
    prfAlgs: Array.isArray(p.prfAlgs) ? [...p.prfAlgs] : [],
    integAlgs: Array.isArray(p.integAlgs) ? [...p.integAlgs] : [],
    keGroups: Array.isArray(p.keGroups) ? [...p.keGroups] : [],
  }
}

function openAddProfile() {
  editIndex.value = -1
  Object.assign(draft, newEmptyProfile())
  editVisible.value = true
}

function openEditProfile(idx) {
  editIndex.value = idx
  Object.assign(draft, cloneProfileObj(config.profiles[idx]))
  editVisible.value = true
}

function duplicateProfile(idx) {
  const cp = cloneProfileObj(config.profiles[idx])
  cp.id = `${cp.id}-copy-${Date.now().toString(36).slice(-3)}`
  cp.name = `${cp.name} (副本)`
  config.profiles.push(cp)
  saveCfg()
}

function commitProfile() {
  if (!draft.id.trim()) {
    ElMessage.warning('策略 ID 不能为空')
    return
  }
  const item = cloneProfileObj(draft)
  item.id = item.id.trim()
  item.name = (item.name || item.id).trim()
  if (editIndex.value >= 0) {
    config.profiles.splice(editIndex.value, 1, item)
  } else {
    config.profiles.push(item)
  }
  editVisible.value = false
  saveCfg()
}

function removeProfile(idx) {
  config.profiles.splice(idx, 1)
  saveCfg()
}

function onTransportChange(val) {
  if (val === 'tcp' && Number(config.port) === 500) {
    config.port = 4500
  } else if (val === 'udp' && Number(config.port) === 4500) {
    config.port = 500
  }
}

function syncGovFromServer(gov) {
  const g = gov || {}
  const wl = Array.isArray(g.ipWhitelist) ? g.ipWhitelist : ['127.0.0.1', '::1']
  Object.assign(config.governance, {
    maxConnections: Number(g.maxConnections) || 64,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: [...wl],
    ipWhitelistText: wl.join('\n'),
    responseDelayMs: Number(g.responseDelayMs) || 0,
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildGovernancePayload() {
  const g = config.governance
  const wl = String(g.ipWhitelistText ?? '').split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)
  return {
    maxConnections: Number(g.maxConnections) || 64,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: wl,
    responseDelayMs: Math.max(0, Number(g.responseDelayMs) || 0),
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || (config.transport === 'tcp' ? 4500 : 500),
    nattPort: Number(config.nattPort) >= 0 ? Number(config.nattPort) : 4500,
    halfOpenLimit: Number(config.halfOpenLimit) || 16,
    puzzleDifficulty: Number(config.puzzleDifficulty) || 10,
    profiles: (config.profiles || []).map(cloneProfileObj),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyDataPayload(p) {
  if (p?.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p?.conns)) conns.value = p.conns
  if (Array.isArray(p?.sas)) sas.value = p.sas
  if (p?.listenAddr) listenAddr.value = p.listenAddr
  if (p?.algorithms) {
    if (Array.isArray(p.algorithms.encr)) algoOptions.encr = p.algorithms.encr
    if (Array.isArray(p.algorithms.prf)) algoOptions.prf = p.algorithms.prf
    if (Array.isArray(p.algorithms.integ)) algoOptions.integ = p.algorithms.integ
    if (Array.isArray(p.algorithms.ke)) algoOptions.ke = p.algorithms.ke
  }
}

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) {
      const { governance, profiles, ...rest } = s.config
      Object.assign(config, rest)
      config.profiles = Array.isArray(profiles) ? profiles.map(cloneProfileObj) : []
      syncGovFromServer(governance)
    }
    configPath.value = s?.configPath || ''
    defaultConfigPath.value = s?.defaultConfigPath || ''
    applyDataPayload(s)
  } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}

async function saveCfg() {
  try {
    const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (r?.configPath) configPath.value = r.configPath
    applyDataPayload(r)
    ElMessage.success('配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGovFromServer(s.config.governance)
    applyDataPayload(s)
    ElMessage.success('异常注入配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyDataPayload(await invoke('reset_stats')); ElMessage.success('统计已清零') } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyDataPayload(await invoke('disconnect_conn', { id })); ElMessage.success(`已断开 ${id}`) } catch (e) { ElMessage.error(formatError(e)) } }
async function deleteSA(id) { try { applyDataPayload(await invoke('delete_sa', { id })); ElMessage.success(`已删除 SA ${id}`) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile('选择 IPsec 配置文件', '*.json'); if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) } } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('ipsec-server.json', '*.json'); if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success('已另存为配置文件') } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success('已恢复默认配置') } catch (e) { ElMessage.error(formatError(e)) } }

function stateTagType(st) {
  return { ESTABLISHED: 'success', INIT: 'warning', AUTHING: 'warning', DELETED: 'info' }[st] || 'warning'
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('ipsec:data', (p) => applyDataPayload(p)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="SA 与隧道" name="sas">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">IKE SA</div><div class="stat-val ok">{{ sas.length }}</div></div>
        <div class="stat-card"><div class="stat-label">Child SA (ESP/AH)</div><div class="stat-val ok">{{ sas.reduce((a, s) => a + (s.children?.length || 0), 0) }}</div></div>
        <div class="stat-card"><div class="stat-label">已配置对端策略</div><div class="stat-val">{{ config.profiles.length }}</div></div>
        <div class="stat-card"><div class="stat-label">收 / 发报文</div><div class="stat-val">{{ stats.totalRx }} / {{ stats.totalTx }}</div></div>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>活跃安全联盟（IKE SA 展开查看 Child SA / ESP 隧道）</span>
          <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
        </div>
        <el-table :data="sas" border stripe size="small" max-height="360" empty-text="暂无活跃 IKE SA">
          <el-table-column type="expand">
            <template #default="{ row }">
              <div style="padding: 6px 14px">
                <el-table :data="row.children || []" border size="small" empty-text="暂无 Child SA">
                  <el-table-column prop="proto" label="协议" width="60" align="center" />
                  <el-table-column prop="mode" label="模式" width="84" align="center" />
                  <el-table-column prop="inSpi" label="In SPI" width="108" class-name="mono" />
                  <el-table-column prop="outSpi" label="Out SPI" width="108" class-name="mono" />
                  <el-table-column prop="cipher" label="加密算法" min-width="128" class-name="mono" />
                  <el-table-column prop="integ" label="完整性" min-width="128" class-name="mono" />
                  <el-table-column label="ESN" width="54" align="center"><template #default="{ row: c }">{{ c.esn ? '是' : '否' }}</template></el-table-column>
                  <el-table-column prop="localTs" label="本地 TS" min-width="135" class-name="mono" />
                  <el-table-column prop="remoteTs" label="对端 TS" min-width="135" class-name="mono" />
                  <el-table-column prop="expiresAt" label="过期" width="78" class-name="mono" />
                </el-table>
              </div>
            </template>
          </el-table-column>
          <el-table-column prop="ikeVersion" label="版本" width="70" align="center">
            <template #default="{ row }"><el-tag size="small" :type="row.ikeVersion === 'ikev2' ? 'primary' : 'warning'">{{ row.ikeVersion === 'ikev2' ? 'IKEv2' : 'IKEv1' }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="profileName" label="命中策略" min-width="140" show-overflow-tooltip />
          <el-table-column prop="peerAddr" label="对端地址" width="150" class-name="mono" />
          <el-table-column prop="state" label="状态" width="108" align="center">
            <template #default="{ row }"><el-tag :type="stateTagType(row.state)" size="small">{{ row.state }}</el-tag></template>
          </el-table-column>
          <el-table-column label="SPIi / SPIr" min-width="190" class-name="mono">
            <template #default="{ row }"><div style="line-height: 1.3">{{ row.spii }}<br />{{ row.spir }}</div></template>
          </el-table-column>
          <el-table-column label="协商套 (ENCR / PRF / INTEG / KE)" min-width="220" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-all">{{ row.encr }} / {{ row.prf }} / {{ row.integ }} / {{ row.keGroup }}<span v-if="row.addke1"> + {{ row.addke1 }}</span></div>
            </template>
          </el-table-column>
          <el-table-column label="特性" width="170">
            <template #default="{ row }">
              <div style="display: flex; gap: 3px; flex-wrap: wrap">
                <el-tag v-if="row.using4500" size="small" type="info">4500</el-tag>
                <el-tag v-if="row.natDetected" size="small" type="warning">NAT</el-tag>
                <el-tag v-if="row.fragEnabled" size="small">SKF</el-tag>
                <el-tag v-if="row.mobikeEnabled" size="small" type="success">MOBIKE</el-tag>
                <el-tag v-if="row.ppkActive" size="small" type="danger">PPK</el-tag>
              </div>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="68" align="center">
            <template #default="{ row }">
              <el-button link type="danger" size="small" @click="deleteSA(row.id)">删除</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="对端与策略 (多配置)" name="profiles">
      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>多 IPsec 对端策略（PAD / SPD，按 Remote ID / 对端 IP 匹配，支持 PSK 与可选 PPK，无证书）</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Plus" @click="openAddProfile">新增对端策略</el-button>
            <el-button size="small" :icon="DocumentChecked" @click="saveCfg">保存并应用</el-button>
          </div>
        </div>
        <div class="muted" style="font-size: 11px; margin-bottom: 8px">
          说明：<strong>主模式 (Main Mode) / 快速模式 (Quick Mode)</strong> 仅存在于 <strong>IKEv1</strong>；<strong>IKEv2</strong> 不存在主模式与快速模式，采用 <code>IKE_SA_INIT</code> → <code>IKE_AUTH</code> → <code>CREATE_CHILD_SA</code> / <code>INFORMATIONAL</code>。
        </div>
        <el-table :data="config.profiles" border stripe size="small" max-height="360" empty-text="请新增至少一条对端策略">
          <el-table-column label="启用" width="54" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" size="small" @change="saveCfg" /></template>
          </el-table-column>
          <el-table-column prop="name" label="策略名称" min-width="150" show-overflow-tooltip />
          <el-table-column prop="ikeVersion" label="版本" width="70" align="center">
            <template #default="{ row }"><el-tag size="small" :type="row.ikeVersion === 'ikev2' ? 'primary' : 'warning'">{{ row.ikeVersion === 'ikev2' ? 'IKEv2' : 'IKEv1' }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="mode" label="模式" width="82" align="center" />
          <el-table-column label="对端过滤 / ID" min-width="170" class-name="mono">
            <template #default="{ row }"><div style="line-height: 1.3">{{ row.remoteHost || '任意 IP' }}<br />{{ row.remoteId || '任意 ID' }}</div></template>
          </el-table-column>
          <el-table-column label="保护网段 (Local ↔ Remote)" min-width="190" class-name="mono">
            <template #default="{ row }">{{ row.localTs }} ↔ {{ row.remoteTs }}</template>
          </el-table-column>
          <el-table-column label="首选加密 / KE" min-width="175" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-all">{{ (row.encrAlgs || [])[0] || '-' }} / {{ (row.keGroups || [])[0] || '-' }}<span v-if="row.addke1"> + {{ row.addke1 }}</span></div>
            </template>
          </el-table-column>
          <el-table-column label="扩展" width="128">
            <template #default="{ row }">
              <div style="display: flex; gap: 3px; flex-wrap: wrap">
                <el-tag v-if="row.enablePpk" size="small" type="danger">PPK</el-tag>
                <el-tag v-if="row.enableFrag" size="small">SKF</el-tag>
                <el-tag v-if="row.enableMobike && row.ikeVersion === 'ikev2'" size="small" type="success">MOB</el-tag>
                <el-tag v-if="row.requirePuzzle" size="small" type="warning">PZL</el-tag>
              </div>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="150" align="center">
            <template #default="{ $index }">
              <el-button link type="primary" size="small" :icon="Edit" @click="openEditProfile($index)">编辑</el-button>
              <el-button link size="small" :icon="CopyDocument" @click="duplicateProfile($index)">克隆</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="removeProfile($index)">删</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="dual"
        :transport="config.transport"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        identity-label="对端标识 / SPI"
        :extra-stats="extraStats"
        :governance="config.governance"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="dual"
        :transport="config.transport"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        target-placeholder="对端 IP/ID 或空=全部"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (ipsec-server.json)</span></div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">保存</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">重新加载</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">打开</el-button>
          <el-button :icon="Download" @click="saveAsCfg">另存为</el-button>
          <el-button @click="resetCfg">恢复默认</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">默认路径：{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">监听与防 DoS 参数（RFC 3947/3948 / RFC 8019 / RFC 9329）</div>
        <el-form inline label-width="112px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 110px" @change="onTransportChange">
              <el-option value="udp" label="UDP" />
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="config.transport === 'tcp' ? 'IKETCP 端口' : 'IKE 端口'">
            <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 108px" />
          </el-form-item>
          <el-form-item v-if="config.transport === 'udp'" label="NAT-T 端口">
            <el-input-number v-model="config.nattPort" :min="0" :max="65535" :disabled="running" style="width: 108px" />
          </el-form-item>
          <el-form-item label="启用 COOKIE">
            <el-switch v-model="config.enableCookie" active-text="RFC 8019" />
          </el-form-item>
          <el-form-item label="半开阈值">
            <el-input-number v-model="config.halfOpenLimit" :min="1" :max="1024" style="width: 96px" />
          </el-form-item>
          <el-form-item label="启用 PUZZLE">
            <el-switch v-model="config.enablePuzzle" active-text="RFC 8019" />
          </el-form-item>
          <el-form-item label="Puzzle 难度(bit)">
            <el-input-number v-model="config.puzzleDifficulty" :min="8" :max="22" style="width: 96px" />
          </el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          UDP 监听 <code>500</code>（IKE）与 <code>4500</code>（RFC 3948 NAT-T，含 Keepalive <code>0xFF</code> 与 Non-ESP Marker 分流）；TCP 模式监听 <code>4500</code>（RFC 9329 <code>IKETCP</code> 流帧）。本模拟器仅使用 PSK / 可选 RFC 8784 PPK，不支持 X.509 证书与 EAP；RFC 4302 AH 已内置完整编解码与单测（不在 UDP 4500 封装）。
        </div>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="editVisible" :title="editIndex >= 0 ? '编辑 IPsec 对端策略' : '新增 IPsec 对端策略'" width="760px" destroy-on-close>
    <el-form :model="draft" label-width="118px" size="small">
      <el-row :gutter="12">
        <el-col :span="12"><el-form-item label="策略 ID"><el-input v-model="draft.id" class="mono" /></el-form-item></el-col>
        <el-col :span="12"><el-form-item label="策略名称"><el-input v-model="draft.name" /></el-form-item></el-col>
        <el-col :span="12">
          <el-form-item label="IKE 版本">
            <el-select v-model="draft.ikeVersion" style="width: 100%">
              <el-option value="ikev2" label="IKEv2 (RFC 7296，无主/快速模式)" />
              <el-option value="ikev1" label="IKEv1 (主模式 + 快速模式)" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item label="IPsec 模式">
            <el-select v-model="draft.mode" style="width: 100%">
              <el-option value="tunnel" label="隧道模式 (Tunnel)" />
              <el-option value="transport" label="传输模式 (Transport)" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="12"><el-form-item label="对端 IP 过滤"><el-input v-model="draft.remoteHost" class="mono" placeholder="留空表示允许任意 IP" /></el-form-item></el-col>
        <el-col :span="12"><el-form-item label="预共享密钥 PSK"><el-input v-model="draft.psk" class="mono" show-password /></el-form-item></el-col>
        <el-col :span="12"><el-form-item label="本地 ID (IDr)"><el-input v-model="draft.localId" class="mono" /></el-form-item></el-col>
        <el-col :span="12"><el-form-item label="对端 ID (IDi)"><el-input v-model="draft.remoteId" class="mono" placeholder="留空匹配任意 ID" /></el-form-item></el-col>
        <el-col :span="12"><el-form-item label="本地网段 TS"><el-input v-model="draft.localTs" class="mono" placeholder="10.10.2.0/24" /></el-form-item></el-col>
        <el-col :span="12"><el-form-item label="对端网段 TS"><el-input v-model="draft.remoteTs" class="mono" placeholder="10.10.1.0/24" /></el-form-item></el-col>
        <el-col :span="24">
          <el-form-item label="加密算法列表">
            <el-select v-model="draft.encrAlgs" multiple filterable style="width: 100%">
              <el-option v-for="a in algoOptions.encr" :key="a" :value="a" :label="a" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item label="PRF / Hash 列表">
            <el-select v-model="draft.prfAlgs" multiple filterable style="width: 100%">
              <el-option v-for="a in algoOptions.prf" :key="a" :value="a" :label="a" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item label="完整性 INTEG 列表">
            <el-select v-model="draft.integAlgs" multiple filterable style="width: 100%">
              <el-option v-for="a in algoOptions.integ" :key="a" :value="a" :label="a" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item label="KE / DH 组列表">
            <el-select v-model="draft.keGroups" multiple filterable style="width: 100%">
              <el-option v-for="a in algoOptions.ke" :key="a" :value="a" :label="a" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="6">
          <el-form-item label="PFS 组">
            <el-select v-model="draft.pfsGroup" clearable filterable placeholder="无" style="width: 100%">
              <el-option v-for="a in algoOptions.ke" :key="a" :value="a" :label="a" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="6">
          <el-form-item label="ADDKE1 (PQC)">
            <el-select v-model="draft.addke1" clearable placeholder="无" style="width: 100%">
              <el-option value="mlkem768" label="mlkem768" />
              <el-option value="mlkem1024" label="mlkem1024" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="8"><el-form-item label="IKE 生存期(s)"><el-input-number v-model="draft.ikeLifetimeSec" :min="30" style="width: 100%" /></el-form-item></el-col>
        <el-col :span="8"><el-form-item label="Child 生存期(s)"><el-input-number v-model="draft.childLifetimeSec" :min="15" style="width: 100%" /></el-form-item></el-col>
        <el-col :span="8"><el-form-item label="DPD 间隔(s)"><el-input-number v-model="draft.dpdIntervalSec" :min="0" style="width: 100%" /></el-form-item></el-col>
        <el-col :span="24">
          <el-form-item label="协议扩展">
            <el-checkbox v-model="draft.esn">ESN 64位序号</el-checkbox>
            <el-checkbox v-model="draft.enableFrag">RFC 7383 分片</el-checkbox>
            <el-input-number v-if="draft.enableFrag" v-model="draft.fragSize" :min="256" :max="1400" style="width: 96px; margin-right: 12px" />
            <el-checkbox v-if="draft.ikeVersion === 'ikev2'" v-model="draft.enableMobike">MOBIKE</el-checkbox>
            <el-checkbox v-if="draft.ikeVersion === 'ikev2'" v-model="draft.strongSwanRekey">strongSwan Rekey 兼容</el-checkbox>
            <el-checkbox v-model="draft.requirePuzzle">强制 Puzzle</el-checkbox>
          </el-form-item>
        </el-col>
        <template v-if="draft.ikeVersion === 'ikev2'">
          <el-col :span="8">
            <el-form-item label="RFC 8784 PPK">
              <el-switch v-model="draft.enablePpk" />
            </el-form-item>
          </el-col>
          <el-col :span="8" v-if="draft.enablePpk">
            <el-form-item label="PPK ID"><el-input v-model="draft.ppkId" class="mono" /></el-form-item>
          </el-col>
          <el-col :span="8" v-if="draft.enablePpk">
            <el-form-item label="PPK 密钥"><el-input v-model="draft.ppk" class="mono" show-password /></el-form-item>
          </el-col>
        </template>
      </el-row>
    </el-form>
    <template #footer>
      <el-button @click="editVisible = false">取消</el-button>
      <el-button type="primary" @click="commitProfile">确定并保存</el-button>
    </template>
  </el-dialog>
</template>
