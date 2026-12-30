<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete, CopyDocument, Edit } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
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

const opOptions = computed(() => [
  { value: 'IKE_SA_INIT', label: 'IKE_SA_INIT (34)' },
  { value: 'IKE_INTERMEDIATE', label: 'IKE_INTERMEDIATE (43)' },
  { value: 'IKE_AUTH', label: 'IKE_AUTH (35)' },
  { value: 'CREATE_CHILD_SA', label: 'CREATE_CHILD_SA (36)' },
  { value: 'INFORMATIONAL', label: 'INFORMATIONAL (37)' },
  { value: 'MainMode', label: tr('IKEv1 主模式 (2)', 'IKEv1 Main Mode (2)') },
  { value: 'QuickMode', label: tr('IKEv1 快速模式 (32)', 'IKEv1 Quick Mode (32)') },
])

const errorCodeOptions = computed(() => [
  { value: '14', label: 'NO_PROPOSAL_CHOSEN (14)' },
  { value: '17', label: 'INVALID_KE_PAYLOAD (17)' },
  { value: '24', label: 'AUTHENTICATION_FAILED (24)' },
  { value: '36', label: 'TS_UNACCEPTABLE (36)' },
  { value: '7', label: 'INVALID_SYNTAX (7)' },
])

const extraStats = computed(() => {
  const est = sas.value.filter((s) => s.state === 'ESTABLISHED').length
  const children = sas.value.reduce((acc, s) => acc + (Array.isArray(s.children) ? s.children.length : 0), 0)
  return [
    { label: tr('IKE SA (已建立)', 'IKE SA (Established)'), value: `${est} / ${sas.value.length}`, tone: 'ok' },
    { label: tr('Child SA 数量', 'Child SAs'), value: children, tone: 'ok' },
    { label: tr('策略配置数', 'Peer Profiles'), value: config.profiles.length },
  ]
})

// --- Profile CRUD Dialog ---
const editVisible = ref(false)
const editIndex = ref(-1)
const draft = reactive(newEmptyProfile())

function newEmptyProfile() {
  return {
    id: `peer-${Date.now().toString(36)}`,
    name: tr('新对端策略', 'New Peer Profile'),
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
  cp.name = `${cp.name} ${tr('(副本)', '(Copy)')}`
  config.profiles.push(cp)
  saveCfg()
}

function commitProfile() {
  if (!draft.id.trim()) {
    ElMessage.warning(tr('策略 ID 不能为空', 'Profile ID is required'))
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
    ElMessage.success(tr('配置已保存并实时生效', 'Config saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGovFromServer(s.config.governance)
    applyDataPayload(s)
    ElMessage.success(tr('异常注入配置已保存并实时生效', 'Fault injection config saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyDataPayload(await invoke('reset_stats')); ElMessage.success(tr('统计已清零', 'Statistics reset')) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) { try { applyDataPayload(await invoke('disconnect_conn', { id })); ElMessage.success(tr(`已断开 ${id}`, `Disconnected ${id}`)) } catch (e) { ElMessage.error(formatError(e)) } }
async function deleteSA(id) { try { applyDataPayload(await invoke('delete_sa', { id })); ElMessage.success(tr(`已删除 SA ${id}`, `Deleted SA ${id}`)) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 IPsec 配置文件', 'Select IPsec Config File'), '*.json'); if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) } } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('ipsec-server.json', '*.json'); if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success(tr('已另存为配置文件', 'Saved config as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success(tr('已恢复默认配置', 'Restored default config')) } catch (e) { ElMessage.error(formatError(e)) } }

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
    <el-tab-pane :label="tr('SA 与隧道', 'SAs & Tunnels')" name="sas">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">IKE SA</div><div class="stat-val ok">{{ sas.length }}</div></div>
        <div class="stat-card"><div class="stat-label">Child SA (ESP/AH)</div><div class="stat-val ok">{{ sas.reduce((a, s) => a + (s.children?.length || 0), 0) }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('已配置对端策略', 'Peer Profiles') }}</div><div class="stat-val">{{ config.profiles.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('收 / 发报文', 'RX / TX Packets') }}</div><div class="stat-val">{{ stats.totalRx }} / {{ stats.totalTx }}</div></div>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr('活跃安全联盟（IKE SA 展开查看 Child SA / ESP 隧道）', 'Active Security Associations (expand IKE SA for Child SA / ESP tunnels)') }}</span>
          <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
        </div>
        <el-table :data="sas" border stripe size="small" max-height="360" :empty-text="tr('暂无活跃 IKE SA', 'No active IKE SAs')">
          <el-table-column type="expand">
            <template #default="{ row }">
              <div style="padding: 6px 14px">
                <el-table :data="row.children || []" border size="small" :empty-text="tr('暂无 Child SA', 'No Child SAs')">
                  <el-table-column prop="proto" :label="tr('协议', 'Proto')" width="62" align="center" />
                  <el-table-column prop="mode" :label="tr('模式', 'Mode')" width="84" align="center" />
                  <el-table-column prop="inSpi" label="In SPI" width="108" class-name="mono" />
                  <el-table-column prop="outSpi" label="Out SPI" width="108" class-name="mono" />
                  <el-table-column prop="cipher" :label="tr('加密算法', 'Cipher')" min-width="128" class-name="mono" />
                  <el-table-column prop="integ" :label="tr('完整性', 'Integrity')" min-width="128" class-name="mono" />
                  <el-table-column label="ESN" width="54" align="center"><template #default="{ row: c }">{{ c.esn ? tr('是', 'Yes') : tr('否', 'No') }}</template></el-table-column>
                  <el-table-column prop="localTs" :label="tr('本地 TS', 'Local TS')" min-width="135" class-name="mono" />
                  <el-table-column prop="remoteTs" :label="tr('对端 TS', 'Remote TS')" min-width="135" class-name="mono" />
                  <el-table-column prop="expiresAt" :label="tr('过期', 'Expires')" width="78" class-name="mono" />
                </el-table>
              </div>
            </template>
          </el-table-column>
          <el-table-column prop="ikeVersion" :label="tr('版本', 'Ver')" width="70" align="center">
            <template #default="{ row }"><el-tag size="small" :type="row.ikeVersion === 'ikev2' ? 'primary' : 'warning'">{{ row.ikeVersion === 'ikev2' ? 'IKEv2' : 'IKEv1' }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="profileName" :label="tr('命中策略', 'Matched Profile')" min-width="140" show-overflow-tooltip />
          <el-table-column prop="peerAddr" :label="tr('对端地址', 'Peer Address')" width="150" class-name="mono" />
          <el-table-column prop="state" :label="tr('状态', 'State')" width="108" align="center">
            <template #default="{ row }"><el-tag :type="stateTagType(row.state)" size="small">{{ row.state }}</el-tag></template>
          </el-table-column>
          <el-table-column label="SPIi / SPIr" min-width="190" class-name="mono">
            <template #default="{ row }"><div style="line-height: 1.3">{{ row.spii }}<br />{{ row.spir }}</div></template>
          </el-table-column>
          <el-table-column :label="tr('协商套 (ENCR / PRF / INTEG / KE)', 'Suite (ENCR / PRF / INTEG / KE)')" min-width="220" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-all">{{ row.encr }} / {{ row.prf }} / {{ row.integ }} / {{ row.keGroup }}<span v-if="row.addke1"> + {{ row.addke1 }}</span></div>
            </template>
          </el-table-column>
          <el-table-column :label="tr('特性', 'Features')" width="170">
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
          <el-table-column :label="tr('操作', 'Actions')" width="72" align="center">
            <template #default="{ row }">
              <el-button link type="danger" size="small" @click="deleteSA(row.id)">{{ tr('删除', 'Delete') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('对端与策略 (多配置)', 'Peers & Profiles')" name="profiles">
      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr('多 IPsec 对端策略（PAD / SPD，按 Remote ID / 对端 IP 匹配，支持 PSK 与可选 PPK，无证书）', 'Multi-Peer IPsec Profiles (PAD / SPD matched by Remote ID / IP; PSK & optional PPK, no certs)') }}</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Plus" @click="openAddProfile">{{ tr('新增对端策略', 'Add Profile') }}</el-button>
            <el-button size="small" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
          </div>
        </div>
        <div class="muted" style="font-size: 11px; margin-bottom: 8px">
          <template v-if="tr('zh', 'en') === 'zh'">说明：<strong>主模式 (Main Mode) / 快速模式 (Quick Mode)</strong> 仅存在于 <strong>IKEv1</strong>；<strong>IKEv2</strong> 不存在主模式与快速模式，采用 <code>IKE_SA_INIT</code> → <code>IKE_AUTH</code> → <code>CREATE_CHILD_SA</code> / <code>INFORMATIONAL</code>。</template>
          <template v-else>Note: <strong>Main Mode / Quick Mode</strong> only exist in <strong>IKEv1</strong>; <strong>IKEv2</strong> uses <code>IKE_SA_INIT</code> → <code>IKE_AUTH</code> → <code>CREATE_CHILD_SA</code> / <code>INFORMATIONAL</code>.</template>
        </div>
        <el-table :data="config.profiles" border stripe size="small" max-height="360" :empty-text="tr('请新增至少一条对端策略', 'Add at least one peer profile')">
          <el-table-column :label="tr('启用', 'On')" width="54" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" size="small" @change="saveCfg" /></template>
          </el-table-column>
          <el-table-column prop="name" :label="tr('策略名称', 'Profile Name')" min-width="150" show-overflow-tooltip />
          <el-table-column prop="ikeVersion" :label="tr('版本', 'Ver')" width="70" align="center">
            <template #default="{ row }"><el-tag size="small" :type="row.ikeVersion === 'ikev2' ? 'primary' : 'warning'">{{ row.ikeVersion === 'ikev2' ? 'IKEv2' : 'IKEv1' }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="mode" :label="tr('模式', 'Mode')" width="82" align="center" />
          <el-table-column :label="tr('对端过滤 / ID', 'Peer Filter / ID')" min-width="170" class-name="mono">
            <template #default="{ row }"><div style="line-height: 1.3">{{ row.remoteHost || tr('任意 IP', 'Any IP') }}<br />{{ row.remoteId || tr('任意 ID', 'Any ID') }}</div></template>
          </el-table-column>
          <el-table-column :label="tr('保护网段 (Local ↔ Remote)', 'Selectors (Local ↔ Remote)')" min-width="190" class-name="mono">
            <template #default="{ row }">{{ row.localTs }} ↔ {{ row.remoteTs }}</template>
          </el-table-column>
          <el-table-column :label="tr('首选加密 / KE', 'Primary Encr / KE')" min-width="175" class-name="mono">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-all">{{ (row.encrAlgs || [])[0] || '-' }} / {{ (row.keGroups || [])[0] || '-' }}<span v-if="row.addke1"> + {{ row.addke1 }}</span></div>
            </template>
          </el-table-column>
          <el-table-column :label="tr('扩展', 'Ext.')" width="128">
            <template #default="{ row }">
              <div style="display: flex; gap: 3px; flex-wrap: wrap">
                <el-tag v-if="row.enablePpk" size="small" type="danger">PPK</el-tag>
                <el-tag v-if="row.enableFrag" size="small">SKF</el-tag>
                <el-tag v-if="row.enableMobike && row.ikeVersion === 'ikev2'" size="small" type="success">MOB</el-tag>
                <el-tag v-if="row.requirePuzzle" size="small" type="warning">PZL</el-tag>
              </div>
            </template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="165" align="center">
            <template #default="{ $index }">
              <el-button link type="primary" size="small" :icon="Edit" @click="openEditProfile($index)">{{ tr('编辑', 'Edit') }}</el-button>
              <el-button link size="small" :icon="CopyDocument" @click="duplicateProfile($index)">{{ tr('克隆', 'Clone') }}</el-button>
              <el-button link type="danger" size="small" :icon="Delete" @click="removeProfile($index)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="dual"
        :transport="config.transport"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :identity-label="tr('对端标识 / SPI', 'Peer ID / SPI')"
        :extra-stats="extraStats"
        :governance="config.governance"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="dual"
        :transport="config.transport"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('对端 IP/ID 或空=全部', 'Peer IP/ID or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (ipsec-server.json)', 'Defaults to protocolSim/ipsec-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('监听与防 DoS 参数（RFC 3947/3948 / RFC 8019 / RFC 9329）', 'Listen & Anti-DoS Settings (RFC 3947/3948 / 8019 / 9329)') }}</div>
        <el-form inline label-width="142px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 110px" @change="onTransportChange">
              <el-option value="udp" label="UDP" />
              <el-option value="tcp" label="TCP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="config.transport === 'tcp' ? tr('IKETCP 端口', 'IKETCP Port') : tr('IKE 端口', 'IKE Port')">
            <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 108px" />
          </el-form-item>
          <el-form-item v-if="config.transport === 'udp'" :label="tr('NAT-T 端口', 'NAT-T Port')">
            <el-input-number v-model="config.nattPort" :min="0" :max="65535" :disabled="running" style="width: 108px" />
          </el-form-item>
          <el-form-item :label="tr('启用 COOKIE', 'Enable COOKIE')">
            <el-switch v-model="config.enableCookie" active-text="RFC 8019" />
          </el-form-item>
          <el-form-item :label="tr('半开阈值', 'Half-Open Limit')">
            <el-input-number v-model="config.halfOpenLimit" :min="1" :max="1024" style="width: 96px" />
          </el-form-item>
          <el-form-item :label="tr('启用 PUZZLE', 'Enable PUZZLE')">
            <el-switch v-model="config.enablePuzzle" active-text="RFC 8019" />
          </el-form-item>
          <el-form-item :label="tr('Puzzle 难度(bit)', 'Puzzle Bits')">
            <el-input-number v-model="config.puzzleDifficulty" :min="8" :max="22" style="width: 96px" />
          </el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          <template v-if="tr('zh', 'en') === 'zh'">UDP 监听 <code>500</code>（IKE）与 <code>4500</code>（RFC 3948 NAT-T，含 Keepalive <code>0xFF</code> 与 Non-ESP Marker 分流）；TCP 模式监听 <code>4500</code>（RFC 9329 <code>IKETCP</code> 流帧）。本模拟器仅使用 PSK / 可选 RFC 8784 PPK，不支持 X.509 证书与 EAP；RFC 4302 AH 已内置完整编解码与单测（不在 UDP 4500 封装）。</template>
          <template v-else>UDP listens on <code>500</code> (IKE) and <code>4500</code> (RFC 3948 NAT-T, with <code>0xFF</code> keepalive and Non-ESP marker demux); TCP listens on <code>4500</code> (RFC 9329 <code>IKETCP</code> stream framing). Uses PSK / optional RFC 8784 PPK only (no X.509 certs or EAP). RFC 4302 AH codec/tests are built in (not encapsulated in UDP 4500).</template>
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="editVisible" :title="editIndex >= 0 ? tr('编辑 IPsec 对端策略', 'Edit IPsec Peer Profile') : tr('新增 IPsec 对端策略', 'Add IPsec Peer Profile')" width="780px" destroy-on-close>
    <el-form :model="draft" label-width="148px" size="small">
      <el-row :gutter="12">
        <el-col :span="12"><el-form-item :label="tr('策略 ID', 'Profile ID')"><el-input v-model="draft.id" class="mono" /></el-form-item></el-col>
        <el-col :span="12"><el-form-item :label="tr('策略名称', 'Profile Name')"><el-input v-model="draft.name" /></el-form-item></el-col>
        <el-col :span="12">
          <el-form-item :label="tr('IKE 版本', 'IKE Version')">
            <el-select v-model="draft.ikeVersion" style="width: 100%">
              <el-option value="ikev2" :label="tr('IKEv2 (RFC 7296，无主/快速模式)', 'IKEv2 (RFC 7296, no Main/Quick)')" />
              <el-option value="ikev1" :label="tr('IKEv1 (主模式 + 快速模式)', 'IKEv1 (Main + Quick Mode)')" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item :label="tr('IPsec 模式', 'IPsec Mode')">
            <el-select v-model="draft.mode" style="width: 100%">
              <el-option value="tunnel" :label="tr('隧道模式 (Tunnel)', 'Tunnel Mode')" />
              <el-option value="transport" :label="tr('传输模式 (Transport)', 'Transport Mode')" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="12"><el-form-item :label="tr('对端 IP 过滤', 'Peer IP Filter')"><el-input v-model="draft.remoteHost" class="mono" :placeholder="tr('留空表示允许任意 IP', 'Blank = allow any IP')" /></el-form-item></el-col>
        <el-col :span="12"><el-form-item :label="tr('预共享密钥 PSK', 'Pre-Shared Key')"><el-input v-model="draft.psk" class="mono" show-password /></el-form-item></el-col>
        <el-col :span="12"><el-form-item :label="tr('本地 ID (IDr)', 'Local ID (IDr)')"><el-input v-model="draft.localId" class="mono" /></el-form-item></el-col>
        <el-col :span="12"><el-form-item :label="tr('对端 ID (IDi)', 'Remote ID (IDi)')"><el-input v-model="draft.remoteId" class="mono" :placeholder="tr('留空匹配任意 ID', 'Blank = match any ID')" /></el-form-item></el-col>
        <el-col :span="12"><el-form-item :label="tr('本地网段 TS', 'Local TS')"><el-input v-model="draft.localTs" class="mono" placeholder="10.10.2.0/24" /></el-form-item></el-col>
        <el-col :span="12"><el-form-item :label="tr('对端网段 TS', 'Remote TS')"><el-input v-model="draft.remoteTs" class="mono" placeholder="10.10.1.0/24" /></el-form-item></el-col>
        <el-col :span="24">
          <el-form-item :label="tr('加密算法列表', 'Encryption Algs')">
            <el-select v-model="draft.encrAlgs" multiple filterable style="width: 100%">
              <el-option v-for="a in algoOptions.encr" :key="a" :value="a" :label="a" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item :label="tr('PRF / Hash 列表', 'PRF / Hash Algs')">
            <el-select v-model="draft.prfAlgs" multiple filterable style="width: 100%">
              <el-option v-for="a in algoOptions.prf" :key="a" :value="a" :label="a" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item :label="tr('完整性 INTEG 列表', 'Integrity Algs')">
            <el-select v-model="draft.integAlgs" multiple filterable style="width: 100%">
              <el-option v-for="a in algoOptions.integ" :key="a" :value="a" :label="a" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="12">
          <el-form-item :label="tr('KE / DH 组列表', 'KE / DH Groups')">
            <el-select v-model="draft.keGroups" multiple filterable style="width: 100%">
              <el-option v-for="a in algoOptions.ke" :key="a" :value="a" :label="a" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="6">
          <el-form-item :label="tr('PFS 组', 'PFS Group')" label-width="82px">
            <el-select v-model="draft.pfsGroup" clearable filterable :placeholder="tr('无', 'None')" style="width: 100%">
              <el-option v-for="a in algoOptions.ke" :key="a" :value="a" :label="a" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="6">
          <el-form-item label="ADDKE1 (PQC)" label-width="102px">
            <el-select v-model="draft.addke1" clearable :placeholder="tr('无', 'None')" style="width: 100%">
              <el-option value="mlkem768" label="mlkem768" />
              <el-option value="mlkem1024" label="mlkem1024" />
            </el-select>
          </el-form-item>
        </el-col>
        <el-col :span="8"><el-form-item :label="tr('IKE 生存期(s)', 'IKE Lifetime (s)')"><el-input-number v-model="draft.ikeLifetimeSec" :min="30" style="width: 100%" /></el-form-item></el-col>
        <el-col :span="8"><el-form-item :label="tr('Child 生存期(s)', 'Child Lifetime (s)')"><el-input-number v-model="draft.childLifetimeSec" :min="15" style="width: 100%" /></el-form-item></el-col>
        <el-col :span="8"><el-form-item :label="tr('DPD 间隔(s)', 'DPD Interval (s)')"><el-input-number v-model="draft.dpdIntervalSec" :min="0" style="width: 100%" /></el-form-item></el-col>
        <el-col :span="24">
          <el-form-item :label="tr('协议扩展', 'Extensions')">
            <el-checkbox v-model="draft.esn">{{ tr('ESN 64位序号', 'ESN 64-bit Seq') }}</el-checkbox>
            <el-checkbox v-model="draft.enableFrag">{{ tr('RFC 7383 分片', 'RFC 7383 Frag') }}</el-checkbox>
            <el-input-number v-if="draft.enableFrag" v-model="draft.fragSize" :min="256" :max="1400" style="width: 96px; margin-right: 12px" />
            <el-checkbox v-if="draft.ikeVersion === 'ikev2'" v-model="draft.enableMobike">MOBIKE</el-checkbox>
            <el-checkbox v-if="draft.ikeVersion === 'ikev2'" v-model="draft.strongSwanRekey">{{ tr('strongSwan Rekey 兼容', 'strongSwan Rekey Compat') }}</el-checkbox>
            <el-checkbox v-model="draft.requirePuzzle">{{ tr('强制 Puzzle', 'Require Puzzle') }}</el-checkbox>
          </el-form-item>
        </el-col>
        <template v-if="draft.ikeVersion === 'ikev2'">
          <el-col :span="8">
            <el-form-item label="RFC 8784 PPK">
              <el-switch v-model="draft.enablePpk" />
            </el-form-item>
          </el-col>
          <el-col :span="8" v-if="draft.enablePpk">
            <el-form-item label="PPK ID" label-width="76px"><el-input v-model="draft.ppkId" class="mono" /></el-form-item>
          </el-col>
          <el-col :span="8" v-if="draft.enablePpk">
            <el-form-item :label="tr('PPK 密钥', 'PPK Secret')" label-width="86px"><el-input v-model="draft.ppk" class="mono" show-password /></el-form-item>
          </el-col>
        </template>
      </el-row>
    </el-form>
    <template #footer>
      <el-button @click="editVisible = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="commitProfile">{{ tr('确定并保存', 'OK & Save') }}</el-button>
    </template>
  </el-dialog>
</template>
