<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete, CopyDocument, Edit, Refresh, DocumentChecked } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })

const status = reactive({ state: 'stopped', lastError: '', totalTx: 0, totalRx: 0, totalErr: 0 })
const profiles = ref([])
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

const editVisible = ref(false)
const editIndex = ref(-1)
const draft = reactive(newEmptyProfile())

function newEmptyProfile() {
  return {
    id: `tun-${Date.now().toString(36)}`,
    name: tr('新 IPsec 隧道', 'New IPsec Tunnel'),
    enabled: true,
    ikeVersion: 'ikev2',
    remoteHost: '127.0.0.1',
    remotePort: 500,
    nattPort: 4500,
    transport: 'udp',
    forceEncap: false,
    localId: 'client@protosim.local',
    remoteId: 'server@protosim.local',
    psk: 'ProtoSim-IPsec-PSK-2026!',
    mode: 'tunnel',
    localTs: '10.10.1.0/24',
    remoteTs: '10.10.2.0/24',
    encrAlgs: ['aes256-gcm16', 'aes128-gcm16', 'chacha20poly1305', 'aes256-cbc'],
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

function buildConfigPayload() {
  return { profiles: profiles.value.map(cloneProfileObj) }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.sas)) sas.value = s.sas
  if (includeConfig && s.config && Array.isArray(s.config.profiles)) {
    profiles.value = s.config.profiles.map(cloneProfileObj)
  }
  if (s.algorithms) {
    if (Array.isArray(s.algorithms.encr)) algoOptions.encr = s.algorithms.encr
    if (Array.isArray(s.algorithms.prf)) algoOptions.prf = s.algorithms.prf
    if (Array.isArray(s.algorithms.integ)) algoOptions.integ = s.algorithms.integ
    if (Array.isArray(s.algorithms.ke)) algoOptions.ke = s.algorithms.ke
  }
}

function saForProfile(id) {
  return sas.value.find((s) => s.profileId === id) || null
}

function stateTagType(st) {
  return { ESTABLISHED: 'success', INIT: 'warning', AUTHING: 'warning', DELETED: 'info' }[st] || 'info'
}

async function runCmd(method, params, okMsg) {
  try {
    applySnap(await invoke(method, params || {}), false)
    if (okMsg) ElMessage.success(okMsg)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function saveProfiles() {
  try {
    applySnap(await invoke('save_profiles', { profiles: profiles.value.map(cloneProfileObj) }), false)
    ElMessage.success(tr('隧道配置列表已更新', 'Tunnel profile list updated'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function openAdd() {
  editIndex.value = -1
  Object.assign(draft, newEmptyProfile())
  editVisible.value = true
}

function openEdit(idx) {
  editIndex.value = idx
  Object.assign(draft, cloneProfileObj(profiles.value[idx]))
  editVisible.value = true
}

function duplicate(idx) {
  const cp = cloneProfileObj(profiles.value[idx])
  cp.id = `${cp.id}-copy-${Date.now().toString(36).slice(-3)}`
  cp.name = `${cp.name} ${tr('(副本)', '(Copy)')}`
  profiles.value.push(cp)
  saveProfiles()
}

function commitEdit() {
  if (!draft.id.trim()) {
    ElMessage.warning(tr('隧道 ID 不能为空', 'Tunnel ID is required'))
    return
  }
  const item = cloneProfileObj(draft)
  item.id = item.id.trim()
  item.name = (item.name || item.id).trim()
  if (editIndex.value >= 0) {
    profiles.value.splice(editIndex.value, 1, item)
  } else {
    profiles.value.push(item)
  }
  editVisible.value = false
  saveProfiles()
}

function removeProfile(idx) {
  profiles.value.splice(idx, 1)
  saveProfiles()
}

function onDraftTransportChange(val) {
  if (val === 'tcp' && Number(draft.remotePort) === 500) {
    draft.remotePort = 4500
  } else if (val === 'udp' && Number(draft.remotePort) === 4500) {
    draft.remotePort = 500
  }
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('ipsec:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px">
        <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
          <span class="status-pill" :class="{ running }"><span class="dot"></span>{{ running ? tr('IPsec 多隧道客户端运行中', 'IPsec Multi-Tunnel Client Running') : tr('已停止', 'Stopped') }}</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
          <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" type="primary" :icon="Plus" @click="openAdd">{{ tr('新增隧道配置', 'Add Tunnel') }}</el-button>
          <el-button size="small" :icon="DocumentChecked" @click="saveProfiles">{{ tr('保存列表', 'Save List') }}</el-button>
          <el-button size="small" :icon="Refresh" @click="runCmd('get_snapshot')">{{ tr('刷新', 'Refresh') }}</el-button>
        </div>
      </div>
      <div class="muted" style="font-size: 11px; margin-top: 6px">
        <template v-if="tr('zh', 'en') === 'zh'">说明：<strong>主模式 (Main Mode) / 快速模式 (Quick Mode)</strong> 仅用于 <strong>IKEv1</strong>；<strong>IKEv2</strong> 采用 <code>IKE_SA_INIT → IKE_AUTH → CREATE_CHILD_SA / INFORMATIONAL</code>（无主/快速模式）。本客户端支持多条独立 IPsec 配置、PSK/可选 PPK、UDP 500/4500 与 RFC 9329 TCP 4500 断线重连。</template>
        <template v-else>Note: <strong>Main Mode / Quick Mode</strong> only apply to <strong>IKEv1</strong>; <strong>IKEv2</strong> uses <code>IKE_SA_INIT → IKE_AUTH → CREATE_CHILD_SA / INFORMATIONAL</code>. Supports multiple independent profiles, PSK/optional PPK, UDP 500/4500, and RFC 9329 TCP 4500 auto-reconnect.</template>
      </div>
    </div>

    <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 180px; display: flex; flex-direction: column">
      <div class="section-title"><span>{{ tr(`IPsec 多隧道配置 (${profiles.length})`, `IPsec Tunnel Profiles (${profiles.length})`) }}</span></div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="profiles" height="100%" border stripe size="small" :empty-text="tr('请新增 IPsec 隧道配置', 'Add an IPsec tunnel profile')">
          <el-table-column :label="tr('启用', 'On')" width="52" align="center">
            <template #default="{ row }"><el-switch v-model="row.enabled" size="small" @change="saveProfiles" /></template>
          </el-table-column>
          <el-table-column prop="name" :label="tr('隧道名称', 'Tunnel Name')" min-width="145" show-overflow-tooltip />
          <el-table-column prop="ikeVersion" :label="tr('版本', 'Ver')" width="70" align="center">
            <template #default="{ row }"><el-tag size="small" :type="row.ikeVersion === 'ikev2' ? 'primary' : 'warning'">{{ row.ikeVersion === 'ikev2' ? 'IKEv2' : 'IKEv1' }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('目标地址 / 传输', 'Target / Transport')" width="160" class-name="mono">
            <template #default="{ row }">{{ row.remoteHost }}:{{ row.remotePort }} ({{ row.transport.toUpperCase() }})</template>
          </el-table-column>
          <el-table-column prop="mode" :label="tr('模式', 'Mode')" width="80" align="center" />
          <el-table-column :label="tr('保护网段 TS', 'Selectors TS')" min-width="160" class-name="mono">
            <template #default="{ row }">{{ row.localTs }} ↔ {{ row.remoteTs }}</template>
          </el-table-column>
          <el-table-column :label="tr('状态', 'State')" width="104" align="center">
            <template #default="{ row }">
              <el-tag v-if="saForProfile(row.id)" :type="stateTagType(saForProfile(row.id).state)" size="small">{{ saForProfile(row.id).state }}</el-tag>
              <span v-else class="muted">{{ tr('未建立', 'Down') }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="380" align="center">
            <template #default="{ row, $index }">
              <el-button link type="primary" size="small" :disabled="!running" @click="runCmd('connect_tunnel', { id: row.id }, tr('已发起建立', 'Tunnel initiation sent'))">{{ tr('连接', 'Connect') }}</el-button>
              <el-button link type="warning" size="small" :disabled="!running" @click="runCmd('disconnect_tunnel', { id: row.id })">{{ tr('断开', 'Disconnect') }}</el-button>
              <el-button link type="success" size="small" :disabled="!running" @click="runCmd('reconnect', { id: row.id })">{{ tr('重连', 'Reconnect') }}</el-button>
              <el-button link size="small" :disabled="!running || !saForProfile(row.id)" @click="runCmd('rekey_ike', { id: row.id })">RekeyI</el-button>
              <el-button link size="small" :disabled="!running || !saForProfile(row.id)" @click="runCmd('rekey_child', { id: row.id })">RekeyC</el-button>
              <el-button link size="small" :disabled="!running || !saForProfile(row.id)" @click="runCmd('send_dpd', { id: row.id })">DPD</el-button>
              <el-button v-if="row.ikeVersion === 'ikev2'" link size="small" :disabled="!running || !saForProfile(row.id)" @click="runCmd('trigger_mobike', { id: row.id })">MOB</el-button>
              <el-button link type="primary" size="small" :icon="Edit" @click="openEdit($index)" />
              <el-button link size="small" :icon="CopyDocument" @click="duplicate($index)" />
              <el-button link type="danger" size="small" :icon="Delete" @click="removeProfile($index)" />
            </template>
          </el-table-column>
        </el-table>
      </div>
    </div>

    <div class="section-card" style="margin-bottom: 0; max-height: 220px; display: flex; flex-direction: column">
      <div class="section-title"><span>{{ tr(`活跃 IKE SA 与 Child SA (${sas.length})`, `Active IKE SAs & Child SAs (${sas.length})`) }}</span></div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="sas" height="100%" border stripe size="small" :empty-text="tr('启动连接后在此显示已协商的 SA 参数与 SPI', 'Negotiated SA parameters and SPIs appear here after connecting')">
          <el-table-column type="expand">
            <template #default="{ row }">
              <div style="padding: 4px 12px">
                <el-table :data="row.children || []" border size="small" :empty-text="tr('暂无 Child SA', 'No Child SAs')">
                  <el-table-column prop="proto" :label="tr('协议', 'Proto')" width="60" align="center" />
                  <el-table-column prop="mode" :label="tr('模式', 'Mode')" width="82" align="center" />
                  <el-table-column prop="inSpi" label="In SPI" width="106" class-name="mono" />
                  <el-table-column prop="outSpi" label="Out SPI" width="106" class-name="mono" />
                  <el-table-column prop="cipher" :label="tr('加密算法', 'Cipher')" min-width="124" class-name="mono" />
                  <el-table-column prop="integ" :label="tr('完整性', 'Integrity')" min-width="124" class-name="mono" />
                  <el-table-column label="ESN" width="52" align="center"><template #default="{ row: c }">{{ c.esn ? tr('是', 'Yes') : tr('否', 'No') }}</template></el-table-column>
                  <el-table-column prop="localTs" :label="tr('本地 TS', 'Local TS')" min-width="132" class-name="mono" />
                  <el-table-column prop="remoteTs" :label="tr('对端 TS', 'Remote TS')" min-width="132" class-name="mono" />
                  <el-table-column prop="expiresAt" :label="tr('过期', 'Expires')" width="76" class-name="mono" />
                </el-table>
              </div>
            </template>
          </el-table-column>
          <el-table-column prop="profileName" :label="tr('隧道', 'Tunnel')" min-width="135" show-overflow-tooltip />
          <el-table-column prop="ikeVersion" :label="tr('版本', 'Ver')" width="68" align="center" />
          <el-table-column prop="state" :label="tr('状态', 'State')" width="104" align="center">
            <template #default="{ row }"><el-tag :type="stateTagType(row.state)" size="small">{{ row.state }}</el-tag></template>
          </el-table-column>
          <el-table-column label="SPIi / SPIr" min-width="180" class-name="mono">
            <template #default="{ row }">{{ row.spii }} / {{ row.spir }}</template>
          </el-table-column>
          <el-table-column :label="tr('协商算法 (ENCR/PRF/INTEG/KE)', 'Negotiated (ENCR/PRF/INTEG/KE)')" min-width="215" class-name="mono">
            <template #default="{ row }">
              <span style="white-space: normal; word-break: break-all">{{ row.encr }} / {{ row.prf }} / {{ row.integ }} / {{ row.keGroup }}<span v-if="row.addke1"> + {{ row.addke1 }}</span></span>
            </template>
          </el-table-column>
          <el-table-column :label="tr('特性', 'Features')" width="160">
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
        </el-table>
      </div>
    </div>

    <el-dialog v-model="editVisible" :title="editIndex >= 0 ? tr('编辑 IPsec 隧道配置', 'Edit IPsec Tunnel Profile') : tr('新增 IPsec 隧道配置', 'Add IPsec Tunnel Profile')" width="780px" destroy-on-close>
      <el-form :model="draft" label-width="148px" size="small">
        <el-row :gutter="12">
          <el-col :span="12"><el-form-item :label="tr('隧道 ID', 'Tunnel ID')"><el-input v-model="draft.id" class="mono" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item :label="tr('隧道名称', 'Tunnel Name')"><el-input v-model="draft.name" /></el-form-item></el-col>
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
          <el-col :span="10"><el-form-item :label="tr('服务端地址', 'Server Host')"><el-input v-model="draft.remoteHost" class="mono" /></el-form-item></el-col>
          <el-col :span="6">
            <el-form-item :label="tr('传输层', 'Proto')" label-width="64px">
              <el-select v-model="draft.transport" style="width: 100%" @change="onDraftTransportChange">
                <el-option value="udp" label="UDP" />
                <el-option value="tcp" label="TCP" />
              </el-select>
            </el-form-item>
          </el-col>
          <el-col :span="4"><el-form-item :label="tr('端口', 'Port')" label-width="44px"><el-input-number v-model="draft.remotePort" :min="1" :max="65535" :controls="false" style="width: 100%" /></el-form-item></el-col>
          <el-col :span="4" v-if="draft.transport === 'udp'"><el-form-item label="4500" label-width="44px"><el-input-number v-model="draft.nattPort" :min="0" :max="65535" :controls="false" style="width: 100%" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item :label="tr('本地 ID (IDi)', 'Local ID (IDi)')"><el-input v-model="draft.localId" class="mono" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item :label="tr('对端 ID (IDr)', 'Remote ID (IDr)')"><el-input v-model="draft.remoteId" class="mono" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item :label="tr('预共享密钥 PSK', 'Pre-Shared Key')"><el-input v-model="draft.psk" class="mono" show-password /></el-form-item></el-col>
          <el-col :span="12"><el-form-item :label="tr('自动启动/重连', 'Auto Start/Reconn.')">
            <el-checkbox v-model="draft.autoStart">{{ tr('随引擎启动', 'Auto Start') }}</el-checkbox>
            <el-checkbox v-model="draft.autoReconnect">{{ tr('断线重连', 'Auto Reconnect') }}</el-checkbox>
            <el-input-number v-if="draft.autoReconnect" v-model="draft.reconnectIntervalMs" :min="500" :max="60000" :step="500" style="width: 96px" />
          </el-form-item></el-col>
          <el-col :span="12"><el-form-item :label="tr('本地网段 TS', 'Local TS')"><el-input v-model="draft.localTs" class="mono" /></el-form-item></el-col>
          <el-col :span="12"><el-form-item :label="tr('对端网段 TS', 'Remote TS')"><el-input v-model="draft.remoteTs" class="mono" /></el-form-item></el-col>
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
              <el-checkbox v-model="draft.forceEncap">{{ tr('强制 4500 封装', 'Force UDP 4500 Encap') }}</el-checkbox>
              <el-checkbox v-model="draft.enableFrag">{{ tr('RFC 7383 分片', 'RFC 7383 Frag') }}</el-checkbox>
              <el-input-number v-if="draft.enableFrag" v-model="draft.fragSize" :min="256" :max="1400" style="width: 96px; margin-right: 12px" />
              <el-checkbox v-if="draft.ikeVersion === 'ikev2'" v-model="draft.enableMobike">MOBIKE</el-checkbox>
              <el-checkbox v-if="draft.ikeVersion === 'ikev2'" v-model="draft.strongSwanRekey">{{ tr('strongSwan Rekey 兼容', 'strongSwan Rekey Compat') }}</el-checkbox>
            </el-form-item>
          </el-col>
          <template v-if="draft.ikeVersion === 'ikev2'">
            <el-col :span="8"><el-form-item label="RFC 8784 PPK"><el-switch v-model="draft.enablePpk" /></el-form-item></el-col>
            <el-col :span="8" v-if="draft.enablePpk"><el-form-item label="PPK ID" label-width="76px"><el-input v-model="draft.ppkId" class="mono" /></el-form-item></el-col>
            <el-col :span="8" v-if="draft.enablePpk"><el-form-item :label="tr('PPK 密钥', 'PPK Secret')" label-width="86px"><el-input v-model="draft.ppk" class="mono" show-password /></el-form-item></el-col>
          </template>
        </el-row>
      </el-form>
      <template #footer>
        <el-button @click="editVisible = false">{{ tr('取消', 'Cancel') }}</el-button>
        <el-button type="primary" @click="commitEdit">{{ tr('确定并保存', 'OK & Save') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>
