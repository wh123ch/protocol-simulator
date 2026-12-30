<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import L2AdapterBar from './L2AdapterBar.vue'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('leases')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const leases = ref([])
const excludedText = ref('')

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
  badFrames: 0,
  nakCount: 0,
  declines: 0,
  exhausted: 0,
  boundLeases: 0,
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
  port: 67,
  transport: 'udp',
  serverId: '192.168.100.1',
  poolStart: '192.168.100.100',
  poolEnd: '192.168.100.200',
  subnetMask: '255.255.255.0',
  gateway: '192.168.100.1',
  dnsServers: '192.168.100.1, 223.5.5.5',
  domainName: 'local.lan',
  ntpServers: '192.168.100.1',
  leaseSec: 3600,
  t1Sec: 1800,
  t2Sec: 3150,
  nextServer: '0.0.0.0',
  bootFile: '',
  authoritative: true,
  enableL2: false,
  l2Adapter: '',
  l2Mac: '',
  excludedIps: [],
  reservations: [],
  governance: defaultGovernance(),
})

const extraStats = computed(() => [
  { label: tr('Magic/帧错', 'Magic/Frame Err'), value: stats.badFrames ?? 0, tone: 'err' },
  { label: 'DHCPNAK', value: stats.nakCount ?? 0, tone: 'warn' },
  { label: tr('冲突隔离', 'Declined'), value: stats.declines ?? 0, tone: 'warn' },
  { label: tr('地址耗尽', 'Pool Exhausted'), value: stats.exhausted ?? 0, tone: 'err' },
])

const opOptions = computed(() => [
  { value: 'DISCOVER', label: tr('DHCPDISCOVER (发现)', 'DHCPDISCOVER (Discover)') },
  { value: 'REQUEST', label: tr('DHCPREQUEST (请求/续租)', 'DHCPREQUEST (Request/Renew)') },
  { value: 'RELEASE', label: tr('DHCPRELEASE (释放)', 'DHCPRELEASE (Release)') },
  { value: 'DECLINE', label: tr('DHCPDECLINE (冲突)', 'DHCPDECLINE (Decline)') },
  { value: 'INFORM', label: tr('DHCPINFORM (信息请求)', 'DHCPINFORM (Inform)') },
])

const errorCodeOptions = computed(() => [
  { value: 'address pool maintenance', label: 'DHCPNAK: pool maintenance' },
  { value: 'requested address not available', label: 'DHCPNAK: address unavailable' },
])

function leaseTagType(st) {
  return { BOUND: 'success', OFFERED: 'warning', DECLINED: 'danger', EXPIRED: 'info', RELEASED: 'info' }[st] || 'info'
}

function syncGovFromServer(gov) {
  const g = gov || {}
  const wl = Array.isArray(g.ipWhitelist) ? g.ipWhitelist : ['127.0.0.1', '::1']
  Object.assign(config.governance, {
    maxConnections: Number(g.maxConnections) || 16,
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
    maxConnections: Number(g.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: wl,
    responseDelayMs: Math.max(0, Number(g.responseDelayMs) || 0),
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  const excludedIps = String(excludedText.value || '').split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)
  return {
    ...config,
    transport: 'udp',
    port: Number(config.port) || 67,
    excludedIps,
    reservations: (config.reservations || []).map((r) => ({ ...r })),
    governance: buildGovernancePayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyStatsPayload(p) {
  if (p?.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p?.conns)) conns.value = p.conns
  if (Array.isArray(p?.leases)) leases.value = p.leases
  if (p?.listenAddr) listenAddr.value = p.listenAddr
}

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) {
      const { governance, excludedIps, reservations, ...rest } = s.config
      Object.assign(config, rest)
      config.reservations = Array.isArray(reservations) ? reservations.map((r) => ({ ...r })) : []
      config.excludedIps = Array.isArray(excludedIps) ? [...excludedIps] : []
      excludedText.value = config.excludedIps.join('\n')
      syncGovFromServer(governance)
    }
    configPath.value = s?.configPath || ''
    defaultConfigPath.value = s?.defaultConfigPath || ''
    applyStatsPayload(s)
  } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}

async function saveCfg() {
  try {
    const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (r?.configPath) configPath.value = r.configPath
    applyStatsPayload(r)
    ElMessage.success(tr('配置已保存并实时生效', 'Configuration saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGovFromServer(s.config.governance)
    applyStatsPayload(s)
    ElMessage.success(tr('异常注入配置已保存并实时生效', 'Fault injection config saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyStatsPayload(await invoke('reset_stats')); ElMessage.success(tr('统计已清零', 'Statistics cleared')) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 DHCP 配置文件', 'Select DHCP Configuration File'), '*.json'); if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) } } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('dhcp-server.json', '*.json'); if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success(tr('已另存为配置文件', 'Saved configuration file as')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success(tr('已恢复默认配置', 'Restored default configuration')) } catch (e) { ElMessage.error(formatError(e)) } }

async function releaseLease(ip) { try { applyStatsPayload(await invoke('release_lease', { ip })); ElMessage.success(tr(`已释放 ${ip}`, `Released ${ip}`)) } catch (e) { ElMessage.error(formatError(e)) } }
async function markDeclined(ip) { try { applyStatsPayload(await invoke('mark_declined', { ip })); ElMessage.warning(tr(`已标记 ${ip} 冲突隔离`, `Marked ${ip} as declined`)) } catch (e) { ElMessage.error(formatError(e)) } }
async function clearLeases() { try { applyStatsPayload(await invoke('clear_leases')); ElMessage.success(tr('租约表已清空', 'Lease table cleared')) } catch (e) { ElMessage.error(formatError(e)) } }

function addReservation() { config.reservations.push({ mac: '02:00:5E:10:00:01', ip: '192.168.100.150', hostname: 'reserved-host' }) }

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('dhcp:data', (p) => applyStatsPayload(p)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('地址池与租约', 'Pool & Leases')" name="leases">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">{{ tr('已绑定 (BOUND)', 'BOUND') }}</div><div class="stat-val ok">{{ stats.boundLeases }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('接收报文', 'RX Packets') }}</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('发送报文', 'TX Packets') }}</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('NAK / 冲突', 'NAK / Declined') }}</div><div class="stat-val warn">{{ stats.nakCount }} / {{ stats.declines }}</div></div>
      </div>
      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>{{ tr('租约表（地址池 ', 'Lease Table (Pool ') }}{{ config.poolStart }} ~ {{ config.poolEnd }}{{ tr('）', ')') }}</span>
          <el-button size="small" type="danger" plain @click="clearLeases">{{ tr('清空租约', 'Clear Leases') }}</el-button>
        </div>
        <el-table :data="leases" border stripe size="small" max-height="310" :empty-text="tr('暂无租约记录', 'No lease records')">
          <el-table-column prop="ip" :label="tr('IP 地址', 'IP Address')" width="132" class-name="mono" />
          <el-table-column prop="mac" label="MAC (chaddr)" width="146" class-name="mono" />
          <el-table-column prop="hostname" :label="tr('主机名', 'Hostname')" min-width="115" class-name="mono" />
          <el-table-column prop="state" :label="tr('状态', 'State')" width="96" align="center">
            <template #default="{ row }"><el-tag :type="leaseTagType(row.state)" size="small">{{ row.state }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="xid" label="XID" width="102" class-name="mono" />
          <el-table-column prop="remainingSec" :label="tr('剩余(s)', 'Left(s)')" width="82" align="right" class-name="mono" />
          <el-table-column prop="expiresAt" :label="tr('到期时间', 'Expires')" width="92" class-name="mono" />
          <el-table-column :label="tr('操作', 'Actions')" width="146" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="releaseLease(row.ip)">{{ tr('释放', 'Release') }}</el-button>
              <el-button link type="danger" size="small" @click="markDeclined(row.ip)">{{ tr('隔离', 'Decline') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('静态保留与排除', 'Reservations & Exclusions')" name="reserve">
      <div class="section-card">
        <div class="section-title">
          <span>{{ tr('静态绑定 (MAC → 固定 IP)', 'Static Reservation (MAC → IP)') }}</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addReservation">{{ tr('新增保留', 'Add Reservation') }}</el-button>
            <el-button size="small" type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
          </div>
        </div>
        <el-table :data="config.reservations" border size="small" :empty-text="tr('暂无静态保留', 'No static reservations')">
          <el-table-column :label="tr('MAC 地址', 'MAC Address')" width="180"><template #default="{ row }"><el-input v-model="row.mac" class="mono" size="small" /></template></el-table-column>
          <el-table-column :label="tr('固定 IP', 'Reserved IP')" width="160"><template #default="{ row }"><el-input v-model="row.ip" class="mono" size="small" /></template></el-table-column>
          <el-table-column :label="tr('备注主机名', 'Hostname')" min-width="160"><template #default="{ row }"><el-input v-model="row.hostname" size="small" /></template></el-table-column>
          <el-table-column width="54" align="center">
            <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.reservations.splice($index, 1)" /></template>
          </el-table-column>
        </el-table>
      </div>
      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>{{ tr('排除 IP 地址（每行一个，不参与动态分配）', 'Excluded IP Addresses (one per line, skipped by dynamic pool)') }}</span></div>
        <el-input v-model="excludedText" type="textarea" :rows="4" class="mono" :placeholder="tr('例如：\n192.168.100.101\n192.168.100.102', 'e.g.:\n192.168.100.101\n192.168.100.102')" />
        <el-button type="primary" size="small" style="margin-top: 8px" @click="saveCfg">{{ tr('保存排除列表', 'Save Exclusions') }}</el-button>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :identity-label="tr('客户端 MAC', 'Client MAC')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('MAC 或空=全部', 'MAC or empty=all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (dhcp-server.json)', 'Defaults to protocolSim/dhcp-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('监听与地址池参数（RFC 2131 / 2132）', 'Listener & Pool Parameters (RFC 2131 / 2132)') }}</div>
        <el-form inline label-width="132px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item label="Server ID"><el-input v-model="config.serverId" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('起始 IP', 'Pool Start')"><el-input v-model="config.poolStart" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('结束 IP', 'Pool End')"><el-input v-model="config.poolEnd" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('子网掩码', 'Subnet Mask')"><el-input v-model="config.subnetMask" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('默认网关', 'Gateway')"><el-input v-model="config.gateway" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('DNS 服务器', 'DNS Servers')"><el-input v-model="config.dnsServers" class="mono" style="width: 210px" /></el-form-item>
          <el-form-item :label="tr('域名', 'Domain')"><el-input v-model="config.domainName" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('NTP 服务器', 'NTP Servers')"><el-input v-model="config.ntpServers" class="mono" style="width: 160px" /></el-form-item>
          <el-form-item :label="tr('租期 / T1 / T2', 'Lease / T1 / T2')">
            <el-input-number v-model="config.leaseSec" :min="10" :controls="false" style="width: 68px" />
            <span style="margin: 0 3px">/</span>
            <el-input-number v-model="config.t1Sec" :min="1" :controls="false" style="width: 64px" />
            <span style="margin: 0 3px">/</span>
            <el-input-number v-model="config.t2Sec" :min="1" :controls="false" style="width: 64px" />
          </el-form-item>
          <el-form-item :label="tr('权威模式', 'Authoritative')"><el-switch v-model="config.authoritative" :active-text="tr('发 NAK', 'Send NAK')" :inactive-text="tr('静默', 'Silent')" /></el-form-item>
        </el-form>
        <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap; gap: 6px">
          <el-checkbox v-model="config.enableL2" :disabled="running" size="small">{{ tr('启用 Npcap L2 全双工收发（绑定选定网卡收请求，单播与 B=1/NAK 广播均经该网卡直发）', 'Enable Npcap L2 full-duplex (capture requests & transmit unicast/B=1/NAK directly via selected NIC)') }}</el-checkbox>
          <L2AdapterBar v-if="config.enableL2" v-model:adapter="config.l2Adapter" v-model:mac="config.l2Mac" :disabled="running" :label="tr('绑定网卡', 'Bind NIC')" />
        </div>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          <template v-if="tr('zh', 'en') === 'zh'">
            应答路由严格遵循 RFC 2131 §4.1：中继 <code>giaddr:67</code> → <code>DHCPNAK</code> 广播 <code>255.255.255.255:68</code>（经中继时置 <code>B=1</code>） → <code>ciaddr:68</code> 单播 → <code>B=1</code> 广播 <code>255.255.255.255:68</code> → <code>B=0</code> 单播至 <code>chaddr</code>/<code>yiaddr:68</code>。开启 Npcap L2 全双工后，请求抓包与全部单播/广播应答均绑定所选网卡，避免多网卡路由/代理 TUN 或防火墙导致丢包。
          </template>
          <template v-else>
            Reply routing strictly follows RFC 2131 §4.1: relay <code>giaddr:67</code> → broadcast <code>DHCPNAK</code> to <code>255.255.255.255:68</code> (<code>B=1</code> via relay) → unicast <code>ciaddr:68</code> → broadcast <code>255.255.255.255:68</code> if <code>B=1</code> → unicast to <code>chaddr</code>/<code>yiaddr:68</code> if <code>B=0</code>. Npcap L2 binds capture and replies directly to the selected NIC to bypass TUN/firewall drops.
          </template>
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
