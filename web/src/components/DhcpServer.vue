<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import L2AdapterBar from './L2AdapterBar.vue'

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
  { label: 'Magic/帧错', value: stats.badFrames ?? 0, tone: 'err' },
  { label: 'DHCPNAK', value: stats.nakCount ?? 0, tone: 'warn' },
  { label: '冲突隔离', value: stats.declines ?? 0, tone: 'warn' },
  { label: '地址耗尽', value: stats.exhausted ?? 0, tone: 'err' },
])

const opOptions = [
  { value: 'DISCOVER', label: 'DHCPDISCOVER (发现)' },
  { value: 'REQUEST', label: 'DHCPREQUEST (请求/续租)' },
  { value: 'RELEASE', label: 'DHCPRELEASE (释放)' },
  { value: 'DECLINE', label: 'DHCPDECLINE (冲突)' },
  { value: 'INFORM', label: 'DHCPINFORM (信息请求)' },
]

const errorCodeOptions = [
  { value: 'address pool maintenance', label: 'DHCPNAK: pool maintenance' },
  { value: 'requested address not available', label: 'DHCPNAK: address unavailable' },
]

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
    ElMessage.success('配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGovFromServer(s.config.governance)
    applyStatsPayload(s)
    ElMessage.success('异常注入配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyStatsPayload(await invoke('reset_stats')); ElMessage.success('统计已清零') } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile('选择 DHCP 配置文件', '*.json'); if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) } } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('dhcp-server.json', '*.json'); if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success('已另存为配置文件') } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success('已恢复默认配置') } catch (e) { ElMessage.error(formatError(e)) } }

async function releaseLease(ip) { try { applyStatsPayload(await invoke('release_lease', { ip })); ElMessage.success(`已释放 ${ip}`) } catch (e) { ElMessage.error(formatError(e)) } }
async function markDeclined(ip) { try { applyStatsPayload(await invoke('mark_declined', { ip })); ElMessage.warning(`已标记 ${ip} 冲突隔离`) } catch (e) { ElMessage.error(formatError(e)) } }
async function clearLeases() { try { applyStatsPayload(await invoke('clear_leases')); ElMessage.success('租约表已清空') } catch (e) { ElMessage.error(formatError(e)) } }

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
    <el-tab-pane label="地址池与租约" name="leases">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">已绑定 (BOUND)</div><div class="stat-val ok">{{ stats.boundLeases }}</div></div>
        <div class="stat-card"><div class="stat-label">接收报文</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">发送报文</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
        <div class="stat-card"><div class="stat-label">NAK / 冲突</div><div class="stat-val warn">{{ stats.nakCount }} / {{ stats.declines }}</div></div>
      </div>
      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title">
          <span>租约表（地址池 {{ config.poolStart }} ~ {{ config.poolEnd }}）</span>
          <el-button size="small" type="danger" plain @click="clearLeases">清空租约</el-button>
        </div>
        <el-table :data="leases" border stripe size="small" max-height="310" empty-text="暂无租约记录">
          <el-table-column prop="ip" label="IP 地址" width="132" class-name="mono" />
          <el-table-column prop="mac" label="MAC (chaddr)" width="146" class-name="mono" />
          <el-table-column prop="hostname" label="主机名" min-width="115" class-name="mono" />
          <el-table-column prop="state" label="状态" width="96" align="center">
            <template #default="{ row }"><el-tag :type="leaseTagType(row.state)" size="small">{{ row.state }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="xid" label="XID" width="102" class-name="mono" />
          <el-table-column prop="remainingSec" label="剩余(s)" width="78" align="right" class-name="mono" />
          <el-table-column prop="expiresAt" label="到期时间" width="88" class-name="mono" />
          <el-table-column label="操作" width="128" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" @click="releaseLease(row.ip)">释放</el-button>
              <el-button link type="danger" size="small" @click="markDeclined(row.ip)">隔离</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="静态保留与排除" name="reserve">
      <div class="section-card">
        <div class="section-title">
          <span>静态绑定 (MAC → 固定 IP)</span>
          <div class="toolbar-group">
            <el-button size="small" :icon="Plus" @click="addReservation">新增保留</el-button>
            <el-button size="small" type="primary" @click="saveCfg">保存并应用</el-button>
          </div>
        </div>
        <el-table :data="config.reservations" border size="small" empty-text="暂无静态保留">
          <el-table-column label="MAC 地址" width="180"><template #default="{ row }"><el-input v-model="row.mac" class="mono" size="small" /></template></el-table-column>
          <el-table-column label="固定 IP" width="160"><template #default="{ row }"><el-input v-model="row.ip" class="mono" size="small" /></template></el-table-column>
          <el-table-column label="备注主机名" min-width="160"><template #default="{ row }"><el-input v-model="row.hostname" size="small" /></template></el-table-column>
          <el-table-column width="54" align="center">
            <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.reservations.splice($index, 1)" /></template>
          </el-table-column>
        </el-table>
      </div>
      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>排除 IP 地址（每行一个，不参与动态分配）</span></div>
        <el-input v-model="excludedText" type="textarea" :rows="4" class="mono" placeholder="例如：&#10;192.168.100.101&#10;192.168.100.102" />
        <el-button type="primary" size="small" style="margin-top: 8px" @click="saveCfg">保存排除列表</el-button>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        identity-label="客户端 MAC"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        target-placeholder="MAC 或空=全部"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (dhcp-server.json)</span></div>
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
        <div class="section-title">监听与地址池参数（RFC 2131 / 2132）</div>
        <el-form inline label-width="102px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item label="Server ID"><el-input v-model="config.serverId" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item label="起始 IP"><el-input v-model="config.poolStart" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item label="结束 IP"><el-input v-model="config.poolEnd" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item label="子网掩码"><el-input v-model="config.subnetMask" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item label="默认网关"><el-input v-model="config.gateway" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item label="DNS 服务器"><el-input v-model="config.dnsServers" class="mono" style="width: 210px" /></el-form-item>
          <el-form-item label="域名"><el-input v-model="config.domainName" class="mono" style="width: 140px" /></el-form-item>
          <el-form-item label="NTP 服务器"><el-input v-model="config.ntpServers" class="mono" style="width: 160px" /></el-form-item>
          <el-form-item label="租期 / T1 / T2">
            <el-input-number v-model="config.leaseSec" :min="10" :controls="false" style="width: 68px" />
            <span style="margin: 0 3px">/</span>
            <el-input-number v-model="config.t1Sec" :min="1" :controls="false" style="width: 64px" />
            <span style="margin: 0 3px">/</span>
            <el-input-number v-model="config.t2Sec" :min="1" :controls="false" style="width: 64px" />
          </el-form-item>
          <el-form-item label="权威模式"><el-switch v-model="config.authoritative" active-text="发 NAK" inactive-text="静默" /></el-form-item>
        </el-form>
        <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap; gap: 6px">
          <el-checkbox v-model="config.enableL2" :disabled="running" size="small">启用 Npcap L2 全双工收发（绑定选定网卡收请求，单播与 B=1/NAK 广播均经该网卡直发）</el-checkbox>
          <L2AdapterBar v-if="config.enableL2" v-model:adapter="config.l2Adapter" v-model:mac="config.l2Mac" :disabled="running" label="绑定网卡" />
        </div>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          应答路由严格遵循 RFC 2131 §4.1：中继 <code>giaddr:67</code> → <code>DHCPNAK</code> 广播 <code>255.255.255.255:68</code>（经中继时置 <code>B=1</code>） → <code>ciaddr:68</code> 单播 → <code>B=1</code> 广播 <code>255.255.255.255:68</code> → <code>B=0</code> 单播至 <code>chaddr</code>/<code>yiaddr:68</code>。开启 Npcap L2 全双工后，请求抓包与全部单播/广播应答均绑定所选网卡，避免多网卡路由/代理 TUN 或防火墙导致丢包。
        </div>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
