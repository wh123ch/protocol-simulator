<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Search, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('result')

const config = reactive({
  host: '127.0.0.1',
  port: 53,
  transport: 'udp',
  timeoutMs: 3000,
  insecureSkipVerify: true,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  useEdns0: true,
  ednsPayloadSize: 1232,
  recursionDesired: true,
  autoFallbackTcp: true,
  pollEnabled: false,
  pollIntervalMs: 3000,
  defaultName: 'example.local',
  defaultType: 'A',
  defaultClass: 'IN',
})

const status = reactive({
  state: 'stopped',
  connected: false,
  transport: 'udp',
  peer: '',
  lastError: '',
  pollRunning: false,
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const queryForm = reactive({
  name: 'example.local',
  type: 'A',
  class: 'IN',
  reverseIp: '',
})

const latest = ref(null)
const history = ref([])
const rawHex = ref('')
const busy = ref(false)

const isTCPOrDoT = computed(() => config.transport === 'tcp' || config.transport === 'dot')

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return config.transport === 'udp' ? tr('UDP 就绪', 'UDP Ready') : tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('已停止', 'Stopped')
  }
})

const typeOptions = computed(() => [
  { value: 'A', label: 'A (IPv4)' },
  { value: 'AAAA', label: 'AAAA (IPv6)' },
  { value: 'CNAME', label: 'CNAME' },
  { value: 'NS', label: 'NS' },
  { value: 'SOA', label: 'SOA' },
  { value: 'PTR', label: 'PTR' },
  { value: 'MX', label: 'MX' },
  { value: 'TXT', label: 'TXT' },
  { value: 'SRV', label: 'SRV' },
  { value: 'ANY', label: 'ANY' },
])

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || (config.transport === 'dot' ? 853 : 53),
    timeoutMs: Number(config.timeoutMs) || 3000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    ednsPayloadSize: Number(config.ednsPayloadSize) || 1232,
    pollIntervalMs: Number(config.pollIntervalMs) || 3000,
    defaultName: queryForm.name || config.defaultName,
    defaultType: queryForm.type || config.defaultType,
    defaultClass: queryForm.class || config.defaultClass,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.latest !== undefined) latest.value = s.latest
  if (Array.isArray(s.history)) history.value = s.history
  if (includeConfig && s.config) {
    Object.assign(config, s.config)
    if (s.config.defaultName) queryForm.name = s.config.defaultName
    if (s.config.defaultType) queryForm.type = s.config.defaultType
    if (s.config.defaultClass) queryForm.class = s.config.defaultClass
  }
}

async function doQuery() {
  busy.value = true
  try {
    const r = await invoke('query', {
      name: queryForm.name.trim(),
      type: queryForm.type,
      class: queryForm.class,
      rd: Boolean(config.recursionDesired),
      useEdns0: Boolean(config.useEdns0),
      ednsPayloadSize: Number(config.ednsPayloadSize) || 1232,
    })
    applySnap(r, false)
    tab.value = 'result'
    const res = r?.result
    if (res?.error) ElMessage.warning(res.error)
    else if (res) ElMessage.success(`${res.rcodeName} (${(res.answers || []).length} AN, ${Number(res.latencyMs || 0).toFixed(2)} ms)`)
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    busy.value = false
  }
}

async function convertReverse() {
  const ip = queryForm.reverseIp.trim()
  if (!ip) return ElMessage.warning(tr('请输入 IPv4 或 IPv6 地址', 'Enter an IPv4 or IPv6 address'))
  try {
    const r = await invoke('reverse_name', { ip })
    if (r?.name) {
      queryForm.name = r.name
      queryForm.type = 'PTR'
      ElMessage.success(tr('已转换为反向解析域名并切换为 PTR', 'Converted to reverse domain and switched to PTR'))
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

async function togglePoll(enabled) {
  try {
    config.pollEnabled = Boolean(enabled)
    applySnap(await invoke('set_poll', { enabled: Boolean(enabled), intervalMs: Number(config.pollIntervalMs) || 3000 }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearHistory() {
  try { applySnap(await invoke('clear_history'), false) } catch {}
}

async function sendRaw() {
  try {
    applySnap(await invoke('send_raw', { hex: rawHex.value }), false)
    ElMessage.success(tr('原始 DNS 报文已发送', 'Raw DNS packet sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function rcodeTagType(name) {
  if (name === 'NOERROR') return 'success'
  if (name === 'NXDOMAIN' || name === 'REFUSED') return 'warning'
  return 'danger'
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('dns:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <span v-if="status.lastError" style="color: var(--err); font-size: 12px">{{ status.lastError }}</span>
        <el-button v-if="isTCPOrDoT" size="small" :icon="Refresh" :disabled="!running" style="margin-left: auto" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
      <el-form inline label-width="104px" style="margin-top: 8px">
        <el-form-item :label="tr('目标地址', 'Target Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item :label="tr('传输协议', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 106px" @change="(v) => { if (v === 'dot' && config.port === 53) config.port = 853; else if (v !== 'dot' && config.port === 853) config.port = 53 }">
            <el-option value="udp" label="UDP" />
            <el-option value="tcp" label="TCP" />
            <el-option value="dot" label="DoT (TLS)" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item :label="tr('超时(ms)', 'Timeout (ms)')"><el-input-number v-model="config.timeoutMs" :min="200" :max="30000" :step="200" :controls="false" style="width: 72px" /></el-form-item>
        <el-form-item v-if="config.transport === 'dot'" :label="tr('跳过验签', 'Skip Verify')"><el-checkbox v-model="config.insecureSkipVerify" :disabled="running" /></el-form-item>
        <el-form-item label="EDNS0"><el-checkbox v-model="config.useEdns0" /></el-form-item>
        <el-form-item v-if="config.useEdns0" :label="tr('载荷(B)', 'Payload(B)')"><el-input-number v-model="config.ednsPayloadSize" :min="512" :max="4096" :controls="false" style="width: 68px" /></el-form-item>
        <el-form-item label="RD"><el-checkbox v-model="config.recursionDesired" /></el-form-item>
        <el-form-item v-if="config.transport === 'udp'" :label="tr('TC 回退 TCP', 'TC->TCP')"><el-checkbox v-model="config.autoFallbackTcp" /></el-form-item>
        <template v-if="isTCPOrDoT">
          <el-form-item :label="tr('自动重连', 'Auto Reconn.')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
          <el-form-item :label="tr('重连间隔', 'Interval(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 94px" /></el-form-item>
        </template>
      </el-form>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px">
        <el-input v-model="queryForm.name" class="mono" style="flex: 1; min-width: 210px" :placeholder="tr('查询域名，如 example.local', 'Domain name, e.g. example.local')" @keyup.enter="doQuery" />
        <el-select v-model="queryForm.type" style="width: 118px">
          <el-option v-for="o in typeOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
        <el-select v-model="queryForm.class" style="width: 78px">
          <el-option value="IN" label="IN" />
          <el-option value="CH" label="CH" />
          <el-option value="HS" label="HS" />
        </el-select>
        <el-button type="primary" :icon="Search" :loading="busy" :disabled="!running" @click="doQuery">{{ tr('发送查询', 'Query') }}</el-button>
        <el-input-number v-model="config.pollIntervalMs" :min="200" :max="3600000" :step="500" size="small" style="width: 102px" />
        <el-switch :model-value="status.pollRunning" :disabled="!running" :active-text="tr('周期', 'Poll')" @change="togglePoll" />
      </div>
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-top: 6px">
        <span class="muted" style="font-size: 12px">{{ tr('反向解析助手：', 'Reverse Helper:') }}</span>
        <el-input v-model="queryForm.reverseIp" class="mono" size="small" style="width: 240px" :placeholder="tr('输入 IPv4 或 IPv6，如 192.168.1.100', 'IPv4 or IPv6, e.g. 192.168.1.100')" @keyup.enter="convertReverse" />
        <el-button size="small" @click="convertReverse">{{ tr('转为 PTR 域名', 'Convert to PTR') }}</el-button>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('查询结果', 'Query Result')" name="result">
        <div v-if="latest" style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
            <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px" class="mono">
              <el-tag :type="rcodeTagType(latest.rcodeName)" size="small">{{ latest.rcodeText || latest.rcodeName }}</el-tag>
              <span>ID=0x{{ Number(latest.id || 0).toString(16).toUpperCase().padStart(4, '0') }}</span>
              <span>{{ latest.transport }}<template v-if="latest.fallbackUsed"> (TC→TCP)</template></span>
              <span>AA={{ latest.aa ? 1 : 0 }} TC={{ latest.tc ? 1 : 0 }} RD={{ latest.rd ? 1 : 0 }} RA={{ latest.ra ? 1 : 0 }}</span>
              <span v-if="latest.edns">EDNS={{ latest.ednsPayload }}</span>
              <span>{{ Number(latest.latencyMs || 0).toFixed(2) }} ms</span>
            </div>
            <el-alert v-if="latest.error" type="error" :title="latest.error" show-icon :closable="false" style="margin-top: 6px" />
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr(`Answer 应答段（${(latest.answers || []).length}）`, `Answer Section (${(latest.answers || []).length})`) }}</div>
            <el-table :data="latest.answers || []" border stripe size="small" :empty-text="tr('无应答记录', 'No answer records')">
              <el-table-column prop="name" :label="tr('域名', 'Name')" min-width="190" class-name="mono" />
              <el-table-column prop="type" :label="tr('类型', 'Type')" width="78" align="center" class-name="mono" />
              <el-table-column prop="class" label="Class" width="68" align="center" class-name="mono" />
              <el-table-column prop="ttl" label="TTL" width="76" align="right" class-name="mono" />
              <el-table-column :label="tr('值 (RDATA)', 'Value (RDATA)')" min-width="240" class-name="mono">
                <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ row.value }}</div></template>
              </el-table-column>
            </el-table>
          </div>

          <div v-if="(latest.authority || []).length" class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr(`Authority 授权段（${latest.authority.length}）`, `Authority Section (${latest.authority.length})`) }}</div>
            <el-table :data="latest.authority" border stripe size="small">
              <el-table-column prop="name" :label="tr('域名', 'Name')" min-width="180" class-name="mono" />
              <el-table-column prop="type" :label="tr('类型', 'Type')" width="78" align="center" class-name="mono" />
              <el-table-column prop="ttl" label="TTL" width="76" align="right" class-name="mono" />
              <el-table-column :label="tr('值', 'Value')" min-width="240" class-name="mono">
                <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ row.value }}</div></template>
              </el-table-column>
            </el-table>
          </div>

          <div v-if="(latest.additional || []).length" class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr(`Additional 附加段（${latest.additional.length}）`, `Additional Section (${latest.additional.length})`) }}</div>
            <el-table :data="latest.additional" border stripe size="small">
              <el-table-column prop="name" :label="tr('域名', 'Name')" min-width="180" class-name="mono" />
              <el-table-column prop="type" :label="tr('类型', 'Type')" width="78" align="center" class-name="mono" />
              <el-table-column prop="ttl" label="TTL" width="76" align="right" class-name="mono" />
              <el-table-column :label="tr('值', 'Value')" min-width="240" class-name="mono">
                <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ row.value }}</div></template>
              </el-table-column>
            </el-table>
          </div>
        </div>
        <div v-else class="muted" style="padding: 18px">{{ tr('连接后输入域名并点击「发送查询」查看解析结果', 'Connect, enter a domain name, and click Query to inspect records') }}</div>
      </el-tab-pane>

      <el-tab-pane :label="tr(`查询历史 (${history.length})`, `History (${history.length})`)" name="history">
        <div style="display: flex; justify-content: flex-end; margin-bottom: 6px">
          <el-button size="small" :icon="Delete" @click="clearHistory">{{ tr('清空历史', 'Clear History') }}</el-button>
        </div>
        <el-table :data="history" border stripe size="small" max-height="290" :empty-text="tr('暂无查询历史', 'No query history')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
          <el-table-column prop="transport" :label="tr('传输', 'Proto')" width="84" align="center" class-name="mono" />
          <el-table-column prop="qname" :label="tr('域名', 'QNAME')" min-width="190" class-name="mono" />
          <el-table-column prop="qtype" :label="tr('类型', 'Type')" width="72" align="center" class-name="mono" />
          <el-table-column label="RCODE" width="100" align="center">
            <template #default="{ row }"><el-tag :type="rcodeTagType(row.rcodeName)" size="small">{{ row.rcodeName || 'ERR' }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('应答数', 'AN')" width="66" align="right" class-name="mono">
            <template #default="{ row }">{{ (row.answers || []).length }}</template>
          </el-table-column>
          <el-table-column :label="tr('耗时(ms)', 'Lat(ms)')" width="84" align="right" class-name="mono">
            <template #default="{ row }">{{ Number(row.latencyMs || 0).toFixed(2) }}</template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始报文 (HEX)', 'Raw Packet (HEX)')" name="raw">
        <div class="section-card">
          <div class="section-title">{{ tr('发送原始 DNS 线格式报文（TCP/DoT 自动加 2B 大端长度头）', 'Send Raw DNS Wire Packet (TCP/DoT auto-prefixes 2B BE length)') }}</div>
          <div style="display: flex; gap: 8px; margin-bottom: 8px">
            <el-input v-model="rawHex" class="mono" :placeholder="tr('如查询 example.local A: 00 01 01 00 00 01 00 00 00 00 00 00 07 65 78 61 6D 70 6C 65 05 6C 6F 63 61 6C 00 00 01 00 01', 'e.g. example.local A: 00 01 01 00 00 01 00 00 00 00 00 00 07 65 78 61 6D 70 6C 65 05 6C 6F 63 61 6C 00 00 01 00 01')" />
            <el-button type="primary" :icon="Promotion" :disabled="!running" @click="sendRaw">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
