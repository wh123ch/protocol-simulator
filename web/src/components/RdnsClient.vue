<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Search, Delete, Promotion, CircleCheck, Grid } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('ptr')

const config = reactive({
  host: '127.0.0.1',
  port: 53,
  transport: 'udp',
  timeoutMs: 3000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  useEdns0: true,
  ednsPayloadSize: 1232,
  recursionDesired: true,
  autoFallbackTcp: true,
  forwardHost: '',
  forwardPort: 0,
  defaultIP: '192.168.1.10',
})

const status = reactive({
  state: 'stopped',
  connected: false,
  transport: 'udp',
  peer: '',
  lastError: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const queryInput = ref('192.168.1.10')
const queryType = ref('PTR')
const convertedHint = ref('')
const batchSpec = ref('192.168.1.10-192.168.1.20, 192.0.2.129')
const batchMax = ref(64)
const rawHex = ref('')
const busy = ref(false)

const latestPTR = ref(null)
const latestFCrDNS = ref(null)
const latestBatch = ref(null)
const ptrHistory = ref([])
const fcrdnsHistory = ref([])

const isTCP = computed(() => config.transport === 'tcp')

const qtypeOptions = computed(() => [
  { value: 'PTR', label: 'PTR' },
  { value: 'CNAME', label: 'CNAME' },
  { value: 'SOA', label: 'SOA' },
  { value: 'NS', label: 'NS' },
  { value: 'ANY', label: 'ANY' },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return config.transport === 'udp' ? tr('UDP 就绪', 'UDP Ready') : tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('已停止', 'Stopped')
  }
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 53,
    timeoutMs: Number(config.timeoutMs) || 3000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    ednsPayloadSize: Number(config.ednsPayloadSize) || 1232,
    forwardHost: config.forwardHost.trim(),
    forwardPort: Number(config.forwardPort) || 0,
    defaultIP: queryInput.value.trim() || config.defaultIP,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.latestPTR !== undefined) latestPTR.value = s.latestPTR
  if (s.latestFCrDNS !== undefined) latestFCrDNS.value = s.latestFCrDNS
  if (s.latestBatch !== undefined) latestBatch.value = s.latestBatch
  if (Array.isArray(s.ptrHistory)) ptrHistory.value = s.ptrHistory
  if (Array.isArray(s.fcrdnsHistory)) fcrdnsHistory.value = s.fcrdnsHistory
  if (includeConfig && s.config) {
    Object.assign(config, s.config)
    if (s.config.defaultIP) queryInput.value = s.config.defaultIP
  }
}

async function convertHint() {
  const val = queryInput.value.trim()
  if (!val) return
  try {
    const r = await invoke('convert_ip', { value: val })
    if (r?.reverseName) {
      convertedHint.value = `${r.ip} (${r.family}${r.classless ? ' / RFC 2317' : ''}) ↔ ${r.reverseName}`
    }
  } catch (e) {
    ElMessage.warning(formatError(e))
  }
}

async function doLookupPTR() {
  busy.value = true
  try {
    const r = await invoke('lookup_ptr', { input: queryInput.value.trim(), type: queryType.value })
    applySnap(r, false)
    tab.value = 'ptr'
    const res = r?.result
    if (res?.reverseName) convertedHint.value = `${res.ip || res.input} ↔ ${res.reverseName}`
    if (res?.error) ElMessage.warning(res.error)
    else if (res) ElMessage.success(`${res.rcodeName}: ${(res.ptrTargets || []).join(', ') || tr('无 PTR', 'no PTR')} (${Number(res.latencyMs || 0).toFixed(2)} ms)`)
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    busy.value = false
  }
}

async function doVerifyFCrDNS() {
  busy.value = true
  try {
    const r = await invoke('verify_fcrdns', { ip: queryInput.value.trim() })
    applySnap(r, false)
    tab.value = 'fcrdns'
    const fc = r?.fcrdns
    if (fc) {
      if (fc.status === 'PASS') ElMessage.success(fc.statusText || fc.message)
      else ElMessage.warning(fc.statusText || fc.message)
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    busy.value = false
  }
}

async function doBatchScan() {
  busy.value = true
  try {
    const r = await invoke('batch_scan', { spec: batchSpec.value.trim(), maxCount: Number(batchMax.value) || 64 })
    applySnap(r, false)
    tab.value = 'batch'
    const b = r?.batch
    if (b) ElMessage.success(tr(`扫描完成：共 ${b.total}，命中 ${b.found}，委派 ${b.delegated}`, `Scan done: ${b.total} total, ${b.found} found, ${b.delegated} delegated`))
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    busy.value = false
  }
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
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

function fcrdnsAlertType(st) {
  if (st === 'PASS') return 'success'
  if (st === 'MISMATCH' || st === 'NO_FORWARD') return 'warning'
  return 'error'
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('rdns:client', (p) => applySnap(p, false)))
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
        <el-button v-if="isTCP" size="small" :icon="Refresh" :disabled="!running" style="margin-left: auto" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
      <el-form inline label-width="108px" style="margin-top: 8px">
        <el-form-item :label="tr('目标地址', 'Target Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 130px" /></el-form-item>
        <el-form-item :label="tr('传输协议', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 96px">
            <el-option value="udp" label="UDP" />
            <el-option value="tcp" label="TCP" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item :label="tr('超时(ms)', 'Timeout (ms)')"><el-input-number v-model="config.timeoutMs" :min="200" :max="30000" :step="200" :controls="false" style="width: 70px" /></el-form-item>
        <el-form-item label="EDNS0"><el-checkbox v-model="config.useEdns0" /></el-form-item>
        <el-form-item v-if="config.useEdns0" :label="tr('载荷(B)', 'Payload(B)')"><el-input-number v-model="config.ednsPayloadSize" :min="512" :max="4096" :controls="false" style="width: 68px" /></el-form-item>
        <el-form-item label="RD"><el-checkbox v-model="config.recursionDesired" /></el-form-item>
        <el-form-item v-if="config.transport === 'udp'" :label="tr('TC 回退 TCP', 'TC->TCP')"><el-checkbox v-model="config.autoFallbackTcp" /></el-form-item>
        <template v-if="isTCP">
          <el-form-item :label="tr('自动重连', 'Auto Reconn.')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
          <el-form-item :label="tr('重连间隔', 'Interval(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 94px" /></el-form-item>
        </template>
        <el-form-item :label="tr('正向DNS(可选)', 'Fwd DNS(opt.)')"><el-input v-model="config.forwardHost" class="mono" style="width: 124px" :placeholder="tr('默认同服务端', 'Default: same')" /></el-form-item>
        <el-form-item :label="tr('正向端口', 'Fwd Port')"><el-input-number v-model="config.forwardPort" :min="0" :max="65535" :controls="false" style="width: 68px" /></el-form-item>
      </el-form>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px">
        <el-input v-model="queryInput" class="mono" style="flex: 1; min-width: 230px" :placeholder="tr('输入 IPv4/IPv6 或反向域名（自动转换）', 'IPv4/IPv6 or reverse name (auto-converts)')" @keyup.enter="doLookupPTR" />
        <el-select v-model="queryType" style="width: 98px">
          <el-option v-for="o in qtypeOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
        <el-button size="small" @click="convertHint">{{ tr('双向转换', 'Convert') }}</el-button>
        <el-button type="primary" :icon="Search" :loading="busy" :disabled="!running" @click="doLookupPTR">{{ tr('PTR 反查', 'PTR Lookup') }}</el-button>
        <el-button type="success" :icon="CircleCheck" :loading="busy" :disabled="!running" @click="doVerifyFCrDNS">{{ tr('FCrDNS 校验', 'FCrDNS Verify') }}</el-button>
      </div>
      <div v-if="convertedHint" class="muted mono" style="font-size: 11px; margin-top: 4px; word-break: break-all">{{ convertedHint }}</div>
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-top: 6px">
        <span class="muted" style="font-size: 12px">{{ tr('批量 IP 段扫描：', 'Batch IP Scan:') }}</span>
        <el-input v-model="batchSpec" class="mono" size="small" style="flex: 1; min-width: 220px" :placeholder="tr('CIDR / 短横线范围 / 逗号列表，如 192.168.1.10-20, 192.0.2.128/30', 'CIDR / dash range / list, e.g. 192.168.1.10-20, 192.0.2.128/30')" @keyup.enter="doBatchScan" />
        <el-input-number v-model="batchMax" :min="1" :max="256" size="small" style="width: 84px" />
        <el-button size="small" :icon="Grid" :loading="busy" :disabled="!running" @click="doBatchScan">{{ tr('批量反查', 'Batch Scan') }}</el-button>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('PTR 解析结果', 'PTR Result')" name="ptr">
        <div v-if="latestPTR" style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
            <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px" class="mono">
              <el-tag :type="rcodeTagType(latestPTR.rcodeName)" size="small">{{ latestPTR.rcodeText || latestPTR.rcodeName }}</el-tag>
              <el-tag v-if="latestPTR.delegated" size="small" type="warning">RFC 2317</el-tag>
              <span v-if="latestPTR.ip">IP={{ latestPTR.ip }}</span>
              <span>{{ latestPTR.transport }}<template v-if="latestPTR.fallbackUsed"> (TC→TCP)</template></span>
              <span>AA={{ latestPTR.aa ? 1 : 0 }} TC={{ latestPTR.tc ? 1 : 0 }} RD={{ latestPTR.rd ? 1 : 0 }}</span>
              <span>{{ Number(latestPTR.latencyMs || 0).toFixed(2) }} ms</span>
            </div>
            <div class="muted mono" style="font-size: 11px; margin-top: 4px; word-break: break-all">{{ latestPTR.reverseName }}</div>
            <el-alert v-if="latestPTR.error" type="error" :title="latestPTR.error" show-icon :closable="false" style="margin-top: 6px" />
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr(`Answer 应答段（${(latestPTR.answers || []).length}）`, `Answer Section (${(latestPTR.answers || []).length})`) }}</div>
            <el-table :data="latestPTR.answers || []" border stripe size="small" :empty-text="tr('无应答记录', 'No answer records')">
              <el-table-column prop="ip" :label="tr('解析 IP', 'Parsed IP')" width="132" class-name="mono" />
              <el-table-column prop="name" :label="tr('域名', 'Name')" min-width="210" class-name="mono">
                <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ row.name }}</div></template>
              </el-table-column>
              <el-table-column prop="type" :label="tr('类型', 'Type')" width="78" align="center" class-name="mono" />
              <el-table-column prop="ttl" label="TTL" width="70" align="right" class-name="mono" />
              <el-table-column :label="tr('值 (PTR/CNAME/SOA)', 'Value (PTR/CNAME/SOA)')" min-width="220" class-name="mono">
                <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ row.value }}</div></template>
              </el-table-column>
            </el-table>
          </div>

          <div v-if="(latestPTR.authority || []).length" class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr(`Authority 授权段（${latestPTR.authority.length}）`, `Authority Section (${latestPTR.authority.length})`) }}</div>
            <el-table :data="latestPTR.authority" border stripe size="small">
              <el-table-column prop="name" :label="tr('域名', 'Name')" min-width="195" class-name="mono" />
              <el-table-column prop="type" :label="tr('类型', 'Type')" width="76" align="center" class-name="mono" />
              <el-table-column prop="ttl" label="TTL" width="70" align="right" class-name="mono" />
              <el-table-column :label="tr('值', 'Value')" min-width="220" class-name="mono">
                <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ row.value }}</div></template>
              </el-table-column>
            </el-table>
          </div>
        </div>
        <div v-else class="muted" style="padding: 18px">{{ tr('连接后输入 IP 地址并点击「PTR 反查」', 'Connect, enter an IP address, and click PTR Lookup') }}</div>
      </el-tab-pane>

      <el-tab-pane :label="tr('FCrDNS 校验', 'FCrDNS Verify')" name="fcrdns">
        <div v-if="latestFCrDNS" style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <el-alert :type="fcrdnsAlertType(latestFCrDNS.status)" :title="`${latestFCrDNS.statusText} — ${latestFCrDNS.message}`" show-icon :closable="false" />
          <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
            <div class="mono" style="display: flex; flex-wrap: wrap; gap: 14px; font-size: 12px">
              <span><b>IP:</b> {{ latestFCrDNS.ip }} ({{ latestFCrDNS.family }})</span>
              <span><b>PTR Server:</b> {{ latestFCrDNS.ptrServer }}</span>
              <span><b>Forward Server:</b> {{ latestFCrDNS.forwardServer }} ({{ latestFCrDNS.forwardType }})</span>
              <el-tag v-if="latestFCrDNS.delegated" size="small" type="warning">RFC 2317</el-tag>
              <span><b>Latency:</b> {{ Number(latestFCrDNS.latencyMs || 0).toFixed(2) }} ms</span>
            </div>
            <div class="muted mono" style="font-size: 11px; margin-top: 4px; word-break: break-all">{{ latestFCrDNS.reverseName }}</div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('正向核验明细 (PTR → A/AAAA == IP)', 'Forward Check Steps (PTR → A/AAAA == IP)') }}</div>
            <el-table :data="latestFCrDNS.forwardChecks || []" border stripe size="small" :empty-text="tr('未获取到 PTR 主机名，无法执行正向核验', 'No PTR hostnames returned')">
              <el-table-column prop="hostname" :label="tr('PTR 主机名', 'PTR Hostname')" min-width="195" class-name="mono" />
              <el-table-column prop="queryType" :label="tr('类型', 'Type')" width="70" align="center" class-name="mono" />
              <el-table-column prop="rcodeName" label="RCODE" width="96" align="center" class-name="mono" />
              <el-table-column :label="tr('正向返回 IP', 'Forward IPs')" min-width="190" class-name="mono">
                <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ (row.forwardIPs || []).join(', ') || row.error || '—' }}</div></template>
              </el-table-column>
              <el-table-column :label="tr('一致', 'Match')" width="84" align="center">
                <template #default="{ row }">
                  <el-tag :type="row.matched ? 'success' : 'danger'" size="small">{{ row.matched ? tr('通过', 'PASS') : tr('不符', 'FAIL') }}</el-tag>
                </template>
              </el-table-column>
            </el-table>
          </div>
        </div>
        <div v-else class="muted" style="padding: 18px">{{ tr('点击「FCrDNS 校验」执行 IP → PTR → A/AAAA 闭环验证', 'Click FCrDNS Verify to validate IP → PTR → A/AAAA consistency') }}</div>
      </el-tab-pane>

      <el-tab-pane :label="tr('批量扫描结果', 'Batch Scan')" name="batch">
        <div v-if="latestBatch" style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="stat-grid">
            <div class="stat-card"><div class="stat-label">{{ tr('扫描总数', 'Total') }}</div><div class="stat-val mono">{{ latestBatch.total }}</div></div>
            <div class="stat-card"><div class="stat-label">{{ tr('命中 PTR', 'Found') }}</div><div class="stat-val ok mono">{{ latestBatch.found }}</div></div>
            <div class="stat-card"><div class="stat-label">RFC 2317</div><div class="stat-val warn mono">{{ latestBatch.delegated }}</div></div>
            <div class="stat-card"><div class="stat-label">NXDOMAIN / ERR</div><div class="stat-val mono" :class="latestBatch.errors > 0 ? 'err' : ''">{{ latestBatch.nxdomain }} / {{ latestBatch.errors }}</div></div>
          </div>
          <el-table :data="latestBatch.items || []" border stripe size="small" max-height="260">
            <el-table-column prop="ip" label="IP" width="136" class-name="mono" />
            <el-table-column prop="rcodeName" label="RCODE" width="96" align="center">
              <template #default="{ row }"><el-tag :type="rcodeTagType(row.rcodeName)" size="small">{{ row.rcodeName || 'ERR' }}</el-tag></template>
            </el-table-column>
            <el-table-column :label="tr('委派', '2317')" width="68" align="center">
              <template #default="{ row }"><el-tag v-if="row.delegated" size="small" type="warning">Y</el-tag><span v-else class="muted">—</span></template>
            </el-table-column>
            <el-table-column :label="tr('PTR 主机名', 'PTR Targets')" min-width="220" class-name="mono">
              <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ (row.ptrTargets || []).join(', ') || row.error || '—' }}</div></template>
            </el-table-column>
            <el-table-column :label="tr('耗时(ms)', 'Lat(ms)')" width="84" align="right" class-name="mono">
              <template #default="{ row }">{{ Number(row.latencyMs || 0).toFixed(2) }}</template>
            </el-table-column>
          </el-table>
        </div>
        <div v-else class="muted" style="padding: 18px">{{ tr('输入 IP 段或 CIDR 后点击「批量反查」', 'Enter an IP range or CIDR and click Batch Scan') }}</div>
      </el-tab-pane>

      <el-tab-pane :label="tr(`查询历史 (${ptrHistory.length})`, `History (${ptrHistory.length})`)" name="history">
        <div style="display: flex; justify-content: flex-end; margin-bottom: 6px">
          <el-button size="small" :icon="Delete" @click="clearHistory">{{ tr('清空历史', 'Clear History') }}</el-button>
        </div>
        <el-table :data="ptrHistory" border stripe size="small" max-height="270" :empty-text="tr('暂无历史记录', 'No history')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
          <el-table-column prop="transport" :label="tr('传输', 'Proto')" width="80" align="center" class-name="mono" />
          <el-table-column prop="ip" label="IP" width="136" class-name="mono" />
          <el-table-column prop="rcodeName" label="RCODE" width="96" align="center">
            <template #default="{ row }"><el-tag :type="rcodeTagType(row.rcodeName)" size="small">{{ row.rcodeName || 'ERR' }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('PTR 目标', 'PTR Targets')" min-width="210" class-name="mono">
            <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ (row.ptrTargets || []).join(', ') || row.error || '—' }}</div></template>
          </el-table-column>
          <el-table-column :label="tr('耗时(ms)', 'Lat(ms)')" width="84" align="right" class-name="mono">
            <template #default="{ row }">{{ Number(row.latencyMs || 0).toFixed(2) }}</template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 DNS (HEX)', 'Raw DNS (HEX)')" name="raw">
        <div class="section-card">
          <div class="section-title">{{ tr('发送原始 DNS 线格式报文（TCP 自动加 2B 大端长度头）', 'Send Raw DNS Wire Packet (TCP auto-prefixes 2B BE length)') }}</div>
          <div style="display: flex; gap: 8px; margin-bottom: 8px">
            <el-input v-model="rawHex" class="mono" :placeholder="tr('如 PTR 192.168.1.10: 00 01 01 00 00 01 00 00 00 00 00 00 02 31 30 01 31 03 31 36 38 03 31 39 32 07 69 6E 2D 61 64 64 72 04 61 72 70 61 00 00 0C 00 01', 'e.g. PTR 192.168.1.10 hex bytes')" />
            <el-button type="primary" :icon="Promotion" :disabled="!running" @click="sendRaw">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
