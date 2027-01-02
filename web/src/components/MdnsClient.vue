<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Search, Delete, Promotion, Refresh, Aim } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('services')

const config = reactive({
  host: '127.0.0.1',
  port: 5353,
  multicastEnabled: false,
  multicastAddr: '224.0.0.251',
  multicastInterface: '',
  localBindHost: '127.0.0.1',
  timeoutMs: 1500,
  defaultQU: false,
  defaultQueryName: 'protosim.local.',
  defaultQueryType: 'A',
  defaultServiceType: '_http._tcp.local.',
})

const status = reactive({
  state: 'stopped',
  connected: false,
  multicast: false,
  peer: '',
  localAddr: '',
  lastError: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
  announcesSeen: 0,
  goodbyesSeen: 0,
  cacheFlushCount: 0,
  cachedRecords: 0,
  cachedServices: 0,
})

const serviceTypes = ref([])
const services = ref([])
const records = ref([])
const latestResult = ref(null)
const history = ref([])

const serviceTypeInput = ref('_http._tcp.local.')
const queryName = ref('protosim.local.')
const queryType = ref('A')
const useQU = ref(false)
const rawHex = ref('00 00 00 00 00 01 00 00 00 00 00 00 09 5F 73 65 72 76 69 63 65 73 07 5F 64 6E 73 2D 73 64 04 5F 75 64 70 05 6C 6F 63 61 6C 00 00 0C 00 01')
const busy = ref(false)

const qtypeOptions = computed(() => [
  { value: 'A', label: 'A' },
  { value: 'AAAA', label: 'AAAA' },
  { value: 'PTR', label: 'PTR' },
  { value: 'SRV', label: 'SRV' },
  { value: 'TXT', label: 'TXT' },
  { value: 'ANY', label: 'ANY' },
])

const presetServices = ['_http._tcp.local.', '_ipp._tcp.local.', '_modbus._tcp.local.']

const statusLabel = computed(() => {
  if (status.state === 'connected') {
    return config.multicastEnabled ? tr('组播就绪', 'Multicast Ready') : tr('UDP 回环就绪', 'UDP Loopback Ready')
  }
  return tr('已停止', 'Stopped')
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 5353,
    timeoutMs: Number(config.timeoutMs) || 1500,
    defaultQU: Boolean(useQU.value),
    defaultQueryName: queryName.value.trim() || 'protosim.local.',
    defaultQueryType: queryType.value || 'A',
    defaultServiceType: serviceTypeInput.value.trim() || '_http._tcp.local.',
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.serviceTypes)) serviceTypes.value = s.serviceTypes
  if (Array.isArray(s.services)) services.value = s.services
  if (Array.isArray(s.records)) records.value = s.records
  if (s.latestResult !== undefined) latestResult.value = s.latestResult
  if (Array.isArray(s.history)) history.value = s.history
  if (includeConfig && s.config) {
    Object.assign(config, s.config)
    useQU.value = Boolean(s.config.defaultQU)
    if (s.config.defaultQueryName) queryName.value = s.config.defaultQueryName
    if (s.config.defaultQueryType) queryType.value = s.config.defaultQueryType
    if (s.config.defaultServiceType) serviceTypeInput.value = s.config.defaultServiceType
  }
}

async function doBrowseTypes() {
  busy.value = true
  try {
    const r = await invoke('browse_types', { qu: useQU.value })
    applySnap(r, false)
    const res = r?.result
    if (res?.timedOut) ElMessage.warning(tr('枚举超时，未收到应答', 'Enumeration timed out'))
    else ElMessage.success(tr(`发现 ${r.serviceTypes?.length ?? 0} 个服务类型`, `Discovered ${r.serviceTypes?.length ?? 0} service types`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doBrowseService(st = '') {
  const target = (st || serviceTypeInput.value).trim()
  if (!target) return
  serviceTypeInput.value = target
  busy.value = true
  try {
    const r = await invoke('browse_service', { serviceType: target, qu: useQU.value })
    applySnap(r, false)
    tab.value = 'services'
    const res = r?.result
    if (res?.timedOut) ElMessage.warning(tr(`浏览 ${target} 超时`, `Browse ${target} timed out`))
    else ElMessage.success(tr(`收到 ${res?.answers?.length ?? 0} 条应答，附加 ${res?.additional?.length ?? 0} 条`, `Received ${res?.answers?.length ?? 0} answers, ${res?.additional?.length ?? 0} additional`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doResolve(instanceFQDN) {
  busy.value = true
  try {
    const r = await invoke('resolve_service', { instance: instanceFQDN, qu: useQU.value })
    applySnap(r, false)
    ElMessage.success(tr(`已解析 ${instanceFQDN}`, `Resolved ${instanceFQDN}`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doQuery() {
  busy.value = true
  try {
    const r = await invoke('query', { name: queryName.value.trim(), type: queryType.value, qu: useQU.value })
    applySnap(r, false)
    tab.value = 'result'
    const res = r?.result
    if (res?.timedOut) ElMessage.warning(tr('查询超时（无匹配或被静默丢弃）', 'Query timed out (no match or dropped)'))
    else ElMessage.success(tr(`查询完成：AN=${res?.answers?.length ?? 0} AR=${res?.additional?.length ?? 0} (${Number(res?.latencyMs || 0).toFixed(2)} ms)`, `Done: AN=${res?.answers?.length ?? 0} AR=${res?.additional?.length ?? 0} (${Number(res?.latencyMs || 0).toFixed(2)} ms)`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function clearCache() {
  try {
    applySnap(await invoke('clear_cache'), false)
    ElMessage.success(tr('已清空发现缓存', 'Discovery cache cleared'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  try {
    applySnap(await invoke('send_raw', { hex: rawHex.value }), false)
    ElMessage.success(tr('原始 mDNS 报文已发送', 'Raw mDNS packet sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('mdns:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running: status.state === 'connected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <span class="muted mono" style="font-size: 12px">
          TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }} · Ann={{ status.announcesSeen }} Bye={{ status.goodbyesSeen }} CF={{ status.cacheFlushCount }}
        </span>
        <span v-if="status.localAddr" class="muted mono" style="font-size: 11px">{{ tr('本地', 'Local') }}: {{ status.localAddr }}</span>
        <span v-if="status.lastError" style="color: var(--err); font-size: 12px">{{ status.lastError }}</span>
        <el-button size="small" :icon="Delete" style="margin-left: auto" @click="clearCache">{{ tr('清空缓存', 'Clear Cache') }}</el-button>
      </div>
      <el-form inline label-width="112px" style="margin-top: 8px">
        <el-form-item :label="tr('目标地址', 'Target Host')"><el-input v-model="config.host" :disabled="running || config.multicastEnabled" class="mono" style="width: 126px" /></el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item :label="tr('启用组播', 'Multicast')"><el-switch v-model="config.multicastEnabled" :disabled="running" :active-text="'224.0.0.251'" :inactive-text="tr('回环', 'Loopback')" /></el-form-item>
        <el-form-item v-if="config.multicastEnabled" :label="tr('组播网卡', 'Iface')"><el-input v-model="config.multicastInterface" :disabled="running" class="mono" style="width: 116px" :placeholder="tr('自动', 'Auto')" /></el-form-item>
        <el-form-item :label="tr('超时(ms)', 'Timeout(ms)')"><el-input-number v-model="config.timeoutMs" :min="200" :max="30000" :step="200" :controls="false" style="width: 72px" /></el-form-item>
        <el-form-item :label="tr('QU 单播位(0x8000)', 'QU Bit (0x8000)')"><el-checkbox v-model="useQU" /></el-form-item>
      </el-form>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px">
        <el-button type="primary" :icon="Search" :loading="busy" :disabled="!running" @click="doBrowseTypes">
          {{ tr('枚举全部服务类型 (_services._dns-sd._udp.local.)', 'Enumerate Types (_services._dns-sd._udp.local.)') }}
        </el-button>
        <el-input v-model="serviceTypeInput" class="mono" style="width: 205px" :placeholder="tr('服务类型，如 _http._tcp.local.', 'e.g. _http._tcp.local.')" @keyup.enter="doBrowseService()" />
        <el-button type="success" :loading="busy" :disabled="!running" @click="doBrowseService()">{{ tr('浏览服务', 'Browse Service') }}</el-button>
        <el-tag v-for="ps in presetServices" :key="ps" style="cursor: pointer" size="small" @click="running ? doBrowseService(ps) : (serviceTypeInput = ps)">{{ ps }}</el-tag>
      </div>
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-top: 6px">
        <span class="muted" style="font-size: 12px">{{ tr('直接 .local. 查询：', 'Direct .local. Query:') }}</span>
        <el-input v-model="queryName" class="mono" size="small" style="flex: 1; min-width: 200px" :placeholder="tr('如 protosim.local. 或 printer._ipp._tcp.local.', 'e.g. protosim.local. or printer._ipp._tcp.local.')" @keyup.enter="doQuery" />
        <el-select v-model="queryType" size="small" style="width: 88px">
          <el-option v-for="o in qtypeOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
        <el-button size="small" type="primary" :icon="Aim" :loading="busy" :disabled="!running" @click="doQuery">{{ tr('发送查询', 'Query') }}</el-button>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr(`已发现服务 (${services.length})`, `Discovered Services (${services.length})`)" name="services">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div v-if="serviceTypes.length" class="section-card" style="margin-bottom: 0; padding: 6px 12px">
            <span class="muted" style="font-size: 12px; margin-right: 8px">{{ tr('已枚举服务类型：', 'Discovered Types:') }}</span>
            <el-tag v-for="st in serviceTypes" :key="st" type="success" size="small" style="margin-right: 6px; cursor: pointer" @click="doBrowseService(st)">{{ st }}</el-tag>
          </div>
          <div class="section-card" style="margin-bottom: 0; flex: 1">
            <div class="section-title">
              <span>{{ tr('实时发现缓存（收到 TTL=0 Goodbye 自动移除）', 'Live Discovery Cache (removes entries on TTL=0 Goodbye)') }}</span>
              <span class="muted mono" style="font-size: 11px">{{ tr('记录总数', 'Total RRs') }}: {{ records.length }}</span>
            </div>
            <el-table :data="services" border stripe size="small" max-height="260" :empty-text="tr('尚未发现服务（点击上方枚举或等待 Announce）', 'No services discovered yet (enumerate or wait for Announce)')">
              <el-table-column prop="instanceFQDN" :label="tr('服务实例', 'Instance FQDN')" min-width="220" class-name="mono" />
              <el-table-column :label="tr('主机:端口', 'Host:Port')" min-width="155" class-name="mono">
                <template #default="{ row }">{{ row.hostname ? `${row.hostname}:${row.port}` : '—' }}</template>
              </el-table-column>
              <el-table-column :label="tr('IPv4 / IPv6', 'Addresses')" min-width="165" class-name="mono">
                <template #default="{ row }">
                  <div style="white-space: normal; word-break: break-all">{{ [...(row.ipv4s || []), ...(row.ipv6s || [])].join(' / ') || '—' }}</div>
                </template>
              </el-table-column>
              <el-table-column :label="tr('TXT 属性', 'TXT')" min-width="175" class-name="mono">
                <template #default="{ row }">
                  <div style="white-space: normal; word-break: break-all">{{ (row.txt || []).join('; ') || '—' }}</div>
                </template>
              </el-table-column>
              <el-table-column label="CF" width="60" align="center">
                <template #default="{ row }"><el-tag :type="row.cacheFlushSeen ? 'warning' : 'info'" size="small">{{ row.cacheFlushSeen ? 'CF' : '—' }}</el-tag></template>
              </el-table-column>
              <el-table-column :label="tr('TTL (P/S/T/H)', 'TTL (P/S/T/H)')" width="118" align="center" class-name="mono">
                <template #default="{ row }">{{ row.ptrTTL }}/{{ row.srvTTL }}/{{ row.txtTTL }}/{{ row.hostTTL }}</template>
              </el-table-column>
              <el-table-column :label="tr('操作', 'Action')" width="84" align="center">
                <template #default="{ row }">
                  <el-button link type="primary" size="small" :icon="Refresh" :disabled="!running" @click="doResolve(row.instanceFQDN)">{{ tr('解析', 'Resolve') }}</el-button>
                </template>
              </el-table-column>
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr(`缓存记录 (${records.length})`, `Record Cache (${records.length})`)" name="cache">
        <el-table :data="records" border stripe size="small" max-height="290" :empty-text="tr('缓存为空', 'Cache is empty')">
          <el-table-column prop="name" :label="tr('域名', 'Name')" min-width="210" class-name="mono" />
          <el-table-column prop="type" :label="tr('类型', 'Type')" width="66" align="center" class-name="mono" />
          <el-table-column prop="ttl" label="TTL" width="66" align="right" class-name="mono" />
          <el-table-column label="CF" width="70" align="center">
            <template #default="{ row }"><el-tag :type="row.cacheFlush ? 'warning' : 'info'" size="small">{{ row.cacheFlush ? '0x8000' : tr('共享', 'Shared') }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('值', 'Value')" min-width="220" class-name="mono">
            <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ row.value }}</div></template>
          </el-table-column>
          <el-table-column prop="source" :label="tr('来源', 'Source')" width="136" class-name="mono" />
          <el-table-column prop="seenAt" :label="tr('更新时间', 'Seen At')" width="96" class-name="mono" />
        </el-table>
      </el-tab-pane>

      <el-tab-pane :label="tr('最新查询结果', 'Latest Result')" name="result">
        <div v-if="latestResult" style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
            <div class="mono" style="display: flex; flex-wrap: wrap; gap: 10px; align-items: center">
              <el-tag :type="latestResult.timedOut ? 'warning' : (latestResult.rcode ? 'danger' : 'success')" size="small">{{ latestResult.timedOut ? tr('超时', 'TIMEOUT') : (latestResult.rcodeName || 'OK') }}</el-tag>
              <span>{{ latestResult.queryType }} {{ latestResult.queryName }}</span>
              <el-tag :type="latestResult.qu ? 'warning' : 'info'" size="small">{{ latestResult.qu ? 'QU (0x8000)' : 'QM' }}</el-tag>
              <span>Pkts={{ latestResult.packets }}</span>
              <span>{{ Number(latestResult.latencyMs || 0).toFixed(2) }} ms</span>
            </div>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr(`Answer 段（${(latestResult.answers || []).length}）`, `Answers (${(latestResult.answers || []).length})`) }}</div>
            <el-table :data="latestResult.answers || []" border stripe size="small" :empty-text="tr('无应答记录', 'No answers')">
              <el-table-column prop="name" :label="tr('域名', 'Name')" min-width="200" class-name="mono" />
              <el-table-column prop="type" :label="tr('类型', 'Type')" width="66" align="center" class-name="mono" />
              <el-table-column prop="ttl" label="TTL" width="66" align="right" class-name="mono" />
              <el-table-column label="CF" width="70" align="center">
                <template #default="{ row }"><el-tag :type="row.cacheFlush ? 'warning' : 'info'" size="small">{{ row.cacheFlush ? '0x8000' : tr('共享', 'Shared') }}</el-tag></template>
              </el-table-column>
              <el-table-column :label="tr('值', 'Value')" min-width="220" class-name="mono">
                <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ row.value }}</div></template>
              </el-table-column>
            </el-table>
          </div>
          <div v-if="(latestResult.additional || []).length" class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr(`Additional 段（${latestResult.additional.length}）`, `Additional (${latestResult.additional.length})`) }}</div>
            <el-table :data="latestResult.additional" border stripe size="small">
              <el-table-column prop="name" :label="tr('域名', 'Name')" min-width="200" class-name="mono" />
              <el-table-column prop="type" :label="tr('类型', 'Type')" width="66" align="center" class-name="mono" />
              <el-table-column prop="ttl" label="TTL" width="66" align="right" class-name="mono" />
              <el-table-column label="CF" width="70" align="center">
                <template #default="{ row }"><el-tag :type="row.cacheFlush ? 'warning' : 'info'" size="small">{{ row.cacheFlush ? '0x8000' : tr('共享', 'Shared') }}</el-tag></template>
              </el-table-column>
              <el-table-column :label="tr('值', 'Value')" min-width="220" class-name="mono">
                <template #default="{ row }"><div style="white-space: normal; word-break: break-all">{{ row.value }}</div></template>
              </el-table-column>
            </el-table>
          </div>
        </div>
        <div v-else class="muted" style="padding: 18px">{{ tr('执行枚举或查询后在此查看详细报文记录', 'Run a browse or query to inspect records') }}</div>
      </el-tab-pane>

      <el-tab-pane :label="tr(`查询历史 (${history.length})`, `History (${history.length})`)" name="history">
        <el-table :data="history" border stripe size="small" max-height="280" :empty-text="tr('暂无历史记录', 'No history')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
          <el-table-column prop="queryType" :label="tr('类型', 'Type')" width="68" align="center" class-name="mono" />
          <el-table-column prop="queryName" :label="tr('查询名', 'QNAME')" min-width="210" class-name="mono" />
          <el-table-column label="QU" width="58" align="center">
            <template #default="{ row }"><el-tag :type="row.qu ? 'warning' : 'info'" size="small">{{ row.qu ? 'QU' : 'QM' }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('AN/AR', 'AN/AR')" width="70" align="center" class-name="mono">
            <template #default="{ row }">{{ (row.answers || []).length }}/{{ (row.additional || []).length }}</template>
          </el-table-column>
          <el-table-column :label="tr('状态', 'Status')" width="84" align="center">
            <template #default="{ row }"><el-tag :type="row.timedOut ? 'warning' : 'success'" size="small">{{ row.timedOut ? tr('超时', 'TIMEOUT') : 'OK' }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('耗时(ms)', 'Lat(ms)')" width="82" align="right" class-name="mono">
            <template #default="{ row }">{{ Number(row.latencyMs || 0).toFixed(2) }}</template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 mDNS (HEX)', 'Raw mDNS (HEX)')" name="raw">
        <div class="section-card">
          <div class="section-title">{{ tr('发送原始 mDNS UDP 线格式报文（示例为 _services._dns-sd._udp.local. PTR）', 'Send Raw mDNS Wire Packet (default is _services._dns-sd._udp.local. PTR)') }}</div>
          <div style="display: flex; gap: 8px">
            <el-input v-model="rawHex" class="mono" />
            <el-button type="primary" :icon="Promotion" :disabled="!running" @click="sendRaw">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
