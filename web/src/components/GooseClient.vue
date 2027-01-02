<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Delete, Filter } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'
import L2AdapterBar from './L2AdapterBar.vue'

defineProps({ running: Boolean })
const tab = ref('cbs')
const cbs = ref([])
const history = ref([])
const selectedCBKey = ref('')

const config = reactive({
  transport: 'l2',
  host: '127.0.0.1',
  port: 10288,
  l2Adapter: '',
  l2Mac: '',
  ignoreSelfEcho: false,
  filterAppId: '',
  filterGocbRef: '',
  filterDstMac: '',
  expectedConfRev: 0,
  alertSimulation: true,
  maxHistory: 100,
})

const status = reactive({
  state: 'stopped',
  transport: 'l2',
  listenAddr: '',
  cbCount: 0,
  rxFrames: 0,
  malformed: 0,
  filteredOut: 0,
  selfEchoDrop: 0,
  totalAlerts: 0,
  lastError: '',
})

const statusLabel = computed(() => {
  if (status.state === 'connected') {
    const mode = status.transport === 'l2' ? 'L2 0x88B8' : tr('UDP 回环仿真', 'UDP Sim')
    return `${tr('监听中', 'Listening')} (${mode}, ${status.cbCount || 0} CB)`
  }
  if (status.state === 'disconnected') return tr('异常/未就绪', 'Disconnected')
  return tr('已停止', 'Stopped')
})

const selectedCB = computed(() => cbs.value.find((x) => x.key === selectedCBKey.value) || cbs.value[0] || null)

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 10288,
    expectedConfRev: Number(config.expectedConfRev) || 0,
    maxHistory: Number(config.maxHistory) || 100,
  }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot')
  if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  cbs.value = Array.isArray(s.cbs) ? s.cbs : []
  history.value = Array.isArray(s.history) ? s.history : []
}

async function onApplyFilters() {
  try {
    const saved = await invoke('update_filters', buildConfigPayload())
    if (saved) Object.assign(config, saved)
    ElMessage.success(tr('订阅过滤规则已更新', 'Subscription filters updated'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onClearData() {
  try {
    const s = await invoke('clear_data')
    if (s?.status) Object.assign(status, s.status)
    cbs.value = []
    history.value = []
    selectedCBKey.value = ''
    ElMessage.success(tr('已清空订阅缓存与历史', 'Cleared subscribed CBs & history'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function alertTagType(code) {
  if (code === 'TTL_EXPIRED' || code === 'STNUM_GAP' || code === 'CONFREV_MISMATCH' || code === 'ENTRY_COUNT_MISMATCH') return 'danger'
  if (code === 'SQNUM_GAP' || code === 'OUT_OF_ORDER') return 'warning'
  return 'info'
}

function alertLabel(code) {
  const map = {
    STNUM_GAP: tr('stNum 跳号', 'stNum Gap'),
    SQNUM_GAP: tr('sqNum 跳号', 'sqNum Gap'),
    OUT_OF_ORDER: tr('乱序/重复', 'Out-of-Order'),
    TTL_EXPIRED: tr('TTL 超时', 'TTL Expired'),
    CONFREV_MISMATCH: tr('confRev 不匹配', 'confRev Mismatch'),
    SIMULATION: tr('仿真标志', 'Simulation'),
    NDS_COM: tr('待调试', 'ndsCom'),
    ENTRY_COUNT_MISMATCH: tr('条目数不符', 'Entry Count Mismatch'),
  }
  return map[code] || code
}

function reasonLabel(r) {
  if (r === 'FIRST') return tr('首帧', 'First')
  if (r === 'STATE_CHANGE') return tr('变位', 'State Change')
  if (r === 'ALERT') return tr('告警', 'Alert')
  return r
}

function formatEntryValue(dv) {
  if (dv.type === 'struct') return `{${(dv.children || []).map(formatEntryValue).join(', ')}}`
  if (dv.type === 'array') return `[${(dv.children || []).map(formatEntryValue).join(', ')}]`
  if (dv.type === 'bitstring') return `b'${dv.value}'`
  if (dv.type === 'utctime' && dv.quality) return `${dv.value} (q=${dv.quality})`
  return dv.value
}

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('goose:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('goose:client_cbs', (l) => { if (Array.isArray(l)) cbs.value = l }))
  unsubs.push(onEvent('goose:client_history', (l) => { if (Array.isArray(l)) history.value = l }))
  timer = setInterval(() => loadSnapshot(false), 1500)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px; flex-wrap: wrap; gap: 6px">
      <div class="toolbar-group">
        <el-select v-model="config.transport" :disabled="running" size="small" style="width: 195px">
          <el-option value="l2" label="L2 0x88B8 (Npcap)" />
          <el-option value="udp-sim" :label="tr('UDP 回环仿真 (10288)', 'UDP Loopback Sim (10288)')" />
        </el-select>
        <template v-if="config.transport === 'udp-sim'">
          <el-input v-model="config.host" :disabled="running" size="small" style="width: 120px" :placeholder="tr('监听 IP', 'Listen IP')" />
          <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 90px" controls-position="right" />
        </template>
        <L2AdapterBar v-if="config.transport === 'l2'" v-model:adapter="config.l2Adapter" v-model:mac="config.l2Mac" :disabled="running" />
        <el-checkbox v-model="config.ignoreSelfEcho" size="small">{{ tr('过滤本机源 MAC 回环', 'Filter self src MAC') }}</el-checkbox>
        <el-button size="small" :icon="Delete" @click="onClearData">{{ tr('清空', 'Clear') }}</el-button>
      </div>
      <span class="status-pill" :class="{ running: status.state === 'connected' }"><span class="dot"></span>{{ statusLabel }}</span>
    </div>

    <div class="section-card" style="margin: 0 12px 8px; padding: 8px 10px">
      <div class="toolbar-group" style="gap: 8px">
        <span class="muted">{{ tr('订阅过滤', 'Filters') }}:</span>
        <el-input v-model="config.filterAppId" size="small" class="mono" style="width: 112px" placeholder="APPID (0x0001)" clearable />
        <el-input v-model="config.filterGocbRef" size="small" class="mono" style="width: 195px" :placeholder="tr('gocbRef 包含', 'gocbRef contains')" clearable />
        <el-input v-model="config.filterDstMac" size="small" class="mono" style="width: 160px" :placeholder="tr('组播 MAC', 'Dst MAC')" clearable />
        <span class="muted">{{ tr('期望 confRev', 'Expected rev') }}</span>
        <el-input-number v-model="config.expectedConfRev" :min="0" size="small" style="width: 72px" controls-position="right" />
        <el-checkbox v-model="config.alertSimulation" size="small">{{ tr('告警 simulation', 'Alert simulation') }}</el-checkbox>
        <el-button size="small" type="primary" :icon="Filter" @click="onApplyFilters">{{ tr('应用过滤', 'Apply Filters') }}</el-button>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('实时订阅控制块', 'Subscribed CBs')" name="cbs">
        <div class="stat-grid" style="margin-bottom: 8px">
          <div class="stat-card"><div class="stat-label">{{ tr('接收帧 (RX)', 'RX Frames') }}</div><div class="stat-val ok">{{ status.rxFrames }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('畸形帧', 'Malformed') }}</div><div class="stat-val" :class="status.malformed ? 'err' : ''">{{ status.malformed }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('过滤 / 自回环丢弃', 'Filtered / Self-Echo') }}</div><div class="stat-val">{{ status.filteredOut }} / {{ status.selfEchoDrop }}</div></div>
          <div class="stat-card"><div class="stat-label">{{ tr('累计告警', 'Total Alerts') }}</div><div class="stat-val" :class="status.totalAlerts ? 'err' : ''">{{ status.totalAlerts }}</div></div>
        </div>

        <el-table :data="cbs" border stripe size="small" max-height="230" highlight-current-row @current-change="(r) => { if (r) selectedCBKey = r.key }" :empty-text="tr('尚未收到匹配的 GOOSE 报文', 'No matching GOOSE frames received yet')">
          <el-table-column prop="gocbRef" label="gocbRef" min-width="195" class-name="mono" />
          <el-table-column label="APPID / MAC" width="165" class-name="mono">
            <template #default="{ row }">
              <div>{{ row.appIdHex }} → {{ row.dstMac }}</div>
              <div class="muted" style="font-size: 11px">{{ tr('源', 'Src') }}: {{ row.srcMac }} {{ row.hasVlan ? `P${row.vlanPrio}/V${row.vlanId}` : '' }}</div>
            </template>
          </el-table-column>
          <el-table-column label="st / sq / rev" width="108" align="center" class-name="mono">
            <template #default="{ row }">{{ row.stNum }} / {{ row.sqNum }} / r{{ row.confRev }}</template>
          </el-table-column>
          <el-table-column label="TAL / RX" width="110" align="center" class-name="mono">
            <template #default="{ row }">{{ row.timeAllowedToLive }}ms / {{ row.rxCount }}</template>
          </el-table-column>
          <el-table-column :label="tr('状态 / 告警', 'Status / Alerts')" min-width="205">
            <template #default="{ row }">
              <el-tag v-if="!row.alerts?.length && !row.expired" size="small" type="success">{{ tr('正常', 'OK') }}</el-tag>
              <el-tag v-for="a in (row.alerts || [])" :key="a" size="small" :type="alertTagType(a)" style="margin-right: 4px; margin-bottom: 2px">{{ alertLabel(a) }}</el-tag>
              <div v-if="row.lastAlertDetail" class="muted" style="font-size: 11px">{{ row.lastAlertDetail }}</div>
            </template>
          </el-table-column>
          <el-table-column prop="lastSeen" :label="tr('最近接收', 'Last Seen')" width="96" class-name="mono" />
        </el-table>

        <div v-if="selectedCB" class="section-card" style="margin-top: 8px; flex: 1; min-height: 110px; overflow: auto">
          <div class="section-title">
            <span class="mono">{{ selectedCB.gocbRef }} — {{ tr('解码数据集 (allData)', 'Decoded Dataset (allData)') }} ({{ selectedCB.numDatSetEntries }})</span>
            <span class="muted mono" style="font-size: 11px">datSet={{ selectedCB.datSet }} · goID={{ selectedCB.goID }} · t={{ selectedCB.eventTime }} ({{ selectedCB.timeQualityHex }})</span>
          </div>
          <el-table :data="selectedCB.entries || []" border stripe size="small">
            <el-table-column type="index" label="#" width="42" align="center" />
            <el-table-column :label="tr('类型', 'Type')" width="130" class-name="mono" prop="type" />
            <el-table-column :label="tr('解码值', 'Decoded Value')" min-width="260">
              <template #default="{ row }">
                <div class="mono" style="white-space: normal; word-break: break-all">{{ formatEntryValue(row) }}</div>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('变位与告警历史', 'Value & Alert History')" name="history">
        <el-table :data="history" border stripe size="small" height="100%" :empty-text="tr('暂无变位或告警记录', 'No state changes or alerts recorded')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="98" class-name="mono" />
          <el-table-column :label="tr('事件', 'Event')" width="84" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="row.reason === 'ALERT' ? 'danger' : row.reason === 'STATE_CHANGE' ? 'warning' : 'info'">{{ reasonLabel(row.reason) }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="gocbRef" label="gocbRef" min-width="180" class-name="mono" />
          <el-table-column label="st / sq" width="84" align="center" class-name="mono">
            <template #default="{ row }">{{ row.stNum }} / {{ row.sqNum }}</template>
          </el-table-column>
          <el-table-column :label="tr('告警标签', 'Alerts')" width="175">
            <template #default="{ row }">
              <el-tag v-for="a in (row.alerts || [])" :key="a" size="small" :type="alertTagType(a)" style="margin-right: 4px">{{ alertLabel(a) }}</el-tag>
              <span v-if="!row.alerts?.length" class="muted">-</span>
            </template>
          </el-table-column>
          <el-table-column :label="tr('数据快照', 'Entry Values')" min-width="260">
            <template #default="{ row }">
              <div class="mono" style="white-space: normal; word-break: break-all; font-size: 11px">{{ (row.values || []).join(' | ') }}</div>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
