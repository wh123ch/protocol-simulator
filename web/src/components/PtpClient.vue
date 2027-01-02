<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  transport: 'udp',
  eventPort: 319,
  generalPort: 320,
  localHost: '127.0.0.1',
  localEventPort: 0,
  localGeneralPort: 0,
  domainNumber: 0,
  minorVersionPTP: 0,
  clockIdentity: '00:1B:1B:FF:FE:00:01:01',
  portNumber: 1,
  delayMode: 'e2e',
  multicastEnabled: false,
  multicastAddr: '224.0.1.129',
  pdelayMulticastAddr: '224.0.0.107',
  multicastInterface: '',
  timeoutMs: 2000,
  pollEnabled: false,
  pollIntervalMs: 1000,
  timeOffsetNs: 0,
  logEveryN: 1,
})

const status = reactive({
  state: 'stopped',
  localPorts: '',
  pollRunning: false,
  lastError: '',
  hasLinkDelay: false,
  linkDelayNs: 0,
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
  domainMismatch: 0,
  timestampMode: 'software',
})

const latest = ref(null)
const history = ref([])
const masters = ref([])
const bestMaster = ref(null)
const rawHex = ref('')
const rawPort = ref('auto')
const busy = ref(false)

const delayModeOptions = computed(() => [
  { value: 'e2e', label: tr('E2E (Delay_Req/Resp)', 'E2E (Delay_Req/Resp)') },
  { value: 'p2p', label: tr('P2P (Pdelay_Req/Resp)', 'P2P (Pdelay_Req/Resp)') },
])

const rawPortOptions = computed(() => [
  { value: 'auto', label: tr('自动 (按类型)', 'Auto (by type)') },
  { value: 'event', label: 'Event (319)' },
  { value: 'general', label: 'General (320)' },
])

const offsetHint = computed(() => {
  if (!latest.value || !latest.value.hasSync) return ''
  const v = Number(latest.value.offsetNs || 0)
  if (Math.abs(v) < 10000) return tr('几乎同步 (<10µs)', 'Nearly synced (<10µs)')
  return v < 0 ? tr('从钟滞后于主钟 (主钟超前)', 'Slave behind master (master ahead)') : tr('从钟超前于主钟 (主钟滞后)', 'Slave ahead of master (master behind)')
})

function fmtNs(ns) {
  const v = Number(ns || 0)
  const sign = v >= 0 ? '+' : ''
  return `${sign}${v} ns (${sign}${(v / 1e6).toFixed(3)} ms)`
}

function buildConfigPayload() {
  const evPort = Number(config.eventPort) || 319
  const genPort = Number(config.generalPort) > 0 ? Number(config.generalPort) : evPort + 1
  return {
    ...config,
    transport: 'udp',
    eventPort: evPort,
    generalPort: genPort,
    localEventPort: Number(config.localEventPort) || 0,
    localGeneralPort: Number(config.localGeneralPort) || 0,
    domainNumber: Number(config.domainNumber ?? 0),
    minorVersionPTP: Number(config.minorVersionPTP ?? 0),
    portNumber: Number(config.portNumber) || 1,
    timeoutMs: Number(config.timeoutMs) || 2000,
    pollIntervalMs: Number(config.pollIntervalMs) || 1000,
    timeOffsetNs: Number(config.timeOffsetNs ?? 0),
    logEveryN: Number(config.logEveryN) || 1,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.latest !== undefined) latest.value = s.latest
  if (Array.isArray(s.history)) history.value = s.history
  if (Array.isArray(s.masters)) masters.value = s.masters
  if (s.bestMaster !== undefined) bestMaster.value = s.bestMaster
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function onModeChange() {
  if (!props.running) return
  try {
    applySnap(await invoke('set_mode', { delayMode: config.delayMode, domainNumber: Number(config.domainNumber ?? 0) }), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function doDelayReq() {
  busy.value = true
  try {
    const r = await invoke('send_delay_req')
    applySnap(r, false)
    const rec = r?.result
    if (rec?.hasSync) {
      ElMessage.success(tr(`E2E 测量完成: offset=${rec.offsetNs} ns, delay=${rec.meanPathDelayNs} ns`, `E2E OK: offset=${rec.offsetNs} ns, delay=${rec.meanPathDelayNs} ns`))
    } else if (rec?.warning) {
      ElMessage.warning(rec.warning)
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    busy.value = false
  }
}

async function doPdelayReq() {
  busy.value = true
  try {
    const r = await invoke('send_pdelay_req')
    applySnap(r, false)
    const rec = r?.result
    if (rec?.valid) {
      ElMessage.success(tr(`P2P 测量完成: linkDelay=${rec.meanPathDelayNs} ns`, `P2P OK: linkDelay=${rec.meanPathDelayNs} ns`))
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    busy.value = false
  }
}

async function doMeasureOnce() {
  if (config.delayMode === 'p2p') {
    await doPdelayReq()
  } else {
    await doDelayReq()
  }
}

async function togglePoll(enabled) {
  try {
    config.pollEnabled = Boolean(enabled)
    const r = await invoke('set_poll', {
      enabled: Boolean(enabled),
      intervalMs: Number(config.pollIntervalMs) || 1000,
    })
    applySnap(r, false)
    ElMessage.success(enabled ? tr('已开启周期测量', 'Periodic measurement started') : tr('已停止周期测量', 'Periodic measurement stopped'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function clearHistory() {
  try { applySnap(await invoke('clear_history'), false) } catch {}
}

async function clearMasters() {
  try { applySnap(await invoke('clear_masters'), false) } catch {}
}

async function sendRaw() {
  try {
    applySnap(await invoke('send_raw', { hex: rawHex.value, port: rawPort.value === 'auto' ? '' : rawPort.value }), false)
    ElMessage.success(tr('原始 PTP 报文已发送', 'Raw PTP packet sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('ptp:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; overflow: auto">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running }"><span class="dot"></span>{{ running ? tr('PTP 从钟就绪', 'PTP Slave Ready') : tr('已停止', 'Stopped') }}</span>
        <span v-if="status.localPorts" class="muted mono" style="font-size: 12px">{{ tr('本地端口: ', 'Local ports: ') }}{{ status.localPorts }}</span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
      <el-form inline label-width="108px" style="margin-top: 8px">
        <el-form-item :label="tr('目标地址', 'Target Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 130px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="udp" label="UDP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('Event 端口', 'Event Port')"><el-input-number v-model="config.eventPort" :min="1" :max="65535" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item :label="tr('General 端口', 'General Port')"><el-input-number v-model="config.generalPort" :min="0" :max="65535" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item :label="tr('域号 (Domain)', 'Domain')"><el-input-number v-model="config.domainNumber" :min="0" :max="255" style="width: 82px" @change="onModeChange" /></el-form-item>
        <el-form-item :label="tr('延时机制', 'Delay Mode')">
          <el-select v-model="config.delayMode" style="width: 185px" @change="onModeChange">
            <el-option v-for="o in delayModeOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('IPv4 组播', 'Multicast')">
          <el-switch v-model="config.multicastEnabled" :disabled="running" :active-text="tr('是', 'On')" :inactive-text="tr('否', 'Off')" />
        </el-form-item>
        <el-form-item :label="tr('本地偏差(ns)', 'Local Skew(ns)')"><el-input-number v-model="config.timeOffsetNs" :step="1000000" :controls="false" style="width: 112px" /></el-form-item>
        <el-form-item :label="tr('超时(ms)', 'Timeout (ms)')"><el-input-number v-model="config.timeoutMs" :min="100" :max="30000" :step="200" :controls="false" style="width: 72px" /></el-form-item>
      </el-form>
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px">
        <el-button type="primary" :icon="Refresh" :loading="busy" :disabled="!running" @click="doMeasureOnce">{{ tr('单次测量', 'Measure Once') }}</el-button>
        <el-button :loading="busy" :disabled="!running" @click="doDelayReq">Delay_Req (E2E)</el-button>
        <el-button :loading="busy" :disabled="!running" @click="doPdelayReq">Pdelay_Req (P2P)</el-button>
        <span class="muted" style="font-size: 12px">{{ tr('周期(ms)', 'Interval(ms)') }}</span>
        <el-input-number v-model="config.pollIntervalMs" :min="200" :max="60000" :step="250" style="width: 108px" />
        <el-switch
          :model-value="status.pollRunning"
          :disabled="!running"
          :active-text="tr('自动测量', 'Auto Poll')"
          :inactive-text="tr('手动', 'Manual')"
          @change="togglePoll"
        />
        <span class="muted" style="font-size: 11px">{{ tr('（软件时间戳；符号约定 offset = slave − master）', '(Software timestamps; offset = slave − master)') }}</span>
      </div>
    </div>

    <div v-if="latest" class="section-card" style="margin-bottom: 0; padding: 10px 12px">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card">
          <div class="stat-label">{{ tr('主从偏差 (offsetFromMaster)', 'Offset From Master') }}</div>
          <div class="stat-val mono" style="font-size: 13px" :class="latest.hasSync ? 'ok' : 'warn'">
            {{ latest.hasSync ? fmtNs(latest.offsetNs) : tr('等待 Sync', 'Awaiting Sync') }}
          </div>
          <div v-if="offsetHint" class="muted" style="font-size: 11px">{{ offsetHint }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ latest.mode === 'p2p' ? tr('链路平均延时 (meanLinkDelay)', 'Mean Link Delay') : tr('路径平均延时 (meanPathDelay)', 'Mean Path Delay') }}</div>
          <div class="stat-val mono" style="font-size: 13px">{{ latest.valid ? fmtNs(latest.meanPathDelayNs) : '—' }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('修正域合计 (correction)', 'Total Correction') }}</div>
          <div class="stat-val mono" style="font-size: 13px">{{ latest.correctionNs }} ns</div>
          <div class="muted" style="font-size: 11px">{{ latest.mode.toUpperCase() }} · seq={{ latest.seqId }} · {{ latest.twoStep ? '2-step' : '1-step' }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('当前主时钟 (BMCA)', 'Best Master (BMCA)') }}</div>
          <div class="stat-val mono ok" style="font-size: 12px">{{ bestMaster ? bestMaster.gmIdentity : (latest.masterId || '—') }}</div>
          <div v-if="bestMaster" class="muted" style="font-size: 11px">P1={{ bestMaster.gmPriority1 }} C{{ bestMaster.clockClass }} {{ bestMaster.bestReason }}</div>
        </div>
      </div>

      <el-alert v-if="latest.warning || latest.error" :type="latest.error ? 'error' : 'warning'" :title="latest.error || latest.warning" show-icon :closable="false" style="margin-bottom: 8px" />

      <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 4px 12px; font-size: 12px" class="mono">
        <div><span class="muted">t1:</span> {{ latest.t1Raw || '—' }} <span class="muted">({{ latest.t1 || '—' }})</span></div>
        <div><span class="muted">t2:</span> {{ latest.t2Raw || '—' }} <span class="muted">({{ latest.t2 || '—' }})</span></div>
        <div><span class="muted">t3:</span> {{ latest.t3Raw || '—' }} <span class="muted">({{ latest.t3 || '—' }})</span></div>
        <div><span class="muted">t4:</span> {{ latest.t4Raw || '—' }} <span class="muted">({{ latest.t4 || '—' }})</span></div>
      </div>
    </div>

    <div class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>{{ tr(`BMCA 候选主时钟 (${masters.length})`, `BMCA Foreign Masters (${masters.length})`) }}</span>
        <el-button size="small" :icon="Delete" @click="clearMasters">{{ tr('清空', 'Clear') }}</el-button>
      </div>
      <el-table :data="masters" border stripe size="small" max-height="160" :empty-text="tr('尚未收到 Announce 主时钟通告', 'No Announce messages received yet')">
        <el-table-column :label="tr('状态', 'Role')" width="84" align="center">
          <template #default="{ row }">
            <el-tag :type="row.isBest ? 'success' : 'info'" size="small">{{ row.isBest ? tr('最优', 'Best') : tr('备选', 'Foreign') }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="gmIdentity" label="GM Identity" min-width="165" class-name="mono" />
        <el-table-column label="P1/Class/Acc/P2" width="142" class-name="mono">
          <template #default="{ row }">{{ row.gmPriority1 }} / {{ row.clockClass }} / 0x{{ Number(row.clockAccuracy).toString(16).toUpperCase().padStart(2, '0') }} / {{ row.gmPriority2 }}</template>
        </el-table-column>
        <el-table-column prop="stepsRemoved" label="Steps" width="60" align="right" class-name="mono" />
        <el-table-column prop="timeSourceLabel" label="TimeSource" width="120" />
        <el-table-column prop="utcOffset" label="UTC Off" width="72" align="right" class-name="mono" />
        <el-table-column prop="announceCount" :label="tr('次数', 'Count')" width="62" align="right" class-name="mono" />
        <el-table-column prop="bestReason" :label="tr('选主依据', 'BMCA Reason')" min-width="120" />
      </el-table>
    </div>

    <div class="section-card" style="flex: 1; min-height: 180px; margin-bottom: 0; display: flex; flex-direction: column">
      <div class="section-title">
        <span>{{ tr(`测量历史 (${history.length})`, `Measurement History (${history.length})`) }}</span>
        <el-button size="small" :icon="Delete" @click="clearHistory">{{ tr('清空', 'Clear') }}</el-button>
      </div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="history" height="100%" border stripe size="small" :empty-text="tr('点击「单次测量」或开启自动测量后显示记录', 'Click Measure Once or enable Auto Poll to view records')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="94" class-name="mono" />
          <el-table-column :label="tr('模式', 'Mode')" width="68" align="center" class-name="mono">
            <template #default="{ row }">{{ String(row.mode || '').toUpperCase() }}</template>
          </el-table-column>
          <el-table-column prop="seqId" label="Seq" width="60" align="right" class-name="mono" />
          <el-table-column :label="tr('偏差 Offset (ns)', 'Offset (ns)')" width="136" align="right" class-name="mono">
            <template #default="{ row }">{{ row.hasSync ? row.offsetNs : '—' }}</template>
          </el-table-column>
          <el-table-column :label="tr('延时 Delay (ns)', 'Delay (ns)')" width="136" align="right" class-name="mono">
            <template #default="{ row }">{{ row.valid ? row.meanPathDelayNs : '—' }}</template>
          </el-table-column>
          <el-table-column prop="correctionNs" label="Corr (ns)" width="90" align="right" class-name="mono" />
          <el-table-column :label="tr('说明 / 告警', 'Note / Warning')" min-width="180">
            <template #default="{ row }">
              <span style="white-space: normal; word-break: break-all" :style="{ color: row.error ? 'var(--el-color-danger)' : '' }">
                {{ row.error || row.warning || row.masterId }}
              </span>
            </template>
          </el-table-column>
        </el-table>
      </div>
      <div style="display: flex; gap: 8px; margin-top: 8px">
        <el-select v-model="rawPort" style="width: 145px">
          <el-option v-for="o in rawPortOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
        <el-input v-model="rawHex" class="mono" :placeholder="tr('自定义原始 PTP UDP 报文 HEX（如短包 00 02 或 44B Sync）', 'Custom raw PTP UDP HEX (e.g. short 00 02 or 44B Sync)')" />
        <el-button :disabled="!running" @click="sendRaw">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
      </div>
    </div>
  </div>
</template>
