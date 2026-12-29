<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 123,
  transport: 'udp',
  version: 4,
  mode: 3,
  poll: 6,
  timeoutMs: 2000,
  pollEnabled: false,
  pollIntervalMs: 2000,
  strictOriginCheck: true,
})

const status = reactive({
  state: 'stopped',
  pollRunning: false,
  pollBackoff: 2000,
  lastError: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const latest = ref(null)
const history = ref([])
const rawHex = ref('')
const busy = ref(false)

const offsetHint = computed(() => {
  if (!latest.value || !latest.value.valid) return ''
  const v = Number(latest.value.offsetMs || 0)
  if (Math.abs(v) < 0.01) return '几乎同步'
  return v > 0 ? '服务端领先本机' : '服务端滞后本机'
})

function fmtMs(v) {
  const n = Number(v || 0)
  return `${n >= 0 ? '+' : ''}${n.toFixed(3)} ms`
}

function buildConfigPayload() {
  return {
    ...config,
    transport: 'udp',
    port: Number(config.port) || 123,
    version: Number(config.version) || 4,
    mode: Number(config.mode) === 1 ? 1 : 3,
    poll: Number(config.poll ?? 6),
    timeoutMs: Number(config.timeoutMs) || 2000,
    pollIntervalMs: Number(config.pollIntervalMs) || 2000,
    strictOriginCheck: Boolean(config.strictOriginCheck),
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.latest !== undefined) latest.value = s.latest
  if (Array.isArray(s.history)) history.value = s.history
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function doQuery() {
  busy.value = true
  try {
    const r = await invoke('query', {
      version: Number(config.version) || 4,
      mode: Number(config.mode) === 1 ? 1 : 3,
    })
    applySnap(r, false)
    const rec = r?.result
    if (rec?.kodCode) {
      ElMessage.warning(`收到 KoD ${rec.kodCode}: ${rec.kodMeaning}`)
    } else if (rec?.valid) {
      ElMessage.success(`查询成功: 偏移=${fmtMs(rec.offsetMs)}，RTT=${Number(rec.delayMs).toFixed(3)} ms`)
    } else if (rec?.warning) {
      ElMessage.warning(rec.warning)
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    busy.value = false
  }
}

async function togglePoll(enabled) {
  try {
    config.pollEnabled = Boolean(enabled)
    const r = await invoke('set_poll', {
      enabled: Boolean(enabled),
      intervalMs: Number(config.pollIntervalMs) || 2000,
    })
    applySnap(r, false)
    ElMessage.success(enabled ? '已开启周期查询' : '已停止周期查询')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function clearHistory() {
  try { applySnap(await invoke('clear_history'), false) } catch {}
}

async function sendRaw() {
  try {
    applySnap(await invoke('send_raw', { hex: rawHex.value }), false)
    ElMessage.success('原始报文已发送')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function rowTagType(row) {
  if (row.kodCode) return 'warning'
  if (row.valid) return 'success'
  return 'danger'
}

function rowTagLabel(row) {
  if (row.kodCode) return `KoD:${row.kodCode}`
  if (row.valid) return '有效'
  if (!row.originValid) return 'T1不匹配'
  return '异常'
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('ntp:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running }"><span class="dot"></span>{{ running ? 'NTP 客户端就绪' : '已停止' }}</span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <span v-if="status.pollRunning" class="muted mono" style="font-size: 12px">周期查询运行中 (当前间隔={{ status.pollBackoff }}ms)</span>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
      <el-form inline label-width="76px" style="margin-top: 8px">
        <el-form-item label="目标地址"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 138px" /></el-form-item>
        <el-form-item label="传输层">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="udp" label="UDP" /></el-select>
        </el-form-item>
        <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item label="版本">
          <el-select v-model="config.version" style="width: 88px">
            <el-option :value="4" label="NTPv4" />
            <el-option :value="3" label="NTPv3" />
          </el-select>
        </el-form-item>
        <el-form-item label="请求模式">
          <el-select v-model="config.mode" style="width: 148px">
            <el-option :value="3" label="Client (Mode 3)" />
            <el-option :value="1" label="Sym Active (Mode 1)" />
          </el-select>
        </el-form-item>
        <el-form-item label="超时(ms)"><el-input-number v-model="config.timeoutMs" :min="100" :max="30000" :step="200" :controls="false" style="width: 72px" /></el-form-item>
        <el-form-item label="T1 校验"><el-checkbox v-model="config.strictOriginCheck" title="RFC 4330/5905 校验响应 Origin TS == 请求 T1" /></el-form-item>
      </el-form>
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <el-button type="primary" :icon="Refresh" :loading="busy" :disabled="!running" @click="doQuery">立即查询</el-button>
        <span class="muted" style="font-size: 12px">周期(ms)</span>
        <el-input-number v-model="config.pollIntervalMs" :min="200" :max="3600000" :step="500" style="width: 112px" />
        <el-switch
          :model-value="status.pollRunning"
          :disabled="!running"
          active-text="周期查询"
          inactive-text="手动"
          @change="togglePoll"
        />
        <span class="muted" style="font-size: 11px">（公网服务端建议 ≥15000ms，RFC 4330 §10；KoD RATE 自动退避，DENY/RSTR 自动停止）</span>
      </div>
    </div>

    <div v-if="latest" class="section-card" style="margin-bottom: 0; padding: 10px 12px">
      <div class="stat-grid" style="margin-bottom: 8px">
        <div class="stat-card">
          <div class="stat-label">时钟偏移 (θ)</div>
          <div class="stat-val mono" :class="latest.valid ? 'ok' : 'warn'">
            {{ latest.valid || latest.offsetMs ? fmtMs(latest.offsetMs) : '—' }}
          </div>
          <div v-if="offsetHint" class="muted" style="font-size: 11px">{{ offsetHint }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">往返时延 (δ)</div>
          <div class="stat-val mono">{{ latest.valid || latest.delayMs ? `${Number(latest.delayMs).toFixed(3)} ms` : '—' }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Stratum / RefID</div>
          <div class="stat-val mono" :class="latest.kodCode ? 'err' : 'ok'">
            S{{ latest.stratum }} · {{ latest.kodCode ? `KoD:${latest.kodCode}` : latest.refId }}
          </div>
          <div class="muted" style="font-size: 11px">{{ latest.refIdLabel }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Root Delay / Disp</div>
          <div class="stat-val mono" style="font-size: 13px">
            {{ Number(latest.rootDelayMs || 0).toFixed(2) }} / {{ Number(latest.rootDispersionMs || 0).toFixed(2) }} ms
          </div>
          <div class="muted" style="font-size: 11px">VN={{ latest.version }} Mode={{ latest.mode }} LI={{ latest.leapIndicator }}</div>
        </div>
      </div>

      <el-alert
        v-if="latest.warning || latest.error"
        :type="latest.kodCode ? 'warning' : 'error'"
        :title="latest.error || latest.warning"
        show-icon
        :closable="false"
        style="margin-bottom: 8px"
      />

      <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 4px 12px; font-size: 12px" class="mono">
        <div><span class="muted">T1 (Origin):</span> {{ latest.t1 || '—' }}</div>
        <div><span class="muted">T2 (Receive):</span> {{ latest.t2 || '—' }}</div>
        <div><span class="muted">T3 (Transmit):</span> {{ latest.t3 || '—' }}</div>
        <div><span class="muted">T4 (Dest):</span> {{ latest.t4 || '—' }}</div>
      </div>
      <div v-if="latest.rawHex" class="muted mono" style="font-size: 11px; margin-top: 6px; word-break: break-all">
        RAW HEX: {{ latest.rawHex }}
      </div>
    </div>

    <div class="section-card" style="flex: 1; min-height: 0; margin-bottom: 0; display: flex; flex-direction: column">
      <div class="section-title">
        <span>查询历史（{{ history.length }}）</span>
        <el-button size="small" :icon="Delete" @click="clearHistory">清空</el-button>
      </div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="history" height="100%" border stripe size="small" empty-text="点击「立即查询」或开启周期查询后显示记录">
          <el-table-column prop="time" label="时间" width="94" class-name="mono" />
          <el-table-column label="状态" width="88" align="center">
            <template #default="{ row }"><el-tag :type="rowTagType(row)" size="small">{{ rowTagLabel(row) }}</el-tag></template>
          </el-table-column>
          <el-table-column label="VN/Mode" width="82" align="center" class-name="mono">
            <template #default="{ row }">v{{ row.version }} / {{ row.mode }}</template>
          </el-table-column>
          <el-table-column label="S / RefID" width="110" class-name="mono">
            <template #default="{ row }">S{{ row.stratum }} · {{ row.refId }}</template>
          </el-table-column>
          <el-table-column label="偏移 θ (ms)" width="116" align="right" class-name="mono">
            <template #default="{ row }">{{ row.kodCode ? '—' : fmtMs(row.offsetMs) }}</template>
          </el-table-column>
          <el-table-column label="RTT δ (ms)" width="96" align="right" class-name="mono">
            <template #default="{ row }">{{ row.kodCode ? '—' : Number(row.delayMs || 0).toFixed(3) }}</template>
          </el-table-column>
          <el-table-column label="告警 / 说明" min-width="180">
            <template #default="{ row }">
              <span style="white-space: normal; word-break: break-all" :style="{ color: row.valid ? '' : 'var(--el-color-danger)' }">
                {{ row.error || row.warning || row.refIdLabel }}
              </span>
            </template>
          </el-table-column>
        </el-table>
      </div>
      <div style="display: flex; gap: 8px; margin-top: 8px">
        <el-input v-model="rawHex" class="mono" placeholder="自定义原始 NTP UDP 报文 HEX（如短包 230106 或 48B 请求帧）" />
        <el-button :disabled="!running" @click="sendRaw">发送原始帧</el-button>
      </div>
    </div>
  </div>
</template>
