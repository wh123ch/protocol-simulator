<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

defineProps({ running: Boolean })
const tab = ref('ops')

const config = reactive({
  host: '127.0.0.1',
  port: 8768,
  transport: 'tcp',
  pileNo: '32010200000001',
  gunNo: 1,
  protoVer: 'V1.6',
  pileType: 0,
  gunCnt: 2,
  fwVer: 'V1.6.000',
  netType: 0,
  sim: '00000000000000000000',
  carrier: 4,
  modelNo: '0100',
  autoReplyDownlink: true,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  timeoutMs: 3000,
})

const status = reactive({
  state: 'stopped',
  lastError: '',
  connected: false,
  peer: '',
  gunStatus: 2,
  gunStatusText: '空闲',
  activeTradeNo: '',
  syncedTime: '',
  autoHBSec: 0,
  autoRTSec: 0,
})

const hbForm = reactive({ gunStatus: 0 })
const rt = reactive({ status: 3, voltage: 400.5, current: 62.5, soc: 78, energy: 18.4321, tradeNo: '' })
const trade = reactive({ tradeNo: '', energy: 18.4321, amount: 22.1185, vin: 'LNBSCU3H9JU000001', tradeType: 1, stopReason: 0, cardNoHex: '00000000D14B0A54' })
const autoReport = reactive({ hbIntervalSec: 0, rtIntervalSec: 0 })
const rawHex = ref('')
const history = ref([])
const lastResult = ref(null)

const statusLabel = computed(() => ({ connected: '已连接', reconnecting: '重连中', disconnected: '已断开' }[status.state] || '未连接'))

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 8768,
    gunNo: Number(config.gunNo) || 1,
    pileType: Number(config.pileType) || 0,
    gunCnt: Number(config.gunCnt) || 1,
    netType: Number(config.netType) || 0,
    carrier: Number(config.carrier) || 4,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    timeoutMs: Number(config.timeoutMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) Object.assign(config, s.config)
    if (s?.status) Object.assign(status, s.status)
    if (Array.isArray(s?.history)) history.value = s.history
  } catch (e) {
    if (includeConfig) ElMessage.error(formatError(e))
  }
}

async function call(method, params = {}) {
  try {
    lastResult.value = await invoke(method, params)
    await loadSnapshot(false)
    if (lastResult.value?.noAckExpected) {
      ElMessage.info('0x13 实时监测已单向上送（协议无需平台应答）')
    } else {
      ElMessage.success(lastResult.value?.summary || '成功')
    }
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function applyAutoReport() {
  try {
    const s = await invoke('set_auto_report', {
      hbIntervalSec: Number(autoReport.hbIntervalSec) || 0,
      rtIntervalSec: Number(autoReport.rtIntervalSec) || 0,
    })
    if (s?.status) Object.assign(status, s.status)
    ElMessage.success('周期自动上报配置已下发')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  try {
    lastResult.value = await invoke('send_raw', { hex: rawHex.value })
    await loadSnapshot(false)
    ElMessage.success('原始报文已发送')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearHistory() {
  try {
    const r = await invoke('clear_history')
    history.value = r?.history || []
  } catch {}
}

async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res?.ok === false) ElMessage.error(res.error || '重连失败')
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('ykc:client_status', (payload) => {
    if (!payload) return
    if (payload.status) Object.assign(status, payload.status)
    else if (payload.state) Object.assign(status, payload)
    if (Array.isArray(payload.history)) history.value = payload.history
  }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; overflow: hidden">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div class="toolbar-group" style="flex-wrap: wrap; margin-bottom: 6px">
        <span class="muted">平台IP</span><el-input v-model="config.host" :disabled="running" style="width: 120px" class="mono" />
        <span class="muted">传输层</span><el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        <span class="muted">端口</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
        <span class="muted">桩编码</span><el-input v-model="config.pileNo" :disabled="running" style="width: 145px" class="mono" />
        <span class="muted">枪号</span><el-input-number v-model="config.gunNo" :min="1" :max="99" :disabled="running" controls-position="right" style="width: 66px" />
        <span class="muted">版本</span>
        <el-select v-model="config.protoVer" :disabled="running" style="width: 78px">
          <el-option value="V1.6" label="V1.6" />
          <el-option value="V1.5" label="V1.5" />
        </el-select>
        <el-checkbox v-model="config.autoReplyDownlink" :disabled="running">自动应答平台下行</el-checkbox>
        <el-checkbox v-model="config.autoReconnect" :disabled="running">自动重连</el-checkbox>
        <span class="muted">重连(ms)</span><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 86px" />
      </div>
      <div style="display: flex; justify-content: space-between; align-items: center; padding-top: 6px; border-top: 1px dashed var(--border); flex-wrap: wrap; gap: 8px">
        <div class="toolbar-group" style="flex-wrap: wrap">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
          <el-tag size="small" type="info">当前枪状态：{{ status.gunStatusText || '空闲' }}</el-tag>
          <span v-if="status.syncedTime" class="muted mono" style="font-size: 11px">对时：{{ status.syncedTime }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">重连</el-button>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="上行业务与周期上报" name="ops">
        <div style="overflow: auto; height: 100%; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">0x01 登录 / 0x03 心跳 / 0x05~0x09 计费模型</div>
            <el-form inline label-width="64px">
              <el-form-item label="桩类型">
                <el-select v-model="config.pileType" style="width: 84px">
                  <el-option :value="0" label="直流" /><el-option :value="1" label="交流" />
                </el-select>
              </el-form-item>
              <el-form-item label="枪数"><el-input-number v-model="config.gunCnt" :min="1" :max="16" style="width: 78px" /></el-form-item>
              <el-form-item label="固件"><el-input v-model="config.fwVer" class="mono" style="width: 96px" /></el-form-item>
              <el-form-item label="SIM"><el-input v-model="config.sim" class="mono" style="width: 170px" /></el-form-item>
              <el-form-item label="模型号"><el-input v-model="config.modelNo" class="mono" style="width: 76px" /></el-form-item>
              <el-form-item label="心跳态">
                <el-select v-model="hbForm.gunStatus" style="width: 86px">
                  <el-option :value="0" label="0 正常" /><el-option :value="1" label="1 故障" />
                </el-select>
              </el-form-item>
            </el-form>
            <div class="toolbar-group" style="flex-wrap: wrap">
              <el-button size="small" type="primary" :disabled="!running" @click="call('login', { protoVer: config.protoVer, pileType: config.pileType, gunCnt: config.gunCnt, fwVer: config.fwVer, netType: config.netType, sim: config.sim, carrier: config.carrier })">0x01 登录认证</el-button>
              <el-button size="small" :disabled="!running" @click="call('heartbeat', { gunStatus: hbForm.gunStatus })">0x03 心跳</el-button>
              <el-button size="small" :disabled="!running" @click="call('billing_check', { modelNo: config.modelNo })">0x05 计费验证</el-button>
              <el-button size="small" :disabled="!running" @click="call('billing_req')">0x09 计费请求</el-button>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">0x13 实时监测（单向上送，无平台应答）与 0x3B 交易记录</div>
            <el-form inline label-width="64px">
              <el-form-item label="状态">
                <el-select v-model="rt.status" style="width: 96px">
                  <el-option :value="0" label="0 离线" /><el-option :value="1" label="1 故障" />
                  <el-option :value="2" label="2 空闲" /><el-option :value="3" label="3 充电中" />
                </el-select>
              </el-form-item>
              <el-form-item label="电压"><el-input-number v-model="rt.voltage" :step="1" style="width: 95px" /></el-form-item>
              <el-form-item label="电流"><el-input-number v-model="rt.current" :step="1" style="width: 95px" /></el-form-item>
              <el-form-item label="SOC"><el-input-number v-model="rt.soc" :min="0" :max="100" style="width: 80px" /></el-form-item>
              <el-form-item label="电量"><el-input-number v-model="rt.energy" :precision="4" :step="0.5" style="width: 112px" /></el-form-item>
              <el-form-item><el-button size="small" type="primary" :disabled="!running" :icon="Promotion" @click="call('report_realtime', rt)">0x13 实时监测上报</el-button></el-form-item>
            </el-form>
            <el-form inline label-width="64px" style="margin-top: 4px">
              <el-form-item label="VIN"><el-input v-model="trade.vin" class="mono" style="width: 165px" /></el-form-item>
              <el-form-item label="金额"><el-input-number v-model="trade.amount" :precision="4" :step="1" style="width: 108px" /></el-form-item>
              <el-form-item label="停止原因"><el-input-number v-model="trade.stopReason" :min="0" :max="255" style="width: 82px" /></el-form-item>
              <el-form-item label="物理卡"><el-input v-model="trade.cardNoHex" class="mono" style="width: 150px" /></el-form-item>
              <el-form-item><el-button size="small" type="warning" :disabled="!running" @click="call('report_trade', { ...trade, energy: rt.energy })">0x3B 交易记录上报</el-button></el-form-item>
            </el-form>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">周期自动上报（点应用后生效）</div>
            <el-form inline label-width="96px">
              <el-form-item label="心跳间隔(s)"><el-input-number v-model="autoReport.hbIntervalSec" :min="0" :max="3600" style="width: 98px" /></el-form-item>
              <el-form-item label="监测间隔(s)"><el-input-number v-model="autoReport.rtIntervalSec" :min="0" :max="3600" style="width: 98px" /></el-form-item>
              <el-form-item><el-button size="small" type="primary" :disabled="!running" @click="applyAutoReport">应用周期配置</el-button></el-form-item>
              <el-form-item><span class="muted" style="font-size: 12px">当前：心跳={{ status.autoHBSec }}s，监测={{ status.autoRTSec }}s（0 为关闭）</span></el-form-item>
            </el-form>
          </div>

          <div v-if="lastResult" class="section-card" style="margin-bottom: 0">
            <div class="section-title">最近交互：{{ lastResult.summary }}</div>
            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
              <div><div class="muted" style="font-size: 11px">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
              <div><div class="muted" style="font-size: 11px">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex || (lastResult.noAckExpected ? '（单向上送，协议无需应答）' : '') }}</div></div>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane label="交互历史" name="history">
        <div class="section-card" style="height: 100%; display: flex; flex-direction: column; margin-bottom: 0">
          <div class="section-title"><span>最近 60 条交互记录（含自动应答平台下行）</span><el-button size="small" :icon="Delete" @click="clearHistory">清空</el-button></div>
          <el-table :data="history" border stripe size="small" height="100%" empty-text="暂无记录">
            <el-table-column prop="time" label="时间" width="96" class-name="mono" />
            <el-table-column prop="op" label="指令" width="88" class-name="mono" />
            <el-table-column prop="summary" label="摘要" min-width="220">
              <template #default="{ row }"><span :style="row.isError ? 'color: var(--el-color-danger)' : ''">{{ row.summary }}</span></template>
            </el-table-column>
            <el-table-column prop="reqHex" label="TX / 下行 HEX" min-width="180" class-name="mono" />
            <el-table-column prop="rspHex" label="RX / 应答 HEX" min-width="180" class-name="mono" />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane label="原始报文 (Hex)" name="raw">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">发送自定义原始 YKC 报文（可用于测试错误 CRC / V1.5 / 偶数非法帧）</div>
          <el-input v-model="rawHex" type="textarea" :rows="4" class="mono" placeholder="例如: 68 0C 00 00 00 02 55 03 14 12 78 23 05 00 DA 4C" />
          <el-button style="margin-top: 8px" type="primary" :disabled="!running" @click="sendRaw">发送原始报文</el-button>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
