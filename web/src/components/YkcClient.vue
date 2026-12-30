<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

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

const statusLabel = computed(() => ({ connected: tr('已连接', 'Connected'), reconnecting: tr('重连中', 'Reconnecting'), disconnected: tr('已断开', 'Disconnected') }[status.state] || tr('未连接', 'Disconnected')))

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
      ElMessage.info(tr('0x13 实时监测已单向上送（协议无需平台应答）', '0x13 real-time telemetry sent one-way (no platform ACK required)'))
    } else {
      ElMessage.success(lastResult.value?.summary || tr('成功', 'Success'))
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
    ElMessage.success(tr('周期自动上报配置已下发', 'Periodic auto-report config applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  try {
    lastResult.value = await invoke('send_raw', { hex: rawHex.value })
    await loadSnapshot(false)
    ElMessage.success(tr('原始报文已发送', 'Raw frame sent'))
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
    if (res?.ok === false) ElMessage.error(res.error || tr('重连失败', 'Reconnect failed'))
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
        <span class="muted">{{ tr('平台IP', 'Platform IP') }}</span><el-input v-model="config.host" :disabled="running" style="width: 120px" class="mono" />
        <span class="muted">{{ tr('传输层', 'Transport') }}</span><el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        <span class="muted">{{ tr('端口', 'Port') }}</span><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" />
        <span class="muted">{{ tr('桩编码', 'Charger ID') }}</span><el-input v-model="config.pileNo" :disabled="running" style="width: 145px" class="mono" />
        <span class="muted">{{ tr('枪号', 'Gun') }}</span><el-input-number v-model="config.gunNo" :min="1" :max="99" :disabled="running" controls-position="right" style="width: 66px" />
        <span class="muted">{{ tr('版本', 'Ver') }}</span>
        <el-select v-model="config.protoVer" :disabled="running" style="width: 78px">
          <el-option value="V1.6" label="V1.6" />
          <el-option value="V1.5" label="V1.5" />
        </el-select>
        <el-checkbox v-model="config.autoReplyDownlink" :disabled="running">{{ tr('自动应答平台下行', 'Auto-Reply Downlink') }}</el-checkbox>
        <el-checkbox v-model="config.autoReconnect" :disabled="running">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <span class="muted">{{ tr('重连(ms)', 'Retry (ms)') }}</span><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 86px" />
      </div>
      <div style="display: flex; justify-content: space-between; align-items: center; padding-top: 6px; border-top: 1px dashed var(--border); flex-wrap: wrap; gap: 8px">
        <div class="toolbar-group" style="flex-wrap: wrap">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"><span class="dot"></span>{{ statusLabel }}</span>
          <el-tag size="small" type="info">{{ tr('当前枪状态：', 'Gun Status: ') }}{{ mapStatus(status.gunStatusText || '空闲') }}</el-tag>
          <span v-if="status.syncedTime" class="muted mono" style="font-size: 11px">{{ tr('对时：', 'Synced: ') }}{{ status.syncedTime }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="font-size: 11px; color: var(--err)">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('上行业务与周期上报', 'Uplink & Auto-Report')" name="ops">
        <div style="overflow: auto; height: 100%; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('0x01 登录 / 0x03 心跳 / 0x05~0x09 计费模型', '0x01 Login / 0x03 Heartbeat / 0x05–0x09 Billing Model') }}</div>
            <el-form inline label-width="88px">
              <el-form-item :label="tr('桩类型', 'Pile Type')">
                <el-select v-model="config.pileType" style="width: 96px">
                  <el-option :value="0" :label="tr('直流', 'DC')" /><el-option :value="1" :label="tr('交流', 'AC')" />
                </el-select>
              </el-form-item>
              <el-form-item :label="tr('枪数', 'Guns')"><el-input-number v-model="config.gunCnt" :min="1" :max="16" style="width: 78px" /></el-form-item>
              <el-form-item :label="tr('固件', 'Firmware')"><el-input v-model="config.fwVer" class="mono" style="width: 96px" /></el-form-item>
              <el-form-item label="SIM"><el-input v-model="config.sim" class="mono" style="width: 170px" /></el-form-item>
              <el-form-item :label="tr('模型号', 'Model No')"><el-input v-model="config.modelNo" class="mono" style="width: 76px" /></el-form-item>
              <el-form-item :label="tr('心跳态', 'HB State')">
                <el-select v-model="hbForm.gunStatus" style="width: 112px">
                  <el-option :value="0" :label="tr('0 正常', '0 Normal')" /><el-option :value="1" :label="tr('1 故障', '1 Fault')" />
                </el-select>
              </el-form-item>
            </el-form>
            <div class="toolbar-group" style="flex-wrap: wrap">
              <el-button size="small" type="primary" :disabled="!running" @click="call('login', { protoVer: config.protoVer, pileType: config.pileType, gunCnt: config.gunCnt, fwVer: config.fwVer, netType: config.netType, sim: config.sim, carrier: config.carrier })">{{ tr('0x01 登录认证', '0x01 Login') }}</el-button>
              <el-button size="small" :disabled="!running" @click="call('heartbeat', { gunStatus: hbForm.gunStatus })">{{ tr('0x03 心跳', '0x03 Heartbeat') }}</el-button>
              <el-button size="small" :disabled="!running" @click="call('billing_check', { modelNo: config.modelNo })">{{ tr('0x05 计费验证', '0x05 Verify Billing') }}</el-button>
              <el-button size="small" :disabled="!running" @click="call('billing_req')">{{ tr('0x09 计费请求', '0x09 Request Billing') }}</el-button>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('0x13 实时监测（单向上送，无平台应答）与 0x3B 交易记录', '0x13 Real-Time Telemetry (one-way, no ACK) & 0x3B Trade Record') }}</div>
            <el-form inline label-width="92px">
              <el-form-item :label="tr('状态', 'Status')">
                <el-select v-model="rt.status" style="width: 118px">
                  <el-option :value="0" :label="tr('0 离线', '0 Offline')" /><el-option :value="1" :label="tr('1 故障', '1 Fault')" />
                  <el-option :value="2" :label="tr('2 空闲', '2 Idle')" /><el-option :value="3" :label="tr('3 充电中', '3 Charging')" />
                </el-select>
              </el-form-item>
              <el-form-item :label="tr('电压', 'Voltage')"><el-input-number v-model="rt.voltage" :step="1" style="width: 95px" /></el-form-item>
              <el-form-item :label="tr('电流', 'Current')"><el-input-number v-model="rt.current" :step="1" style="width: 95px" /></el-form-item>
              <el-form-item label="SOC"><el-input-number v-model="rt.soc" :min="0" :max="100" style="width: 80px" /></el-form-item>
              <el-form-item :label="tr('电量', 'Energy')"><el-input-number v-model="rt.energy" :precision="4" :step="0.5" style="width: 112px" /></el-form-item>
              <el-form-item><el-button size="small" type="primary" :disabled="!running" :icon="Promotion" @click="call('report_realtime', rt)">{{ tr('0x13 实时监测上报', '0x13 Send Telemetry') }}</el-button></el-form-item>
            </el-form>
            <el-form inline label-width="102px" style="margin-top: 4px">
              <el-form-item label="VIN"><el-input v-model="trade.vin" class="mono" style="width: 165px" /></el-form-item>
              <el-form-item :label="tr('金额', 'Amount')"><el-input-number v-model="trade.amount" :precision="4" :step="1" style="width: 108px" /></el-form-item>
              <el-form-item :label="tr('停止原因', 'Stop Reason')"><el-input-number v-model="trade.stopReason" :min="0" :max="255" style="width: 82px" /></el-form-item>
              <el-form-item :label="tr('物理卡', 'Card HEX')"><el-input v-model="trade.cardNoHex" class="mono" style="width: 150px" /></el-form-item>
              <el-form-item><el-button size="small" type="warning" :disabled="!running" @click="call('report_trade', { ...trade, energy: rt.energy })">{{ tr('0x3B 交易记录上报', '0x3B Send Trade') }}</el-button></el-form-item>
            </el-form>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('周期自动上报（点应用后生效）', 'Periodic Auto-Report (click Apply to activate)') }}</div>
            <el-form inline label-width="120px">
              <el-form-item :label="tr('心跳间隔(s)', 'HB Interval (s)')"><el-input-number v-model="autoReport.hbIntervalSec" :min="0" :max="3600" style="width: 98px" /></el-form-item>
              <el-form-item :label="tr('监测间隔(s)', 'RT Interval (s)')"><el-input-number v-model="autoReport.rtIntervalSec" :min="0" :max="3600" style="width: 98px" /></el-form-item>
              <el-form-item><el-button size="small" type="primary" :disabled="!running" @click="applyAutoReport">{{ tr('应用周期配置', 'Apply Schedule') }}</el-button></el-form-item>
              <el-form-item><span class="muted" style="font-size: 12px">{{ tr(`当前：心跳=${status.autoHBSec}s，监测=${status.autoRTSec}s（0 为关闭）`, `Current: HB=${status.autoHBSec}s, RT=${status.autoRTSec}s (0 = off)`) }}</span></el-form-item>
            </el-form>
          </div>

          <div v-if="lastResult" class="section-card" style="margin-bottom: 0">
            <div class="section-title">{{ tr('最近交互：', 'Latest exchange: ') }}{{ lastResult.summary }}</div>
            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px">
              <div><div class="muted" style="font-size: 11px">TX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.reqHex }}</div></div>
              <div><div class="muted" style="font-size: 11px">RX:</div><div class="hex-box" style="font-size: 11px">{{ lastResult.rspHex || (lastResult.noAckExpected ? tr('（单向上送，协议无需应答）', '(One-way uplink; no ACK expected)') : '') }}</div></div>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('交互历史', 'Exchange History')" name="history">
        <div class="section-card" style="height: 100%; display: flex; flex-direction: column; margin-bottom: 0">
          <div class="section-title"><span>{{ tr('最近 60 条交互记录（含自动应答平台下行）', 'Last 60 exchanges (including auto-replied downlink)') }}</span><el-button size="small" :icon="Delete" @click="clearHistory">{{ tr('清空', 'Clear') }}</el-button></div>
          <el-table :data="history" border stripe size="small" height="100%" :empty-text="tr('暂无记录', 'No records')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
            <el-table-column prop="op" :label="tr('指令', 'Op')" width="88" class-name="mono" />
            <el-table-column prop="summary" :label="tr('摘要', 'Summary')" min-width="220">
              <template #default="{ row }"><span :style="row.isError ? 'color: var(--el-color-danger)' : ''">{{ row.summary }}</span></template>
            </el-table-column>
            <el-table-column prop="reqHex" :label="tr('TX / 下行 HEX', 'TX / Downlink HEX')" min-width="180" class-name="mono" />
            <el-table-column prop="rspHex" :label="tr('RX / 应答 HEX', 'RX / Reply HEX')" min-width="180" class-name="mono" />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始报文 (Hex)', 'Raw Frame (Hex)')" name="raw">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('发送自定义原始 YKC 报文（可用于测试错误 CRC / V1.5 / 偶数非法帧）', 'Send custom raw YKC frame (for testing bad CRC / V1.5 / invalid frames)') }}</div>
          <el-input v-model="rawHex" type="textarea" :rows="4" class="mono" :placeholder="tr('例如: 68 0C 00 00 00 02 55 03 14 12 78 23 05 00 DA 4C', 'e.g. 68 0C 00 00 00 02 55 03 14 12 78 23 05 00 DA 4C')" />
          <el-button style="margin-top: 8px" type="primary" :disabled="!running" @click="sendRaw">{{ tr('发送原始报文', 'Send Raw Frame') }}</el-button>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
