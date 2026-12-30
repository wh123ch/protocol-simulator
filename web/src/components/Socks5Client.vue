<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Connection, Promotion, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 1080,
  transport: 'tcp',
  authMethod: 'auto',
  username: '',
  password: '',
  connectTimeoutMs: 5000,
  timeoutMs: 10000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  defaultTargetHost: '127.0.0.1',
  defaultTargetPort: 8080,
  defaultAtyp: 'auto',
})

const status = reactive({
  state: 'stopped',
  connected: false,
  lastError: '',
  peer: '',
  selectedMethod: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const tester = reactive({
  targetHost: '127.0.0.1',
  targetPort: 8080,
  atyp: 'auto',
  payload: 'Hello SOCKS5',
  payloadFormat: 'text',
  expectReply: true,
  triggerBindTest: true,
  timeoutMs: 5000,
})

const rawHex = ref('05 01 00')
const rawExpectReply = ref(true)
const history = ref([])
const busy = ref(false)

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接 (空闲监测中)', 'Connected (Idle Monitor)')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 1080,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    timeoutMs: Number(config.timeoutMs) || 10000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    defaultTargetPort: Number(config.defaultTargetPort) || 8080,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.history)) history.value = s.history
  if (includeConfig && s.config) {
    Object.assign(config, s.config)
    tester.targetHost = s.config.defaultTargetHost || '127.0.0.1'
    tester.targetPort = s.config.defaultTargetPort || 8080
    tester.atyp = s.config.defaultAtyp || 'auto'
  }
}

async function onReconnect() {
  try {
    applySnap(await invoke('reconnect'), false)
    ElMessage.info(tr('已触发立即重连', 'Immediate reconnect triggered'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function doConnectSend() {
  busy.value = true
  try {
    const r = await invoke('connect_and_send', {
      targetHost: tester.targetHost.trim(),
      targetPort: Number(tester.targetPort) || 80,
      atyp: tester.atyp,
      payload: tester.payload,
      payloadFormat: tester.payloadFormat,
      readReply: tester.expectReply,
      timeoutMs: Number(tester.timeoutMs) || 5000,
    })
    applySnap(r, false)
    ElMessage.success(tr(`CONNECT 成功 (${r.action?.repCode})`, `CONNECT succeeded (${r.action?.repCode})`))
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    busy.value = false
  }
}

async function doBindTest() {
  busy.value = true
  try {
    const r = await invoke('bind_request', {
      expectedHost: '0.0.0.0',
      expectedPort: 0,
      atyp: 'ipv4',
      timeoutMs: Number(tester.timeoutMs) || 5000,
      sendPayload: tester.payload || 'SOCKS5-BIND-OK',
      triggerTest: tester.triggerBindTest,
    })
    applySnap(r, false)
    ElMessage.success(tr(`BIND 完成: 监听=${r.action?.bindAddr}, 入站=${r.action?.bindAddr2}`, `BIND done: listen=${r.action?.bindAddr}, inbound=${r.action?.bindAddr2}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    busy.value = false
  }
}

async function doUDPSend() {
  busy.value = true
  try {
    const r = await invoke('udp_associate_send', {
      targetHost: tester.targetHost.trim(),
      targetPort: Number(tester.targetPort) || 53,
      atyp: tester.atyp,
      payload: tester.payload,
      payloadFormat: tester.payloadFormat,
      expectReply: tester.expectReply,
      timeoutMs: Number(tester.timeoutMs) || 5000,
    })
    applySnap(r, false)
    ElMessage.success(tr(`UDP ASSOCIATE 完成 (中继=${r.action?.bindAddr})`, `UDP ASSOCIATE done (relay=${r.action?.bindAddr})`))
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    busy.value = false
  }
}

async function doSendRaw() {
  busy.value = true
  try {
    const r = await invoke('send_raw', {
      hex: rawHex.value,
      expectReply: rawExpectReply.value,
      timeoutMs: 2000,
    })
    applySnap(r, false)
    ElMessage.success(tr('原始报文已发送', 'Raw packet sent'))
  } catch (e) {
    ElMessage.error(formatError(e))
  } finally {
    busy.value = false
  }
}

async function clearHistory() {
  try {
    applySnap(await invoke('clear_history'), false)
  } catch {}
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('socks5:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 8px">
        <div class="toolbar-group">
          <span
            class="status-pill"
            :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }"
          >
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <span v-if="status.selectedMethod" class="muted mono" style="font-size: 11px">{{ tr('方法:', 'Method:') }} {{ status.selectedMethod }}</span>
          <span class="muted mono" style="font-size: 11px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
          <span v-if="status.lastError" class="mono" style="font-size: 11px; color: var(--el-color-danger)">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>

      <el-form inline label-width="102px">
        <el-form-item :label="tr('代理地址', 'Proxy Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 82px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('认证方式', 'Auth Method')">
          <el-select v-model="config.authMethod" :disabled="running" style="width: 162px">
            <el-option value="auto" :label="tr('自动 (0x00/0x02)', 'Auto (0x00/0x02)')" />
            <el-option value="none" :label="tr('免认证 (0x00)', 'No Auth (0x00)')" />
            <el-option value="userpass" :label="tr('用户密码 (0x02)', 'User/Pass (0x02)')" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="config.username" :disabled="running" class="mono" style="width: 110px" :placeholder="tr('可选', 'Optional')" /></el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running" show-password class="mono" style="width: 120px" :placeholder="tr('可选', 'Optional')" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 105px" /><span class="muted" style="margin-left: 4px; font-size: 11px">ms</span></el-form-item>
      </el-form>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
      <div class="section-title">
        <span>{{ tr('代理隧道测试（独立隧道连接，不影响常驻控制连接监测）', 'Proxy Tunnel Tester (uses separate connections without affecting control monitoring)') }}</span>
      </div>
      <el-form inline label-width="102px">
        <el-form-item :label="tr('目标主机', 'Target Host')"><el-input v-model="tester.targetHost" class="mono" style="width: 155px" :placeholder="tr('IPv4 / 域名 / IPv6', 'IPv4 / Domain / IPv6')" /></el-form-item>
        <el-form-item :label="tr('目标端口', 'Target Port')"><el-input-number v-model="tester.targetPort" :min="1" :max="65535" style="width: 96px" /></el-form-item>
        <el-form-item label="ATYP">
          <el-select v-model="tester.atyp" style="width: 126px">
            <el-option value="auto" :label="tr('自动检测', 'Auto Detect')" />
            <el-option value="ipv4" label="IPv4 (0x01)" />
            <el-option value="domain" :label="tr('域名 (0x03)', 'Domain (0x03)')" />
            <el-option value="ipv6" label="IPv6 (0x04)" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('载荷格式', 'Payload Format')">
          <el-select v-model="tester.payloadFormat" style="width: 84px">
            <el-option value="text" :label="tr('文本', 'Text')" />
            <el-option value="hex" label="Hex" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('等待回包', 'Expect Reply')"><el-checkbox v-model="tester.expectReply" /></el-form-item>
        <el-form-item :label="tr('BIND 自测', 'BIND Self-Test')"><el-checkbox v-model="tester.triggerBindTest" :title="tr('自动回连 BND.ADDR 触发二次应答', 'Auto dial BND.ADDR to trigger 2nd reply')" /></el-form-item>
      </el-form>
      <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
        <el-input v-model="tester.payload" class="mono" :placeholder="tr('要通过代理隧道发送的数据（留空仅握手测试）', 'Payload to send through tunnel (blank = handshake only)')" style="flex: 1; min-width: 220px" />
        <el-button type="primary" :icon="Connection" :loading="busy" :disabled="!running" @click="doConnectSend">{{ tr('CONNECT 隧道发送', 'CONNECT & Send') }}</el-button>
        <el-button type="warning" :loading="busy" :disabled="!running" @click="doBindTest">{{ tr('BIND 二次应答', 'BIND 2-Stage') }}</el-button>
        <el-button type="success" :loading="busy" :disabled="!running" @click="doUDPSend">UDP ASSOCIATE</el-button>
      </div>
    </div>

    <div class="section-card" style="flex: 1; min-height: 0; margin-bottom: 0; display: flex; flex-direction: column">
      <div class="section-title">
        <span>{{ tr(`执行记录（${history.length}）`, `Execution History (${history.length})`) }}</span>
        <el-button size="small" :icon="Delete" @click="clearHistory">{{ tr('清空', 'Clear') }}</el-button>
      </div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="history" height="100%" border stripe size="small" :empty-text="tr('执行 CONNECT / BIND / UDP ASSOCIATE / 原始报文 后显示结果', 'Run CONNECT / BIND / UDP ASSOCIATE / Raw frame to view results')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="76" class-name="mono" />
          <el-table-column prop="cmd" label="CMD" width="110" align="center" class-name="mono" />
          <el-table-column prop="target" :label="tr('目标', 'Target')" width="145" class-name="mono" />
          <el-table-column :label="tr('BND 地址', 'BND Addr')" width="150" class-name="mono">
            <template #default="{ row }">
              <div>{{ row.bindAddr || '—' }}</div>
              <div v-if="row.bindAddr2" class="muted">2nd: {{ row.bindAddr2 }}</div>
            </template>
          </el-table-column>
          <el-table-column prop="repCode" label="REP" width="135" class-name="mono">
            <template #default="{ row }"><span style="white-space: normal; word-break: break-all">{{ row.repCode || '—' }}</span></template>
          </el-table-column>
          <el-table-column :label="tr('状态', 'Status')" width="84" align="center">
            <template #default="{ row }"><el-tag :type="row.success ? 'success' : 'danger'" size="small">{{ row.success ? tr('成功', 'Success') : tr('失败', 'Failed') }}</el-tag></template>
          </el-table-column>
          <el-table-column :label="tr('耗时(ms)', 'RTT (ms)')" width="86" align="right" class-name="mono">
            <template #default="{ row }">{{ (row.latencyMs ?? 0).toFixed(1) }}</template>
          </el-table-column>
          <el-table-column :label="tr('回包 / 错误', 'Reply / Error')" min-width="180">
            <template #default="{ row }">
              <div v-if="row.response" class="mono" style="white-space: normal; word-break: break-all">{{ row.response }}</div>
              <div v-if="row.error" style="white-space: normal; word-break: break-all; color: var(--el-color-danger)">{{ row.error }}</div>
            </template>
          </el-table-column>
        </el-table>
      </div>
      <div style="display: flex; gap: 8px; align-items: center; margin-top: 8px">
        <el-input v-model="rawHex" class="mono" :placeholder="tr('原始 SOCKS5 TCP 报文 HEX（如 05 01 00）', 'Raw SOCKS5 TCP packet HEX (e.g. 05 01 00)')" />
        <el-checkbox v-model="rawExpectReply">{{ tr('等待回包', 'Expect Reply') }}</el-checkbox>
        <el-button :icon="Promotion" :loading="busy" :disabled="!running" @click="doSendRaw">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
      </div>
    </div>
  </div>
</template>
