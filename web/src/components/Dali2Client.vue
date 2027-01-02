<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Search, MagicStick } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'

const props = defineProps({ running: Boolean })
const tab = ref('control')

const config = reactive({
  transport: 'tcp',
  host: '127.0.0.1',
  port: 50200,
  portName: '',
  baudRate: 9600,
  dataBits: 8,
  parity: 'N',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  requestTimeoutMs: 2000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  lastError: '',
  peer: '',
  transport: 'tcp',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const luminaires = ref([])
const commissionLog = ref([])
const lastResult = ref(null)
const queryReply = ref(null)
const deviceReply = ref(null)
const rawReply = ref('')

const ctrl = reactive({
  addrType: 'short',
  addr: 0,
  level: 200,
  scene: 0,
  group: 0,
  dtr0: 180,
  sendTwiceMode: 'auto', // 'auto' | 'single' | 'twice'
})

const commForm = reactive({
  unaddressedOnly: false,
  randomise: true,
  startShortAddr: 0,
  scanMaxAddr: 15,
})

const queryForm = reactive({
  addrType: 'short',
  addr: 0,
  opcode: 0x90,
})

const devForm = reactive({
  addrType: 'short',
  addr: 0,
  instanceByte: 0xFE,
  opcode: 0x30,
  isQuery: true,
})

const rawForm = reactive({
  hex: 'FE 05',
  expectReply: false,
})

const addrTypeOptions = computed(() => [
  { value: 'short', label: tr('短地址 (0..63)', 'Short (0..63)') },
  { value: 'group', label: tr('组地址 (0..15)', 'Group (0..15)') },
  { value: 'broadcast', label: tr('广播 (全部)', 'Broadcast (All)') },
  { value: 'unaddressed', label: tr('广播 (未编址)', 'Broadcast (Unaddr)') },
])

const queryOptions = computed(() => [
  { value: 0x90, label: tr('0x90 QUERY_STATUS 状态位图', '0x90 QUERY_STATUS') },
  { value: 0x91, label: tr('0x91 QUERY_GEAR_PRESENT 在线', '0x91 QUERY_GEAR_PRESENT') },
  { value: 0x92, label: tr('0x92 QUERY_LAMP_FAILURE 光源故障', '0x92 QUERY_LAMP_FAILURE') },
  { value: 0x93, label: tr('0x93 QUERY_LAMP_POWER_ON 是否点亮', '0x93 QUERY_LAMP_POWER_ON') },
  { value: 0x99, label: tr('0x99 QUERY_DEVICE_TYPE 设备类型', '0x99 QUERY_DEVICE_TYPE') },
  { value: 0xA0, label: tr('0xA0 QUERY_ACTUAL_LEVEL 当前亮度', '0xA0 QUERY_ACTUAL_LEVEL') },
  { value: 0xA1, label: tr('0xA1 QUERY_MAX_LEVEL 最大亮度', '0xA1 QUERY_MAX_LEVEL') },
  { value: 0xA2, label: tr('0xA2 QUERY_MIN_LEVEL 最小亮度', '0xA2 QUERY_MIN_LEVEL') },
  { value: 0xA5, label: tr('0xA5 QUERY_FADE_TIME_RATE 淡变', '0xA5 QUERY_FADE_TIME_RATE') },
  { value: 0xB0, label: tr('0xB0 QUERY_SCENE_LEVEL(0)', '0xB0 QUERY_SCENE_LEVEL(0)') },
  { value: 0xC0, label: tr('0xC0 QUERY_GROUPS_0_7 组0..7', '0xC0 QUERY_GROUPS_0_7') },
  { value: 0xC1, label: tr('0xC1 QUERY_GROUPS_8_15 组8..15', '0xC1 QUERY_GROUPS_8_15') },
  { value: 0xC2, label: tr('0xC2 QUERY_RANDOM_ADDR_H', '0xC2 QUERY_RANDOM_ADDR_H') },
  { value: 0xC3, label: tr('0xC3 QUERY_RANDOM_ADDR_M', '0xC3 QUERY_RANDOM_ADDR_M') },
  { value: 0xC4, label: tr('0xC4 QUERY_RANDOM_ADDR_L', '0xC4 QUERY_RANDOM_ADDR_L') },
])

const devOpOptions = computed(() => [
  { value: 0x30, label: tr('0x30 QUERY_DEVICE_STATUS 状态', '0x30 QUERY_DEVICE_STATUS'), isQuery: true },
  { value: 0x33, label: tr('0x33 QUERY_MISSING_SHORT_ADDR', '0x33 QUERY_MISSING_SHORT_ADDR'), isQuery: true },
  { value: 0x34, label: tr('0x34 QUERY_VERSION_NUMBER 版本', '0x34 QUERY_VERSION_NUMBER'), isQuery: true },
  { value: 0x35, label: tr('0x35 QUERY_NUMBER_OF_INSTANCES 实例数', '0x35 QUERY_NUMBER_OF_INSTANCES'), isQuery: true },
  { value: 0x39, label: tr('0x39 QUERY_RANDOM_ADDR_H', '0x39 QUERY_RANDOM_ADDR_H'), isQuery: true },
  { value: 0x00, label: tr('0x00 IDENTIFY_DEVICE 识别', '0x00 IDENTIFY_DEVICE'), isQuery: false },
  { value: 0x10, label: tr('0x10 RESET 复位', '0x10 RESET'), isQuery: false },
])

const stateLabel = computed(() => mapStatus(status.state))

function sendTwiceArg() {
  if (ctrl.sendTwiceMode === 'single') return false
  if (ctrl.sendTwiceMode === 'twice') return true
  return null
}

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 50200,
    baudRate: Number(config.baudRate) || 9600,
    dataBits: Number(config.dataBits) || 8,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 2000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.luminaires)) luminaires.value = s.luminaires
  if (Array.isArray(s.commissionLog)) commissionLog.value = s.commissionLog
  if (s.lastResult !== undefined) lastResult.value = s.lastResult
  if (s.queryReply !== undefined) queryReply.value = s.queryReply
  if (s.deviceReply !== undefined) deviceReply.value = s.deviceReply
  if (s.rawReply !== undefined) rawReply.value = s.rawReply
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function runCmd(method, params = {}, okMsg) {
  try {
    const res = await invoke(method, params)
    applySnap(res, false)
    if (okMsg) ElMessage.success(okMsg)
    else if (res?.lastResult?.summary) ElMessage.success(res.lastResult.summary)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res?.ok === false) ElMessage.error(res.error || tr('重连失败', 'Reconnect failed'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function sendDAPC() {
  runCmd('direct_arc', { addrType: ctrl.addrType, addr: Number(ctrl.addr) || 0, level: Number(ctrl.level) })
}

function sendStd(opcode, useDtr0 = false) {
  runCmd('gear_cmd', {
    addrType: ctrl.addrType,
    addr: Number(ctrl.addr) || 0,
    opcode,
    useDtr0,
    dtr0: Number(ctrl.dtr0) || 0,
    sendTwice: sendTwiceArg(),
  })
}

function onDevOpChange(val) {
  const hit = devOpOptions.value.find((o) => o.value === val)
  if (hit) devForm.isQuery = hit.isQuery
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('dali2:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('dali2:client_data', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div class="muted" style="font-size: 11px; margin-bottom: 6px">
        {{ tr('说明：TCP 模式使用 0xAA <bits> <data...> <xor> 二进制网关帧（默认端口 50200）；串口模式使用 9600 8N1 ASCII HEX 行。', 'Note: TCP uses 0xAA <bits> <data...> <xor> binary gateway framing (port 50200); Serial uses 9600 8N1 ASCII HEX lines.') }}
      </div>
      <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 6px">
        <span class="muted">{{ tr('服务端地址', 'Server Addr') }}</span>
        <el-input v-model="config.host" :disabled="running || config.transport === 'serial'" size="small" class="mono" style="width: 132px" />
        <el-select v-model="config.transport" :disabled="running" size="small" style="width: 112px">
          <el-option value="tcp" label="TCP" />
          <el-option value="serial" :label="tr('串口 Serial', 'Serial')" />
        </el-select>
        <template v-if="config.transport === 'tcp'">
          <span class="muted">{{ tr('端口', 'Port') }}</span>
          <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" :controls="false" size="small" style="width: 72px" />
          <el-checkbox v-model="config.autoReconnect" :disabled="running" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
          <span class="muted">{{ tr('间隔(ms)', 'Retry(ms)') }}</span>
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" :controls="false" size="small" style="width: 68px" />
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </template>
      </div>
      <SerialConfigBar v-if="config.transport === 'serial'" :model-value="config" :disabled="running" show-timeout style="margin-bottom: 6px" />
      <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ stateLabel }}
        </span>
        <span class="muted mono" style="font-size: 12px">{{ status.peer || '—' }}</span>
        <span class="muted mono" style="font-size: 12px">TX {{ status.totalTx }} / RX {{ status.totalRx }} / ERR {{ status.totalErr }}</span>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
    </div>

    <el-tabs v-model="tab" class="full-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('调光 / 场景 / 组控', 'Arc / Scenes / Groups')" name="control">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('寻址与直接弧光功率 (DAPC)', 'Addressing & Direct Arc Power (DAPC)') }}</span></div>
            <div class="toolbar-group" style="flex-wrap: wrap; gap: 8px; margin-bottom: 10px">
              <el-select v-model="ctrl.addrType" size="small" style="width: 158px">
                <el-option v-for="o in addrTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
              <el-input-number v-if="ctrl.addrType === 'short' || ctrl.addrType === 'group'" v-model="ctrl.addr" :min="0" :max="ctrl.addrType === 'group' ? 15 : 63" size="small" style="width: 90px" />
              <span class="muted">{{ tr('发两次规则:', 'Send-Twice:') }}</span>
              <el-select v-model="ctrl.sendTwiceMode" size="small" style="width: 138px">
                <el-option value="auto" :label="tr('按规范自动', 'Auto (per spec)')" />
                <el-option value="single" :label="tr('强制单帧测试', 'Single (test)')" />
                <el-option value="twice" :label="tr('强制双帧', 'Force 2x')" />
              </el-select>
            </div>
            <div style="display: flex; align-items: center; gap: 12px; margin-bottom: 10px">
              <span class="muted" style="width: 68px">{{ tr('亮度级别', 'Arc Level') }}</span>
              <el-slider v-model="ctrl.level" :min="0" :max="254" style="flex: 1" />
              <span class="mono" style="width: 40px; text-align: right">{{ ctrl.level }}</span>
              <el-button size="small" type="primary" :disabled="!running" @click="sendDAPC">{{ tr('发送 DAPC', 'Send DAPC') }}</el-button>
            </div>
            <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px">
              <el-button size="small" :disabled="!running" @click="sendStd(0x00)">OFF</el-button>
              <el-button size="small" :disabled="!running" @click="sendStd(0x01)">UP</el-button>
              <el-button size="small" :disabled="!running" @click="sendStd(0x02)">DOWN</el-button>
              <el-button size="small" :disabled="!running" @click="sendStd(0x03)">STEP_UP</el-button>
              <el-button size="small" :disabled="!running" @click="sendStd(0x04)">STEP_DOWN</el-button>
              <el-button size="small" type="warning" :disabled="!running" @click="sendStd(0x05)">RECALL_MAX</el-button>
              <el-button size="small" :disabled="!running" @click="sendStd(0x06)">RECALL_MIN</el-button>
              <el-button size="small" type="danger" :disabled="!running" @click="sendStd(0x20)">RESET (2x)</el-button>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('场景 / 组管理 / DTR0 配置', 'Scenes / Groups / DTR0 Config') }}</span></div>
            <div class="toolbar-group" style="flex-wrap: wrap; gap: 8px">
              <span class="muted">{{ tr('场景 S:', 'Scene S:') }}</span>
              <el-input-number v-model="ctrl.scene" :min="0" :max="15" size="small" style="width: 82px" />
              <el-button size="small" :disabled="!running" @click="sendStd(0x10 + ctrl.scene)">GOTO_SCENE</el-button>
              <span class="muted">DTR0:</span>
              <el-input-number v-model="ctrl.dtr0" :min="0" :max="255" size="small" style="width: 86px" />
              <el-button size="small" :disabled="!running" @click="sendStd(0x40 + ctrl.scene, true)">SET_SCENE (2x)</el-button>
              <el-button size="small" :disabled="!running" @click="sendStd(0x50 + ctrl.scene)">RM_SCENE (2x)</el-button>
              <span class="muted">{{ tr('组 G:', 'Group G:') }}</span>
              <el-input-number v-model="ctrl.group" :min="0" :max="15" size="small" style="width: 82px" />
              <el-button size="small" :disabled="!running" @click="sendStd(0x60 + ctrl.group)">ADD_GROUP (2x)</el-button>
              <el-button size="small" :disabled="!running" @click="sendStd(0x70 + ctrl.group)">RM_GROUP (2x)</el-button>
              <el-button size="small" :disabled="!running" @click="sendStd(0x2A, true)">SET_MAX</el-button>
              <el-button size="small" :disabled="!running" @click="sendStd(0x2B, true)">SET_MIN</el-button>
              <el-button size="small" :disabled="!running" @click="sendStd(0x2E, true)">SET_FADE_TIME</el-button>
            </div>
          </div>

          <div v-if="lastResult" class="section-card" style="margin-bottom: 0; padding: 8px 12px">
            <span class="muted mono" style="font-size: 12px">[{{ lastResult.time }}] </span>
            <span class="mono" :style="{ color: lastResult.ok ? 'var(--el-color-success)' : 'var(--el-color-danger)', fontSize: '12px' }">{{ lastResult.summary }}</span>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('编址向导 / 总线扫描', 'Commissioning & Scan')" name="commission">
        <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('IEC 62386-102 二分搜索编址向导', 'IEC 62386-102 Binary Search Commissioning') }}</span></div>
            <div class="toolbar-group" style="flex-wrap: wrap; gap: 10px">
              <el-checkbox v-model="commForm.unaddressedOnly">{{ tr('仅未编址灯具 (0xFF)', 'Unaddressed Only (0xFF)') }}</el-checkbox>
              <el-checkbox v-model="commForm.randomise">{{ tr('重新随机化 24 位地址', 'Randomise 24-bit') }}</el-checkbox>
              <span class="muted">{{ tr('起始短地址:', 'Start Addr:') }}</span>
              <el-input-number v-model="commForm.startShortAddr" :min="0" :max="63" size="small" style="width: 82px" />
              <el-button type="primary" size="small" :icon="MagicStick" :disabled="!running" @click="runCmd('commission', { ...commForm })">{{ tr('一键自动编址', 'Auto Commission') }}</el-button>
              <el-divider direction="vertical" />
              <span class="muted">{{ tr('扫描上限:', 'Scan Max:') }}</span>
              <el-input-number v-model="commForm.scanMaxAddr" :min="0" :max="63" size="small" style="width: 82px" />
              <el-button size="small" :icon="Search" :disabled="!running" @click="runCmd('scan_bus', { maxAddr: commForm.scanMaxAddr })">{{ tr('扫描总线', 'Scan Bus') }}</el-button>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('编址分配结果', 'Commissioning Results') }}</span></div>
            <el-table :data="commissionLog" border stripe size="small" :empty-text="tr('尚未执行编址', 'No commissioning run yet')">
              <el-table-column prop="randomAddrHex" :label="tr('24位随机地址', 'Random Addr')" width="140" class-name="mono" />
              <el-table-column prop="oldShortAddr" :label="tr('原短地址', 'Old Addr')" width="100" align="center" class-name="mono" />
              <el-table-column prop="newShortAddr" :label="tr('新短地址', 'New Addr')" width="100" align="center" class-name="mono" />
              <el-table-column prop="steps" :label="tr('二分比较步数', 'Search Steps')" width="120" align="center" class-name="mono" />
            </el-table>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('已发现灯具表', 'Discovered Luminaires') }}</span></div>
            <el-table :data="luminaires" border stripe size="small" :empty-text="tr('尚未扫描或查询', 'No luminaires discovered yet')">
              <el-table-column prop="shortAddr" :label="tr('短地址', 'Addr')" width="72" align="center" class-name="mono" />
              <el-table-column prop="actualLevel" :label="tr('当前亮度', 'Level')" width="84" align="right" class-name="mono" />
              <el-table-column prop="minLevel" label="Min" width="60" align="right" class-name="mono" />
              <el-table-column prop="maxLevel" label="Max" width="60" align="right" class-name="mono" />
              <el-table-column prop="statusHex" :label="tr('状态字节', 'Status')" width="84" align="center" class-name="mono" />
              <el-table-column prop="statusText" :label="tr('状态解析', 'Decoded Status')" min-width="180" />
              <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="96" class-name="mono" />
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('查询面板', 'Queries')" name="query">
        <div style="display: flex; flex-direction: column; gap: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('IEC 62386-102 查询指令', 'IEC 62386-102 Query Commands') }}</span></div>
            <div class="toolbar-group" style="flex-wrap: wrap; gap: 8px">
              <el-select v-model="queryForm.addrType" size="small" style="width: 150px">
                <el-option v-for="o in addrTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
              <el-input-number v-if="queryForm.addrType === 'short' || queryForm.addrType === 'group'" v-model="queryForm.addr" :min="0" :max="queryForm.addrType === 'group' ? 15 : 63" size="small" style="width: 82px" />
              <el-select v-model="queryForm.opcode" size="small" style="width: 280px">
                <el-option v-for="o in queryOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
              <el-button type="primary" size="small" :icon="Promotion" :disabled="!running" @click="runCmd('query', { ...queryForm })">{{ tr('发送查询', 'Query') }}</el-button>
            </div>
          </div>
          <div v-if="queryReply" class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('最新应答', 'Latest Reply') }}</span></div>
            <div class="mono" style="font-size: 13px">
              <span v-if="queryReply.silence">{{ tr('NO (总线静默 / 无应答)', 'NO (bus silence / no reply)') }}</span>
              <span v-else-if="queryReply.collision">{{ tr('YES (多机碰撞)', 'YES (multi-gear collision)') }}</span>
              <span v-else>0x{{ queryReply.rawHex }} — {{ queryReply.meaning }}</span>
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('Part 103 (24-bit) / 原始 HEX', 'Part 103 & Raw HEX')" name="raw">
        <div style="display: flex; flex-direction: column; gap: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('24-bit 控制设备帧构造 (IEC 62386-103)', '24-bit Control Device Builder (IEC 62386-103)') }}</span></div>
            <div class="toolbar-group" style="flex-wrap: wrap; gap: 8px">
              <el-select v-model="devForm.addrType" size="small" style="width: 140px">
                <el-option value="short" :label="tr('短地址', 'Short')" />
                <el-option value="broadcast" :label="tr('广播', 'Broadcast')" />
              </el-select>
              <el-input-number v-if="devForm.addrType === 'short'" v-model="devForm.addr" :min="0" :max="63" size="small" style="width: 78px" />
              <span class="muted">Instance:</span>
              <el-input-number v-model="devForm.instanceByte" :min="0" :max="255" :controls="false" size="small" style="width: 66px" />
              <el-select v-model="devForm.opcode" size="small" style="width: 260px" @change="onDevOpChange">
                <el-option v-for="o in devOpOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
              <el-checkbox v-model="devForm.isQuery">{{ tr('等待应答', 'Expect Reply') }}</el-checkbox>
              <el-button type="primary" size="small" :disabled="!running" @click="runCmd('device_cmd', { ...devForm })">{{ tr('发送 24-bit 帧', 'Send 24-bit') }}</el-button>
            </div>
            <div v-if="deviceReply" class="mono" style="margin-top: 8px; font-size: 12px">{{ deviceReply.meaning }} ({{ deviceReply.rawHex || 'NO' }})</div>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('自定义原始 DALI 帧 (1/2/3 字节 HEX)', 'Raw DALI Frame (1/2/3-byte HEX)') }}</span></div>
            <div class="toolbar-group" style="gap: 8px">
              <el-input v-model="rawForm.hex" class="mono" size="small" style="width: 240px" placeholder="FE 05 / 01 FE 30" />
              <el-checkbox v-model="rawForm.expectReply">{{ tr('等待 8-bit 应答', 'Wait Reply') }}</el-checkbox>
              <el-button type="primary" size="small" :disabled="!running" @click="runCmd('send_raw', { ...rawForm })">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
              <span v-if="rawReply" class="mono muted" style="font-size: 12px">{{ tr('应答:', 'Reply:') }} {{ rawReply }}</span>
            </div>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
