<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'
import { tr, mapStatus } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('uds')

const config = reactive({
  host: '127.0.0.1',
  port: 13400,
  transport: 'both',
  useTls: false,
  insecureSkipVerify: true,
  protoVer: 2,
  testerAddr: '0E80',
  targetAddr: '0E01',
  activationType: 0,
  autoActivate: true,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  lastError: '',
  connected: false,
  activated: false,
  peer: '',
  gatewayAddr: '',
  activeSession: 1,
  secLevel: 0,
  lastAckCode: '',
  txFrames: 0,
  rxFrames: 0,
  errors: 0,
})

const targetEcu = ref('0E01')
const suppressPos = ref(false)
const secLevelReq = ref(1)
const routineSub = ref(1)
const routineRid = ref('0201')
const routineOpt = ref('')
const dlAddr = ref('00010000')
const dlData = ref('DE AD BE EF CA FE BA BE')
const lastResult = ref(null)

const didInput = ref('F190')
const didWriteVal = ref('CAL-02')
const didWriteEnc = ref('ascii')
const polls = ref([])

const dtcSub = ref(2)
const dtcMask = ref(0xff)
const dtcSnapHex = ref('010100')
const dtcClearGroup = ref('FFFFFF')

const discMode = ref('all')
const discFilter = ref('')
const discHost = ref('127.0.0.1')
const discPort = ref(13400)
const discTimeout = ref(1200)
const discBusy = ref(false)
const discResults = ref([])
const entityInfo = ref(null)
const powerInfo = ref(null)

const rawUdsHex = ref('22 F1 90')
const rawDoipHex = ref('02 FD 00 05 00 00 00 07 0E 80 00 00 00 00 00')

const statusLabel = computed(() => mapStatus({
  connected: '已连接',
  reconnecting: '重连中',
  disconnected: '已断开',
}[status.state] || '已停止'))

const sessionLabel = computed(() => ({
  1: tr('默认 0x01', 'Default 0x01'),
  2: tr('编程 0x02', 'Prog 0x02'),
  3: tr('扩展 0x03', 'Ext 0x03'),
}[status.activeSession] || `0x0${status.activeSession}`))

const didPresets = computed(() => [
  { did: 'F190', label: 'F190 VIN' },
  { did: 'F187', label: tr('F187 零件号', 'F187 PartNo') },
  { did: 'F189', label: tr('F189 软件版本', 'F189 SWVer') },
  { did: 'F195', label: tr('F195 ECU名称', 'F195 Name') },
  { did: '0100', label: tr('0100 车速', '0100 Speed') },
  { did: '0101', label: tr('0101 转速', '0101 RPM') },
  { did: '0200', label: tr('0200 标定(可写)', '0200 Calib(RW)') },
])

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 13400,
    protoVer: Number(config.protoVer) || 2,
    activationType: Number(config.activationType) || 0,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function reqConn() {
  if (status.state !== 'connected' || !status.connected) {
    ElMessage.warning(tr('请先连接 DoIP 服务端', 'Please connect to DoIP server first'))
    return false
  }
  return true
}

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (!s) return
    if (includeConfig && s.config) {
      Object.assign(config, s.config)
      targetEcu.value = s.config.targetAddr || '0E01'
      discHost.value = s.config.host || '127.0.0.1'
      discPort.value = s.config.port || 13400
    }
    if (s.status) Object.assign(status, s.status)
    if (includeConfig && Array.isArray(s.polls)) polls.value = s.polls
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReconnect() {
  try { await invoke('reconnect') } catch (e) { ElMessage.error(formatError(e)) }
}

async function onActivate() {
  if (!reqConn()) return
  try {
    Object.assign(status, await invoke('routing_activation', { activationType: Number(config.activationType) }))
    ElMessage.success(tr('路由激活成功', 'Routing activated'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function callUDS(cmd, payload) {
  if (!reqConn()) return
  try {
    lastResult.value = await invoke(cmd, { targetAddr: targetEcu.value, ...payload })
    if (lastResult.value?.positive === false) {
      ElMessage.warning(lastResult.value.decoded || 'NRC')
    } else {
      ElMessage.success(lastResult.value?.decoded || 'OK')
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDownloadDemo() {
  if (!reqConn()) return
  try {
    const r = await invoke('uds_download_demo', { targetAddr: targetEcu.value, addrHex: dlAddr.value, dataHex: dlData.value })
    lastResult.value = r?.transferExit || r?.transferData || r?.requestDownload || r
    ElMessage.success(tr(`刷写流程结果: ${r?.step} (${r?.bytesTransferred ?? 0} B)`, `Download step: ${r?.step} (${r?.bytesTransferred ?? 0} B)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onDiscover() {
  discBusy.value = true
  try {
    const list = await invoke('udp_discover', {
      mode: discMode.value,
      filter: discFilter.value,
      host: discHost.value,
      port: Number(discPort.value || 13400),
      timeoutMs: Number(discTimeout.value || 1200),
    })
    discResults.value = Array.isArray(list) ? list : []
    ElMessage.success(tr(`发现 ${discResults.value.length} 个 DoIP 实体`, `Found ${discResults.value.length} DoIP entity(ies)`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { discBusy.value = false }
}

async function onEntityStatus() {
  try {
    entityInfo.value = await invoke('udp_entity_status', { host: discHost.value, port: Number(discPort.value || 13400), timeoutMs: 1500 })
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onPowerMode() {
  try {
    powerInfo.value = await invoke('udp_power_mode', { host: discHost.value, port: Number(discPort.value || 13400), timeoutMs: 1500 })
  } catch (e) { ElMessage.error(formatError(e)) }
}

function useDiscovered(row) {
  const host = String(row.peer || '').split(':')[0]
  if (host) config.host = host
  if (row.logicalAddr) targetEcu.value = row.logicalAddr
  ElMessage.success(tr(`已选用 ${host} (${row.logicalAddr})`, `Selected ${host} (${row.logicalAddr})`))
}

async function onSendRawDoip() {
  if (!reqConn()) return
  try {
    const r = await invoke('send_raw_doip', { hex: rawDoipHex.value })
    ElMessage.success(tr(`已发送 ${r.sentBytes} B`, `Sent ${r.sentBytes} B`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addPoll() {
  polls.value.push({ id: `dp-${Date.now()}`, enabled: true, kind: 'did', targetAddr: targetEcu.value, did: '0100', intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' })
}
async function savePolls() {
  try {
    polls.value = await invoke('set_polls', polls.value)
    ElMessage.success(tr('轮询配置已应用', 'Polling applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('doip:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('doip:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <div class="toolbar" style="padding: 8px 12px 0; margin-bottom: 6px; flex-wrap: wrap; gap: 6px">
      <div class="toolbar-group" style="flex-wrap: wrap">
        <el-input v-model="config.host" :disabled="running" size="small" class="mono" style="width: 118px" />
        <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" size="small" style="width: 96px" controls-position="right" />
        <el-select v-model="config.transport" :disabled="running" size="small" style="width: 108px">
          <el-option value="both" label="TCP + UDP" />
          <el-option value="tcp" label="TCP" />
          <el-option value="udp" label="UDP" />
        </el-select>
        <el-checkbox v-model="config.useTls" :disabled="running" size="small">TLS</el-checkbox>
        <span class="muted">SA:</span>
        <el-input v-model="config.testerAddr" :disabled="running" size="small" class="mono" style="width: 68px" />
        <span class="muted">TA:</span>
        <el-input v-model="targetEcu" size="small" class="mono" style="width: 68px" />
        <el-checkbox v-model="config.autoReconnect" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
        <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" size="small" style="width: 92px" controls-position="right" />
      </div>
      <div class="toolbar-group">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <el-button v-if="running && config.transport !== 'udp' && status.state !== 'connected'" size="small" :icon="Refresh" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        <el-tag v-if="status.activated" size="small" type="success">{{ tr('路由已激活', 'Routed') }}</el-tag>
        <el-tag size="small" type="info">{{ sessionLabel }}</el-tag>
        <el-tag size="small" :type="status.secLevel > 0 ? 'success' : 'warning'">L{{ status.secLevel }}</el-tag>
      </div>
    </div>
    <div v-if="status.lastError && status.state !== 'connected'" style="padding: 0 12px 6px; color: var(--err); font-size: 12px">{{ status.lastError }}</div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('UDS 诊断控制', 'UDS Diagnostics')" name="uds">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
            <span class="muted">{{ tr('目标 ECU:', 'Target ECU:') }}</span>
            <el-button size="small" @click="targetEcu = '0E00'">0E00 GW</el-button>
            <el-button size="small" @click="targetEcu = '0E01'">0E01 ECM</el-button>
            <el-button size="small" @click="targetEcu = '0E02'">0E02 BCM</el-button>
            <el-divider direction="vertical" />
            <el-button size="small" type="success" @click="onActivate">{{ tr('路由激活 (0x0005)', 'Routing Activation (0x0005)') }}</el-button>
            <el-checkbox v-model="suppressPos" size="small">{{ tr('抑制肯定响应 (0x80)', 'suppressPosRsp (0x80)') }}</el-checkbox>
          </div>
          <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
            <span class="muted">{{ tr('会话 0x10:', 'Session 0x10:') }}</span>
            <el-button size="small" @click="callUDS('uds_session', { session: 1, suppress: suppressPos })">{{ tr('默认 0x01', 'Default 0x01') }}</el-button>
            <el-button size="small" type="primary" @click="callUDS('uds_session', { session: 3, suppress: suppressPos })">{{ tr('扩展 0x03', 'Extended 0x03') }}</el-button>
            <el-button size="small" type="warning" @click="callUDS('uds_session', { session: 2, suppress: suppressPos })">{{ tr('编程 0x02', 'Programming 0x02') }}</el-button>
            <el-button size="small" @click="callUDS('uds_tester_present', { suppress: suppressPos })">TesterPresent (0x3E)</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
            <span class="muted">{{ tr('安全 0x27:', 'Security 0x27:') }}</span>
            <el-select v-model="secLevelReq" size="small" style="width: 110px">
              <el-option :value="1" label="Level 1 (01/02)" />
              <el-option :value="2" label="Level 2 (03/04)" />
            </el-select>
            <el-button size="small" type="primary" @click="callUDS('uds_security_unlock', { level: secLevelReq })">{{ tr('自动解锁 (Seed+Key)', 'Auto Unlock (Seed+Key)') }}</el-button>
            <el-divider direction="vertical" />
            <span class="muted">{{ tr('复位 0x11:', 'Reset 0x11:') }}</span>
            <el-button size="small" type="danger" @click="callUDS('uds_ecu_reset', { resetType: 1, suppress: suppressPos })">Hard</el-button>
            <el-button size="small" @click="callUDS('uds_ecu_reset', { resetType: 3, suppress: suppressPos })">Soft</el-button>
            <el-divider direction="vertical" />
            <span class="muted">DTC 0x85:</span>
            <el-button size="small" @click="callUDS('uds_dtc_setting', { enable: true, suppress: suppressPos })">ON</el-button>
            <el-button size="small" @click="callUDS('uds_dtc_setting', { enable: false, suppress: suppressPos })">OFF</el-button>
          </div>
          <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
            <span class="muted">Routine 0x31:</span>
            <el-select v-model="routineSub" size="small" style="width: 118px">
              <el-option :value="1" label="0x01 Start" />
              <el-option :value="2" label="0x02 Stop" />
              <el-option :value="3" label="0x03 Results" />
            </el-select>
            <el-input v-model="routineRid" size="small" class="mono" style="width: 82px" placeholder="0201" />
            <el-input v-model="routineOpt" size="small" class="mono" style="width: 110px" :placeholder="tr('可选 HEX', 'Opt HEX')" />
            <el-button size="small" type="primary" @click="callUDS('uds_routine', { subFunc: routineSub, rid: routineRid, optionHex: routineOpt })">{{ tr('执行例程', 'Run Routine') }}</el-button>
          </div>
          <div class="toolbar-group" style="flex-wrap: wrap">
            <span class="muted">{{ tr('刷写演示 (0x34→36→37):', 'Flash Demo (0x34→36→37):') }}</span>
            <el-input v-model="dlAddr" size="small" class="mono" style="width: 100px" />
            <el-input v-model="dlData" size="small" class="mono" style="width: 220px" />
            <el-button size="small" type="warning" @click="onDownloadDemo">{{ tr('执行刷写演示', 'Run Download Demo') }}</el-button>
          </div>
        </div>
        <div v-if="lastResult" class="section-card">
          <div class="section-title">{{ tr('最新 UDS 应答', 'Latest UDS Response') }}</div>
          <div class="mono" style="font-size: 12px; white-space: pre-wrap; word-break: break-all">
            TA=0x{{ lastResult.targetAddr }} | ACK={{ lastResult.ackCode || '-' }} | SID={{ lastResult.sidHex || '-' }}
            <span v-if="lastResult.nrcHex" style="color: var(--err)"> | NRC={{ lastResult.nrcHex }} ({{ lastResult.nrcDesc }})</span>
            <span v-if="lastResult.pendingCnt"> | RCRRP(0x78)={{ lastResult.pendingCnt }}</span>
            <br /><strong>{{ lastResult.decoded }}</strong>
            <span v-if="lastResult.rawUdsHex"><br />RAW: {{ lastResult.rawUdsHex }}</span>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('DID 读写与轮询', 'DID R/W & Polling')" name="did">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
            <el-button v-for="p in didPresets" :key="p.did" size="small" @click="didInput = p.did">{{ p.label }}</el-button>
          </div>
          <div class="toolbar-group" style="flex-wrap: wrap">
            <span class="muted">DID:</span>
            <el-input v-model="didInput" size="small" class="mono" style="width: 90px" />
            <el-button size="small" type="primary" @click="callUDS('uds_read_did', { did: didInput })">{{ tr('读取 (0x22)', 'Read (0x22)') }}</el-button>
            <el-divider direction="vertical" />
            <el-select v-model="didWriteEnc" size="small" style="width: 92px">
              <el-option value="ascii" label="ASCII" />
              <el-option value="hex" label="HEX" />
              <el-option value="uint16" label="UINT16" />
            </el-select>
            <el-input v-model="didWriteVal" size="small" class="mono" style="width: 170px" />
            <el-button size="small" type="warning" @click="callUDS('uds_write_did', { did: didInput, value: didWriteVal, encoding: didWriteEnc })">{{ tr('写入 (0x2E)', 'Write (0x2E)') }}</el-button>
          </div>
          <div v-if="lastResult" class="mono" style="margin-top: 8px; font-size: 12px">{{ lastResult.decoded }}</div>
        </div>
        <div class="section-card" style="flex: 1">
          <div class="section-title">
            <span>{{ tr('周期轮询任务', 'Periodic Polling') }}</span>
            <div class="toolbar-group">
              <el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增', 'Add') }}</el-button>
              <el-button size="small" type="primary" @click="savePolls">{{ tr('应用', 'Apply') }}</el-button>
            </div>
          </div>
          <el-table :data="polls" border stripe size="small" max-height="220">
            <el-table-column :label="tr('启用', 'On')" width="60" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
            <el-table-column :label="tr('类型', 'Kind')" width="130">
              <template #default="{ row }">
                <el-select v-model="row.kind" size="small">
                  <el-option value="did" label="ReadDID 0x22" />
                  <el-option value="tester_present" label="TesterPresent 0x3E" />
                </el-select>
              </template>
            </el-table-column>
            <el-table-column label="TA" width="84"><template #default="{ row }"><el-input v-model="row.targetAddr" size="small" class="mono" /></template></el-table-column>
            <el-table-column label="DID" width="84"><template #default="{ row }"><el-input v-model="row.did" size="small" class="mono" /></template></el-table-column>
            <el-table-column :label="tr('周期(ms)', 'Interval')" width="100"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" :controls="false" style="width: 100%" /></template></el-table-column>
            <el-table-column :label="tr('结果', 'Result')" min-width="200">
              <template #default="{ row }"><div class="mono" style="white-space: normal; word-break: break-all"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else>{{ row.lastValue || '-' }}</span></div></template>
            </el-table-column>
            <el-table-column prop="updatedAt" :label="tr('时间', 'Time')" width="90" class-name="mono" />
            <el-table-column width="46" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('DTC 故障码', 'DTC Viewer')" name="dtc">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
            <span class="muted">{{ tr('状态掩码:', 'Status Mask:') }}</span>
            <el-input-number v-model="dtcMask" :min="0" :max="255" size="small" style="width: 90px" controls-position="right" />
            <el-button size="small" @click="callUDS('uds_read_dtc', { subFunc: 1, statusMask: dtcMask })">{{ tr('计数 (0x19 01)', 'Count (0x19 01)') }}</el-button>
            <el-button size="small" type="primary" @click="callUDS('uds_read_dtc', { subFunc: 2, statusMask: dtcMask })">{{ tr('按掩码读取 (0x19 02)', 'List by Mask (0x19 02)') }}</el-button>
            <el-button size="small" @click="callUDS('uds_read_dtc', { subFunc: 10 })">{{ tr('全部支持 DTC (0x19 0A)', 'Supported (0x19 0A)') }}</el-button>
          </div>
          <div class="toolbar-group" style="flex-wrap: wrap">
            <span class="muted">DTC HEX:</span>
            <el-input v-model="dtcSnapHex" size="small" class="mono" style="width: 100px" />
            <el-button size="small" @click="callUDS('uds_read_dtc', { subFunc: 4, dtcHex: dtcSnapHex, recordNo: 1 })">{{ tr('读快照 (0x19 04)', 'Snapshot (0x19 04)') }}</el-button>
            <el-divider direction="vertical" />
            <span class="muted">{{ tr('清除组:', 'Clear Group:') }}</span>
            <el-input v-model="dtcClearGroup" size="small" class="mono" style="width: 100px" />
            <el-button size="small" type="danger" @click="callUDS('uds_clear_dtc', { groupHex: dtcClearGroup })">{{ tr('清除 DTC (0x14)', 'Clear DTC (0x14)') }}</el-button>
          </div>
          <pre v-if="lastResult" class="hex-box" style="margin-top: 8px; white-space: pre-wrap; word-break: break-all">{{ lastResult.decoded }}
{{ lastResult.rawUdsHex }}</pre>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('UDP 车辆发现', 'UDP Discovery')" name="discovery">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 8px; flex-wrap: wrap">
            <el-select v-model="discMode" size="small" style="width: 135px">
              <el-option value="all" label="0x0001 ALL" />
              <el-option value="eid" label="0x0002 EID" />
              <el-option value="vin" label="0x0003 VIN" />
            </el-select>
            <el-input v-if="discMode !== 'all'" v-model="discFilter" size="small" class="mono" style="width: 185px" :placeholder="discMode === 'eid' ? '001122334455' : 'LSVPROTO000000001'" />
            <el-input v-model="discHost" size="small" class="mono" style="width: 130px" />
            <el-input-number v-model="discPort" :min="1" :max="65535" size="small" style="width: 96px" controls-position="right" />
            <el-button size="small" type="primary" :loading="discBusy" @click="onDiscover">{{ tr('发送发现', 'Discover') }}</el-button>
            <el-button size="small" @click="onEntityStatus">{{ tr('实体状态 (0x4001)', 'Entity Status (0x4001)') }}</el-button>
            <el-button size="small" @click="onPowerMode">{{ tr('电源模式 (0x4003)', 'Power Mode (0x4003)') }}</el-button>
          </div>
          <el-table :data="discResults" border stripe size="small" max-height="180" :empty-text="tr('点击发送发现探测车辆', 'Click Discover to probe vehicles')">
            <el-table-column prop="peer" :label="tr('来源', 'Peer')" width="150" class-name="mono" />
            <el-table-column prop="vin" label="VIN" width="180" class-name="mono" />
            <el-table-column prop="logicalAddr" label="LA" width="80" class-name="mono" />
            <el-table-column prop="eid" label="EID" width="160" class-name="mono" />
            <el-table-column prop="gid" label="GID" width="160" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="96" align="center">
              <template #default="{ row }"><el-button link type="primary" @click="useDiscovered(row)">{{ tr('选用', 'Use') }}</el-button></template>
            </el-table-column>
          </el-table>
          <div v-if="entityInfo || powerInfo" class="mono muted" style="margin-top: 8px; font-size: 12px">
            <span v-if="entityInfo">EntityStatus: node={{ entityInfo.nodeType }} MCTS={{ entityInfo.maxSockets }} NCTS={{ entityInfo.currentSockets }} MDS={{ entityInfo.maxDataSize }}B</span>
            <span v-if="powerInfo" style="margin-left: 16px">PowerMode: {{ powerInfo.powerMode }}</span>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 HEX', 'Raw HEX')" name="raw">
        <div class="section-card">
          <div class="section-title">{{ tr('发送原始 UDS PDU (封装为 0x8001)', 'Send Raw UDS PDU (wrapped in 0x8001)') }}</div>
          <div class="toolbar-group">
            <el-input v-model="rawUdsHex" size="small" class="mono" style="width: 360px" placeholder="22 F1 90" />
            <el-button size="small" type="primary" @click="callUDS('send_raw_uds', { hex: rawUdsHex, suppress: false })">{{ tr('发送 UDS', 'Send UDS') }}</el-button>
          </div>
        </div>
        <div class="section-card">
          <div class="section-title">{{ tr('发送原始 DoIP 帧 (含 8B 头部)', 'Send Raw DoIP Frame (with 8B header)') }}</div>
          <div class="toolbar-group">
            <el-input v-model="rawDoipHex" size="small" class="mono" style="width: 440px" />
            <el-button size="small" type="warning" @click="onSendRawDoip">{{ tr('发送 DoIP', 'Send DoIP') }}</el-button>
          </div>
        </div>
        <pre v-if="lastResult" class="hex-box" style="white-space: pre-wrap; word-break: break-all">{{ JSON.stringify(lastResult, null, 2) }}</pre>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
