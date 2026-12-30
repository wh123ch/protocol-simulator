<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Promotion, Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('sub')

const config = reactive({
  host: '127.0.0.1',
  port: 7400,
  transport: 'udp',
  localPort: 0,
  domainId: 0,
  participantId: 1,
  multicastGroup: '239.255.0.1',
  enableMulticast: false,
  leaseSec: 20,
  defaultTopic: 'sensors/temperature',
  defaultType: 'TemperatureMsg',
  defaultQoS: { reliability: 'RELIABLE', durability: 'TRANSIENT_LOCAL', historyKind: 'KEEP_LAST', historyDepth: 10, ownership: 'SHARED', partition: '' },
})

const status = reactive({ state: 'stopped', lastError: '', totalTx: 0, totalRx: 0, totalErr: 0 })
const portMap = reactive({ metaMulticast: 7400, userMulticast: 7401, metaUnicast: 7412, userUnicast: 7413 })
const guidPrefix = ref('')
const peers = ref([])
const endpoints = ref([])
const samples = ref([])

const subForm = reactive({
  topic: 'sensors/temperature',
  typeName: 'TemperatureMsg',
  reliability: 'RELIABLE',
  durability: 'TRANSIENT_LOCAL',
  ownership: 'SHARED',
  partition: '',
})
const pubForm = reactive({ topic: 'sensors/temperature', payload: '{"cmd":"ping"}', dispose: false })
const ackForm = reactive({ writerIdx: 1, base: 1, missingText: '1' })
const rawHex = ref('')

function buildConfigPayload() {
  return { ...config, transport: 'udp', port: Number(config.port) || 7400, defaultQoS: { ...config.defaultQoS } }
}
defineExpose({ buildConfigPayload })

function applySnap(s) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.portMap) Object.assign(portMap, s.portMap)
  if (s.guidPrefix) guidPrefix.value = s.guidPrefix
  if (Array.isArray(s.peers)) peers.value = s.peers
  if (Array.isArray(s.endpoints)) endpoints.value = s.endpoints
  if (Array.isArray(s.samples)) samples.value = s.samples
}

async function runCmd(method, params, okMsg) {
  try {
    applySnap(await invoke(method, params || {}))
    if (okMsg) ElMessage.success(okMsg)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function subscribe() {
  await runCmd('subscribe_topic', {
    topic: subForm.topic,
    typeName: subForm.typeName,
    qos: {
      reliability: subForm.reliability,
      durability: subForm.durability,
      historyKind: 'KEEP_LAST',
      historyDepth: 10,
      ownership: subForm.ownership,
      partition: subForm.partition,
    },
  }, tr(`已通告订阅 ${subForm.topic}`, `Announced subscription for ${subForm.topic}`))
}

async function sendAckNack() {
  const missing = String(ackForm.missingText || '').split(/[,\s]+/).map((x) => Number(x)).filter((n) => Number.isFinite(n) && n > 0)
  await runCmd('send_acknack', { writerIdx: Number(ackForm.writerIdx) || 1, base: Number(ackForm.base) || 1, missing }, tr('ACKNACK 已发送', 'ACKNACK sent'))
}

const unsubs = []
onMounted(async () => {
  try {
    const s = await invoke('get_snapshot')
    if (s?.config) Object.assign(config, s.config)
    applySnap(s)
  } catch {}
  unsubs.push(onEvent('dds:client', (p) => applySnap(p)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running }"><span class="dot"></span>{{ running ? tr('RTPS 活跃', 'RTPS Active') : tr('已停止', 'Stopped') }}</span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }} · {{ tr('标准端口', 'Std Ports') }} {{ portMap.metaMulticast }}/{{ portMap.metaUnicast }}/{{ portMap.userUnicast }}</span>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
      <el-form inline label-width="102px" style="margin-top: 8px">
        <el-form-item :label="tr('目标地址', 'Target Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 125px" /></el-form-item>
        <el-form-item :label="tr('目标端口', 'Target Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="udp" label="UDP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('本地端口', 'Local Port')"><el-input-number v-model="config.localPort" :min="0" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item label="Domain"><el-input-number v-model="config.domainId" :min="0" :max="232" style="width: 78px" /></el-form-item>
        <el-form-item label="Participant"><el-input-number v-model="config.participantId" :min="0" :max="119" style="width: 78px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('主题订阅与样本', 'Subscriptions & Samples')" name="sub">
        <div class="section-card">
          <el-form inline label-width="92px">
            <el-form-item :label="tr('主题', 'Topic')"><el-input v-model="subForm.topic" class="mono" style="width: 175px" /></el-form-item>
            <el-form-item :label="tr('类型', 'Type')"><el-input v-model="subForm.typeName" class="mono" style="width: 135px" /></el-form-item>
            <el-form-item label="Reliability">
              <el-select v-model="subForm.reliability" style="width: 130px"><el-option value="RELIABLE" label="RELIABLE" /><el-option value="BEST_EFFORT" label="BEST_EFFORT" /></el-select>
            </el-form-item>
            <el-form-item label="Durability">
              <el-select v-model="subForm.durability" style="width: 148px"><el-option value="TRANSIENT_LOCAL" label="TRANSIENT_LOCAL" /><el-option value="VOLATILE" label="VOLATILE" /></el-select>
            </el-form-item>
            <el-form-item label="Ownership">
              <el-select v-model="subForm.ownership" style="width: 112px"><el-option value="SHARED" label="SHARED" /><el-option value="EXCLUSIVE" label="EXCLUSIVE" /></el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :disabled="!running" @click="subscribe">{{ tr('发送 SEDP 订阅', 'Send SEDP Subscribe') }}</el-button>
            </el-form-item>
          </el-form>
        </div>
        <el-table :data="samples" border stripe size="small" max-height="290" :empty-text="tr('暂无样本，启动后会自动通过 SPDP/SEDP 接收', 'No samples yet; received automatically via SPDP/SEDP after start')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
          <el-table-column prop="dir" :label="tr('方向', 'Dir')" width="62" align="center" />
          <el-table-column prop="topic" :label="tr('主题', 'Topic')" width="165" class-name="mono" />
          <el-table-column prop="sn" label="SN" width="56" align="right" class-name="mono" />
          <el-table-column prop="status" :label="tr('状态', 'Status')" width="98" />
          <el-table-column prop="payload" :label="tr('CDR_LE 载荷', 'CDR_LE Payload')" min-width="220">
            <template #default="{ row }"><span class="mono" style="white-space: pre-wrap; word-break: break-all">{{ row.payload }}</span></template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane :label="tr('发现与端点', 'Discovery & Endpoints')" name="discovery">
        <div class="toolbar-group" style="margin-bottom: 8px">
          <el-button type="primary" :icon="Refresh" :disabled="!running" @click="runCmd('announce_spdp', null, tr('已发送 SPDP 广播', 'SPDP announcement sent'))">{{ tr('重新发送 SPDP 发现', 'Resend SPDP Announce') }}</el-button>
          <span class="muted mono" style="font-size: 12px">{{ tr('本端 GuidPrefix:', 'Local GuidPrefix:') }} {{ guidPrefix }}</span>
        </div>
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
          <el-table :data="peers" border stripe size="small" max-height="260" :empty-text="tr('暂无已发现参与者', 'No discovered participants')">
            <el-table-column prop="guidPrefix" label="GuidPrefix" min-width="150" class-name="mono" />
            <el-table-column prop="addr" :label="tr('地址', 'Addr')" width="135" class-name="mono" />
            <el-table-column prop="version" label="RTPS" width="60" align="center" />
            <el-table-column prop="lastSeen" :label="tr('最近', 'Last Seen')" width="84" class-name="mono" />
          </el-table>
          <el-table :data="endpoints" border stripe size="small" max-height="260" :empty-text="tr('暂无已发现端点', 'No discovered endpoints')">
            <el-table-column prop="kind" :label="tr('角色', 'Role')" width="74" />
            <el-table-column prop="topic" :label="tr('主题', 'Topic')" min-width="135" class-name="mono" />
            <el-table-column label="QoS" min-width="160">
              <template #default="{ row }">{{ row.qos?.reliability }} / {{ row.qos?.durability }}</template>
            </el-table-column>
            <el-table-column prop="compat" :label="tr('RxO 兼容', 'RxO Compat')" min-width="140">
              <template #default="{ row }"><span :style="{ color: row.compat.includes('INCOMPATIBLE') ? 'var(--el-color-danger)' : 'inherit' }">{{ row.compat }}</span></template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('发布与可靠控制', 'Publish & Reliability')" name="pub">
        <div class="section-card">
          <div class="section-title"><span>{{ tr('对等端双向发布（RTPS DATA）', 'Peer Bidirectional Publish (RTPS DATA)') }}</span></div>
          <el-form inline label-width="80px">
            <el-form-item :label="tr('主题', 'Topic')"><el-input v-model="pubForm.topic" class="mono" style="width: 185px" /></el-form-item>
            <el-form-item :label="tr('载荷', 'Payload')"><el-input v-model="pubForm.payload" class="mono" style="width: 260px" /></el-form-item>
            <el-form-item><el-checkbox v-model="pubForm.dispose">Dispose</el-checkbox></el-form-item>
            <el-form-item><el-button type="primary" :icon="Promotion" :disabled="!running" @click="runCmd('publish_sample', { ...pubForm }, tr('样本已发布', 'Sample published'))">{{ tr('发送 DATA', 'Send DATA') }}</el-button></el-form-item>
          </el-form>
        </div>
        <div class="section-card">
          <div class="section-title"><span>{{ tr('手动 ACKNACK（请求重传指定缺失序号）', 'Manual ACKNACK (Request Missing SN Retransmit)') }}</span></div>
          <el-form inline label-width="116px">
            <el-form-item :label="tr('Writer 编号', 'Writer Index')"><el-input-number v-model="ackForm.writerIdx" :min="1" style="width: 88px" /></el-form-item>
            <el-form-item label="Base SN"><el-input-number v-model="ackForm.base" :min="1" style="width: 88px" /></el-form-item>
            <el-form-item :label="tr('缺失 SN 列表', 'Missing SNs')"><el-input v-model="ackForm.missingText" class="mono" :placeholder="tr('如 1,2,4', 'e.g. 1,2,4')" style="width: 160px" /></el-form-item>
            <el-form-item><el-button type="warning" :disabled="!running" @click="sendAckNack">{{ tr('发送 ACKNACK', 'Send ACKNACK') }}</el-button></el-form-item>
          </el-form>
        </div>
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('自定义原始 RTPS 帧 (Hex)', 'Custom Raw RTPS Frame (Hex)') }}</span></div>
          <div style="display: flex; gap: 8px">
            <el-input v-model="rawHex" class="mono" placeholder="52 54 50 53 02 05 01 FF ..." />
            <el-button :disabled="!running" @click="runCmd('send_raw', { hex: rawHex }, tr('已发送', 'Sent'))">{{ tr('发送', 'Send') }}</el-button>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
