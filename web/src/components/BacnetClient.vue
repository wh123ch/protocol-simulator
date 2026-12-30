<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('rw')
const config = reactive({ host: '127.0.0.1', port: 47808, timeoutMs: 2500, maxRetries: 1, localPort: 0 })
const devices = ref([])
const covs = ref([])
const rp = reactive({ objType: 0, instance: 0, propertyId: 85, arrayIndex: '', result: '' })
const wp = reactive({ objType: 1, instance: 0, propertyId: 85, kind: 'real', value: '50', priority: 8 })
const covForm = reactive({ processId: 1, objType: 0, instance: 0, confirmed: true, lifetime: 300 })
const fileForm = reactive({ instance: 0, start: 0, count: 256, content: '', result: '' })
const rawHex = ref('')

function buildConfigPayload() { return { ...config, port: Number(config.port), timeoutMs: Number(config.timeoutMs), maxRetries: Number(config.maxRetries), localPort: Number(config.localPort || 0) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  devices.value = Array.isArray(s.devices) ? s.devices : []
  covs.value = Array.isArray(s.covs) ? s.covs : []
}
async function onWhoIs(broadcast = false) {
  try { devices.value = await invoke('who_is', { broadcast }); ElMessage.success(tr(`发现 ${devices.value.length} 台设备`, `Found ${devices.value.length} device(s)`)) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onRead() {
  try {
    const idx = rp.arrayIndex === '' ? null : Number(rp.arrayIndex)
    const r = await invoke('read_property', { objType: Number(rp.objType), instance: Number(rp.instance), propertyId: Number(rp.propertyId), arrayIndex: idx })
    rp.result = `${r.object}.${r.property} = ${r.value}`
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onWrite() {
  let val = { kind: wp.kind }
  if (wp.kind === 'real' || wp.kind === 'double') val.float = Number(wp.value)
  else if (wp.kind === 'unsigned' || wp.kind === 'enum') val.uint = Number(wp.value)
  else if (wp.kind === 'signed') val.int = Number(wp.value)
  else if (wp.kind === 'bool') val.bool = wp.value === 'true' || wp.value === '1'
  else if (wp.kind === 'string') val.str = wp.value
  try {
    await invoke('write_property', { objType: Number(wp.objType), instance: Number(wp.instance), propertyId: Number(wp.propertyId), value: val, priority: Number(wp.priority || 0) })
    ElMessage.success(tr('WriteProperty 成功', 'WriteProperty succeeded'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onCOV(cancel = false) {
  try {
    await invoke('subscribe_cov', { processId: Number(covForm.processId), objType: Number(covForm.objType), instance: Number(covForm.instance), confirmed: covForm.confirmed, lifetime: Number(covForm.lifetime), cancel })
    ElMessage.success(cancel ? tr('已取消 COV 订阅', 'COV unsubscribed') : tr('COV 订阅成功', 'COV subscribed'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function onReadFile() {
  try { const r = await invoke('read_file', { instance: Number(fileForm.instance), start: Number(fileForm.start), count: Number(fileForm.count) }); fileForm.result = r.data || '' } catch (e) { ElMessage.error(formatError(e)) }
}
async function onWriteFile() {
  try { await invoke('write_file', { instance: Number(fileForm.instance), start: Number(fileForm.start), content: fileForm.content }); ElMessage.success(tr('文件写入成功', 'File write succeeded')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onDCC(state) {
  try { await invoke('dcc', { state, password: '' }); ElMessage.success(tr('DeviceCommunicationControl 已执行', 'DeviceCommunicationControl executed')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onTimeSync() {
  try { await invoke('time_sync', { utc: false }); ElMessage.success(tr('已发送 TimeSynchronization', 'TimeSynchronization sent')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onRegisterFDT() {
  try { await invoke('register_foreign', { ttl: 120 }); ElMessage.success(tr('已发送 Register-Foreign-Device (TTL=120s)', 'Register-Foreign-Device sent (TTL=120s)')) } catch (e) { ElMessage.error(formatError(e)) }
}
async function onSendRaw() {
  try { await invoke('send_raw', { hex: rawHex.value }); ElMessage.success(tr('已发送原始报文', 'Raw packet sent')) } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('bacnet:devices', (l) => { if (Array.isArray(l)) devices.value = l }))
  unsubs.push(onEvent('bacnet:covs', (l) => { if (Array.isArray(l)) covs.value = l }))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div class="section-card" style="margin-bottom: 8px">
    <el-form size="small" :inline="true" label-width="105px">
      <el-form-item :label="tr('目标 IP', 'Target IP')"><el-input v-model="config.host" style="width:130px" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('UDP 端口', 'UDP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('超时(ms)', 'Timeout (ms)')"><el-input-number v-model="config.timeoutMs" :min="200" :max="30000" :disabled="running" /></el-form-item>
      <el-form-item :label="tr('重试', 'Retries')"><el-input-number v-model="config.maxRetries" :min="0" :max="5" :disabled="running" style="width:85px" /></el-form-item>
    </el-form>
  </div>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('发现与读写', 'Discovery & R/W')" name="rw">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-button size="small" type="primary" :disabled="!running" @click="onWhoIs(false)">{{ tr('Who-Is (单播)', 'Who-Is (Unicast)') }}</el-button>
          <el-button size="small" :disabled="!running" @click="onWhoIs(true)">{{ tr('Who-Is (广播)', 'Who-Is (Broadcast)') }}</el-button>
          <el-button size="small" :disabled="!running" @click="onRegisterFDT">{{ tr('注册 FDT', 'Register FDT') }}</el-button>
          <el-button size="small" :disabled="!running" @click="onTimeSync">{{ tr('对时', 'Time Sync') }}</el-button>
        </div>
      </div>
      <el-table :data="devices" border stripe size="small" max-height="100" :empty-text="tr('点击 Who-Is 发现设备', 'Click Who-Is to discover devices')">
        <el-table-column prop="deviceId" label="Device ID" width="90" class-name="mono" />
        <el-table-column prop="addr" :label="tr('地址', 'Address')" width="160" class-name="mono" />
        <el-table-column prop="maxApdu" label="MaxAPDU" width="90" class-name="mono" />
        <el-table-column prop="vendorId" label="VendorID" width="90" class-name="mono" />
      </el-table>
      <div class="section-card" style="margin-top:8px">
        <div class="section-title">ReadProperty (12)</div>
        <el-form size="small" :inline="true">
          <el-form-item :label="tr('类型', 'Type')"><el-select v-model="rp.objType" style="width:105px"><el-option :value="0" label="AI (0)" /><el-option :value="1" label="AO (1)" /><el-option :value="2" label="AV (2)" /><el-option :value="3" label="BI (3)" /><el-option :value="4" label="BO (4)" /><el-option :value="5" label="BV (5)" /><el-option :value="8" label="Device (8)" /><el-option :value="19" label="MSV (19)" /></el-select></el-form-item>
          <el-form-item :label="tr('实例', 'Instance')"><el-input-number v-model="rp.instance" :min="0" style="width:90px" /></el-form-item>
          <el-form-item :label="tr('属性ID', 'Property ID')"><el-input-number v-model="rp.propertyId" :min="0" style="width:95px" /></el-form-item>
          <el-form-item :label="tr('索引', 'Index')"><el-input v-model="rp.arrayIndex" style="width:72px" :placeholder="tr('可选', 'Opt.')" /></el-form-item>
          <el-form-item><el-button type="primary" :disabled="!running" @click="onRead">{{ tr('读取', 'Read') }}</el-button></el-form-item>
        </el-form>
        <div v-if="rp.result" class="mono" style="font-size:12px">{{ rp.result }}</div>
      </div>
      <div class="section-card" style="margin-top:8px">
        <div class="section-title">{{ tr('WriteProperty (15) — 设 kind=null 且指定优先级 1~16 可释放控制权', 'WriteProperty (15) — set kind=null with priority 1–16 to relinquish') }}</div>
        <el-form size="small" :inline="true">
          <el-form-item :label="tr('类型', 'Type')"><el-select v-model="wp.objType" style="width:105px"><el-option :value="1" label="AO (1)" /><el-option :value="2" label="AV (2)" /><el-option :value="4" label="BO (4)" /><el-option :value="5" label="BV (5)" /><el-option :value="19" label="MSV (19)" /></el-select></el-form-item>
          <el-form-item :label="tr('实例', 'Instance')"><el-input-number v-model="wp.instance" :min="0" style="width:85px" /></el-form-item>
          <el-form-item :label="tr('类型tag', 'Tag')"><el-select v-model="wp.kind" style="width:118px"><el-option value="real" label="Real" /><el-option value="unsigned" label="Unsigned" /><el-option value="enum" label="Enum" /><el-option value="bool" label="Bool" /><el-option value="null" :label="tr('Null释放', 'Null (Release)')" /></el-select></el-form-item>
          <el-form-item :label="tr('值', 'Value')"><el-input v-model="wp.value" style="width:80px" /></el-form-item>
          <el-form-item :label="tr('优先级', 'Priority')"><el-input-number v-model="wp.priority" :min="0" :max="16" style="width:75px" /></el-form-item>
          <el-form-item><el-button type="warning" :disabled="!running" @click="onWrite">{{ tr('写入', 'Write') }}</el-button></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
    <el-tab-pane :label="tr('COV 订阅', 'COV Subs')" name="cov">
      <el-form size="small" :inline="true">
        <el-form-item label="PID"><el-input-number v-model="covForm.processId" :min="1" style="width:85px" /></el-form-item>
        <el-form-item :label="tr('类型', 'Type')"><el-select v-model="covForm.objType" style="width:100px"><el-option :value="0" label="AI" /><el-option :value="1" label="AO" /><el-option :value="2" label="AV" /><el-option :value="3" label="BI" /><el-option :value="4" label="BO" /></el-select></el-form-item>
        <el-form-item :label="tr('实例', 'Instance')"><el-input-number v-model="covForm.instance" :min="0" style="width:80px" /></el-form-item>
        <el-form-item :label="tr('生命周期(s)', 'Lifetime (s)')"><el-input-number v-model="covForm.lifetime" :min="0" style="width:90px" /></el-form-item>
        <el-form-item :label="tr('确认通知', 'Confirmed')"><el-switch v-model="covForm.confirmed" /></el-form-item>
        <el-form-item>
          <el-button type="primary" :disabled="!running" @click="onCOV(false)">{{ tr('订阅', 'Subscribe') }}</el-button>
          <el-button :disabled="!running" @click="onCOV(true)">{{ tr('取消', 'Cancel') }}</el-button>
        </el-form-item>
      </el-form>
      <el-table :data="covs" border stripe size="small" max-height="260" :empty-text="tr('暂无 COV 通知', 'No COV notifications')">
        <el-table-column prop="time" :label="tr('时间', 'Time')" width="95" class-name="mono" />
        <el-table-column prop="object" :label="tr('对象', 'Object')" width="130" class-name="mono" />
        <el-table-column :label="tr('确认', 'Confirmed')" width="88"><template #default="{ row }">{{ row.confirmed ? tr('是', 'Yes') : tr('否', 'No') }}</template></el-table-column>
        <el-table-column prop="remaining" :label="tr('剩余(s)', 'TTL (s)')" width="85" class-name="mono" />
        <el-table-column prop="values" :label="tr('值', 'Values')" min-width="180" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane :label="tr('文件与设备控制', 'Files & DCC')" name="misc">
      <div class="section-card">
        <div class="section-title">AtomicReadFile / AtomicWriteFile</div>
        <el-form size="small" :inline="true">
          <el-form-item :label="tr('File实例', 'File Inst')"><el-input-number v-model="fileForm.instance" :min="0" style="width:85px" /></el-form-item>
          <el-form-item :label="tr('起始', 'Start')"><el-input-number v-model="fileForm.start" :min="0" style="width:85px" /></el-form-item>
          <el-form-item :label="tr('字节数', 'Bytes')"><el-input-number v-model="fileForm.count" :min="1" style="width:90px" /></el-form-item>
          <el-form-item><el-button size="small" :disabled="!running" @click="onReadFile">{{ tr('读取文件', 'Read File') }}</el-button></el-form-item>
        </el-form>
        <el-input v-model="fileForm.result" type="textarea" :rows="3" :placeholder="tr('读出的文件内容', 'Read file content')" class="mono" style="margin-bottom:6px" />
        <div style="display:flex;gap:6px"><el-input v-model="fileForm.content" size="small" :placeholder="tr('待写入内容', 'Content to write')" /><el-button size="small" type="warning" :disabled="!running" @click="onWriteFile">{{ tr('写入文件', 'Write File') }}</el-button></div>
      </div>
      <div class="section-card" style="margin-top:8px">
        <div class="section-title">{{ tr('设备通信控制 (DCC) 与原始 Hex', 'Device Communication Control (DCC) & Raw Hex') }}</div>
        <div class="toolbar-group" style="margin-bottom:6px">
          <el-button size="small" :disabled="!running" @click="onDCC(0)">ENABLE</el-button>
          <el-button size="small" type="danger" :disabled="!running" @click="onDCC(1)">DISABLE</el-button>
        </div>
        <div style="display:flex;gap:6px"><el-input v-model="rawHex" size="small" class="mono" placeholder="81 0A 00 08 01 00 10 08" /><el-button size="small" :disabled="!running" @click="onSendRaw">{{ tr('发送原始帧', 'Send Raw') }}</el-button></div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
