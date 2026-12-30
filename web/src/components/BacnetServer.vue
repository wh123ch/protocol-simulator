<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('objects')
const configPath = ref('')
const listenAddr = ref('')
const objects = ref([])
const covSubs = ref([])
const foreignDevices = ref([])
const stats = reactive({ requests: 0, whoIsCount: 0, readCount: 0, writeCount: 0, covSent: 0, errorCount: 0, activeCovSubs: 0, foreignDevices: 0, commState: 'ENABLE' })
const config = reactive({
  host: '0.0.0.0', port: 47808, deviceId: 1001, deviceName: 'ProtoSim-BACnet-Device',
  vendorId: 999, vendorName: 'ProtoSim', modelName: 'PS-BAC-135', firmwareRevision: '1.0.0', appVersion: '1.0.0',
  password: '', maxApdu: 1476, autoSimEnabled: false, simIntervalMs: 2000, objects: [],
})

const editVal = reactive({})
const editPrio = reactive({})

function keyOf(o) { return `${o.type}:${o.instance}` }
function typeLabel(t) {
  const m = { 0: 'AI', 1: 'AO', 2: 'AV', 3: 'BI', 4: 'BO', 5: 'BV', 8: 'Device', 10: 'File', 19: 'MSV' }
  return m[t] || `T${t}`
}
function fmtVal(v) {
  if (!v) return ''
  if (v.kind === 'real' || v.kind === 'double') return String(v.float ?? 0)
  if (v.kind === 'unsigned' || v.kind === 'enum') return String(v.uint ?? 0)
  if (v.kind === 'signed') return String(v.int ?? 0)
  if (v.kind === 'bool') return v.bool ? 'true' : 'false'
  if (v.kind === 'null') return 'null'
  return v.str || ''
}

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port),
    deviceId: Number(config.deviceId),
    vendorId: Number(config.vendorId),
    maxApdu: Number(config.maxApdu),
    simIntervalMs: Number(config.simIntervalMs),
    objects: config.objects.map((o) => ({ ...o, type: Number(o.type), instance: Number(o.instance) })),
  }
}
defineExpose({ buildConfigPayload })

function applyCfg(c) {
  if (!c) return
  Object.assign(config, c)
  config.objects = Array.isArray(c.objects) ? c.objects.map((x) => ({ ...x })) : []
}

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot')
  if (!s) return
  if (includeConfig && s.config) applyCfg(s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  objects.value = Array.isArray(s.objects) ? s.objects : []
  for (const o of objects.value) {
    const k = keyOf(o)
    if (editVal[k] === undefined) editVal[k] = fmtVal(o.presentValue)
    if (editPrio[k] === undefined) editPrio[k] = 16
  }
  covSubs.value = Array.isArray(s.covSubs) ? s.covSubs : []
  foreignDevices.value = Array.isArray(s.foreignDevices) ? s.foreignDevices : []
  if (s.stats) Object.assign(stats, s.stats)
}

async function onApplyValue(row) {
  const k = keyOf(row)
  const raw = String(editVal[k] ?? '').trim()
  let val = { ...(row.presentValue || { kind: 'real' }) }
  if (raw.toLowerCase() === 'null') {
    val = { kind: 'null' }
  } else if (val.kind === 'real' || val.kind === 'double') {
    val.float = Number(raw)
  } else if (val.kind === 'unsigned' || val.kind === 'enum') {
    val.uint = Number(raw)
  } else if (val.kind === 'signed') {
    val.int = Number(raw)
  } else if (val.kind === 'bool') {
    val.bool = raw === 'true' || raw === '1'
  } else {
    val = { kind: 'string', str: raw }
  }
  try {
    objects.value = await invoke('update_value', { type: row.type, instance: row.instance, value: val, priority: row.commandable ? Number(editPrio[k] || 16) : 0 })
    ElMessage.success(tr(`${row.name} 已更新`, `${row.name} updated`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSave() {
  try {
    await invoke('update_config', buildConfigPayload())
    await loadSnapshot(true)
    ElMessage.success(tr('已保存 bacnet-ip-server.json', 'Saved bacnet-ip-server.json'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addObject() {
  config.objects.push({
    type: 2, instance: config.objects.length, name: `AV_Point_${config.objects.length}`, description: tr('自定义模拟值', 'Custom analog value'),
    presentValue: { kind: 'real', float: 0 }, units: 95, covIncrement: 0.5, writable: true, commandable: false,
  })
}

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('bacnet:objects', (l) => { if (Array.isArray(l)) objects.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('对象数据库与 COV/FDT', 'Objects & COV/FDT')" name="objects">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('对象数', 'Objects') }}</div><div class="stat-val ok">{{ objects.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('Who-Is / 读 / 写', 'Who-Is / R / W') }}</div><div class="stat-val">{{ stats.whoIsCount }} / {{ stats.readCount }} / {{ stats.writeCount }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('COV 订阅 / 推送', 'COV Subs / Sent') }}</div><div class="stat-val ok">{{ stats.activeCovSubs }} / {{ stats.covSent }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('FDT / 通信状态', 'FDT / Comm') }}</div><div class="stat-val">{{ stats.foreignDevices }} / {{ stats.commState }}</div></div>
      </div>
      <div class="toolbar">
        <span class="muted mono">UDP: {{ listenAddr || config.port }} | Device:{{ config.deviceId }} ({{ config.deviceName }})</span>
        <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
      </div>
      <el-table :data="objects" border stripe size="small" max-height="250">
        <el-table-column :label="tr('对象ID', 'Object ID')" width="96" class-name="mono"><template #default="{ row }">{{ typeLabel(row.type) }}:{{ row.instance }}</template></el-table-column>
        <el-table-column prop="name" :label="tr('名称', 'Name')" width="150" />
        <el-table-column :label="tr('当前值', 'Value')" width="110" class-name="mono"><template #default="{ row }">{{ row.type === 10 ? `${(row.fileContent || '').length} B` : fmtVal(row.presentValue) }}</template></el-table-column>
        <el-table-column :label="tr('特性', 'Flags')" width="130"><template #default="{ row }">
          <el-tag v-if="row.writable" size="small" type="success">{{ tr('可写', 'Writable') }}</el-tag>
          <el-tag v-if="row.commandable" size="small" type="warning" style="margin-left: 4px">{{ tr('16级', '16-Prio') }}</el-tag>
        </template></el-table-column>
        <el-table-column :label="tr('修改值', 'Set Value')" min-width="170"><template #default="{ row }">
          <div v-if="row.type !== 10" style="display:flex;gap:4px;align-items:center">
            <el-input v-model="editVal[keyOf(row)]" size="small" class="mono" style="width:95px" />
            <el-input-number v-if="row.commandable" v-model="editPrio[keyOf(row)]" :min="1" :max="16" size="small" controls-position="right" style="width:65px" />
          </div>
        </template></el-table-column>
        <el-table-column :label="tr('操作', 'Actions')" width="72"><template #default="{ row }">
          <el-button v-if="row.type !== 10" size="small" type="primary" link @click="onApplyValue(row)">{{ tr('应用', 'Apply') }}</el-button>
        </template></el-table-column>
      </el-table>
      <div class="section-title" style="margin-top:8px">{{ tr('COV 订阅', 'COV Subscriptions') }} ({{ covSubs.length }}) | {{ tr('外部设备 FDT', 'Foreign Devices FDT') }} ({{ foreignDevices.length }})</div>
      <el-table :data="covSubs" border stripe size="small" max-height="120" :empty-text="tr('暂无活跃 COV 订阅', 'No active COV subscriptions')">
        <el-table-column prop="peer" :label="tr('对端地址', 'Peer Addr')" width="160" class-name="mono" />
        <el-table-column prop="processId" label="PID" width="65" class-name="mono" />
        <el-table-column prop="object" :label="tr('对象', 'Object')" width="140" class-name="mono" />
        <el-table-column :label="tr('确认', 'Confirmed')" width="88"><template #default="{ row }">{{ row.confirmed ? tr('是', 'Yes') : tr('否', 'No') }}</template></el-table-column>
        <el-table-column prop="remainingSec" :label="tr('剩余(s)', 'TTL (s)')" width="85" class-name="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar">
        <span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'bacnet-ip-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addObject">{{ tr('新增对象', 'Add Object') }}</el-button>
          <el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button>
        </div>
      </div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="120px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="UDP" style="width:85px"><el-option value="UDP" label="UDP" /></el-select></el-form-item>
          <el-form-item :label="tr('UDP 端口', 'UDP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="Device ID"><el-input-number v-model="config.deviceId" :min="0" :max="4194303" /></el-form-item>
          <el-form-item :label="tr('设备名称', 'Device Name')"><el-input v-model="config.deviceName" style="width:170px" /></el-form-item>
          <el-form-item :label="tr('控制口令', 'DCC Password')"><el-input v-model="config.password" style="width:140px" :placeholder="tr('空则不校验', 'Empty = skip')" /></el-form-item>
          <el-form-item :label="tr('自动仿真', 'Auto Sim')"><el-switch v-model="config.autoSimEnabled" /></el-form-item>
          <el-form-item :label="tr('仿真周期ms', 'Sim Interval (ms)')"><el-input-number v-model="config.simIntervalMs" :min="200" :max="60000" :step="200" /></el-form-item>
        </el-form>
      </div>
      <el-table :data="config.objects" border stripe size="small" max-height="240">
        <el-table-column :label="tr('类型', 'Type')" width="105"><template #default="{ row }">
          <el-select v-model="row.type" size="small">
            <el-option :value="0" label="AI (0)" /><el-option :value="1" label="AO (1)" /><el-option :value="2" label="AV (2)" />
            <el-option :value="3" label="BI (3)" /><el-option :value="4" label="BO (4)" /><el-option :value="5" label="BV (5)" />
            <el-option :value="19" label="MSV (19)" /><el-option :value="10" label="File (10)" />
          </el-select>
        </template></el-table-column>
        <el-table-column :label="tr('实例', 'Instance')" width="82"><template #default="{ row }"><el-input-number v-model="row.instance" :min="0" size="small" controls-position="right" style="width:62px" /></template></el-table-column>
        <el-table-column :label="tr('名称', 'Name')" width="145"><template #default="{ row }"><el-input v-model="row.name" size="small" /></template></el-table-column>
        <el-table-column :label="tr('描述', 'Description')" min-width="140"><template #default="{ row }"><el-input v-model="row.description" size="small" /></template></el-table-column>
        <el-table-column :label="tr('可写', 'Writable')" width="76" align="center"><template #default="{ row }"><el-checkbox v-model="row.writable" /></template></el-table-column>
        <el-table-column :label="tr('操作', 'Actions')" width="70"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="config.objects.splice($index, 1)" /></template></el-table-column>
      </el-table>
    </el-tab-pane>
  </el-tabs>
</template>
