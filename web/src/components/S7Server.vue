<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Upload, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, formatError } from '../api'
import { tr } from '../i18n'

defineProps({
  running: Boolean,
})

const tab = ref('overview')
const configPath = ref('')
const listenAddr = ref('')
const cpuState = ref('RUN')
const conns = ref([])
const dbs = ref([])
const stats = reactive({
  activeConns: 0,
  totalConns: 0,
  requests: 0,
  readCount: 0,
  writeCount: 0,
  szlCount: 0,
  errorCount: 0,
})

const config = reactive({
  host: '0.0.0.0',
  port: 102,
  rack: 0,
  slot: 2,
  strictTsap: false,
  pduLength: 480,
  maxAmqCaller: 8,
  maxAmqCallee: 8,
  maxConnections: 16,
  idleTimeoutSec: 120,
  cpuState: 'RUN',
  moduleName: 'CPU 315-2 PN/DP',
  cpuName: 'ProtoSim S7 PLC',
  orderCode: '6ES7 315-2EH14-0AB0',
  serialNumber: 'S C-PS2026122001',
  plantId: 'PLANT-DEMO-01',
  copyright: 'Original Siemens Equipment',
  inputsSize: 64,
  outputsSize: 64,
  merkersSize: 128,
  countersCount: 32,
  timersCount: 32,
  allowWrite: true,
  allowPlcControl: true,
  allowClockSet: true,
  dataBlocks: [],
})

const memArea = ref('DB')
const memDB = ref(1)
const memOffset = ref(0)
const memLength = ref(64)
const memRows = ref([])
const editAddr = ref('DB1.REAL4')
const editType = ref('REAL')
const editValue = ref('28.5')

function buildConfigPayload() {
  return {
    ...config,
    dataBlocks: config.dataBlocks.map((d) => ({ ...d })),
  }
}
defineExpose({ buildConfigPayload })

function applyServerConfig(c) {
  if (!c) return
  Object.assign(config, c)
  config.dataBlocks = Array.isArray(c.dataBlocks) ? c.dataBlocks.map((d) => ({ ...d })) : []
}

async function loadSnapshot(includeConfig = false) {
  try {
    const snap = await invoke('get_snapshot')
    if (!snap) return
    if (includeConfig && snap.config) applyServerConfig(snap.config)
    configPath.value = snap.configPath || snap.defaultConfigPath || ''
    listenAddr.value = snap.listenAddr || ''
    cpuState.value = snap.cpuState || 'RUN'
    conns.value = Array.isArray(snap.conns) ? snap.conns : []
    dbs.value = Array.isArray(snap.dbs) ? snap.dbs : []
    if (snap.stats) Object.assign(stats, snap.stats)
  } catch (e) {
    ElMessage.error(tr(`加载 S7 状态失败: ${formatError(e)}`, `Failed to load S7 state: ${formatError(e)}`))
  }
}

async function loadMemory() {
  try {
    const res = await invoke('read_memory', {
      area: memArea.value,
      db: Number(memDB.value || 1),
      offset: Number(memOffset.value || 0),
      length: Number(memLength.value || 64),
    })
    memRows.value = Array.isArray(res?.rows) ? res.rows : []
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onWriteMemory() {
  try {
    await invoke('write_memory', {
      address: editAddr.value,
      dataType: editType.value,
      value: editValue.value,
    })
    ElMessage.success(tr(`已写入 ${editAddr.value}`, `Written ${editAddr.value}`))
    await loadMemory()
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onToggleCPU(state) {
  try {
    const res = await invoke('set_cpu_state', { state })
    cpuState.value = res.cpuState
    config.cpuState = res.cpuState
    ElMessage.success(tr(`CPU 状态已切换为 ${res.cpuState}`, `CPU state switched to ${res.cpuState}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDisconnect(id) {
  try {
    await invoke('disconnect_conn', { id })
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfig() {
  try {
    await invoke('update_config', buildConfigPayload())
    ElMessage.success(tr('配置已保存至 s7-server.json', 'Config saved to s7-server.json'))
    await loadSnapshot(true)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfigAs() {
  try {
    const p = await saveTextFile('s7-server.json', '')
    if (!p) return
    const res = await invoke('save_config_file', { path: p, config: buildConfigPayload() })
    configPath.value = res.configPath
    ElMessage.success(tr(`已保存: ${res.configPath}`, `Saved: ${res.configPath}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onLoadConfigFile() {
  try {
    const p = await openTextFile()
    if (!p) return
    const res = await invoke('load_config_file', { path: p })
    configPath.value = res.configPath
    applyServerConfig(res.config)
    ElMessage.success(tr(`已加载: ${res.configPath}`, `Loaded: ${res.configPath}`))
    await loadSnapshot()
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfig() {
  try {
    const cfg = await invoke('reset_config')
    applyServerConfig(cfg)
    ElMessage.success(tr('已恢复默认配置', 'Default config restored'))
    await loadSnapshot()
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addDB() {
  const maxNum = config.dataBlocks.reduce((m, d) => Math.max(m, Number(d.number || 0)), 0)
  config.dataBlocks.push({
    number: maxNum + 1,
    name: `DB${maxNum + 1}`,
    size: 64,
    initHex: '',
    readOnly: false,
    comment: '',
  })
}

function removeDB(idx) {
  config.dataBlocks.splice(idx, 1)
}

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  await loadMemory()
  unsubs.push(onEvent('s7:conns', (list) => { conns.value = Array.isArray(list) ? list : [] }))
  unsubs.push(onEvent('s7:state', (st) => { if (st?.cpuState) cpuState.value = st.cpuState }))
  unsubs.push(onEvent('s7:memory', () => { if (tab.value === 'memory') loadMemory() }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (timer) clearInterval(timer)
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('连接与状态', 'Connections & Status')" name="overview">
      <div class="stat-grid">
        <div class="stat-card">
          <div class="stat-label">{{ tr('CPU 状态', 'CPU State') }}</div>
          <div class="stat-val" :class="cpuState === 'RUN' ? 'ok' : 'warn'">{{ cpuState }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('在线连接', 'Active Connections') }}</div>
          <div class="stat-val">{{ conns.length }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('总请求 / 读 / 写', 'Total / Reads / Writes') }}</div>
          <div class="stat-val">{{ stats.requests }} / {{ stats.readCount }} / {{ stats.writeCount }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">{{ tr('SZL 查询 / 错误', 'SZL Queries / Errors') }}</div>
          <div class="stat-val" :class="stats.errorCount ? 'err' : ''">{{ stats.szlCount }} / {{ stats.errorCount }}</div>
        </div>
      </div>

      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted">{{ tr('监听地址：', 'Listening: ') }}<span class="mono">{{ listenAddr || `${config.host}:${config.port}` }}</span></span>
          <el-tag size="small" type="info">Rack {{ config.rack }} / Slot {{ config.slot }}</el-tag>
          <el-tag size="small">PDU {{ config.pduLength }}</el-tag>
        </div>
        <div class="toolbar-group">
          <el-button size="small" type="success" :disabled="cpuState === 'RUN'" @click="onToggleCPU('RUN')">{{ tr('切至 RUN', 'Switch to RUN') }}</el-button>
          <el-button size="small" type="warning" :disabled="cpuState === 'STOP'" @click="onToggleCPU('STOP')">{{ tr('切至 STOP', 'Switch to STOP') }}</el-button>
          <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
        </div>
      </div>

      <div class="table-scroll">
        <el-table :data="conns" border stripe size="small" height="100%" :empty-text="tr('暂无 S7 客户端连接', 'No S7 client connections')">
          <el-table-column prop="id" :label="tr('会话 ID', 'Session ID')" width="98" class-name="mono" />
          <el-table-column prop="remoteAddr" :label="tr('客户端地址', 'Client Address')" min-width="150" class-name="mono" />
          <el-table-column prop="srcTsap" label="Src TSAP" width="95" class-name="mono" />
          <el-table-column prop="dstTsap" label="Dst TSAP" width="95" class-name="mono" />
          <el-table-column :label="tr('握手阶段', 'Handshake')" width="130">
            <template #default="{ row }">
              <el-tag v-if="row.setupDone" size="small" type="success">{{ tr('Setup 完成', 'Setup Done') }}</el-tag>
              <el-tag v-else-if="row.cotpReady" size="small" type="warning">{{ tr('COTP 就绪', 'COTP Ready') }}</el-tag>
              <el-tag v-else size="small" type="info">TCP</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="pduLength" :label="tr('协商 PDU', 'Negotiated PDU')" width="124" class-name="mono" />
          <el-table-column prop="requests" :label="tr('请求数', 'Requests')" width="86" class-name="mono" />
          <el-table-column prop="lastActiveAt" :label="tr('最近活跃', 'Last Active')" width="105" class-name="mono" />
          <el-table-column :label="tr('操作', 'Actions')" width="96" fixed="right">
            <template #default="{ row }">
              <el-button size="small" type="danger" link @click="onDisconnect(row.id)">{{ tr('断开', 'Disconnect') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('存储区监控', 'Memory Monitor')" name="memory">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-select v-model="memArea" style="width: 120px" @change="loadMemory">
            <el-option value="DB" label="DB" />
            <el-option value="I" :label="tr('I (输入)', 'I (Input)')" />
            <el-option value="Q" :label="tr('Q (输出)', 'Q (Output)')" />
            <el-option value="M" :label="tr('M (标志)', 'M (Merker)')" />
            <el-option value="C" :label="tr('C (计数)', 'C (Counter)')" />
            <el-option value="T" :label="tr('T (定时)', 'T (Timer)')" />
          </el-select>
          <el-input-number v-if="memArea === 'DB'" v-model="memDB" :min="1" :max="65535" size="small" style="width: 110px" />
          <span class="muted">{{ tr('偏移', 'Offset') }}</span>
          <el-input-number v-model="memOffset" :min="0" :max="65535" size="small" style="width: 100px" />
          <span class="muted">{{ tr('长度', 'Length') }}</span>
          <el-input-number v-model="memLength" :min="16" :max="512" :step="16" size="small" style="width: 100px" />
          <el-button size="small" :icon="Refresh" @click="loadMemory">{{ tr('刷新', 'Refresh') }}</el-button>
        </div>
        <div class="toolbar-group">
          <el-input v-model="editAddr" size="small" placeholder="DB1.REAL4" style="width: 120px" />
          <el-select v-model="editType" size="small" style="width: 90px">
            <el-option v-for="t in ['BOOL', 'BYTE', 'WORD', 'INT', 'DWORD', 'DINT', 'REAL', 'HEX']" :key="t" :value="t" :label="t" />
          </el-select>
          <el-input v-model="editValue" size="small" :placeholder="tr('值', 'Value')" style="width: 100px" />
          <el-button size="small" type="primary" @click="onWriteMemory">{{ tr('写入', 'Write') }}</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="memRows" border stripe size="small" height="100%">
          <el-table-column prop="offset" :label="tr('偏移', 'Offset')" width="80" class-name="mono" />
          <el-table-column prop="hex" :label="tr('十六进制数据 (16B/行)', 'Hex Data (16B/row)')" min-width="380" class-name="mono" />
          <el-table-column prop="ascii" label="ASCII" width="180" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('数据块 (DB)', 'Data Blocks (DB)')" name="dbs">
      <div class="toolbar">
        <span class="muted">{{ tr('配置服务端开放的 DB 数据块（修改后点击“保存配置”生效）', 'Configure exposed DB blocks (click "Save Config" to apply)') }}</span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addDB">{{ tr('新增 DB', 'Add DB') }}</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">{{ tr('保存配置', 'Save Config') }}</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="config.dataBlocks" border stripe size="small" height="100%">
          <el-table-column :label="tr('DB 号', 'DB #')" width="100">
            <template #default="{ row }">
              <el-input-number v-model="row.number" :min="1" :max="65535" size="small" controls-position="right" style="width: 80px" />
            </template>
          </el-table-column>
          <el-table-column :label="tr('名称', 'Name')" width="150">
            <template #default="{ row }"><el-input v-model="row.name" size="small" /></template>
          </el-table-column>
          <el-table-column :label="tr('大小 (B)', 'Size (B)')" width="110">
            <template #default="{ row }">
              <el-input-number v-model="row.size" :min="1" :max="65536" size="small" controls-position="right" style="width: 90px" />
            </template>
          </el-table-column>
          <el-table-column :label="tr('只读', 'Read-Only')" width="90" align="center">
            <template #default="{ row }"><el-checkbox v-model="row.readOnly" /></template>
          </el-table-column>
          <el-table-column :label="tr('初始 Hex', 'Init Hex')" min-width="200">
            <template #default="{ row }"><el-input v-model="row.initHex" size="small" class="mono" /></template>
          </el-table-column>
          <el-table-column :label="tr('备注', 'Comment')" min-width="180">
            <template #default="{ row }"><el-input v-model="row.comment" size="small" /></template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="78" fixed="right">
            <template #default="{ $index }">
              <el-button size="small" type="danger" link :icon="Delete" @click="removeDB($index)" />
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="toolbar">
        <span class="muted">{{ tr('配置文件：', 'Config File: ') }}<span class="mono">{{ configPath || 's7-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Upload" @click="onLoadConfigFile">{{ tr('导入配置', 'Import Config') }}</el-button>
          <el-button size="small" :icon="Download" @click="onSaveConfigAs">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button size="small" @click="onResetConfig">{{ tr('恢复默认', 'Reset Default') }}</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">{{ tr('保存配置', 'Save Config') }}</el-button>
        </div>
      </div>
      <div class="section-card">
        <el-form label-width="150px" size="small" :inline="true">
          <el-form-item :label="tr('监听地址', 'Bind Address')"><el-input v-model="config.host" style="width: 140px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" style="width: 90px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="Rack"><el-input-number v-model="config.rack" :min="0" :max="7" /></el-form-item>
          <el-form-item label="Slot"><el-input-number v-model="config.slot" :min="0" :max="31" /></el-form-item>
          <el-form-item :label="tr('PDU 长度', 'PDU Length')"><el-input-number v-model="config.pduLength" :min="240" :max="960" :step="16" /></el-form-item>
          <el-form-item :label="tr('最大连接数', 'Max Connections')"><el-input-number v-model="config.maxConnections" :min="1" :max="256" /></el-form-item>
          <el-form-item :label="tr('空闲超时(s)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="0" :max="3600" /></el-form-item>
          <el-form-item :label="tr('严格校验 TSAP', 'Strict TSAP Check')"><el-switch v-model="config.strictTsap" /></el-form-item>
          <el-form-item :label="tr('允许写入', 'Allow Write')"><el-switch v-model="config.allowWrite" /></el-form-item>
          <el-form-item :label="tr('允许远程启停', 'Allow PLC Control')"><el-switch v-model="config.allowPlcControl" /></el-form-item>
          <el-form-item :label="tr('允许远程校时', 'Allow Clock Set')"><el-switch v-model="config.allowClockSet" /></el-form-item>
        </el-form>
      </div>
      <div class="section-card">
        <div class="section-title">{{ tr('SZL 标识信息 (0x0011 / 0x001C)', 'SZL Identification (0x0011 / 0x001C)') }}</div>
        <el-form label-width="135px" size="small" :inline="true">
          <el-form-item :label="tr('PLC 名称', 'PLC Name')"><el-input v-model="config.cpuName" style="width: 190px" /></el-form-item>
          <el-form-item :label="tr('模块名称', 'Module Name')"><el-input v-model="config.moduleName" style="width: 190px" /></el-form-item>
          <el-form-item :label="tr('订货号 MLFB', 'Order Code (MLFB)')"><el-input v-model="config.orderCode" style="width: 190px" /></el-form-item>
          <el-form-item :label="tr('序列号', 'Serial Number')"><el-input v-model="config.serialNumber" style="width: 190px" /></el-form-item>
          <el-form-item :label="tr('工厂标识', 'Plant ID')"><el-input v-model="config.plantId" style="width: 190px" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
