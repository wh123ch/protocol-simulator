<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Upload, Download, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, saveTextFile, openTextFile, formatError } from '../api'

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
    ElMessage.error(`加载 S7 状态失败: ${formatError(e)}`)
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
    ElMessage.success(`已写入 ${editAddr.value}`)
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
    ElMessage.success(`CPU 状态已切换为 ${res.cpuState}`)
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
    ElMessage.success('配置已保存至 s7-server.json')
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
    ElMessage.success(`已保存: ${res.configPath}`)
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
    ElMessage.success(`已加载: ${res.configPath}`)
    await loadSnapshot()
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfig() {
  try {
    const cfg = await invoke('reset_config')
    applyServerConfig(cfg)
    ElMessage.success('已恢复默认配置')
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
    <el-tab-pane label="连接与状态" name="overview">
      <div class="stat-grid">
        <div class="stat-card">
          <div class="stat-label">CPU 状态</div>
          <div class="stat-val" :class="cpuState === 'RUN' ? 'ok' : 'warn'">{{ cpuState }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">在线连接</div>
          <div class="stat-val">{{ conns.length }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">总请求 / 读 / 写</div>
          <div class="stat-val">{{ stats.requests }} / {{ stats.readCount }} / {{ stats.writeCount }}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">SZL 查询 / 错误</div>
          <div class="stat-val" :class="stats.errorCount ? 'err' : ''">{{ stats.szlCount }} / {{ stats.errorCount }}</div>
        </div>
      </div>

      <div class="toolbar">
        <div class="toolbar-group">
          <span class="muted">监听地址：<span class="mono">{{ listenAddr || `${config.host}:${config.port}` }}</span></span>
          <el-tag size="small" type="info">Rack {{ config.rack }} / Slot {{ config.slot }}</el-tag>
          <el-tag size="small">PDU {{ config.pduLength }}</el-tag>
        </div>
        <div class="toolbar-group">
          <el-button size="small" type="success" :disabled="cpuState === 'RUN'" @click="onToggleCPU('RUN')">切至 RUN</el-button>
          <el-button size="small" type="warning" :disabled="cpuState === 'STOP'" @click="onToggleCPU('STOP')">切至 STOP</el-button>
          <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
        </div>
      </div>

      <div class="table-scroll">
        <el-table :data="conns" border stripe size="small" height="100%" empty-text="暂无 S7 客户端连接">
          <el-table-column prop="id" label="会话 ID" width="90" class-name="mono" />
          <el-table-column prop="remoteAddr" label="客户端地址" min-width="150" class-name="mono" />
          <el-table-column prop="srcTsap" label="Src TSAP" width="95" class-name="mono" />
          <el-table-column prop="dstTsap" label="Dst TSAP" width="95" class-name="mono" />
          <el-table-column label="握手阶段" width="130">
            <template #default="{ row }">
              <el-tag v-if="row.setupDone" size="small" type="success">Setup 完成</el-tag>
              <el-tag v-else-if="row.cotpReady" size="small" type="warning">COTP 就绪</el-tag>
              <el-tag v-else size="small" type="info">TCP</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="pduLength" label="协商 PDU" width="90" class-name="mono" />
          <el-table-column prop="requests" label="请求数" width="80" class-name="mono" />
          <el-table-column prop="lastActiveAt" label="最近活跃" width="95" class-name="mono" />
          <el-table-column label="操作" width="80" fixed="right">
            <template #default="{ row }">
              <el-button size="small" type="danger" link @click="onDisconnect(row.id)">断开</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="存储区监控" name="memory">
      <div class="toolbar">
        <div class="toolbar-group">
          <el-select v-model="memArea" style="width: 90px" @change="loadMemory">
            <el-option value="DB" label="DB" />
            <el-option value="I" label="I (输入)" />
            <el-option value="Q" label="Q (输出)" />
            <el-option value="M" label="M (标志)" />
            <el-option value="C" label="C (计数)" />
            <el-option value="T" label="T (定时)" />
          </el-select>
          <el-input-number v-if="memArea === 'DB'" v-model="memDB" :min="1" :max="65535" size="small" style="width: 110px" />
          <span class="muted">偏移</span>
          <el-input-number v-model="memOffset" :min="0" :max="65535" size="small" style="width: 100px" />
          <span class="muted">长度</span>
          <el-input-number v-model="memLength" :min="16" :max="512" :step="16" size="small" style="width: 100px" />
          <el-button size="small" :icon="Refresh" @click="loadMemory">刷新</el-button>
        </div>
        <div class="toolbar-group">
          <el-input v-model="editAddr" size="small" placeholder="DB1.REAL4" style="width: 120px" />
          <el-select v-model="editType" size="small" style="width: 90px">
            <el-option v-for="t in ['BOOL', 'BYTE', 'WORD', 'INT', 'DWORD', 'DINT', 'REAL', 'HEX']" :key="t" :value="t" :label="t" />
          </el-select>
          <el-input v-model="editValue" size="small" placeholder="值" style="width: 100px" />
          <el-button size="small" type="primary" @click="onWriteMemory">写入</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="memRows" border stripe size="small" height="100%">
          <el-table-column prop="offset" label="偏移" width="80" class-name="mono" />
          <el-table-column prop="hex" label="十六进制数据 (16B/行)" min-width="380" class-name="mono" />
          <el-table-column prop="ascii" label="ASCII" width="180" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="数据块 (DB)" name="dbs">
      <div class="toolbar">
        <span class="muted">配置服务端开放的 DB 数据块（修改后点击“保存配置”生效）</span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addDB">新增 DB</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">保存配置</el-button>
        </div>
      </div>
      <div class="table-scroll">
        <el-table :data="config.dataBlocks" border stripe size="small" height="100%">
          <el-table-column label="DB 号" width="100">
            <template #default="{ row }">
              <el-input-number v-model="row.number" :min="1" :max="65535" size="small" controls-position="right" style="width: 80px" />
            </template>
          </el-table-column>
          <el-table-column label="名称" width="150">
            <template #default="{ row }"><el-input v-model="row.name" size="small" /></template>
          </el-table-column>
          <el-table-column label="大小 (B)" width="110">
            <template #default="{ row }">
              <el-input-number v-model="row.size" :min="1" :max="65536" size="small" controls-position="right" style="width: 90px" />
            </template>
          </el-table-column>
          <el-table-column label="只读" width="70" align="center">
            <template #default="{ row }"><el-checkbox v-model="row.readOnly" /></template>
          </el-table-column>
          <el-table-column label="初始 Hex" min-width="200">
            <template #default="{ row }"><el-input v-model="row.initHex" size="small" class="mono" /></template>
          </el-table-column>
          <el-table-column label="备注" min-width="180">
            <template #default="{ row }"><el-input v-model="row.comment" size="small" /></template>
          </el-table-column>
          <el-table-column label="操作" width="70" fixed="right">
            <template #default="{ $index }">
              <el-button size="small" type="danger" link :icon="Delete" @click="removeDB($index)" />
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="toolbar">
        <span class="muted">配置文件：<span class="mono">{{ configPath || 's7-server.json' }}</span></span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Upload" @click="onLoadConfigFile">导入配置</el-button>
          <el-button size="small" :icon="Download" @click="onSaveConfigAs">另存为</el-button>
          <el-button size="small" @click="onResetConfig">恢复默认</el-button>
          <el-button size="small" type="primary" @click="onSaveConfig">保存配置</el-button>
        </div>
      </div>
      <div class="section-card">
        <el-form label-width="120px" size="small" :inline="true">
          <el-form-item label="监听地址"><el-input v-model="config.host" style="width: 140px" /></el-form-item>
          <el-form-item label="传输层协议"><el-select model-value="TCP" style="width: 90px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="Rack"><el-input-number v-model="config.rack" :min="0" :max="7" /></el-form-item>
          <el-form-item label="Slot"><el-input-number v-model="config.slot" :min="0" :max="31" /></el-form-item>
          <el-form-item label="PDU 长度"><el-input-number v-model="config.pduLength" :min="240" :max="960" :step="16" /></el-form-item>
          <el-form-item label="最大连接数"><el-input-number v-model="config.maxConnections" :min="1" :max="256" /></el-form-item>
          <el-form-item label="空闲超时(s)"><el-input-number v-model="config.idleTimeoutSec" :min="0" :max="3600" /></el-form-item>
          <el-form-item label="严格校验 TSAP"><el-switch v-model="config.strictTsap" /></el-form-item>
          <el-form-item label="允许写入"><el-switch v-model="config.allowWrite" /></el-form-item>
          <el-form-item label="允许远程启停"><el-switch v-model="config.allowPlcControl" /></el-form-item>
          <el-form-item label="允许远程校时"><el-switch v-model="config.allowClockSet" /></el-form-item>
        </el-form>
      </div>
      <div class="section-card">
        <div class="section-title">SZL 标识信息 (0x0011 / 0x001C)</div>
        <el-form label-width="110px" size="small" :inline="true">
          <el-form-item label="PLC 名称"><el-input v-model="config.cpuName" style="width: 190px" /></el-form-item>
          <el-form-item label="模块名称"><el-input v-model="config.moduleName" style="width: 190px" /></el-form-item>
          <el-form-item label="订货号 MLFB"><el-input v-model="config.orderCode" style="width: 190px" /></el-form-item>
          <el-form-item label="序列号"><el-input v-model="config.serialNumber" style="width: 190px" /></el-form-item>
          <el-form-item label="工厂标识"><el-input v-model="config.plantId" style="width: 190px" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
