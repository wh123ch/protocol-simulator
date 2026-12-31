<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete, VideoPlay, CloseBold, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('sql')

const config = reactive({
  host: '127.0.0.1',
  port: 1433,
  transport: 'tcp',
  database: 'demo',
  userName: 'sa',
  password: 'ProtoSim123!',
  appName: 'ProtoSim-TDS-Client',
  packetSize: 4096,
  requestTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  spid: 0,
  database: '',
  serverVersion: '',
  packetSize: 4096,
  userName: '',
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  reconnectAttempts: 0,
})

const sqlText = ref('SELECT * FROM employees')
const sqlResult = ref(null)

const rpcProc = ref('sp_executesql')
const rpcUseProcId = ref(true)
const rpcSql = ref('SELECT id, tag, temp, status FROM sensors WHERE id = @id')
const rpcParams = ref([{ name: '@id', type: 'int', value: '1' }])
const rpcResult = ref(null)

const rawHex = ref('06 01 00 08 00 00 01 00')
const rawPktType = ref(1)
const rawWrapHeader = ref(false)
const rawResult = ref(null)

const statusClass = computed(() => ({
  running: status.state === 'connected',
  reconnecting: status.state === 'reconnecting',
  disconnected: status.state === 'disconnected',
}))

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return mapStatus('已连接')
    case 'reconnecting': return mapStatus('重连中')
    case 'disconnected': return mapStatus('已断开')
    default: return mapStatus('未连接')
  }
})

const tableRows = computed(() => {
  const r = sqlResult.value
  if (!r || !Array.isArray(r.columns) || !r.columns.length) return []
  return (r.rows || []).map((row) => Object.fromEntries(r.columns.map((c, i) => [c, row[i]])))
})

const rpcRows = computed(() => {
  const r = rpcResult.value
  if (!r || !Array.isArray(r.columns) || !r.columns.length) return []
  return (r.rows || []).map((row) => Object.fromEntries(r.columns.map((c, i) => [c, row[i]])))
})

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 1433,
    packetSize: Number(config.packetSize) || 4096,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (!s) return
    if (includeConfig && s.config) Object.assign(config, s.config)
    if (s.status) Object.assign(status, s.status)
  } catch {}
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先连接 SQL Server 服务端', 'Please connect to SQL Server first'))
    return false
  }
  return true
}

async function onExecSQL(override) {
  if (!ensureConnected()) return
  const q = override !== undefined ? override : sqlText.value
  sqlText.value = q
  try {
    sqlResult.value = await invoke('query', { sql: q })
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onExecRPC(overrideProc) {
  if (!ensureConnected()) return
  const proc = overrideProc || rpcProc.value
  try {
    rpcResult.value = await invoke('rpc', {
      procName: proc,
      sql: rpcSql.value,
      params: rpcParams.value.map((p) => ({ name: p.name, type: p.type, value: String(p.value ?? '') })),
      useProcId: Boolean(rpcUseProcId.value),
    })
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onAttention() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('attention')
    rpcResult.value = r
    ElMessage.success(tr(`已发送 ATTENTION，收到 ${r.doneStatus || 'ACK'}`, `Sent ATTENTION, got ${r.doneStatus || 'ACK'}`))
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendRaw() {
  if (!ensureConnected()) return
  try {
    rawResult.value = await invoke('send_raw', {
      hex: rawHex.value,
      packetType: Number(rawPktType.value) || 1,
      wrapHeader: Boolean(rawWrapHeader.value),
    })
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReconnect() {
  try {
    await invoke('reconnect')
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addParam() {
  rpcParams.value.push({ name: `@p${rpcParams.value.length + 1}`, type: 'nvarchar', value: '' })
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('sqlserver:client', (st) => { if (st) Object.assign(status, st) }))
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()) })
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; min-height: 0">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px">
          <span class="status-pill" :class="statusClass"><span class="dot"></span>{{ statusLabel }}</span>
          <el-tag type="warning" size="small">{{ tr('纯明文 ENCRYPT_NOT_SUP', 'Plaintext ENCRYPT_NOT_SUP') }}</el-tag>
          <el-tag v-if="status.spid" size="small" class="mono">SPID={{ status.spid }}</el-tag>
          <el-tag v-if="status.database" size="small" type="success" class="mono">DB={{ status.database }}</el-tag>
          <span v-if="status.serverVersion" class="muted mono" style="font-size: 11px">{{ status.serverVersion }}</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :icon="CloseBold" type="warning" :disabled="!running" @click="onAttention">ATTENTION</el-button>
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="84px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 120px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" /></el-form-item>
        <el-form-item :label="tr('数据库', 'DB')"><el-input v-model="config.database" :disabled="running" class="mono" style="width: 86px" /></el-form-item>
        <el-form-item :label="tr('账号', 'User')"><el-input v-model="config.userName" :disabled="running" class="mono" style="width: 86px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running" show-password class="mono" style="width: 112px" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item v-if="config.autoReconnect" :label="tr('间隔(ms)', 'Interval')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 92px" /></el-form-item>
      </el-form>
      <div v-if="status.lastError && running" style="color: var(--err); font-size: 12px; margin-top: 2px">{{ status.lastError }}</div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('SQL 查询 (SQL_BATCH)', 'SQL Console (SQL_BATCH)')" name="sql">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
          <div class="section-card" style="margin-bottom: 0">
            <div class="toolbar-group" style="margin-bottom: 6px; flex-wrap: wrap">
              <el-button size="small" @click="onExecSQL('SELECT * FROM employees')">employees</el-button>
              <el-button size="small" @click="onExecSQL('SELECT * FROM sensors')">sensors</el-button>
              <el-button size="small" @click="onExecSQL('SELECT @@VERSION')">@@VERSION</el-button>
              <el-button size="small" @click="onExecSQL('SELECT @@SPID, DB_NAME(), 1 AS ok')">@@SPID / DB_NAME()</el-button>
              <el-button size="small" @click="onExecSQL('SELECT * FROM sys.tables')">sys.tables</el-button>
              <el-button size="small" @click="onExecSQL('USE master')">USE master</el-button>
              <el-button size="small" @click="onExecSQL('USE demo')">USE demo</el-button>
            </div>
            <el-input v-model="sqlText" type="textarea" :rows="3" class="mono" :placeholder="tr('支持 SELECT / CREATE TABLE / INSERT / UPDATE / DELETE / DROP TABLE / USE <db>', 'Supports SELECT / CREATE TABLE / INSERT / UPDATE / DELETE / DROP TABLE / USE <db>')" />
            <div style="margin-top: 6px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
              <el-button size="small" type="primary" :icon="VideoPlay" @click="onExecSQL()">{{ tr('执行 SQL_BATCH', 'Run SQL_BATCH') }}</el-button>
              <span v-if="sqlResult" class="muted mono" style="font-size: 12px">
                {{ sqlResult.doneStatus }} · {{ sqlResult.durationMs }}ms · {{ tr('影响行数:', 'Rows:') }} {{ sqlResult.rowsAffected }}
              </span>
            </div>
          </div>

          <div v-if="sqlResult?.infos?.length" class="muted mono" style="font-size: 12px">{{ sqlResult.infos.join(' | ') }}</div>
          <div v-if="sqlResult?.error" style="color: var(--err)" class="mono">{{ sqlResult.error }}</div>
          <el-table v-if="sqlResult?.columns?.length" :data="tableRows" border stripe size="small" style="flex: 1" height="100%">
            <el-table-column
              v-for="(col, idx) in sqlResult.columns"
              :key="col"
              :prop="col"
              :label="`${col} (${sqlResult.columnTypes?.[idx] || ''})`"
              min-width="130"
              class-name="mono"
              show-overflow-tooltip
            />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('RPC 与 ATTENTION 取消', 'RPC & ATTENTION')" name="rpc">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('RPC_REQUEST (0x03) — sp_executesql / 系统过程', 'RPC_REQUEST (0x03) — sp_executesql / System Procs') }}</span>
              <div class="toolbar-group">
                <el-button size="small" @click="onExecRPC('sp_tables')">sp_tables</el-button>
                <el-button size="small" @click="onExecRPC('sp_databases')">sp_databases</el-button>
                <el-button size="small" @click="onExecRPC('sp_reset_connection')">sp_reset_connection</el-button>
                <el-button size="small" type="warning" :icon="CloseBold" @click="onAttention">{{ tr('发送 ATTENTION 取消', 'Send ATTENTION') }}</el-button>
              </div>
            </div>
            <el-form inline size="small" label-width="100px" style="margin-bottom: 6px">
              <el-form-item :label="tr('过程名', 'Procedure')"><el-input v-model="rpcProc" class="mono" style="width: 170px" /></el-form-item>
              <el-form-item :label="tr('使用 ProcID=10', 'Use ProcID=10')"><el-checkbox v-model="rpcUseProcId" /></el-form-item>
            </el-form>
            <el-input v-model="rpcSql" type="textarea" :rows="2" class="mono" :placeholder="tr('@statement SQL 文本', '@statement SQL text')" />
            <div class="toolbar" style="margin: 6px 0 4px">
              <span class="muted" style="font-size: 12px">{{ tr('参数列表', 'Parameters') }}</span>
              <el-button size="small" :icon="Plus" @click="addParam">{{ tr('新增参数', 'Add Param') }}</el-button>
            </div>
            <el-table :data="rpcParams" border size="small" max-height="130">
              <el-table-column :label="tr('参数名', 'Name')" width="120"><template #default="{ row }"><el-input v-model="row.name" size="small" class="mono" /></template></el-table-column>
              <el-table-column :label="tr('类型', 'Type')" width="120">
                <template #default="{ row }">
                  <el-select v-model="row.type" size="small">
                    <el-option value="int" label="INT" />
                    <el-option value="bigint" label="BIGINT" />
                    <el-option value="float" label="FLOAT" />
                    <el-option value="bit" label="BIT" />
                    <el-option value="nvarchar" label="NVARCHAR" />
                    <el-option value="varchar" label="VARCHAR" />
                    <el-option value="null" label="NULL" />
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column :label="tr('值', 'Value')" min-width="150"><template #default="{ row }"><el-input v-model="row.value" size="small" class="mono" /></template></el-table-column>
              <el-table-column width="50" align="center"><template #default="{ $index }"><el-button link type="danger" size="small" :icon="Delete" @click="rpcParams.splice($index, 1)" /></template></el-table-column>
            </el-table>
            <div style="margin-top: 6px; display: flex; align-items: center; gap: 10px">
              <el-button size="small" type="primary" :icon="Promotion" @click="onExecRPC()">{{ tr('执行 RPC', 'Execute RPC') }}</el-button>
              <span v-if="rpcResult" class="muted mono" style="font-size: 12px">
                {{ rpcResult.doneStatus }}<span v-if="rpcResult.returnStatus !== undefined"> · RET={{ rpcResult.returnStatus }}</span> · {{ rpcResult.durationMs }}ms
              </span>
            </div>
          </div>

          <div v-if="rpcResult?.error" style="color: var(--err)" class="mono">{{ rpcResult.error }}</div>
          <el-table v-if="rpcResult?.columns?.length" :data="rpcRows" border stripe size="small" max-height="220">
            <el-table-column v-for="col in rpcResult.columns" :key="col" :prop="col" :label="col" min-width="120" class-name="mono" />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 TDS HEX 调试', 'Raw TDS HEX')" name="raw">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto">
          <div class="section-card" style="margin-bottom: 0">
            <div class="toolbar-group" style="margin-bottom: 6px">
              <el-checkbox v-model="rawWrapHeader" size="small">{{ tr('自动封装 8B TDS 包头', 'Wrap 8B TDS Header') }}</el-checkbox>
              <el-select v-if="rawWrapHeader" v-model="rawPktType" size="small" style="width: 160px">
                <el-option :value="1" label="0x01 SQL_BATCH" />
                <el-option :value="3" label="0x03 RPC_REQUEST" />
                <el-option :value="6" label="0x06 ATTENTION" />
                <el-option :value="18" label="0x12 PRELOGIN" />
              </el-select>
              <el-button size="small" @click="rawWrapHeader = false; rawHex = '06 01 00 08 00 00 01 00'">{{ tr('示例: ATTENTION', 'Preset: ATTENTION') }}</el-button>
              <el-button size="small" type="primary" :icon="Promotion" @click="onSendRaw">{{ tr('发送原始报文', 'Send Raw') }}</el-button>
            </div>
            <el-input v-model="rawHex" type="textarea" :rows="3" class="mono" :placeholder="tr('输入空格分隔的 HEX 字节', 'Enter space-separated HEX bytes')" />
          </div>

          <div v-if="rawResult" class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('响应 HEX 与逐字段解析', 'Reply HEX & Field Inspector') }}</span>
              <span class="muted mono" style="font-size: 11px">{{ rawResult.doneStatus }} · {{ rawResult.durationMs }}ms</span>
            </div>
            <pre class="mono" style="margin: 0 0 8px; white-space: pre-wrap; word-break: break-all; font-size: 11px; max-height: 120px; overflow: auto; background: var(--bg-soft, #f5f7fa); padding: 6px; border-radius: 4px">{{ rawResult.rawHex }}</pre>
            <el-table :data="rawResult.fields || []" border stripe size="small" max-height="210">
              <el-table-column prop="name" :label="tr('字段', 'Field')" width="190" class-name="mono" />
              <el-table-column prop="raw" :label="tr('原始值', 'Raw')" width="150" class-name="mono" show-overflow-tooltip />
              <el-table-column prop="value" :label="tr('含义', 'Meaning')" min-width="200" show-overflow-tooltip />
            </el-table>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
