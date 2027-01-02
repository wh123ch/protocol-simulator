<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete, VideoPlay, Promotion, Connection, CloseBold } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('sql')

const config = reactive({
  host: '127.0.0.1',
  port: 3306,
  transport: 'tcp',
  user: 'root',
  password: 'root123',
  database: 'demo',
  charsetId: 45,
  requestTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  connectionId: 0,
  serverVersion: '',
  database: '',
  user: '',
  statusFlags: 0,
  statusText: 'NONE',
  inTrans: false,
  deprecateEOF: false,
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  reconnectAttempts: 0,
})

const sqlText = ref('SELECT * FROM devices')
const initDbInput = ref('demo')
const sqlResult = ref(null)

const stmtSql = ref('SELECT id, code, name, status FROM devices WHERE id = ?')
const preparedStmt = ref(null)
const stmtParams = ref([{ type: 'int', value: '1' }])
const stmtResult = ref(null)

const rawHex = ref('0E')
const rawWrapHeader = ref(true)
const rawSeqId = ref(0)
const rawResult = ref(null)

const paramTypeOptions = computed(() => [
  { value: 'int', label: 'INT / BIGINT' },
  { value: 'float', label: 'DOUBLE' },
  { value: 'string', label: 'VARCHAR' },
  { value: 'null', label: 'NULL' },
])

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

const stmtRows = computed(() => {
  const r = stmtResult.value
  if (!r || !Array.isArray(r.columns) || !r.columns.length) return []
  return (r.rows || []).map((row) => Object.fromEntries(r.columns.map((c, i) => [c, row[i]])))
})

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 3306,
    charsetId: Number(config.charsetId) || 45,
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
    ElMessage.warning(tr('请先连接 MySQL 服务端', 'Please connect to MySQL server first'))
    return false
  }
  return true
}

async function onPing() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('ping')
    sqlResult.value = r
    ElMessage.success(tr(`COM_PING 成功 (${r.durationMs}ms)`, `COM_PING OK (${r.durationMs}ms)`))
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onInitDB() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('init_db', { database: initDbInput.value.trim() })
    sqlResult.value = r
    if (r.error) ElMessage.error(r.error)
    else ElMessage.success(tr(`已切换数据库: ${initDbInput.value.trim()}`, `Switched DB: ${initDbInput.value.trim()}`))
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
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

async function onPrepare() {
  if (!ensureConnected()) return
  try {
    const r = await invoke('stmt_prepare', { sql: stmtSql.value })
    if (r.error) {
      ElMessage.error(r.error)
      return
    }
    preparedStmt.value = r
    const next = []
    for (let i = 0; i < (r.numParams || 0); i++) {
      next.push(stmtParams.value[i] || { type: 'string', value: '' })
    }
    stmtParams.value = next
    ElMessage.success(tr(`已准备语句 ID=${r.stmtId} (参数 ${r.numParams})`, `Prepared stmt ID=${r.stmtId} (${r.numParams} params)`))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onExecuteStmt() {
  if (!ensureConnected()) return
  if (!preparedStmt.value?.stmtId) {
    return ElMessage.warning(tr('请先执行 COM_STMT_PREPARE', 'Run COM_STMT_PREPARE first'))
  }
  try {
    stmtResult.value = await invoke('stmt_execute', {
      stmtId: preparedStmt.value.stmtId,
      params: stmtParams.value.map((p) => ({ type: p.type, value: String(p.value ?? '') })),
    })
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onCloseStmt() {
  if (!ensureConnected() || !preparedStmt.value?.stmtId) return
  try {
    await invoke('stmt_close', { stmtId: preparedStmt.value.stmtId })
    ElMessage.success(tr(`已关闭语句 ID=${preparedStmt.value.stmtId}`, `Closed stmt ID=${preparedStmt.value.stmtId}`))
    preparedStmt.value = null
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendRaw() {
  if (!ensureConnected()) return
  try {
    rawResult.value = await invoke('send_raw', {
      hex: rawHex.value,
      wrapHeader: Boolean(rawWrapHeader.value),
      seqId: Number(rawSeqId.value) || 0,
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
  stmtParams.value.push({ type: 'string', value: '' })
}

const unsubs = []
let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('mysql:client', (st) => { if (st) Object.assign(status, st) }))
  timer = setInterval(() => loadSnapshot(false), 3000)
})
onBeforeUnmount(() => {
  unsubs.forEach((u) => u?.())
  if (timer) clearInterval(timer)
})
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; min-height: 0">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px">
          <span class="status-pill" :class="statusClass"><span class="dot"></span>{{ statusLabel }}</span>
          <el-tag type="warning" size="small">{{ tr('纯明文 v10', 'Plaintext v10') }}</el-tag>
          <el-tag v-if="status.connectionId" size="small" class="mono">ConnID={{ status.connectionId }}</el-tag>
          <el-tag v-if="status.database" size="small" type="success" class="mono">DB={{ status.database }}</el-tag>
          <el-tag v-if="status.connected" size="small" :type="status.inTrans ? 'warning' : 'info'" class="mono">{{ status.statusText }}</el-tag>
          <span v-if="status.serverVersion" class="muted mono" style="font-size: 11px">{{ status.serverVersion }}</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :icon="Connection" :disabled="!running" @click="onPing">COM_PING</el-button>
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
        <el-form-item :label="tr('账号', 'User')"><el-input v-model="config.user" :disabled="running" class="mono" style="width: 86px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running" show-password class="mono" style="width: 112px" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item v-if="config.autoReconnect" :label="tr('间隔(ms)', 'Interval')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 92px" /></el-form-item>
      </el-form>
      <div v-if="status.lastError && running" style="color: var(--err); font-size: 12px; margin-top: 2px">{{ status.lastError }}</div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('SQL 查询 (COM_QUERY)', 'SQL Console (COM_QUERY)')" name="sql">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%">
          <div class="section-card" style="margin-bottom: 0">
            <div class="toolbar-group" style="margin-bottom: 6px; flex-wrap: wrap">
              <el-button size="small" @click="onExecSQL('SELECT * FROM devices')">devices</el-button>
              <el-button size="small" @click="onExecSQL('SELECT * FROM measurements')">measurements</el-button>
              <el-button size="small" @click="onExecSQL('SELECT * FROM users')">users</el-button>
              <el-button size="small" @click="onExecSQL('SELECT 1')">SELECT 1</el-button>
              <el-button size="small" @click="onExecSQL('SELECT @@version, DATABASE()')">@@version / DB</el-button>
              <el-button size="small" @click="onExecSQL('SHOW DATABASES')">SHOW DATABASES</el-button>
              <el-button size="small" @click="onExecSQL('SHOW TABLES')">SHOW TABLES</el-button>
              <el-button size="small" @click="onExecSQL('SELECT COUNT(*) FROM devices')">COUNT(*)</el-button>
              <el-button size="small" type="warning" plain @click="onExecSQL('BEGIN')">BEGIN</el-button>
              <el-button size="small" type="success" plain @click="onExecSQL('COMMIT')">COMMIT</el-button>
              <el-button size="small" type="danger" plain @click="onExecSQL('ROLLBACK')">ROLLBACK</el-button>
            </div>
            <el-input v-model="sqlText" type="textarea" :rows="3" class="mono" :placeholder="tr('支持 SELECT / SHOW / USE / INSERT / UPDATE / DELETE / CREATE TABLE / DROP TABLE / BEGIN / COMMIT / ROLLBACK', 'Supports SELECT / SHOW / USE / INSERT / UPDATE / DELETE / CREATE TABLE / DROP TABLE / BEGIN / COMMIT / ROLLBACK')" />
            <div style="margin-top: 6px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
              <el-button size="small" type="primary" :icon="VideoPlay" @click="onExecSQL()">{{ tr('执行 COM_QUERY', 'Run COM_QUERY') }}</el-button>
              <el-input v-model="initDbInput" size="small" class="mono" style="width: 110px" :placeholder="tr('库名', 'schema')" />
              <el-button size="small" @click="onInitDB">COM_INIT_DB</el-button>
              <span v-if="sqlResult" class="muted mono" style="font-size: 12px">
                {{ sqlResult.statusText || 'OK' }} · {{ sqlResult.durationMs }}ms · {{ tr('影响行数:', 'Affected:') }} {{ sqlResult.affectedRows }}
                <span v-if="sqlResult.lastInsertId"> · insertID={{ sqlResult.lastInsertId }}</span>
              </span>
            </div>
          </div>

          <div v-if="sqlResult?.info" class="muted mono" style="font-size: 12px">{{ sqlResult.info }}</div>
          <div v-if="sqlResult?.error" style="color: var(--err)" class="mono">{{ sqlResult.error }}</div>
          <el-table v-if="sqlResult?.columns?.length" :data="tableRows" border stripe size="small" style="flex: 1" height="100%">
            <el-table-column
              v-for="(col, idx) in sqlResult.columns"
              :key="col"
              :prop="col"
              :label="`${col} (${sqlResult.columnTypes?.[idx] || ''})`"
              min-width="130"
              class-name="mono"
            />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('预处理语句 (COM_STMT)', 'Prepared Stmts (COM_STMT)')" name="stmt">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('COM_STMT_PREPARE / EXECUTE / CLOSE', 'COM_STMT_PREPARE / EXECUTE / CLOSE') }}</span>
              <div class="toolbar-group">
                <el-tag v-if="preparedStmt" size="small" type="success" class="mono">stmtID={{ preparedStmt.stmtId }} (params={{ preparedStmt.numParams }}, cols={{ preparedStmt.numColumns }})</el-tag>
                <el-button size="small" type="warning" :icon="CloseBold" :disabled="!preparedStmt" @click="onCloseStmt">COM_STMT_CLOSE</el-button>
              </div>
            </div>
            <el-input v-model="stmtSql" type="textarea" :rows="2" class="mono" :placeholder="tr('输入带 ? 占位符的 SQL', 'Enter SQL with ? placeholders')" />
            <div style="margin: 6px 0; display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
              <el-button size="small" type="primary" @click="onPrepare">COM_STMT_PREPARE</el-button>
              <el-button size="small" type="success" :icon="Promotion" :disabled="!preparedStmt" @click="onExecuteStmt">COM_STMT_EXECUTE</el-button>
              <el-button size="small" :icon="Plus" @click="addParam">{{ tr('添加参数', 'Add Param') }}</el-button>
            </div>
            <el-table :data="stmtParams" border size="small" max-height="150" :empty-text="tr('无占位符参数', 'No parameters')">
              <el-table-column :label="tr('序号', '#')" width="52" align="center" class-name="mono">
                <template #default="{ $index }">{{ $index + 1 }}</template>
              </el-table-column>
              <el-table-column :label="tr('类型', 'Type')" width="150">
                <template #default="{ row }">
                  <el-select v-model="row.type" size="small">
                    <el-option v-for="o in paramTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column :label="tr('值', 'Value')" min-width="180">
                <template #default="{ row }">
                  <el-input v-model="row.value" size="small" class="mono" :disabled="row.type === 'null'" />
                </template>
              </el-table-column>
              <el-table-column width="50" align="center">
                <template #default="{ $index }"><el-button link type="danger" size="small" :icon="Delete" @click="stmtParams.splice($index, 1)" /></template>
              </el-table-column>
            </el-table>
          </div>

          <div v-if="stmtResult?.error" style="color: var(--err)" class="mono">{{ stmtResult.error }}</div>
          <div v-if="stmtResult && !stmtResult.columns?.length && !stmtResult.error" class="muted mono" style="font-size: 12px">
            OK · {{ tr('影响行数:', 'Affected:') }} {{ stmtResult.affectedRows }} · insertID={{ stmtResult.lastInsertId }} · {{ stmtResult.durationMs }}ms
          </div>
          <el-table v-if="stmtResult?.columns?.length" :data="stmtRows" border stripe size="small" max-height="240">
            <el-table-column v-for="(col, idx) in stmtResult.columns" :key="col" :prop="col" :label="`${col} (${stmtResult.columnTypes?.[idx] || ''})`" min-width="120" class-name="mono" />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 HEX 调试', 'Raw HEX')" name="raw">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto">
          <div class="section-card" style="margin-bottom: 0">
            <div class="toolbar-group" style="margin-bottom: 6px; flex-wrap: wrap">
              <el-checkbox v-model="rawWrapHeader" size="small">{{ tr('自动封装 4B 包头', 'Wrap 4B Header') }}</el-checkbox>
              <span v-if="rawWrapHeader" style="display: inline-flex; align-items: center; gap: 4px; font-size: 12px">
                <span class="muted">SeqID</span>
                <el-input-number v-model="rawSeqId" :min="0" :max="255" size="small" style="width: 82px" />
              </span>
              <el-button size="small" @click="rawWrapHeader = true; rawSeqId = 0; rawHex = '0E'">{{ tr('示例: COM_PING', 'Preset: COM_PING') }}</el-button>
              <el-button size="small" @click="rawWrapHeader = true; rawSeqId = 0; rawHex = '03 53 45 4C 45 43 54 20 31'">{{ tr('示例: SELECT 1', 'Preset: SELECT 1') }}</el-button>
              <el-button size="small" type="primary" :icon="Promotion" @click="onSendRaw">{{ tr('发送原始报文', 'Send Raw') }}</el-button>
            </div>
            <el-input v-model="rawHex" type="textarea" :rows="3" class="mono" :placeholder="tr('输入空格分隔的 HEX 字节', 'Enter space-separated HEX bytes')" />
          </div>

          <div v-if="rawResult" class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('响应 HEX 与逐字段解析', 'Reply HEX & Field Inspector') }}</span>
              <span class="muted mono" style="font-size: 11px">{{ rawResult.info || `${rawResult.durationMs}ms` }}</span>
            </div>
            <pre class="mono" style="margin: 0 0 8px; white-space: pre-wrap; word-break: break-all; font-size: 11px; max-height: 120px; overflow: auto; background: var(--bg-soft, #f5f7fa); padding: 6px; border-radius: 4px">{{ rawResult.rawHex }}</pre>
            <el-table :data="rawResult.fields || []" border stripe size="small" max-height="210">
              <el-table-column prop="name" :label="tr('字段', 'Field')" width="190" class-name="mono" />
              <el-table-column prop="raw" :label="tr('原始值', 'Raw')" width="150" class-name="mono" />
              <el-table-column prop="value" :label="tr('含义', 'Meaning')" min-width="200" />
            </el-table>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
