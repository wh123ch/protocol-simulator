<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Plus, Delete, VideoPlay, Promotion, CloseBold } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('sql')

const config = reactive({
  host: '127.0.0.1',
  port: 5432,
  transport: 'tcp',
  database: 'postgres',
  userName: 'postgres',
  password: 'postgres',
  appName: 'ProtoSim-PG-Client',
  authMode: 'md5',
  sendSslProbe: false,
  requestTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  database: '',
  userName: '',
  serverVersion: '',
  authMethod: '',
  txState: 'I',
  backendPid: 0,
  sslReply: '',
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  reconnectAttempts: 0,
})

const useExtended = ref(false)
const extMaxRows = ref(0)
const extParams = ref([])
const sqlText = ref('SELECT * FROM devices ORDER BY id')
const sqlResult = ref(null)

const rawHex = ref('51 00 00 00 0D 53 45 4C 45 43 54 20 31 00')
const rawResult = ref(null)

const authModeOptions = computed(() => [
  { value: 'md5', label: 'MD5 (5)' },
  { value: 'cleartext', label: tr('明文 (3)', 'Cleartext (3)') },
  { value: 'trust', label: 'Trust (0)' },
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

const txTagType = computed(() => {
  if (status.txState === 'T') return 'warning'
  if (status.txState === 'E') return 'danger'
  return 'success'
})

const tableRows = computed(() => {
  const r = sqlResult.value
  if (!r || !Array.isArray(r.columns) || !r.columns.length) return []
  return (r.rows || []).map((row) => Object.fromEntries(r.columns.map((c, i) => [c, row[i]])))
})

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 5432,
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
    ElMessage.warning(tr('请先连接 PostgreSQL 服务端', 'Please connect to PostgreSQL server first'))
    return false
  }
  return true
}

async function onExecSQL(override, forceExtended = null) {
  if (!ensureConnected()) return
  const q = override !== undefined ? override : sqlText.value
  sqlText.value = q
  const ext = forceExtended !== null ? forceExtended : useExtended.value
  try {
    if (ext) {
      sqlResult.value = await invoke('query_extended', {
        sql: q,
        params: extParams.value.map((p) => ({
          value: String(p.value ?? ''),
          isNull: Boolean(p.isNull),
          oid: Number(p.oid) || 0,
        })),
        maxRows: Number(extMaxRows.value) || 0,
      })
    } else {
      sqlResult.value = await invoke('query', { sql: q })
    }
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function runExtPreset() {
  useExtended.value = true
  extParams.value = [{ value: '2', isNull: false, oid: 23 }]
  await onExecSQL('SELECT id, code, name, protocol FROM devices WHERE id = $1', true)
}

async function onSSLProbe() {
  try {
    const r = await invoke('ssl_probe')
    ElMessage.info(tr(`SSLRequest (80877103) 回复: '${r?.reply || ''}'`, `SSLRequest (80877103) reply: '${r?.reply || ''}'`))
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onCancelQuery() {
  try {
    await invoke('cancel_query')
    ElMessage.success(tr('已通过独立连接发送 CancelRequest', 'Sent CancelRequest over separate TCP connection'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onSendRaw() {
  if (!ensureConnected()) return
  try {
    rawResult.value = await invoke('send_raw', { hex: rawHex.value })
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function onReconnect() {
  try {
    await invoke('reconnect')
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

function addExtParam() {
  extParams.value.push({ value: '', isNull: false, oid: 25 })
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('postgresql:client', (st) => { if (st) Object.assign(status, st) }))
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()) })
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; min-height: 0">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px">
          <span class="status-pill" :class="statusClass"><span class="dot"></span>{{ statusLabel }}</span>
          <el-tag type="warning" size="small">{{ tr("纯明文 · SSL→'N'", "Plaintext · SSL→'N'") }}</el-tag>
          <el-tag v-if="status.backendPid" size="small" class="mono">PID={{ status.backendPid }}</el-tag>
          <el-tag v-if="status.connected" size="small" :type="txTagType" class="mono">TX={{ status.txState }}</el-tag>
          <el-tag v-if="status.authMethod" size="small" type="info" class="mono">{{ status.authMethod }}</el-tag>
          <span v-if="status.sslReply" class="muted mono" style="font-size: 11px">SSL='{{ status.sslReply }}'</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" @click="onSSLProbe">{{ tr('SSLRequest 探测', 'SSL Probe') }}</el-button>
          <el-button size="small" :icon="CloseBold" type="warning" :disabled="!running" @click="onCancelQuery">CancelRequest</el-button>
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="76px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 118px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 76px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 84px" /></el-form-item>
        <el-form-item :label="tr('数据库', 'DB')"><el-input v-model="config.database" :disabled="running" class="mono" style="width: 90px" /></el-form-item>
        <el-form-item :label="tr('账号', 'User')"><el-input v-model="config.userName" :disabled="running" class="mono" style="width: 90px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.password" :disabled="running" show-password class="mono" style="width: 108px" /></el-form-item>
        <el-form-item :label="tr('认证提示', 'Auth Hint')">
          <el-select v-model="config.authMode" :disabled="running" style="width: 110px">
            <el-option v-for="o in authModeOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('SSL探测', 'SSL Probe')"><el-checkbox v-model="config.sendSslProbe" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item v-if="config.autoReconnect" :label="tr('间隔(ms)', 'Interval')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 90px" /></el-form-item>
      </el-form>
      <div v-if="status.lastError && running" style="color: var(--err); font-size: 12px; margin-top: 2px">{{ status.lastError }}</div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('SQL 查询 (Q / 扩展 P-B-D-E-S)', 'SQL Runner (Simple Q / Extended)')" name="sql">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; min-height: 0">
          <div class="section-card" style="margin-bottom: 0">
            <div class="toolbar-group" style="margin-bottom: 6px; flex-wrap: wrap">
              <el-button size="small" @click="onExecSQL('SELECT * FROM devices ORDER BY id', false)">devices</el-button>
              <el-button size="small" @click="onExecSQL('SELECT * FROM measurements ORDER BY id', false)">measurements</el-button>
              <el-button size="small" @click="onExecSQL('SELECT * FROM users ORDER BY id', false)">users</el-button>
              <el-button size="small" @click="onExecSQL('SELECT version(), current_database(), pg_backend_pid()', false)">version()</el-button>
              <el-button size="small" @click="onExecSQL('SELECT table_name FROM information_schema.tables ORDER BY table_name', false)">information_schema</el-button>
              <el-button size="small" @click="onExecSQL('SELECT COUNT(*) FROM devices', false)">COUNT(*)</el-button>
              <el-button size="small" @click="onExecSQL('BEGIN', false)">BEGIN</el-button>
              <el-button size="small" @click="onExecSQL('COMMIT', false)">COMMIT</el-button>
              <el-button size="small" @click="onExecSQL('ROLLBACK', false)">ROLLBACK</el-button>
              <el-button size="small" type="success" plain @click="runExtPreset">{{ tr('扩展查询测试 ($1=2)', 'Extended Test ($1=2)') }}</el-button>
            </div>
            <el-input v-model="sqlText" type="textarea" :rows="3" class="mono" :placeholder="tr('输入 SQL（支持 SELECT/INSERT/UPDATE/DELETE/CREATE/DROP/SHOW/SET/BEGIN/COMMIT/ROLLBACK）', 'Enter SQL (SELECT/INSERT/UPDATE/DELETE/CREATE/DROP/SHOW/SET/BEGIN/COMMIT/ROLLBACK)')" />

            <div style="margin-top: 6px; display: flex; align-items: center; gap: 12px; flex-wrap: wrap">
              <el-switch
                v-model="useExtended"
                :active-text="tr('扩展查询 (P/B/D/E/C/S)', 'Extended (P/B/D/E/C/S)')"
                :inactive-text="tr('简单查询 (Q)', 'Simple (Q)')"
              />
              <div v-if="useExtended" style="display: flex; align-items: center; gap: 6px">
                <span class="muted" style="font-size: 12px">maxRows:</span>
                <el-input-number v-model="extMaxRows" :min="0" :max="1000" size="small" style="width: 90px" />
                <el-button size="small" :icon="Plus" @click="addExtParam">{{ tr('添加 $ 参数', 'Add $ Param') }}</el-button>
              </div>
              <el-button size="small" type="primary" :icon="VideoPlay" @click="onExecSQL()">{{ useExtended ? tr('执行扩展查询', 'Run Extended') : tr('执行简单查询', 'Run Simple') }}</el-button>
              <span v-if="sqlResult" class="muted mono" style="font-size: 12px">
                {{ sqlResult.mode }} · {{ sqlResult.tag || (sqlResult.suspended ? 'PORTAL_SUSPENDED' : 'OK') }} · TX={{ sqlResult.txState }} · {{ sqlResult.durationMs }}ms
              </span>
            </div>

            <div v-if="useExtended && extParams.length" style="margin-top: 6px; display: flex; gap: 6px; flex-wrap: wrap">
              <div v-for="(p, idx) in extParams" :key="idx" style="display: flex; align-items: center; gap: 4px; background: var(--bg-soft, #f5f7fa); padding: 4px 6px; border-radius: 4px">
                <span class="mono" style="font-size: 12px">${{ idx + 1 }}</span>
                <el-input v-model="p.value" :disabled="p.isNull" size="small" class="mono" style="width: 110px" />
                <el-select v-model="p.oid" size="small" style="width: 88px">
                  <el-option :value="0" label="auto" />
                  <el-option :value="23" label="int4" />
                  <el-option :value="20" label="int8" />
                  <el-option :value="25" label="text" />
                  <el-option :value="16" label="bool" />
                </el-select>
                <el-checkbox v-model="p.isNull" size="small">NULL</el-checkbox>
                <el-button link type="danger" size="small" :icon="Delete" @click="extParams.splice(idx, 1)" />
              </div>
            </div>
          </div>

          <div v-if="sqlResult?.notices?.length" class="muted mono" style="font-size: 12px">{{ sqlResult.notices.join(' | ') }}</div>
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

      <el-tab-pane :label="tr('原始 PostgreSQL HEX 调试', 'Raw PostgreSQL HEX')" name="raw">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto">
          <div class="section-card" style="margin-bottom: 0">
            <div class="toolbar-group" style="margin-bottom: 6px; flex-wrap: wrap">
              <el-button size="small" @click="rawHex = '51 00 00 00 0D 53 45 4C 45 43 54 20 31 00'">{{ tr('示例: Query SELECT 1', 'Preset: Query SELECT 1') }}</el-button>
              <el-button size="small" @click="rawHex = '53 00 00 00 04'">{{ tr('示例: Sync (S)', 'Preset: Sync (S)') }}</el-button>
              <el-button size="small" type="primary" :icon="Promotion" @click="onSendRaw">{{ tr('发送原始报文', 'Send Raw') }}</el-button>
            </div>
            <el-input v-model="rawHex" type="textarea" :rows="3" class="mono" :placeholder="tr('输入 1B 类型 + 4B 大端长度(含自身) + 负载的 HEX 字节', 'Enter HEX: 1B type + 4B BE length (incl. self) + body')" />
          </div>

          <div v-if="rawResult" class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('响应 HEX 与逐字段解析', 'Reply HEX & Field Inspector') }}</span>
              <span class="muted mono" style="font-size: 11px">{{ rawResult.tag }} · TX={{ rawResult.txState }} · {{ rawResult.durationMs }}ms</span>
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
