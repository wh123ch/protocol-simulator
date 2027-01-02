<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, VideoPlay, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('cmd')

const config = reactive({
  host: '127.0.0.1',
  port: 27017,
  transport: 'tcp',
  database: 'demo',
  appName: 'ProtoSim-MongoDB-Client',
  useChecksum: false,
  useLegacyIsMaster: false,
  useDocSequence: false,
  requestTimeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  database: 'demo',
  handshakeMode: '',
  maxWireVersion: 0,
  connectionId: 0,
  serverOk: false,
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  reconnectAttempts: 0,
})

const cmdText = ref('{\n  "find": "devices",\n  "filter": {},\n  "limit": 10\n}')
const cmdResult = ref(null)

const crud = reactive({
  op: 'find',
  collection: 'devices',
  filterJson: '{"status": "online"}',
  docJson: '{"code": "DEV-005", "name": "Edge Sensor", "status": "online", "temp": 31.2}',
  updateJson: '{"$set": {"status": "maintenance"}, "$inc": {"temp": 1.5}}',
  projectionJson: '{}',
  sortJson: '{"code": 1}',
  limit: 10,
  skip: 0,
  batchSize: 0,
  multi: false,
})

const rawHex = ref('33 00 00 00 01 00 00 00 00 00 00 00 DD 07 00 00 00 00 00 00 00 1E 00 00 00 10 70 69 6E 67 00 01 00 00 00 02 24 64 62 00 06 00 00 00 61 64 6D 69 6E 00 00')
const rawResult = ref(null)

const crudOptions = computed(() => [
  { value: 'find', label: tr('find (查询文档)', 'find (Query Docs)') },
  { value: 'insert', label: tr('insert (插入文档)', 'insert (Insert Doc)') },
  { value: 'update', label: tr('update (更新文档)', 'update (Update Docs)') },
  { value: 'delete', label: tr('delete (删除文档)', 'delete (Delete Docs)') },
  { value: 'count', label: tr('count (统计数量)', 'count (Count Docs)') },
  { value: 'create', label: tr('create (创建集合)', 'create (Create Coll)') },
  { value: 'drop', label: tr('drop (删除集合)', 'drop (Drop Coll)') },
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

function buildConfigPayload() {
  return {
    ...config,
    transport: 'tcp',
    port: Number(config.port) || 27017,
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
    ElMessage.warning(tr('请先连接 MongoDB 服务端', 'Please connect to MongoDB server first'))
    return false
  }
  return true
}

async function runCmd(overrideJson, overrideDb) {
  if (!ensureConnected()) return
  const json = overrideJson !== undefined ? overrideJson : cmdText.value
  const db = overrideDb !== undefined ? overrideDb : config.database
  if (overrideJson !== undefined) cmdText.value = overrideJson
  try {
    cmdResult.value = await invoke('run_command', {
      database: db || 'demo',
      commandJson: json,
      useDocSequence: Boolean(config.useDocSequence),
      useChecksum: Boolean(config.useChecksum),
    })
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function runLegacyIsMaster() {
  if (!ensureConnected()) return
  try {
    cmdResult.value = await invoke('legacy_ismaster')
    await loadSnapshot(false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function runPreset(obj, db) {
  await runCmd(JSON.stringify(obj, null, 2), db)
}

async function runGetMore() {
  if (!cmdResult.value?.cursorId) return
  const coll = crud.collection || 'devices'
  const payload = JSON.stringify({
    getMore: cmdResult.value.cursorId,
    collection: coll,
    batchSize: Number(crud.batchSize) || 0,
  }, null, 2)
  await runCmd(payload, cmdResult.value.database || config.database)
}

function safeParseObj(text, fallback = '{}') {
  const t = String(text || '').trim()
  return JSON.parse(t || fallback)
}

async function runCrud() {
  if (!ensureConnected()) return
  const coll = crud.collection.trim()
  if (!coll) {
    ElMessage.warning(tr('请输入集合名', 'Collection name is required'))
    return
  }
  let cmdObj
  try {
    switch (crud.op) {
      case 'find': {
        cmdObj = { find: coll, filter: safeParseObj(crud.filterJson) }
        const proj = safeParseObj(crud.projectionJson)
        if (Object.keys(proj).length) cmdObj.projection = proj
        const sort = safeParseObj(crud.sortJson)
        if (Object.keys(sort).length) cmdObj.sort = sort
        if (Number(crud.skip) > 0) cmdObj.skip = Number(crud.skip)
        if (Number(crud.limit) > 0) cmdObj.limit = Number(crud.limit)
        if (Number(crud.batchSize) > 0) cmdObj.batchSize = Number(crud.batchSize)
        break
      }
      case 'insert': {
        const parsed = safeParseObj(crud.docJson)
        cmdObj = { insert: coll, documents: Array.isArray(parsed) ? parsed : [parsed] }
        break
      }
      case 'update':
        cmdObj = {
          update: coll,
          updates: [{ q: safeParseObj(crud.filterJson), u: safeParseObj(crud.updateJson), multi: Boolean(crud.multi) }],
        }
        break
      case 'delete':
        cmdObj = {
          delete: coll,
          deletes: [{ q: safeParseObj(crud.filterJson), limit: crud.multi ? 0 : 1 }],
        }
        break
      case 'count':
        cmdObj = { count: coll, query: safeParseObj(crud.filterJson) }
        break
      case 'create':
        cmdObj = { create: coll }
        break
      case 'drop':
        cmdObj = { drop: coll }
        break
    }
  } catch (e) {
    ElMessage.error(tr(`JSON 格式错误: ${e.message}`, `Invalid JSON: ${e.message}`))
    return
  }
  await runCmd(JSON.stringify(cmdObj, null, 2), config.database)
  tab.value = 'cmd'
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

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('mongodb:client', (st) => { if (st) Object.assign(status, st) }))
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()) })
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px; min-height: 0">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px">
          <span class="status-pill" :class="statusClass"><span class="dot"></span>{{ statusLabel }}</span>
          <el-tag type="warning" size="small">{{ tr('纯明文 · OP_MSG / OP_QUERY', 'Plaintext · OP_MSG / OP_QUERY') }}</el-tag>
          <el-tag v-if="status.connectionId" size="small" class="mono">ConnID={{ status.connectionId }}</el-tag>
          <el-tag v-if="status.maxWireVersion" size="small" type="info" class="mono">wire={{ status.maxWireVersion }}</el-tag>
          <el-tag v-if="status.handshakeMode" size="small" type="success" class="mono">{{ status.handshakeMode }}</el-tag>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
        </div>
        <div class="toolbar-group">
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </div>
      </div>

      <el-form inline label-width="82px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 118px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 76px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 88px" /></el-form-item>
        <el-form-item :label="tr('默认库', 'Database')"><el-input v-model="config.database" class="mono" style="width: 92px" /></el-form-item>
        <el-form-item :label="tr('应用名', 'App Name')"><el-input v-model="config.appName" :disabled="running" class="mono" style="width: 158px" /></el-form-item>
        <el-form-item label="CRC-32C"><el-checkbox v-model="config.useChecksum" /></el-form-item>
        <el-form-item :label="tr('Kind1 序列', 'DocSeq K1')"><el-checkbox v-model="config.useDocSequence" /></el-form-item>
        <el-form-item :label="tr('旧版握手', 'OP_QUERY')"><el-checkbox v-model="config.useLegacyIsMaster" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconn')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item v-if="config.autoReconnect" :label="tr('间隔(ms)', 'Interval')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" controls-position="right" style="width: 90px" /></el-form-item>
      </el-form>
      <div v-if="status.lastError && running" style="color: var(--err); font-size: 12px; margin-top: 2px">{{ status.lastError }}</div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('命令执行器 (OP_MSG / JSON)', 'Command Runner (OP_MSG / JSON)')" name="cmd">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; min-height: 0">
          <div class="section-card" style="margin-bottom: 0">
            <div class="toolbar-group" style="margin-bottom: 6px; flex-wrap: wrap">
              <el-button size="small" @click="runPreset({ hello: 1 }, 'admin')">hello</el-button>
              <el-button size="small" @click="runPreset({ ping: 1 }, 'admin')">ping</el-button>
              <el-button size="small" @click="runPreset({ buildInfo: 1 }, 'admin')">buildInfo</el-button>
              <el-button size="small" @click="runPreset({ listDatabases: 1 }, 'admin')">listDatabases</el-button>
              <el-button size="small" @click="runPreset({ listCollections: 1 }, config.database)">listCollections</el-button>
              <el-button size="small" @click="runPreset({ find: 'devices', filter: {}, batchSize: 2 }, 'demo')">find devices (batch=2)</el-button>
              <el-button size="small" @click="runPreset({ count: 'devices' }, 'demo')">count devices</el-button>
              <el-button size="small" type="warning" plain @click="runLegacyIsMaster">OP_QUERY isMaster</el-button>
            </div>
            <el-input v-model="cmdText" type="textarea" :rows="4" class="mono" :placeholder="tr('输入有序 JSON 命令文档（首键必须为命令名）', 'Enter ordered JSON command document (command name first)')" />
            <div style="margin-top: 6px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
              <el-button size="small" type="primary" :icon="VideoPlay" @click="runCmd()">{{ tr('执行 OP_MSG 命令', 'Run OP_MSG Command') }}</el-button>
              <el-button v-if="cmdResult?.cursorId > 0" size="small" type="success" @click="runGetMore">{{ tr(`继续拉取游标 getMore (${cmdResult.cursorId})`, `getMore (${cmdResult.cursorId})`) }}</el-button>
              <span v-if="cmdResult" class="muted mono" style="font-size: 12px">
                {{ cmdResult.opCode }} · req={{ cmdResult.requestId }} respTo={{ cmdResult.responseTo }} · CRC={{ cmdResult.checksumValid ? 'OK' : 'FAIL' }} · {{ cmdResult.durationMs }}ms
              </span>
            </div>
          </div>

          <div v-if="cmdResult" class="section-card" style="margin-bottom: 0; flex: 1; min-height: 160px; display: flex; flex-direction: column">
            <div class="section-title">
              <span>{{ tr('响应结果 (Extended JSON)', 'Result (Extended JSON)') }}</span>
              <el-tag :type="cmdResult.ok ? 'success' : 'danger'" size="small">{{ cmdResult.ok ? 'ok: 1' : 'ok: 0' }}</el-tag>
            </div>
            <div v-if="cmdResult.error" style="color: var(--err); margin-bottom: 6px; font-size: 12px" class="mono">{{ cmdResult.error }}</div>
            <pre class="mono" style="margin: 0; flex: 1; overflow: auto; white-space: pre-wrap; word-break: break-word; font-size: 12px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ cmdResult.resultJson }}</pre>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('CRUD 构造器', 'CRUD Builder')" name="crud">
        <div class="section-card" style="margin-bottom: 0; overflow: auto; height: 100%">
          <el-form label-width="136px" style="max-width: 780px">
            <el-form-item :label="tr('操作类型', 'Operation')">
              <el-select v-model="crud.op" style="width: 240px">
                <el-option v-for="o in crudOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('集合名称', 'Collection')">
              <el-input v-model="crud.collection" class="mono" style="width: 240px" />
            </el-form-item>
            <el-form-item v-if="['find', 'update', 'delete', 'count'].includes(crud.op)" :label="tr('过滤条件 (filter/q)', 'Filter (JSON)')">
              <el-input v-model="crud.filterJson" type="textarea" :rows="2" class="mono" />
            </el-form-item>
            <el-form-item v-if="crud.op === 'insert'" :label="tr('插入文档 (对象或数组)', 'Document(s) JSON')">
              <el-input v-model="crud.docJson" type="textarea" :rows="3" class="mono" />
            </el-form-item>
            <el-form-item v-if="crud.op === 'update'" :label="tr('更新操作 (u)', 'Update Expr (u)')">
              <el-input v-model="crud.updateJson" type="textarea" :rows="2" class="mono" />
            </el-form-item>
            <el-form-item v-if="crud.op === 'find'" :label="tr('投影 (projection)', 'Projection')">
              <el-input v-model="crud.projectionJson" class="mono" />
            </el-form-item>
            <el-form-item v-if="crud.op === 'find'" :label="tr('排序 (sort)', 'Sort')">
              <el-input v-model="crud.sortJson" class="mono" />
            </el-form-item>
            <el-form-item v-if="crud.op === 'find'" :label="tr('分页参数', 'Paging')">
              <div style="display: flex; gap: 10px; flex-wrap: wrap; align-items: center">
                <span class="muted">skip</span><el-input-number v-model="crud.skip" :min="0" size="small" style="width: 90px" />
                <span class="muted">limit</span><el-input-number v-model="crud.limit" :min="0" size="small" style="width: 90px" />
                <span class="muted">batchSize</span><el-input-number v-model="crud.batchSize" :min="0" size="small" style="width: 96px" />
              </div>
            </el-form-item>
            <el-form-item v-if="['update', 'delete'].includes(crud.op)" :label="tr('批量匹配', 'Multi / All')">
              <el-switch v-model="crud.multi" :active-text="crud.op === 'delete' ? tr('删除全部匹配 (limit=0)', 'Delete all (limit=0)') : 'multi: true'" />
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="VideoPlay" @click="runCrud">{{ tr('构造并执行', 'Build & Execute') }}</el-button>
            </el-form-item>
          </el-form>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始 HEX 调试', 'Raw HEX')" name="raw">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto">
          <div class="section-card" style="margin-bottom: 0">
            <div class="toolbar-group" style="margin-bottom: 6px; flex-wrap: wrap">
              <el-button size="small" @click="rawHex = '33 00 00 00 01 00 00 00 00 00 00 00 DD 07 00 00 00 00 00 00 00 1E 00 00 00 10 70 69 6E 67 00 01 00 00 00 02 24 64 62 00 06 00 00 00 61 64 6D 69 6E 00 00'">{{ tr('示例: OP_MSG ping', 'Preset: OP_MSG ping') }}</el-button>
              <el-button size="small" type="primary" :icon="Promotion" @click="onSendRaw">{{ tr('发送原始报文', 'Send Raw') }}</el-button>
            </div>
            <el-input v-model="rawHex" type="textarea" :rows="3" class="mono" :placeholder="tr('输入完整 MongoDB 线协议帧 HEX (16B LE MsgHeader + body)', 'Enter raw MongoDB frame HEX (16B LE MsgHeader + body)')" />
          </div>

          <div v-if="rawResult" class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('响应 HEX 与逐字段解析', 'Reply HEX & Field Inspector') }}</span>
              <span class="muted mono" style="font-size: 11px">{{ rawResult.opCode }} · {{ rawResult.durationMs }}ms</span>
            </div>
            <pre class="mono" style="margin: 0 0 8px; white-space: pre-wrap; word-break: break-all; font-size: 11px; max-height: 120px; overflow: auto; background: var(--bg-soft, #f5f7fa); padding: 6px; border-radius: 4px">{{ rawResult.rawHex }}</pre>
            <el-table :data="rawResult.fields || []" border stripe size="small" max-height="230">
              <el-table-column prop="name" :label="tr('字段', 'Field')" width="210" class-name="mono" />
              <el-table-column prop="raw" :label="tr('原始值', 'Raw')" width="160" class-name="mono" show-overflow-tooltip />
              <el-table-column prop="value" :label="tr('含义', 'Meaning')" min-width="210" show-overflow-tooltip />
            </el-table>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
