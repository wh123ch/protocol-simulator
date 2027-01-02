<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })

const tab = ref('kv')

const config = reactive({
  host: '127.0.0.1',
  port: 11211,
  transport: 'tcp',
  protocol: 'ascii',
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  connectTimeoutMs: 5000,
  requestTimeoutMs: 5000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  peer: '',
  localAddr: '',
  transport: 'tcp',
  protocol: 'ascii',
  serverVersion: '',
  lastError: '',
  txCount: 0,
  rxCount: 0,
  errCount: 0,
  reconnectAttempts: 0,
})

const opForm = reactive({
  key: 'app:name',
  value: 'hello-memcached',
  flags: 0,
  exptime: 0,
  cas: 0,
  delta: 1,
  initial: 0,
  createOnMiss: false,
  flushDelay: 0,
  noreply: false,
})

const statsSection = ref('')
const lastResult = ref(null)
const statsRows = ref([])

const rawASCII = ref('stats')
const rawPayload = ref('')
const rawExpectReply = ref(true)
const rawHex = ref('80 0A 00 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00 00')

const transportOptions = computed(() => [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
])

const protocolOptions = computed(() => [
  { value: 'ascii', label: tr('ASCII 文本', 'ASCII Text') },
  { value: 'binary', label: tr('Binary 二进制', 'Binary (24B)') },
])

const statsSectionOptions = computed(() => [
  { value: '', label: tr('通用统计 (general)', 'General') },
  { value: 'settings', label: 'settings' },
  { value: 'items', label: 'items' },
  { value: 'slabs', label: 'slabs' },
  { value: 'sizes', label: 'sizes' },
])

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 11211,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 5000,
    requestTimeoutMs: Number(config.requestTimeoutMs) || 5000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (includeConfig && s.config) Object.assign(config, s.config)
}

function ensureConnected() {
  if (status.state !== 'connected') {
    ElMessage.warning(tr('请先连接 Memcached 服务端', 'Please connect to the Memcached server first'))
    return false
  }
  return true
}

function recordResult(res) {
  if (!res) return
  lastResult.value = res
  if (res.cas && res.cas > 0) opForm.cas = res.cas
  if (Array.isArray(res.stats) && res.stats.length > 0) {
    statsRows.value = res.stats
  }
}

async function onReconnect() {
  try {
    applySnap(await invoke('reconnect'), false)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function runOp(method, params = {}) {
  if (!ensureConnected()) return
  try {
    const r = await invoke(method, params)
    if (r?.status) Object.assign(status, r.status)
    recordResult(r?.result)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function splitKeys() {
  return String(opForm.key || '')
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

async function runStore(op) {
  const key = splitKeys()[0] || ''
  if (!key) {
    ElMessage.warning(tr('请输入键名', 'Enter a key'))
    return
  }
  await runOp(op, {
    key,
    value: opForm.value,
    flags: Number(opForm.flags) || 0,
    exptime: Number(opForm.exptime) || 0,
    cas: Number(opForm.cas) || 0,
    noreply: Boolean(opForm.noreply),
  })
}

async function runIncrDecr(op) {
  const key = splitKeys()[0] || ''
  if (!key) {
    ElMessage.warning(tr('请输入键名', 'Enter a key'))
    return
  }
  const params = {
    key,
    delta: Number(opForm.delta) || 0,
    initial: Number(opForm.initial) || 0,
    noreply: Boolean(opForm.noreply),
  }
  if (opForm.createOnMiss) {
    params.exptime = Number(opForm.exptime) > 0 ? Number(opForm.exptime) : 0
  }
  await runOp(op, params)
}

async function queryStats() {
  await runOp('stats', { section: statsSection.value })
}

async function sendRawASCII() {
  if (!rawASCII.value.trim()) return
  await runOp('send_raw_ascii', {
    cmd: rawASCII.value,
    payload: rawPayload.value,
    expectReply: Boolean(rawExpectReply.value),
  })
}

async function sendRawHex() {
  if (!rawHex.value.trim()) return
  await runOp('send_raw_hex', {
    hex: rawHex.value,
    expectReply: Boolean(rawExpectReply.value),
  })
}

function loadHexPreset(kind) {
  if (kind === 'noop') rawHex.value = '80 0A 00 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00 00'
  if (kind === 'version') rawHex.value = '80 0B 00 00 00 00 00 00 00 00 00 00 00 00 00 02 00 00 00 00 00 00 00 00'
  if (kind === 'get') rawHex.value = '80 00 00 08 00 00 00 00 00 00 00 08 00 00 00 03 00 00 00 00 00 00 00 00 61 70 70 3A 6E 61 6D 65'
}

const unsubs = []
onMounted(async () => {
  try {
    applySnap(await invoke('get_snapshot'), true)
  } catch {}
  unsubs.push(onEvent('memcached:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
        <div style="display: flex; align-items: center; flex-wrap: wrap; gap: 8px">
          <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
            <span class="dot"></span>{{ statusLabel }}
          </span>
          <el-tag size="small" class="mono">{{ (config.transport || 'tcp').toUpperCase() }} / {{ (config.protocol || 'ascii').toUpperCase() }}</el-tag>
          <el-tag v-if="status.serverVersion" size="small" type="success" class="mono">v{{ status.serverVersion }}</el-tag>
          <span v-if="status.peer" class="muted mono" style="font-size: 11px">{{ status.peer }}</span>
          <span class="muted mono" style="font-size: 12px">TX={{ status.txCount }} RX={{ status.rxCount }} ERR={{ status.errCount }}</span>
          <span v-if="status.lastError && status.state !== 'connected'" class="mono" style="color: var(--err); font-size: 11px">{{ status.lastError }}</span>
        </div>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>

      <el-form inline label-width="88px" style="margin-top: 8px">
        <el-form-item :label="tr('服务端', 'Server')">
          <el-input v-model="config.host" :disabled="running" class="mono" style="width: 128px" />
        </el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 88px">
            <el-option v-for="o in transportOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')">
          <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" controls-position="right" style="width: 96px" />
        </el-form-item>
        <el-form-item :label="tr('协议模式', 'Protocol')">
          <el-select v-model="config.protocol" :disabled="running" style="width: 138px">
            <el-option v-for="o in protocolOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')">
          <el-checkbox v-model="config.autoReconnect" :disabled="running || config.transport === 'udp'" />
        </el-form-item>
        <el-form-item :label="tr('重连间隔(ms)', 'Interval(ms)')">
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running || config.transport === 'udp'" controls-position="right" style="width: 102px" />
        </el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('KV 操作 / CAS / 计数', 'KV / CAS / Counters')" name="kv">
        <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: auto; padding-right: 4px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('请求参数', 'Request Parameters') }}</span></div>
            <el-form inline label-width="96px">
              <el-form-item :label="tr('键名(多键空格)', 'Key(s)')">
                <el-input v-model="opForm.key" class="mono" style="width: 240px" :placeholder="tr('k1 或 k1 k2', 'k1 or k1 k2')" />
              </el-form-item>
              <el-form-item :label="tr('Flags', 'Flags')">
                <el-input-number v-model="opForm.flags" :min="0" controls-position="right" style="width: 90px" />
              </el-form-item>
              <el-form-item :label="tr('Exptime (s)', 'Exptime (s)')">
                <el-input-number v-model="opForm.exptime" :min="-1" controls-position="right" style="width: 105px" />
              </el-form-item>
              <el-form-item :label="tr('CAS 令牌', 'CAS Token')">
                <el-input-number v-model="opForm.cas" :min="0" controls-position="right" style="width: 112px" />
              </el-form-item>
              <el-form-item :label="tr('Delta 步长', 'Delta')">
                <el-input-number v-model="opForm.delta" :min="0" controls-position="right" style="width: 92px" />
              </el-form-item>
              <el-form-item :label="tr('Initial(Bin)', 'Initial(Bin)')">
                <el-input-number v-model="opForm.initial" :min="0" controls-position="right" style="width: 96px" />
              </el-form-item>
              <el-form-item :label="tr('缺失创建(Bin)', 'Create(Bin)')">
                <el-switch v-model="opForm.createOnMiss" size="small" />
              </el-form-item>
              <el-form-item :label="tr('noreply / Quiet', 'Quiet')">
                <el-switch v-model="opForm.noreply" size="small" />
              </el-form-item>
            </el-form>
            <el-input v-model="opForm.value" type="textarea" :rows="2" class="mono" :placeholder="tr('写入值（支持任意字符串、JSON、多行文本）', 'Value payload (string, JSON, multiline)')" />
            <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-top: 8px">
              <el-button size="small" type="primary" :disabled="!running" @click="runOp('get', { keys: splitKeys(), withCas: false })">GET</el-button>
              <el-button size="small" type="primary" plain :disabled="!running" @click="runOp('gets', { keys: splitKeys(), withCas: true })">GETS</el-button>
              <el-button size="small" :disabled="!running || config.protocol !== 'binary'" @click="runOp('getk', { key: splitKeys()[0] || '' })">GETK</el-button>
              <el-button size="small" type="success" :disabled="!running" @click="runStore('set')">SET</el-button>
              <el-button size="small" type="success" plain :disabled="!running" @click="runStore('add')">ADD</el-button>
              <el-button size="small" :disabled="!running" @click="runStore('replace')">REPLACE</el-button>
              <el-button size="small" :disabled="!running" @click="runStore('append')">APPEND</el-button>
              <el-button size="small" :disabled="!running" @click="runStore('prepend')">PREPEND</el-button>
              <el-button size="small" type="warning" :disabled="!running" @click="runStore('cas')">CAS</el-button>
              <el-button size="small" type="danger" :disabled="!running" @click="runOp('delete', { key: splitKeys()[0] || '', cas: Number(opForm.cas) || 0, noreply: opForm.noreply })">DELETE</el-button>
              <el-button size="small" :disabled="!running" @click="runIncrDecr('incr')">INCR</el-button>
              <el-button size="small" :disabled="!running" @click="runIncrDecr('decr')">DECR</el-button>
              <el-button size="small" :disabled="!running" @click="runOp('touch', { key: splitKeys()[0] || '', exptime: Number(opForm.exptime) || 0, noreply: opForm.noreply })">TOUCH</el-button>
              <el-button size="small" :disabled="!running" @click="runOp('gat', { keys: splitKeys(), exptime: Number(opForm.exptime) || 0 })">GAT</el-button>
              <el-button size="small" :disabled="!running" @click="runOp('gats', { keys: splitKeys(), exptime: Number(opForm.exptime) || 0 })">GATS</el-button>
              <el-button size="small" :disabled="!running || config.protocol !== 'binary'" @click="runOp('noop')">NOOP</el-button>
              <el-button size="small" :disabled="!running" @click="runOp('version')">VERSION</el-button>
              <el-button size="small" type="warning" plain :disabled="!running" @click="runOp('flush_all', { delay: Number(opForm.flushDelay) || 0, noreply: opForm.noreply })">FLUSH_ALL</el-button>
              <el-button size="small" type="danger" plain :disabled="!running" @click="runOp('quit')">QUIT</el-button>
            </div>
          </div>

          <div class="section-card" style="margin-bottom: 0; flex: 1; min-height: 180px">
            <div class="section-title">
              <span>{{ tr('最近操作应答', 'Last Operation Response') }}</span>
              <div v-if="lastResult" style="display: flex; gap: 6px; align-items: center; flex-wrap: wrap">
                <el-tag :type="lastResult.ok ? 'success' : 'danger'" size="small" class="mono">{{ lastResult.status }}</el-tag>
                <el-tag v-if="lastResult.cas" size="small" class="mono">CAS={{ lastResult.cas }}</el-tag>
                <span class="muted mono" style="font-size: 11px">{{ lastResult.command }} · {{ lastResult.durationMs }}ms</span>
              </div>
            </div>

            <div v-if="!lastResult" class="muted" style="font-size: 12px">{{ tr('执行任意命令后在此显示解析结果', 'Run a command to inspect the response') }}</div>
            <template v-else>
              <div v-if="lastResult.message" class="mono" style="margin-bottom: 6px; font-size: 12px; color: var(--err)">{{ lastResult.message }}</div>
              <el-table v-if="lastResult.items?.length" :data="lastResult.items" border stripe size="small" style="margin-bottom: 8px">
                <el-table-column prop="key" :label="tr('键名', 'Key')" min-width="140" class-name="mono" />
                <el-table-column :label="tr('值', 'Value')" min-width="240">
                  <template #default="{ row }">
                    <div class="mono" style="white-space: pre-wrap; word-break: break-all; font-size: 12px">
                      <el-tag v-if="row.isBinary" size="small" type="warning" style="margin-right: 4px">BIN</el-tag>{{ row.value }}
                    </div>
                  </template>
                </el-table-column>
                <el-table-column prop="flags" label="Flags" width="70" align="right" class-name="mono" />
                <el-table-column prop="bytes" :label="tr('字节', 'Bytes')" width="70" align="right" class-name="mono" />
                <el-table-column prop="cas" label="CAS" width="78" align="right" class-name="mono" />
              </el-table>
              <pre v-if="lastResult.value && !lastResult.items?.length" class="mono" style="margin: 0 0 6px 0; white-space: pre-wrap; word-break: break-all; font-size: 12px; background: var(--bg-soft, #f5f7fa); padding: 8px; border-radius: 4px">{{ lastResult.value }}</pre>
              <pre v-if="lastResult.rawHex" class="mono muted" style="margin: 0; max-height: 110px; overflow: auto; white-space: pre-wrap; font-size: 11px; background: var(--bg-soft, #f5f7fa); padding: 6px 8px; border-radius: 4px">HEX: {{ lastResult.rawHex }}</pre>
            </template>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('统计信息 (STATS)', 'Statistics (STATS)')" name="stats">
        <div class="section-card" style="height: 100%; display: flex; flex-direction: column; margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr(`服务端统计（${statsRows.length} 项）`, `Server Statistics (${statsRows.length})`) }}</span>
            <div class="toolbar-group">
              <el-select v-model="statsSection" size="small" style="width: 170px">
                <el-option v-for="o in statsSectionOptions" :key="o.value" :value="o.value" :label="o.label" />
              </el-select>
              <el-button size="small" type="primary" :icon="Refresh" :disabled="!running" @click="queryStats">{{ tr('查询 Stats', 'Query Stats') }}</el-button>
            </div>
          </div>
          <div class="table-scroll" style="flex: 1">
            <el-table :data="statsRows" height="100%" border stripe size="small" :empty-text="tr('点击「查询 Stats」拉取统计信息', 'Click Query Stats to fetch statistics')">
              <el-table-column prop="name" :label="tr('统计项', 'Name')" min-width="200" class-name="mono" />
              <el-table-column prop="value" :label="tr('数值', 'Value')" min-width="200" class-name="mono" />
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始命令 / HEX', 'Raw Cmd / HEX')" name="raw">
        <div style="display: flex; flex-direction: column; gap: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('原始 ASCII 命令调试', 'Raw ASCII Command') }}</span>
              <el-switch v-model="rawExpectReply" :active-text="tr('等待应答', 'Wait Reply')" size="small" />
            </div>
            <div style="display: flex; gap: 8px; margin-bottom: 8px">
              <el-input v-model="rawASCII" class="mono" :placeholder="tr('如 get app:name / set k 0 0 5 / version / stats', 'e.g. get app:name / set k 0 0 5 / version / stats')" @keyup.enter="sendRawASCII" />
              <el-button type="primary" :disabled="!running" @click="sendRawASCII">{{ tr('发送 ASCII', 'Send ASCII') }}</el-button>
            </div>
            <el-input v-model="rawPayload" type="textarea" :rows="2" class="mono" :placeholder="tr('可选数据块（仅存储类命令 set/add/replace/append/prepend/cas 附带）', 'Optional data block (only for storage commands)')" />
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('原始 HEX 帧发送（可用于 Binary / 异常帧测试）', 'Raw HEX Frame (Binary / Malformed Probes)') }}</span>
              <div class="toolbar-group">
                <el-button size="small" @click="loadHexPreset('noop')">Noop (0x0A)</el-button>
                <el-button size="small" @click="loadHexPreset('version')">Version (0x0B)</el-button>
                <el-button size="small" @click="loadHexPreset('get')">Get app:name</el-button>
              </div>
            </div>
            <el-input v-model="rawHex" type="textarea" :rows="3" class="mono" placeholder="80 0A 00 00 ..." />
            <el-button type="primary" style="margin-top: 8px" :disabled="!running" @click="sendRawHex">{{ tr('发送 HEX', 'Send HEX') }}</el-button>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
