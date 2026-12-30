<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { mergePollResults } from '../utils/polls'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('op')
const config = reactive({
  host: '127.0.0.1', port: 161, trapPort: 162, transport: 'udp', version: 'v2c', community: 'public',
  userName: 'simuser', authProto: 'SHA256', authPass: 'AuthPass1234', privProto: 'AES128', privPass: 'PrivPass1234',
  requestTimeoutMs: 4000, autoReconnect: true, reconnectIntervalMs: 3000,
})
const status = reactive({ state: 'stopped', remoteAddr: '', trapAddr: '', engineId: '', lastError: '', requests: 0, traps: 0 })
const req = reactive({ op: 'get', oid: '1.3.6.1.2.1.1.1.0', type: 'STRING', value: 'Updated-By-Sim', maxRep: 6 })
const resp = ref(null)
const traps = ref([])
const polls = ref([])

// RFC 3414 / RFC 7860 Authentication Protocols (authProtocol)
const authOptions = computed(() => [
  { value: 'none', label: tr('无认证 (noAuth)', 'No Auth (noAuth)') },
  { value: 'MD5', label: 'HMAC-MD5-96 (RFC 3414)' },
  { value: 'SHA1', label: 'HMAC-SHA-96 (RFC 3414)' },
  { value: 'SHA224', label: 'HMAC-SHA-224-128 (RFC 7860)' },
  { value: 'SHA256', label: 'HMAC-SHA-256-192 (RFC 7860)' },
  { value: 'SHA384', label: 'HMAC-SHA-384-256 (RFC 7860)' },
  { value: 'SHA512', label: 'HMAC-SHA-512-384 (RFC 7860)' },
])

// RFC 3414 / RFC 3826 Privacy (Encryption) Protocols (privProtocol)
const privOptions = computed(() => [
  { value: 'none', label: tr('无加密 (noPriv)', 'No Privacy (noPriv)') },
  { value: 'DES', label: 'CBC-DES (RFC 3414)' },
  { value: 'AES128', label: 'CFB128-AES-128 (RFC 3826)' },
  { value: 'AES192', label: 'CFB128-AES-192' },
  { value: 'AES256', label: 'CFB128-AES-256' },
])

// RFC 3411 §3.4.3 / RFC 3414: noAuthPriv is forbidden; force noPriv when authProtocol=none.
watch(() => config.authProto, (val) => {
  if (val === 'none' && config.privProto !== 'none') {
    config.privProto = 'none'
  }
})

const securityLevel = computed(() => {
  if (config.authProto === 'none') return 'noAuthNoPriv'
  if (config.privProto === 'none') return 'authNoPriv'
  return 'authPriv'
})

const statusClass = computed(() => ({ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }))
const statusLabel = computed(() => {
  if (status.state === 'connected') return tr('已就绪', 'Ready')
  if (status.state === 'reconnecting') return tr('断开重连中...', 'Reconnecting...')
  if (status.state === 'disconnected') return tr('连接已断开', 'Disconnected')
  return tr('未连接', 'Not Connected')
})
function buildConfigPayload() { return { ...config, port: Number(config.port), trapPort: Number(config.trapPort), reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000 } }
async function onReconnect() {
  try { await invoke('reconnect') } catch (e) { ElMessage.error(formatError(e)) }
}
defineExpose({ buildConfigPayload })

async function loadSnapshot() {
  const s = await invoke('get_snapshot'); if (!s) return
  if (s.config) Object.assign(config, s.config)
  if (s.status) Object.assign(status, s.status)
  traps.value = Array.isArray(s.traps) ? s.traps : []
  polls.value = Array.isArray(s.polls) ? s.polls : []
}
async function onExec(opOverride) {
  if (status.state !== 'connected') { ElMessage.warning(tr('请先启动连接', 'Please start connection first')); return }
  const op = opOverride || req.op
  try {
    resp.value = await invoke('op', { op, oid: req.oid, type: req.type, value: req.value, maxRep: Number(req.maxRep || 5) })
  } catch (e) { ElMessage.error(formatError(e)) }
}
function addPoll() { polls.value.push({ id: `sn-${Date.now()}`, enabled: true, oid: '1.3.6.1.2.1.1.3.0', intervalMs: 1000, lastValue: '', lastError: '', updatedAt: '' }) }
async function savePolls() { polls.value = await invoke('set_polls', polls.value); ElMessage.success(tr('已应用轮询', 'Polling applied')) }

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('snmp:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('snmp:traps', (l) => { if (Array.isArray(l)) traps.value = l }))
  unsubs.push(onEvent('snmp:polls', (l) => mergePollResults(polls.value, l)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; min-height: 0">
    <!-- 统一连接与安全配置区域 -->
    <div class="section-card" style="margin: 8px 12px 6px; padding: 10px 12px">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px">
        <span class="section-title" style="margin: 0">{{ tr('连接与安全配置', 'Connection & Security') }}</span>
        <div class="toolbar-group">
          <el-tag v-if="config.version==='v3'" size="small" type="info" class="mono">{{ tr('安全级别', 'Security Level') }}: {{ securityLevel }}</el-tag>
          <span v-if="config.version==='v3' && status.engineId" class="muted mono" style="font-size: 12px">EngineID: {{ status.engineId }}</span>
          <span class="status-pill" :class="statusClass"><span class="dot"></span>{{ statusLabel }}</span>
        </div>
      </div>

      <el-form size="small" label-position="top" class="snmp-cfg-form">
        <div class="cfg-row">
          <el-form-item :label="tr('目标地址 (Host)', 'Host')" style="flex: 0 0 140px">
            <el-input v-model="config.host" :disabled="running" placeholder="127.0.0.1" />
          </el-form-item>
          <el-form-item :label="tr('端口 (Port)', 'Port')" style="flex: 0 0 92px">
            <el-input-number v-model="config.port" :disabled="running" :min="1" :max="65535" controls-position="right" style="width: 100%" />
          </el-form-item>
          <el-form-item :label="tr('传输协议', 'Transport')" style="flex: 0 0 105px">
            <el-select v-model="config.transport" :disabled="running">
              <el-option value="udp" label="UDP" />
              <el-option value="tcp" label="TCP (3430)" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="config.transport === 'tcp'" :label="tr('自动重连', 'Auto Reconnect')" style="flex: 0 0 92px">
            <el-checkbox v-model="config.autoReconnect" :disabled="running" />
          </el-form-item>
          <el-form-item v-if="config.transport === 'tcp' && config.autoReconnect" :label="tr('重连间隔(ms)', 'Interval (ms)')" style="flex: 0 0 105px">
            <el-input-number v-model="config.reconnectIntervalMs" :disabled="running" :min="500" :max="60000" :step="500" controls-position="right" style="width: 100%" />
          </el-form-item>
          <el-form-item v-if="running && config.transport === 'tcp' && status.state !== 'connected'" label=" " style="flex: 0 0 80px">
            <el-button size="small" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
          </el-form-item>
          <el-form-item :label="tr('Trap 接收端口', 'Trap Listen Port')" style="flex: 0 0 112px">
            <el-input-number v-model="config.trapPort" :disabled="running" :min="-1" :max="65535" controls-position="right" style="width: 100%" />
          </el-form-item>
          <el-form-item :label="tr('SNMP 版本', 'SNMP Version')" style="flex: 0 0 155px">
            <el-select v-model="config.version" :disabled="running">
              <el-option value="v1" label="v1 (RFC 1157)" />
              <el-option value="v2c" label="v2c (RFC 3416)" />
              <el-option value="v3" label="v3 USM (RFC 3414)" />
            </el-select>
          </el-form-item>
          <el-form-item v-if="config.version !== 'v3'" :label="tr('团体名 (Community)', 'Community')" style="flex: 0 0 150px">
            <el-input v-model="config.community" :disabled="running" placeholder="public / private" />
          </el-form-item>
          <el-form-item v-else :label="tr('用户名 (msgUserName)', 'Username (msgUserName)')" style="flex: 0 0 165px">
            <el-input v-model="config.userName" :disabled="running" placeholder="simuser" class="mono" />
          </el-form-item>
        </div>

        <div v-if="config.version === 'v3'" class="cfg-row usm-row">
          <el-form-item :label="tr('认证算法 / 协议 (authProtocol)', 'Auth Protocol (authProtocol)')" style="flex: 1 1 225px">
            <el-select v-model="config.authProto" :disabled="running">
              <el-option v-for="o in authOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('认证口令 (authKey)', 'Auth Key (authKey)')" style="flex: 1 1 150px">
            <el-input v-model="config.authPass" :disabled="running || config.authProto === 'none'" type="password" show-password :placeholder="tr('至少 8 位', 'Min 8 chars')" />
          </el-form-item>
          <el-form-item :label="tr('加密 / 隐私协议 (privProtocol)', 'Privacy Protocol (privProtocol)')" style="flex: 1 1 225px">
            <el-select v-model="config.privProto" :disabled="running || config.authProto === 'none'">
              <el-option v-for="o in privOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('加密口令 (privKey)', 'Priv Key (privKey)')" style="flex: 1 1 150px">
            <el-input v-model="config.privPass" :disabled="running || config.privProto === 'none'" type="password" show-password :placeholder="tr('至少 8 位', 'Min 8 chars')" />
          </el-form-item>
        </div>
      </el-form>
      <div v-if="status.lastError && running && config.transport === 'tcp'" style="margin-top: 4px; color: var(--err); font-size: 12px">{{ status.lastError }}</div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('OID 读写与 Walk', 'OID Read/Write & Walk')" name="op">
        <div class="section-card">
          <div class="toolbar-group" style="margin-bottom: 6px">
            <el-select v-model="req.op" size="small" style="width: 105px"><el-option v-for="o in ['get','getnext','getbulk','walk','set']" :key="o" :value="o" :label="o.toUpperCase()" /></el-select>
            <el-input v-model="req.oid" size="small" style="width: 240px" class="mono" :placeholder="tr('输入目标 OID', 'Target OID')" />
            <el-input-number v-if="req.op==='getbulk'" v-model="req.maxRep" :min="1" :max="30" size="small" style="width: 85px" controls-position="right" />
            <el-button size="small" type="primary" @click="onExec()">{{ tr('发送', 'Send') }}</el-button>
            <el-button size="small" @click="req.oid='1.3.6.1.2.1.1'; onExec('walk')">Walk system</el-button>
          </div>
          <div v-if="req.op==='set'" class="toolbar-group">
            <span class="muted">{{ tr('数据类型:', 'Data Type:') }}</span>
            <el-select v-model="req.type" size="small" style="width: 115px"><el-option v-for="t in ['STRING','INT','GAUGE32','COUNTER32','IP','OID']" :key="t" :value="t" :label="t" /></el-select>
            <span class="muted">{{ tr('写入值:', 'Value:') }}</span>
            <el-input v-model="req.value" size="small" style="width: 260px" class="mono" />
          </div>
        </div>
        <div v-if="resp" class="toolbar"><span class="muted">errorStatus: <strong class="mono">{{ resp.errorStatus }}</strong> (varBinds: {{ (resp.varBinds || []).length }})</span></div>
        <el-table :data="resp?.varBinds || []" border stripe size="small" height="100%" :empty-text="tr('执行 Get / Walk / Set 查看结果', 'Run Get / Walk / Set to view results')">
          <el-table-column prop="oid" label="OID" width="210" class-name="mono" />
          <el-table-column prop="type" :label="tr('类型', 'Type')" width="100" align="center" />
          <el-table-column :label="tr('值', 'Value')" min-width="240"><template #default="{ row }"><div class="mono" style="white-space: normal; word-break: break-all">{{ row.value }}</div></template></el-table-column>
        </el-table>
      </el-tab-pane>
      <el-tab-pane :label="tr(`Trap/Inform 接收 (${traps.length})`, `Trap/Inform Inbox (${traps.length})`)" name="trap">
        <div class="toolbar"><span class="muted mono">{{ tr(`监听 UDP ${status.trapAddr || config.trapPort} (Inform 自动回 ACK)`, `Listening UDP ${status.trapAddr || config.trapPort} (auto-ACK Inform)`) }}</span></div>
        <el-table :data="traps" border stripe size="small" height="100%" :empty-text="tr('暂未收到 Trap / Inform', 'No Trap / Inform received yet')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="100" class-name="mono" />
          <el-table-column prop="from" :label="tr('来源', 'From')" width="140" class-name="mono" />
          <el-table-column prop="kind" :label="tr('类型', 'Kind')" width="115" />
          <el-table-column label="VarBinds" min-width="260"><template #default="{ row }"><div class="mono" style="white-space: normal; word-break: break-all">{{ row.varBinds }}</div></template></el-table-column>
        </el-table>
      </el-tab-pane>
      <el-tab-pane :label="tr('周期轮询', 'Polling')" name="poll">
        <div class="toolbar"><span class="muted">{{ tr('周期 SNMP Get', 'Periodic SNMP Get') }}</span><div class="toolbar-group"><el-button size="small" :icon="Plus" @click="addPoll">{{ tr('新增', 'Add') }}</el-button><el-button size="small" type="primary" @click="savePolls">{{ tr('应用', 'Apply') }}</el-button></div></div>
        <el-table :data="polls" border stripe size="small" height="100%">
          <el-table-column :label="tr('启用', 'On')" width="55" align="center"><template #default="{ row }"><el-checkbox v-model="row.enabled" /></template></el-table-column>
          <el-table-column label="OID" width="210"><template #default="{ row }"><el-input v-model="row.oid" size="small" class="mono" /></template></el-table-column>
          <el-table-column :label="tr('周期(ms)', 'Interval (ms)')" width="112"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" size="small" controls-position="right" style="width: 88px" /></template></el-table-column>
          <el-table-column :label="tr('最新值 / 错误', 'Last Value / Error')" min-width="240"><template #default="{ row }"><div style="white-space: normal; word-break: break-all" class="mono"><span v-if="row.lastError" style="color: var(--err)">{{ row.lastError }}</span><span v-else>{{ row.lastValue || '-' }}</span></div></template></el-table-column>
          <el-table-column prop="updatedAt" :label="tr('时间', 'Time')" width="95" class-name="mono" />
          <el-table-column :label="tr('操作', 'Act')" width="50"><template #default="{ $index }"><el-button size="small" type="danger" link :icon="Delete" @click="polls.splice($index, 1)" /></template></el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<style scoped>
.snmp-cfg-form :deep(.el-form-item) {
  margin-bottom: 0;
}
.snmp-cfg-form :deep(.el-form-item__label) {
  padding-bottom: 2px;
  font-size: 11px;
  line-height: 1.3;
  color: var(--el-text-color-secondary);
}
.cfg-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 10px;
  align-items: flex-end;
}
.usm-row {
  margin-top: 8px;
  padding-top: 8px;
  border-top: 1px dashed var(--el-border-color);
}
</style>
