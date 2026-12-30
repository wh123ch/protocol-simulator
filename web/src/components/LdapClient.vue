<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Search, Lock, Promotion, Plus, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('search')

const config = reactive({
  host: '127.0.0.1',
  port: 389,
  transport: 'tcp',
  tlsMode: 'plain', // ui helper mapped to useTls / useStartTls
  insecureSkipVerify: true,
  bindDN: '',
  bindPassword: '',
  timeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  isTLS: false,
  boundDN: '',
  peer: '',
  lastError: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
})

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return status.isTLS ? tr('已连接 (TLS)', 'Connected (TLS)') : tr('已连接', 'Connected')
    case 'reconnecting': return tr('重连中', 'Reconnecting')
    case 'disconnected': return tr('已断开', 'Disconnected')
    default: return tr('未连接', 'Not Connected')
  }
})

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.port) || 389,
    transport: 'tcp',
    useTls: config.tlsMode === 'ldaps',
    useStartTls: config.tlsMode === 'starttls',
    insecureSkipVerify: Boolean(config.insecureSkipVerify),
    bindDN: config.bindDN,
    bindPassword: config.bindPassword,
    timeoutMs: Number(config.timeoutMs) || 5000,
    autoReconnect: Boolean(config.autoReconnect),
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (includeConfig && s.config) {
    Object.assign(config, {
      host: s.config.host,
      port: s.config.port,
      transport: 'tcp',
      tlsMode: s.config.useTls ? 'ldaps' : (s.config.useStartTls ? 'starttls' : 'plain'),
      insecureSkipVerify: Boolean(s.config.insecureSkipVerify),
      bindDN: s.config.bindDN || '',
      bindPassword: s.config.bindPassword || '',
      timeoutMs: s.config.timeoutMs || 5000,
      autoReconnect: Boolean(s.config.autoReconnect),
      reconnectIntervalMs: s.config.reconnectIntervalMs || 3000,
    })
  }
}

function requireConn() {
  if (!status.connected) {
    ElMessage.warning(tr('请先连接 LDAP 服务端', 'Please connect to the LDAP server first'))
    return false
  }
  return true
}

async function onReconnect() {
  try { applySnap(await invoke('reconnect'), false) } catch (e) { ElMessage.error(formatError(e)) }
}

// Search tab
const searchForm = reactive({
  baseDN: 'dc=example,dc=com',
  scope: 2,
  filter: '(objectClass=*)',
  attrsText: '',
  sizeLimit: 0,
  typesOnly: false,
})
const searchResult = ref(null)
const searchBusy = ref(false)

async function doSearch() {
  if (!requireConn()) return
  searchBusy.value = true
  try {
    const attrs = searchForm.attrsText.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)
    searchResult.value = await invoke('search', {
      baseDN: searchForm.baseDN.trim(),
      scope: Number(searchForm.scope),
      filter: searchForm.filter.trim() || '(objectClass=*)',
      attrs,
      sizeLimit: Number(searchForm.sizeLimit) || 0,
      timeLimit: 0,
      typesOnly: Boolean(searchForm.typesOnly),
    })
  } catch (e) { ElMessage.error(formatError(e)) } finally { searchBusy.value = false }
}

async function doRootDSE() {
  if (!requireConn()) return
  searchBusy.value = true
  try {
    searchResult.value = await invoke('root_dse')
  } catch (e) { ElMessage.error(formatError(e)) } finally { searchBusy.value = false }
}

function formatEntryAttrs(entry) {
  if (!entry || !Array.isArray(entry.Attributes || entry.attributes)) return ''
  const list = entry.Attributes || entry.attributes || []
  return list.map((a) => {
    const t = a.type || a.Type
    const vs = a.values || a.Values || []
    return `${t}: ${vs.join(', ')}`
  }).join('\n')
}

// Bind & Extended tab
const bindForm = reactive({
  dn: 'cn=admin,dc=example,dc=com',
  password: '',
  anonymous: false,
})
const extForm = reactive({ oid: '1.3.6.1.4.1.4203.1.11.3', valueHex: '' })
const lastOp = ref(null)

async function doBind() {
  if (!requireConn()) return
  try {
    lastOp.value = await invoke('bind', {
      dn: bindForm.dn.trim(),
      password: bindForm.password,
      anonymous: Boolean(bindForm.anonymous),
    })
    if (lastOp.value.resultCode === 0) ElMessage.success(tr('Bind 成功', 'Bind succeeded'))
    else ElMessage.warning(lastOp.value.resultText)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doWhoAmI() {
  if (!requireConn()) return
  try {
    lastOp.value = await invoke('whoami')
    ElMessage.success(`WhoAmI: ${lastOp.value.responseText || tr('(匿名)', '(anonymous)')}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doStartTLS() {
  if (!requireConn()) return
  try {
    lastOp.value = await invoke('start_tls')
    if (lastOp.value.resultCode === 0) ElMessage.success(tr('StartTLS 升级成功', 'StartTLS upgrade succeeded'))
    else ElMessage.warning(lastOp.value.resultText)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doExtended() {
  if (!requireConn()) return
  try {
    lastOp.value = await invoke('extended', { oid: extForm.oid.trim(), valueHex: extForm.valueHex.trim() })
  } catch (e) { ElMessage.error(formatError(e)) }
}

// CRUD tab
const addForm = reactive({
  dn: 'uid=carol,ou=people,dc=example,dc=com',
  attrs: [
    { type: 'objectClass', valuesText: 'top; person; inetOrgPerson' },
    { type: 'cn', valuesText: 'Carol Chen' },
    { type: 'sn', valuesText: 'Chen' },
    { type: 'mail', valuesText: 'carol@example.com' },
  ],
})
const modForm = reactive({
  dn: 'uid=carol,ou=people,dc=example,dc=com',
  operation: 2,
  type: 'title',
  valuesText: 'Senior Engineer',
})
const delDN = ref('uid=carol,ou=people,dc=example,dc=com')
const modDNForm = reactive({
  dn: 'uid=carol,ou=people,dc=example,dc=com',
  newRDN: 'uid=carol2',
  deleteOldRDN: true,
  newSuperior: '',
})
const cmpForm = reactive({
  dn: 'uid=alice,ou=people,dc=example,dc=com',
  attr: 'title',
  value: 'Engineer',
})

async function doAdd() {
  if (!requireConn()) return
  try {
    const attrs = addForm.attrs
      .map((a) => ({ type: a.type.trim(), values: a.valuesText.split(';').map((s) => s.trim()).filter(Boolean) }))
      .filter((a) => a.type && a.values.length)
    lastOp.value = await invoke('add', { dn: addForm.dn.trim(), attrs })
    if (lastOp.value.resultCode === 0) ElMessage.success(tr('Add 成功', 'Add succeeded'))
    else ElMessage.warning(lastOp.value.resultText)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doModify() {
  if (!requireConn()) return
  try {
    const values = modForm.valuesText.split(';').map((s) => s.trim()).filter(Boolean)
    lastOp.value = await invoke('modify', {
      dn: modForm.dn.trim(),
      changes: [{ operation: Number(modForm.operation), type: modForm.type.trim(), values }],
    })
    if (lastOp.value.resultCode === 0) ElMessage.success(tr('Modify 成功', 'Modify succeeded'))
    else ElMessage.warning(lastOp.value.resultText)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doDelete() {
  if (!requireConn()) return
  try {
    lastOp.value = await invoke('delete', { dn: delDN.value.trim() })
    if (lastOp.value.resultCode === 0) ElMessage.success(tr('Delete 成功', 'Delete succeeded'))
    else ElMessage.warning(lastOp.value.resultText)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doModifyDN() {
  if (!requireConn()) return
  try {
    lastOp.value = await invoke('modify_dn', {
      dn: modDNForm.dn.trim(),
      newRDN: modDNForm.newRDN.trim(),
      deleteOldRDN: Boolean(modDNForm.deleteOldRDN),
      newSuperior: modDNForm.newSuperior.trim(),
    })
    if (lastOp.value.resultCode === 0) ElMessage.success(tr('ModifyDN 成功', 'ModifyDN succeeded'))
    else ElMessage.warning(lastOp.value.resultText)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doCompare() {
  if (!requireConn()) return
  try {
    lastOp.value = await invoke('compare', {
      dn: cmpForm.dn.trim(),
      attr: cmpForm.attr.trim(),
      value: cmpForm.value,
    })
  } catch (e) { ElMessage.error(formatError(e)) }
}

// Raw HEX tab
const rawHex = ref('')
async function sendRaw() {
  if (!requireConn()) return
  try {
    await invoke('send_raw', { hex: rawHex.value })
    ElMessage.success(tr('原始 BER 报文已发送', 'Raw BER packet sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('ldap:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <span v-if="status.connected" class="muted mono" style="font-size: 12px">
          {{ tr('身份：', 'Identity: ') }}{{ status.boundDN || tr('(匿名)', '(anonymous)') }}
        </span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <span v-if="status.lastError" style="color: var(--err); font-size: 12px">{{ status.lastError }}</span>
        <el-button size="small" :icon="Refresh" :disabled="!running" style="margin-left: auto" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
      <el-form inline label-width="102px" style="margin-top: 8px">
        <el-form-item :label="tr('目标地址', 'Target Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item :label="tr('TLS 模式', 'TLS Mode')">
          <el-select v-model="config.tlsMode" :disabled="running" style="width: 138px">
            <el-option value="plain" :label="tr('明文 TCP', 'Plain TCP')" />
            <el-option value="starttls" label="StartTLS" />
            <el-option value="ldaps" :label="tr('LDAPS 直连', 'LDAPS Direct')" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('跳过验签', 'Skip Verify')"><el-checkbox v-model="config.insecureSkipVerify" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('初始 Bind', 'Initial Bind')"><el-input v-model="config.bindDN" :disabled="running" :placeholder="tr('留空=匿名', 'Blank = anon')" class="mono" style="width: 185px" /></el-form-item>
        <el-form-item :label="tr('密码', 'Password')"><el-input v-model="config.bindPassword" :disabled="running" show-password class="mono" style="width: 118px" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
        <el-form-item :label="tr('重连间隔', 'Interval (ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('超时(ms)', 'Timeout (ms)')"><el-input-number v-model="config.timeoutMs" :min="500" :max="120000" :step="500" :disabled="running" style="width: 96px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('搜索与浏览', 'Search & Browse')" name="search">
        <div class="section-card" style="margin-bottom: 8px">
          <el-form inline label-width="96px">
            <el-form-item label="Base DN"><el-input v-model="searchForm.baseDN" class="mono" style="width: 220px" /></el-form-item>
            <el-form-item :label="tr('范围', 'Scope')">
              <el-select v-model="searchForm.scope" style="width: 138px">
                <el-option :value="0" label="baseObject (0)" />
                <el-option :value="1" label="singleLevel (1)" />
                <el-option :value="2" label="wholeSubtree (2)" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('过滤器', 'Filter')"><el-input v-model="searchForm.filter" class="mono" style="width: 290px" placeholder="(objectClass=*)" /></el-form-item>
            <el-form-item :label="tr('返回属性', 'Attributes')"><el-input v-model="searchForm.attrsText" class="mono" style="width: 180px" :placeholder="tr('空=全部, *, +, 1.1', 'Blank=all, *, +, 1.1')" /></el-form-item>
            <el-form-item :label="tr('数量上限', 'Size Limit')"><el-input-number v-model="searchForm.sizeLimit" :min="0" style="width: 84px" /></el-form-item>
            <el-form-item :label="tr('仅属性名', 'Types Only')"><el-checkbox v-model="searchForm.typesOnly" /></el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="Search" :loading="searchBusy" @click="doSearch">{{ tr('搜索', 'Search') }}</el-button>
              <el-button @click="doRootDSE">{{ tr('查询 RootDSE', 'Query RootDSE') }}</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div v-if="searchResult" class="muted mono" style="font-size: 12px; margin-bottom: 6px">
          {{ tr('结果：', 'Result: ') }}{{ searchResult.resultText }} · {{ tr(`返回 ${(searchResult.entries || []).length} 条`, `${(searchResult.entries || []).length} entries`) }} · {{ tr(`耗时 ${(searchResult.latencyMs || 0).toFixed(1)} ms`, `${(searchResult.latencyMs || 0).toFixed(1)} ms`) }}
          <span v-if="searchResult.diagnosticMessage"> · {{ searchResult.diagnosticMessage }}</span>
        </div>
        <div class="table-scroll" style="flex: 1">
          <el-table :data="searchResult?.entries || []" border stripe size="small" max-height="320" :empty-text="tr('执行 Search 或查询 RootDSE 后展示结果', 'Run Search or Query RootDSE to view results')">
            <el-table-column label="DN" min-width="220" class-name="mono">
              <template #default="{ row }">{{ row.ObjectName || row.objectName || '<RootDSE>' }}</template>
            </el-table-column>
            <el-table-column :label="tr('属性列表', 'Attributes')" min-width="340" class-name="mono">
              <template #default="{ row }">
                <pre style="margin: 0; white-space: pre-wrap; word-break: break-all; font-family: inherit; line-height: 1.45">{{ formatEntryAttrs(row) }}</pre>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('认证与扩展', 'Auth & Extended')" name="auth">
        <div class="section-card">
          <div class="section-title">Simple Bind（RFC 4513 §5.1）</div>
          <el-form inline label-width="96px">
            <el-form-item :label="tr('匿名绑定', 'Anonymous')"><el-switch v-model="bindForm.anonymous" /></el-form-item>
            <el-form-item label="Bind DN"><el-input v-model="bindForm.dn" :disabled="bindForm.anonymous" class="mono" style="width: 260px" /></el-form-item>
            <el-form-item :label="tr('密码', 'Password')"><el-input v-model="bindForm.password" :disabled="bindForm.anonymous" show-password class="mono" style="width: 160px" /></el-form-item>
            <el-form-item><el-button type="primary" :icon="Lock" @click="doBind">{{ tr('执行 Bind', 'Run Bind') }}</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('扩展操作（StartTLS / WhoAmI / 自定义 OID）', 'Extended Operations (StartTLS / WhoAmI / Custom OID)') }}</div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px">
            <el-button type="success" :icon="Lock" :disabled="status.isTLS" @click="doStartTLS">{{ tr('StartTLS 升级', 'StartTLS Upgrade') }}</el-button>
            <el-button type="primary" @click="doWhoAmI">WhoAmI (1.3.6.1.4.1.4203.1.11.3)</el-button>
          </div>
          <el-form inline label-width="96px">
            <el-form-item label="OID"><el-input v-model="extForm.oid" class="mono" style="width: 240px" /></el-form-item>
            <el-form-item label="Value HEX"><el-input v-model="extForm.valueHex" class="mono" style="width: 200px" :placeholder="tr('可选', 'Optional')" /></el-form-item>
            <el-form-item><el-button :icon="Promotion" @click="doExtended">{{ tr('发送扩展请求', 'Send Extended') }}</el-button></el-form-item>
          </el-form>
        </div>

        <div v-if="lastOp" class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('最近操作结果', 'Last Operation Result') }}</div>
          <div class="mono" style="font-size: 12px; line-height: 1.7">
            <div>MessageID: #{{ lastOp.messageId }} · Result: <strong>{{ lastOp.resultText }}</strong> · {{ (lastOp.latencyMs || 0).toFixed(1) }} ms</div>
            <div v-if="lastOp.matchedDN">MatchedDN: {{ lastOp.matchedDN }}</div>
            <div v-if="lastOp.diagnosticMessage">Diagnostic: {{ lastOp.diagnosticMessage }}</div>
            <div v-if="lastOp.responseName">ResponseName: {{ lastOp.responseName }}</div>
            <div v-if="lastOp.responseText !== undefined && lastOp.responseText !== ''">ResponseText: {{ lastOp.responseText }}</div>
            <div v-if="lastOp.responseHex">ResponseHex: {{ lastOp.responseHex }}</div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('目录操作 (CRUD)', 'Directory Ops (CRUD)')" name="crud">
        <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('Add 新增条目', 'Add Entry') }}</span>
              <div class="toolbar-group">
                <el-button size="small" :icon="Plus" @click="addForm.attrs.push({ type: '', valuesText: '' })">{{ tr('加属性', 'Add Attr') }}</el-button>
                <el-button size="small" type="primary" @click="doAdd">{{ tr('执行 Add', 'Run Add') }}</el-button>
              </div>
            </div>
            <el-input v-model="addForm.dn" class="mono" style="margin-bottom: 6px" :placeholder="tr('条目 DN', 'Entry DN')" />
            <el-table :data="addForm.attrs" border size="small">
              <el-table-column :label="tr('属性', 'Attribute')" width="140"><template #default="{ row }"><el-input v-model="row.type" class="mono" /></template></el-table-column>
              <el-table-column :label="tr('值（; 分隔）', 'Values (; separated)')" min-width="240"><template #default="{ row }"><el-input v-model="row.valuesText" class="mono" /></template></el-table-column>
              <el-table-column width="44" align="center"><template #default="{ $index }"><el-button link type="danger" :icon="Delete" @click="addForm.attrs.splice($index, 1)" /></template></el-table-column>
            </el-table>
          </div>

          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">Modify / Delete / ModifyDN / Compare</div>
            <el-form inline label-width="102px">
              <el-form-item label="Modify DN"><el-input v-model="modForm.dn" class="mono" style="width: 240px" /></el-form-item>
              <el-form-item :label="tr('操作', 'Op')">
                <el-select v-model="modForm.operation" style="width: 105px">
                  <el-option :value="0" label="add(0)" />
                  <el-option :value="1" label="delete(1)" />
                  <el-option :value="2" label="replace(2)" />
                </el-select>
              </el-form-item>
              <el-form-item :label="tr('属性', 'Attr')"><el-input v-model="modForm.type" class="mono" style="width: 110px" /></el-form-item>
              <el-form-item :label="tr('值', 'Value')"><el-input v-model="modForm.valuesText" class="mono" style="width: 145px" /></el-form-item>
              <el-form-item><el-button type="warning" @click="doModify">{{ tr('执行 Modify', 'Run Modify') }}</el-button></el-form-item>
            </el-form>
            <el-form inline label-width="102px">
              <el-form-item label="Delete DN"><el-input v-model="delDN" class="mono" style="width: 300px" /></el-form-item>
              <el-form-item><el-button type="danger" @click="doDelete">{{ tr('执行 Delete', 'Run Delete') }}</el-button></el-form-item>
            </el-form>
            <el-form inline label-width="102px">
              <el-form-item :label="tr('原 DN', 'Old DN')"><el-input v-model="modDNForm.dn" class="mono" style="width: 230px" /></el-form-item>
              <el-form-item :label="tr('新 RDN', 'New RDN')"><el-input v-model="modDNForm.newRDN" class="mono" style="width: 130px" /></el-form-item>
              <el-form-item :label="tr('新上级', 'New Superior')"><el-input v-model="modDNForm.newSuperior" class="mono" :placeholder="tr('可选', 'Optional')" style="width: 150px" /></el-form-item>
              <el-form-item :label="tr('删旧 RDN', 'Del Old RDN')"><el-checkbox v-model="modDNForm.deleteOldRDN" /></el-form-item>
              <el-form-item><el-button @click="doModifyDN">{{ tr('执行 ModifyDN', 'Run ModifyDN') }}</el-button></el-form-item>
            </el-form>
            <el-form inline label-width="102px">
              <el-form-item label="Compare"><el-input v-model="cmpForm.dn" class="mono" style="width: 240px" /></el-form-item>
              <el-form-item :label="tr('属性', 'Attr')"><el-input v-model="cmpForm.attr" class="mono" style="width: 110px" /></el-form-item>
              <el-form-item :label="tr('预期值', 'Expected')"><el-input v-model="cmpForm.value" class="mono" style="width: 145px" /></el-form-item>
              <el-form-item><el-button @click="doCompare">{{ tr('执行 Compare', 'Run Compare') }}</el-button></el-form-item>
            </el-form>
            <div v-if="lastOp" class="muted mono" style="font-size: 12px; padding-top: 6px; border-top: 1px dashed var(--border)">
              {{ tr('最近结果：', 'Last result: ') }}{{ lastOp.resultText }} {{ lastOp.diagnosticMessage }}
            </div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('原始报文 (HEX)', 'Raw Packet (HEX)')" name="raw">
        <div class="section-card">
          <div class="section-title">{{ tr('发送原始 BER 编码 LDAPMessage', 'Send Raw BER-encoded LDAPMessage') }}</div>
          <div style="display: flex; gap: 8px; margin-bottom: 8px">
            <el-input v-model="rawHex" class="mono" :placeholder="tr('例如 30 05 02 01 01 42 00 (UnbindRequest)', 'e.g. 30 05 02 01 01 42 00 (UnbindRequest)')" />
            <el-button type="primary" :icon="Promotion" @click="sendRaw">{{ tr('发送', 'Send') }}</el-button>
          </div>
          <div class="muted mono" style="font-size: 11px">
            <template v-if="tr('zh', 'en') === 'zh'">示例：<code>30 05 02 01 01 42 00</code> = MessageID 1 UnbindRequest；<code>30 06 02 01 02 50 01 01</code> = AbandonRequest #1</template>
            <template v-else>Example: <code>30 05 02 01 01 42 00</code> = MessageID 1 UnbindRequest; <code>30 06 02 01 02 50 01 01</code> = AbandonRequest #1</template>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
