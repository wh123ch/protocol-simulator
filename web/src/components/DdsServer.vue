<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('topics')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const guidPrefix = ref('')
const portMap = reactive({ metaMulticast: 7400, userMulticast: 7401, metaUnicast: 7410, userUnicast: 7411 })
const conns = ref([])
const peers = ref([])
const endpoints = ref([])
const samples = ref([])

const stats = reactive({
  startedAt: '',
  uptimeSec: 0,
  activeConns: 0,
  totalRx: 0,
  totalTx: 0,
  rxBytes: 0,
  txBytes: 0,
  totalErrors: 0,
  droppedFrames: 0,
  rejectedConns: 0,
  faultHits: 0,
  lastSummary: '',
  badMagic: 0,
  qosErrors: 0,
  retransCount: 0,
})

function defaultGovernance() {
  return {
    maxConnections: 16,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    ipWhitelistText: '127.0.0.1\n::1',
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

const config = reactive({
  host: '0.0.0.0',
  port: 7400,
  transport: 'udp',
  domainId: 0,
  participantId: 0,
  multicastGroup: '239.255.0.1',
  enableMulticast: true,
  leaseSec: 20,
  spdpIntervalMs: 3000,
  hbIntervalMs: 2000,
  topics: [],
  governance: defaultGovernance(),
})

const pubForm = reactive({ topic: 'sensors/temperature', payload: '{"unit":"C","val":25.6}', dispose: false })

const extraStats = computed(() => [
  { label: tr('魔数/帧错', 'Bad Magic/Frame'), value: stats.badMagic ?? 0, tone: 'err' },
  { label: tr('QoS 不兼容', 'QoS Incompatible'), value: stats.qosErrors ?? 0, tone: 'warn' },
  { label: tr('ACKNACK 重传', 'ACKNACK Retrans'), value: stats.retransCount ?? 0, tone: 'ok' },
])

const opOptions = computed(() => [
  { value: 'DATA', label: tr('DATA (用户/发现数据)', 'DATA (User / Discovery)') },
  { value: 'HEARTBEAT', label: tr('HEARTBEAT (序号心跳)', 'HEARTBEAT (SN Heartbeat)') },
  { value: 'ACKNACK', label: tr('ACKNACK (确认/重传)', 'ACKNACK (Ack / Retrans)') },
  { value: 'GAP', label: tr('GAP (跳过序号)', 'GAP (Skip Sequence)') },
])

const errorCodeOptions = computed(() => [{ value: 'GAP', label: tr('GAP (回应序号跳过)', 'GAP (Reply Seq Skip)') }])

const simTargets = computed(() =>
  (config.topics || []).map((t) => ({ value: t.name, label: `${t.name} (${t.typeName})` })),
)

function syncGovFromServer(gov) {
  const g = gov || {}
  const wl = Array.isArray(g.ipWhitelist) ? g.ipWhitelist : ['127.0.0.1', '::1']
  Object.assign(config.governance, {
    maxConnections: Number(g.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: [...wl],
    ipWhitelistText: wl.join('\n'),
    responseDelayMs: Number(g.responseDelayMs) || 0,
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(g.simRules) ? g.simRules.map((r) => ({ ...r })) : [],
  })
}

function buildGovernancePayload() {
  const g = config.governance
  const wl = String(g.ipWhitelistText ?? '').split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)
  return {
    maxConnections: Number(g.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled),
    ipWhitelist: wl,
    responseDelayMs: Math.max(0, Number(g.responseDelayMs) || 0),
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(g.simRules) ? g.simRules.map((r) => ({ ...r })) : [],
  }
}

function buildConfigPayload() {
  return { ...config, transport: 'udp', port: Number(config.port) || 7400, governance: buildGovernancePayload() }
}
defineExpose({ buildConfigPayload })

function applyStatsPayload(p) {
  if (p?.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p?.conns)) conns.value = p.conns
  if (Array.isArray(p?.peers)) peers.value = p.peers
  if (Array.isArray(p?.endpoints)) endpoints.value = p.endpoints
  if (Array.isArray(p?.samples)) samples.value = p.samples
  if (p?.listenAddr) listenAddr.value = p.listenAddr
  if (p?.guidPrefix) guidPrefix.value = p.guidPrefix
  if (p?.portMap) Object.assign(portMap, p.portMap)
}

async function loadSnapshot(includeConfig = false) {
  try {
    const s = await invoke('get_snapshot')
    if (includeConfig && s?.config) {
      const { governance, ...rest } = s.config
      Object.assign(config, rest)
      syncGovFromServer(governance)
    }
    configPath.value = s?.configPath || ''
    defaultConfigPath.value = s?.defaultConfigPath || ''
    applyStatsPayload(s)
  } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}

async function saveCfg() {
  try {
    const r = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (r?.configPath) configPath.value = r.configPath
    applyStatsPayload(r)
    ElMessage.success(tr('配置已保存并实时生效', 'Configuration saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovernancePayload())
    if (s?.config?.governance) syncGovFromServer(s.config.governance)
    applyStatsPayload(s)
    ElMessage.success(tr('治理与仿真配置已保存并实时生效', 'Governance & simulation config saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyStatsPayload(await invoke('reset_stats')); ElMessage.success(tr('统计已清零', 'Statistics cleared')) } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { await invoke('load_config_file', { path: configPath.value.trim() }); await loadSnapshot(true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() {
  try { const c = await pickOpenFile(tr('选择 DDS 配置文件', 'Select DDS Configuration File'), '*.json'); if (c) { await invoke('load_config_file', { path: c }); await loadSnapshot(true) } } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveAsCfg() {
  try { const c = await pickSaveFile('dds-server.json', '*.json'); if (c) { await invoke('save_config_file', { path: c, config: buildConfigPayload() }); configPath.value = c; ElMessage.success(tr('已另存为配置文件', 'Saved configuration file as')) } } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetCfg() { try { await invoke('reset_config_path'); await loadSnapshot(true); ElMessage.success(tr('已恢复默认配置', 'Restored default configuration')) } catch (e) { ElMessage.error(formatError(e)) } }
async function publishSample() {
  try { applyStatsPayload(await invoke('publish_sample', { ...pubForm })); ElMessage.success(tr(`已发布 ${pubForm.topic}`, `Published ${pubForm.topic}`)) } catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('dds:data', (p) => applyStatsPayload(p)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('主题与发布', 'Topics & Publish')" name="topics">
      <div class="stat-grid" style="margin-bottom: 10px">
        <div class="stat-card"><div class="stat-label">{{ tr('发现参与者', 'Discovered Peers') }}</div><div class="stat-val ok">{{ peers.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('发现端点', 'Discovered Endpoints') }}</div><div class="stat-val">{{ endpoints.length }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('接收报文', 'RX Packets') }}</div><div class="stat-val">{{ stats.totalRx }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('发送报文', 'TX Packets') }}</div><div class="stat-val ok">{{ stats.totalTx }}</div></div>
      </div>

      <div class="section-card">
        <div class="section-title"><span>{{ tr('发布主题与 QoS 策略（GuidPrefix: ', 'Published Topics & QoS (GuidPrefix: ') }}<span class="mono">{{ guidPrefix }}</span>{{ tr('）', ')') }}</span></div>
        <el-table :data="config.topics" border stripe size="small" max-height="185">
          <el-table-column prop="name" :label="tr('Topic 名称', 'Topic Name')" min-width="165" class-name="mono" />
          <el-table-column prop="typeName" :label="tr('类型', 'Type')" width="135" class-name="mono" />
          <el-table-column label="Reliability" width="118"><template #default="{ row }">{{ row.qos?.reliability }}</template></el-table-column>
          <el-table-column label="Durability" width="132"><template #default="{ row }">{{ row.qos?.durability }}</template></el-table-column>
          <el-table-column label="History" width="125"><template #default="{ row }">{{ row.qos?.historyKind }}({{ row.qos?.historyDepth }})</template></el-table-column>
          <el-table-column :label="tr('示例载荷', 'Sample Payload')" min-width="180">
            <template #default="{ row }"><span class="mono" style="white-space: normal; word-break: break-all">{{ row.sampleValue }}</span></template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card">
        <div class="section-title"><span>{{ tr('手动发布样本（RTPS INFO_TS + DATA + HEARTBEAT）', 'Publish Sample (RTPS INFO_TS + DATA + HEARTBEAT)') }}</span></div>
        <el-form inline label-width="80px">
          <el-form-item :label="tr('主题', 'Topic')">
            <el-select v-model="pubForm.topic" style="width: 190px">
              <el-option v-for="t in config.topics" :key="t.name" :value="t.name" :label="t.name" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('载荷', 'Payload')">
            <el-input v-model="pubForm.payload" class="mono" style="width: 280px" />
          </el-form-item>
          <el-form-item><el-checkbox v-model="pubForm.dispose">Dispose (PID_STATUS_INFO)</el-checkbox></el-form-item>
          <el-form-item><el-button type="primary" :icon="Promotion" :disabled="!running" @click="publishSample">{{ tr('发布样本', 'Publish') }}</el-button></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('发现与样本记录', 'Discovery & Samples')" name="discovery">
      <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 10px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('SPDP 发现参与者', 'SPDP Peers') }} ({{ peers.length }})</span></div>
          <el-table :data="peers" border stripe size="small" max-height="170" :empty-text="tr('暂无远程参与者', 'No remote participants')">
            <el-table-column prop="guidPrefix" label="GuidPrefix" min-width="150" class-name="mono" />
            <el-table-column prop="addr" :label="tr('地址', 'Addr')" width="135" class-name="mono" />
            <el-table-column prop="version" label="RTPS" width="60" align="center" />
            <el-table-column prop="lastSeen" :label="tr('最近', 'Last Seen')" width="84" class-name="mono" />
          </el-table>
        </div>
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('SEDP 发现端点', 'SEDP Endpoints') }} ({{ endpoints.length }})</span></div>
          <el-table :data="endpoints" border stripe size="small" max-height="170" :empty-text="tr('暂无远程端点', 'No remote endpoints')">
            <el-table-column prop="kind" :label="tr('角色', 'Role')" width="74" />
            <el-table-column prop="topic" :label="tr('主题', 'Topic')" min-width="135" class-name="mono" />
            <el-table-column prop="compat" :label="tr('QoS 兼容', 'QoS Compat')" min-width="150">
              <template #default="{ row }"><span :style="{ color: row.compat.includes('INCOMPATIBLE') ? 'var(--el-color-danger)' : 'inherit' }">{{ row.compat }}</span></template>
            </el-table-column>
          </el-table>
        </div>
      </div>
      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>{{ tr('最近收发样本 (TX / RX)', 'Recent Samples (TX / RX)') }}</span></div>
        <el-table :data="samples" border stripe size="small" max-height="200" :empty-text="tr('暂无样本', 'No samples')">
          <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
          <el-table-column prop="dir" :label="tr('方向', 'Dir')" width="62" align="center" />
          <el-table-column prop="topic" :label="tr('主题', 'Topic')" width="160" class-name="mono" />
          <el-table-column prop="sn" label="SN" width="56" align="right" class-name="mono" />
          <el-table-column prop="status" :label="tr('状态', 'Status')" width="98" />
          <el-table-column prop="payload" :label="tr('CDR_LE 载荷', 'CDR_LE Payload')" min-width="200">
            <template #default="{ row }"><span class="mono" style="white-space: pre-wrap; word-break: break-all">{{ row.payload }}</span></template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :identity-label="tr('参与者前缀', 'GuidPrefix')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('对端 IP:端口或空=全部', 'Peer IP:port or empty=all')"
        :sim-targets="simTargets"
        :show-auto-push="true"
        :sim-note="tr('按周期生成仿真 JSON 样本并可勾选主动上送，向已发现的所有参与者广播 RTPS DATA (+ HEARTBEAT)。', 'Periodically generates simulated JSON samples; when auto-push is checked, broadcasts RTPS DATA (+ HEARTBEAT) to all discovered peers.')"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (dds-server.json)', 'Defaults to protocolSim/dds-server.json next to executable') }}</span></div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">{{ tr('保存', 'Save') }}</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">{{ tr('重新加载', 'Reload') }}</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">{{ tr('打开', 'Open') }}</el-button>
          <el-button :icon="Download" @click="saveAsCfg">{{ tr('另存为', 'Save As') }}</el-button>
          <el-button @click="resetCfg">{{ tr('恢复默认', 'Reset Default') }}</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">{{ tr(`监听与 RTPS 参数（OMG §9.6.2 标准端口映射：元多播 ${portMap.metaMulticast} / 用户多播 ${portMap.userMulticast} / 元单播 ${portMap.metaUnicast} / 用户单播 ${portMap.userUnicast}）`, `Listener & RTPS Params (OMG §9.6.2 Ports: Meta MC ${portMap.metaMulticast} / User MC ${portMap.userMulticast} / Meta UC ${portMap.metaUnicast} / User UC ${portMap.userUnicast})`) }}</div>
        <el-form inline label-width="136px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 140px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 112px" /></el-form-item>
          <el-form-item label="Domain ID"><el-input-number v-model="config.domainId" :min="0" :max="232" style="width: 95px" /></el-form-item>
          <el-form-item label="Participant ID"><el-input-number v-model="config.participantId" :min="0" :max="119" style="width: 95px" /></el-form-item>
          <el-form-item :label="tr('组播地址', 'Multicast Group')"><el-input v-model="config.multicastGroup" class="mono" style="width: 130px" /></el-form-item>
          <el-form-item :label="tr('启用组播', 'Enable Multicast')"><el-switch v-model="config.enableMulticast" /></el-form-item>
          <el-form-item :label="tr('租约(s)', 'Lease (s)')"><el-input-number v-model="config.leaseSec" :min="3" :max="300" style="width: 92px" /></el-form-item>
          <el-form-item :label="tr('心跳周期(ms)', 'Heartbeat (ms)')"><el-input-number v-model="config.hbIntervalMs" :min="500" :step="500" style="width: 110px" /></el-form-item>
        </el-form>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
