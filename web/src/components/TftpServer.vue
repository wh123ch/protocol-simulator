<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Upload, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({ running: Boolean })
const tab = ref('files')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')
const conns = ref([])
const files = ref([])
const transfers = ref([])

const stats = reactive({
  startedAt: '',
  uptimeSec: 0,
  totalRx: 0,
  totalTx: 0,
  rxBytes: 0,
  txBytes: 0,
  totalErrors: 0,
  droppedFrames: 0,
  faultHits: 0,
  lastSummary: '',
  rrqCount: 0,
  wrqCount: 0,
  errorPackets: 0,
  badPackets: 0,
  strayTidCount: 0,
})

function defaultGovernance() {
  return {
    maxConnections: 16,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  }
}

const config = reactive({
  host: '0.0.0.0',
  port: 69,
  transport: 'udp',
  rootDir: '',
  allowWrite: true,
  allowOverwrite: true,
  allowOptions: true,
  maxBlkSize: 65464,
  maxWindowSize: 64,
  defaultTimeout: 2,
  maxRetries: 5,
  maxFileSize: 67108864,
  governance: defaultGovernance(),
})

const opOptions = [
  { value: 'RRQ', label: 'RRQ (读请求/下载)' },
  { value: 'WRQ', label: 'WRQ (写请求/上传)' },
]
const errorCodeOptions = [
  { value: '1', label: '1 文件不存在 (File not found)' },
  { value: '2', label: '2 访问越权 (Access violation)' },
  { value: '3', label: '3 磁盘已满 (Disk full)' },
  { value: '4', label: '4 非法操作 (Illegal TFTP op)' },
  { value: '6', label: '6 文件已存在 (File exists)' },
  { value: '8', label: '8 选项协商失败 (Option neg failed)' },
]

const extraStats = computed(() => [
  { label: 'RRQ 下载', value: stats.rrqCount ?? 0, tone: 'ok' },
  { label: 'WRQ 上传', value: stats.wrqCount ?? 0, tone: 'ok' },
  { label: 'ERROR 包', value: stats.errorPackets ?? 0, tone: (stats.errorPackets ?? 0) > 0 ? 'warn' : '' },
  { label: '异常短包/坏包', value: stats.badPackets ?? 0, tone: (stats.badPackets ?? 0) > 0 ? 'err' : '' },
  { label: '未知 TID', value: stats.strayTidCount ?? 0 },
])

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist],
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildConfigPayload() {
  return {
    ...config,
    transport: 'udp',
    port: Number(config.port) || 69,
    maxBlkSize: Number(config.maxBlkSize) || 65464,
    maxWindowSize: Number(config.maxWindowSize) || 64,
    defaultTimeout: Number(config.defaultTimeout) || 2,
    maxRetries: Number(config.maxRetries) || 5,
    maxFileSize: Number(config.maxFileSize) || 67108864,
    governance: {
      ...config.governance,
      responseDelayMs: Number(config.governance.responseDelayMs) || 0,
      simRules: [],
    },
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.files)) files.value = p.files
  if (Array.isArray(p.transfers)) transfers.value = p.transfers
  if (p.listenAddr) listenAddr.value = p.listenAddr
  if (p.configPath !== undefined) configPath.value = p.configPath
  if (p.defaultConfigPath !== undefined) defaultConfigPath.value = p.defaultConfigPath
  if (includeConfig && p.config) {
    const { governance, ...rest } = p.config
    Object.assign(config, rest)
    syncGov(governance)
  }
}

async function loadSnapshot(includeConfig = false) {
  try { applyData(await invoke('get_snapshot'), includeConfig) } catch (e) { if (includeConfig) ElMessage.error(formatError(e)) }
}
async function saveCfg() {
  try {
    applyData(await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() }), false)
    ElMessage.success('配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', { ...config.governance, simRules: [] })
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success('异常注入配置已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success('统计已清零') } catch (e) { ElMessage.error(formatError(e)) } }
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile('选择 TFTP 配置文件', '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('tftp-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success('已另存为') } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success('已恢复默认') } catch (e) { ElMessage.error(formatError(e)) } }

async function importFile() {
  try {
    const p = await pickOpenFile('选择要导入到 TFTP 根目录的文件', '*')
    if (!p) return
    applyData(await invoke('import_file', { path: p }), false)
    ElMessage.success('文件已导入')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteFile(name) {
  try {
    applyData(await invoke('delete_file', { name }), false)
    ElMessage.success(`已删除 ${name}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

function statusTag(st) {
  return { '完成': 'success', '进行中': 'warning', '失败': 'danger' }[st] || 'info'
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('tftp:data', (p) => applyData(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="文件目录与传输" name="files">
      <div class="section-card">
        <div class="section-title">
          <span>TFTP 根目录文件（{{ config.rootDir || 'protocolSim/tftp-files/' }}）</span>
          <div class="toolbar-group">
            <el-button size="small" type="primary" :icon="Upload" @click="importFile">导入文件</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
          </div>
        </div>
        <el-table :data="files" border stripe size="small" max-height="195" empty-text="目录为空">
          <el-table-column prop="name" label="文件名" min-width="220" class-name="mono" />
          <el-table-column prop="size" label="大小(B)" width="110" align="right" class-name="mono" />
          <el-table-column prop="modifiedAt" label="修改时间" width="165" class-name="mono" />
          <el-table-column label="操作" width="76" align="center">
            <template #default="{ row }">
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteFile(row.name)">删</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>最近 / 活跃传输会话（{{ transfers.length }}）</span></div>
        <el-table :data="transfers" border stripe size="small" max-height="190" empty-text="暂无传输记录">
          <el-table-column prop="direction" label="方向" width="102" align="center" />
          <el-table-column prop="peer" label="对端 TID" width="150" class-name="mono" />
          <el-table-column prop="filename" label="文件名" min-width="140" class-name="mono" />
          <el-table-column prop="mode" label="模式" width="84" align="center" class-name="mono" />
          <el-table-column label="协商 (blk/win/s)" width="128" align="center" class-name="mono">
            <template #default="{ row }">{{ row.blkSize }}/{{ row.windowSize }}/{{ row.timeoutSec }}</template>
          </el-table-column>
          <el-table-column label="字节" width="120" align="right" class-name="mono">
            <template #default="{ row }">{{ row.totalSize ? `${row.bytes}/${row.totalSize}` : row.bytes }}</template>
          </el-table-column>
          <el-table-column prop="status" label="状态" width="78" align="center">
            <template #default="{ row }"><el-tag :type="statusTag(row.status)" size="small">{{ row.status }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="error" label="错误信息" min-width="140" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="udp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        identity-label="对端 / TID"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="udp"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        target-placeholder="文件名或空=全部"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (tftp-server.json)</span></div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap">
          <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 260px" />
          <el-button type="primary" :icon="DocumentChecked" @click="saveCfg">保存</el-button>
          <el-button :icon="Refresh" @click="reloadCfg">重新加载</el-button>
          <el-button :icon="FolderOpened" @click="browseCfg">打开</el-button>
          <el-button :icon="Download" @click="saveAsCfg">另存为</el-button>
          <el-button @click="resetCfg">恢复默认</el-button>
        </div>
        <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px; margin-top: 4px">默认路径：{{ defaultConfigPath }}</div>
      </div>

      <div class="section-card">
        <div class="section-title">监听与选项协商参数（RFC 1350 / 2347 / 2348 / 2349 / 7440）</div>
        <el-form inline label-width="110px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 96px"><el-option value="udp" label="UDP" /></el-select>
          </el-form-item>
          <el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 105px" /></el-form-item>
          <el-form-item label="根目录"><el-input v-model="config.rootDir" class="mono" style="width: 280px" /></el-form-item>
          <el-form-item label="允许写入 (WRQ)"><el-switch v-model="config.allowWrite" /></el-form-item>
          <el-form-item label="允许覆盖文件"><el-switch v-model="config.allowOverwrite" /></el-form-item>
          <el-form-item label="启用选项扩展"><el-switch v-model="config.allowOptions" active-text="RFC 2347" /></el-form-item>
          <el-form-item label="最大 blksize"><el-input-number v-model="config.maxBlkSize" :min="8" :max="65464" style="width: 115px" /></el-form-item>
          <el-form-item label="最大 windowsize"><el-input-number v-model="config.maxWindowSize" :min="1" :max="65535" style="width: 115px" /></el-form-item>
          <el-form-item label="默认超时(s)"><el-input-number v-model="config.defaultTimeout" :min="1" :max="255" style="width: 96px" /></el-form-item>
          <el-form-item label="最大重传次数"><el-input-number v-model="config.maxRetries" :min="1" :max="20" style="width: 96px" /></el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          遵循 RFC 1350：主端口 `69` 仅收 `RRQ/WRQ`，每条传输在服务端和客户端各自使用随机临时 UDP 端口（TID）；未知来源 TID 回复 `ERROR 5` 且不中断当前传输；默认防「魔法师学徒综合征」（`windowsize=1` 时忽略重复 ACK）。
        </div>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
