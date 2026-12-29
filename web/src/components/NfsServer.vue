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
const mounts = ref([])
const importSubdir = ref('')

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
  nfsCalls: 0,
  mountCalls: 0,
  pmapCalls: 0,
  errReplies: 0,
  badPackets: 0,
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
  port: 2049,
  transport: 'tcp',
  portmapPort: 0,
  rootDir: '',
  exportPath: '/export',
  readOnly: false,
  allowAuthNone: true,
  allowAuthSys: true,
  maxReadWriteSize: 65536,
  governance: defaultGovernance(),
})

const govTransport = computed(() => (config.transport === 'udp' ? 'udp' : 'tcp'))

const opOptions = [
  { value: 'NFS3_GETATTR', label: 'NFS3_GETATTR (获取属性)' },
  { value: 'NFS3_SETATTR', label: 'NFS3_SETATTR (修改属性)' },
  { value: 'NFS3_LOOKUP', label: 'NFS3_LOOKUP (查找)' },
  { value: 'NFS3_ACCESS', label: 'NFS3_ACCESS (权限校验)' },
  { value: 'NFS3_READ', label: 'NFS3_READ (读文件)' },
  { value: 'NFS3_WRITE', label: 'NFS3_WRITE (写文件)' },
  { value: 'NFS3_CREATE', label: 'NFS3_CREATE (创建文件)' },
  { value: 'NFS3_MKDIR', label: 'NFS3_MKDIR (创建目录)' },
  { value: 'NFS3_REMOVE', label: 'NFS3_REMOVE (删除文件)' },
  { value: 'NFS3_RMDIR', label: 'NFS3_RMDIR (删除目录)' },
  { value: 'NFS3_RENAME', label: 'NFS3_RENAME (重命名)' },
  { value: 'NFS3_READDIR', label: 'NFS3_READDIR (读目录)' },
  { value: 'NFS3_READDIRPLUS', label: 'NFS3_READDIRPLUS (扩展读目录)' },
  { value: 'NFS3_FSSTAT', label: 'NFS3_FSSTAT (动态容量)' },
  { value: 'NFS3_FSINFO', label: 'NFS3_FSINFO (静态参数)' },
  { value: 'NFS3_PATHCONF', label: 'NFS3_PATHCONF (POSIX参数)' },
  { value: 'NFS3_COMMIT', label: 'NFS3_COMMIT (提交落盘)' },
  { value: 'MOUNT3_MNT', label: 'MOUNT3_MNT (挂载)' },
  { value: 'MOUNT3_EXPORT', label: 'MOUNT3_EXPORT (导出列表)' },
  { value: 'PMAP2_GETPORT', label: 'PMAP2_GETPORT (端口查询)' },
]

const errorCodeOptions = [
  { value: '1', label: '1 NFS3ERR_PERM (非属主)' },
  { value: '2', label: '2 NFS3ERR_NOENT (不存在)' },
  { value: '5', label: '5 NFS3ERR_IO (I/O错误)' },
  { value: '13', label: '13 NFS3ERR_ACCES (权限拒绝)' },
  { value: '17', label: '17 NFS3ERR_EXIST (已存在)' },
  { value: '20', label: '20 NFS3ERR_NOTDIR (非目录)' },
  { value: '21', label: '21 NFS3ERR_ISDIR (是目录)' },
  { value: '22', label: '22 NFS3ERR_INVAL (参数非法)' },
  { value: '28', label: '28 NFS3ERR_NOSPC (空间不足)' },
  { value: '30', label: '30 NFS3ERR_ROFS (只读文件系统)' },
  { value: '66', label: '66 NFS3ERR_NOTEMPTY (目录非空)' },
  { value: '70', label: '70 NFS3ERR_STALE (句柄失效)' },
  { value: '10001', label: '10001 NFS3ERR_BADHANDLE (非法句柄)' },
  { value: '10002', label: '10002 NFS3ERR_NOT_SYNC (同步校验失败)' },
  { value: '10003', label: '10003 NFS3ERR_BAD_COOKIE (Cookie失效)' },
  { value: '10004', label: '10004 NFS3ERR_NOTSUPP (不支持)' },
  { value: '10006', label: '10006 NFS3ERR_SERVERFAULT (服务故障)' },
]

const extraStats = computed(() => [
  { label: 'NFSv3 调用', value: stats.nfsCalls ?? 0, tone: 'ok' },
  { label: 'Mount 调用', value: stats.mountCalls ?? 0, tone: 'ok' },
  { label: 'Portmap 调用', value: stats.pmapCalls ?? 0 },
  { label: '错误应答', value: stats.errReplies ?? 0, tone: (stats.errReplies ?? 0) > 0 ? 'warn' : '' },
  { label: '坏包/异常', value: stats.badPackets ?? 0, tone: (stats.badPackets ?? 0) > 0 ? 'err' : '' },
])

function syncGov(g) {
  const d = defaultGovernance()
  const src = g || {}
  const list = Array.isArray(src.ipWhitelist) ? [...src.ipWhitelist] : [...d.ipWhitelist]
  Object.assign(config.governance, {
    maxConnections: Number(src.maxConnections) || d.maxConnections,
    ipWhitelistEnabled: Boolean(src.ipWhitelistEnabled),
    ipWhitelist: list,
    ipWhitelistText: list.join('\n'),
    responseDelayMs: Number(src.responseDelayMs) || 0,
    disabledOps: Array.isArray(src.disabledOps) ? [...src.disabledOps] : [],
    faultRules: Array.isArray(src.faultRules) ? src.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  })
}

function buildGovPayload() {
  const wl = String(config.governance.ipWhitelistText || '')
    .split(/[\r\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  return {
    maxConnections: Number(config.governance.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(config.governance.ipWhitelistEnabled),
    ipWhitelist: wl,
    responseDelayMs: Number(config.governance.responseDelayMs) || 0,
    disabledOps: Array.isArray(config.governance.disabledOps) ? [...config.governance.disabledOps] : [],
    faultRules: Array.isArray(config.governance.faultRules) ? config.governance.faultRules.map((r) => ({ ...r })) : [],
    simRules: [],
  }
}

function buildConfigPayload() {
  return {
    host: config.host,
    port: Number(config.port) || 2049,
    transport: config.transport || 'tcp',
    portmapPort: Number(config.portmapPort) || 0,
    rootDir: config.rootDir,
    exportPath: config.exportPath || '/export',
    readOnly: Boolean(config.readOnly),
    allowAuthNone: Boolean(config.allowAuthNone),
    allowAuthSys: Boolean(config.allowAuthSys),
    maxReadWriteSize: Number(config.maxReadWriteSize) || 65536,
    governance: buildGovPayload(),
  }
}
defineExpose({ buildConfigPayload })

function applyData(p, includeConfig = false) {
  if (!p) return
  if (p.stats) Object.assign(stats, p.stats)
  if (Array.isArray(p.conns)) conns.value = p.conns
  if (Array.isArray(p.files)) files.value = p.files
  if (Array.isArray(p.mounts)) mounts.value = p.mounts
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
    const s = await invoke('save_governance', buildGovPayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success('连接控制与异常注入规则已保存并实时生效')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success('统计已清零') } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) {
  try { applyData(await invoke('disconnect_conn', { id }), false); ElMessage.success('已断开连接') }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile('选择 NFS 配置文件', '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('nfs-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success('已另存为') } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success('已恢复默认') } catch (e) { ElMessage.error(formatError(e)) } }

async function importFile() {
  try {
    const p = await pickOpenFile('选择要导入到导出目录的文件', '*')
    if (!p) return
    applyData(await invoke('import_file', { path: p, subdir: importSubdir.value.trim() }), false)
    ElMessage.success('文件已导入')
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteFile(relPath) {
  try {
    applyData(await invoke('delete_file', { path: relPath }), false)
    ElMessage.success(`已删除 ${relPath}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

watch(() => props.running, () => { loadSnapshot(false) })
const unsubs = []
let pollTimer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('nfs:data', (p) => applyData(p, false)))
  pollTimer = setInterval(() => {
    if (props.running) loadSnapshot(false)
  }, 2000)
})
onBeforeUnmount(() => {
  if (pollTimer) clearInterval(pollTimer)
  unsubs.forEach((u) => u?.())
})
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane label="导出目录与挂载" name="files">
      <div class="section-card">
        <div class="section-title">
          <span>
            导出路径 <code class="mono">{{ config.exportPath }}</code>
            （{{ config.rootDir || 'protocolSim/nfs-files/' }}）
            <el-tag :type="config.readOnly ? 'warning' : 'success'" size="small" style="margin-left: 6px">
              {{ config.readOnly ? '只读 (ROFS)' : '可读写 (RW)' }}
            </el-tag>
          </span>
          <div class="toolbar-group">
            <el-input v-model="importSubdir" placeholder="子目录(可选)" size="small" class="mono" style="width: 130px" />
            <el-button size="small" type="primary" :icon="Upload" @click="importFile">导入文件</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">刷新</el-button>
          </div>
        </div>
        <el-table :data="files" border stripe size="small" max-height="210" empty-text="导出目录为空">
          <el-table-column prop="path" label="相对路径" min-width="190" class-name="mono" />
          <el-table-column label="类型" width="76" align="center">
            <template #default="{ row }">
              <el-tag :type="row.isDir ? 'info' : 'primary'" size="small">{{ row.isDir ? '目录' : '文件' }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="size" label="大小(B)" width="96" align="right" class-name="mono" />
          <el-table-column prop="fhandleHex" label="fhandle3 (16B HEX)" min-width="230" class-name="mono" />
          <el-table-column prop="modifiedAt" label="修改时间" width="155" class-name="mono" />
          <el-table-column label="操作" width="72" align="center">
            <template #default="{ row }">
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteFile(row.path)">删</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>当前 Mount v3 挂载表（{{ mounts.length }}）</span></div>
        <el-table :data="mounts" border stripe size="small" max-height="170" empty-text="暂无客户端挂载记录">
          <el-table-column prop="hostname" label="客户端主机名" min-width="160" class-name="mono" />
          <el-table-column prop="dirPath" label="挂载导出路径" min-width="150" class-name="mono" />
          <el-table-column prop="peer" label="对端地址" min-width="150" class-name="mono" />
          <el-table-column prop="mountedAt" label="挂载时间" width="110" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="dual"
        :transport="govTransport"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        identity-label="认证凭证 / 客户端"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="仿真 / 异常注入" name="fault">
      <ServerFaultSimPane
        mode="dual"
        :transport="govTransport"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        target-placeholder="文件名/相对路径或空=全部"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane label="服务配置" name="config">
      <div class="section-card">
        <div class="section-title"><span>配置文件</span><span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (nfs-server.json)</span></div>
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
        <div class="section-title">监听、认证与导出参数（NFSv3 / Mount v3 / ONC RPC v2 / Portmap v2）</div>
        <el-form inline label-width="115px">
          <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item label="传输层协议">
            <el-select v-model="config.transport" :disabled="running" style="width: 120px">
              <el-option value="tcp" label="TCP" />
              <el-option value="udp" label="UDP" />
              <el-option value="both" label="TCP + UDP" />
            </el-select>
          </el-form-item>
          <el-form-item label="主监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 110px" /></el-form-item>
          <el-form-item label="Portmap 端口">
            <el-input-number v-model="config.portmapPort" :min="0" :max="65535" :disabled="running" style="width: 110px" />
            <span class="muted" style="font-size: 11px; margin-left: 6px">0=仅在主端口复用（真实 OS 客户端可设 111）</span>
          </el-form-item>
          <el-form-item label="导出路径"><el-input v-model="config.exportPath" class="mono" style="width: 170px" /></el-form-item>
          <el-form-item label="导出根目录"><el-input v-model="config.rootDir" class="mono" style="width: 300px" /></el-form-item>
          <el-form-item label="最大读写块(B)"><el-input-number v-model="config.maxReadWriteSize" :min="1024" :max="1048576" :step="4096" style="width: 130px" /></el-form-item>
          <el-form-item label="只读导出"><el-switch v-model="config.readOnly" active-text="ROFS" /></el-form-item>
          <el-form-item label="允许 AUTH_NONE"><el-switch v-model="config.allowAuthNone" /></el-form-item>
          <el-form-item label="允许 AUTH_SYS"><el-switch v-model="config.allowAuthSys" /></el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          默认在主端口（2049）同时分发 NFSv3（100003）、Mount v3（100005）与 Portmap v2（100000）；严格使用 16B 不透明文件句柄与安全路径校验，拒绝路径穿越。NFSv4/v4.2 有状态 COMPOUND 为已知后续扩展边界。
        </div>
        <el-button type="primary" @click="saveCfg">保存并应用</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
