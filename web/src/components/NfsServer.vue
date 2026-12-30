<script setup>
import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, DocumentChecked, FolderOpened, Download, Upload, Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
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

const opOptions = computed(() => [
  { value: 'NFS3_GETATTR', label: tr('NFS3_GETATTR (获取属性)', 'NFS3_GETATTR (Get Attr)') },
  { value: 'NFS3_SETATTR', label: tr('NFS3_SETATTR (修改属性)', 'NFS3_SETATTR (Set Attr)') },
  { value: 'NFS3_LOOKUP', label: tr('NFS3_LOOKUP (查找)', 'NFS3_LOOKUP (Lookup)') },
  { value: 'NFS3_ACCESS', label: tr('NFS3_ACCESS (权限校验)', 'NFS3_ACCESS (Access Check)') },
  { value: 'NFS3_READ', label: tr('NFS3_READ (读文件)', 'NFS3_READ (Read File)') },
  { value: 'NFS3_WRITE', label: tr('NFS3_WRITE (写文件)', 'NFS3_WRITE (Write File)') },
  { value: 'NFS3_CREATE', label: tr('NFS3_CREATE (创建文件)', 'NFS3_CREATE (Create File)') },
  { value: 'NFS3_MKDIR', label: tr('NFS3_MKDIR (创建目录)', 'NFS3_MKDIR (Create Dir)') },
  { value: 'NFS3_REMOVE', label: tr('NFS3_REMOVE (删除文件)', 'NFS3_REMOVE (Remove File)') },
  { value: 'NFS3_RMDIR', label: tr('NFS3_RMDIR (删除目录)', 'NFS3_RMDIR (Remove Dir)') },
  { value: 'NFS3_RENAME', label: tr('NFS3_RENAME (重命名)', 'NFS3_RENAME (Rename)') },
  { value: 'NFS3_READDIR', label: tr('NFS3_READDIR (读目录)', 'NFS3_READDIR (Read Dir)') },
  { value: 'NFS3_READDIRPLUS', label: tr('NFS3_READDIRPLUS (扩展读目录)', 'NFS3_READDIRPLUS (Read Dir Plus)') },
  { value: 'NFS3_FSSTAT', label: tr('NFS3_FSSTAT (动态容量)', 'NFS3_FSSTAT (Dynamic Stats)') },
  { value: 'NFS3_FSINFO', label: tr('NFS3_FSINFO (静态参数)', 'NFS3_FSINFO (Static Info)') },
  { value: 'NFS3_PATHCONF', label: tr('NFS3_PATHCONF (POSIX参数)', 'NFS3_PATHCONF (POSIX Conf)') },
  { value: 'NFS3_COMMIT', label: tr('NFS3_COMMIT (提交落盘)', 'NFS3_COMMIT (Commit)') },
  { value: 'MOUNT3_MNT', label: tr('MOUNT3_MNT (挂载)', 'MOUNT3_MNT (Mount)') },
  { value: 'MOUNT3_EXPORT', label: tr('MOUNT3_EXPORT (导出列表)', 'MOUNT3_EXPORT (Exports)') },
  { value: 'PMAP2_GETPORT', label: tr('PMAP2_GETPORT (端口查询)', 'PMAP2_GETPORT (Get Port)') },
])

const errorCodeOptions = computed(() => [
  { value: '1', label: tr('1 NFS3ERR_PERM (非属主)', '1 NFS3ERR_PERM') },
  { value: '2', label: tr('2 NFS3ERR_NOENT (不存在)', '2 NFS3ERR_NOENT') },
  { value: '5', label: tr('5 NFS3ERR_IO (I/O错误)', '5 NFS3ERR_IO') },
  { value: '13', label: tr('13 NFS3ERR_ACCES (权限拒绝)', '13 NFS3ERR_ACCES') },
  { value: '17', label: tr('17 NFS3ERR_EXIST (已存在)', '17 NFS3ERR_EXIST') },
  { value: '20', label: tr('20 NFS3ERR_NOTDIR (非目录)', '20 NFS3ERR_NOTDIR') },
  { value: '21', label: tr('21 NFS3ERR_ISDIR (是目录)', '21 NFS3ERR_ISDIR') },
  { value: '22', label: tr('22 NFS3ERR_INVAL (参数非法)', '22 NFS3ERR_INVAL') },
  { value: '28', label: tr('28 NFS3ERR_NOSPC (空间不足)', '28 NFS3ERR_NOSPC') },
  { value: '30', label: tr('30 NFS3ERR_ROFS (只读文件系统)', '30 NFS3ERR_ROFS') },
  { value: '66', label: tr('66 NFS3ERR_NOTEMPTY (目录非空)', '66 NFS3ERR_NOTEMPTY') },
  { value: '70', label: tr('70 NFS3ERR_STALE (句柄失效)', '70 NFS3ERR_STALE') },
  { value: '10001', label: tr('10001 NFS3ERR_BADHANDLE (非法句柄)', '10001 NFS3ERR_BADHANDLE') },
  { value: '10002', label: tr('10002 NFS3ERR_NOT_SYNC (同步校验失败)', '10002 NFS3ERR_NOT_SYNC') },
  { value: '10003', label: tr('10003 NFS3ERR_BAD_COOKIE (Cookie失效)', '10003 NFS3ERR_BAD_COOKIE') },
  { value: '10004', label: tr('10004 NFS3ERR_NOTSUPP (不支持)', '10004 NFS3ERR_NOTSUPP') },
  { value: '10006', label: tr('10006 NFS3ERR_SERVERFAULT (服务故障)', '10006 NFS3ERR_SERVERFAULT') },
])

const extraStats = computed(() => [
  { label: tr('NFSv3 调用', 'NFSv3 Calls'), value: stats.nfsCalls ?? 0, tone: 'ok' },
  { label: tr('Mount 调用', 'Mount Calls'), value: stats.mountCalls ?? 0, tone: 'ok' },
  { label: tr('Portmap 调用', 'Portmap Calls'), value: stats.pmapCalls ?? 0 },
  { label: tr('错误应答', 'Error Replies'), value: stats.errReplies ?? 0, tone: (stats.errReplies ?? 0) > 0 ? 'warn' : '' },
  { label: tr('坏包/异常', 'Bad Packets'), value: stats.badPackets ?? 0, tone: (stats.badPackets ?? 0) > 0 ? 'err' : '' },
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
    ElMessage.success(tr('配置已保存并实时生效', 'Config saved and applied live'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function saveGovernance() {
  try {
    const s = await invoke('save_governance', buildGovPayload())
    if (s?.config?.governance) syncGov(s.config.governance)
    applyData(s, false)
    ElMessage.success(tr('连接控制与异常注入规则已保存并实时生效', 'Connection controls & fault rules saved and applied'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function resetStats() { try { applyData(await invoke('reset_stats'), false); ElMessage.success(tr('统计已清零', 'Statistics reset')) } catch (e) { ElMessage.error(formatError(e)) } }
async function disconnectConn(id) {
  try { applyData(await invoke('disconnect_conn', { id }), false); ElMessage.success(tr('已断开连接', 'Connection closed')) }
  catch (e) { ElMessage.error(formatError(e)) }
}
async function reloadCfg() { try { applyData(await invoke('load_config_file', { path: configPath.value.trim() }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function browseCfg() { try { const c = await pickOpenFile(tr('选择 NFS 配置文件', 'Select NFS Config File'), '*.json'); if (c) applyData(await invoke('load_config_file', { path: c }), true) } catch (e) { ElMessage.error(formatError(e)) } }
async function saveAsCfg() { try { const c = await pickSaveFile('nfs-server.json', '*.json'); if (c) { applyData(await invoke('save_config_file', { path: c, config: buildConfigPayload() }), false); ElMessage.success(tr('已另存为', 'Saved as new file')) } } catch (e) { ElMessage.error(formatError(e)) } }
async function resetCfg() { try { applyData(await invoke('reset_config_path'), true); ElMessage.success(tr('已恢复默认', 'Restored default')) } catch (e) { ElMessage.error(formatError(e)) } }

async function importFile() {
  try {
    const p = await pickOpenFile(tr('选择要导入到导出目录的文件', 'Select File to Import'), '*')
    if (!p) return
    applyData(await invoke('import_file', { path: p, subdir: importSubdir.value.trim() }), false)
    ElMessage.success(tr('文件已导入', 'File imported'))
  } catch (e) { ElMessage.error(formatError(e)) }
}
async function deleteFile(relPath) {
  try {
    applyData(await invoke('delete_file', { path: relPath }), false)
    ElMessage.success(tr(`已删除 ${relPath}`, `Deleted ${relPath}`))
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
    <el-tab-pane :label="tr('导出目录与挂载', 'Exports & Mounts')" name="files">
      <div class="section-card">
        <div class="section-title">
          <span>
            {{ tr('导出路径', 'Export Path') }} <code class="mono">{{ config.exportPath }}</code>
            （{{ config.rootDir || 'protocolSim/nfs-files/' }}）
            <el-tag :type="config.readOnly ? 'warning' : 'success'" size="small" style="margin-left: 6px">
              {{ config.readOnly ? tr('只读 (ROFS)', 'Read-Only (ROFS)') : tr('可读写 (RW)', 'Read-Write (RW)') }}
            </el-tag>
          </span>
          <div class="toolbar-group">
            <el-input v-model="importSubdir" :placeholder="tr('子目录(可选)', 'Subdir (opt.)')" size="small" class="mono" style="width: 130px" />
            <el-button size="small" type="primary" :icon="Upload" @click="importFile">{{ tr('导入文件', 'Import File') }}</el-button>
            <el-button size="small" :icon="Refresh" @click="loadSnapshot(false)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
        </div>
        <el-table :data="files" border stripe size="small" max-height="210" :empty-text="tr('导出目录为空', 'Export directory is empty')">
          <el-table-column prop="path" :label="tr('相对路径', 'Relative Path')" min-width="190" class-name="mono" />
          <el-table-column :label="tr('类型', 'Type')" width="76" align="center">
            <template #default="{ row }">
              <el-tag :type="row.isDir ? 'info' : 'primary'" size="small">{{ row.isDir ? tr('目录', 'Dir') : tr('文件', 'File') }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="size" :label="tr('大小(B)', 'Size (B)')" width="96" align="right" class-name="mono" />
          <el-table-column prop="fhandleHex" label="fhandle3 (16B HEX)" min-width="230" class-name="mono" />
          <el-table-column prop="modifiedAt" :label="tr('修改时间', 'Modified')" width="155" class-name="mono" />
          <el-table-column :label="tr('操作', 'Act')" width="72" align="center">
            <template #default="{ row }">
              <el-button link type="danger" size="small" :icon="Delete" @click="deleteFile(row.path)">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>

      <div class="section-card" style="margin-bottom: 0">
        <div class="section-title"><span>{{ tr(`当前 Mount v3 挂载表（${mounts.length}）`, `Active Mount v3 Table (${mounts.length})`) }}</span></div>
        <el-table :data="mounts" border stripe size="small" max-height="170" :empty-text="tr('暂无客户端挂载记录', 'No active client mounts')">
          <el-table-column prop="hostname" :label="tr('客户端主机名', 'Client Hostname')" min-width="160" class-name="mono" />
          <el-table-column prop="dirPath" :label="tr('挂载导出路径', 'Mounted Export')" min-width="150" class-name="mono" />
          <el-table-column prop="peer" :label="tr('对端地址', 'Peer Address')" min-width="150" class-name="mono" />
          <el-table-column prop="mountedAt" :label="tr('挂载时间', 'Mounted At')" width="110" class-name="mono" />
        </el-table>
      </div>
    </el-tab-pane>

    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="dual"
        :transport="govTransport"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="conns"
        :governance="config.governance"
        :identity-label="tr('认证凭证 / 客户端', 'Auth Creds / Client')"
        :extra-stats="extraStats"
        @reset-stats="resetStats"
        @disconnect-conn="disconnectConn"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('仿真 / 异常注入', 'Fault Injection')" name="fault">
      <ServerFaultSimPane
        mode="dual"
        :transport="govTransport"
        :governance="config.governance"
        :op-options="opOptions"
        :error-code-options="errorCodeOptions"
        :target-placeholder="tr('文件名/相对路径或空=全部', 'File/rel path or blank = all')"
        :show-sim="false"
        @save-governance="saveGovernance"
      />
    </el-tab-pane>

    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div class="section-card">
        <div class="section-title"><span>{{ tr('配置文件', 'Config File') }}</span><span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (nfs-server.json)', 'Defaults to protocolSim/nfs-server.json next to executable') }}</span></div>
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
        <div class="section-title">{{ tr('监听、认证与导出参数（NFSv3 / Mount v3 / ONC RPC v2 / Portmap v2）', 'Listen, Auth & Export Settings (NFSv3 / Mount v3 / ONC RPC v2 / Portmap v2)') }}</div>
        <el-form inline label-width="150px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" style="width: 145px" class="mono" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')">
            <el-select v-model="config.transport" :disabled="running" style="width: 120px">
              <el-option value="tcp" label="TCP" />
              <el-option value="udp" label="UDP" />
              <el-option value="both" label="TCP + UDP" />
            </el-select>
          </el-form-item>
          <el-form-item :label="tr('主监听端口', 'Primary Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 110px" /></el-form-item>
          <el-form-item :label="tr('Portmap 端口', 'Portmap Port')">
            <el-input-number v-model="config.portmapPort" :min="0" :max="65535" :disabled="running" style="width: 110px" />
            <span class="muted" style="font-size: 11px; margin-left: 6px">{{ tr('0=仅在主端口复用（真实 OS 客户端可设 111）', '0=mux on primary port (set 111 for OS clients)') }}</span>
          </el-form-item>
          <el-form-item :label="tr('导出路径', 'Export Path')"><el-input v-model="config.exportPath" class="mono" style="width: 170px" /></el-form-item>
          <el-form-item :label="tr('导出根目录', 'Root Directory')"><el-input v-model="config.rootDir" class="mono" style="width: 300px" /></el-form-item>
          <el-form-item :label="tr('最大读写块(B)', 'Max R/W Size (B)')"><el-input-number v-model="config.maxReadWriteSize" :min="1024" :max="1048576" :step="4096" style="width: 130px" /></el-form-item>
          <el-form-item :label="tr('只读导出', 'Read-Only')"><el-switch v-model="config.readOnly" active-text="ROFS" /></el-form-item>
          <el-form-item :label="tr('允许 AUTH_NONE', 'Allow AUTH_NONE')"><el-switch v-model="config.allowAuthNone" /></el-form-item>
          <el-form-item :label="tr('允许 AUTH_SYS', 'Allow AUTH_SYS')"><el-switch v-model="config.allowAuthSys" /></el-form-item>
        </el-form>
        <div class="muted" style="font-size: 12px; margin-bottom: 8px">
          {{ tr('默认在主端口（2049）同时分发 NFSv3（100003）、Mount v3（100005）与 Portmap v2（100000）；严格使用 16B 不透明文件句柄与安全路径校验，拒绝路径穿越。NFSv4/v4.2 有状态 COMPOUND 为已知后续扩展边界。', 'Primary port (2049) multiplexes NFSv3 (100003), Mount v3 (100005), and Portmap v2 (100000); enforces 16B opaque file handles and safe path checks against traversal. Stateful NFSv4/v4.2 COMPOUND is outside current scope.') }}
        </div>
        <el-button type="primary" @click="saveCfg">{{ tr('保存并应用', 'Save & Apply') }}</el-button>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
