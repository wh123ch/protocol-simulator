<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh, FolderAdd, DocumentAdd, Delete, EditPen, Link, Connection, ArrowUp } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'

const props = defineProps({ running: Boolean })
const tab = ref('mount')

const config = reactive({
  host: '127.0.0.1',
  port: 2049,
  transport: 'tcp',
  exportPath: '/export',
  authFlavor: 'sys',
  uid: 1000,
  gid: 1000,
  gids: [1000],
  machineName: 'protosim-client',
  timeoutMs: 5000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  lastError: '',
  connected: false,
  mounted: false,
  remoteAddr: '',
  localAddr: '',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
  lastRttMs: 0,
})

const mounted = ref(false)
const rootFhHex = ref('')
const currentDirFh = ref('')
const currentDir = ref('/')
const exportsList = ref([])
const entries = ref([])
const fsStat = ref(null)
const fsInfo = ref(null)
const pathConf = ref(null)
const portmapDump = ref([])
const lastRead = ref(null)
const dirStack = ref([]) // [{ label, fhHex }]

const pmapQuery = reactive({ prog: 100003, vers: 3, prot: 6, result: null })
const pingTarget = ref('nfs')

const newFileForm = reactive({ name: '', mode: 0 })
const newDirName = ref('')
const editorForm = reactive({ fhHex: '', path: '', offset: 0, count: 65536, text: '', stable: 2, commit: false })
const rawHex = ref('')
const busy = ref(false)

const statusLabel = computed(() => {
  switch (status.state) {
    case 'connected': return '已连接'
    case 'reconnecting': return '重连中'
    case 'disconnected': return '已断开'
    default: return '已停止'
  }
})

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 2049,
    uid: Number(config.uid) || 0,
    gid: Number(config.gid) || 0,
    gids: [Number(config.gid) || 0],
    timeoutMs: Number(config.timeoutMs) || 5000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (typeof s.mounted === 'boolean') mounted.value = s.mounted
  if (s.rootFhHex !== undefined) rootFhHex.value = s.rootFhHex
  if (s.currentDirFh !== undefined) currentDirFh.value = s.currentDirFh
  if (s.currentDir !== undefined) currentDir.value = s.currentDir
  if (Array.isArray(s.exports)) exportsList.value = s.exports
  if (Array.isArray(s.entries)) entries.value = s.entries
  if (s.fsStat) fsStat.value = s.fsStat
  if (s.fsInfo) fsInfo.value = s.fsInfo
  if (s.pathConf) pathConf.value = s.pathConf
  if (Array.isArray(s.portmapDump)) portmapDump.value = s.portmapDump
  if (s.lastRead) lastRead.value = s.lastRead
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function doReconnect() {
  try { applySnap(await invoke('reconnect'), false); ElMessage.success('已触发立即重连') }
  catch (e) { ElMessage.error(formatError(e)) }
}

async function doNullPing() {
  busy.value = true
  try {
    applySnap(await invoke('null_ping', { prog: pingTarget.value }), false)
    ElMessage.success(`${pingTarget.value.toUpperCase()} NULL 探测成功 (${status.lastRttMs}ms)`)
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doPortmapGetPort() {
  busy.value = true
  try {
    const r = await invoke('portmap_getport', {
      prog: Number(pmapQuery.prog),
      vers: Number(pmapQuery.vers),
      prot: Number(pmapQuery.prot),
    })
    applySnap(r, false)
    pmapQuery.result = r.port
    ElMessage.success(`PORTMAP GETPORT 返回端口: ${r.port}`)
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doPortmapDump() {
  busy.value = true
  try { applySnap(await invoke('portmap_dump'), false) }
  catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doExportList() {
  busy.value = true
  try { applySnap(await invoke('export_list'), false) }
  catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doMount() {
  busy.value = true
  try {
    const r = await invoke('mount_export', { exportPath: config.exportPath.trim() })
    applySnap(r, false)
    dirStack.value = [{ label: '/', fhHex: r.rootFhHex }]
    await refreshDir(r.rootFhHex, '/')
    tab.value = 'files'
    ElMessage.success(`已挂载 ${config.exportPath}`)
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doUmount() {
  busy.value = true
  try {
    applySnap(await invoke('umount_export', { exportPath: config.exportPath.trim() }), false)
    dirStack.value = []
    ElMessage.success('已卸载导出目录')
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function loadFsMeta() {
  busy.value = true
  try {
    applySnap(await invoke('fsstat', { fhHex: rootFhHex.value }), false)
    applySnap(await invoke('fsinfo', { fhHex: rootFhHex.value }), false)
    applySnap(await invoke('pathconf', { fhHex: rootFhHex.value }), false)
    ElMessage.success('已刷新 FSSTAT / FSINFO / PATHCONF')
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function refreshDir(fhHex = '', label = '') {
  const targetFH = fhHex || currentDirFh.value || rootFhHex.value
  if (!targetFH) return
  try {
    applySnap(await invoke('readdirplus', { dirFhHex: targetFH, dirLabel: label || currentDir.value }), false)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function enterEntry(row) {
  if (row.name === '.') return refreshDir(currentDirFh.value, currentDir.value)
  if (row.name === '..') return goParent()
  if (row.attr?.type === 2 && row.fhandleHex) {
    const nextLabel = currentDir.value === '/' ? `/${row.name}` : `${currentDir.value}/${row.name}`
    dirStack.value.push({ label: nextLabel, fhHex: row.fhandleHex })
    await refreshDir(row.fhandleHex, nextLabel)
    return
  }
  await readEntry(row)
}

async function goParent() {
  if (dirStack.value.length <= 1) return
  dirStack.value.pop()
  const top = dirStack.value[dirStack.value.length - 1]
  await refreshDir(top.fhHex, top.label)
}

async function readEntry(row) {
  if (!row.fhandleHex) return ElMessage.warning('无文件句柄')
  busy.value = true
  try {
    const r = await invoke('read_file', {
      fhHex: row.fhandleHex,
      path: row.name,
      offset: Number(editorForm.offset) || 0,
      count: Number(editorForm.count) || 65536,
    })
    applySnap(r, false)
    editorForm.fhHex = row.fhandleHex
    editorForm.path = row.name
    editorForm.text = r.result?.text || ''
    ElMessage.success(`读取 ${r.result?.count ?? 0}B (EOF=${r.result?.eof})`)
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doWrite() {
  if (!editorForm.fhHex && !editorForm.path.trim()) return ElMessage.warning('请先选择文件或填写路径')
  busy.value = true
  try {
    const r = await invoke('write_file', {
      fhHex: editorForm.fhHex,
      path: editorForm.path.trim(),
      offset: Number(editorForm.offset) || 0,
      text: editorForm.text,
      stable: Number(editorForm.stable),
      commit: Boolean(editorForm.commit),
    })
    applySnap(r, false)
    await refreshDir()
    ElMessage.success(`写入 ${r.written}B (committed=${r.committed})`)
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doCommit() {
  if (!editorForm.fhHex) return ElMessage.warning('请先读取或选择文件')
  try {
    const r = await invoke('commit_file', { fhHex: editorForm.fhHex, offset: 0, count: 0 })
    ElMessage.success(`COMMIT 成功 (writeverf=${r.verfHex})`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doCreateFile() {
  if (!newFileForm.name.trim()) return ElMessage.warning('请输入文件名')
  try {
    const r = await invoke('create_file', { dirFhHex: currentDirFh.value, name: newFileForm.name.trim(), mode: Number(newFileForm.mode) })
    editorForm.fhHex = r.fhHex || ''
    editorForm.path = newFileForm.name.trim()
    editorForm.text = ''
    newFileForm.name = ''
    await refreshDir()
    ElMessage.success('文件已创建')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doMkdir() {
  if (!newDirName.value.trim()) return ElMessage.warning('请输入目录名')
  try {
    await invoke('mkdir', { dirFhHex: currentDirFh.value, name: newDirName.value.trim() })
    newDirName.value = ''
    await refreshDir()
    ElMessage.success('目录已创建')
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doRename(row) {
  try {
    const { value } = await ElMessageBox.prompt(`将 ${row.name} 重命名为：`, 'NFSv3 RENAME', { inputValue: row.name })
    if (!value || value === row.name) return
    await invoke('rename', { fromDirFhHex: currentDirFh.value, fromName: row.name, toDirFhHex: currentDirFh.value, toName: value.trim() })
    await refreshDir()
    ElMessage.success('重命名成功')
  } catch (e) { if (e !== 'cancel') ElMessage.error(formatError(e)) }
}

async function doDelete(row) {
  try {
    if (row.attr?.type === 2) {
      await invoke('rmdir', { dirFhHex: currentDirFh.value, name: row.name })
    } else {
      await invoke('remove', { dirFhHex: currentDirFh.value, name: row.name })
    }
    await refreshDir()
    ElMessage.success(`已删除 ${row.name}`)
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  try {
    applySnap(await invoke('send_raw', { hex: rawHex.value }), false)
    ElMessage.success('原始报文已发送')
  } catch (e) { ElMessage.error(formatError(e)) }
}

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  if (v < 1024 * 1024 * 1024) return `${(v / 1024 / 1024).toFixed(2)} MB`
  return `${(v / 1024 / 1024 / 1024).toFixed(2)} GB`
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('nfs:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running: status.state === 'connected', warn: status.state === 'reconnecting' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <span v-if="mounted" class="muted mono" style="font-size: 12px">已挂载: {{ config.exportPath }}</span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }} RTT={{ status.lastRttMs }}ms</span>
        <el-button v-if="config.transport === 'tcp'" size="small" :icon="Connection" :disabled="!running" @click="doReconnect">重连</el-button>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
      <el-form inline label-width="76px" style="margin-top: 8px">
        <el-form-item label="服务端"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 135px" /></el-form-item>
        <el-form-item label="传输层">
          <el-select v-model="config.transport" :disabled="running" style="width: 82px">
            <el-option value="tcp" label="TCP" />
            <el-option value="udp" label="UDP" />
          </el-select>
        </el-form-item>
        <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item label="导出路径"><el-input v-model="config.exportPath" class="mono" style="width: 120px" /></el-form-item>
        <el-form-item label="认证">
          <el-select v-model="config.authFlavor" style="width: 118px">
            <el-option value="sys" label="AUTH_SYS" />
            <el-option value="none" label="AUTH_NONE" />
          </el-select>
        </el-form-item>
        <template v-if="config.authFlavor === 'sys'">
          <el-form-item label="UID"><el-input-number v-model="config.uid" :min="0" :controls="false" style="width: 68px" /></el-form-item>
          <el-form-item label="GID"><el-input-number v-model="config.gid" :min="0" :controls="false" style="width: 68px" /></el-form-item>
          <el-form-item label="主机名"><el-input v-model="config.machineName" class="mono" style="width: 128px" /></el-form-item>
        </template>
        <template v-if="config.transport === 'tcp'">
          <el-form-item label="自动重连"><el-checkbox v-model="config.autoReconnect" :disabled="running" /></el-form-item>
          <el-form-item label="重连间隔"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" style="width: 100px" /></el-form-item>
        </template>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane label="导出与挂载" name="mount">
        <div class="section-card">
          <div class="section-title">
            <span>Mount v3 / Portmap v2 探针与挂载</span>
            <div class="toolbar-group">
              <el-select v-model="pingTarget" size="small" style="width: 115px">
                <el-option value="nfs" label="NFSv3 NULL" />
                <el-option value="mount" label="MOUNT NULL" />
                <el-option value="portmap" label="PMAP NULL" />
              </el-select>
              <el-button size="small" :disabled="!running" :loading="busy" @click="doNullPing">NULL 探测</el-button>
              <el-button size="small" :disabled="!running" @click="doExportList">EXPORT 列表</el-button>
              <el-button size="small" type="primary" :icon="Link" :disabled="!running" :loading="busy" @click="doMount">挂载 (MNT)</el-button>
              <el-button size="small" :disabled="!running || !mounted" @click="doUmount">卸载 (UMNT)</el-button>
              <el-button size="small" :disabled="!running || !mounted" @click="loadFsMeta">FSSTAT/FSINFO</el-button>
            </div>
          </div>
          <div class="muted mono" style="font-size: 12px; margin-bottom: 6px">
            导出列表：{{ exportsList.length ? exportsList.join(', ') : '（点击 EXPORT 列表或挂载）' }}
            <span v-if="rootFhHex"> · 根句柄：{{ rootFhHex }}</span>
          </div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
            <span class="muted" style="font-size: 12px">Portmap 查询:</span>
            <el-select v-model="pmapQuery.prog" size="small" style="width: 135px">
              <el-option :value="100003" label="100003 (NFS)" />
              <el-option :value="100005" label="100005 (MOUNT)" />
              <el-option :value="100000" label="100000 (PMAP)" />
            </el-select>
            <el-input-number v-model="pmapQuery.vers" size="small" :min="1" :max="4" style="width: 72px" />
            <el-select v-model="pmapQuery.prot" size="small" style="width: 90px">
              <el-option :value="6" label="TCP (6)" />
              <el-option :value="17" label="UDP (17)" />
            </el-select>
            <el-button size="small" :disabled="!running" @click="doPortmapGetPort">GETPORT</el-button>
            <el-button size="small" :disabled="!running" @click="doPortmapDump">DUMP</el-button>
            <span v-if="pmapQuery.result !== null" class="mono" style="font-size: 12px">→ 端口 {{ pmapQuery.result }}</span>
          </div>
          <el-table v-if="portmapDump.length" :data="portmapDump" border size="small" style="margin-top: 8px" max-height="140">
            <el-table-column prop="prog" label="Program" width="100" class-name="mono" />
            <el-table-column prop="progName" label="名称" width="110" />
            <el-table-column prop="vers" label="版本" width="70" align="center" />
            <el-table-column prop="protName" label="协议" width="80" align="center" />
            <el-table-column prop="port" label="端口" width="90" align="right" class-name="mono" />
          </el-table>
        </div>

        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">FSSTAT (动态容量)</div>
            <div v-if="fsStat" class="mono" style="font-size: 12px; line-height: 1.7">
              总空间: {{ fmtBytes(fsStat.tbytes) }}<br />
              空闲: {{ fmtBytes(fsStat.fbytes) }}<br />
              可用: {{ fmtBytes(fsStat.abytes) }}<br />
              文件槽: {{ fsStat.ffiles }} / {{ fsStat.tfiles }}
            </div>
            <div v-else class="muted" style="font-size: 12px">挂载后点击 FSSTAT/FSINFO 获取</div>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">FSINFO (静态参数)</div>
            <div v-if="fsInfo" class="mono" style="font-size: 12px; line-height: 1.7">
              rtmax / rtpref: {{ fsInfo.rtmax }} / {{ fsInfo.rtpref }}<br />
              wtmax / wtpref: {{ fsInfo.wtmax }} / {{ fsInfo.wtpref }}<br />
              dtpref: {{ fsInfo.dtpref }}<br />
              properties: 0x{{ fsInfo.properties.toString(16).toUpperCase() }}
            </div>
            <div v-else class="muted" style="font-size: 12px">暂无数据</div>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">PATHCONF (POSIX)</div>
            <div v-if="pathConf" class="mono" style="font-size: 12px; line-height: 1.7">
              name_max: {{ pathConf.nameMax }}<br />
              linkmax: {{ pathConf.linkMax }}<br />
              no_trunc: {{ pathConf.noTrunc }}<br />
              case_preserving: {{ pathConf.casePreserving }}
            </div>
            <div v-else class="muted" style="font-size: 12px">暂无数据</div>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane label="文件浏览与操作" name="files">
        <div class="section-card" style="margin-bottom: 8px; padding: 8px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
            <el-button size="small" :icon="ArrowUp" :disabled="dirStack.length <= 1" @click="goParent">上级</el-button>
            <span class="mono" style="font-size: 12px">当前目录: {{ currentDir }}</span>
            <el-button size="small" :icon="Refresh" :disabled="!running || !mounted" @click="refreshDir()">READDIRPLUS 刷新</el-button>
            <el-input v-model="newFileForm.name" size="small" placeholder="新文件名" class="mono" style="width: 125px" />
            <el-select v-model="newFileForm.mode" size="small" style="width: 112px">
              <el-option :value="0" label="UNCHECKED" />
              <el-option :value="1" label="GUARDED" />
              <el-option :value="2" label="EXCLUSIVE" />
            </el-select>
            <el-button size="small" :icon="DocumentAdd" :disabled="!running || !mounted" @click="doCreateFile">CREATE</el-button>
            <el-input v-model="newDirName" size="small" placeholder="新目录名" class="mono" style="width: 115px" />
            <el-button size="small" :icon="FolderAdd" :disabled="!running || !mounted" @click="doMkdir">MKDIR</el-button>
          </div>
        </div>

        <el-table :data="entries" border stripe size="small" max-height="190" empty-text="先在「导出与挂载」执行 MNT 挂载" @row-dblclick="enterEntry">
          <el-table-column prop="name" label="名称" min-width="150" class-name="mono" />
          <el-table-column label="类型" width="84" align="center">
            <template #default="{ row }">{{ row.attr?.typeName || '-' }}</template>
          </el-table-column>
          <el-table-column label="大小(B)" width="90" align="right" class-name="mono">
            <template #default="{ row }">{{ row.attr ? row.attr.size : '-' }}</template>
          </el-table-column>
          <el-table-column label="权限" width="76" align="center" class-name="mono">
            <template #default="{ row }">{{ row.attr?.modeOct || '-' }}</template>
          </el-table-column>
          <el-table-column prop="fileId" label="FileID" width="110" class-name="mono" />
          <el-table-column prop="fhandleHex" label="fhandle3" min-width="190" class-name="mono" />
          <el-table-column label="操作" width="180" align="center">
            <template #default="{ row }">
              <template v-if="row.name !== '.' && row.name !== '..'">
                <el-button link type="primary" size="small" @click="enterEntry(row)">{{ row.attr?.type === 2 ? '进入' : '读取' }}</el-button>
                <el-button link size="small" :icon="EditPen" @click="doRename(row)">重命名</el-button>
                <el-button link type="danger" size="small" :icon="Delete" @click="doDelete(row)">删</el-button>
              </template>
            </template>
          </el-table-column>
        </el-table>

        <div class="section-card" style="margin-top: 8px; margin-bottom: 0; padding: 8px 12px">
          <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 6px">
            <span class="muted" style="font-size: 12px">文件读写:</span>
            <el-input v-model="editorForm.path" size="small" placeholder="文件名/路径" class="mono" style="width: 160px" />
            <span class="muted" style="font-size: 12px">offset</span>
            <el-input-number v-model="editorForm.offset" size="small" :min="0" :controls="false" style="width: 72px" />
            <el-select v-model="editorForm.stable" size="small" style="width: 132px">
              <el-option :value="0" label="UNSTABLE (0)" />
              <el-option :value="1" label="DATA_SYNC (1)" />
              <el-option :value="2" label="FILE_SYNC (2)" />
            </el-select>
            <el-checkbox v-model="editorForm.commit" size="small">写后 COMMIT</el-checkbox>
            <el-button size="small" type="primary" :disabled="!running || !mounted" @click="doWrite">WRITE 写入</el-button>
            <el-button size="small" :disabled="!running || !editorForm.fhHex" @click="doCommit">COMMIT</el-button>
          </div>
          <el-input v-model="editorForm.text" type="textarea" :rows="4" class="mono" placeholder="文件内容（双击文件或点「读取」加载）" />
        </div>
      </el-tab-pane>

      <el-tab-pane label="原始报文" name="raw">
        <div class="section-card">
          <div class="section-title">自定义原始 ONC RPC v2 报文（TCP 模式需含 4B Record Mark 头）</div>
          <div style="display: flex; gap: 8px">
            <el-input v-model="rawHex" class="mono" placeholder="例如 UDP NULL: 00000001 00000000 00000002 000186A3 00000003 00000000 00000000 00000000 00000000 00000000" />
            <el-button type="primary" :disabled="!running" @click="sendRaw">发送原始帧</el-button>
          </div>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
