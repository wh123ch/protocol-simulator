<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  Plus, Delete, Refresh, Download, Upload, FolderOpened,
  DocumentChecked, ArrowUp, FolderAdd, Folder, Document,
} from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'

defineProps({
  running: Boolean,
})

const tab = ref('files')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')

const config = reactive({
  host: '0.0.0.0',
  port: 21,
  passiveHost: '',
  passivePortMin: 50000,
  passivePortMax: 50100,
  rootDir: '',
  welcomeMessage: 'ProtocolSim FTP Server (RFC 959/2389/2428/2640/3659) ready.',
  allowAnonymous: true,
  anonymousWrite: false,
  maxConnections: 32,
  idleTimeoutSec: 300,
  dataTimeoutSec: 15,
  ipWhitelistEnabled: false,
  ipWhitelist: ['127.0.0.1', '::1'],
  users: [],
})
const whitelistText = ref('127.0.0.1\n::1')

const conns = ref([])
const stats = reactive({
  activeConns: 0,
  loggedInConns: 0,
  totalCommands: 0,
  totalUploads: 0,
  totalDownloads: 0,
  totalErrors: 0,
  rejectedConns: 0,
  bytesSent: 0,
  bytesRecv: 0,
})

const rootDirInput = ref('')
const currentVirtDir = ref('/')
const serverFiles = ref([])

const dirSegments = computed(() => {
  const parts = String(currentVirtDir.value || '/').split('/').filter(Boolean)
  const out = [{ name: '/', path: '/' }]
  let acc = ''
  for (const p of parts) {
    acc += '/' + p
    out.push({ name: p, path: acc })
  }
  return out
})

function formatFileSize(n) {
  const v = Number(n || 0)
  if (!Number.isFinite(v) || v < 0) return '0 B'
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  if (v < 1024 * 1024 * 1024) return `${(v / 1024 / 1024).toFixed(2)} MB`
  return `${(v / 1024 / 1024 / 1024).toFixed(2)} GB`
}

function buildConfigPayload() {
  return {
    ...config,
    ipWhitelist: whitelistText.value.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean),
    users: (config.users || []).map((u) => ({
      username: String(u.username || '').trim(),
      password: String(u.password || ''),
      homeDir: String(u.homeDir || '/').trim() || '/',
      canRead: Boolean(u.canRead),
      canWrite: Boolean(u.canWrite),
      canDelete: Boolean(u.canDelete),
      enabled: Boolean(u.enabled),
    })),
  }
}
defineExpose({ buildConfigPayload })

function applyFilePayload(payload) {
  if (!payload) return
  if (payload.dir !== undefined) rootDirInput.value = payload.dir || ''
  if (payload.virtDir !== undefined) currentVirtDir.value = payload.virtDir || '/'
  if (Array.isArray(payload.files)) serverFiles.value = payload.files
}

function applySnapshot(snap) {
  if (!snap) return
  if (snap.config) {
    Object.assign(config, snap.config)
    whitelistText.value = (snap.config.ipWhitelist || []).join('\n')
    config.users = Array.isArray(snap.config.users)
      ? snap.config.users.map((u) => ({ ...u }))
      : []
  }
  configPath.value = snap.configPath || ''
  defaultConfigPath.value = snap.defaultConfigPath || ''
  listenAddr.value = snap.listenAddr || ''
  conns.value = Array.isArray(snap.conns) ? snap.conns : []
  if (snap.stats) Object.assign(stats, snap.stats)
  rootDirInput.value = snap.rootDir || snap.config?.rootDir || ''
  if (currentVirtDir.value === '/') {
    serverFiles.value = Array.isArray(snap.files) ? snap.files : []
  }
}

async function loadSnapshot() {
  try {
    applySnapshot(await invoke('get_snapshot'))
  } catch (e) {
    ElMessage.error(tr(`加载 FTP 服务端状态失败: ${formatError(e)}`, `Failed to load FTP server status: ${formatError(e)}`))
  }
}

// --- Files ---

async function loadDir(virtDir = currentVirtDir.value) {
  try {
    applyFilePayload(await invoke('list_files', { virtDir }))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function onEnterRow(row) {
  if (row?.isDir) loadDir(row.path)
}

function onGoParent() {
  const cur = String(currentVirtDir.value || '/')
  if (cur === '/') return
  const parts = cur.split('/').filter(Boolean)
  parts.pop()
  loadDir(parts.length ? '/' + parts.join('/') : '/')
}

async function onApplyRootDir() {
  const dir = rootDirInput.value.trim()
  if (!dir) {
    ElMessage.warning(tr('请输入根目录路径', 'Please enter a root directory path'))
    return
  }
  try {
    applyFilePayload(await invoke('set_root_dir', { dir }))
    config.rootDir = rootDirInput.value
    ElMessage.success(tr('已切换 FTP 根目录并保存', 'FTP root directory updated and saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onImportFile() {
  try {
    const localPath = await pickOpenFile(tr('选择要导入到 FTP 根目录的文件', 'Select file to import into FTP root'), '*.*')
    if (!localPath) return
    applyFilePayload(await invoke('import_file', { localPath, virtDir: currentVirtDir.value }))
    ElMessage.success(tr('文件已导入', 'File imported'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onExportFile(row) {
  if (row?.isDir) return
  try {
    const localPath = await pickSaveFile(row.name, '*.*')
    if (!localPath) return
    await invoke('export_file', { virtPath: row.path, localPath })
    ElMessage.success(tr(`已导出至: ${localPath}`, `Exported to: ${localPath}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onMakeDir() {
  try {
    const { value } = await ElMessageBox.prompt(
      tr('请输入新目录名称', 'Enter new directory name'),
      tr('新建目录', 'New Folder'),
      {
        inputValue: 'new_folder',
        confirmButtonText: tr('确定', 'OK'),
        cancelButtonText: tr('取消', 'Cancel'),
        inputValidator: (v) => (String(v || '').trim() ? true : tr('不能为空', 'Cannot be empty')),
      },
    )
    applyFilePayload(await invoke('mkdir', { virtDir: currentVirtDir.value, name: value.trim() }))
    ElMessage.success(tr('目录已创建', 'Directory created'))
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onDeleteEntry(row) {
  try {
    const label = row.isDir
      ? tr(`目录 "${row.name}" 及其下所有内容`, `folder "${row.name}" and all its contents`)
      : tr(`文件 "${row.name}"`, `file "${row.name}"`)
    await ElMessageBox.confirm(
      tr(`确认删除 ${label}？`, `Delete ${label}?`),
      tr('确认删除', 'Confirm Delete'),
      {
        type: 'warning',
        confirmButtonText: tr('删除', 'Delete'),
        cancelButtonText: tr('取消', 'Cancel'),
      },
    )
    applyFilePayload(await invoke('delete_entry', { virtPath: row.path, virtDir: currentVirtDir.value }))
    ElMessage.success(tr('已删除', 'Deleted'))
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onSeedDemoFiles() {
  try {
    applyFilePayload(await invoke('init_demo_files'))
    ElMessage.success(tr(
      '已生成示例文件 (readme.txt / config/device.json / logs/event.log / data/sample.bin)',
      'Demo files generated (readme.txt / config/device.json / logs/event.log / data/sample.bin)',
    ))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

// --- Connections ---

async function onDisconnectConn(id) {
  try {
    await invoke('disconnect_conn', { id })
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

// --- Users ---

function addUser() {
  config.users.push({
    enabled: true,
    username: `user${config.users.length + 1}`,
    password: '',
    homeDir: '/',
    canRead: true,
    canWrite: false,
    canDelete: false,
  })
}

async function onApplyConfig() {
  try {
    const updated = await invoke('update_config', buildConfigPayload())
    if (updated) {
      Object.assign(config, updated)
      whitelistText.value = (updated.ipWhitelist || []).join('\n')
      config.users = Array.isArray(updated.users) ? updated.users.map((u) => ({ ...u })) : []
    }
    ElMessage.success(tr('配置已应用并保存至 ftp-server.json', 'Configuration applied and saved to ftp-server.json'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

// --- Config File Toolbar ---

async function onSaveConfigFile() {
  try {
    const res = await invoke('save_config_file', {
      path: configPath.value.trim(),
      config: buildConfigPayload(),
    })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(tr(`已保存配置: ${configPath.value}`, `Configuration saved: ${configPath.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReloadConfigFile() {
  try {
    applySnapshot(await invoke('load_config_file', { path: configPath.value.trim() }))
    await loadDir('/')
    ElMessage.success(tr('已重新加载配置文件', 'Configuration file reloaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onBrowseConfigFile() {
  try {
    const p = await pickOpenFile(tr('打开 FTP 服务端配置文件', 'Open FTP Server Configuration File'), '*.json')
    if (!p) return
    applySnapshot(await invoke('load_config_file', { path: p }))
    await loadDir('/')
    ElMessage.success(tr(`已切换配置文件: ${p}`, `Switched configuration file: ${p}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveAsConfigFile() {
  try {
    const p = await pickSaveFile('ftp-server.json', '*.json')
    if (!p) return
    const res = await invoke('save_config_file', { path: p, config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(tr(`已另存为: ${p}`, `Saved as: ${p}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfigPath() {
  try {
    applySnapshot(await invoke('reset_config_path'))
    await loadDir('/')
    ElMessage.success(tr('已恢复默认配置文件', 'Restored default configuration file'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('ftp:conns', (payload) => {
    if (!payload) return
    conns.value = Array.isArray(payload.conns) ? payload.conns : []
    if (payload.stats) Object.assign(stats, payload.stats)
  }))
  unsubs.push(onEvent('ftp:files', (payload) => {
    if (!payload) return
    if (!payload.virtDir || payload.virtDir === currentVirtDir.value) {
      applyFilePayload(payload)
    }
  }))
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: File Root -->
    <el-tab-pane :label="`${tr('文件根目录', 'File Root')} (${serverFiles.length})`" name="files">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <span class="muted">{{ tr('根目录:', 'Root Dir:') }}</span>
            <el-input v-model="rootDirInput" class="mono" style="flex: 1; min-width: 260px" />
            <el-button @click="onApplyRootDir">{{ tr('切换目录并保存', 'Apply & Save Root') }}</el-button>
            <el-button :icon="Refresh" @click="loadDir(currentVirtDir)">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
            <div class="toolbar-group">
              <el-button :icon="ArrowUp" :disabled="currentVirtDir === '/'" @click="onGoParent">{{ tr('上级', 'Up') }}</el-button>
              <div style="display: flex; align-items: center; gap: 2px; font-size: 12px" class="mono">
                <template v-for="(seg, idx) in dirSegments" :key="seg.path">
                  <span v-if="idx > 1" class="muted">/</span>
                  <el-button link type="primary" size="small" style="padding: 0 2px" @click="loadDir(seg.path)">
                    {{ seg.name }}
                  </el-button>
                </template>
              </div>
            </div>
            <div class="toolbar-group">
              <el-button type="primary" :icon="Upload" @click="onImportFile">{{ tr('导入文件', 'Import File') }}</el-button>
              <el-button :icon="FolderAdd" @click="onMakeDir">{{ tr('新建目录', 'New Folder') }}</el-button>
              <el-button @click="onSeedDemoFiles">{{ tr('生成示例文件', 'Seed Demo Files') }}</el-button>
            </div>
          </div>
        </div>

        <div class="table-scroll">
          <el-table
            :data="serverFiles"
            height="100%"
            border
            stripe
            size="small"
            :empty-text="tr('当前目录为空，可点击“导入文件”、“新建目录”或“生成示例文件”', 'Directory is empty. Click Import File, New Folder, or Seed Demo Files.')"
            @row-dblclick="onEnterRow"
          >
            <el-table-column :label="tr('名称', 'Name')" min-width="240" class-name="mono">
              <template #default="{ row }">
                <div
                  style="display: flex; align-items: center; gap: 6px"
                  :style="row.isDir ? 'cursor: pointer; color: var(--accent)' : ''"
                  @click="row.isDir && onEnterRow(row)"
                >
                  <el-icon><Folder v-if="row.isDir" /><Document v-else /></el-icon>
                  <span>{{ row.name }}</span>
                </div>
              </template>
            </el-table-column>
            <el-table-column :label="tr('类型', 'Type')" width="84" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.isDir ? 'warning' : 'info'">{{ row.isDir ? tr('目录', 'Dir') : tr('文件', 'File') }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="tr('大小', 'Size')" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ row.isDir ? '-' : formatFileSize(row.size) }}</template>
            </el-table-column>
            <el-table-column prop="modifiedAt" :label="tr('修改时间', 'Modified')" width="165" class-name="mono" />
            <el-table-column prop="perm" :label="tr('权限 (MLST)', 'Perm (MLST)')" width="115" align="center" class-name="mono" />
            <el-table-column :label="tr('操作', 'Actions')" width="168" align="center">
              <template #default="{ row }">
                <el-button v-if="row.isDir" link type="primary" @click="loadDir(row.path)">{{ tr('进入', 'Open') }}</el-button>
                <el-button v-else link type="primary" :icon="Download" @click="onExportFile(row)">{{ tr('导出', 'Export') }}</el-button>
                <el-button link type="danger" @click="onDeleteEntry(row)">{{ tr('删除', 'Delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Connections & Stats -->
    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">{{ tr('活跃连接', 'Active Conns') }}</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('已登录会话', 'Logged-in') }}</div><div class="stat-val ok">{{ stats.loggedInConns }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('控制命令', 'Commands') }}</div><div class="stat-val">{{ stats.totalCommands }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('下载次数', 'Downloads') }}</div><div class="stat-val">{{ stats.totalDownloads }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('上传次数', 'Uploads') }}</div><div class="stat-val">{{ stats.totalUploads }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('发送流量', 'Bytes Sent') }}</div><div class="stat-val">{{ formatFileSize(stats.bytesSent) }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('接收流量', 'Bytes Recv') }}</div><div class="stat-val">{{ formatFileSize(stats.bytesRecv) }}</div></div>
        <div class="stat-card"><div class="stat-label">{{ tr('拒绝连接', 'Rejected') }}</div><div class="stat-val err">{{ stats.rejectedConns }}</div></div>
      </div>
      <div class="section-title">
        <span>{{ tr('已连接客户端', 'Connected Clients') }} ({{ conns.length }})</span>
        <span v-if="listenAddr" class="muted mono">{{ tr('当前监听:', 'Listening:') }} {{ listenAddr }}</span>
      </div>
      <div class="table-scroll">
        <el-table :data="conns" height="100%" border stripe size="small" :empty-text="tr('暂无客户端连接', 'No client connections')">
          <el-table-column prop="id" label="ID" width="54" align="center" class-name="mono" />
          <el-table-column prop="remoteAddr" :label="tr('客户端地址', 'Client Addr')" min-width="150" class-name="mono" />
          <el-table-column :label="tr('用户', 'User')" width="100" class-name="mono">
            <template #default="{ row }">{{ row.username || '-' }}</template>
          </el-table-column>
          <el-table-column :label="tr('登录', 'Login')" width="102" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="row.loggedIn ? 'success' : 'info'">{{ row.loggedIn ? tr('已登录', 'Logged In') : tr('未登录', 'Guest') }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="cwd" :label="tr('当前目录', 'CWD')" min-width="120" class-name="mono" />
          <el-table-column prop="transferType" label="TYPE" width="60" align="center" class-name="mono" />
          <el-table-column prop="dataMode" :label="tr('数据模式', 'Data Mode')" width="96" align="center" class-name="mono" />
          <el-table-column prop="connectedAt" :label="tr('连接时间', 'Connected')" width="102" class-name="mono" />
          <el-table-column prop="lastActive" :label="tr('最后活动', 'Last Active')" width="102" class-name="mono" />
          <el-table-column prop="commands" :label="tr('命令', 'Cmds')" width="68" align="right" class-name="mono" />
          <el-table-column :label="tr('发/收', 'TX / RX')" width="136" align="right" class-name="mono">
            <template #default="{ row }">{{ formatFileSize(row.bytesSent) }} / {{ formatFileSize(row.bytesRecv) }}</template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="96" align="center">
            <template #default="{ row }">
              <el-button type="danger" link @click="onDisconnectConn(row.id)">{{ tr('断开', 'Disconnect') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Accounts & Permissions -->
    <el-tab-pane :label="`${tr('账号与权限', 'Accounts & Permissions')} (${config.users.length})`" name="users">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px">
            <div class="toolbar-group">
              <el-switch v-model="config.allowAnonymous" :active-text="tr('允许匿名登录 (anonymous / ftp)', 'Allow anonymous (anonymous / ftp)')" />
              <el-switch v-model="config.anonymousWrite" :disabled="!config.allowAnonymous" :active-text="tr('允许匿名写入/删除', 'Allow anonymous write/delete')" />
            </div>
            <div class="toolbar-group">
              <el-button :icon="Plus" @click="addUser">{{ tr('新增账号', 'Add Account') }}</el-button>
              <el-button type="primary" :icon="DocumentChecked" @click="onApplyConfig">{{ tr('应用并保存', 'Apply & Save') }}</el-button>
            </div>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="config.users" height="100%" border stripe size="small" :empty-text="tr('暂无自定义账号', 'No custom accounts')">
            <el-table-column :label="tr('启用', 'Enabled')" width="74" align="center">
              <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
            </el-table-column>
            <el-table-column :label="tr('用户名', 'Username')" width="145">
              <template #default="{ row }"><el-input v-model="row.username" class="mono" /></template>
            </el-table-column>
            <el-table-column :label="tr('密码', 'Password')" width="160">
              <template #default="{ row }"><el-input v-model="row.password" show-password class="mono" /></template>
            </el-table-column>
            <el-table-column :label="tr('虚拟主目录', 'Home Dir')" min-width="150">
              <template #default="{ row }"><el-input v-model="row.homeDir" placeholder="/" class="mono" /></template>
            </el-table-column>
            <el-table-column :label="tr('读取 (R)', 'Read (R)')" width="90" align="center">
              <template #default="{ row }"><el-checkbox v-model="row.canRead" /></template>
            </el-table-column>
            <el-table-column :label="tr('写入 (W)', 'Write (W)')" width="90" align="center">
              <template #default="{ row }"><el-checkbox v-model="row.canWrite" /></template>
            </el-table-column>
            <el-table-column :label="tr('删除 (D)', 'Delete (D)')" width="92" align="center">
              <template #default="{ row }"><el-checkbox v-model="row.canDelete" /></template>
            </el-table-column>
            <el-table-column :label="tr('操作', 'Action')" width="72" align="center">
              <template #default="{ $index }">
                <el-button :icon="Delete" type="danger" link @click="config.users.splice($index, 1)" />
              </template>
            </el-table-column>
          </el-table>
        </div>
        <div class="muted" style="font-size: 11px">
          {{ tr('提示：PASS 密码在报文日志中会自动脱敏为', 'Note: PASS passwords are automatically masked in packet logs as') }} <span class="mono">******</span>{{ tr('；虚拟主目录相对 FTP 根目录沙箱隔离，防止', '; home directories are sandboxed within the FTP root to prevent') }} <span class="mono">../</span> {{ tr('越权访问。', 'path traversal.') }}
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Service Config -->
    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (ftp-server.json)，启动不存在自动生成', 'Defaults to protocolSim/ftp-server.json next to executable (auto-created on startup)') }}</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 280px" />
            <el-button type="primary" :icon="DocumentChecked" @click="onSaveConfigFile">{{ tr('保存', 'Save') }}</el-button>
            <el-button :icon="Refresh" @click="onReloadConfigFile">{{ tr('重新加载', 'Reload') }}</el-button>
            <el-button :icon="FolderOpened" @click="onBrowseConfigFile">{{ tr('打开其他配置', 'Open...') }}</el-button>
            <el-button :icon="Download" @click="onSaveAsConfigFile">{{ tr('另存为', 'Save As') }}</el-button>
            <el-button @click="onResetConfigPath">{{ tr('恢复默认', 'Reset Default') }}</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('监听、被动端口池与连接参数', 'Listener, Passive Port Pool & Connection Settings') }}</div>
          <el-form label-width="185px" style="max-width: 860px">
            <el-row :gutter="16">
              <el-col :span="12">
                <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" class="mono" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" :disabled="running" style="width: 110px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('控制端口', 'Control Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('PASV 通告 IP', 'PASV Advertised IP')">
                  <el-input v-model="config.passiveHost" :placeholder="tr('留空自动使用控制连接本地 IP', 'Empty = local control socket IP')" class="mono" />
                </el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('最大并发连接', 'Max Connections')"><el-input-number v-model="config.maxConnections" :min="1" :max="256" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('被动端口最小值', 'Passive Port Min')"><el-input-number v-model="config.passivePortMin" :min="0" :max="65535" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('被动端口最大值', 'Passive Port Max')"><el-input-number v-model="config.passivePortMax" :min="0" :max="65535" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('空闲超时 (秒)', 'Idle Timeout (s)')"><el-input-number v-model="config.idleTimeoutSec" :min="10" :max="86400" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item :label="tr('数据通道超时 (秒)', 'Data Timeout (s)')"><el-input-number v-model="config.dataTimeoutSec" :min="2" :max="600" /></el-form-item>
              </el-col>
            </el-row>
            <el-form-item :label="tr('欢迎语 (220)', 'Banner (220)')">
              <el-input v-model="config.welcomeMessage" class="mono" />
            </el-form-item>
            <el-form-item :label="tr('IP 访问控制白名单', 'IP Whitelist')">
              <div style="display: flex; flex-direction: column; gap: 6px; width: 100%">
                <el-switch v-model="config.ipWhitelistEnabled" :active-text="tr('启用白名单', 'Enable Whitelist')" />
                <el-input v-if="config.ipWhitelistEnabled" v-model="whitelistText" type="textarea" :rows="3" class="mono" :placeholder="tr('每行一个 IP 或 CIDR', 'One IP or CIDR per line')" />
              </div>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">{{ tr('应用配置并保存', 'Apply & Save Config') }}</el-button>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
