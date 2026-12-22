<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  Plus, Delete, Refresh, Download, Upload, FolderOpened,
  DocumentChecked, ArrowUp, FolderAdd, Folder, Document,
} from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'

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
    ElMessage.error(`加载 FTP 服务端状态失败: ${formatError(e)}`)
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
    ElMessage.warning('请输入根目录路径')
    return
  }
  try {
    applyFilePayload(await invoke('set_root_dir', { dir }))
    config.rootDir = rootDirInput.value
    ElMessage.success('已切换 FTP 根目录并保存')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onImportFile() {
  try {
    const localPath = await pickOpenFile('选择要导入到 FTP 根目录的文件', '*.*')
    if (!localPath) return
    applyFilePayload(await invoke('import_file', { localPath, virtDir: currentVirtDir.value }))
    ElMessage.success('文件已导入')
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
    ElMessage.success(`已导出至: ${localPath}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onMakeDir() {
  try {
    const { value } = await ElMessageBox.prompt('请输入新目录名称', '新建目录', {
      inputValue: 'new_folder',
      inputValidator: (v) => (String(v || '').trim() ? true : '不能为空'),
    })
    applyFilePayload(await invoke('mkdir', { virtDir: currentVirtDir.value, name: value.trim() }))
    ElMessage.success('目录已创建')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onDeleteEntry(row) {
  try {
    const label = row.isDir ? `目录 "${row.name}" 及其下所有内容` : `文件 "${row.name}"`
    await ElMessageBox.confirm(`确认删除 ${label}？`, '确认删除', { type: 'warning' })
    applyFilePayload(await invoke('delete_entry', { virtPath: row.path, virtDir: currentVirtDir.value }))
    ElMessage.success('已删除')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onSeedDemoFiles() {
  try {
    applyFilePayload(await invoke('init_demo_files'))
    ElMessage.success('已生成示例文件 (readme.txt / config/device.json / logs/event.log / data/sample.bin)')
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
    ElMessage.success('配置已应用并保存至 ftp-server.json')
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
    ElMessage.success(`已保存配置: ${configPath.value}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReloadConfigFile() {
  try {
    applySnapshot(await invoke('load_config_file', { path: configPath.value.trim() }))
    await loadDir('/')
    ElMessage.success('已重新加载配置文件')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onBrowseConfigFile() {
  try {
    const p = await pickOpenFile('打开 FTP 服务端配置文件', '*.json')
    if (!p) return
    applySnapshot(await invoke('load_config_file', { path: p }))
    await loadDir('/')
    ElMessage.success(`已切换配置文件: ${p}`)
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
    ElMessage.success(`已另存为: ${p}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfigPath() {
  try {
    applySnapshot(await invoke('reset_config_path'))
    await loadDir('/')
    ElMessage.success('已恢复默认配置文件')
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
    <el-tab-pane :label="`文件根目录 (${serverFiles.length})`" name="files">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <span class="muted">根目录:</span>
            <el-input v-model="rootDirInput" class="mono" style="flex: 1; min-width: 260px" />
            <el-button @click="onApplyRootDir">切换目录并保存</el-button>
            <el-button :icon="Refresh" @click="loadDir(currentVirtDir)">刷新</el-button>
          </div>
          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
            <div class="toolbar-group">
              <el-button :icon="ArrowUp" :disabled="currentVirtDir === '/'" @click="onGoParent">上级</el-button>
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
              <el-button type="primary" :icon="Upload" @click="onImportFile">导入文件</el-button>
              <el-button :icon="FolderAdd" @click="onMakeDir">新建目录</el-button>
              <el-button @click="onSeedDemoFiles">生成示例文件</el-button>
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
            empty-text="当前目录为空，可点击“导入文件”、“新建目录”或“生成示例文件”"
            @row-dblclick="onEnterRow"
          >
            <el-table-column label="名称" min-width="240" class-name="mono">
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
            <el-table-column label="类型" width="76" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.isDir ? 'warning' : 'info'">{{ row.isDir ? '目录' : '文件' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="大小" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ row.isDir ? '-' : formatFileSize(row.size) }}</template>
            </el-table-column>
            <el-table-column prop="modifiedAt" label="修改时间" width="165" class-name="mono" />
            <el-table-column prop="perm" label="权限 (MLST)" width="105" align="center" class-name="mono" />
            <el-table-column label="操作" width="150" align="center">
              <template #default="{ row }">
                <el-button v-if="row.isDir" link type="primary" @click="loadDir(row.path)">进入</el-button>
                <el-button v-else link type="primary" :icon="Download" @click="onExportFile(row)">导出</el-button>
                <el-button link type="danger" @click="onDeleteEntry(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Connections & Stats -->
    <el-tab-pane label="连接与统计" name="conns">
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-label">活跃连接</div><div class="stat-val ok">{{ stats.activeConns }}</div></div>
        <div class="stat-card"><div class="stat-label">已登录会话</div><div class="stat-val ok">{{ stats.loggedInConns }}</div></div>
        <div class="stat-card"><div class="stat-label">控制命令</div><div class="stat-val">{{ stats.totalCommands }}</div></div>
        <div class="stat-card"><div class="stat-label">下载次数</div><div class="stat-val">{{ stats.totalDownloads }}</div></div>
        <div class="stat-card"><div class="stat-label">上传次数</div><div class="stat-val">{{ stats.totalUploads }}</div></div>
        <div class="stat-card"><div class="stat-label">发送流量</div><div class="stat-val">{{ formatFileSize(stats.bytesSent) }}</div></div>
        <div class="stat-card"><div class="stat-label">接收流量</div><div class="stat-val">{{ formatFileSize(stats.bytesRecv) }}</div></div>
        <div class="stat-card"><div class="stat-label">拒绝连接</div><div class="stat-val err">{{ stats.rejectedConns }}</div></div>
      </div>
      <div class="section-title">
        <span>已连接客户端 ({{ conns.length }})</span>
        <span v-if="listenAddr" class="muted mono">当前监听: {{ listenAddr }}</span>
      </div>
      <div class="table-scroll">
        <el-table :data="conns" height="100%" border stripe size="small" empty-text="暂无客户端连接">
          <el-table-column prop="id" label="ID" width="54" align="center" class-name="mono" />
          <el-table-column prop="remoteAddr" label="客户端地址" min-width="150" class-name="mono" />
          <el-table-column label="用户" width="100" class-name="mono">
            <template #default="{ row }">{{ row.username || '-' }}</template>
          </el-table-column>
          <el-table-column label="登录" width="70" align="center">
            <template #default="{ row }">
              <el-tag size="small" :type="row.loggedIn ? 'success' : 'info'">{{ row.loggedIn ? '已登录' : '未登录' }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="cwd" label="当前目录" min-width="120" class-name="mono" />
          <el-table-column prop="transferType" label="TYPE" width="60" align="center" class-name="mono" />
          <el-table-column prop="dataMode" label="数据模式" width="84" align="center" class-name="mono" />
          <el-table-column prop="connectedAt" label="连接时间" width="86" class-name="mono" />
          <el-table-column prop="lastActive" label="最后活动" width="86" class-name="mono" />
          <el-table-column prop="commands" label="命令" width="66" align="right" class-name="mono" />
          <el-table-column label="发/收" width="130" align="right" class-name="mono">
            <template #default="{ row }">{{ formatFileSize(row.bytesSent) }} / {{ formatFileSize(row.bytesRecv) }}</template>
          </el-table-column>
          <el-table-column label="操作" width="68" align="center">
            <template #default="{ row }">
              <el-button type="danger" link @click="onDisconnectConn(row.id)">断开</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </el-tab-pane>

    <!-- Tab 3: Accounts & Permissions -->
    <el-tab-pane :label="`账号与权限 (${config.users.length})`" name="users">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px; height: 100%">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px">
            <div class="toolbar-group">
              <el-switch v-model="config.allowAnonymous" active-text="允许匿名登录 (anonymous / ftp)" />
              <el-switch v-model="config.anonymousWrite" :disabled="!config.allowAnonymous" active-text="允许匿名写入/删除" />
            </div>
            <div class="toolbar-group">
              <el-button :icon="Plus" @click="addUser">新增账号</el-button>
              <el-button type="primary" :icon="DocumentChecked" @click="onApplyConfig">应用并保存</el-button>
            </div>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="config.users" height="100%" border stripe size="small" empty-text="暂无自定义账号">
            <el-table-column label="启用" width="58" align="center">
              <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
            </el-table-column>
            <el-table-column label="用户名" width="140">
              <template #default="{ row }"><el-input v-model="row.username" class="mono" /></template>
            </el-table-column>
            <el-table-column label="密码" width="160">
              <template #default="{ row }"><el-input v-model="row.password" show-password class="mono" /></template>
            </el-table-column>
            <el-table-column label="虚拟主目录" min-width="150">
              <template #default="{ row }"><el-input v-model="row.homeDir" placeholder="/" class="mono" /></template>
            </el-table-column>
            <el-table-column label="读取 (R)" width="82" align="center">
              <template #default="{ row }"><el-checkbox v-model="row.canRead" /></template>
            </el-table-column>
            <el-table-column label="写入 (W)" width="82" align="center">
              <template #default="{ row }"><el-checkbox v-model="row.canWrite" /></template>
            </el-table-column>
            <el-table-column label="删除 (D)" width="82" align="center">
              <template #default="{ row }"><el-checkbox v-model="row.canDelete" /></template>
            </el-table-column>
            <el-table-column label="操作" width="60" align="center">
              <template #default="{ $index }">
                <el-button :icon="Delete" type="danger" link @click="config.users.splice($index, 1)" />
              </template>
            </el-table-column>
          </el-table>
        </div>
        <div class="muted" style="font-size: 11px">
          提示：PASS 密码在报文日志中会自动脱敏为 <span class="mono">******</span>；虚拟主目录相对 FTP 根目录沙箱隔离，防止 <span class="mono">../</span> 越权访问。
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: Service Config -->
    <el-tab-pane label="服务配置" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>配置文件</span>
            <span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (ftp-server.json)，启动不存在自动生成</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 280px" />
            <el-button type="primary" :icon="DocumentChecked" @click="onSaveConfigFile">保存</el-button>
            <el-button :icon="Refresh" @click="onReloadConfigFile">重新加载</el-button>
            <el-button :icon="FolderOpened" @click="onBrowseConfigFile">打开其他配置</el-button>
            <el-button :icon="Download" @click="onSaveAsConfigFile">另存为</el-button>
            <el-button @click="onResetConfigPath">恢复默认</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px">默认路径：{{ defaultConfigPath }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">监听、被动端口池与连接参数</div>
          <el-form label-width="145px" style="max-width: 820px">
            <el-row :gutter="16">
              <el-col :span="12">
                <el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" class="mono" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="传输层协议"><el-select model-value="TCP" :disabled="running" style="width: 110px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="控制端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="PASV 通告 IP">
                  <el-input v-model="config.passiveHost" placeholder="留空自动使用控制连接本地 IP" class="mono" />
                </el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="最大并发连接"><el-input-number v-model="config.maxConnections" :min="1" :max="256" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="被动端口最小值"><el-input-number v-model="config.passivePortMin" :min="0" :max="65535" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="被动端口最大值"><el-input-number v-model="config.passivePortMax" :min="0" :max="65535" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="空闲超时 (秒)"><el-input-number v-model="config.idleTimeoutSec" :min="10" :max="86400" /></el-form-item>
              </el-col>
              <el-col :span="12">
                <el-form-item label="数据通道超时 (秒)"><el-input-number v-model="config.dataTimeoutSec" :min="2" :max="600" /></el-form-item>
              </el-col>
            </el-row>
            <el-form-item label="欢迎语 (220)">
              <el-input v-model="config.welcomeMessage" class="mono" />
            </el-form-item>
            <el-form-item label="IP 访问控制白名单">
              <div style="display: flex; flex-direction: column; gap: 6px; width: 100%">
                <el-switch v-model="config.ipWhitelistEnabled" active-text="启用白名单" />
                <el-input v-if="config.ipWhitelistEnabled" v-model="whitelistText" type="textarea" :rows="3" class="mono" placeholder="每行一个 IP 或 CIDR" />
              </div>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">应用配置并保存</el-button>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
