<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Download, Upload, FolderOpened, Close } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '127.0.0.1',
  port: 69,
  transport: 'udp',
  mode: 'octet',
  useOptions: true,
  blkSize: 1468,
  timeoutSec: 2,
  sendTSize: true,
  windowSize: 4,
  maxRetries: 5,
  fallbackNoOption: true,
})

const status = reactive({ state: 'stopped', lastError: '', totalTx: 0, totalRx: 0, totalErr: 0 })
const transfers = ref([])
const getForm = reactive({ remoteName: 'README.txt', dstPath: '' })
const putForm = reactive({ localPath: '', remoteName: '' })
const rawHex = ref('')
const busy = ref(false)

function buildConfigPayload() {
  return {
    ...config,
    transport: 'udp',
    port: Number(config.port) || 69,
    blkSize: Number(config.blkSize) || 512,
    timeoutSec: Number(config.timeoutSec) || 2,
    windowSize: Number(config.windowSize) || 1,
    maxRetries: Number(config.maxRetries) || 5,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.transfers)) transfers.value = s.transfers
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function pickSave() {
  try {
    const p = await pickSaveFile(getForm.remoteName || 'download.bin', '*')
    if (p) getForm.dstPath = p
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function pickLocal() {
  try {
    const p = await pickOpenFile('选择要上传的本地文件', '*')
    if (p) {
      putForm.localPath = p
      if (!putForm.remoteName) putForm.remoteName = p.split(/[\\/]/).pop()
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doGet() {
  if (!getForm.remoteName.trim()) return ElMessage.warning('请输入远端文件名')
  busy.value = true
  try {
    const r = await invoke('get', { remoteName: getForm.remoteName.trim(), mode: config.mode, dstPath: getForm.dstPath.trim() })
    applySnap(r, false)
    ElMessage.success(`下载完成: ${r.size} B (blk=${r.transfer?.blkSize}, win=${r.transfer?.windowSize})`)
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doPut() {
  if (!putForm.localPath.trim()) return ElMessage.warning('请先选择本地文件')
  busy.value = true
  try {
    const r = await invoke('put', { localPath: putForm.localPath.trim(), remoteName: putForm.remoteName.trim(), mode: config.mode })
    applySnap(r, false)
    ElMessage.success(`上传完成: ${r.transfer?.bytes} B (blk=${r.transfer?.blkSize}, win=${r.transfer?.windowSize})`)
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function cancelTx() { try { applySnap(await invoke('cancel'), false) } catch {} }
async function sendRaw() {
  try { applySnap(await invoke('send_raw', { hex: rawHex.value }), false); ElMessage.success('原始报文已发送') }
  catch (e) { ElMessage.error(formatError(e)) }
}

function statusTag(st) {
  return { '完成': 'success', '进行中': 'warning', '失败': 'danger' }[st] || 'info'
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('tftp:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running }"><span class="dot"></span>{{ running ? 'TFTP 客户端就绪' : '已停止' }}</span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
      <el-form inline label-width="80px" style="margin-top: 8px">
        <el-form-item label="目标地址"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 138px" /></el-form-item>
        <el-form-item label="传输层">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="udp" label="UDP" /></el-select>
        </el-form-item>
        <el-form-item label="端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item label="传输模式">
          <el-select v-model="config.mode" style="width: 112px">
            <el-option value="octet" label="octet (二进制)" />
            <el-option value="netascii" label="netascii (文本)" />
          </el-select>
        </el-form-item>
        <el-form-item label="选项扩展"><el-checkbox v-model="config.useOptions" title="RFC 2347/2348/2349/7440" /></el-form-item>
        <template v-if="config.useOptions">
          <el-form-item label="blksize"><el-input-number v-model="config.blkSize" :min="8" :max="65464" :controls="false" style="width: 72px" /></el-form-item>
          <el-form-item label="window"><el-input-number v-model="config.windowSize" :min="1" :max="65535" :controls="false" style="width: 64px" /></el-form-item>
          <el-form-item label="timeout(s)"><el-input-number v-model="config.timeoutSec" :min="1" :max="255" :controls="false" style="width: 56px" /></el-form-item>
          <el-form-item label="tsize"><el-checkbox v-model="config.sendTSize" /></el-form-item>
          <el-form-item label="自动回退"><el-checkbox v-model="config.fallbackNoOption" title="服务端拒绝选项时回退 RFC 1350 标准请求" /></el-form-item>
        </template>
      </el-form>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
      <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
        <span class="muted" style="width: 52px">下载</span>
        <el-input v-model="getForm.remoteName" placeholder="远端文件名（如 README.txt / sample_1k.bin）" class="mono" style="width: 220px" />
        <el-input v-model="getForm.dstPath" placeholder="保存路径（可选，留空仅校验传输）" class="mono" style="flex: 1; min-width: 180px" />
        <el-button :icon="FolderOpened" @click="pickSave">另存为</el-button>
        <el-button type="primary" :icon="Download" :loading="busy" :disabled="!running" @click="doGet">RRQ 下载</el-button>
        <el-button :icon="Close" :disabled="!busy" @click="cancelTx">取消</el-button>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
        <span class="muted" style="width: 52px">上传</span>
        <el-input v-model="putForm.localPath" placeholder="选择本地文件" class="mono" style="flex: 1; min-width: 180px" />
        <el-button :icon="FolderOpened" @click="pickLocal">选择文件</el-button>
        <el-input v-model="putForm.remoteName" placeholder="远端保存名" class="mono" style="width: 180px" />
        <el-button type="success" :icon="Upload" :loading="busy" :disabled="!running" @click="doPut">WRQ 上传</el-button>
      </div>
    </div>

    <div class="section-card" style="flex: 1; min-height: 0; margin-bottom: 0; display: flex; flex-direction: column">
      <div class="section-title"><span>传输记录（{{ transfers.length }}）</span></div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="transfers" height="100%" border stripe size="small" empty-text="执行 RRQ 下载或 WRQ 上传后显示记录">
          <el-table-column prop="direction" label="方向" width="102" align="center" />
          <el-table-column prop="filename" label="文件名" min-width="150" class-name="mono" />
          <el-table-column prop="mode" label="模式" width="84" align="center" class-name="mono" />
          <el-table-column label="协商 (blk/win/s)" width="130" align="center" class-name="mono">
            <template #default="{ row }">{{ row.blkSize }}/{{ row.windowSize }}/{{ row.timeoutSec }}</template>
          </el-table-column>
          <el-table-column label="字节" width="125" align="right" class-name="mono">
            <template #default="{ row }">{{ row.totalSize ? `${row.bytes}/${row.totalSize}` : row.bytes }}</template>
          </el-table-column>
          <el-table-column prop="status" label="状态" width="76" align="center">
            <template #default="{ row }"><el-tag :type="statusTag(row.status)" size="small">{{ row.status }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="error" label="错误 / 说明" min-width="160">
            <template #default="{ row }"><span style="white-space: normal; word-break: break-all; color: var(--el-color-danger)">{{ row.error || '' }}</span></template>
          </el-table-column>
          <el-table-column prop="updatedAt" label="时间" width="86" class-name="mono" />
        </el-table>
      </div>
      <div style="display: flex; gap: 8px; margin-top: 8px">
        <el-input v-model="rawHex" class="mono" placeholder="自定义原始 TFTP UDP 报文 HEX" />
        <el-button :disabled="!running" @click="sendRaw">发送原始帧</el-button>
      </div>
    </div>
  </div>
</template>
