<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Download, Upload, FolderOpened, Close } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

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
    const p = await pickOpenFile(tr('选择要上传的本地文件', 'Select local file to upload'), '*')
    if (p) {
      putForm.localPath = p
      if (!putForm.remoteName) putForm.remoteName = p.split(/[\\/]/).pop()
    }
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function doGet() {
  if (!getForm.remoteName.trim()) return ElMessage.warning(tr('请输入远端文件名', 'Please enter remote filename'))
  busy.value = true
  try {
    const r = await invoke('get', { remoteName: getForm.remoteName.trim(), mode: config.mode, dstPath: getForm.dstPath.trim() })
    applySnap(r, false)
    ElMessage.success(tr(`下载完成: ${r.size} B (blk=${r.transfer?.blkSize}, win=${r.transfer?.windowSize})`, `Download complete: ${r.size} B (blk=${r.transfer?.blkSize}, win=${r.transfer?.windowSize})`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doPut() {
  if (!putForm.localPath.trim()) return ElMessage.warning(tr('请先选择本地文件', 'Please select a local file first'))
  busy.value = true
  try {
    const r = await invoke('put', { localPath: putForm.localPath.trim(), remoteName: putForm.remoteName.trim(), mode: config.mode })
    applySnap(r, false)
    ElMessage.success(tr(`上传完成: ${r.transfer?.bytes} B (blk=${r.transfer?.blkSize}, win=${r.transfer?.windowSize})`, `Upload complete: ${r.transfer?.bytes} B (blk=${r.transfer?.blkSize}, win=${r.transfer?.windowSize})`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function cancelTx() { try { applySnap(await invoke('cancel'), false) } catch {} }
async function sendRaw() {
  try { applySnap(await invoke('send_raw', { hex: rawHex.value }), false); ElMessage.success(tr('原始报文已发送', 'Raw packet sent')) }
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
        <span class="status-pill" :class="{ running }"><span class="dot"></span>{{ running ? tr('TFTP 客户端就绪', 'TFTP Client Ready') : tr('已停止', 'Stopped') }}</span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
      <el-form inline label-width="102px" style="margin-top: 8px">
        <el-form-item :label="tr('目标地址', 'Target Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 138px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="udp" label="UDP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 92px" /></el-form-item>
        <el-form-item :label="tr('传输模式', 'Mode')">
          <el-select v-model="config.mode" style="width: 136px">
            <el-option value="octet" :label="tr('octet (二进制)', 'octet (Binary)')" />
            <el-option value="netascii" :label="tr('netascii (文本)', 'netascii (Text)')" />
          </el-select>
        </el-form-item>
        <el-form-item :label="tr('选项扩展', 'Options')"><el-checkbox v-model="config.useOptions" title="RFC 2347/2348/2349/7440" /></el-form-item>
        <template v-if="config.useOptions">
          <el-form-item label="blksize"><el-input-number v-model="config.blkSize" :min="8" :max="65464" :controls="false" style="width: 72px" /></el-form-item>
          <el-form-item label="window"><el-input-number v-model="config.windowSize" :min="1" :max="65535" :controls="false" style="width: 64px" /></el-form-item>
          <el-form-item label="timeout(s)"><el-input-number v-model="config.timeoutSec" :min="1" :max="255" :controls="false" style="width: 56px" /></el-form-item>
          <el-form-item label="tsize"><el-checkbox v-model="config.sendTSize" /></el-form-item>
          <el-form-item :label="tr('自动回退', 'Fallback')"><el-checkbox v-model="config.fallbackNoOption" :title="tr('服务端拒绝选项时回退 RFC 1350 标准请求', 'Fall back to standard RFC 1350 request if server rejects options')" /></el-form-item>
        </template>
      </el-form>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
      <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 8px">
        <span class="muted" style="width: 64px">{{ tr('下载', 'Download') }}</span>
        <el-input v-model="getForm.remoteName" :placeholder="tr('远端文件名（如 README.txt / sample_1k.bin）', 'Remote filename (e.g. README.txt / sample_1k.bin)')" class="mono" style="width: 240px" />
        <el-input v-model="getForm.dstPath" :placeholder="tr('保存路径（可选，留空仅校验传输）', 'Save path (optional, empty = verify only)')" class="mono" style="flex: 1; min-width: 180px" />
        <el-button :icon="FolderOpened" @click="pickSave">{{ tr('另存为', 'Save As') }}</el-button>
        <el-button type="primary" :icon="Download" :loading="busy" :disabled="!running" @click="doGet">{{ tr('RRQ 下载', 'RRQ GET') }}</el-button>
        <el-button :icon="Close" :disabled="!busy" @click="cancelTx">{{ tr('取消', 'Cancel') }}</el-button>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
        <span class="muted" style="width: 64px">{{ tr('上传', 'Upload') }}</span>
        <el-input v-model="putForm.localPath" :placeholder="tr('选择本地文件', 'Select local file')" class="mono" style="flex: 1; min-width: 180px" />
        <el-button :icon="FolderOpened" @click="pickLocal">{{ tr('选择文件', 'Choose File') }}</el-button>
        <el-input v-model="putForm.remoteName" :placeholder="tr('远端保存名', 'Remote filename')" class="mono" style="width: 180px" />
        <el-button type="success" :icon="Upload" :loading="busy" :disabled="!running" @click="doPut">{{ tr('WRQ 上传', 'WRQ PUT') }}</el-button>
      </div>
    </div>

    <div class="section-card" style="flex: 1; min-height: 0; margin-bottom: 0; display: flex; flex-direction: column">
      <div class="section-title"><span>{{ tr('传输记录（', 'Transfer History (') }}{{ transfers.length }}{{ tr('）', ')') }}</span></div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="transfers" height="100%" border stripe size="small" :empty-text="tr('执行 RRQ 下载或 WRQ 上传后显示记录', 'Records appear after running RRQ download or WRQ upload')">
          <el-table-column prop="direction" :label="tr('方向', 'Direction')" width="108" align="center" />
          <el-table-column prop="filename" :label="tr('文件名', 'Filename')" min-width="150" class-name="mono" />
          <el-table-column prop="mode" :label="tr('模式', 'Mode')" width="84" align="center" class-name="mono" />
          <el-table-column :label="tr('协商 (blk/win/s)', 'Neg (blk/win/s)')" width="136" align="center" class-name="mono">
            <template #default="{ row }">{{ row.blkSize }}/{{ row.windowSize }}/{{ row.timeoutSec }}</template>
          </el-table-column>
          <el-table-column :label="tr('字节', 'Bytes')" width="125" align="right" class-name="mono">
            <template #default="{ row }">{{ row.totalSize ? `${row.bytes}/${row.totalSize}` : row.bytes }}</template>
          </el-table-column>
          <el-table-column prop="status" :label="tr('状态', 'Status')" width="102" align="center">
            <template #default="{ row }"><el-tag :type="statusTag(row.status)" size="small">{{ mapStatus(row.status) }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="error" :label="tr('错误 / 说明', 'Error / Info')" min-width="160">
            <template #default="{ row }"><span style="white-space: normal; word-break: break-all; color: var(--el-color-danger)">{{ row.error || '' }}</span></template>
          </el-table-column>
          <el-table-column prop="updatedAt" :label="tr('时间', 'Time')" width="86" class-name="mono" />
        </el-table>
      </div>
      <div style="display: flex; gap: 8px; margin-top: 8px">
        <el-input v-model="rawHex" class="mono" :placeholder="tr('自定义原始 TFTP UDP 报文 HEX', 'Custom raw TFTP UDP packet HEX')" />
        <el-button :disabled="!running" @click="sendRaw">{{ tr('发送原始帧', 'Send Raw Frame') }}</el-button>
      </div>
    </div>
  </div>
</template>
