<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Promotion, Search, Download, FolderOpened } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })
const tab = ref('link')

const config = reactive({
  host: '127.0.0.1',
  port: 2404,
  transport: 'tcp',
  defaultDevAddr: 1,
  defaultCpu: 0,
  defaultSettingGroup: 31,
  t0: 10,
  t1: 15,
  t2: 10,
  t3: 20,
  k: 12,
  w: 8,
  autoStartDt: true,
  autoGi: false,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  dataActive: false,
  remoteAddr: '',
  sendSeq: 0,
  recvSeq: 0,
  lastError: '',
  totalTx: 0,
  totalRx: 0,
  totalEv: 0,
  totalErr: 0,
})

const points = ref([])
const events = ref([])
const groups = ref([])
const genericRows = ref([])
const distFiles = ref([])
const genFiles = ref([])
const historyRows = ref([])
const lastDownload = ref(null)

const giForm = reactive({ devAddr: 1, scn: 1, rawHex: '68 04 00 43 00 00 00', cancelType: 13 })
const genForm = reactive({ devAddr: 1, inf: 0xF0, group: 11, entry: 1, kod: 0x01 })
const writeForm = reactive({ devAddr: 1, group: 11, entry: 1, valueKind: 'float', floatVal: 4.5, uintVal: 1, strVal: '', twoStep: true })
const fileForm = reactive({ distInf: 0, distName: '20260416143025123', distStartPos: 0, distDevNo: 0, genPattern: '*', genName: 'setting_backup.xml', genStartPos: 0, saveDir: '' })
const histForm = reactive({ devAddr: 1, inf: 0, eventType: 0xFF, startTime: '', endTime: '' })

const statusLabel = computed(() => ({
  active: tr('已激活 (STARTDT)', 'Active (STARTDT)'),
  connected: tr('已连接 (未激活)', 'Connected (Inactive)'),
  reconnecting: tr('重连中', 'Reconnecting'),
  disconnected: tr('已断开', 'Disconnected'),
}[status.state] || tr('未连接', 'Disconnected')))

function buildConfigPayload() {
  return { ...config, transport: 'tcp', port: Number(config.port) || 2404 }
}
defineExpose({ buildConfigPayload })

function applySnap(s) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.points)) points.value = s.points
  if (Array.isArray(s.events)) events.value = s.events
  if (Array.isArray(s.groups)) groups.value = s.groups
  if (Array.isArray(s.genericRows)) genericRows.value = s.genericRows
  if (Array.isArray(s.distFiles)) distFiles.value = s.distFiles
  if (Array.isArray(s.genFiles)) genFiles.value = s.genFiles
  if (Array.isArray(s.history)) historyRows.value = s.history
  if (s.lastDownload !== undefined) lastDownload.value = s.lastDownload
}

async function runCmd(method, params, okMsg) {
  try {
    const r = await invoke(method, params || {})
    if (r?.ok === false) {
      ElMessage.error(r.error || tr('操作失败', 'Operation failed'))
      return
    }
    applySnap(r?.snapshot || r)
    if (okMsg) ElMessage.success(okMsg)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function loadSnapshot(withCfg = false) {
  try {
    const s = await invoke('get_snapshot')
    if (withCfg && s?.config) Object.assign(config, s.config)
    applySnap(s)
  } catch {}
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('qgdw273:client', (p) => applySnap(p)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running: status.connected, warn: status.state === 'reconnecting' }">
          <span class="dot"></span>{{ statusLabel }}
        </span>
        <span class="muted mono" style="font-size: 12px">V(S)={{ status.sendSeq }} V(R)={{ status.recvSeq }} TX={{ status.totalTx }} RX={{ status.totalRx }}</span>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
        <el-button size="small" :icon="Refresh" :disabled="!running" @click="runCmd('reconnect', null, tr('重连成功', 'Reconnected'))">{{ tr('重连', 'Reconnect') }}</el-button>
      </div>
      <el-form inline label-width="102px" style="margin-top: 8px">
        <el-form-item :label="tr('子站地址', 'Substation IP')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 125px" /></el-form-item>
        <el-form-item :label="tr('端口', 'Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 100px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="tcp" label="TCP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('默认装置', 'Default Dev')"><el-input-number v-model="config.defaultDevAddr" :min="0" :max="254" style="width: 82px" /></el-form-item>
        <el-form-item :label="tr('CPU/定值区', 'CPU/Group')">
          <el-input-number v-model="config.defaultCpu" :min="0" :max="7" :controls="false" style="width: 48px" />
          <span style="margin: 0 3px">/</span>
          <el-input-number v-model="config.defaultSettingGroup" :min="0" :max="31" :controls="false" style="width: 52px" />
        </el-form-item>
        <el-form-item :label="tr('自动激活', 'Auto STARTDT')"><el-switch v-model="config.autoStartDt" /></el-form-item>
        <el-form-item :label="tr('自动重连', 'Auto Reconnect')"><el-checkbox v-model="config.autoReconnect" /></el-form-item>
        <el-form-item :label="tr('间隔(ms)', 'Interval(ms)')"><el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" style="width: 100px" /></el-form-item>
      </el-form>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('链路与总召', 'Link & Interrogation')" name="link">
        <div class="section-card">
          <div class="toolbar-group" style="flex-wrap: wrap; gap: 8px">
            <el-button type="primary" :disabled="!running" @click="runCmd('start_dt', null, tr('STARTDT 已确认', 'STARTDT confirmed'))">{{ tr('STARTDT 激活', 'STARTDT Activate') }}</el-button>
            <el-button :disabled="!running" @click="runCmd('stop_dt', null, tr('STOPDT 已确认', 'STOPDT confirmed'))">{{ tr('STOPDT 停止', 'STOPDT Stop') }}</el-button>
            <el-button :disabled="!running" @click="runCmd('test_fr', null, tr('TESTFR 应答正常', 'TESTFR reply OK'))">{{ tr('TESTFR 心跳', 'TESTFR Heartbeat') }}</el-button>
            <el-button :disabled="!running" @click="runCmd('time_sync', {}, tr('ASDU6 广播对时已确认', 'ASDU6 time sync confirmed'))">{{ tr('ASDU6 广播对时', 'ASDU6 Time Sync') }}</el-button>
            <el-input-number v-model="giForm.devAddr" :min="0" :max="254" style="width: 90px" />
            <el-button type="success" :disabled="!running" @click="runCmd('general_interrogation', { devAddr: giForm.devAddr, scn: giForm.scn }, tr('总召唤完成', 'General interrogation complete'))">{{ tr('ASDU7 总召 (0=子站)', 'ASDU7 GI (0=Substation)') }}</el-button>
            <el-button type="warning" :disabled="!running" @click="runCmd('cancel_op', { asduType: giForm.cancelType }, tr('已下发取消命令 COT=0xFC', 'Cancel sent (COT=0xFC)'))">{{ tr('取消召唤(0xFC)', 'Cancel (0xFC)') }}</el-button>
          </div>
          <div style="display: flex; gap: 8px; margin-top: 8px">
            <el-input v-model="giForm.rawHex" class="mono" :placeholder="tr('自定义 APDU HEX (如 68 04 00 43 00 00 00)', 'Custom APDU HEX (e.g. 68 04 00 43 00 00 00)')" />
            <el-button :icon="Promotion" :disabled="!running" @click="runCmd('send_raw', { hex: giForm.rawHex }, tr('原始帧已发送', 'Raw frame sent'))">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
          </div>
        </div>
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 10px">
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('双点状态量 (ASDU42 / ASDU1)', 'Double-Point Status (ASDU42 / ASDU1)') }}</span></div>
            <el-table :data="points" border stripe size="small" max-height="240" :empty-text="tr('暂无状态量，请执行总召唤', 'No status points; run GI first')">
              <el-table-column prop="devAddr" :label="tr('装置', 'Dev')" width="60" align="center" class-name="mono" />
              <el-table-column prop="fun" label="FUN" width="60" align="center" class-name="mono" />
              <el-table-column prop="inf" label="INF" width="60" align="center" class-name="mono" />
              <el-table-column prop="dpiText" :label="tr('双点状态', 'DPI State')" min-width="140" />
              <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="100" class-name="mono" />
            </el-table>
          </div>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title"><span>{{ tr('事件通知 (ASDU1/2/4/10/11/12/105)', 'Event Notices (ASDU1/2/4/10/11/12/105)') }}</span></div>
            <el-table :data="events" border stripe size="small" max-height="240" :empty-text="tr('暂无主动上送事件', 'No incoming events')">
              <el-table-column prop="time" :label="tr('时间', 'Time')" width="96" class-name="mono" />
              <el-table-column prop="type" label="ASDU" width="76" class-name="mono" />
              <el-table-column prop="cot" label="COT" width="120" />
              <el-table-column prop="summary" :label="tr('详情', 'Details')" min-width="200">
                <template #default="{ row }"><span style="white-space: normal; word-break: break-all">{{ row.summary }}</span></template>
              </el-table-column>
            </el-table>
          </div>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('通用分类与定值', 'Generic & Settings')" name="generic">
        <div class="section-card">
          <div class="section-title"><span>{{ tr('ASDU21 通用分类读（配置 / 模拟量 / 定值 / 软压板 / 故障量）', 'ASDU21 Generic Read (Config / Analogs / Settings / Straps / Faults)') }}</span></div>
          <el-form inline label-width="92px">
            <el-form-item :label="tr('装置地址', 'Dev Addr')"><el-input-number v-model="genForm.devAddr" :min="0" :max="254" style="width: 88px" /></el-form-item>
            <el-form-item :label="tr('命令 INF', 'Cmd INF')">
              <el-select v-model="genForm.inf" style="width: 215px">
                <el-option :value="0xF0" :label="tr('0xF0 读全部组标题', '0xF0 Read All Group Titles')" />
                <el-option :value="0xF1" :label="tr('0xF1 读整组条目', '0xF1 Read Whole Group')" />
                <el-option :value="0xF3" :label="tr('0xF3 读单条目目录(ASDU11)', '0xF3 Read Entry Dir (ASDU11)')" />
                <el-option :value="0xF4" :label="tr('0xF4 读单条目', '0xF4 Read Single Entry')" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('组号', 'Group')"><el-input-number v-model="genForm.group" :min="0" :max="255" style="width: 82px" /></el-form-item>
            <el-form-item :label="tr('条目', 'Entry')"><el-input-number v-model="genForm.entry" :min="0" :max="255" style="width: 82px" /></el-form-item>
            <el-form-item label="KOD">
              <el-select v-model="genForm.kod" style="width: 195px">
                <el-option :value="0x01" :label="tr('0x01 实际值', '0x01 Actual Value')" />
                <el-option :value="0x0A" :label="tr('0x0A 描述', '0x0A Description')" />
                <el-option :value="0x67" :label="tr('0x67 属性结构', '0x67 Attribute Struct')" />
                <el-option :value="0xA8" :label="tr('0xA8 子站数据库定值', '0xA8 Substation DB Setting')" />
              </el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="Search" :disabled="!running" @click="runCmd('read_generic', { ...genForm }, tr('读取完成', 'Read complete'))">{{ tr('读取', 'Read') }}</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div class="section-card">
          <div class="section-title"><span>{{ tr('ASDU10 修改定值 / 切换定值区 / 压板投退（INF=0xF9 预置 → 0xFA 执行）', 'ASDU10 Write Setting / Switch Group / Strap (INF=0xF9 Select → 0xFA Execute)') }}</span></div>
          <el-form inline label-width="92px">
            <el-form-item :label="tr('装置', 'Dev')"><el-input-number v-model="writeForm.devAddr" :min="0" :max="254" style="width: 80px" /></el-form-item>
            <el-form-item :label="tr('组/条目', 'Grp/Entry')">
              <el-input-number v-model="writeForm.group" :min="0" :max="255" :controls="false" style="width: 52px" />
              <span style="margin: 0 3px">/</span>
              <el-input-number v-model="writeForm.entry" :min="0" :max="255" :controls="false" style="width: 52px" />
            </el-form-item>
            <el-form-item :label="tr('类型', 'Type')">
              <el-select v-model="writeForm.valueKind" style="width: 112px">
                <el-option value="float" :label="tr('浮点', 'Float')" />
                <el-option value="uint" :label="tr('无符号整数', 'Unsigned Int')" />
                <el-option value="dpi" :label="tr('DPI压板', 'DPI Strap')" />
                <el-option value="string" :label="tr('字符串', 'String')" />
              </el-select>
            </el-form-item>
            <el-form-item v-if="writeForm.valueKind === 'float'" :label="tr('数值', 'Value')"><el-input-number v-model="writeForm.floatVal" :precision="3" style="width: 110px" /></el-form-item>
            <el-form-item v-else-if="writeForm.valueKind === 'string'" :label="tr('文本', 'Text')"><el-input v-model="writeForm.strVal" style="width: 140px" /></el-form-item>
            <el-form-item v-else :label="tr('数值', 'Value')"><el-input-number v-model="writeForm.uintVal" :min="0" style="width: 110px" /></el-form-item>
            <el-form-item><el-checkbox v-model="writeForm.twoStep">{{ tr('预置后立即执行', 'Select then execute') }}</el-checkbox></el-form-item>
            <el-form-item>
              <el-button type="warning" :disabled="!running" @click="runCmd('write_setting', { ...writeForm }, writeForm.twoStep ? tr('预置并执行成功', 'Select & execute succeeded') : tr('预置写确认 COT=44', 'Select confirmed (COT=44)'))">{{ tr('下发修改', 'Write Setting') }}</el-button>
              <el-button :disabled="!running" @click="runCmd('execute_write', { devAddr: writeForm.devAddr }, tr('执行写确认 COT=40', 'Execute confirmed (COT=40)'))">{{ tr('仅执行(0xFA)', 'Execute Only (0xFA)') }}</el-button>
            </el-form-item>
          </el-form>
        </div>

        <div style="display: grid; grid-template-columns: 280px 1fr; gap: 10px">
          <el-table :data="groups" border stripe size="small" max-height="220" :empty-text="tr('先执行 F0 读组标题', 'Run F0 to read group titles')">
            <el-table-column prop="group" :label="tr('组', 'Grp')" width="52" align="center" class-name="mono" />
            <el-table-column prop="title" :label="tr('组标题', 'Group Title')" min-width="140" />
          </el-table>
          <el-table :data="genericRows" border stripe size="small" max-height="220" :empty-text="tr('暂无通用分类数据', 'No generic data')">
            <el-table-column prop="group" :label="tr('组', 'Grp')" width="48" align="center" class-name="mono" />
            <el-table-column prop="entry" :label="tr('项', 'Item')" width="52" align="center" class-name="mono" />
            <el-table-column prop="kod" label="KOD" width="120" />
            <el-table-column prop="dataType" :label="tr('数据类型', 'Data Type')" width="125" />
            <el-table-column prop="value" :label="tr('数值 / 结构', 'Value / Struct')" min-width="220">
              <template #default="{ row }"><span class="mono" style="white-space: pre-wrap; word-break: break-all">{{ row.value }}</span></template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('录波与一般文件', 'Disturbance & Files')" name="files">
        <div class="section-card">
          <div class="section-title"><span>{{ tr('录波文件（ASDU15→16 列表 / ASDU13→14 下载与断点续传）', 'Disturbance Files (ASDU15→16 list / ASDU13→14 resumable download)') }}</span></div>
          <el-form inline label-width="96px">
            <el-form-item :label="tr('来源 INF', 'Source INF')">
              <el-select v-model="fileForm.distInf" style="width: 175px">
                <el-option :value="0" :label="tr('0 子站本地录波', '0 Substation Local')" />
                <el-option :value="1" :label="tr('1 本地简化录波', '1 Local Brief')" />
                <el-option :value="2" :label="tr('2 直接从装置', '2 Direct from IED')" />
              </el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="FolderOpened" :disabled="!running" @click="runCmd('list_dist_files', { inf: fileForm.distInf }, tr('录波列表查询完成', 'Disturbance list loaded'))">{{ tr('查询录波列表', 'List Disturbance') }}</el-button>
            </el-form-item>
            <el-form-item :label="tr('文件名', 'File Name')"><el-input v-model="fileForm.distName" class="mono" style="width: 175px" /></el-form-item>
            <el-form-item :label="tr('起始偏移', 'Start Pos')"><el-input-number v-model="fileForm.distStartPos" :min="0" style="width: 100px" /></el-form-item>
            <el-form-item>
              <el-button type="success" :icon="Download" :disabled="!running" @click="runCmd('download_dist_file', { inf: fileForm.distInf, fileName: fileForm.distName, startPos: fileForm.distStartPos, deviceFileNo: fileForm.distDevNo, saveDir: fileForm.saveDir }, tr('录波文件下载完成', 'Disturbance file downloaded'))">{{ tr('召唤录波', 'Download') }}</el-button>
            </el-form-item>
          </el-form>
          <el-table :data="distFiles" border stripe size="small" max-height="130" :empty-text="tr('暂无录波文件列表', 'No disturbance files')">
            <el-table-column prop="fileName" :label="tr('录波文件名(无扩展名)', 'File Name (no ext)')" min-width="190" class-name="mono" />
            <el-table-column prop="fileSize" :label="tr('总字节', 'Bytes')" width="90" align="right" class-name="mono" />
            <el-table-column prop="deviceFileNo" :label="tr('装置编号', 'Dev File#')" width="92" align="center" class-name="mono" />
            <el-table-column prop="faultSummary" :label="tr('故障概要', 'Fault Summary')" min-width="180" />
            <el-table-column prop="time" :label="tr('故障时间', 'Fault Time')" width="175" class-name="mono" />
          </el-table>
        </div>

        <div class="section-card">
          <div class="section-title"><span>{{ tr('一般文件（ASDU101→102 通配查询 / ASDU103→104 下载与断点续传）', 'General Files (ASDU101→102 wildcard list / ASDU103→104 resumable download)') }}</span></div>
          <el-form inline label-width="96px">
            <el-form-item :label="tr('通配符', 'Wildcard')"><el-input v-model="fileForm.genPattern" class="mono" style="width: 135px" /></el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="FolderOpened" :disabled="!running" @click="runCmd('list_gen_files', { pattern: fileForm.genPattern }, tr('一般文件列表查询完成', 'General file list loaded'))">{{ tr('查询列表', 'List Files') }}</el-button>
            </el-form-item>
            <el-form-item :label="tr('文件名', 'File Name')"><el-input v-model="fileForm.genName" class="mono" style="width: 175px" /></el-form-item>
            <el-form-item :label="tr('起始偏移', 'Start Pos')"><el-input-number v-model="fileForm.genStartPos" :min="0" style="width: 100px" /></el-form-item>
            <el-form-item>
              <el-button type="success" :icon="Download" :disabled="!running" @click="runCmd('download_gen_file', { fileName: fileForm.genName, startPos: fileForm.genStartPos, saveDir: fileForm.saveDir }, tr('一般文件下载完成', 'General file downloaded'))">{{ tr('召唤文件', 'Download') }}</el-button>
            </el-form-item>
          </el-form>
          <el-table :data="genFiles" border stripe size="small" max-height="120" :empty-text="tr('暂无一般文件列表', 'No general files')">
            <el-table-column prop="fileName" :label="tr('文件名', 'File Name')" min-width="220" class-name="mono" />
            <el-table-column prop="fileSize" :label="tr('大小(B)', 'Size(B)')" width="90" align="right" class-name="mono" />
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="175" class-name="mono" />
          </el-table>
        </div>

        <div v-if="lastDownload" class="section-card" style="margin-bottom: 0">
          <div class="section-title"><span>{{ tr('最近下载结果：', 'Last Download: ') }}{{ lastDownload.fileName || lastDownload.category }} ({{ lastDownload.totalBytes }} B, StartPos={{ lastDownload.startPos }})</span></div>
          <div v-if="lastDownload.parts?.length" class="muted mono" style="font-size: 12px; margin-bottom: 4px">{{ tr('包含子文件：', 'Subfiles: ') }}{{ lastDownload.parts.join(' · ') }}</div>
          <pre class="mono" style="margin: 0; font-size: 11px; white-space: pre-wrap; max-height: 110px; overflow: auto">{{ lastDownload.preview }}</pre>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('故障历史查询', 'Fault History')" name="history">
        <div class="section-card">
          <el-form inline label-width="96px">
            <el-form-item :label="tr('装置地址', 'Dev Addr')"><el-input-number v-model="histForm.devAddr" :min="0" :max="254" style="width: 88px" /></el-form-item>
            <el-form-item :label="tr('来源 INF', 'Source INF')">
              <el-select v-model="histForm.inf" style="width: 155px"><el-option :value="0" :label="tr('0 子站本地', '0 Substation Local')" /><el-option :value="1" :label="tr('1 直接从装置', '1 Direct from IED')" /></el-select>
            </el-form-item>
            <el-form-item :label="tr('事件类型', 'Event Type')">
              <el-select v-model="histForm.eventType" style="width: 215px">
                <el-option :value="0xFF" :label="tr('0xFF 全部事件', '0xFF All Events')" />
                <el-option :value="1" :label="tr('1 保护动作(带故障量)', '1 Trip (w/ fault qty)')" />
                <el-option :value="2" :label="tr('2 装置自检', '2 Device Self-Test')" />
                <el-option :value="3" :label="tr('3 开关量变位', '3 Status Change')" />
              </el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :icon="Search" :disabled="!running" @click="runCmd('query_history', { ...histForm }, tr('历史查询完成', 'History query complete'))">{{ tr('ASDU17 查询历史', 'ASDU17 Query History') }}</el-button>
            </el-form-item>
          </el-form>
        </div>
        <el-table :data="historyRows" border stripe size="small" max-height="300" :empty-text="tr('暂无历史记录', 'No history records')">
          <el-table-column prop="devAddr" :label="tr('装置', 'Dev')" width="56" align="center" class-name="mono" />
          <el-table-column prop="faultType" :label="tr('类型', 'Type')" width="58" align="center" class-name="mono" />
          <el-table-column prop="fun" label="FUN" width="56" align="center" class-name="mono" />
          <el-table-column prop="inf" label="INF" width="56" align="center" class-name="mono" />
          <el-table-column prop="dpi" label="DPI" width="52" align="center" class-name="mono" />
          <el-table-column prop="retMs" label="RET(ms)" width="76" align="right" class-name="mono" />
          <el-table-column prop="fan" label="FAN" width="60" align="right" class-name="mono" />
          <el-table-column prop="faultTime" :label="tr('故障时间', 'Fault Time')" width="175" class-name="mono" />
          <el-table-column prop="recvTime" :label="tr('接收时间', 'Received')" width="175" class-name="mono" />
          <el-table-column prop="faultQties" :label="tr('关联故障量', 'Fault Quantities')" min-width="180">
            <template #default="{ row }"><span class="mono" style="white-space: normal; word-break: break-all">{{ row.faultQties || '—' }}</span></template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
