<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh, Delete, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'
import SerialConfigBar from './SerialConfigBar.vue'

const props = defineProps({ running: Boolean })
const tab = ref('gps')

const config = reactive({
  transport: 'tcp',
  host: '127.0.0.1',
  port: 10110,
  portName: '',
  baudRate: 4800,
  dataBits: 8,
  parity: 'N',
  stopBits: '1',
  timeoutMs: 1000,
  frameGapMs: 0,
  connectTimeoutMs: 3000,
  autoReconnect: true,
  reconnectIntervalMs: 3000,
  strictChecksum: true,
})

const status = reactive({
  state: 'stopped',
  connected: false,
  lastError: '',
  peer: '',
  transport: 'tcp',
  totalTx: 0,
  totalRx: 0,
  totalErr: 0,
  badChecksum: 0,
  aisReasmPending: 0,
  vesselCount: 0,
})

const fix = reactive({
  hasFix: false,
  valid: false,
  talker: '',
  utcTime: '',
  utcDate: '',
  lat: 0,
  lon: 0,
  sog: 0,
  speedKmh: 0,
  cog: 0,
  magCourse: 0,
  hdt: 0,
  magVar: 0,
  altitude: 0,
  geoidSep: 0,
  fixQuality: 0,
  fixQualName: '',
  fixType: 0,
  fixTypeName: '',
  faaMode: '',
  satsUsed: 0,
  satsInView: 0,
  pdop: 0,
  hdop: 0,
  vdop: 0,
  activePrns: [],
  satellites: [],
  updatedAt: '',
})

const vessels = ref([])
const history = ref([])
const rawInput = ref('$HEHDT,180.0,T')
const autoChecksum = ref(true)
const udpTargetAddr = ref('')

const stateLabel = computed(() => {
  if (status.state === 'connected') {
    if (config.transport === 'serial') return tr('串口已打开', 'Serial Open')
    if (config.transport === 'udp') return tr('UDP 监听中', 'UDP Listening')
    return tr('已连接', 'Connected')
  }
  return mapStatus(status.state)
})

function setSerialPreset(baud) {
  config.baudRate = baud
  config.dataBits = 8
  config.parity = 'N'
  config.stopBits = '1'
}

function buildConfigPayload() {
  return {
    ...config,
    port: Number(config.port) || 10110,
    baudRate: Number(config.baudRate) || 4800,
    dataBits: Number(config.dataBits) || 8,
    connectTimeoutMs: Number(config.connectTimeoutMs) || 3000,
    reconnectIntervalMs: Number(config.reconnectIntervalMs) || 3000,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (s.fix) Object.assign(fix, s.fix)
  if (Array.isArray(s.vessels)) vessels.value = s.vessels
  if (Array.isArray(s.history)) history.value = s.history
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function onReconnect() {
  try {
    const res = await invoke('reconnect')
    if (res?.ok === false) ElMessage.error(res.error || tr('重连失败', 'Reconnect failed'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearData() {
  try {
    applySnap(await invoke('clear_data'), false)
    ElMessage.success(tr('已清空接收缓存', 'Cleared receiver data'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function sendRaw() {
  try {
    applySnap(await invoke('send_raw', {
      raw: rawInput.value,
      autoChecksum: autoChecksum.value,
      targetAddr: udpTargetAddr.value,
    }), false)
    ElMessage.success(tr('语句已发送', 'Sentence sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

function fmtDim(v) {
  if (v.mothershipMmsi > 0) return tr(`母船 ${v.mothershipMmsi}`, `Mother ${v.mothershipMmsi}`)
  const l = (Number(v.toBow) || 0) + (Number(v.toStern) || 0)
  const w = (Number(v.toPort) || 0) + (Number(v.toStarboard) || 0)
  if (!l && !w) return '—'
  return `${l}m × ${w}m`
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('nmea:client_status', (st) => { if (st) Object.assign(status, st) }))
  unsubs.push(onEvent('nmea:client_data', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div class="toolbar-group" style="flex-wrap: wrap; gap: 6px; margin-bottom: 6px">
        <span class="muted">{{ tr('地址', 'Host') }}</span>
        <el-input v-model="config.host" :disabled="running || config.transport === 'serial'" size="small" class="mono" style="width: 128px" />
        <el-select v-model="config.transport" :disabled="running" size="small" style="width: 112px">
          <el-option value="tcp" label="TCP" />
          <el-option value="udp" label="UDP" />
          <el-option value="serial" :label="tr('串口 Serial', 'Serial')" />
        </el-select>
        <template v-if="config.transport !== 'serial'">
          <span class="muted">{{ tr('端口', 'Port') }}</span>
          <el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" :controls="false" size="small" style="width: 72px" />
        </template>
        <template v-if="config.transport === 'tcp'">
          <el-checkbox v-model="config.autoReconnect" :disabled="running" size="small">{{ tr('自动重连', 'Auto Reconnect') }}</el-checkbox>
          <span class="muted">{{ tr('间隔(ms)', 'Retry(ms)') }}</span>
          <el-input-number v-model="config.reconnectIntervalMs" :min="500" :max="60000" :step="500" :disabled="running" :controls="false" size="small" style="width: 66px" />
          <el-button size="small" :icon="Refresh" :disabled="!running" @click="onReconnect">{{ tr('重连', 'Reconnect') }}</el-button>
        </template>
        <el-checkbox v-model="config.strictChecksum" :disabled="running" size="small">{{ tr('严格校验 *XX', 'Strict *XX') }}</el-checkbox>
        <el-button size="small" :icon="Delete" @click="clearData">{{ tr('清空数据', 'Clear') }}</el-button>
      </div>

      <template v-if="config.transport === 'serial'">
        <SerialConfigBar :model-value="config" :disabled="running" show-timeout style="margin-bottom: 6px" />
        <div class="toolbar-group" style="margin-bottom: 6px">
          <span class="muted" style="font-size: 12px">{{ tr('速率预设：', 'Presets:') }}</span>
          <el-button size="small" :disabled="running" @click="setSerialPreset(4800)">4800 8N1 (NMEA)</el-button>
          <el-button size="small" :disabled="running" @click="setSerialPreset(38400)">38400 8N1 (AIS)</el-button>
        </div>
      </template>

      <div style="display: flex; align-items: center; gap: 10px; min-height: 24px">
        <span class="status-pill" :class="{ running: status.state === 'connected', reconnecting: status.state === 'reconnecting', disconnected: status.state === 'disconnected' }">
          <span class="dot"></span>{{ stateLabel }}
        </span>
        <span class="muted mono" style="font-size: 11px; font-variant-numeric: tabular-nums">
          RX={{ status.totalRx }} TX={{ status.totalTx }} ERR={{ status.totalErr }} CS_BAD={{ status.badChecksum }}
          AIS={{ status.vesselCount }}
          <template v-if="status.aisReasmPending > 0"> ({{ tr('分片待组', 'Pending') }}={{ status.aisReasmPending }})</template>
        </span>
        <span v-if="status.lastError" class="mono" style="flex: 1; text-align: right; font-size: 11px; color: var(--el-color-danger); overflow: hidden; text-overflow: ellipsis; white-space: nowrap">
          {{ status.lastError }}
        </span>
      </div>
    </div>

    <el-tabs v-model="tab" class="pane-tabs" style="flex: 1; min-height: 0">
      <el-tab-pane :label="tr('实时 GPS 定位', 'Live GPS Fix')" name="gps">
        <div class="stat-grid" style="margin-bottom: 10px">
          <div class="stat-card">
            <div class="stat-label">{{ tr('定位状态', 'Fix State') }}</div>
            <div class="stat-val" :class="fix.valid ? 'ok' : 'warn'">
              {{ fix.hasFix ? (fix.valid ? tr('有效定位', 'Valid Fix') : tr('定位警告', 'Void')) : tr('等待数据', 'No Data') }}
            </div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ tr('纬度 (Lat)', 'Latitude') }}</div>
            <div class="stat-val mono" style="font-size: 15px">{{ fix.hasFix ? `${fix.lat.toFixed(6)}°` : '—' }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ tr('经度 (Lon)', 'Longitude') }}</div>
            <div class="stat-val mono" style="font-size: 15px">{{ fix.hasFix ? `${fix.lon.toFixed(6)}°` : '—' }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ tr('对地速度 (SOG)', 'Speed (SOG)') }}</div>
            <div class="stat-val mono" style="font-size: 15px">{{ fix.hasFix ? `${fix.sog.toFixed(1)} kt` : '—' }} <span v-if="fix.hasFix" class="muted" style="font-size: 11px">({{ fix.speedKmh.toFixed(1) }} km/h)</span></div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ tr('航迹向 / 真航向', 'COG / HDT') }}</div>
            <div class="stat-val mono" style="font-size: 15px">{{ fix.hasFix ? `${fix.cog.toFixed(1)}° / ${fix.hdt.toFixed(1)}°` : '—' }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ tr('海拔 / 大地水准面', 'Alt / Geoid') }}</div>
            <div class="stat-val mono" style="font-size: 14px">{{ fix.hasFix ? `${fix.altitude.toFixed(1)}m / ${fix.geoidSep.toFixed(1)}m` : '—' }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">{{ tr('卫星 (使用/可见)', 'Sats (Used/View)') }}</div>
            <div class="stat-val mono">{{ fix.satsUsed }} / {{ fix.satsInView }}</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">PDOP / HDOP / VDOP</div>
            <div class="stat-val mono" style="font-size: 13px">{{ fix.pdop.toFixed(1) }} / {{ fix.hdop.toFixed(1) }} / {{ fix.vdop.toFixed(1) }}</div>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 8px; padding: 8px 12px">
          <div class="muted mono" style="font-size: 12px">
            UTC: {{ fix.utcDate || '—' }} {{ fix.utcTime || '—' }} ·
            Talker: {{ fix.talker || '—' }} ·
            {{ tr('质量', 'Quality') }}: {{ fix.fixQualName || fix.fixQuality }} ·
            {{ tr('维数', 'Type') }}: {{ fix.fixTypeName || fix.fixType }} ·
            FAA: {{ fix.faaMode || '—' }} ·
            PRNs: {{ fix.activePrns.length ? fix.activePrns.join(', ') : '—' }}
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr(`可见卫星列表 (GSV, ${fix.satellites.length} 颗)`, `Satellites in View (GSV, ${fix.satellites.length})`) }}</div>
          <el-table :data="fix.satellites" border stripe size="small" max-height="260" :empty-text="tr('尚未收到 GSV 语句', 'No GSV sentences received')">
            <el-table-column prop="prn" label="PRN" width="72" align="center" class-name="mono" />
            <el-table-column prop="elev" :label="tr('仰角 (°)', 'Elev (°)')" width="90" align="center" class-name="mono" />
            <el-table-column prop="azim" :label="tr('方位角 (°)', 'Azim (°)')" width="96" align="center" class-name="mono" />
            <el-table-column :label="tr('信噪比 SNR (dB-Hz)', 'SNR (dB-Hz)')" min-width="180">
              <template #default="{ row }">
                <div v-if="row.snr >= 0" style="display: flex; align-items: center; gap: 8px">
                  <el-progress :percentage="Math.min(100, Math.round(row.snr * 2))" :show-text="false" style="flex: 1" />
                  <span class="mono" style="width: 34px; text-align: right">{{ row.snr }}</span>
                </div>
                <span v-else class="muted">—</span>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr(`AIS 目标船舶 (${vessels.length})`, `AIS Vessels (${vessels.length})`)" name="ais">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">
            <span>{{ tr('实时融合目标表（自动重组多片 Type 5，合并 T1/T5、T18/T24A/B）', 'Merged Live Vessels (Multi-part T5 Reassembly, T1/T5 & T18/T24A/B)') }}</span>
          </div>
          <el-table :data="vessels" border stripe size="small" max-height="420" :empty-text="tr('尚未收到 AIS 目标数据', 'No AIS targets received')">
            <el-table-column prop="mmsi" label="MMSI" width="102" class-name="mono" />
            <el-table-column :label="tr('类别', 'Class')" width="84" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.ownShip ? 'warning' : (row.class === 'A' ? 'primary' : 'success')">
                  {{ row.ownShip ? 'VDO' : row.class || '?' }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="name" :label="tr('船名', 'Name')" min-width="135" class-name="mono" />
            <el-table-column prop="callsign" :label="tr('呼号', 'Callsign')" width="84" class-name="mono" />
            <el-table-column prop="shipTypeName" :label="tr('船型', 'Ship Type')" min-width="105" />
            <el-table-column prop="navStatusName" :label="tr('航行状态', 'Nav Status')" min-width="115" />
            <el-table-column :label="tr('经纬度', 'Lat / Lon')" min-width="162" class-name="mono">
              <template #default="{ row }">{{ row.hasPosition ? `${Number(row.lat).toFixed(5)}, ${Number(row.lon).toFixed(5)}` : '—' }}</template>
            </el-table-column>
            <el-table-column :label="'SOG / COG / HDG'" width="132" class-name="mono">
              <template #default="{ row }">{{ row.hasPosition ? `${Number(row.sog).toFixed(1)} / ${Number(row.cog).toFixed(0)}° / ${row.heading === 511 ? '—' : row.heading + '°'}` : '—' }}</template>
            </el-table-column>
            <el-table-column prop="dest" :label="tr('目的地', 'Dest')" width="96" class-name="mono" />
            <el-table-column :label="tr('尺寸 / 母船', 'Dim / Mother')" width="115" class-name="mono">
              <template #default="{ row }">{{ fmtDim(row) }}</template>
            </el-table-column>
            <el-table-column :label="tr('报文类型', 'Types')" width="90" class-name="mono">
              <template #default="{ row }">{{ (row.msgTypes || []).join(',') }}</template>
            </el-table-column>
            <el-table-column prop="msgCount" :label="tr('帧数', 'Cnt')" width="56" align="right" class-name="mono" />
            <el-table-column prop="updatedAt" :label="tr('更新', 'Time')" width="78" class-name="mono" />
          </el-table>
        </div>
      </el-tab-pane>

      <el-tab-pane :label="tr('语句流与原始发送', 'Sentence Log & Raw')" name="raw">
        <div class="section-card" style="margin-bottom: 8px">
          <div class="section-title">{{ tr('发送自定义 NMEA/AIS 语句', 'Send Raw NMEA/AIS Sentence') }}</div>
          <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center">
            <el-input v-model="rawInput" class="mono" size="small" style="flex: 1; min-width: 260px" />
            <el-input v-if="config.transport === 'udp'" v-model="udpTargetAddr" class="mono" size="small" style="width: 155px" :placeholder="tr('UDP目标 host:port', 'UDP host:port')" />
            <el-checkbox v-model="autoChecksum" size="small">{{ tr('自动补全 *XX', 'Auto *XX') }}</el-checkbox>
            <el-button size="small" type="primary" :icon="Promotion" :disabled="!running" @click="sendRaw">{{ tr('发送', 'Send') }}</el-button>
          </div>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr(`最近语句记录 (${history.length} 条)`, `Recent Sentences (${history.length})`) }}</div>
          <el-table :data="history" border stripe size="small" max-height="350" :empty-text="tr('暂无语句', 'No sentences')">
            <el-table-column prop="time" :label="tr('时间', 'Time')" width="80" class-name="mono" />
            <el-table-column prop="direction" :label="tr('方向', 'Dir')" width="54" align="center" class-name="mono" />
            <el-table-column prop="header" :label="tr('类型', 'Type')" width="76" class-name="mono" />
            <el-table-column :label="tr('校验', 'CS')" width="68" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.checksumOk ? 'success' : 'danger'">{{ row.checksumOk ? 'OK' : 'BAD' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="summary" :label="tr('解析摘要', 'Summary')" min-width="230" show-overflow-tooltip />
            <el-table-column prop="raw" :label="tr('原始语句', 'Raw Sentence')" min-width="280" class-name="mono" show-overflow-tooltip />
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>
