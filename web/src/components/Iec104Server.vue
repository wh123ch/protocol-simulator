<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, Upload, FolderOpened, DocumentChecked, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
import { tr } from '../i18n'
import ServerConnStatsPane from './ServerConnStatsPane.vue'
import ServerFaultSimPane from './ServerFaultSimPane.vue'

const props = defineProps({
  running: Boolean,
})

const tab = ref('points')
const kindFilter = ref('__ALL__')
const configPath = ref('')
const defaultConfigPath = ref('')
const listenAddr = ref('')

const KIND_OPTIONS = computed(() => [
  { value: 'sp', label: tr('单点遥信 (SP / T1,2,30)', 'Single Point (SP / T1,2,30)') },
  { value: 'dp', label: tr('双点遥信 (DP / T3,4,31)', 'Double Point (DP / T3,4,31)') },
  { value: 'st', label: tr('步位置 (ST / T5,6,32)', 'Step Position (ST / T5,6,32)') },
  { value: 'bo', label: tr('32位比特串 (BO / T7,8,33)', '32-bit Bitstring (BO / T7,8,33)') },
  { value: 'ps', label: tr('成组单点带变位 (PS / T20)', 'Packed SP w/ CD (PS / T20)') },
  { value: 'me_nva', label: tr('归一化遥测 (ME_NA / T9,10,21,34)', 'Normalized Meas (ME_NA / T9,10,21,34)') },
  { value: 'me_sva', label: tr('标度化遥测 (ME_NB / T11,12,35)', 'Scaled Meas (ME_NB / T11,12,35)') },
  { value: 'me_short', label: tr('短浮点遥测 (ME_NC / T13,14,36)', 'Short Float Meas (ME_NC / T13,14,36)') },
  { value: 'it', label: tr('累计量/遥脉 (IT / T15,16,37)', 'Integrated Totals (IT / T15,16,37)') },
  { value: 'ep_event', label: tr('保护事件 (EP / T17,38)', 'Protection Event (EP / T17,38)') },
  { value: 'ep_start', label: tr('保护启动成组 (EP / T18,39)', 'Protection Start (EP / T18,39)') },
  { value: 'ep_output', label: tr('保护出口成组 (EP / T19,40)', 'Protection Output (EP / T19,40)') },
])

const CUSTOM_ASDU_TYPES = computed(() => [
  { value: 1, label: tr('T1 M_SP_NA_1 (单点无时标)', 'T1 M_SP_NA_1 (SP no time)'), grp: 'sp', cots: [2, 3, 5, 11, 12, 20] },
  { value: 2, label: tr('T2 M_SP_TA_1 [101遗留/104禁用]', 'T2 M_SP_TA_1 [101 legacy]'), grp: 'sp', time: 'cp24', legacy: true, cots: [3, 5, 11, 12] },
  { value: 30, label: tr('T30 M_SP_TB_1 (单点 CP56)', 'T30 M_SP_TB_1 (SP CP56)'), grp: 'sp', time: 'cp56', cots: [3, 5, 11, 12] },
  { value: 3, label: tr('T3 M_DP_NA_1 (双点无时标)', 'T3 M_DP_NA_1 (DP no time)'), grp: 'dp', cots: [2, 3, 5, 11, 12, 20] },
  { value: 4, label: tr('T4 M_DP_TA_1 [101遗留/104禁用]', 'T4 M_DP_TA_1 [101 legacy]'), grp: 'dp', time: 'cp24', legacy: true, cots: [3, 5, 11, 12] },
  { value: 31, label: tr('T31 M_DP_TB_1 (双点 CP56)', 'T31 M_DP_TB_1 (DP CP56)'), grp: 'dp', time: 'cp56', cots: [3, 5, 11, 12] },
  { value: 5, label: tr('T5 M_ST_NA_1 (步位置无时标)', 'T5 M_ST_NA_1 (Step no time)'), grp: 'st', cots: [2, 3, 5, 11, 12, 20] },
  { value: 6, label: tr('T6 M_ST_TA_1 [101遗留/104禁用]', 'T6 M_ST_TA_1 [101 legacy]'), grp: 'st', time: 'cp24', legacy: true, cots: [3, 5, 11, 12] },
  { value: 32, label: tr('T32 M_ST_TB_1 (步位置 CP56)', 'T32 M_ST_TB_1 (Step CP56)'), grp: 'st', time: 'cp56', cots: [3, 5, 11, 12] },
  { value: 7, label: tr('T7 M_BO_NA_1 (比特串无时标)', 'T7 M_BO_NA_1 (Bitstring no time)'), grp: 'bo', cots: [2, 3, 5, 20] },
  { value: 8, label: tr('T8 M_BO_TA_1 [101遗留/104禁用]', 'T8 M_BO_TA_1 [101 legacy]'), grp: 'bo', time: 'cp24', legacy: true, cots: [3, 5] },
  { value: 33, label: tr('T33 M_BO_TB_1 (比特串 CP56)', 'T33 M_BO_TB_1 (Bitstring CP56)'), grp: 'bo', time: 'cp56', cots: [3, 5] },
  { value: 20, label: tr('T20 M_PS_NA_1 (成组单点 SCD)', 'T20 M_PS_NA_1 (Packed SP SCD)'), grp: 'ps', cots: [2, 3, 5, 20] },
  { value: 9, label: tr('T9 M_ME_NA_1 (归一化无时标)', 'T9 M_ME_NA_1 (Norm no time)'), grp: 'float', cots: [1, 2, 3, 5, 20] },
  { value: 10, label: tr('T10 M_ME_TA_1 [101遗留/104禁用]', 'T10 M_ME_TA_1 [101 legacy]'), grp: 'float', time: 'cp24', legacy: true, cots: [3, 5] },
  { value: 21, label: tr('T21 M_ME_ND_1 (无品质归一化)', 'T21 M_ME_ND_1 (Norm no QDS)'), grp: 'float', cots: [1, 2, 3, 5, 20] },
  { value: 34, label: tr('T34 M_ME_TD_1 (归一化 CP56)', 'T34 M_ME_TD_1 (Norm CP56)'), grp: 'float', time: 'cp56', cots: [3, 5] },
  { value: 11, label: tr('T11 M_ME_NB_1 (标度化无时标)', 'T11 M_ME_NB_1 (Scaled no time)'), grp: 'int', cots: [1, 2, 3, 5, 20] },
  { value: 12, label: tr('T12 M_ME_TB_1 [101遗留/104禁用]', 'T12 M_ME_TB_1 [101 legacy]'), grp: 'int', time: 'cp24', legacy: true, cots: [3, 5] },
  { value: 35, label: tr('T35 M_ME_TE_1 (标度化 CP56)', 'T35 M_ME_TE_1 (Scaled CP56)'), grp: 'int', time: 'cp56', cots: [3, 5] },
  { value: 13, label: tr('T13 M_ME_NC_1 (短浮点无时标)', 'T13 M_ME_NC_1 (Float no time)'), grp: 'float', cots: [1, 2, 3, 5, 20] },
  { value: 14, label: tr('T14 M_ME_TC_1 [101遗留/104禁用]', 'T14 M_ME_TC_1 [101 legacy]'), grp: 'float', time: 'cp24', legacy: true, cots: [3, 5] },
  { value: 36, label: tr('T36 M_ME_TF_1 (短浮点 CP56)', 'T36 M_ME_TF_1 (Float CP56)'), grp: 'float', time: 'cp56', cots: [3, 5] },
  { value: 15, label: tr('T15 M_IT_NA_1 (累计量无时标)', 'T15 M_IT_NA_1 (Counter no time)'), grp: 'it', cots: [3, 37, 38, 39, 40, 41] },
  { value: 16, label: tr('T16 M_IT_TA_1 [101遗留/104禁用]', 'T16 M_IT_TA_1 [101 legacy]'), grp: 'it', time: 'cp24', legacy: true, cots: [3, 37] },
  { value: 37, label: tr('T37 M_IT_TB_1 (累计量 CP56)', 'T37 M_IT_TB_1 (Counter CP56)'), grp: 'it', time: 'cp56', cots: [3, 37, 38, 39, 40, 41] },
  { value: 17, label: tr('T17 M_EP_TA_1 [101遗留/104禁用]', 'T17 M_EP_TA_1 [101 legacy]'), grp: 'ep', time: 'cp24', legacy: true, cots: [3] },
  { value: 18, label: tr('T18 M_EP_TB_1 [101遗留/104禁用]', 'T18 M_EP_TB_1 [101 legacy]'), grp: 'ep', time: 'cp24', legacy: true, cots: [3] },
  { value: 19, label: tr('T19 M_EP_TC_1 [101遗留/104禁用]', 'T19 M_EP_TC_1 [101 legacy]'), grp: 'ep', time: 'cp24', legacy: true, cots: [3] },
  { value: 38, label: tr('T38 M_EP_TD_1 (保护事件 CP56)', 'T38 M_EP_TD_1 (Prot Event CP56)'), grp: 'ep', time: 'cp56', cots: [3] },
  { value: 39, label: tr('T39 M_EP_TE_1 (保护启动 CP56)', 'T39 M_EP_TE_1 (Prot Start CP56)'), grp: 'ep', time: 'cp56', cots: [3] },
  { value: 40, label: tr('T40 M_EP_TF_1 (保护出口 CP56)', 'T40 M_EP_TF_1 (Prot Output CP56)'), grp: 'ep', time: 'cp56', cots: [3] },
  { value: 70, label: tr('T70 M_EI_NA_1 (初始化结束)', 'T70 M_EI_NA_1 (End of Init)'), grp: 'ei', cots: [4] },
])

const COT_LABEL_MAP = computed(() => ({
  1: tr('1 周期/循环', '1 Periodic'),
  2: tr('2 背景扫描', '2 Background'),
  3: tr('3 突发/SOE', '3 Spontaneous/SOE'),
  4: tr('4 初始化', '4 Initialized'),
  5: tr('5 被请求', '5 Requested'),
  11: tr('11 远方命令反馈', '11 Remote Cmd Feedback'),
  12: tr('12 当地命令反馈', '12 Local Cmd Feedback'),
  20: tr('20 站召唤', '20 Interrogation'),
  37: tr('37 计数总召', '37 Counter GI'),
  38: tr('38 计数第1组', '38 Counter Group 1'),
  39: tr('39 计数第2组', '39 Counter Group 2'),
  40: tr('40 计数第3组', '40 Counter Group 3'),
  41: tr('41 计数第4组', '41 Counter Group 4'),
}))

const config = reactive({
  host: '0.0.0.0',
  port: 2404,
  commonAddress: 1,
  strictCa: true,
  maxConnections: 16,
  k: 12,
  w: 8,
  t1: 15,
  t2: 10,
  t3: 20,
  sendInitEnd: true,
  useTimeTagOnGi: false,
  allowIec101Legacy: false,
  appParams: { sizeCot: 2, sizeCa: 2, sizeIoa: 3, oa: 0 },
  ipWhitelistEnabled: false,
  ipWhitelist: ['127.0.0.1', '::1'],
  responseDelayMs: 0,
  keepAliveSec: 30,
  fileStoreDir: '',
  allowFileWrite: true,
  simRules: [],
  governance: {
    maxConnections: 16,
    ipWhitelistEnabled: false,
    ipWhitelist: ['127.0.0.1', '::1'],
    ipWhitelistText: '127.0.0.1\n::1',
    responseDelayMs: 0,
    disabledOps: [],
    faultRules: [],
    simRules: [],
  },
})
const whitelistText = ref('127.0.0.1\n::1')
const serverFiles = ref([])
const fileStoreDirInput = ref('')
const points = ref([])
const loadedParams = ref([])
const conns = ref([])
const stats = reactive({
  startedAt: '',
  uptimeSec: 0,
  activeConns: 0,
  dataActiveCnt: 0,
  totalRx: 0,
  totalTx: 0,
  rxBytes: 0,
  txBytes: 0,
  totalSpont: 0,
  totalErrors: 0,
  droppedFrames: 0,
  rejectedConns: 0,
  faultHits: 0,
  lastSummary: '',
  lastClockSync: '',
})

const IEC104_OP_OPTIONS = computed(() => [
  { value: 'T45', label: tr('T45 C_SC_NA_1 (单点遥控)', 'T45 C_SC_NA_1 (Single Cmd)') },
  { value: 'T46', label: tr('T46 C_DC_NA_1 (双点遥控)', 'T46 C_DC_NA_1 (Double Cmd)') },
  { value: 'T47', label: tr('T47 C_RC_NA_1 (步调节)', 'T47 C_RC_NA_1 (Reg Step Cmd)') },
  { value: 'T48', label: tr('T48 C_SE_NA_1 (归一化设点)', 'T48 C_SE_NA_1 (Setpoint Norm)') },
  { value: 'T49', label: tr('T49 C_SE_NB_1 (标度化设点)', 'T49 C_SE_NB_1 (Setpoint Scaled)') },
  { value: 'T50', label: tr('T50 C_SE_NC_1 (短浮点设点)', 'T50 C_SE_NC_1 (Setpoint Float)') },
  { value: 'T100', label: tr('T100 C_IC_NA_1 (总召唤)', 'T100 C_IC_NA_1 (GI)') },
  { value: 'T101', label: tr('T101 C_CI_NA_1 (计数量总召)', 'T101 C_CI_NA_1 (Counter GI)') },
  { value: 'T102', label: tr('T102 C_RD_NA_1 (读命令)', 'T102 C_RD_NA_1 (Read Cmd)') },
  { value: 'T103', label: tr('T103 C_CS_NA_1 (时钟同步)', 'T103 C_CS_NA_1 (Clock Sync)') },
  { value: 'T104', label: tr('T104 C_TS_NA_1 (测试命令)', 'T104 C_TS_NA_1 (Test Cmd)') },
  { value: 'T105', label: tr('T105 C_RP_NA_1 (复位进程)', 'T105 C_RP_NA_1 (Reset Proc)') },
  { value: 'T110', label: tr('T110 P_ME_NA_1 (归一化参数)', 'T110 P_ME_NA_1 (Norm Param)') },
  { value: 'T122', label: tr('T122 F_SC_NA_1 (文件召唤/目录)', 'T122 F_SC_NA_1 (File Call/Dir)') },
])
const IEC104_ERR_OPTIONS = computed(() => [
  { value: '44', label: tr('44 未知的类型标识 (COT=44)', '44 Unknown TypeID (COT=44)') },
  { value: '45', label: tr('45 未知的传送原因 (COT=45)', '45 Unknown COT (COT=45)') },
  { value: '46', label: tr('46 未知的应用公共地址 (COT=46)', '46 Unknown CA (COT=46)') },
  { value: '47', label: tr('47 未知的信息对象地址 (COT=47)', '47 Unknown IOA (COT=47)') },
])
const iec104ExtraStats = computed(() => {
  const list = [
    { label: tr('STARTDT 激活', 'STARTDT Active'), value: stats.dataActiveCnt, tone: 'ok' },
    { label: tr('突发/SOE', 'Spont/SOE'), value: stats.totalSpont },
  ]
  if (stats.lastClockSync) list.push({ label: tr('最近对时', 'Last Clock Sync'), value: stats.lastClockSync })
  return list
})
const mappedConns = computed(() => (conns.value || []).map((c) => ({
  id: String(c.id),
  remoteAddr: c.remoteAddr,
  identity: `${c.dataActive ? tr('已激活', 'Active') : tr('未激活', 'Inactive')} · N(S)=${c.sendSeq} N(R)=${c.recvSeq} ${tr('未确认', 'Unacked')}=${c.unackedSent}`,
  connectedAt: c.connectedAt,
  lastActive: c.lastActive,
  rxFrames: c.rxFrames,
  txFrames: c.txFrames,
  errors: c.errors,
})))

const pointDlg = ref(false)
const pointForm = reactive({
  ca: 1,
  ioa: 1,
  kind: 'sp',
  name: '',
  boolVal: false,
  dpi: 1,
  stepVal: 0,
  intVal: 0,
  floatVal: 0,
  uintHex: '00000000',
  cdnHex: '0000',
  elapsedMs: 50,
  qualifierHex: '00',
  quality: 0,
  group: 0,
  defaultTypeId: 0,
  writable: true,
  description: '',
})

const DEFAULT_TYPE_OPTIONS = computed(() => ({
  sp: [
    { value: 0, label: tr('自动 (默认 T1)', 'Auto (default T1)') },
    { value: 1, label: tr('T1 M_SP_NA_1 (无时标)', 'T1 M_SP_NA_1 (no time)') },
    { value: 2, label: 'T2 M_SP_TA_1 (CP24)' },
    { value: 30, label: 'T30 M_SP_TB_1 (CP56)' },
  ],
  dp: [
    { value: 0, label: tr('自动 (默认 T3)', 'Auto (default T3)') },
    { value: 3, label: tr('T3 M_DP_NA_1 (无时标)', 'T3 M_DP_NA_1 (no time)') },
    { value: 4, label: 'T4 M_DP_TA_1 (CP24)' },
    { value: 31, label: 'T31 M_DP_TB_1 (CP56)' },
  ],
  st: [
    { value: 0, label: tr('自动 (默认 T5)', 'Auto (default T5)') },
    { value: 5, label: tr('T5 M_ST_NA_1 (无时标)', 'T5 M_ST_NA_1 (no time)') },
    { value: 6, label: 'T6 M_ST_TA_1 (CP24)' },
    { value: 32, label: 'T32 M_ST_TB_1 (CP56)' },
  ],
  bo: [
    { value: 0, label: tr('自动 (默认 T7)', 'Auto (default T7)') },
    { value: 7, label: tr('T7 M_BO_NA_1 (无时标)', 'T7 M_BO_NA_1 (no time)') },
    { value: 8, label: 'T8 M_BO_TA_1 (CP24)' },
    { value: 33, label: 'T33 M_BO_TB_1 (CP56)' },
  ],
  ps: [
    { value: 20, label: 'T20 M_PS_NA_1 (SCD)' },
  ],
  me_nva: [
    { value: 0, label: tr('自动 (默认 T9)', 'Auto (default T9)') },
    { value: 9, label: tr('T9 M_ME_NA_1 (无时标)', 'T9 M_ME_NA_1 (no time)') },
    { value: 10, label: 'T10 M_ME_TA_1 (CP24)' },
    { value: 21, label: tr('T21 M_ME_ND_1 (无品质)', 'T21 M_ME_ND_1 (no QDS)') },
    { value: 34, label: 'T34 M_ME_TD_1 (CP56)' },
  ],
  me_sva: [
    { value: 0, label: tr('自动 (默认 T11)', 'Auto (default T11)') },
    { value: 11, label: tr('T11 M_ME_NB_1 (无时标)', 'T11 M_ME_NB_1 (no time)') },
    { value: 12, label: 'T12 M_ME_TB_1 (CP24)' },
    { value: 35, label: 'T35 M_ME_TE_1 (CP56)' },
  ],
  me_short: [
    { value: 0, label: tr('自动 (默认 T13)', 'Auto (default T13)') },
    { value: 13, label: tr('T13 M_ME_NC_1 (无时标)', 'T13 M_ME_NC_1 (no time)') },
    { value: 14, label: 'T14 M_ME_TC_1 (CP24)' },
    { value: 36, label: 'T36 M_ME_TF_1 (CP56)' },
  ],
  it: [
    { value: 0, label: tr('自动 (默认 T15)', 'Auto (default T15)') },
    { value: 15, label: tr('T15 M_IT_NA_1 (无时标)', 'T15 M_IT_NA_1 (no time)') },
    { value: 16, label: 'T16 M_IT_TA_1 (CP24)' },
    { value: 37, label: 'T37 M_IT_TB_1 (CP56)' },
  ],
  ep_event: [
    { value: 17, label: 'T17 M_EP_TA_1 (CP24)' },
    { value: 38, label: 'T38 M_EP_TD_1 (CP56)' },
  ],
  ep_start: [
    { value: 18, label: 'T18 M_EP_TB_1 (CP24)' },
    { value: 39, label: 'T39 M_EP_TE_1 (CP56)' },
  ],
  ep_output: [
    { value: 19, label: 'T19 M_EP_TC_1 (CP24)' },
    { value: 40, label: 'T40 M_EP_TF_1 (CP56)' },
  ],
}))

const defaultTypeOptions = computed(() => {
  const opts = DEFAULT_TYPE_OPTIONS.value[pointForm.kind] || []
  if (config.allowIec101Legacy) return opts
  const legacySet = new Set([2, 4, 6, 8, 10, 12, 14, 16, 17, 18, 19])
  return opts.filter((o) => !legacySet.has(o.value))
})
function onPointKindChange() {
  const opts = defaultTypeOptions.value
  pointForm.defaultTypeId = opts.length > 0 ? opts[0].value : 0
}

const customForm = reactive({
  ca: 1,
  typeId: 38,
  cot: 3,
  ioa: 501,
  boolVal: true,
  dpi: 2,
  stepVal: 5,
  uintHex: '000500A3',
  cdnHex: '0004',
  floatVal: 12.5,
  intVal: 100,
  qualityHex: '00',
  qualifierHex: '02',
  elapsedMs: 45,
})

const customMeta = computed(() => CUSTOM_ASDU_TYPES.value.find((t) => t.value === customForm.typeId) || CUSTOM_ASDU_TYPES.value[0])
const visibleCustomTypes = computed(() =>
  config.allowIec101Legacy ? CUSTOM_ASDU_TYPES.value : CUSTOM_ASDU_TYPES.value.filter((t) => !t.legacy),
)
const allowedCustomCots = computed(() => (customMeta.value.cots || [3]).map((v) => ({ value: v, label: COT_LABEL_MAP.value[v] || String(v) })))
function onCustomTypeChange() {
  const cots = customMeta.value.cots || [3]
  if (!cots.includes(customForm.cot)) {
    customForm.cot = cots.includes(3) ? 3 : cots[0]
  }
}

function parseHexU32(s) {
  const clean = String(s || '').replace(/^0x/i, '').replace(/[^0-9a-fA-F]/g, '')
  const v = Number.parseInt(clean || '0', 16)
  return Number.isFinite(v) ? (v >>> 0) : 0
}
function hexPad(v, digits) {
  return (Number(v || 0) >>> 0).toString(16).toUpperCase().padStart(digits, '0')
}

const filteredPoints = computed(() => {
  if (kindFilter.value === '__ALL__') return points.value
  return points.value.filter((p) => p.kind === kindFilter.value)
})

function kindLabel(k) {
  return {
    sp: tr('单点遥信', 'Single Point'),
    dp: tr('双点遥信', 'Double Point'),
    st: tr('步位置', 'Step Pos'),
    bo: tr('32位比特串', 'Bitstring'),
    ps: tr('成组单点', 'Packed SP'),
    me_short: tr('短浮点', 'Short Float'),
    me_sva: tr('标度化', 'Scaled'),
    me_nva: tr('归一化', 'Normalized'),
    it: tr('累计量', 'Counter'),
    ep_event: tr('保护事件', 'Prot Event'),
    ep_start: tr('保护启动', 'Prot Start'),
    ep_output: tr('保护出口', 'Prot Output'),
  }[k] || k
}

function formatPointValue(p) {
  switch (p.kind) {
    case 'sp': return p.boolVal ? tr('合 / 1 (ON)', 'Close / 1 (ON)') : tr('分 / 0 (OFF)', 'Open / 0 (OFF)')
    case 'dp': return ({ 0: tr('不确定(0)', 'Indet(0)'), 1: tr('分(1)', 'Open(1)'), 2: tr('合(2)', 'Close(2)'), 3: tr('中间(3)', 'Interm(3)') }[p.dpi] ?? String(p.dpi))
    case 'st': return `${tr('档位', 'Step')} ${p.stepVal ?? 0}${p.boolVal ? tr(' (瞬)', ' (T)') : ''}`
    case 'bo': return `0x${hexPad(p.uintVal, 8)}`
    case 'ps': return `ST=0x${hexPad(p.uintVal, 4)} CD=0x${hexPad(p.cdn, 4)}`
    case 'ep_event':
    case 'ep_start':
    case 'ep_output': return `ev=0x${hexPad(p.qualifier, 2)} ${p.elapsedMs ?? 0}ms`
    case 'me_sva':
    case 'it': return String(p.intVal ?? 0)
    case 'me_nva': return Number(p.floatVal ?? 0).toFixed(4)
    default: return Number(p.floatVal ?? 0).toFixed(2)
  }
}

function buildGovPayload() {
  const g = config.governance || {}
  const wl = String(g.ipWhitelistText ?? whitelistText.value).split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean)
  whitelistText.value = wl.join('\n')
  return {
    maxConnections: Number(g.maxConnections ?? config.maxConnections) || 16,
    ipWhitelistEnabled: Boolean(g.ipWhitelistEnabled ?? config.ipWhitelistEnabled),
    ipWhitelist: wl,
    responseDelayMs: Number(g.responseDelayMs ?? config.responseDelayMs) || 0,
    disabledOps: Array.isArray(g.disabledOps) ? [...g.disabledOps] : [],
    faultRules: Array.isArray(g.faultRules) ? g.faultRules.map((r) => ({ ...r })) : [],
    simRules: Array.isArray(g.simRules) ? g.simRules.map((r) => ({ ...r })) : [],
  }
}

function buildConfigPayload() {
  const gov = buildGovPayload()
  return {
    ...config,
    maxConnections: gov.maxConnections,
    ipWhitelistEnabled: gov.ipWhitelistEnabled,
    ipWhitelist: gov.ipWhitelist,
    responseDelayMs: gov.responseDelayMs,
    appParams: { ...config.appParams },
    simRules: config.simRules.map((r) => ({ ...r })),
    governance: gov,
  }
}
defineExpose({ buildConfigPayload })

function applySnapshot(snap) {
  if (!snap) return
  if (snap.config) {
    Object.assign(config, snap.config)
    config.appParams = { sizeCot: 2, sizeCa: 2, sizeIoa: 3, oa: 0, ...(snap.config.appParams || {}) }
    whitelistText.value = (snap.config.ipWhitelist || []).join('\n')
    config.simRules = Array.isArray(snap.config.simRules) ? snap.config.simRules : []
    const g = snap.config.governance || {}
    const wl = Array.isArray(g.ipWhitelist) && g.ipWhitelist.length ? g.ipWhitelist : (snap.config.ipWhitelist || ['127.0.0.1', '::1'])
    config.governance = {
      maxConnections: g.maxConnections || snap.config.maxConnections || 16,
      ipWhitelistEnabled: g.ipWhitelistEnabled ?? snap.config.ipWhitelistEnabled ?? false,
      ipWhitelist: wl,
      ipWhitelistText: wl.join('\n'),
      responseDelayMs: g.responseDelayMs ?? snap.config.responseDelayMs ?? 0,
      disabledOps: Array.isArray(g.disabledOps) ? g.disabledOps : [],
      faultRules: Array.isArray(g.faultRules) ? g.faultRules : [],
      simRules: Array.isArray(g.simRules) ? g.simRules : [],
    }
  }
  configPath.value = snap.configPath || ''
  defaultConfigPath.value = snap.defaultConfigPath || ''
  listenAddr.value = snap.listenAddr || ''
  points.value = Array.isArray(snap.points) ? snap.points : []
  loadedParams.value = Array.isArray(snap.params) ? snap.params : []
  conns.value = Array.isArray(snap.conns) ? snap.conns : []
  customForm.ca = config.commonAddress || 1
  if (snap.stats) Object.assign(stats, snap.stats)
  serverFiles.value = Array.isArray(snap.files) ? snap.files : []
  fileStoreDirInput.value = snap.fileStoreDir || snap.config?.fileStoreDir || ''
}

async function loadSnapshot() {
  try {
    applySnapshot(await invoke('get_snapshot'))
  } catch (e) {
    ElMessage.error(tr(`加载 IEC 104 服务端状态失败: ${formatError(e)}`, `Failed to load IEC 104 server state: ${formatError(e)}`))
  }
}

async function refreshPoints() {
  try {
    points.value = (await invoke('get_points')) || []
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function openNewPoint() {
  Object.assign(pointForm, {
    ca: config.commonAddress || 1,
    ioa: 1001,
    kind: 'me_short',
    name: '',
    boolVal: false,
    dpi: 1,
    stepVal: 0,
    intVal: 0,
    floatVal: 0,
    uintHex: '00000000',
    cdnHex: '0000',
    elapsedMs: 50,
    qualifierHex: '00',
    quality: 0,
    group: 0,
    defaultTypeId: 0,
    writable: true,
    description: '',
  })
  pointDlg.value = true
}

function openEditPoint(row) {
  Object.assign(pointForm, {
    ...row,
    uintHex: hexPad(row.uintVal, row.kind === 'ps' ? 4 : 8),
    cdnHex: hexPad(row.cdn, 4),
    qualifierHex: hexPad(row.qualifier, 2),
    stepVal: row.stepVal ?? 0,
    elapsedMs: row.elapsedMs ?? 0,
    group: row.group ?? 0,
    defaultTypeId: row.defaultTypeId ?? 0,
  })
  pointDlg.value = true
}

async function submitPoint() {
  try {
    const payload = {
      ca: Number(pointForm.ca),
      ioa: Number(pointForm.ioa),
      kind: pointForm.kind,
      name: pointForm.name,
      boolVal: !!pointForm.boolVal,
      dpi: Number(pointForm.dpi) || 0,
      stepVal: Number(pointForm.stepVal) || 0,
      intVal: Number(pointForm.intVal) || 0,
      floatVal: Number(pointForm.floatVal) || 0,
      uintVal: parseHexU32(pointForm.uintHex),
      cdn: parseHexU32(pointForm.cdnHex) & 0xFFFF,
      elapsedMs: Number(pointForm.elapsedMs) || 0,
      qualifier: parseHexU32(pointForm.qualifierHex) & 0xFF,
      quality: Number(pointForm.quality) & 0xFF,
      group: Number(pointForm.group) || 0,
      defaultTypeId: Number(pointForm.defaultTypeId) || 0,
      writable: !!pointForm.writable,
      description: pointForm.description,
    }
    points.value = (await invoke('upsert_point', payload)) || []
    pointDlg.value = false
    ElMessage.success(tr('点位已保存', 'Point saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDeletePoint(row) {
  try {
    await ElMessageBox.confirm(
      tr(`确认删除点位 CA=${row.ca} IOA=${row.ioa} (${row.name})？`, `Delete point CA=${row.ca} IOA=${row.ioa} (${row.name})?`),
      tr('确认', 'Confirm'),
      { type: 'warning', confirmButtonText: tr('确定', 'OK'), cancelButtonText: tr('取消', 'Cancel') },
    )
    points.value = (await invoke('delete_point', { ca: row.ca, ioa: row.ioa })) || []
  } catch {}
}

async function onPushPointMode(row, timeMode = 'cp56') {
  try {
    const res = await invoke('push_point', { ca: row.ca, ioa: row.ioa, timeMode })
    ElMessage.success(tr(`已向 ${res?.sent ?? 0} 个已激活主站突发上送 (${timeMode.toUpperCase()})`, `Pushed spontaneous (${timeMode.toUpperCase()}) to ${res?.sent ?? 0} active master(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSendCustomASDU() {
  try {
    const m = customMeta.value
    const obj = {
      ioa: m.value === 70 ? 0 : Number(customForm.ioa) || 0,
      boolVal: !!customForm.boolVal,
      dpi: Number(customForm.dpi) & 0x03,
      stepVal: Number(customForm.stepVal) || 0,
      uintVal: parseHexU32(customForm.uintHex),
      cdn: parseHexU32(customForm.cdnHex) & 0xFFFF,
      floatVal: Number(customForm.floatVal) || 0,
      intVal: Number(customForm.intVal) || 0,
      quality: parseHexU32(customForm.qualityHex) & 0xFF,
      qualifier: parseHexU32(customForm.qualifierHex) & 0xFF,
      elapsedMs: Number(customForm.elapsedMs) || 0,
      hasTime: !!m.time,
      timeMs: m.time ? Date.now() : 0,
    }
    const res = await invoke('push_custom_asdu', {
      ca: Number(customForm.ca) || config.commonAddress || 1,
      typeId: customForm.typeId,
      cot: Number(customForm.cot) || 3,
      object: obj,
    })
    ElMessage.success(tr(`已发送 T${customForm.typeId} 至 ${res?.sent ?? 0} 个已激活主站`, `Sent T${customForm.typeId} to ${res?.sent ?? 0} active master(s)`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onLoadDemo() {
  try {
    points.value = (await invoke('load_demo')) || []
    ElMessage.success(tr('已重新加载 IEC 104 示例点表', 'Reloaded IEC 104 demo points'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onApplyConfig() {
  try {
    await invoke('update_config', buildConfigPayload())
    ElMessage.success(tr('IEC 104 服务端参数已应用并保存', 'IEC 104 server parameters applied and saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfigFile() {
  try {
    const res = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(tr(`已保存配置文件: ${configPath.value}`, `Saved config file: ${configPath.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReloadConfigFile() {
  try {
    applySnapshot(await invoke('load_config_file', { path: configPath.value.trim() }))
    ElMessage.success(tr('已重新加载配置文件', 'Config file reloaded'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onBrowseConfigFile() {
  try {
    const chosen = await pickOpenFile(tr('选择 IEC 104 服务端配置文件', 'Select IEC 104 Server Config File'), '*.json')
    if (!chosen) return
    applySnapshot(await invoke('load_config_file', { path: chosen }))
    ElMessage.success(tr(`已切换配置: ${chosen}`, `Switched config: ${chosen}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveAsConfigFile() {
  try {
    const chosen = await pickSaveFile('iec104-server.json', '*.json')
    if (!chosen) return
    const res = await invoke('save_config_file', { path: chosen, config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(tr(`已另存配置: ${configPath.value}`, `Config saved as: ${configPath.value}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfigPath() {
  try {
    applySnapshot(await invoke('reset_config_path'))
    ElMessage.success(tr('已恢复默认配置文件', 'Restored default config file'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function addSimRule() {
  const sample = points.value.find((p) => p.kind === 'me_short') || points.value[0]
  config.simRules.push({
    id: `sim-${Date.now()}`,
    enabled: true,
    ca: sample?.ca || 1,
    ioa: sample?.ioa || 16385,
    mode: 'sine',
    min: 10,
    max: 15,
    step: 1,
    intervalMs: 2000,
    autoPush: true,
  })
}

async function saveSimRules() {
  try {
    await invoke('set_sim_rules', config.simRules)
    ElMessage.success(tr('IEC 104 仿真规则已应用', 'IEC 104 simulation rules applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDisconnectConn(id) {
  try {
    await invoke('disconnect_conn', { id: Number(id) })
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetStats() {
  try {
    const snap = await invoke('reset_stats')
    if (snap?.stats) Object.assign(stats, snap.stats)
    if (Array.isArray(snap?.conns)) conns.value = snap.conns
    ElMessage.success(tr('统计已清零', 'Stats cleared'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveGovernance() {
  try {
    const gov = buildGovPayload()
    config.maxConnections = gov.maxConnections
    config.ipWhitelistEnabled = gov.ipWhitelistEnabled
    config.responseDelayMs = gov.responseDelayMs
    const snap = await invoke('save_governance', gov)
    if (snap?.config) {
      config.governance.faultRules = Array.isArray(snap.config.governance?.faultRules) ? snap.config.governance.faultRules : []
      config.governance.disabledOps = Array.isArray(snap.config.governance?.disabledOps) ? snap.config.governance.disabledOps : []
    }
    ElMessage.success(tr('连接控制与异常注入规则已保存并生效', 'Access control and fault rules saved and applied'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

function formatFileSize(bytes) {
  const n = Number(bytes || 0)
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(2)} MB`
}

function applyFileList(res) {
  if (!res) return
  serverFiles.value = Array.isArray(res.files) ? res.files : []
  if (res.dir !== undefined) {
    fileStoreDirInput.value = res.dir
    config.fileStoreDir = res.dir
  }
}

async function onRefreshFiles() {
  try {
    applyFileList(await invoke('list_files'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onApplyFileDir() {
  const dir = fileStoreDirInput.value.trim()
  if (!dir) return
  try {
    applyFileList(await invoke('set_file_store_dir', { dir }))
    ElMessage.success(tr('已切换 IEC 104 文件目录并保存', 'Switched IEC 104 file directory and saved'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onImportFile() {
  try {
    const localPath = await pickOpenFile(tr('选择要导入到 IEC 104 服务端的本地文件', 'Select Local File to Import into IEC 104 Server'), '*.*')
    if (!localPath) return
    const { value: nofStr } = await ElMessageBox.prompt(
      tr('请输入 NOF 编号 (1..65535，留空自动分配)', 'Enter NOF (1..65535; blank to auto-assign)'),
      tr('导入文件', 'Import File'),
      {
        confirmButtonText: tr('确定', 'OK'),
        cancelButtonText: tr('取消', 'Cancel'),
        inputValue: '',
      },
    )
    const nof = nofStr && nofStr.trim() ? Number.parseInt(nofStr.trim(), 10) : 0
    applyFileList(await invoke('import_file', { localPath, nof: Number.isFinite(nof) ? nof : 0 }))
    ElMessage.success(tr('导入成功', 'Imported successfully'))
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onExportFile(row) {
  try {
    const localPath = await pickSaveFile(row.fileName || `NOF_${row.nof}.bin`, '*.*')
    if (!localPath) return
    await invoke('export_file', { nof: row.nof, localPath })
    ElMessage.success(tr(`已导出到: ${localPath}`, `Exported to: ${localPath}`))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDeleteServerFile(row) {
  try {
    await ElMessageBox.confirm(
      tr(`确认删除 NOF=${row.nof} (${row.fileName})？`, `Delete NOF=${row.nof} (${row.fileName})?`),
      tr('确认', 'Confirm'),
      { type: 'warning', confirmButtonText: tr('确定', 'OK'), cancelButtonText: tr('取消', 'Cancel') },
    )
    applyFileList(await invoke('delete_file', { nof: row.nof }))
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onSeedDemoFiles() {
  try {
    applyFileList(await invoke('init_demo_files'))
    ElMessage.success(tr('已生成示例文件 (NOF=1..3)', 'Generated demo files (NOF=1..3)'))
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

const unsubs = []
onMounted(async () => {
  await loadSnapshot()
  unsubs.push(onEvent('iec104:points', (list) => { if (Array.isArray(list)) points.value = list }))
  unsubs.push(onEvent('iec104:params', (list) => { if (Array.isArray(list)) loadedParams.value = list }))
  unsubs.push(onEvent('iec104:files', (payload) => applyFileList(payload)))
  unsubs.push(onEvent('iec104:conns', (payload) => {
    if (!payload) return
    conns.value = payload.conns || []
    if (payload.stats) Object.assign(stats, payload.stats)
  }))
})
onBeforeUnmount(() => unsubs.forEach((fn) => fn?.()))
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <!-- Tab 1: Point Table & Spontaneous Push -->
    <el-tab-pane :label="tr(`点表与突发上送 (${points.length})`, `Points & Spont Push (${points.length})`)" name="points">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="toolbar" style="margin-bottom: 0">
          <div class="toolbar-group">
            <span class="muted">{{ tr('类型筛选:', 'Type:') }}</span>
            <el-select v-model="kindFilter" style="width: 190px">
              <el-option value="__ALL__" :label="tr('全部点位', 'All Points')" />
              <el-option v-for="o in KIND_OPTIONS" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-button :icon="Refresh" @click="refreshPoints">{{ tr('刷新', 'Refresh') }}</el-button>
            <el-button @click="onLoadDemo">{{ tr('加载示例点表', 'Load Demo') }}</el-button>
          </div>
          <div class="toolbar-group">
            <el-button type="primary" :icon="Plus" @click="openNewPoint">{{ tr('新增点位', 'Add Point') }}</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="filteredPoints" height="100%" border stripe size="small" :empty-text="tr('暂无点位', 'No points')">
            <el-table-column prop="ca" label="CA" width="60" align="center" class-name="mono" />
            <el-table-column prop="ioa" label="IOA" width="82" align="right" class-name="mono" />
            <el-table-column :label="tr('类型', 'Type')" width="102" align="center">
              <template #default="{ row }"><el-tag size="small" type="info">{{ kindLabel(row.kind) }}</el-tag></template>
            </el-table-column>
            <el-table-column :label="tr('默认 TypeID', 'Default Type')" width="102" align="center" class-name="mono">
              <template #default="{ row }">
                <el-tag size="small" :type="row.defaultTypeId ? 'primary' : 'info'">{{ row.defaultTypeId ? `T${row.defaultTypeId}` : tr('自动', 'Auto') }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="name" :label="tr('点位名称', 'Name')" min-width="170" />
            <el-table-column :label="tr('当前值', 'Value')" width="135" class-name="mono">
              <template #default="{ row }">{{ formatPointValue(row) }}</template>
            </el-table-column>
            <el-table-column :label="tr('遥控/设点', 'Control')" width="90" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.writable ? 'success' : 'info'">{{ row.writable ? tr('允许', 'RW') : tr('只读', 'RO') }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="90" class-name="mono" />
            <el-table-column prop="description" :label="tr('说明', 'Description')" min-width="140" show-overflow-tooltip />
            <el-table-column :label="tr('操作', 'Action')" width="265" align="center">
              <template #default="{ row }">
                <el-dropdown trigger="click" split-button size="small" type="primary" @click="onPushPointMode(row, 'default')" @command="(m) => onPushPointMode(row, m)">
                  {{ row.defaultTypeId ? tr(`上送 T${row.defaultTypeId}`, `Push T${row.defaultTypeId}`) : tr('默认上送', 'Push Default') }}
                  <template #dropdown>
                    <el-dropdown-menu>
                      <el-dropdown-item command="default">{{ tr('按默认 TypeID 上送', 'Push Default TypeID') }}</el-dropdown-item>
                      <el-dropdown-item v-if="!row.kind.startsWith('ep_')" command="none">{{ tr('无时标上送', 'Push Without Time') }}</el-dropdown-item>
                      <el-dropdown-item v-if="config.allowIec101Legacy && row.kind !== 'ps'" command="cp24">{{ tr('CP24 短时标 [101遗留]', 'CP24 Short Time [101 legacy]') }}</el-dropdown-item>
                      <el-dropdown-item v-if="row.kind !== 'ps'" command="cp56">{{ tr('CP56 长时标上送', 'Push CP56 Time') }}</el-dropdown-item>
                      <el-dropdown-item v-if="row.kind === 'me_nva'" command="nd">{{ tr('M_ME_ND_1 (T21 无品质)', 'M_ME_ND_1 (T21 no QDS)') }}</el-dropdown-item>
                    </el-dropdown-menu>
                  </template>
                </el-dropdown>
                <el-button link type="warning" style="margin-left: 6px" @click="openEditPoint(row)">{{ tr('编辑', 'Edit') }}</el-button>
                <el-button link type="danger" @click="onDeletePoint(row)">{{ tr('删除', 'Delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Connections & Stats -->
    <el-tab-pane :label="tr('连接与统计', 'Connections & Stats')" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="mappedConns"
        :identity-label="tr('链路状态 / APCI 窗口', 'Link State / APCI Window')"
        :extra-stats="iec104ExtraStats"
        :governance="config.governance"
        @reset-stats="onResetStats"
        @disconnect-conn="onDisconnectConn"
        @save-governance="onSaveGovernance"
      />
    </el-tab-pane>

    <!-- Tab 3: Config -->
    <el-tab-pane :label="tr('服务配置', 'Server Config')" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>{{ tr('配置文件', 'Config File') }}</span>
            <span class="muted" style="font-weight: 400">{{ tr('默认位于程序同级 protocolSim 目录 (iec104-server.json)，启动不存在自动生成', 'Defaults to protocolSim next to the binary (iec104-server.json); auto-created on startup') }}</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px">
            <el-input v-model="configPath" class="mono" style="flex: 1; min-width: 280px" />
            <el-button type="primary" :icon="DocumentChecked" @click="onSaveConfigFile">{{ tr('保存', 'Save') }}</el-button>
            <el-button :icon="Refresh" @click="onReloadConfigFile">{{ tr('重新加载', 'Reload') }}</el-button>
            <el-button :icon="FolderOpened" @click="onBrowseConfigFile">{{ tr('打开其他配置', 'Open Other') }}</el-button>
            <el-button :icon="Download" @click="onSaveAsConfigFile">{{ tr('另存为', 'Save As') }}</el-button>
            <el-button @click="onResetConfigPath">{{ tr('恢复默认', 'Restore Default') }}</el-button>
          </div>
          <div v-if="defaultConfigPath" class="muted mono" style="font-size: 11px">{{ tr('默认路径：', 'Default path: ') }}{{ defaultConfigPath }}</div>
        </div>

        <div class="section-card">
          <div class="section-title">{{ tr('监听与 APCI / ASDU 参数', 'Listen & APCI / ASDU Parameters') }}</div>
          <el-form label-width="180px" style="max-width: 860px">
            <el-row :gutter="16">
              <el-col :span="12"><el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" :disabled="running" class="mono" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" :disabled="running" style="width: 110px"><el-option value="TCP" label="TCP" /></el-select></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('监听端口', 'Listen Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('默认公共地址 (CA)', 'Default CA')"><el-input-number v-model="config.commonAddress" :min="1" :max="65534" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('最大并发连接', 'Max Connections')"><el-input-number v-model="config.maxConnections" :min="1" :max="256" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('发送窗口 k', 'Send Window k')"><el-input-number v-model="config.k" :min="1" :max="32767" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('确认阈值 w', 'Ack Threshold w')"><el-input-number v-model="config.w" :min="1" :max="32767" /></el-form-item></el-col>
              <el-col :span="8"><el-form-item :label="tr('t1 超时(s)', 't1 Timeout(s)')"><el-input-number v-model="config.t1" :min="1" :max="255" /></el-form-item></el-col>
              <el-col :span="8"><el-form-item :label="tr('t2 确认(s)', 't2 Ack(s)')"><el-input-number v-model="config.t2" :min="1" :max="254" /></el-form-item></el-col>
              <el-col :span="8"><el-form-item :label="tr('t3 心跳(s)', 't3 Heartbeat(s)')"><el-input-number v-model="config.t3" :min="1" :max="3600" /></el-form-item></el-col>
              <el-col :span="8"><el-form-item :label="tr('COT 字节', 'COT Size')"><el-select v-model="config.appParams.sizeCot" style="width: 90px"><el-option :value="1" label="1" /><el-option :value="2" label="2" /></el-select></el-form-item></el-col>
              <el-col :span="8"><el-form-item :label="tr('CA 字节', 'CA Size')"><el-select v-model="config.appParams.sizeCa" style="width: 90px"><el-option :value="1" label="1" /><el-option :value="2" label="2" /></el-select></el-form-item></el-col>
              <el-col :span="8"><el-form-item :label="tr('IOA 字节', 'IOA Size')"><el-select v-model="config.appParams.sizeIoa" style="width: 90px"><el-option :value="1" label="1" /><el-option :value="2" label="2" /><el-option :value="3" label="3" /></el-select></el-form-item></el-col>
              <el-col :span="24"><span class="muted" style="font-size: 11px">{{ tr('提示：IEC 60870-5-104 规范固定 COT=2、CA=2、IOA=3；其余长度仅用于 IEC 101 兼容调试。', 'Note: IEC 60870-5-104 fixes COT=2, CA=2, IOA=3; other sizes are for IEC 101 compatibility testing only.') }}</span></el-col>
              <el-col :span="12"><el-form-item :label="tr('应答延时 (ms)', 'Response Delay (ms)')"><el-input-number v-model="config.responseDelayMs" :min="0" :max="30000" :step="50" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('严格校验 CA', 'Strict CA Check')"><el-switch v-model="config.strictCa" :active-text="tr('未知返回 COT=46', 'Unknown returns COT=46')" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('启动发 M_EI_NA_1', 'Send M_EI_NA_1')"><el-switch v-model="config.sendInitEnd" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('总召带时标(非标)', 'GI w/ Time (non-std)')"><el-switch v-model="config.useTimeTagOnGi" :active-text="tr('偏离104规范', 'Non-standard')" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('兼容101遗留类型', 'Allow 101 Legacy')"><el-switch v-model="config.allowIec101Legacy" active-text="CP24/T104/T106" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item :label="tr('允许文件写删', 'Allow File Writes')"><el-switch v-model="config.allowFileWrite" :active-text="tr('允许上传/删除', 'Allow Upload/Delete')" /></el-form-item></el-col>
            </el-row>
            <el-form-item :label="tr('IP 访问控制白名单', 'IP Whitelist')">
              <div style="display: flex; flex-direction: column; gap: 6px; width: 100%">
                <el-switch v-model="config.ipWhitelistEnabled" :active-text="tr('启用白名单', 'Enable whitelist')" />
                <el-input v-if="config.ipWhitelistEnabled" v-model="whitelistText" type="textarea" :rows="3" class="mono" />
              </div>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">{{ tr('应用配置并保存', 'Apply & Save Config') }}</el-button>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: File Services -->
    <el-tab-pane :label="tr(`文件服务 (${serverFiles.length})`, `File Services (${serverFiles.length})`)" name="files">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <span class="muted">{{ tr('存储目录:', 'Store Dir:') }}</span>
            <el-input v-model="fileStoreDirInput" class="mono" style="flex: 1; min-width: 260px" />
            <el-button @click="onApplyFileDir">{{ tr('切换目录并保存', 'Apply Dir & Save') }}</el-button>
            <el-button :icon="Refresh" @click="onRefreshFiles">{{ tr('刷新', 'Refresh') }}</el-button>
          </div>
          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
            <div class="toolbar-group">
              <el-button type="primary" :icon="Upload" @click="onImportFile">{{ tr('导入本地文件', 'Import Local File') }}</el-button>
              <el-button @click="onSeedDemoFiles">{{ tr('生成示例文件', 'Seed Demo Files') }}</el-button>
            </div>
            <span class="muted" style="font-size: 12px">
              {{ tr(`已支持 TypeID 120–126 (COT=13) 文件目录 / 下载 / 上传 / 删除（写入权限: ${config.allowFileWrite ? '允许' : '只读'}）`, `Supports TypeID 120–126 (COT=13) directory / download / upload / delete (write: ${config.allowFileWrite ? 'allowed' : 'read-only'})`) }}
            </span>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="serverFiles" height="100%" border stripe size="small" :empty-text="tr('文件目录为空，可点击“导入本地文件”或“生成示例文件”', 'Directory is empty. Click Import Local File or Seed Demo Files.')">
            <el-table-column prop="nof" label="NOF" width="76" align="center" class-name="mono" />
            <el-table-column prop="fileName" :label="tr('本地文件名', 'File Name')" min-width="220" class-name="mono" />
            <el-table-column :label="tr('大小', 'Size')" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ formatFileSize(row.size) }}</template>
            </el-table-column>
            <el-table-column prop="modifiedAt" :label="tr('修改时间', 'Modified')" width="170" class-name="mono" />
            <el-table-column :label="tr('操作', 'Action')" width="155" align="center">
              <template #default="{ row }">
                <el-button link type="primary" :icon="Download" @click="onExportFile(row)">{{ tr('导出', 'Export') }}</el-button>
                <el-button link type="danger" @click="onDeleteServerFile(row)">{{ tr('删除', 'Delete') }}</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 5: Fault Injection & Simulation Rules -->
    <el-tab-pane :label="tr('仿真 / 异常注入', 'Simulation / Faults')" name="sim">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="IEC104_OP_OPTIONS"
        :error-code-options="IEC104_ERR_OPTIONS"
        :target-placeholder="tr('CA:IOA 或空=全部', 'CA:IOA or blank=all')"
        :show-sim="false"
        @save-governance="onSaveGovernance"
      >
        <template #extra>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>{{ tr('点位自动仿真与突发上送规则 (IEC 104)', 'Auto Point Simulation & Spont Push (IEC 104)') }}</span>
              <div class="toolbar-group">
                <el-button size="small" :icon="Plus" @click="addSimRule">{{ tr('新增规则', 'Add Rule') }}</el-button>
                <el-button size="small" type="primary" @click="saveSimRules">{{ tr('应用仿真规则', 'Apply Sim Rules') }}</el-button>
              </div>
            </div>
            <el-table :data="config.simRules" border size="small" :empty-text="tr('暂无仿真规则', 'No simulation rules')">
              <el-table-column :label="tr('启用', 'On')" width="56" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
              <el-table-column label="CA" width="66"><template #default="{ row }"><el-input-number v-model="row.ca" :controls="false" style="width: 100%" /></template></el-table-column>
              <el-table-column label="IOA" width="90"><template #default="{ row }"><el-input-number v-model="row.ioa" :controls="false" style="width: 100%" /></template></el-table-column>
              <el-table-column :label="tr('模式', 'Mode')" width="108">
                <template #default="{ row }">
                  <el-select v-model="row.mode" style="width: 100%">
                    <el-option value="sine" :label="tr('正弦波', 'Sine')" />
                    <el-option value="ramp" :label="tr('递增', 'Ramp')" />
                    <el-option value="random" :label="tr('随机', 'Random')" />
                    <el-option value="toggle" :label="tr('翻转', 'Toggle')" />
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column label="Min" width="80"><template #default="{ row }"><el-input-number v-model="row.min" :controls="false" style="width: 100%" /></template></el-table-column>
              <el-table-column label="Max" width="80"><template #default="{ row }"><el-input-number v-model="row.max" :controls="false" style="width: 100%" /></template></el-table-column>
              <el-table-column label="Step" width="70"><template #default="{ row }"><el-input-number v-model="row.step" :controls="false" style="width: 100%" /></template></el-table-column>
              <el-table-column :label="tr('周期(ms)', 'Interval(ms)')" width="102"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" :controls="false" style="width: 100%" /></template></el-table-column>
              <el-table-column :label="tr('自动上送', 'Auto Push')" width="84" align="center"><template #default="{ row }"><el-switch v-model="row.autoPush" /></template></el-table-column>
              <el-table-column width="46" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.simRules.splice($index, 1)" /></template></el-table-column>
            </el-table>
          </div>
        </template>
      </ServerFaultSimPane>
    </el-tab-pane>
    <!-- Tab 6: Extended ASDU Sender & Parameters -->
    <el-tab-pane :label="tr(`扩展 ASDU 与参数 (${loadedParams.length})`, `Extended ASDU & Params (${loadedParams.length})`)" name="custom">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('按 TypeID 发送测试 / 突发 ASDU（默认仅显示 IEC 104 合法监视/保护/初始化类型，按规范限制合法 COT）', 'Send Test / Spontaneous ASDU by TypeID (only valid IEC 104 types & COTs shown by default)') }}</div>
          <el-form inline label-width="88px">
            <el-form-item label="TypeID">
              <el-select v-model="customForm.typeId" style="width: 265px" filterable @change="onCustomTypeChange">
                <el-option v-for="t in visibleCustomTypes" :key="t.value" :value="t.value" :label="t.label" />
              </el-select>
            </el-form-item>
            <el-form-item label="COT">
              <el-select v-model="customForm.cot" style="width: 175px">
                <el-option v-for="c in allowedCustomCots" :key="c.value" :value="c.value" :label="c.label" />
              </el-select>
            </el-form-item>
            <el-form-item label="CA"><el-input-number v-model="customForm.ca" :min="1" :max="65534" style="width: 100px" /></el-form-item>
            <el-form-item v-if="customForm.typeId !== 70" label="IOA"><el-input-number v-model="customForm.ioa" :min="0" :max="16777215" style="width: 120px" /></el-form-item>
          </el-form>
          <el-form inline label-width="92px" style="margin-top: 4px">
            <el-form-item v-if="customMeta.grp === 'sp'" :label="tr('单点状态', 'SP State')"><el-switch v-model="customForm.boolVal" :active-text="tr('合(1)', 'Close(1)')" :inactive-text="tr('分(0)', 'Open(0)')" /></el-form-item>
            <el-form-item v-if="customMeta.grp === 'dp'" :label="tr('双点 DPI', 'DP DPI')">
              <el-select v-model="customForm.dpi" style="width: 128px">
                <el-option :value="0" :label="tr('0 不确定', '0 Indet')" />
                <el-option :value="1" :label="tr('1 分', '1 Open')" />
                <el-option :value="2" :label="tr('2 合', '2 Close')" />
                <el-option :value="3" :label="tr('3 中间', '3 Interm')" />
              </el-select>
            </el-form-item>
            <template v-if="customMeta.grp === 'st'">
              <el-form-item :label="tr('步位置', 'Step Pos')"><el-input-number v-model="customForm.stepVal" :min="-64" :max="63" style="width: 110px" /></el-form-item>
              <el-form-item :label="tr('瞬态位T', 'Transient T')"><el-switch v-model="customForm.boolVal" /></el-form-item>
            </template>
            <el-form-item v-if="customMeta.grp === 'bo' || customMeta.grp === 'ps'" :label="tr('值(Hex)', 'Val(Hex)')"><el-input v-model="customForm.uintHex" class="mono" style="width: 130px" /></el-form-item>
            <el-form-item v-if="customMeta.grp === 'ps'" label="CDn(Hex)"><el-input v-model="customForm.cdnHex" class="mono" style="width: 100px" /></el-form-item>
            <el-form-item v-if="customMeta.grp === 'float'" :label="tr('浮点值', 'Float')"><el-input-number v-model="customForm.floatVal" :precision="4" :step="0.5" style="width: 130px" /></el-form-item>
            <el-form-item v-if="customMeta.grp === 'int' || customMeta.grp === 'it'" :label="tr('整数值', 'Integer')"><el-input-number v-model="customForm.intVal" style="width: 130px" /></el-form-item>
            <template v-if="customMeta.grp === 'ep'">
              <el-form-item :label="tr('事件/Hex', 'Event/Hex')"><el-input v-model="customForm.qualifierHex" class="mono" style="width: 90px" /></el-form-item>
              <el-form-item :label="tr('延时(ms)', 'Elapsed(ms)')"><el-input-number v-model="customForm.elapsedMs" :min="0" :max="65535" style="width: 110px" /></el-form-item>
            </template>
            <el-form-item v-if="customMeta.grp === 'it' || customMeta.grp === 'ei'" :label="customMeta.grp === 'ei' ? 'COI(Hex)' : tr('BCR标志', 'BCR Flag')"><el-input v-model="customForm.qualifierHex" class="mono" style="width: 90px" /></el-form-item>
            <el-form-item v-if="customForm.typeId !== 21 && customMeta.grp !== 'ei' && customMeta.grp !== 'it'" :label="tr('品质(Hex)', 'QDS(Hex)')"><el-input v-model="customForm.qualityHex" class="mono" style="width: 80px" /></el-form-item>
            <el-form-item><el-button type="primary" :icon="Promotion" @click="onSendCustomASDU">{{ tr('发送 ASDU', 'Send ASDU') }}</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">{{ tr('主站下发的参数表（P_ME_NA/NB/NC_1 与 P_AC_NA_1 激活状态）', 'Master-Loaded Parameters (P_ME_NA/NB/NC_1 & P_AC_NA_1 status)') }}</div>
          <el-table :data="loadedParams" border stripe size="small" :empty-text="tr('暂未收到主站下发的 P_ME_* 参数', 'No P_ME_* parameters received yet')">
            <el-table-column prop="ca" label="CA" width="60" align="center" class-name="mono" />
            <el-table-column prop="ioa" label="IOA" width="82" align="right" class-name="mono" />
            <el-table-column prop="typeName" :label="tr('类型', 'Type')" min-width="160" class-name="mono" />
            <el-table-column prop="kpa" label="KPA" width="60" align="center" class-name="mono" />
            <el-table-column label="QPM" width="76" align="center" class-name="mono">
              <template #default="{ row }">0x{{ hexPad(row.qpm, 2) }}</template>
            </el-table-column>
            <el-table-column :label="tr('参数值', 'Value')" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ row.typeId === 111 ? row.intVal : Number(row.floatVal ?? 0).toFixed(4) }}</template>
            </el-table-column>
            <el-table-column :label="tr('状态', 'Status')" width="96" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.active ? 'success' : 'warning'">{{ row.active ? tr('已激活', 'Active') : tr('待激活', 'Pending') }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="qpa" label="QPA" width="60" align="center" class-name="mono" />
            <el-table-column prop="updatedAt" :label="tr('更新时间', 'Updated')" width="92" class-name="mono" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="pointDlg" :title="tr('编辑 IEC 104 点位', 'Edit IEC 104 Point')" width="480px">
    <el-form label-width="130px">
      <el-form-item :label="tr('公共地址 CA', 'Common Addr CA')"><el-input-number v-model="pointForm.ca" :min="1" :max="65534" /></el-form-item>
      <el-form-item :label="tr('信息体 IOA', 'Object Addr IOA')"><el-input-number v-model="pointForm.ioa" :min="0" :max="16777215" /></el-form-item>
      <el-form-item :label="tr('点位类型', 'Point Type')">
        <el-select v-model="pointForm.kind" style="width: 100%" @change="onPointKindChange">
          <el-option v-for="o in KIND_OPTIONS" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('默认 TypeID', 'Default TypeID')">
        <el-select v-model="pointForm.defaultTypeId" style="width: 100%">
          <el-option v-for="o in defaultTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
      <el-form-item :label="tr('名称', 'Name')"><el-input v-model="pointForm.name" /></el-form-item>
      <el-form-item :label="tr('召唤组别', 'GI Group')">
        <el-input-number v-model="pointForm.group" :min="0" :max="16" style="width: 120px" />
        <span class="muted" style="margin-left: 8px; font-size: 12px">{{ tr('0=仅总召(QOI=20)；1~16=响应组召', '0=GI only (QOI=20); 1–16=group GI') }}</span>
      </el-form-item>
      <el-form-item v-if="pointForm.kind === 'sp'" :label="tr('当前状态', 'State')"><el-switch v-model="pointForm.boolVal" :active-text="tr('合(1)', 'Close(1)')" :inactive-text="tr('分(0)', 'Open(0)')" /></el-form-item>
      <el-form-item v-else-if="pointForm.kind === 'dp'" :label="tr('双点状态', 'Double Point')">
        <el-select v-model="pointForm.dpi" style="width: 100%">
          <el-option :value="0" :label="tr('0 — 不确定', '0 — Indeterminate')" />
          <el-option :value="1" :label="tr('1 — 分', '1 — Open')" />
          <el-option :value="2" :label="tr('2 — 合', '2 — Close')" />
          <el-option :value="3" :label="tr('3 — 中间', '3 — Intermediate')" />
        </el-select>
      </el-form-item>
      <template v-else-if="pointForm.kind === 'st'">
        <el-form-item :label="tr('步位置(-64..63)', 'Step (-64..63)')"><el-input-number v-model="pointForm.stepVal" :min="-64" :max="63" style="width: 100%" /></el-form-item>
        <el-form-item :label="tr('瞬态位 (T)', 'Transient (T)')"><el-switch v-model="pointForm.boolVal" /></el-form-item>
      </template>
      <template v-else-if="pointForm.kind === 'bo' || pointForm.kind === 'ps'">
        <el-form-item :label="pointForm.kind === 'ps' ? tr('STn (16位Hex)', 'STn (16-bit Hex)') : tr('比特串 (Hex)', 'Bitstring (Hex)')"><el-input v-model="pointForm.uintHex" class="mono" /></el-form-item>
        <el-form-item v-if="pointForm.kind === 'ps'" :label="tr('CDn (16位Hex)', 'CDn (16-bit Hex)')"><el-input v-model="pointForm.cdnHex" class="mono" /></el-form-item>
      </template>
      <template v-else-if="pointForm.kind.startsWith('ep_')">
        <el-form-item :label="tr('事件/状态(Hex)', 'Event/State(Hex)')"><el-input v-model="pointForm.qualifierHex" class="mono" /></el-form-item>
        <el-form-item :label="tr('动作时间(ms)', 'Elapsed (ms)')"><el-input-number v-model="pointForm.elapsedMs" :min="0" :max="65535" style="width: 100%" /></el-form-item>
      </template>
      <template v-else-if="pointForm.kind === 'me_sva' || pointForm.kind === 'it'">
        <el-form-item :label="tr('整数值', 'Integer')"><el-input-number v-model="pointForm.intVal" style="width: 100%" /></el-form-item>
        <el-form-item v-if="pointForm.kind === 'it'" :label="tr('BCR标志(Hex)', 'BCR Flag(Hex)')"><el-input v-model="pointForm.qualifierHex" class="mono" /></el-form-item>
      </template>
      <el-form-item v-else :label="tr('浮点值', 'Float')">
        <el-input-number v-model="pointForm.floatVal" :precision="4" :step="0.1" style="width: 100%" />
      </el-form-item>
      <el-form-item :label="tr('品质字节', 'Quality Byte')"><el-input-number v-model="pointForm.quality" :min="0" :max="255" style="width: 120px" /></el-form-item>
      <el-form-item :label="tr('允许遥控设点', 'Writable / Ctrl')"><el-switch v-model="pointForm.writable" /></el-form-item>
      <el-form-item :label="tr('说明', 'Description')"><el-input v-model="pointForm.description" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="pointDlg = false">{{ tr('取消', 'Cancel') }}</el-button>
      <el-button type="primary" @click="submitPoint">{{ tr('保存', 'Save') }}</el-button>
    </template>
  </el-dialog>
</template>
