<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Plus, Delete, Refresh, Download, Upload, FolderOpened, DocumentChecked, Promotion } from '@element-plus/icons-vue'
import { invoke, onEvent, pickOpenFile, pickSaveFile, formatError } from '../api'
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

const KIND_OPTIONS = [
  { value: 'sp', label: '单点遥信 (SP / T1,2,30)' },
  { value: 'dp', label: '双点遥信 (DP / T3,4,31)' },
  { value: 'st', label: '步位置 (ST / T5,6,32)' },
  { value: 'bo', label: '32位比特串 (BO / T7,8,33)' },
  { value: 'ps', label: '成组单点带变位 (PS / T20)' },
  { value: 'me_nva', label: '归一化遥测 (ME_NA / T9,10,21,34)' },
  { value: 'me_sva', label: '标度化遥测 (ME_NB / T11,12,35)' },
  { value: 'me_short', label: '短浮点遥测 (ME_NC / T13,14,36)' },
  { value: 'it', label: '累计量/遥脉 (IT / T15,16,37)' },
  { value: 'ep_event', label: '保护事件 (EP / T17,38)' },
  { value: 'ep_start', label: '保护启动成组 (EP / T18,39)' },
  { value: 'ep_output', label: '保护出口成组 (EP / T19,40)' },
]

const CUSTOM_ASDU_TYPES = [
  { value: 1, label: 'T1 M_SP_NA_1 (单点无时标)', grp: 'sp', cots: [2, 3, 5, 11, 12, 20] },
  { value: 2, label: 'T2 M_SP_TA_1 [101遗留/104禁用]', grp: 'sp', time: 'cp24', legacy: true, cots: [3, 5, 11, 12] },
  { value: 30, label: 'T30 M_SP_TB_1 (单点 CP56)', grp: 'sp', time: 'cp56', cots: [3, 5, 11, 12] },
  { value: 3, label: 'T3 M_DP_NA_1 (双点无时标)', grp: 'dp', cots: [2, 3, 5, 11, 12, 20] },
  { value: 4, label: 'T4 M_DP_TA_1 [101遗留/104禁用]', grp: 'dp', time: 'cp24', legacy: true, cots: [3, 5, 11, 12] },
  { value: 31, label: 'T31 M_DP_TB_1 (双点 CP56)', grp: 'dp', time: 'cp56', cots: [3, 5, 11, 12] },
  { value: 5, label: 'T5 M_ST_NA_1 (步位置无时标)', grp: 'st', cots: [2, 3, 5, 11, 12, 20] },
  { value: 6, label: 'T6 M_ST_TA_1 [101遗留/104禁用]', grp: 'st', time: 'cp24', legacy: true, cots: [3, 5, 11, 12] },
  { value: 32, label: 'T32 M_ST_TB_1 (步位置 CP56)', grp: 'st', time: 'cp56', cots: [3, 5, 11, 12] },
  { value: 7, label: 'T7 M_BO_NA_1 (比特串无时标)', grp: 'bo', cots: [2, 3, 5, 20] },
  { value: 8, label: 'T8 M_BO_TA_1 [101遗留/104禁用]', grp: 'bo', time: 'cp24', legacy: true, cots: [3, 5] },
  { value: 33, label: 'T33 M_BO_TB_1 (比特串 CP56)', grp: 'bo', time: 'cp56', cots: [3, 5] },
  { value: 20, label: 'T20 M_PS_NA_1 (成组单点 SCD)', grp: 'ps', cots: [2, 3, 5, 20] },
  { value: 9, label: 'T9 M_ME_NA_1 (归一化无时标)', grp: 'float', cots: [1, 2, 3, 5, 20] },
  { value: 10, label: 'T10 M_ME_TA_1 [101遗留/104禁用]', grp: 'float', time: 'cp24', legacy: true, cots: [3, 5] },
  { value: 21, label: 'T21 M_ME_ND_1 (无品质归一化)', grp: 'float', cots: [1, 2, 3, 5, 20] },
  { value: 34, label: 'T34 M_ME_TD_1 (归一化 CP56)', grp: 'float', time: 'cp56', cots: [3, 5] },
  { value: 11, label: 'T11 M_ME_NB_1 (标度化无时标)', grp: 'int', cots: [1, 2, 3, 5, 20] },
  { value: 12, label: 'T12 M_ME_TB_1 [101遗留/104禁用]', grp: 'int', time: 'cp24', legacy: true, cots: [3, 5] },
  { value: 35, label: 'T35 M_ME_TE_1 (标度化 CP56)', grp: 'int', time: 'cp56', cots: [3, 5] },
  { value: 13, label: 'T13 M_ME_NC_1 (短浮点无时标)', grp: 'float', cots: [1, 2, 3, 5, 20] },
  { value: 14, label: 'T14 M_ME_TC_1 [101遗留/104禁用]', grp: 'float', time: 'cp24', legacy: true, cots: [3, 5] },
  { value: 36, label: 'T36 M_ME_TF_1 (短浮点 CP56)', grp: 'float', time: 'cp56', cots: [3, 5] },
  { value: 15, label: 'T15 M_IT_NA_1 (累计量无时标)', grp: 'it', cots: [3, 37, 38, 39, 40, 41] },
  { value: 16, label: 'T16 M_IT_TA_1 [101遗留/104禁用]', grp: 'it', time: 'cp24', legacy: true, cots: [3, 37] },
  { value: 37, label: 'T37 M_IT_TB_1 (累计量 CP56)', grp: 'it', time: 'cp56', cots: [3, 37, 38, 39, 40, 41] },
  { value: 17, label: 'T17 M_EP_TA_1 [101遗留/104禁用]', grp: 'ep', time: 'cp24', legacy: true, cots: [3] },
  { value: 18, label: 'T18 M_EP_TB_1 [101遗留/104禁用]', grp: 'ep', time: 'cp24', legacy: true, cots: [3] },
  { value: 19, label: 'T19 M_EP_TC_1 [101遗留/104禁用]', grp: 'ep', time: 'cp24', legacy: true, cots: [3] },
  { value: 38, label: 'T38 M_EP_TD_1 (保护事件 CP56)', grp: 'ep', time: 'cp56', cots: [3] },
  { value: 39, label: 'T39 M_EP_TE_1 (保护启动 CP56)', grp: 'ep', time: 'cp56', cots: [3] },
  { value: 40, label: 'T40 M_EP_TF_1 (保护出口 CP56)', grp: 'ep', time: 'cp56', cots: [3] },
  { value: 70, label: 'T70 M_EI_NA_1 (初始化结束)', grp: 'ei', cots: [4] },
]

const COT_LABEL_MAP = {
  1: '1 周期/循环',
  2: '2 背景扫描',
  3: '3 突发/SOE',
  4: '4 初始化',
  5: '5 被请求',
  11: '11 远方命令反馈',
  12: '12 当地命令反馈',
  20: '20 站召唤',
  37: '37 计数总召',
  38: '38 计数第1组',
  39: '39 计数第2组',
  40: '40 计数第3组',
  41: '41 计数第4组',
}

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

const IEC104_OP_OPTIONS = [
  { value: 'T45', label: 'T45 C_SC_NA_1 (单点遥控)' },
  { value: 'T46', label: 'T46 C_DC_NA_1 (双点遥控)' },
  { value: 'T47', label: 'T47 C_RC_NA_1 (步调节)' },
  { value: 'T48', label: 'T48 C_SE_NA_1 (归一化设点)' },
  { value: 'T49', label: 'T49 C_SE_NB_1 (标度化设点)' },
  { value: 'T50', label: 'T50 C_SE_NC_1 (短浮点设点)' },
  { value: 'T100', label: 'T100 C_IC_NA_1 (总召唤)' },
  { value: 'T101', label: 'T101 C_CI_NA_1 (计数量总召)' },
  { value: 'T102', label: 'T102 C_RD_NA_1 (读命令)' },
  { value: 'T103', label: 'T103 C_CS_NA_1 (时钟同步)' },
  { value: 'T104', label: 'T104 C_TS_NA_1 (测试命令)' },
  { value: 'T105', label: 'T105 C_RP_NA_1 (复位进程)' },
  { value: 'T110', label: 'T110 P_ME_NA_1 (归一化参数)' },
  { value: 'T122', label: 'T122 F_SC_NA_1 (文件召唤/目录)' },
]
const IEC104_ERR_OPTIONS = [
  { value: '44', label: '44 未知的类型标识 (COT=44)' },
  { value: '45', label: '45 未知的传送原因 (COT=45)' },
  { value: '46', label: '46 未知的应用公共地址 (COT=46)' },
  { value: '47', label: '47 未知的信息对象地址 (COT=47)' },
]
const iec104ExtraStats = computed(() => {
  const list = [
    { label: 'STARTDT 激活', value: stats.dataActiveCnt, tone: 'ok' },
    { label: '突发/SOE', value: stats.totalSpont },
  ]
  if (stats.lastClockSync) list.push({ label: '最近对时', value: stats.lastClockSync })
  return list
})
const mappedConns = computed(() => (conns.value || []).map((c) => ({
  id: String(c.id),
  remoteAddr: c.remoteAddr,
  identity: `${c.dataActive ? '已激活' : '未激活'} · N(S)=${c.sendSeq} N(R)=${c.recvSeq} 未确认=${c.unackedSent}`,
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

const DEFAULT_TYPE_OPTIONS = {
  sp: [
    { value: 0, label: '自动 (默认 T1)' },
    { value: 1, label: 'T1 M_SP_NA_1 (无时标)' },
    { value: 2, label: 'T2 M_SP_TA_1 (CP24)' },
    { value: 30, label: 'T30 M_SP_TB_1 (CP56)' },
  ],
  dp: [
    { value: 0, label: '自动 (默认 T3)' },
    { value: 3, label: 'T3 M_DP_NA_1 (无时标)' },
    { value: 4, label: 'T4 M_DP_TA_1 (CP24)' },
    { value: 31, label: 'T31 M_DP_TB_1 (CP56)' },
  ],
  st: [
    { value: 0, label: '自动 (默认 T5)' },
    { value: 5, label: 'T5 M_ST_NA_1 (无时标)' },
    { value: 6, label: 'T6 M_ST_TA_1 (CP24)' },
    { value: 32, label: 'T32 M_ST_TB_1 (CP56)' },
  ],
  bo: [
    { value: 0, label: '自动 (默认 T7)' },
    { value: 7, label: 'T7 M_BO_NA_1 (无时标)' },
    { value: 8, label: 'T8 M_BO_TA_1 (CP24)' },
    { value: 33, label: 'T33 M_BO_TB_1 (CP56)' },
  ],
  ps: [
    { value: 20, label: 'T20 M_PS_NA_1 (SCD)' },
  ],
  me_nva: [
    { value: 0, label: '自动 (默认 T9)' },
    { value: 9, label: 'T9 M_ME_NA_1 (无时标)' },
    { value: 10, label: 'T10 M_ME_TA_1 (CP24)' },
    { value: 21, label: 'T21 M_ME_ND_1 (无品质)' },
    { value: 34, label: 'T34 M_ME_TD_1 (CP56)' },
  ],
  me_sva: [
    { value: 0, label: '自动 (默认 T11)' },
    { value: 11, label: 'T11 M_ME_NB_1 (无时标)' },
    { value: 12, label: 'T12 M_ME_TB_1 (CP24)' },
    { value: 35, label: 'T35 M_ME_TE_1 (CP56)' },
  ],
  me_short: [
    { value: 0, label: '自动 (默认 T13)' },
    { value: 13, label: 'T13 M_ME_NC_1 (无时标)' },
    { value: 14, label: 'T14 M_ME_TC_1 (CP24)' },
    { value: 36, label: 'T36 M_ME_TF_1 (CP56)' },
  ],
  it: [
    { value: 0, label: '自动 (默认 T15)' },
    { value: 15, label: 'T15 M_IT_NA_1 (无时标)' },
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
}

const defaultTypeOptions = computed(() => {
  const opts = DEFAULT_TYPE_OPTIONS[pointForm.kind] || []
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

const customMeta = computed(() => CUSTOM_ASDU_TYPES.find((t) => t.value === customForm.typeId) || CUSTOM_ASDU_TYPES[0])
const visibleCustomTypes = computed(() =>
  config.allowIec101Legacy ? CUSTOM_ASDU_TYPES : CUSTOM_ASDU_TYPES.filter((t) => !t.legacy),
)
const allowedCustomCots = computed(() => (customMeta.value.cots || [3]).map((v) => ({ value: v, label: COT_LABEL_MAP[v] || String(v) })))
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
    sp: '单点遥信',
    dp: '双点遥信',
    st: '步位置',
    bo: '32位比特串',
    ps: '成组单点',
    me_short: '短浮点',
    me_sva: '标度化',
    me_nva: '归一化',
    it: '累计量',
    ep_event: '保护事件',
    ep_start: '保护启动',
    ep_output: '保护出口',
  }[k] || k
}

function formatPointValue(p) {
  switch (p.kind) {
    case 'sp': return p.boolVal ? '合 / 1 (ON)' : '分 / 0 (OFF)'
    case 'dp': return ({ 0: '不确定(0)', 1: '分(1)', 2: '合(2)', 3: '中间(3)' }[p.dpi] ?? String(p.dpi))
    case 'st': return `档位 ${p.stepVal ?? 0}${p.boolVal ? ' (瞬)' : ''}`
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
    ElMessage.error(`加载 IEC 104 服务端状态失败: ${formatError(e)}`)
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
    ElMessage.success('点位已保存')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDeletePoint(row) {
  try {
    await ElMessageBox.confirm(`确认删除点位 CA=${row.ca} IOA=${row.ioa} (${row.name})？`, '确认', { type: 'warning' })
    points.value = (await invoke('delete_point', { ca: row.ca, ioa: row.ioa })) || []
  } catch {}
}

async function onPushPointMode(row, timeMode = 'cp56') {
  try {
    const res = await invoke('push_point', { ca: row.ca, ioa: row.ioa, timeMode })
    ElMessage.success(`已向 ${res?.sent ?? 0} 个已激活主站突发上送 (${timeMode.toUpperCase()})`)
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
    ElMessage.success(`已发送 T${customForm.typeId} 至 ${res?.sent ?? 0} 个已激活主站`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onLoadDemo() {
  try {
    points.value = (await invoke('load_demo')) || []
    ElMessage.success('已重新加载 IEC 104 示例点表')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onApplyConfig() {
  try {
    await invoke('update_config', buildConfigPayload())
    ElMessage.success('IEC 104 服务端参数已应用并保存')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onSaveConfigFile() {
  try {
    const res = await invoke('save_config_file', { path: configPath.value.trim(), config: buildConfigPayload() })
    if (res?.configPath) configPath.value = res.configPath
    ElMessage.success(`已保存配置文件: ${configPath.value}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onReloadConfigFile() {
  try {
    applySnapshot(await invoke('load_config_file', { path: configPath.value.trim() }))
    ElMessage.success('已重新加载配置文件')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onBrowseConfigFile() {
  try {
    const chosen = await pickOpenFile('选择 IEC 104 服务端配置文件', '*.json')
    if (!chosen) return
    applySnapshot(await invoke('load_config_file', { path: chosen }))
    ElMessage.success(`已切换配置: ${chosen}`)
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
    ElMessage.success(`已另存配置: ${configPath.value}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onResetConfigPath() {
  try {
    applySnapshot(await invoke('reset_config_path'))
    ElMessage.success('已恢复默认配置文件')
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
    ElMessage.success('IEC 104 仿真规则已应用')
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
    ElMessage.success('统计已清零')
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
    ElMessage.success('连接控制与异常注入规则已保存并生效')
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
    ElMessage.success('已切换 IEC 104 文件目录并保存')
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onImportFile() {
  try {
    const localPath = await pickOpenFile('选择要导入到 IEC 104 服务端的本地文件', '*.*')
    if (!localPath) return
    const { value: nofStr } = await ElMessageBox.prompt('请输入 NOF 编号 (1..65535，留空自动分配)', '导入文件', {
      inputValue: '',
    })
    const nof = nofStr && nofStr.trim() ? Number.parseInt(nofStr.trim(), 10) : 0
    applyFileList(await invoke('import_file', { localPath, nof: Number.isFinite(nof) ? nof : 0 }))
    ElMessage.success('导入成功')
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onExportFile(row) {
  try {
    const localPath = await pickSaveFile(row.fileName || `NOF_${row.nof}.bin`, '*.*')
    if (!localPath) return
    await invoke('export_file', { nof: row.nof, localPath })
    ElMessage.success(`已导出到: ${localPath}`)
  } catch (e) {
    ElMessage.error(formatError(e))
  }
}

async function onDeleteServerFile(row) {
  try {
    await ElMessageBox.confirm(`确认删除 NOF=${row.nof} (${row.fileName})？`, '确认', { type: 'warning' })
    applyFileList(await invoke('delete_file', { nof: row.nof }))
  } catch (e) {
    if (e !== 'cancel' && e !== 'close') ElMessage.error(formatError(e))
  }
}

async function onSeedDemoFiles() {
  try {
    applyFileList(await invoke('init_demo_files'))
    ElMessage.success('已生成示例文件 (NOF=1..3)')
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
    <el-tab-pane :label="`点表与突发上送 (${points.length})`" name="points">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="toolbar" style="margin-bottom: 0">
          <div class="toolbar-group">
            <span class="muted">类型筛选:</span>
            <el-select v-model="kindFilter" style="width: 170px">
              <el-option value="__ALL__" label="全部点位" />
              <el-option v-for="o in KIND_OPTIONS" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-button :icon="Refresh" @click="refreshPoints">刷新</el-button>
            <el-button @click="onLoadDemo">加载示例点表</el-button>
          </div>
          <div class="toolbar-group">
            <el-button type="primary" :icon="Plus" @click="openNewPoint">新增点位</el-button>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="filteredPoints" height="100%" border stripe size="small" empty-text="暂无点位">
            <el-table-column prop="ca" label="CA" width="60" align="center" class-name="mono" />
            <el-table-column prop="ioa" label="IOA" width="82" align="right" class-name="mono" />
            <el-table-column label="类型" width="90" align="center">
              <template #default="{ row }"><el-tag size="small" type="info">{{ kindLabel(row.kind) }}</el-tag></template>
            </el-table-column>
            <el-table-column label="默认 TypeID" width="94" align="center" class-name="mono">
              <template #default="{ row }">
                <el-tag size="small" :type="row.defaultTypeId ? 'primary' : 'info'">{{ row.defaultTypeId ? `T${row.defaultTypeId}` : '自动' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="name" label="点位名称" min-width="170" />
            <el-table-column label="当前值" width="130" class-name="mono">
              <template #default="{ row }">{{ formatPointValue(row) }}</template>
            </el-table-column>
            <el-table-column label="遥控/设点" width="86" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.writable ? 'success' : 'info'">{{ row.writable ? '允许' : '只读' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="updatedAt" label="更新时间" width="82" class-name="mono" />
            <el-table-column prop="description" label="说明" min-width="140" show-overflow-tooltip />
            <el-table-column label="操作" width="245" align="center">
              <template #default="{ row }">
                <el-dropdown trigger="click" split-button size="small" type="primary" @click="onPushPointMode(row, 'default')" @command="(m) => onPushPointMode(row, m)">
                  {{ row.defaultTypeId ? `上送 T${row.defaultTypeId}` : '默认上送' }}
                  <template #dropdown>
                    <el-dropdown-menu>
                      <el-dropdown-item command="default">按默认 TypeID 上送</el-dropdown-item>
                      <el-dropdown-item v-if="!row.kind.startsWith('ep_')" command="none">无时标上送</el-dropdown-item>
                      <el-dropdown-item v-if="config.allowIec101Legacy && row.kind !== 'ps'" command="cp24">CP24 短时标 [101遗留]</el-dropdown-item>
                      <el-dropdown-item v-if="row.kind !== 'ps'" command="cp56">CP56 长时标上送</el-dropdown-item>
                      <el-dropdown-item v-if="row.kind === 'me_nva'" command="nd">M_ME_ND_1 (T21 无品质)</el-dropdown-item>
                    </el-dropdown-menu>
                  </template>
                </el-dropdown>
                <el-button link type="warning" style="margin-left: 6px" @click="openEditPoint(row)">编辑</el-button>
                <el-button link type="danger" @click="onDeletePoint(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 2: Connections & Stats -->
    <el-tab-pane label="连接与统计" name="conns">
      <ServerConnStatsPane
        mode="tcp"
        :running="running"
        :listen-addr="listenAddr"
        :stats="stats"
        :conns="mappedConns"
        identity-label="链路状态 / APCI 窗口"
        :extra-stats="iec104ExtraStats"
        :governance="config.governance"
        @reset-stats="onResetStats"
        @disconnect-conn="onDisconnectConn"
        @save-governance="onSaveGovernance"
      />
    </el-tab-pane>

    <!-- Tab 3: Config -->
    <el-tab-pane label="服务配置" name="config">
      <div style="overflow: auto; padding-right: 4px">
        <div class="section-card">
          <div class="section-title">
            <span>配置文件</span>
            <span class="muted" style="font-weight: 400">默认位于程序同级 protocolSim 目录 (iec104-server.json)，启动不存在自动生成</span>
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
          <div class="section-title">监听与 APCI / ASDU 参数</div>
          <el-form label-width="145px" style="max-width: 820px">
            <el-row :gutter="16">
              <el-col :span="12"><el-form-item label="监听地址"><el-input v-model="config.host" :disabled="running" class="mono" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="传输层协议"><el-select model-value="TCP" :disabled="running" style="width: 110px"><el-option value="TCP" label="TCP" /></el-select></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="监听端口"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="默认公共地址 (CA)"><el-input-number v-model="config.commonAddress" :min="1" :max="65534" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="最大并发连接"><el-input-number v-model="config.maxConnections" :min="1" :max="256" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="发送窗口 k"><el-input-number v-model="config.k" :min="1" :max="32767" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="确认阈值 w"><el-input-number v-model="config.w" :min="1" :max="32767" /></el-form-item></el-col>
              <el-col :span="8"><el-form-item label="t1 超时(s)"><el-input-number v-model="config.t1" :min="1" :max="255" /></el-form-item></el-col>
              <el-col :span="8"><el-form-item label="t2 确认(s)"><el-input-number v-model="config.t2" :min="1" :max="254" /></el-form-item></el-col>
              <el-col :span="8"><el-form-item label="t3 心跳(s)"><el-input-number v-model="config.t3" :min="1" :max="3600" /></el-form-item></el-col>
              <el-col :span="8"><el-form-item label="COT 字节"><el-select v-model="config.appParams.sizeCot" style="width: 90px"><el-option :value="1" label="1" /><el-option :value="2" label="2" /></el-select></el-form-item></el-col>
              <el-col :span="8"><el-form-item label="CA 字节"><el-select v-model="config.appParams.sizeCa" style="width: 90px"><el-option :value="1" label="1" /><el-option :value="2" label="2" /></el-select></el-form-item></el-col>
              <el-col :span="8"><el-form-item label="IOA 字节"><el-select v-model="config.appParams.sizeIoa" style="width: 90px"><el-option :value="1" label="1" /><el-option :value="2" label="2" /><el-option :value="3" label="3" /></el-select></el-form-item></el-col>
              <el-col :span="24"><span class="muted" style="font-size: 11px">提示：IEC 60870-5-104 规范固定 COT=2、CA=2、IOA=3；其余长度仅用于 IEC 101 兼容调试。</span></el-col>
              <el-col :span="12"><el-form-item label="应答延时 (ms)"><el-input-number v-model="config.responseDelayMs" :min="0" :max="30000" :step="50" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="严格校验 CA"><el-switch v-model="config.strictCa" active-text="未知返回 COT=46" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="启动发 M_EI_NA_1"><el-switch v-model="config.sendInitEnd" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="总召带时标(非标)"><el-switch v-model="config.useTimeTagOnGi" active-text="偏离104规范" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="兼容101遗留类型"><el-switch v-model="config.allowIec101Legacy" active-text="CP24/T104/T106" /></el-form-item></el-col>
              <el-col :span="12"><el-form-item label="允许文件写删"><el-switch v-model="config.allowFileWrite" active-text="允许上传/删除" /></el-form-item></el-col>
            </el-row>
            <el-form-item label="IP 访问控制白名单">
              <div style="display: flex; flex-direction: column; gap: 6px; width: 100%">
                <el-switch v-model="config.ipWhitelistEnabled" active-text="启用白名单" />
                <el-input v-if="config.ipWhitelistEnabled" v-model="whitelistText" type="textarea" :rows="3" class="mono" />
              </div>
            </el-form-item>
          </el-form>
          <el-button type="primary" @click="onApplyConfig">应用配置并保存</el-button>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 4: File Services -->
    <el-tab-pane :label="`文件服务 (${serverFiles.length})`" name="files">
      <div style="display: flex; flex-direction: column; gap: 8px; height: 100%; overflow: hidden">
        <div class="section-card" style="margin-bottom: 0; padding: 10px 12px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px">
            <span class="muted">存储目录:</span>
            <el-input v-model="fileStoreDirInput" class="mono" style="flex: 1; min-width: 260px" />
            <el-button @click="onApplyFileDir">切换目录并保存</el-button>
            <el-button :icon="Refresh" @click="onRefreshFiles">刷新</el-button>
          </div>
          <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
            <div class="toolbar-group">
              <el-button type="primary" :icon="Upload" @click="onImportFile">导入本地文件</el-button>
              <el-button @click="onSeedDemoFiles">生成示例文件</el-button>
            </div>
            <span class="muted" style="font-size: 12px">
              已支持 TypeID 120–126 (COT=13) 文件目录 / 下载 / 上传 / 删除（写入权限: {{ config.allowFileWrite ? '允许' : '只读' }}）
            </span>
          </div>
        </div>
        <div class="table-scroll">
          <el-table :data="serverFiles" height="100%" border stripe size="small" empty-text="文件目录为空，可点击“导入本地文件”或“生成示例文件”">
            <el-table-column prop="nof" label="NOF" width="76" align="center" class-name="mono" />
            <el-table-column prop="fileName" label="本地文件名" min-width="220" class-name="mono" />
            <el-table-column label="大小" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ formatFileSize(row.size) }}</template>
            </el-table-column>
            <el-table-column prop="modifiedAt" label="修改时间" width="170" class-name="mono" />
            <el-table-column label="操作" width="140" align="center">
              <template #default="{ row }">
                <el-button link type="primary" :icon="Download" @click="onExportFile(row)">导出</el-button>
                <el-button link type="danger" @click="onDeleteServerFile(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </div>
    </el-tab-pane>

    <!-- Tab 5: Fault Injection & Simulation Rules -->
    <el-tab-pane label="仿真 / 异常注入" name="sim">
      <ServerFaultSimPane
        mode="tcp"
        :governance="config.governance"
        :op-options="IEC104_OP_OPTIONS"
        :error-code-options="IEC104_ERR_OPTIONS"
        target-placeholder="CA:IOA 或空=全部"
        :show-sim="false"
        @save-governance="onSaveGovernance"
      >
        <template #extra>
          <div class="section-card" style="margin-bottom: 0">
            <div class="section-title">
              <span>点位自动仿真与突发上送规则 (IEC 104)</span>
              <div class="toolbar-group">
                <el-button size="small" :icon="Plus" @click="addSimRule">新增规则</el-button>
                <el-button size="small" type="primary" @click="saveSimRules">应用仿真规则</el-button>
              </div>
            </div>
            <el-table :data="config.simRules" border size="small" empty-text="暂无仿真规则">
              <el-table-column label="启用" width="56" align="center"><template #default="{ row }"><el-switch v-model="row.enabled" /></template></el-table-column>
              <el-table-column label="CA" width="66"><template #default="{ row }"><el-input-number v-model="row.ca" :controls="false" style="width: 100%" /></template></el-table-column>
              <el-table-column label="IOA" width="90"><template #default="{ row }"><el-input-number v-model="row.ioa" :controls="false" style="width: 100%" /></template></el-table-column>
              <el-table-column label="模式" width="102">
                <template #default="{ row }">
                  <el-select v-model="row.mode" style="width: 100%">
                    <el-option value="sine" label="正弦波" />
                    <el-option value="ramp" label="递增" />
                    <el-option value="random" label="随机" />
                    <el-option value="toggle" label="翻转" />
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column label="Min" width="80"><template #default="{ row }"><el-input-number v-model="row.min" :controls="false" style="width: 100%" /></template></el-table-column>
              <el-table-column label="Max" width="80"><template #default="{ row }"><el-input-number v-model="row.max" :controls="false" style="width: 100%" /></template></el-table-column>
              <el-table-column label="Step" width="70"><template #default="{ row }"><el-input-number v-model="row.step" :controls="false" style="width: 100%" /></template></el-table-column>
              <el-table-column label="周期(ms)" width="90"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" :controls="false" style="width: 100%" /></template></el-table-column>
              <el-table-column label="自动上送" width="76" align="center"><template #default="{ row }"><el-switch v-model="row.autoPush" /></template></el-table-column>
              <el-table-column width="46" align="center"><template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="config.simRules.splice($index, 1)" /></template></el-table-column>
            </el-table>
          </div>
        </template>
      </ServerFaultSimPane>
    </el-tab-pane>
    <!-- Tab 6: Extended ASDU Sender & Parameters -->
    <el-tab-pane :label="`扩展 ASDU 与参数 (${loadedParams.length})`" name="custom">
      <div style="overflow: auto; padding-right: 4px; display: flex; flex-direction: column; gap: 8px">
        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">按 TypeID 发送测试 / 突发 ASDU（默认仅显示 IEC 104 合法监视/保护/初始化类型，按规范限制合法 COT）</div>
          <el-form inline label-width="76px">
            <el-form-item label="TypeID">
              <el-select v-model="customForm.typeId" style="width: 265px" filterable @change="onCustomTypeChange">
                <el-option v-for="t in visibleCustomTypes" :key="t.value" :value="t.value" :label="t.label" />
              </el-select>
            </el-form-item>
            <el-form-item label="COT">
              <el-select v-model="customForm.cot" style="width: 165px">
                <el-option v-for="c in allowedCustomCots" :key="c.value" :value="c.value" :label="c.label" />
              </el-select>
            </el-form-item>
            <el-form-item label="CA"><el-input-number v-model="customForm.ca" :min="1" :max="65534" style="width: 100px" /></el-form-item>
            <el-form-item v-if="customForm.typeId !== 70" label="IOA"><el-input-number v-model="customForm.ioa" :min="0" :max="16777215" style="width: 120px" /></el-form-item>
          </el-form>
          <el-form inline label-width="76px" style="margin-top: 4px">
            <el-form-item v-if="customMeta.grp === 'sp'" label="单点状态"><el-switch v-model="customForm.boolVal" active-text="合(1)" inactive-text="分(0)" /></el-form-item>
            <el-form-item v-if="customMeta.grp === 'dp'" label="双点 DPI">
              <el-select v-model="customForm.dpi" style="width: 120px">
                <el-option :value="0" label="0 不确定" />
                <el-option :value="1" label="1 分" />
                <el-option :value="2" label="2 合" />
                <el-option :value="3" label="3 中间" />
              </el-select>
            </el-form-item>
            <template v-if="customMeta.grp === 'st'">
              <el-form-item label="步位置"><el-input-number v-model="customForm.stepVal" :min="-64" :max="63" style="width: 110px" /></el-form-item>
              <el-form-item label="瞬态位T"><el-switch v-model="customForm.boolVal" /></el-form-item>
            </template>
            <el-form-item v-if="customMeta.grp === 'bo' || customMeta.grp === 'ps'" label="值(Hex)"><el-input v-model="customForm.uintHex" class="mono" style="width: 130px" /></el-form-item>
            <el-form-item v-if="customMeta.grp === 'ps'" label="CDn(Hex)"><el-input v-model="customForm.cdnHex" class="mono" style="width: 100px" /></el-form-item>
            <el-form-item v-if="customMeta.grp === 'float'" label="浮点值"><el-input-number v-model="customForm.floatVal" :precision="4" :step="0.5" style="width: 130px" /></el-form-item>
            <el-form-item v-if="customMeta.grp === 'int' || customMeta.grp === 'it'" label="整数值"><el-input-number v-model="customForm.intVal" style="width: 130px" /></el-form-item>
            <template v-if="customMeta.grp === 'ep'">
              <el-form-item label="事件/Hex"><el-input v-model="customForm.qualifierHex" class="mono" style="width: 90px" /></el-form-item>
              <el-form-item label="延时(ms)"><el-input-number v-model="customForm.elapsedMs" :min="0" :max="65535" style="width: 110px" /></el-form-item>
            </template>
            <el-form-item v-if="customMeta.grp === 'it' || customMeta.grp === 'ei'" :label="customMeta.grp === 'ei' ? 'COI(Hex)' : 'BCR标志'"><el-input v-model="customForm.qualifierHex" class="mono" style="width: 90px" /></el-form-item>
            <el-form-item v-if="customForm.typeId !== 21 && customMeta.grp !== 'ei' && customMeta.grp !== 'it'" label="品质(Hex)"><el-input v-model="customForm.qualityHex" class="mono" style="width: 80px" /></el-form-item>
            <el-form-item><el-button type="primary" :icon="Promotion" @click="onSendCustomASDU">发送 ASDU</el-button></el-form-item>
          </el-form>
        </div>

        <div class="section-card" style="margin-bottom: 0">
          <div class="section-title">主站下发的参数表（P_ME_NA/NB/NC_1 与 P_AC_NA_1 激活状态）</div>
          <el-table :data="loadedParams" border stripe size="small" empty-text="暂未收到主站下发的 P_ME_* 参数">
            <el-table-column prop="ca" label="CA" width="60" align="center" class-name="mono" />
            <el-table-column prop="ioa" label="IOA" width="82" align="right" class-name="mono" />
            <el-table-column prop="typeName" label="类型" min-width="160" class-name="mono" />
            <el-table-column prop="kpa" label="KPA" width="60" align="center" class-name="mono" />
            <el-table-column label="QPM" width="76" align="center" class-name="mono">
              <template #default="{ row }">0x{{ hexPad(row.qpm, 2) }}</template>
            </el-table-column>
            <el-table-column label="参数值" width="110" align="right" class-name="mono">
              <template #default="{ row }">{{ row.typeId === 111 ? row.intVal : Number(row.floatVal ?? 0).toFixed(4) }}</template>
            </el-table-column>
            <el-table-column label="状态" width="90" align="center">
              <template #default="{ row }">
                <el-tag size="small" :type="row.active ? 'success' : 'warning'">{{ row.active ? '已激活' : '待激活' }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="qpa" label="QPA" width="60" align="center" class-name="mono" />
            <el-table-column prop="updatedAt" label="更新时间" width="92" class-name="mono" />
          </el-table>
        </div>
      </div>
    </el-tab-pane>
  </el-tabs>

  <el-dialog v-model="pointDlg" title="编辑 IEC 104 点位" width="480px">
    <el-form label-width="96px">
      <el-form-item label="公共地址 CA"><el-input-number v-model="pointForm.ca" :min="1" :max="65534" /></el-form-item>
      <el-form-item label="信息体 IOA"><el-input-number v-model="pointForm.ioa" :min="0" :max="16777215" /></el-form-item>
      <el-form-item label="点位类型">
        <el-select v-model="pointForm.kind" style="width: 100%" @change="onPointKindChange">
          <el-option v-for="o in KIND_OPTIONS" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
      <el-form-item label="默认 TypeID">
        <el-select v-model="pointForm.defaultTypeId" style="width: 100%">
          <el-option v-for="o in defaultTypeOptions" :key="o.value" :value="o.value" :label="o.label" />
        </el-select>
      </el-form-item>
      <el-form-item label="名称"><el-input v-model="pointForm.name" /></el-form-item>
      <el-form-item label="召唤组别">
        <el-input-number v-model="pointForm.group" :min="0" :max="16" style="width: 120px" />
        <span class="muted" style="margin-left: 8px; font-size: 12px">0=仅总召(QOI=20)；1~16=响应组召</span>
      </el-form-item>
      <el-form-item v-if="pointForm.kind === 'sp'" label="当前状态"><el-switch v-model="pointForm.boolVal" active-text="合(1)" inactive-text="分(0)" /></el-form-item>
      <el-form-item v-else-if="pointForm.kind === 'dp'" label="双点状态">
        <el-select v-model="pointForm.dpi" style="width: 100%">
          <el-option :value="0" label="0 — 不确定" />
          <el-option :value="1" label="1 — 分" />
          <el-option :value="2" label="2 — 合" />
          <el-option :value="3" label="3 — 中间" />
        </el-select>
      </el-form-item>
      <template v-else-if="pointForm.kind === 'st'">
        <el-form-item label="步位置(-64..63)"><el-input-number v-model="pointForm.stepVal" :min="-64" :max="63" style="width: 100%" /></el-form-item>
        <el-form-item label="瞬态位 (T)"><el-switch v-model="pointForm.boolVal" /></el-form-item>
      </template>
      <template v-else-if="pointForm.kind === 'bo' || pointForm.kind === 'ps'">
        <el-form-item :label="pointForm.kind === 'ps' ? 'STn (16位Hex)' : '比特串 (Hex)'"><el-input v-model="pointForm.uintHex" class="mono" /></el-form-item>
        <el-form-item v-if="pointForm.kind === 'ps'" label="CDn (16位Hex)"><el-input v-model="pointForm.cdnHex" class="mono" /></el-form-item>
      </template>
      <template v-else-if="pointForm.kind.startsWith('ep_')">
        <el-form-item label="事件/状态(Hex)"><el-input v-model="pointForm.qualifierHex" class="mono" /></el-form-item>
        <el-form-item label="动作时间(ms)"><el-input-number v-model="pointForm.elapsedMs" :min="0" :max="65535" style="width: 100%" /></el-form-item>
      </template>
      <template v-else-if="pointForm.kind === 'me_sva' || pointForm.kind === 'it'">
        <el-form-item label="整数值"><el-input-number v-model="pointForm.intVal" style="width: 100%" /></el-form-item>
        <el-form-item v-if="pointForm.kind === 'it'" label="BCR标志(Hex)"><el-input v-model="pointForm.qualifierHex" class="mono" /></el-form-item>
      </template>
      <el-form-item v-else label="浮点值">
        <el-input-number v-model="pointForm.floatVal" :precision="4" :step="0.1" style="width: 100%" />
      </el-form-item>
      <el-form-item label="品质字节"><el-input-number v-model="pointForm.quality" :min="0" :max="255" style="width: 120px" /></el-form-item>
      <el-form-item label="允许遥控设点"><el-switch v-model="pointForm.writable" /></el-form-item>
      <el-form-item label="说明"><el-input v-model="pointForm.description" /></el-form-item>
    </el-form>
    <template #footer>
      <el-button @click="pointDlg = false">取消</el-button>
      <el-button type="primary" @click="submitPoint">保存</el-button>
    </template>
  </el-dialog>
</template>
