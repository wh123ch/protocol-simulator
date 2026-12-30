<script setup>
import { ref, computed, watch, nextTick, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Delete, Download, ArrowDown, ArrowUp } from '@element-plus/icons-vue'
import { saveTextFile } from '../api'
import { logsToCSV } from '../utils/modbus'
import { t } from '../i18n'

const props = defineProps({
  logs: { type: Array, default: () => [] },
  prefix: { type: String, default: 'modbus' },
})
const emit = defineEmits(['clear'])

const STORAGE_KEY = 'protosim_log_panel_height'
const DEFAULT_LOG_HEIGHT = 240
const MIN_LOG_HEIGHT = 120

function clampLogHeight(h) {
  const maxH = Math.max(MIN_LOG_HEIGHT, window.innerHeight - 190)
  return Math.min(Math.max(Math.round(h), MIN_LOG_HEIGHT), maxH)
}

function loadSavedLogHeight() {
  try {
    const v = Number(localStorage.getItem(STORAGE_KEY))
    if (Number.isFinite(v) && v >= MIN_LOG_HEIGHT) return clampLogHeight(v)
  } catch {}
  return DEFAULT_LOG_HEIGHT
}

const collapsed = ref(false)
const logHeight = ref(loadSavedLogHeight())
const dragging = ref(false)
let dragStartY = 0
let dragStartH = 0

function onResizeMove(e) {
  if (!dragging.value) return
  const delta = dragStartY - e.clientY
  logHeight.value = clampLogHeight(dragStartH + delta)
}

function onResizeEnd() {
  if (!dragging.value) return
  dragging.value = false
  document.body.style.userSelect = ''
  document.body.style.cursor = ''
  window.removeEventListener('mousemove', onResizeMove)
  window.removeEventListener('mouseup', onResizeEnd)
  try { localStorage.setItem(STORAGE_KEY, String(logHeight.value)) } catch {}
}

function onResizeStart(e) {
  if (collapsed.value) return
  dragging.value = true
  dragStartY = e.clientY
  dragStartH = logHeight.value
  document.body.style.userSelect = 'none'
  document.body.style.cursor = 'ns-resize'
  window.addEventListener('mousemove', onResizeMove)
  window.addEventListener('mouseup', onResizeEnd)
}

function onResetHeight() {
  logHeight.value = clampLogHeight(DEFAULT_LOG_HEIGHT)
  try { localStorage.setItem(STORAGE_KEY, String(logHeight.value)) } catch {}
}

function onWindowResize() {
  logHeight.value = clampLogHeight(logHeight.value)
}

onMounted(() => window.addEventListener('resize', onWindowResize))
onBeforeUnmount(() => {
  window.removeEventListener('resize', onWindowResize)
  window.removeEventListener('mousemove', onResizeMove)
  window.removeEventListener('mouseup', onResizeEnd)
  document.body.style.userSelect = ''
  document.body.style.cursor = ''
})

const dirFilter = ref('ALL')
const onlyErrors = ref(false)
const keyword = ref('')
const autoScroll = ref(true)
const selected = ref(null)
const tableRef = ref(null)

const filtered = computed(() => {
  const kw = keyword.value.trim().toLowerCase()
  return props.logs.filter((l) => {
    if (dirFilter.value !== 'ALL' && l.direction !== dirFilter.value) return false
    if (onlyErrors.value && !l.isError) return false
    if (kw) {
      const hay = `${l.summary || ''} ${l.rawHex || ''} ${l.peer || ''} ${l.fc || ''}`.toLowerCase()
      if (!hay.includes(kw)) return false
    }
    return true
  })
})

watch(
  () => props.logs.length,
  async () => {
    if (!autoScroll.value || collapsed.value || !tableRef.value) return
    await nextTick()
    const body = tableRef.value.$el?.querySelector('.el-scrollbar__wrap')
    if (body) body.scrollTop = body.scrollHeight
  },
)

function rowClassName({ row }) {
  return row.isError ? 'error-row' : ''
}

function fmtTx(tx) {
  if (tx === undefined || tx === null) return '-'
  return '0x' + tx.toString(16).toUpperCase().padStart(4, '0')
}

async function onExport() {
  if (!filtered.value.length) {
    ElMessage.warning(t('log.emptyExport'))
    return
  }
  const csv = logsToCSV(filtered.value)
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
  try {
    const saved = await saveTextFile(`${props.prefix}-logs-${stamp}.csv`, csv)
    if (saved) ElMessage.success(t('log.exportedTo', { path: saved }))
  } catch (e) {
    ElMessage.error(t('log.exportFailed', { err: e }))
  }
}

function copyHex(text) {
  if (!text) return
  navigator.clipboard?.writeText(text).then(() => ElMessage.success(t('log.copiedHex')))
}
</script>

<template>
  <div
    class="log-pane"
    :class="{ collapsed, dragging }"
    :style="collapsed ? undefined : { height: `${logHeight}px` }"
  >
    <div
      v-if="!collapsed"
      class="log-resizer"
      :title="t('log.resizerTitle')"
      @mousedown.prevent="onResizeStart"
      @dblclick="onResetHeight"
    >
      <span class="log-resizer-grip"></span>
    </div>
    <div class="log-header">
      <div class="toolbar-group">
        <strong style="font-size: 12px">{{ t('log.title') }}</strong>
        <span class="muted mono">({{ filtered.length }} / {{ logs.length }})</span>
        <el-radio-group v-model="dirFilter" size="small">
          <el-radio-button value="ALL">{{ t('log.all') }}</el-radio-button>
          <el-radio-button value="TX">TX</el-radio-button>
          <el-radio-button value="RX">RX</el-radio-button>
          <el-radio-button value="SYS">SYS</el-radio-button>
        </el-radio-group>
        <el-checkbox v-model="onlyErrors" :label="t('log.onlyErrors')" />
        <el-input
          v-model="keyword"
          :placeholder="t('log.searchPlaceholder')"
          clearable
          style="width: 215px"
        />
      </div>
      <div class="toolbar-group">
        <el-checkbox v-model="autoScroll" :label="t('log.autoScroll')" />
        <el-button :icon="Download" @click="onExport">{{ t('log.exportCsv') }}</el-button>
        <el-button :icon="Delete" @click="emit('clear'); selected = null">{{ t('log.clear') }}</el-button>
        <el-button :icon="collapsed ? ArrowUp : ArrowDown" text @click="collapsed = !collapsed">
          {{ collapsed ? t('log.expand') : t('log.collapse') }}
        </el-button>
      </div>
    </div>

    <div v-show="!collapsed" class="log-body">
      <div class="log-table-wrap">
        <el-table
          ref="tableRef"
          :data="filtered"
          height="100%"
          stripe
          highlight-current-row
          :row-class-name="rowClassName"
          row-key="id"
          style="width: 100%"
          @current-change="(row) => (selected = row)"
        >
          <el-table-column prop="time" :label="t('log.colTime')" width="96" class-name="mono" />
          <el-table-column :label="t('log.colDir')" width="58" align="center">
            <template #default="{ row }">
              <span class="dir-badge" :class="row.isError && row.direction === 'SYS' ? 'ERR' : row.direction">
                {{ row.direction }}
              </span>
            </template>
          </el-table-column>
          <el-table-column prop="peer" :label="t('log.colPeer')" width="132" show-overflow-tooltip class-name="mono" />
          <el-table-column :label="t('log.colTid')" width="68" align="center" class-name="mono">
            <template #default="{ row }">{{ fmtTx(row.txId) }}</template>
          </el-table-column>
          <el-table-column :label="t('log.colUid')" width="48" align="center" class-name="mono">
            <template #default="{ row }">{{ row.unitId ?? '-' }}</template>
          </el-table-column>
          <el-table-column :label="t('log.colFc')" width="46" align="center" class-name="mono">
            <template #default="{ row }">{{ row.fc || '-' }}</template>
          </el-table-column>
          <el-table-column prop="summary" :label="t('log.colSummary')" min-width="230" show-overflow-tooltip />
          <el-table-column prop="rawHex" :label="t('log.colRawHex')" min-width="220" show-overflow-tooltip class-name="mono" />
        </el-table>
      </div>

      <div class="log-inspector">
        <template v-if="selected">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px">
            <strong style="font-size: 12px">{{ t('log.inspectorTitle') }}</strong>
            <el-button v-if="selected.rawHex" link type="primary" @click="copyHex(selected.rawHex)">{{ t('log.copyHex') }}</el-button>
          </div>
          <div class="muted" style="margin-bottom: 6px">{{ selected.summary }}</div>
          <div v-if="selected.rawHex" class="hex-box" style="margin-bottom: 8px; font-size: 11px">
            {{ selected.rawHex }}
          </div>
          <el-table v-if="selected.fields?.length" :data="selected.fields" size="small" border style="width: 100%">
            <el-table-column prop="name" :label="t('log.fieldName')" width="128" show-overflow-tooltip class-name="mono" />
            <el-table-column prop="raw" :label="t('log.fieldHex')" width="66" show-overflow-tooltip class-name="mono" />
            <el-table-column prop="value" :label="t('log.fieldValue')" min-width="100" show-overflow-tooltip />
          </el-table>
          <div v-else class="muted">{{ selected.direction === 'SYS' ? t('log.sysNoFields') : t('log.noFields') }}</div>
        </template>
        <div v-else class="placeholder-panel" style="height: 100%">
          <span class="muted">{{ t('log.pickHint') }}</span>
        </div>
      </div>
    </div>
  </div>
</template>
