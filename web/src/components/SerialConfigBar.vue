<script setup>
import { ref, computed, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { listSerialPorts, formatError } from '../api'
import { tr } from '../i18n'

const props = defineProps({
  modelValue: { type: Object, required: true },
  disabled: { type: Boolean, default: false },
  showMode: { type: Boolean, default: false },
  modeOptions: {
    type: Array,
    default: () => [],
  },
  mode: { type: String, default: 'serial' },
  showTimeout: { type: Boolean, default: true },
  showFrameGap: { type: Boolean, default: false },
})

const emit = defineEmits(['update:mode'])

const ports = ref([])
const loadingPorts = ref(false)

const baudOptions = [1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200]
const dataBitOptions = [5, 6, 7, 8]
const parityOptions = computed(() => [
  { value: 'N', label: tr('无 (N)', 'None (N)') },
  { value: 'E', label: tr('偶 (E)', 'Even (E)') },
  { value: 'O', label: tr('奇 (O)', 'Odd (O)') },
])
const stopBitOptions = ['1', '1.5', '2']

async function refreshPorts(notify = false) {
  loadingPorts.value = true
  try {
    const list = await listSerialPorts()
    ports.value = Array.isArray(list) ? list : []
    if (!props.modelValue.portName && ports.value.length > 0 && !props.disabled) {
      props.modelValue.portName = ports.value[0].name
    }
    if (notify) {
      ElMessage.success(ports.value.length ? tr(`已刷新串口 (${ports.value.length} 个)`, `Refreshed serial ports (${ports.value.length})`) : tr('未检测到可用系统串口', 'No serial ports detected'))
    }
  } catch (e) {
    ElMessage.error(tr(`获取系统串口失败: ${formatError(e)}`, `Failed to list serial ports: ${formatError(e)}`))
  } finally {
    loadingPorts.value = false
  }
}

onMounted(() => {
  refreshPorts(false)
})

defineExpose({ refreshPorts })
</script>

<template>
  <div class="serial-config-bar">
    <span class="muted">{{ tr('串口号', 'Port') }}</span>
    <el-select
      v-model="modelValue.portName"
      :disabled="disabled"
      filterable
      allow-create
      default-first-option
      size="small"
      style="width: 122px"
      :placeholder="ports.length ? tr('选择串口', 'Select port') : tr('无串口(可手输)', 'No port (editable)')"
      :no-data-text="tr('未检测到系统串口', 'No serial ports detected')"
    >
      <el-option v-for="p in ports" :key="p.name" :value="p.name" :label="p.name" />
    </el-select>
    <el-button
      size="small"
      :icon="Refresh"
      :loading="loadingPorts"
      :disabled="disabled"
      :title="tr('刷新系统串口列表', 'Refresh serial port list')"
      @click="refreshPorts(true)"
    />

    <template v-if="showMode && modeOptions.length">
      <span class="muted">{{ tr('通信方式', 'Transport') }}</span>
      <el-select
        :model-value="mode"
        :disabled="disabled"
        size="small"
        style="width: 122px"
        @change="(v) => emit('update:mode', v)"
      >
        <el-option v-for="opt in modeOptions" :key="opt.value" :value="opt.value" :label="opt.label" />
      </el-select>
    </template>

    <span class="muted">{{ tr('波特率', 'Baud') }}</span>
    <el-select
      v-model="modelValue.baudRate"
      :disabled="disabled"
      filterable
      allow-create
      default-first-option
      size="small"
      style="width: 96px"
      @change="(v) => { modelValue.baudRate = Number(v) || 9600 }"
    >
      <el-option v-for="b in baudOptions" :key="b" :value="b" :label="String(b)" />
    </el-select>

    <span class="muted">{{ tr('数据位', 'Data') }}</span>
    <el-select v-model="modelValue.dataBits" :disabled="disabled" size="small" style="width: 62px">
      <el-option v-for="d in dataBitOptions" :key="d" :value="d" :label="String(d)" />
    </el-select>

    <span class="muted">{{ tr('校验位', 'Parity') }}</span>
    <el-select v-model="modelValue.parity" :disabled="disabled" size="small" style="width: 96px">
      <el-option v-for="p in parityOptions" :key="p.value" :value="p.value" :label="p.label" />
    </el-select>

    <span class="muted">{{ tr('停止位', 'Stop') }}</span>
    <el-select v-model="modelValue.stopBits" :disabled="disabled" size="small" style="width: 66px">
      <el-option v-for="s in stopBitOptions" :key="s" :value="s" :label="s" />
    </el-select>

    <template v-if="showTimeout">
      <span class="muted">{{ tr('超时(ms)', 'Timeout(ms)') }}</span>
      <el-input-number
        v-model="modelValue.timeoutMs"
        :disabled="disabled"
        :min="50"
        :max="60000"
        :step="100"
        size="small"
        style="width: 92px"
        controls-position="right"
      />
    </template>

    <template v-if="showFrameGap">
      <span class="muted" :title="tr('0 表示按规范自动计算帧间隔 (如 Modbus t3.5)', '0 = auto-compute inter-frame gap per spec (e.g. Modbus t3.5)')">{{ tr('帧间隔(ms)', 'Gap(ms)') }}</span>
      <el-input-number
        v-model="modelValue.frameGapMs"
        :disabled="disabled"
        :min="0"
        :max="5000"
        :step="1"
        size="small"
        style="width: 78px"
        controls-position="right"
      />
    </template>
  </div>
</template>

<style scoped>
.serial-config-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
</style>
