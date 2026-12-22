<script setup>
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { listSerialPorts, formatError } from '../api'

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
const parityOptions = [
  { value: 'N', label: '无 (N)' },
  { value: 'E', label: '偶 (E)' },
  { value: 'O', label: '奇 (O)' },
]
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
      ElMessage.success(ports.value.length ? `已刷新串口 (${ports.value.length} 个)` : '未检测到可用系统串口')
    }
  } catch (e) {
    ElMessage.error(`获取系统串口失败: ${formatError(e)}`)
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
    <span class="muted">串口号</span>
    <el-select
      v-model="modelValue.portName"
      :disabled="disabled"
      filterable
      allow-create
      default-first-option
      size="small"
      style="width: 118px"
      :placeholder="ports.length ? '选择串口' : '无串口(可手输)'"
      no-data-text="未检测到系统串口"
    >
      <el-option v-for="p in ports" :key="p.name" :value="p.name" :label="p.name" />
    </el-select>
    <el-button
      size="small"
      :icon="Refresh"
      :loading="loadingPorts"
      :disabled="disabled"
      title="刷新系统串口列表"
      @click="refreshPorts(true)"
    />

    <template v-if="showMode && modeOptions.length">
      <span class="muted">通信方式</span>
      <el-select
        :model-value="mode"
        :disabled="disabled"
        size="small"
        style="width: 118px"
        @change="(v) => emit('update:mode', v)"
      >
        <el-option v-for="opt in modeOptions" :key="opt.value" :value="opt.value" :label="opt.label" />
      </el-select>
    </template>

    <span class="muted">波特率</span>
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

    <span class="muted">数据位</span>
    <el-select v-model="modelValue.dataBits" :disabled="disabled" size="small" style="width: 62px">
      <el-option v-for="d in dataBitOptions" :key="d" :value="d" :label="String(d)" />
    </el-select>

    <span class="muted">校验位</span>
    <el-select v-model="modelValue.parity" :disabled="disabled" size="small" style="width: 82px">
      <el-option v-for="p in parityOptions" :key="p.value" :value="p.value" :label="p.label" />
    </el-select>

    <span class="muted">停止位</span>
    <el-select v-model="modelValue.stopBits" :disabled="disabled" size="small" style="width: 66px">
      <el-option v-for="s in stopBitOptions" :key="s" :value="s" :label="s" />
    </el-select>

    <template v-if="showTimeout">
      <span class="muted">超时(ms)</span>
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
      <span class="muted" title="0 表示按规范自动计算帧间隔 (如 Modbus t3.5)">帧间隔(ms)</span>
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
