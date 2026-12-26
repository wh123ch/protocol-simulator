<script setup>
import { ref, onMounted } from 'vue'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import { getNpcapInfo, listNetworkAdapters, formatError } from '../api'

const props = defineProps({
  adapter: { type: String, default: '' },
  mac: { type: String, default: '' },
  disabled: { type: Boolean, default: false },
  label: { type: String, default: 'Npcap 网卡' },
  showMac: { type: Boolean, default: true },
})
const emit = defineEmits(['update:adapter', 'update:mac'])

const info = ref({ available: false, version: '', error: '' })
const adapters = ref([])
const loading = ref(false)

function adapterLabel(a) {
  const name = a.friendly || a.description || a.name
  const ip = Array.isArray(a.ipv4) && a.ipv4.length ? ` (${a.ipv4[0]})` : ''
  const mac = a.mac ? ` [${a.mac}]` : ''
  return `${name}${ip}${mac}`
}

async function refresh(notify = false) {
  loading.value = true
  try {
    info.value = (await getNpcapInfo()) || { available: false }
    if (!info.value.available) {
      adapters.value = []
      if (notify) ElMessage.warning(info.value.error || '未检测到 Npcap 驱动')
      return
    }
    const list = await listNetworkAdapters()
    adapters.value = Array.isArray(list) ? list.filter((a) => !a.isLoopback) : []
    if (!props.adapter && adapters.value.length > 0 && !props.disabled) {
      const preferred = adapters.value.find((a) => a.isUp && a.mac) || adapters.value[0]
      emit('update:adapter', preferred.name)
      if (!props.mac && preferred.mac) emit('update:mac', preferred.mac)
    }
    if (notify) ElMessage.success(`已刷新 Npcap 网卡 (${adapters.value.length} 个以太网口)`)
  } catch (e) {
    ElMessage.error(`获取 Npcap 网卡失败: ${formatError(e)}`)
  } finally {
    loading.value = false
  }
}

function onSelect(name) {
  emit('update:adapter', name)
  const hit = adapters.value.find((a) => a.name === name)
  if (hit?.mac) emit('update:mac', hit.mac)
}

onMounted(() => refresh(false))
defineExpose({ refresh })
</script>

<template>
  <div class="l2-adapter-bar">
    <span class="muted">{{ label }}</span>
    <el-select
      :model-value="adapter"
      :disabled="disabled || !info.available"
      filterable
      size="small"
      style="width: 340px"
      :placeholder="info.available ? '选择以太网网卡 (Npcap)' : 'Npcap 不可用'"
      @change="onSelect"
    >
      <el-option v-for="a in adapters" :key="a.name" :value="a.name" :label="adapterLabel(a)" />
    </el-select>
    <el-button size="small" :icon="Refresh" :loading="loading" :disabled="disabled" title="刷新 Npcap 网卡" @click="refresh(true)" />
    <el-input
      v-if="showMac"
      :model-value="mac"
      :disabled="disabled"
      size="small"
      class="mono"
      style="width: 145px"
      placeholder="源 MAC (自动填充)"
      @update:model-value="(v) => emit('update:mac', v)"
    />
    <el-tag size="small" :type="info.available ? 'success' : 'warning'">
      {{ info.available ? `Npcap 就绪` : '未检测到 Npcap' }}
    </el-tag>
  </div>
</template>

<style scoped>
.l2-adapter-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
</style>
