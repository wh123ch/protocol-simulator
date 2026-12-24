<script setup>
import { computed } from 'vue'
import { Plus, Delete } from '@element-plus/icons-vue'

const props = defineProps({
  mode: { type: String, default: 'tcp' }, // 'tcp' | 'udp' | 'serial' | 'dual'
  transport: { type: String, default: 'tcp' },
  governance: { type: Object, required: true },
  opOptions: { type: Array, default: () => [] },
  errorCodeOptions: { type: Array, default: () => [] },
  targetPlaceholder: { type: String, default: '目标标识或空=全部' },
  showSim: { type: Boolean, default: true },
  simTargets: { type: Array, default: () => [] },
  showAutoPush: { type: Boolean, default: false },
  simNote: { type: String, default: '' },
})

const emit = defineEmits(['save-governance'])

const effectiveTransport = computed(() => (props.mode === 'dual' ? props.transport : props.mode))
const canDisconnect = computed(() => effectiveTransport.value === 'tcp')

const actionOptions = computed(() => {
  const list = [
    { value: 'drop', label: '静默不回 (丢包)' },
    { value: 'corrupt_checksum', label: '损坏校验码' },
    { value: 'truncate', label: '截断帧' },
    { value: 'error_code', label: '返回错误码' },
    { value: 'delay', label: '额外延时' },
  ]
  if (canDisconnect.value) list.push({ value: 'disconnect', label: '断开连接' })
  return list
})

function addFaultRule() {
  if (!Array.isArray(props.governance.faultRules)) props.governance.faultRules = []
  props.governance.faultRules.push({
    id: `f-${Date.now().toString(36)}`,
    enabled: true,
    op: '*',
    target: '',
    action: 'drop',
    errorCode: props.errorCodeOptions[0]?.value || '',
    delayMs: 500,
    probPct: 100,
    remaining: 0,
    note: '',
  })
}

function addSimRule() {
  if (!Array.isArray(props.governance.simRules)) props.governance.simRules = []
  props.governance.simRules.push({
    id: `s-${Date.now().toString(36)}`,
    enabled: true,
    target: props.simTargets[0]?.value || '',
    mode: 'sine',
    min: 0,
    max: 100,
    step: 1,
    intervalMs: 1000,
    autoPush: false,
  })
}
</script>

<template>
  <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
    <div class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>全局延时与禁用命令</span>
        <el-button size="small" type="primary" @click="emit('save-governance')">保存并应用</el-button>
      </div>
      <el-form inline label-width="110px">
        <el-form-item label="全局应答延时">
          <el-input-number v-model="governance.responseDelayMs" :min="0" :max="30000" :step="50" style="width: 120px" />
          <span class="muted" style="margin-left: 6px; font-size: 12px">ms</span>
        </el-form-item>
        <el-form-item v-if="opOptions.length" label="禁用命令/功能码">
          <el-select v-model="governance.disabledOps" multiple collapse-tags collapse-tags-tooltip clearable placeholder="无" style="width: 280px">
            <el-option v-for="o in opOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
      </el-form>
    </div>

    <div class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>异常注入规则（按顺序匹配首条命中规则；剩余次数为 0 表示持续生效）</span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addFaultRule">新增故障规则</el-button>
          <el-button size="small" type="primary" @click="emit('save-governance')">应用规则</el-button>
        </div>
      </div>
      <el-table :data="governance.faultRules" border size="small" empty-text="暂无异常注入规则">
        <el-table-column label="启用" width="54" align="center">
          <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
        </el-table-column>
        <el-table-column label="功能码 / 命令" width="150">
          <template #default="{ row }">
            <el-select v-if="opOptions.length" v-model="row.op" filterable allow-create default-first-option style="width: 100%">
              <el-option value="*" label="* 全部" />
              <el-option v-for="o in opOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-input v-else v-model="row.op" class="mono" placeholder="* 或命令码" />
          </template>
        </el-table-column>
        <el-table-column label="目标过滤" width="128">
          <template #default="{ row }"><el-input v-model="row.target" class="mono" :placeholder="targetPlaceholder" /></template>
        </el-table-column>
        <el-table-column label="注入动作" width="136">
          <template #default="{ row }">
            <el-select v-model="row.action" style="width: 100%">
              <el-option v-for="a in actionOptions" :key="a.value" :value="a.value" :label="a.label" />
            </el-select>
          </template>
        </el-table-column>
        <el-table-column label="错误码 / 延时(ms)" width="156">
          <template #default="{ row }">
            <el-select
              v-if="row.action === 'error_code' && errorCodeOptions.length"
              v-model="row.errorCode"
              filterable
              allow-create
              default-first-option
              style="width: 100%"
            >
              <el-option v-for="e in errorCodeOptions" :key="e.value" :value="e.value" :label="e.label" />
            </el-select>
            <el-input v-else-if="row.action === 'error_code'" v-model="row.errorCode" class="mono" placeholder="错误码" />
            <el-input-number v-else-if="row.action === 'delay'" v-model="row.delayMs" :min="0" :max="30000" :step="100" :controls="false" style="width: 100%" />
            <span v-else class="muted">—</span>
          </template>
        </el-table-column>
        <el-table-column label="概率%" width="72">
          <template #default="{ row }"><el-input-number v-model="row.probPct" :min="0" :max="100" :controls="false" style="width: 100%" /></template>
        </el-table-column>
        <el-table-column label="剩余次数" width="76">
          <template #default="{ row }"><el-input-number v-model="row.remaining" :min="0" :controls="false" style="width: 100%" /></template>
        </el-table-column>
        <el-table-column label="备注" min-width="110">
          <template #default="{ row }"><el-input v-model="row.note" placeholder="可选" /></template>
        </el-table-column>
        <el-table-column width="46" align="center">
          <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="governance.faultRules.splice($index, 1)" /></template>
        </el-table-column>
      </el-table>
    </div>

    <div v-if="showSim" class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>自动数据仿真规则</span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addSimRule">新增仿真规则</el-button>
          <el-button size="small" type="primary" @click="emit('save-governance')">应用仿真规则</el-button>
        </div>
      </div>
      <div v-if="simNote" class="muted" style="font-size: 11px; margin-bottom: 6px">{{ simNote }}</div>
      <el-table :data="governance.simRules" border size="small" empty-text="暂无自动仿真规则">
        <el-table-column label="启用" width="54" align="center">
          <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
        </el-table-column>
        <el-table-column label="仿真对象" min-width="150">
          <template #default="{ row }">
            <el-select v-if="simTargets.length" v-model="row.target" filterable allow-create default-first-option style="width: 100%">
              <el-option v-for="t in simTargets" :key="t.value" :value="t.value" :label="t.label" />
            </el-select>
            <el-input v-else v-model="row.target" class="mono" placeholder="对象标识" />
          </template>
        </el-table-column>
        <el-table-column label="模式" width="96">
          <template #default="{ row }">
            <el-select v-model="row.mode" style="width: 100%">
              <el-option value="sine" label="正弦波" />
              <el-option value="ramp" label="递增" />
              <el-option value="random" label="随机" />
              <el-option value="toggle" label="翻转" />
            </el-select>
          </template>
        </el-table-column>
        <el-table-column label="Min" width="76"><template #default="{ row }"><el-input-number v-model="row.min" :controls="false" style="width: 100%" /></template></el-table-column>
        <el-table-column label="Max" width="76"><template #default="{ row }"><el-input-number v-model="row.max" :controls="false" style="width: 100%" /></template></el-table-column>
        <el-table-column label="Step" width="68"><template #default="{ row }"><el-input-number v-model="row.step" :controls="false" style="width: 100%" /></template></el-table-column>
        <el-table-column label="周期(ms)" width="88"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" :controls="false" style="width: 100%" /></template></el-table-column>
        <el-table-column v-if="showAutoPush" label="主动上送" width="76" align="center">
          <template #default="{ row }"><el-switch v-model="row.autoPush" /></template>
        </el-table-column>
        <el-table-column width="46" align="center">
          <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="governance.simRules.splice($index, 1)" /></template>
        </el-table-column>
      </el-table>
    </div>

    <slot name="extra" />
  </div>
</template>
