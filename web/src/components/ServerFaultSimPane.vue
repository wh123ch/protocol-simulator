<script setup>
import { computed } from 'vue'
import { Plus, Delete } from '@element-plus/icons-vue'
import { t } from '../i18n'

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
    { value: 'drop', label: t('fault.actionDrop') },
    { value: 'corrupt_checksum', label: t('fault.actionCorrupt') },
    { value: 'truncate', label: t('fault.actionTruncate') },
    { value: 'error_code', label: t('fault.actionErrorCode') },
    { value: 'delay', label: t('fault.actionDelay') },
  ]
  if (canDisconnect.value) list.push({ value: 'disconnect', label: t('fault.actionDisconnect') })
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
        <span>{{ t('fault.globalTitle') }}</span>
        <el-button size="small" type="primary" @click="emit('save-governance')">{{ t('gov.saveApply') }}</el-button>
      </div>
      <el-form inline label-width="136px">
        <el-form-item :label="t('fault.globalDelay')">
          <el-input-number v-model="governance.responseDelayMs" :min="0" :max="30000" :step="50" style="width: 120px" />
          <span class="muted" style="margin-left: 6px; font-size: 12px">ms</span>
        </el-form-item>
        <el-form-item v-if="opOptions.length" :label="t('fault.disabledOps')">
          <el-select v-model="governance.disabledOps" multiple collapse-tags collapse-tags-tooltip clearable :placeholder="t('fault.none')" style="width: 280px">
            <el-option v-for="o in opOptions" :key="o.value" :value="o.value" :label="o.label" />
          </el-select>
        </el-form-item>
      </el-form>
    </div>

    <div class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>{{ t('fault.rulesTitle') }}</span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addFaultRule">{{ t('fault.addRule') }}</el-button>
          <el-button size="small" type="primary" @click="emit('save-governance')">{{ t('fault.applyRules') }}</el-button>
        </div>
      </div>
      <el-table :data="governance.faultRules" border size="small" :empty-text="t('fault.emptyRules')">
        <el-table-column :label="t('fault.colEnabled')" width="54" align="center">
          <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
        </el-table-column>
        <el-table-column :label="t('fault.colOp')" width="150">
          <template #default="{ row }">
            <el-select v-if="opOptions.length" v-model="row.op" filterable allow-create default-first-option style="width: 100%">
              <el-option value="*" :label="t('fault.allOps')" />
              <el-option v-for="o in opOptions" :key="o.value" :value="o.value" :label="o.label" />
            </el-select>
            <el-input v-else v-model="row.op" class="mono" :placeholder="t('fault.opPlaceholder')" />
          </template>
        </el-table-column>
        <el-table-column :label="t('fault.colTarget')" width="128">
          <template #default="{ row }"><el-input v-model="row.target" class="mono" :placeholder="targetPlaceholder" /></template>
        </el-table-column>
        <el-table-column :label="t('fault.colAction')" width="148">
          <template #default="{ row }">
            <el-select v-model="row.action" style="width: 100%">
              <el-option v-for="a in actionOptions" :key="a.value" :value="a.value" :label="a.label" />
            </el-select>
          </template>
        </el-table-column>
        <el-table-column :label="t('fault.colErrOrDelay')" width="166">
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
            <el-input v-else-if="row.action === 'error_code'" v-model="row.errorCode" class="mono" :placeholder="t('fault.errCodePlaceholder')" />
            <el-input-number v-else-if="row.action === 'delay'" v-model="row.delayMs" :min="0" :max="30000" :step="100" :controls="false" style="width: 100%" />
            <span v-else class="muted">—</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('fault.colProb')" width="72">
          <template #default="{ row }"><el-input-number v-model="row.probPct" :min="0" :max="100" :controls="false" style="width: 100%" /></template>
        </el-table-column>
        <el-table-column :label="t('fault.colRemaining')" width="84">
          <template #default="{ row }"><el-input-number v-model="row.remaining" :min="0" :controls="false" style="width: 100%" /></template>
        </el-table-column>
        <el-table-column :label="t('fault.colNote')" min-width="110">
          <template #default="{ row }"><el-input v-model="row.note" :placeholder="t('fault.notePlaceholder')" /></template>
        </el-table-column>
        <el-table-column width="46" align="center">
          <template #default="{ $index }"><el-button :icon="Delete" type="danger" link @click="governance.faultRules.splice($index, 1)" /></template>
        </el-table-column>
      </el-table>
    </div>

    <div v-if="showSim" class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>{{ t('fault.simTitle') }}</span>
        <div class="toolbar-group">
          <el-button size="small" :icon="Plus" @click="addSimRule">{{ t('fault.addSim') }}</el-button>
          <el-button size="small" type="primary" @click="emit('save-governance')">{{ t('fault.applySim') }}</el-button>
        </div>
      </div>
      <div v-if="simNote" class="muted" style="font-size: 11px; margin-bottom: 6px">{{ simNote }}</div>
      <el-table :data="governance.simRules" border size="small" :empty-text="t('fault.emptySim')">
        <el-table-column :label="t('fault.colEnabled')" width="54" align="center">
          <template #default="{ row }"><el-switch v-model="row.enabled" /></template>
        </el-table-column>
        <el-table-column :label="t('fault.colSimTarget')" min-width="150">
          <template #default="{ row }">
            <el-select v-if="simTargets.length" v-model="row.target" filterable allow-create default-first-option style="width: 100%">
              <el-option v-for="tItem in simTargets" :key="tItem.value" :value="tItem.value" :label="tItem.label" />
            </el-select>
            <el-input v-else v-model="row.target" class="mono" :placeholder="t('fault.simTargetPlaceholder')" />
          </template>
        </el-table-column>
        <el-table-column :label="t('fault.colSimMode')" width="102">
          <template #default="{ row }">
            <el-select v-model="row.mode" style="width: 100%">
              <el-option value="sine" :label="t('fault.modeSine')" />
              <el-option value="ramp" :label="t('fault.modeRamp')" />
              <el-option value="random" :label="t('fault.modeRandom')" />
              <el-option value="toggle" :label="t('fault.modeToggle')" />
            </el-select>
          </template>
        </el-table-column>
        <el-table-column label="Min" width="76"><template #default="{ row }"><el-input-number v-model="row.min" :controls="false" style="width: 100%" /></template></el-table-column>
        <el-table-column label="Max" width="76"><template #default="{ row }"><el-input-number v-model="row.max" :controls="false" style="width: 100%" /></template></el-table-column>
        <el-table-column label="Step" width="68"><template #default="{ row }"><el-input-number v-model="row.step" :controls="false" style="width: 100%" /></template></el-table-column>
        <el-table-column :label="t('fault.colInterval')" width="96"><template #default="{ row }"><el-input-number v-model="row.intervalMs" :min="200" :step="200" :controls="false" style="width: 100%" /></template></el-table-column>
        <el-table-column v-if="showAutoPush" :label="t('fault.colAutoPush')" width="84" align="center">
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
