<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { invoke, onEvent, formatError } from '../api'
import { tr } from '../i18n'

defineProps({ running: Boolean })
const tab = ref('records')
const configPath = ref('')
const listenAddr = ref('')
const records = ref([])
const cmd = reactive({ cn: '1011', mn: '88888880000001', cp: '' })
const config = reactive({ host: '0.0.0.0', port: 9000, st: '91', pw: '123456', autoAck: true })

function buildConfigPayload() { return { ...config, port: Number(config.port) } }
defineExpose({ buildConfigPayload })

async function loadSnapshot(includeConfig = false) {
  const s = await invoke('get_snapshot'); if (!s) return
  if (includeConfig && s.config) Object.assign(config, s.config)
  configPath.value = s.configPath || ''
  listenAddr.value = s.listenAddr || ''
  records.value = Array.isArray(s.records) ? s.records : []
}
async function onSave() { try { await invoke('update_config', buildConfigPayload()); await loadSnapshot(true); ElMessage.success(tr('已保存 hj212-server.json', 'Saved hj212-server.json')) } catch (e) { ElMessage.error(formatError(e)) } }
async function onSendCmd() { try { await invoke('send_cmd', { ...cmd }); ElMessage.success(tr(`已下发 CN=${cmd.cn}`, `Sent CN=${cmd.cn}`)) } catch (e) { ElMessage.error(formatError(e)) } }

const unsubs = []; let timer = null
onMounted(async () => {
  await loadSnapshot(true)
  unsubs.push(onEvent('hj212:records', (l) => { if (Array.isArray(l)) records.value = l }))
  timer = setInterval(() => loadSnapshot(false), 2000)
})
onBeforeUnmount(() => { unsubs.forEach((u) => u?.()); if (timer) clearInterval(timer) })
</script>

<template>
  <el-tabs v-model="tab" class="pane-tabs">
    <el-tab-pane :label="tr('接收记录与下发', 'Records & Commands')" name="records">
      <div class="section-card" style="margin-bottom:8px">
        <div class="toolbar"><span class="muted mono">TCP: {{ listenAddr || config.port }} | {{ tr('自动回复 CN=9014/9011', 'Auto-Reply CN=9014/9011') }}: {{ config.autoAck ? tr('开', 'On') : tr('关', 'Off') }}</span></div>
        <el-form size="small" :inline="true">
          <el-form-item label="CN"><el-select v-model="cmd.cn" style="width:185px"><el-option value="1011" :label="tr('1011 读时间', '1011 Read Time')" /><el-option value="1012" :label="tr('1012 设时间', '1012 Set Time')" /><el-option value="2011" :label="tr('2011 取实时', '2011 Start Live')" /><el-option value="2012" :label="tr('2012 停实时', '2012 Stop Live')" /><el-option value="2051" :label="tr('2051 取分钟', '2051 Read Minute')" /></el-select></el-form-item>
          <el-form-item label="MN"><el-input v-model="cmd.mn" style="width:155px" class="mono" /></el-form-item>
          <el-form-item label="CP"><el-input v-model="cmd.cp" style="width:170px" class="mono" :placeholder="tr('可选', 'Optional')" /></el-form-item>
          <el-form-item><el-button type="primary" :disabled="!running" @click="onSendCmd">{{ tr('下发指令', 'Send Command') }}</el-button></el-form-item>
        </el-form>
      </div>
      <el-table :data="records" border stripe size="small" max-height="270" :empty-text="tr('等待数采仪上报', 'Waiting for data logger reports')">
        <el-table-column prop="time" :label="tr('时间', 'Time')" width="95" class-name="mono" />
        <el-table-column prop="cn" label="CN" width="60" class-name="mono" />
        <el-table-column prop="st" label="ST" width="50" class-name="mono" />
        <el-table-column prop="mn" label="MN" width="140" class-name="mono" />
        <el-table-column prop="cp" :label="tr('CP 数据', 'CP Data')" min-width="200" class="mono" />
      </el-table>
    </el-tab-pane>
    <el-tab-pane :label="tr('服务配置', 'Service Config')" name="config">
      <div class="toolbar"><span class="muted">{{ tr('配置：', 'Config: ') }}<span class="mono">{{ configPath || 'hj212-server.json' }}</span></span><el-button size="small" type="primary" @click="onSave">{{ tr('保存配置', 'Save Config') }}</el-button></div>
      <div class="section-card">
        <el-form size="small" :inline="true" label-width="112px">
          <el-form-item :label="tr('监听地址', 'Listen Host')"><el-input v-model="config.host" style="width:120px" /></el-form-item>
          <el-form-item :label="tr('传输层协议', 'Transport')"><el-select model-value="TCP" style="width:85px"><el-option value="TCP" label="TCP" /></el-select></el-form-item>
          <el-form-item :label="tr('TCP 端口', 'TCP Port')"><el-input-number v-model="config.port" :min="1" :max="65535" /></el-form-item>
          <el-form-item label="ST"><el-input v-model="config.st" style="width:70px" class="mono" /></el-form-item>
          <el-form-item :label="tr('PW 口令', 'PW Password')"><el-input v-model="config.pw" style="width:110px" class="mono" /></el-form-item>
          <el-form-item :label="tr('自动应答', 'Auto ACK')"><el-switch v-model="config.autoAck" /></el-form-item>
        </el-form>
      </div>
    </el-tab-pane>
  </el-tabs>
</template>
