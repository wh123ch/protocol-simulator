<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Delete } from '@element-plus/icons-vue'
import { invoke, onEvent, formatError } from '../api'
import { tr, mapStatus } from '../i18n'

const props = defineProps({ running: Boolean })
const opTab = ref('auth')

const config = reactive({
  host: '127.0.0.1',
  port: 1812,
  acctPort: 1813,
  coaPort: 3799,
  transport: 'udp',
  secret: 'testing123',
  nasIp: '127.0.0.1',
  nasIdentifier: 'protosim-nas-01',
  nasPort: 1,
  timeoutSec: 3,
  maxRetries: 2,
  sendMessageAuth: true,
  verifyResponseAuth: true,
})

const status = reactive({ state: 'stopped', lastError: '', totalTx: 0, totalRx: 0, totalErr: 0 })
const history = ref([])
const busy = ref(false)

const authForm = reactive({
  mode: 'pap',
  username: 'alice',
  password: 'alicepass',
  stateHex: '',
  chapId: 1,
  challengeHex: '',
  vendorId: 0,
  vendorType: 0,
  vendorValue: '',
})

const acctForm = reactive({
  username: 'alice',
  sessionId: 'sess-1001',
  statusType: 1,
  framedIp: '10.10.0.10',
  inputOctets: 12345,
  outputOctets: 67890,
  inputPackets: 100,
  outputPackets: 120,
  sessionTime: 60,
  terminateCause: 1,
})

const coaForm = reactive({
  username: 'alice',
  sessionId: 'sess-1001',
  framedIp: '',
  filterId: 'vip-acl',
  sessionTimeout: 7200,
})

const rawForm = reactive({ target: 'auth', hex: '' })

function buildConfigPayload() {
  return {
    ...config,
    transport: 'udp',
    port: Number(config.port) || 1812,
    acctPort: Number(config.acctPort) || 0,
    coaPort: Number(config.coaPort) || 0,
    nasPort: Number(config.nasPort) || 0,
    timeoutSec: Number(config.timeoutSec) || 3,
    maxRetries: Number(config.maxRetries) || 0,
  }
}
defineExpose({ buildConfigPayload })

function applySnap(s, includeConfig = false) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.history)) history.value = s.history
  if (includeConfig && s.config) Object.assign(config, s.config)
}

async function doAuth() {
  busy.value = true
  try {
    let r
    if (authForm.mode === 'chap') {
      r = await invoke('auth_chap', {
        username: authForm.username,
        password: authForm.password,
        chapId: Number(authForm.chapId) || 1,
        challengeHex: authForm.challengeHex.trim(),
      })
    } else {
      r = await invoke('auth_pap', {
        username: authForm.username,
        password: authForm.password,
        stateHex: authForm.stateHex.trim(),
        vendorId: Number(authForm.vendorId) || 0,
        vendorType: Number(authForm.vendorType) || 0,
        vendorValue: authForm.vendorValue,
      })
    }
    applySnap(r, false)
    if (r?.result?.stateHex) authForm.stateHex = r.result.stateHex
    const res = r?.result
    ElMessage[res?.status === '成功' ? 'success' : res?.status === '质询' ? 'warning' : 'error'](
      `${res?.responseName || tr('完成', 'Done')}: ${res?.replyMessage || res?.error || statusLabel(res?.status)}`
    )
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doAcct() {
  busy.value = true
  try {
    const r = await invoke('send_acct', {
      ...acctForm,
      statusType: Number(acctForm.statusType) || 1,
      inputOctets: Number(acctForm.inputOctets) || 0,
      outputOctets: Number(acctForm.outputOctets) || 0,
      inputPackets: Number(acctForm.inputPackets) || 0,
      outputPackets: Number(acctForm.outputPackets) || 0,
      sessionTime: Number(acctForm.sessionTime) || 0,
      terminateCause: Number(acctForm.terminateCause) || 1,
    })
    applySnap(r, false)
    ElMessage.success(tr(`计费应答: ${r?.result?.responseName || 'OK'}`, `Accounting response: ${r?.result?.responseName || 'OK'}`))
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function doDynamic(isDisconnect) {
  busy.value = true
  try {
    const method = isDisconnect ? 'send_disconnect' : 'send_coa'
    const r = await invoke(method, {
      ...coaForm,
      sessionTimeout: Number(coaForm.sessionTimeout) || 0,
    })
    applySnap(r, false)
    const res = r?.result
    ElMessage[res?.status === '成功' ? 'success' : 'warning'](`${res?.responseName || tr('完成', 'Done')}: ${res?.replyMessage || res?.error || ''}`)
  } catch (e) { ElMessage.error(formatError(e)) } finally { busy.value = false }
}

async function sendRaw() {
  try {
    applySnap(await invoke('send_raw', { target: rawForm.target, hex: rawForm.hex }), false)
    ElMessage.success(tr('原始报文已发送', 'Raw packet sent'))
  } catch (e) { ElMessage.error(formatError(e)) }
}

async function clearHist() {
  try { applySnap(await invoke('clear_history'), false) } catch {}
}

function statusTag(st) {
  return { '成功': 'success', '质询': 'warning', '拒绝': 'danger', '失败': 'danger' }[st] || 'info'
}

function statusLabel(st) {
  const m = { '成功': tr('成功', 'Success'), '质询': tr('质询', 'Challenge'), '拒绝': tr('拒绝', 'Rejected'), '失败': tr('失败', 'Failed') }
  return m[st] || mapStatus(st)
}

const unsubs = []
onMounted(async () => {
  try { applySnap(await invoke('get_snapshot'), true) } catch {}
  unsubs.push(onEvent('radius:client', (p) => applySnap(p, false)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running }"><span class="dot"></span>{{ running ? tr('RADIUS 客户端就绪', 'RADIUS Client Ready') : tr('已停止', 'Stopped') }}</span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
      <el-form inline label-width="96px" style="margin-top: 8px">
        <el-form-item :label="tr('服务器地址', 'Server Host')"><el-input v-model="config.host" :disabled="running" class="mono" style="width: 132px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="udp" label="UDP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('认证端口', 'Auth Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" :controls="false" style="width: 68px" /></el-form-item>
        <el-form-item :label="tr('计费端口', 'Acct Port')"><el-input-number v-model="config.acctPort" :min="0" :max="65535" :disabled="running" :controls="false" style="width: 68px" /></el-form-item>
        <el-form-item :label="tr('CoA端口', 'CoA Port')"><el-input-number v-model="config.coaPort" :min="0" :max="65535" :disabled="running" :controls="false" style="width: 68px" /></el-form-item>
        <el-form-item :label="tr('共享密钥', 'Secret')"><el-input v-model="config.secret" type="password" show-password :disabled="running" class="mono" style="width: 130px" /></el-form-item>
        <el-form-item :label="tr('超时(s)', 'Timeout (s)')"><el-input-number v-model="config.timeoutSec" :min="1" :max="30" :disabled="running" :controls="false" style="width: 48px" /></el-form-item>
        <el-form-item label="MsgAuth"><el-checkbox v-model="config.sendMessageAuth" :disabled="running" title="RFC 2869 Attr 80 HMAC-MD5" /></el-form-item>
        <el-form-item :label="tr('校验应答', 'Verify Auth')"><el-checkbox v-model="config.verifyResponseAuth" :disabled="running" :title="tr('校验 Response Authenticator', 'Verify Response Authenticator')" /></el-form-item>
      </el-form>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 6px 12px">
      <el-tabs v-model="opTab">
        <el-tab-pane :label="tr('认证 (PAP / CHAP)', 'Auth (PAP / CHAP)')" name="auth">
          <el-form inline label-width="92px" size="small">
            <el-form-item :label="tr('认证方式', 'Method')">
              <el-radio-group v-model="authForm.mode">
                <el-radio-button value="pap">PAP</el-radio-button>
                <el-radio-button value="chap">CHAP</el-radio-button>
              </el-radio-group>
            </el-form-item>
            <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="authForm.username" class="mono" style="width: 125px" /></el-form-item>
            <el-form-item :label="tr('密码/OTP', 'Pass / OTP')"><el-input v-model="authForm.password" type="password" show-password class="mono" style="width: 150px" /></el-form-item>
            <template v-if="authForm.mode === 'pap'">
              <el-form-item label="State(HEX)"><el-input v-model="authForm.stateHex" class="mono" :placeholder="tr('质询续传', 'Challenge state')" style="width: 145px" /></el-form-item>
            </template>
            <template v-else>
              <el-form-item label="CHAP ID"><el-input-number v-model="authForm.chapId" :min="1" :max="255" :controls="false" style="width: 58px" /></el-form-item>
              <el-form-item label="Challenge"><el-input v-model="authForm.challengeHex" class="mono" :placeholder="tr('留空=ReqAuth', 'Blank = ReqAuth')" style="width: 145px" /></el-form-item>
            </template>
            <el-form-item>
              <el-button type="primary" :loading="busy" :disabled="!running" @click="doAuth">{{ tr('发送 Access-Request', 'Send Access-Request') }}</el-button>
            </el-form-item>
          </el-form>
        </el-tab-pane>

        <el-tab-pane :label="tr('计费 (Accounting)', 'Accounting')" name="acct">
          <el-form inline label-width="92px" size="small">
            <el-form-item :label="tr('状态类型', 'Status Type')">
              <el-select v-model="acctForm.statusType" style="width: 152px">
                <el-option :value="1" :label="tr('1 Start (开始)', '1 Start')" />
                <el-option :value="3" :label="tr('3 Interim (更新)', '3 Interim-Update')" />
                <el-option :value="2" :label="tr('2 Stop (结束)', '2 Stop')" />
                <el-option :value="7" label="7 Accounting-On" />
                <el-option :value="8" label="8 Accounting-Off" />
              </el-select>
            </el-form-item>
            <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="acctForm.username" class="mono" style="width: 110px" /></el-form-item>
            <el-form-item label="SessionID"><el-input v-model="acctForm.sessionId" class="mono" style="width: 120px" /></el-form-item>
            <el-form-item label="Framed-IP"><el-input v-model="acctForm.framedIp" class="mono" style="width: 118px" /></el-form-item>
            <el-form-item v-if="acctForm.statusType === 2 || acctForm.statusType === 3" label="In(B)"><el-input-number v-model="acctForm.inputOctets" :min="0" :controls="false" style="width: 82px" /></el-form-item>
            <el-form-item v-if="acctForm.statusType === 2 || acctForm.statusType === 3" label="Out(B)"><el-input-number v-model="acctForm.outputOctets" :min="0" :controls="false" style="width: 82px" /></el-form-item>
            <el-form-item v-if="acctForm.statusType === 2 || acctForm.statusType === 3" :label="tr('时长(s)', 'Time (s)')"><el-input-number v-model="acctForm.sessionTime" :min="0" :controls="false" style="width: 68px" /></el-form-item>
            <el-form-item v-if="acctForm.statusType === 2" :label="tr('结束原因', 'Cause')">
              <el-select v-model="acctForm.terminateCause" style="width: 152px">
                <el-option :value="1" label="1 User Request" />
                <el-option :value="4" label="4 Idle Timeout" />
                <el-option :value="5" label="5 Session Timeout" />
                <el-option :value="6" label="6 Admin Reset" />
                <el-option :value="10" label="10 NAS Request" />
              </el-select>
            </el-form-item>
            <el-form-item>
              <el-button type="primary" :loading="busy" :disabled="!running" @click="doAcct">{{ tr('发送 Accounting-Request', 'Send Accounting-Request') }}</el-button>
            </el-form-item>
          </el-form>
        </el-tab-pane>

        <el-tab-pane :label="tr('动态授权 (CoA / DM)', 'Dynamic Auth (CoA / DM)')" name="coa">
          <el-form inline label-width="92px" size="small">
            <el-form-item :label="tr('用户名', 'Username')"><el-input v-model="coaForm.username" class="mono" style="width: 115px" /></el-form-item>
            <el-form-item label="SessionID"><el-input v-model="coaForm.sessionId" class="mono" style="width: 120px" /></el-form-item>
            <el-form-item label="Framed-IP"><el-input v-model="coaForm.framedIp" class="mono" :placeholder="tr('可选', 'Optional')" style="width: 118px" /></el-form-item>
            <el-form-item label="Filter-Id"><el-input v-model="coaForm.filterId" class="mono" style="width: 115px" /></el-form-item>
            <el-form-item :label="tr('超时(s)', 'Timeout (s)')"><el-input-number v-model="coaForm.sessionTimeout" :min="0" :controls="false" style="width: 78px" /></el-form-item>
            <el-form-item>
              <el-button type="primary" :loading="busy" :disabled="!running" @click="doDynamic(false)">{{ tr('发送 CoA-Request', 'Send CoA-Request') }}</el-button>
              <el-button type="danger" :loading="busy" :disabled="!running" @click="doDynamic(true)">{{ tr('发送 Disconnect-Request', 'Send Disconnect-Request') }}</el-button>
            </el-form-item>
          </el-form>
        </el-tab-pane>
      </el-tabs>
    </div>

    <div class="section-card" style="flex: 1; min-height: 0; margin-bottom: 0; display: flex; flex-direction: column">
      <div class="section-title">
        <span>{{ tr(`事务历史（${history.length}）`, `Transaction History (${history.length})`) }}</span>
        <el-button size="small" :icon="Delete" @click="clearHist">{{ tr('清空', 'Clear') }}</el-button>
      </div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="history" height="100%" border stripe size="small" :empty-text="tr('执行认证、计费或 CoA/DM 操作后显示记录', 'Run Auth, Accounting, or CoA/DM to view records')">
          <el-table-column prop="kind" :label="tr('类型', 'Kind')" width="66" align="center" class-name="mono" />
          <el-table-column prop="identifier" label="ID" width="48" align="center" class-name="mono" />
          <el-table-column prop="username" :label="tr('用户', 'User')" width="95" class-name="mono" />
          <el-table-column prop="responseName" :label="tr('应答', 'Response')" min-width="155" />
          <el-table-column :label="tr('校验', 'Check')" width="118" align="center" class-name="mono">
            <template #default="{ row }">Auth:{{ row.authOk ? 'OK' : 'X' }} / MA:{{ row.msgAuthOk }}</template>
          </el-table-column>
          <el-table-column prop="status" :label="tr('状态', 'Status')" width="90" align="center">
            <template #default="{ row }"><el-tag :type="statusTag(row.status)" size="small">{{ statusLabel(row.status) }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="attrsSummary" :label="tr('返回属性 / 说明', 'Attributes / Note')" min-width="200">
            <template #default="{ row }">
              <div style="white-space: normal; word-break: break-all">
                <span>{{ row.attrsSummary || '' }}</span>
                <span v-if="row.error" style="color: var(--el-color-danger)"> {{ row.error }}</span>
              </div>
            </template>
          </el-table-column>
          <el-table-column prop="latencyMs" :label="tr('耗时(ms)', 'RTT (ms)')" width="84" align="right" class-name="mono" />
          <el-table-column prop="updatedAt" :label="tr('时间', 'Time')" width="84" class-name="mono" />
        </el-table>
      </div>
      <div style="display: flex; gap: 8px; margin-top: 8px">
        <el-select v-model="rawForm.target" style="width: 100px">
          <el-option value="auth" label="Auth" />
          <el-option value="acct" label="Acct" />
          <el-option value="coa" label="CoA/DM" />
        </el-select>
        <el-input v-model="rawForm.hex" class="mono" :placeholder="tr('自定义原始 RADIUS UDP 报文 HEX', 'Custom raw RADIUS UDP packet HEX')" />
        <el-button :disabled="!running" @click="sendRaw">{{ tr('发送原始帧', 'Send Raw') }}</el-button>
      </div>
    </div>
  </div>
</template>
