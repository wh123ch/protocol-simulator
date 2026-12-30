<script setup>
import { ref, reactive, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { Plus, Delete, Promotion, Refresh } from '@element-plus/icons-vue'
import { invoke, onEvent, getNpcapInfo, formatError } from '../api'
import L2AdapterBar from './L2AdapterBar.vue'
import { tr } from '../i18n'

const props = defineProps({ running: Boolean })

const config = reactive({
  host: '255.255.255.255',
  port: 67,
  transport: 'udp',
  clientPort: 68,
  enableL2: false,
  l2Adapter: '',
  l2Mac: '',
  autoRenew: true,
  autoAcquireOnStart: false,
  broadcastFlag: false,
  defaultMacPrefix: '02:00:5E:10:00',
  defaultHostPrefix: 'dhcp-cli-',
  defaultVendorClass: 'ProtoSim-DHCPv4',
  defaultCount: 5,
  staggerMs: 30,
})

const status = reactive({ state: 'stopped', lastError: '', totalTx: 0, totalRx: 0, totalErr: 0, total: 0, bound: 0, busy: 0, failed: 0, released: 0 })
const clients = ref([])

const batchForm = reactive({
  count: 5,
  macPrefix: '02:00:5E:10:00',
  hostPrefix: 'dhcp-cli-',
  vendorClass: 'ProtoSim-DHCPv4',
  broadcast: false,
  requestedIp: '',
})
const rawHex = ref('')

function buildConfigPayload() {
  const cp = config.clientPort === 0 ? 0 : (Number(config.clientPort) || 68)
  return { ...config, transport: 'udp', port: Number(config.port) || 67, clientPort: cp }
}
defineExpose({ buildConfigPayload })

function stateTag(st) {
  return { BOUND: 'success', SELECTING: 'warning', REQUESTING: 'warning', RENEWING: 'warning', REBINDING: 'warning', NAK: 'danger', DECLINED: 'danger', ERROR: 'danger', RELEASED: 'info', INIT: 'info' }[st] || 'info'
}

function applySnap(s) {
  if (!s) return
  if (s.status) Object.assign(status, s.status)
  if (Array.isArray(s.clients)) clients.value = s.clients
}

async function runCmd(method, params, okMsg) {
  try {
    applySnap(await invoke(method, params || {}))
    if (okMsg) ElMessage.success(okMsg)
  } catch (e) { ElMessage.error(formatError(e)) }
}

const unsubs = []
onMounted(async () => {
  try {
    const s = await invoke('get_snapshot')
    if (s?.config) Object.assign(config, s.config)
    applySnap(s)
    // Auto-enable Npcap L2 mode when driver is available and user hasn't picked an adapter yet
    // so initial DISCOVER/REQUEST/DECLINE packets strictly use srcIP=0.0.0.0 and srcMAC=chaddr.
    if (!config.l2Adapter) {
      const info = await getNpcapInfo()
      if (info?.available) config.enableL2 = true
    }
  } catch {}
  unsubs.push(onEvent('dhcp:client', (p) => applySnap(p)))
})
onBeforeUnmount(() => unsubs.forEach((u) => u?.()))
</script>

<template>
  <div style="display: flex; flex-direction: column; height: 100%; gap: 8px">
    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span class="status-pill" :class="{ running }"><span class="dot"></span>{{ running ? tr('DHCP 客户端引擎运行中', 'DHCP Client Engine Running') : tr('已停止', 'Stopped') }}</span>
        <span class="muted mono" style="font-size: 12px">TX={{ status.totalTx }} RX={{ status.totalRx }} ERR={{ status.totalErr }}</span>
        <span v-if="status.lastError" style="color: var(--el-color-danger); font-size: 12px">{{ status.lastError }}</span>
      </div>
      <el-form inline label-width="136px" style="margin-top: 8px">
        <el-form-item :label="tr('广播/兜底地址', 'Broadcast/Fallback')">
          <el-input v-model="config.host" :disabled="running" class="mono" style="width: 138px" :title="tr('仅用于缺失 Server ID 的兜底单播及原始帧发送；标准发现/选择/重绑/冲突/INFORM 固定广播 255.255.255.255', 'Fallback unicast when Server ID is missing and raw frames; standard DISCOVER/SELECT/REBIND/DECLINE/INFORM always broadcast to 255.255.255.255')" />
        </el-form-item>
        <el-form-item :label="tr('目标端口', 'Target Port')"><el-input-number v-model="config.port" :min="1" :max="65535" :disabled="running" style="width: 96px" /></el-form-item>
        <el-form-item :label="tr('传输层', 'Transport')">
          <el-select v-model="config.transport" :disabled="running" style="width: 78px"><el-option value="udp" label="UDP" /></el-select>
        </el-form-item>
        <el-form-item :label="tr('本地端口', 'Local Port')">
          <el-input-number v-model="config.clientPort" :min="0" :max="65535" :disabled="running" style="width: 96px" />
          <span class="muted" style="margin-left: 4px; font-size: 11px">{{ tr('68 标准端口', '68 std port') }}</span>
        </el-form-item>
        <el-form-item :label="tr('自动续租', 'Auto Renew')"><el-switch v-model="config.autoRenew" /></el-form-item>
        <el-form-item :label="tr('广播应答 B', 'Broadcast Flag B')"><el-checkbox v-model="config.broadcastFlag" :title="tr('设置 flags 最高位 0x8000，通知服务端广播回复 OFFER/ACK（不影响 DISCOVER 广播发送）', 'Sets flags MSB 0x8000 so server broadcasts OFFER/ACK (does not affect DISCOVER broadcast)')" /></el-form-item>
        <el-form-item :label="tr('并发间隔ms', 'Stagger (ms)')"><el-input-number v-model="config.staggerMs" :min="0" :max="5000" style="width: 90px" /></el-form-item>
      </el-form>
      <div class="toolbar-group" style="margin-top: 6px; flex-wrap: wrap; gap: 6px">
        <el-checkbox v-model="config.enableL2" :disabled="running" size="small">{{ tr('启用 Npcap 二层发包（严格 srcIP=0.0.0.0、srcMAC=chaddr，可接收单播 OFFER/ACK）', 'Enable Npcap L2 TX/RX (strict srcIP=0.0.0.0, srcMAC=chaddr; receives unicast OFFER/ACK)') }}</el-checkbox>
        <L2AdapterBar v-if="config.enableL2" v-model:adapter="config.l2Adapter" v-model:mac="config.l2Mac" :disabled="running" :show-mac="false" :label="tr('出口网卡', 'Egress NIC')" />
      </div>
      <div class="muted" style="font-size: 11px; margin-top: 4px">
        <template v-if="tr('zh', 'en') === 'zh'">
          RFC 2131 §4.1 / 表 5：开启 <strong>Npcap 二层发包</strong> 后，<code>DISCOVER</code>/<code>SELECTING</code>/<code>INIT-REBOOT</code>/<code>DECLINE</code> 严格发送 <code>0.0.0.0:{{ config.clientPort }} → 255.255.255.255:{{ config.port }}</code>（以太网源 MAC = 虚拟客户端 <code>chaddr</code>）；<code>RENEWING</code>/<code>RELEASE</code> 使用 <code>AssignedIP:{{ config.clientPort }} → ServerID:{{ config.port }}</code> 单播；关闭时退回用户态 UDP（系统会填入本机真实 IP 与网卡 MAC）。
        </template>
        <template v-else>
          RFC 2131 §4.1 / Table 5: With <strong>Npcap L2</strong> enabled, <code>DISCOVER</code>/<code>SELECTING</code>/<code>INIT-REBOOT</code>/<code>DECLINE</code> send from <code>0.0.0.0:{{ config.clientPort }} → 255.255.255.255:{{ config.port }}</code> (Ethernet src MAC = virtual <code>chaddr</code>); <code>RENEWING</code>/<code>RELEASE</code> unicast <code>AssignedIP:{{ config.clientPort }} → ServerID:{{ config.port }}</code>; disabled falls back to OS UDP (host IP & NIC MAC).
        </template>
      </div>
    </div>

    <div class="stat-grid" style="margin-bottom: 0">
      <div class="stat-card"><div class="stat-label">{{ tr('虚拟客户端总数', 'Total Clients') }}</div><div class="stat-val">{{ status.total }}</div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('已绑定 (BOUND)', 'BOUND') }}</div><div class="stat-val ok">{{ status.bound }}</div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('获取/续租中', 'Acquiring/Renew') }}</div><div class="stat-val warn">{{ status.busy }}</div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('失败 (NAK/冲突)', 'Failed (NAK/Decl)') }}</div><div class="stat-val err">{{ status.failed }}</div></div>
      <div class="stat-card"><div class="stat-label">{{ tr('已释放', 'Released') }}</div><div class="stat-val">{{ status.released }}</div></div>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px">
      <el-form inline label-width="96px">
        <el-form-item :label="tr('批量数量', 'Batch Count')"><el-input-number v-model="batchForm.count" :min="1" :max="200" style="width: 88px" /></el-form-item>
        <el-form-item :label="tr('MAC前缀', 'MAC Prefix')"><el-input v-model="batchForm.macPrefix" class="mono" style="width: 135px" /></el-form-item>
        <el-form-item :label="tr('主机前缀', 'Host Prefix')"><el-input v-model="batchForm.hostPrefix" class="mono" style="width: 110px" /></el-form-item>
        <el-form-item label="Vendor"><el-input v-model="batchForm.vendorClass" class="mono" style="width: 130px" /></el-form-item>
        <el-form-item :label="tr('请求IP', 'Requested IP')"><el-input v-model="batchForm.requestedIp" class="mono" :placeholder="tr('可选', 'Optional')" style="width: 120px" /></el-form-item>
        <el-form-item>
          <el-button type="primary" :icon="Plus" @click="runCmd('add_clients', { ...batchForm }, tr(`已新增 ${batchForm.count} 个客户端`, `Added ${batchForm.count} client(s)`))">{{ tr('批量新增', 'Batch Add') }}</el-button>
          <el-button type="success" :icon="Promotion" :disabled="!running" @click="runCmd('acquire_all', null, tr('已发起全部 DORA 获取', 'Started DORA acquire for all'))">{{ tr('全部获取', 'Acquire All') }}</el-button>
          <el-button :icon="Refresh" :disabled="!running" @click="runCmd('renew_all', null, tr('已发起全部续租', 'Started renew for all'))">{{ tr('全部续租', 'Renew All') }}</el-button>
          <el-button type="warning" :disabled="!running" @click="runCmd('release_all', null, tr('已发起全部释放', 'Started release for all'))">{{ tr('全部释放', 'Release All') }}</el-button>
          <el-button type="danger" plain :icon="Delete" @click="runCmd('clear_clients', null, tr('已清空虚拟客户端', 'Cleared all virtual clients'))">{{ tr('清空', 'Clear') }}</el-button>
        </el-form-item>
      </el-form>
    </div>

    <div class="section-card" style="flex: 1; min-height: 0; margin-bottom: 0; display: flex; flex-direction: column">
      <div class="table-scroll" style="flex: 1">
        <el-table :data="clients" height="100%" border stripe size="small" :empty-text="tr('请先批量新增虚拟 DHCP 客户端', 'Batch-add virtual DHCP clients to start')">
          <el-table-column prop="id" label="ID" width="66" class-name="mono" />
          <el-table-column prop="mac" label="MAC (chaddr)" width="142" class-name="mono" />
          <el-table-column prop="hostname" :label="tr('主机名', 'Hostname')" width="110" class-name="mono" />
          <el-table-column prop="state" :label="tr('状态', 'State')" width="102" align="center">
            <template #default="{ row }"><el-tag :type="stateTag(row.state)" size="small">{{ row.state }}</el-tag></template>
          </el-table-column>
          <el-table-column prop="assignedIp" :label="tr('分配 IP (yiaddr)', 'Assigned IP (yiaddr)')" width="142" class-name="mono" />
          <el-table-column :label="tr('掩码 / 网关 / DNS', 'Mask / GW / DNS')" min-width="200">
            <template #default="{ row }">
              <span class="mono" style="white-space: normal; word-break: break-all">{{ row.subnetMask || '—' }} / {{ row.gateway || '—' }} / {{ row.dns || '—' }}</span>
            </template>
          </el-table-column>
          <el-table-column prop="serverId" label="Server ID" width="120" class-name="mono" />
          <el-table-column :label="tr('租期/剩余(s)', 'Lease/Left(s)')" width="108" align="right" class-name="mono">
            <template #default="{ row }">{{ row.leaseSec ? `${row.leaseSec}/${row.remainingSec}` : '—' }}</template>
          </el-table-column>
          <el-table-column prop="lastError" :label="tr('备注/错误', 'Note / Error')" min-width="130">
            <template #default="{ row }"><span style="white-space: normal; word-break: break-all; color: var(--el-color-danger)">{{ row.lastError || '' }}</span></template>
          </el-table-column>
          <el-table-column :label="tr('操作', 'Actions')" width="318" align="center">
            <template #default="{ row }">
              <el-button link type="primary" size="small" :disabled="!running" @click="runCmd('acquire', { id: row.id })">{{ tr('获取', 'Acquire') }}</el-button>
              <el-button link type="success" size="small" :disabled="!running || !row.assignedIp" @click="runCmd('renew', { id: row.id, rebind: false })">{{ tr('续租', 'Renew') }}</el-button>
              <el-button link type="warning" size="small" :disabled="!running || !row.assignedIp" @click="runCmd('release', { id: row.id })">{{ tr('释放', 'Release') }}</el-button>
              <el-button link type="danger" size="small" :disabled="!running || !row.assignedIp" @click="runCmd('decline', { id: row.id })">{{ tr('冲突', 'Decline') }}</el-button>
              <el-button link size="small" :disabled="!running" @click="runCmd('inform', { id: row.id })">INFORM</el-button>
              <el-button link type="danger" size="small" @click="runCmd('remove_client', { id: row.id })">{{ tr('删', 'Del') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
      <div style="display: flex; gap: 8px; margin-top: 8px">
        <el-input v-model="rawHex" class="mono" :placeholder="tr('自定义原始 DHCP 报文 HEX (240B+)', 'Custom raw DHCP packet HEX (240B+)')" />
        <el-button :disabled="!running" @click="runCmd('send_raw', { hex: rawHex }, tr('原始报文已发送', 'Raw packet sent'))">{{ tr('发送原始帧', 'Send Raw Frame') }}</el-button>
      </div>
    </div>
  </div>
</template>
