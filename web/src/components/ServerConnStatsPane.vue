<script setup>
import { computed } from 'vue'
import { Refresh } from '@element-plus/icons-vue'

const props = defineProps({
  // 'tcp' | 'udp' | 'serial' | 'dual'
  mode: { type: String, default: 'tcp' },
  // Active transport for dual-mode protocols ('tcp' | 'udp' | 'serial')
  transport: { type: String, default: 'tcp' },
  running: { type: Boolean, default: false },
  listenAddr: { type: String, default: '' },
  stats: { type: Object, default: () => ({}) },
  conns: { type: Array, default: () => [] },
  identityLabel: { type: String, default: '对端标识 / 状态' },
  extraStats: { type: Array, default: () => [] },
  governance: { type: Object, default: null },
  canDisconnect: { type: Boolean, default: true },
  showAccessControl: { type: Boolean, default: true },
})

const emit = defineEmits(['reset-stats', 'disconnect-conn', 'save-governance'])

const effectiveTransport = computed(() => (props.mode === 'dual' ? props.transport : props.mode))
const isSerial = computed(() => effectiveTransport.value === 'serial')
const isUDP = computed(() => effectiveTransport.value === 'udp')
const isTCP = computed(() => !isSerial.value && !isUDP.value)

function fmtBytes(n) {
  const v = Number(n || 0)
  if (v < 1024) return `${v} B`
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`
  return `${(v / 1024 / 1024).toFixed(2)} MB`
}

function fmtUptime(sec) {
  const s = Math.max(0, Math.floor(Number(sec || 0)))
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  const r = s % 60
  return h > 0 ? `${h}h ${m}m ${r}s` : m > 0 ? `${m}m ${r}s` : `${r}s`
}
</script>

<template>
  <div style="display: flex; flex-direction: column; gap: 10px; height: 100%; overflow: auto; padding-right: 4px">
    <div class="stat-grid">
      <div class="stat-card" v-if="isTCP">
        <div class="stat-label">TCP 连接</div>
        <div class="stat-val ok">{{ stats.activeConns ?? 0 }}</div>
      </div>
      <div class="stat-card" v-else-if="isUDP">
        <div class="stat-label">活跃对端 (UDP)</div>
        <div class="stat-val ok">{{ conns.length }}</div>
      </div>
      <div class="stat-card" v-else>
        <div class="stat-label">串口状态</div>
        <div class="stat-val" :class="running ? 'ok' : ''">{{ running ? '已打开' : '未打开' }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">接收帧 / 字节</div>
        <div class="stat-val">{{ stats.totalRx ?? 0 }} <span class="muted" style="font-size: 11px">/ {{ fmtBytes(stats.rxBytes) }}</span></div>
      </div>
      <div class="stat-card">
        <div class="stat-label">发送帧 / 字节</div>
        <div class="stat-val ok">{{ stats.totalTx ?? 0 }} <span class="muted" style="font-size: 11px">/ {{ fmtBytes(stats.txBytes) }}</span></div>
      </div>
      <div class="stat-card">
        <div class="stat-label">异常 / 校验错</div>
        <div class="stat-val warn">{{ stats.totalErrors ?? 0 }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">丢弃帧</div>
        <div class="stat-val warn">{{ stats.droppedFrames ?? 0 }}</div>
      </div>
      <div class="stat-card" v-if="isTCP">
        <div class="stat-label">拒绝连接</div>
        <div class="stat-val err">{{ stats.rejectedConns ?? 0 }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">注入命中</div>
        <div class="stat-val">{{ stats.faultHits ?? 0 }}</div>
      </div>
      <div class="stat-card" v-for="(item, idx) in extraStats" :key="idx">
        <div class="stat-label">{{ item.label }}</div>
        <div class="stat-val" :class="item.tone || ''">{{ item.value }}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">运行时长</div>
        <div class="stat-val mono" style="font-size: 14px">{{ running ? fmtUptime(stats.uptimeSec) : '已停止' }}</div>
      </div>
    </div>

    <div class="section-card" style="margin-bottom: 0; padding: 8px 12px; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px">
      <div class="muted mono" style="font-size: 12px">
        <span v-if="listenAddr">通道：{{ listenAddr }}</span>
        <span v-if="stats.startedAt"> · 启动时间：{{ stats.startedAt }}</span>
        <span v-if="stats.lastSummary"> · 最近报文：{{ stats.lastSummary }}</span>
      </div>
      <el-button size="small" :icon="Refresh" @click="emit('reset-stats')">清零统计</el-button>
    </div>

    <div v-if="governance && showAccessControl && isTCP" class="section-card" style="margin-bottom: 0">
      <div class="section-title">
        <span>连接访问控制</span>
        <el-button size="small" type="primary" @click="emit('save-governance')">保存并应用</el-button>
      </div>
      <el-form inline label-width="110px">
        <el-form-item label="最大并发连接">
          <el-input-number v-model="governance.maxConnections" :min="1" :max="1024" style="width: 115px" />
        </el-form-item>
        <el-form-item label="IP 白名单">
          <el-switch v-model="governance.ipWhitelistEnabled" active-text="启用" />
        </el-form-item>
      </el-form>
      <el-input
        v-if="governance.ipWhitelistEnabled"
        v-model="governance.ipWhitelistText"
        type="textarea"
        :rows="2"
        class="mono"
        placeholder="每行一个允许的 IP（如 127.0.0.1、::1 或 *）"
      />
    </div>

    <slot name="extra" />

    <div v-if="!isSerial" class="section-card" style="margin-bottom: 0; flex: 1; min-height: 180px; display: flex; flex-direction: column">
      <div class="section-title">
        <span>{{ isUDP ? `活跃对端 (${conns.length})` : `已连接客户端 (${conns.length})` }}</span>
      </div>
      <div class="table-scroll" style="flex: 1">
        <el-table :data="conns" height="100%" border stripe size="small" :empty-text="isUDP ? '暂无 UDP 通信对端' : '暂无在线连接'">
          <el-table-column prop="remoteAddr" label="对端地址" min-width="150" class-name="mono" />
          <el-table-column prop="identity" :label="identityLabel" min-width="140" class-name="mono" />
          <el-table-column prop="connectedAt" :label="isUDP ? '首次通信' : '连接时间'" width="86" class-name="mono" />
          <el-table-column prop="lastActive" label="最近活跃" width="86" class-name="mono" />
          <el-table-column prop="rxFrames" label="RX" width="60" align="right" class-name="mono" />
          <el-table-column prop="txFrames" label="TX" width="60" align="right" class-name="mono" />
          <el-table-column prop="errors" label="错误" width="58" align="right" class-name="mono" />
          <el-table-column v-if="isTCP && canDisconnect" label="操作" width="68" align="center">
            <template #default="{ row }">
              <el-button link type="danger" @click="emit('disconnect-conn', row.id)">断开</el-button>
            </template>
          </el-table-column>
        </el-table>
      </div>
    </div>
  </div>
</template>
