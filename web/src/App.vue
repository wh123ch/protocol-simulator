<script setup>
import { ref, computed, watch, onMounted, onBeforeUnmount } from 'vue'
import { ElMessage } from 'element-plus'
import { VideoPlay, VideoPause, Close } from '@element-plus/icons-vue'
import {
  APP_ROLE,
  waitForBackend,
  getState,
  selectProtocol,
  startSim,
  stopSim,
  getLogs,
  clearLogs,
  setWindowTitle,
  setBackendLanguage,
  onEvent,
  formatError,
} from './api'
import { locale, elementLocale, localeOptions, setLocale, t, protoDisplayName, protoDisplayDesc, protoOptionLabel } from './i18n'
import ModbusServer from './components/ModbusServer.vue'
import ModbusClient from './components/ModbusClient.vue'
import ModbusRtuServer from './components/ModbusRtuServer.vue'
import ModbusRtuClient from './components/ModbusRtuClient.vue'
import ModbusAsciiServer from './components/ModbusAsciiServer.vue'
import ModbusAsciiClient from './components/ModbusAsciiClient.vue'
import MmsServer from './components/MmsServer.vue'
import MmsClient from './components/MmsClient.vue'
import Iec104Server from './components/Iec104Server.vue'
import Iec104Client from './components/Iec104Client.vue'
import Iec101Server from './components/Iec101Server.vue'
import Iec101Client from './components/Iec101Client.vue'
import Iec103Server from './components/Iec103Server.vue'
import Iec103Client from './components/Iec103Client.vue'
import FtpServer from './components/FtpServer.vue'
import FtpClient from './components/FtpClient.vue'
import TftpServer from './components/TftpServer.vue'
import TftpClient from './components/TftpClient.vue'
import Dnp3Server from './components/Dnp3Server.vue'
import Dnp3Client from './components/Dnp3Client.vue'
import TelnetServer from './components/TelnetServer.vue'
import TelnetClient from './components/TelnetClient.vue'
import S7Server from './components/S7Server.vue'
import S7Client from './components/S7Client.vue'
import MqttServer from './components/MqttServer.vue'
import MqttClient from './components/MqttClient.vue'
import HttpServer from './components/HttpServer.vue'
import HttpClient from './components/HttpClient.vue'
import Http2Server from './components/Http2Server.vue'
import Http2Client from './components/Http2Client.vue'
import OpcuaServer from './components/OpcuaServer.vue'
import OpcuaClient from './components/OpcuaClient.vue'
import EnipServer from './components/EnipServer.vue'
import EnipClient from './components/EnipClient.vue'
import CoapServer from './components/CoapServer.vue'
import CoapClient from './components/CoapClient.vue'
import DdsServer from './components/DdsServer.vue'
import DdsClient from './components/DdsClient.vue'
import DhcpServer from './components/DhcpServer.vue'
import DhcpClient from './components/DhcpClient.vue'
import ProfibusServer from './components/ProfibusServer.vue'
import ProfibusClient from './components/ProfibusClient.vue'
import ProfinetServer from './components/ProfinetServer.vue'
import ProfinetClient from './components/ProfinetClient.vue'
import EthercatServer from './components/EthercatServer.vue'
import EthercatClient from './components/EthercatClient.vue'
import CanServer from './components/CanServer.vue'
import CanClient from './components/CanClient.vue'
import CanopenServer from './components/CanopenServer.vue'
import CanopenClient from './components/CanopenClient.vue'
import DevicenetServer from './components/DevicenetServer.vue'
import DevicenetClient from './components/DevicenetClient.vue'
import SnmpServer from './components/SnmpServer.vue'
import SnmpClient from './components/SnmpClient.vue'
import SipServer from './components/SipServer.vue'
import SipClient from './components/SipClient.vue'
import TrdpServer from './components/TrdpServer.vue'
import TrdpClient from './components/TrdpClient.vue'
import OracleServer from './components/OracleServer.vue'
import OracleClient from './components/OracleClient.vue'
import BacnetServer from './components/BacnetServer.vue'
import BacnetClient from './components/BacnetClient.vue'
import KnxServer from './components/KnxServer.vue'
import KnxClient from './components/KnxClient.vue'
import DlmsServer from './components/DlmsServer.vue'
import DlmsClient from './components/DlmsClient.vue'
import HartServer from './components/HartServer.vue'
import HartClient from './components/HartClient.vue'
import SecsServer from './components/SecsServer.vue'
import SecsClient from './components/SecsClient.vue'
import SparkplugServer from './components/SparkplugServer.vue'
import SparkplugClient from './components/SparkplugClient.vue'
import MtconnectServer from './components/MtconnectServer.vue'
import MtconnectClient from './components/MtconnectClient.vue'
import Hj212Server from './components/Hj212Server.vue'
import Hj212Client from './components/Hj212Client.vue'
import OcppServer from './components/OcppServer.vue'
import OcppClient from './components/OcppClient.vue'
import AmqpServer from './components/AmqpServer.vue'
import AmqpClient from './components/AmqpClient.vue'
import FinsServer from './components/FinsServer.vue'
import FinsClient from './components/FinsClient.vue'
import McServer from './components/McServer.vue'
import McClient from './components/McClient.vue'
import Jtt808Server from './components/Jtt808Server.vue'
import Jtt808Client from './components/Jtt808Client.vue'
import Gbt32960Server from './components/Gbt32960Server.vue'
import Gbt32960Client from './components/Gbt32960Client.vue'
import Dlt645Server from './components/Dlt645Server.vue'
import Dlt645Client from './components/Dlt645Client.vue'
import Dlt698Server from './components/Dlt698Server.vue'
import Dlt698Client from './components/Dlt698Client.vue'
import Qgdw1376Server from './components/Qgdw1376Server.vue'
import Qgdw1376Client from './components/Qgdw1376Client.vue'
import Qgdw273Server from './components/Qgdw273Server.vue'
import Qgdw273Client from './components/Qgdw273Client.vue'
import Sl651Server from './components/Sl651Server.vue'
import Sl651Client from './components/Sl651Client.vue'
import Szy206Server from './components/Szy206Server.vue'
import Szy206Client from './components/Szy206Client.vue'
import Cjt188Server from './components/Cjt188Server.vue'
import Cjt188Client from './components/Cjt188Client.vue'
import YkcServer from './components/YkcServer.vue'
import YkcClient from './components/YkcClient.vue'
import Gbt26875Server from './components/Gbt26875Server.vue'
import Gbt26875Client from './components/Gbt26875Client.vue'
import IpsecServer from './components/IpsecServer.vue'
import IpsecClient from './components/IpsecClient.vue'
import RadiusServer from './components/RadiusServer.vue'
import RadiusClient from './components/RadiusClient.vue'
import Socks5Server from './components/Socks5Server.vue'
import Socks5Client from './components/Socks5Client.vue'
import NtpServer from './components/NtpServer.vue'
import NtpClient from './components/NtpClient.vue'
import LdapServer from './components/LdapServer.vue'
import LdapClient from './components/LdapClient.vue'
import XmppServer from './components/XmppServer.vue'
import XmppClient from './components/XmppClient.vue'
import NfsServer from './components/NfsServer.vue'
import NfsClient from './components/NfsClient.vue'
import QuicServer from './components/QuicServer.vue'
import QuicClient from './components/QuicClient.vue'
import SyslogServer from './components/SyslogServer.vue'
import SyslogClient from './components/SyslogClient.vue'
import VncServer from './components/VncServer.vue'
import VncClient from './components/VncClient.vue'
import IccpServer from './components/IccpServer.vue'
import IccpClient from './components/IccpClient.vue'
import RtmpServer from './components/RtmpServer.vue'
import RtmpClient from './components/RtmpClient.vue'
import RtspServer from './components/RtspServer.vue'
import RtspClient from './components/RtspClient.vue'
import RdpServer from './components/RdpServer.vue'
import RdpClient from './components/RdpClient.vue'
import BeckhoffAdsServer from './components/BeckhoffAdsServer.vue'
import BeckhoffAdsClient from './components/BeckhoffAdsClient.vue'
import OnvifServer from './components/OnvifServer.vue'
import OnvifClient from './components/OnvifClient.vue'
import MoxaNportServer from './components/MoxaNportServer.vue'
import MoxaNportClient from './components/MoxaNportClient.vue'
import S7PlusServer from './components/S7PlusServer.vue'
import S7PlusClient from './components/S7PlusClient.vue'
import PcworxServer from './components/PcworxServer.vue'
import PcworxClient from './components/PcworxClient.vue'
import ProconosServer from './components/ProconosServer.vue'
import ProconosClient from './components/ProconosClient.vue'
import CrimsonV3Server from './components/CrimsonV3Server.vue'
import CrimsonV3Client from './components/CrimsonV3Client.vue'
import SmtpServer from './components/SmtpServer.vue'
import SmtpClient from './components/SmtpClient.vue'
import Pop3Server from './components/Pop3Server.vue'
import Pop3Client from './components/Pop3Client.vue'
import ImapServer from './components/ImapServer.vue'
import ImapClient from './components/ImapClient.vue'
import SqlServerServer from './components/SqlServerServer.vue'
import SqlServerClient from './components/SqlServerClient.vue'
import H323Server from './components/H323Server.vue'
import H323Client from './components/H323Client.vue'
import DnsServer from './components/DnsServer.vue'
import DnsClient from './components/DnsClient.vue'
import RedisServer from './components/RedisServer.vue'
import RedisClient from './components/RedisClient.vue'
import MemcachedServer from './components/MemcachedServer.vue'
import MemcachedClient from './components/MemcachedClient.vue'
import StompServer from './components/StompServer.vue'
import StompClient from './components/StompClient.vue'
import OsdpServer from './components/OsdpServer.vue'
import OsdpClient from './components/OsdpClient.vue'
import MbusServer from './components/MbusServer.vue'
import MbusClient from './components/MbusClient.vue'
import RdnsServer from './components/RdnsServer.vue'
import RdnsClient from './components/RdnsClient.vue'
import GooseServer from './components/GooseServer.vue'
import GooseClient from './components/GooseClient.vue'
import SvServer from './components/SvServer.vue'
import SvClient from './components/SvClient.vue'
import C37118Server from './components/C37118Server.vue'
import C37118Client from './components/C37118Client.vue'
import DoipServer from './components/DoipServer.vue'
import DoipClient from './components/DoipClient.vue'
import SomeipServer from './components/SomeipServer.vue'
import SomeipClient from './components/SomeipClient.vue'
import Jtt1078Server from './components/Jtt1078Server.vue'
import Jtt1078Client from './components/Jtt1078Client.vue'
import Jtt809Server from './components/Jtt809Server.vue'
import Jtt809Client from './components/Jtt809Client.vue'
import PostgresqlServer from './components/PostgresqlServer.vue'
import PostgresqlClient from './components/PostgresqlClient.vue'
import MysqlServer from './components/MysqlServer.vue'
import MysqlClient from './components/MysqlClient.vue'
import KafkaServer from './components/KafkaServer.vue'
import KafkaClient from './components/KafkaClient.vue'
import SmbServer from './components/SmbServer.vue'
import SmbClient from './components/SmbClient.vue'
import MdnsServer from './components/MdnsServer.vue'
import MdnsClient from './components/MdnsClient.vue'
import NatsServer from './components/NatsServer.vue'
import NatsClient from './components/NatsClient.vue'
import BfdServer from './components/BfdServer.vue'
import BfdClient from './components/BfdClient.vue'
import NmeaServer from './components/NmeaServer.vue'
import NmeaClient from './components/NmeaClient.vue'
import Dali2Server from './components/Dali2Server.vue'
import Dali2Client from './components/Dali2Client.vue'
import ZeromqServer from './components/ZeromqServer.vue'
import ZeromqClient from './components/ZeromqClient.vue'
import Iec102Server from './components/Iec102Server.vue'
import Iec102Client from './components/Iec102Client.vue'
import PtpServer from './components/PtpServer.vue'
import PtpClient from './components/PtpClient.vue'
import Vda5050Server from './components/Vda5050Server.vue'
import Vda5050Client from './components/Vda5050Client.vue'
import NetflowServer from './components/NetflowServer.vue'
import NetflowClient from './components/NetflowClient.vue'
import DiameterServer from './components/DiameterServer.vue'
import DiameterClient from './components/DiameterClient.vue'
import MongodbServer from './components/MongodbServer.vue'
import MongodbClient from './components/MongodbClient.vue'
import Gbt28181Server from './components/Gbt28181Server.vue'
import Gbt28181Client from './components/Gbt28181Client.vue'
import FrameLogPanel from './components/FrameLogPanel.vue'

const MAX_UI_LOGS = 1000

const ready = ref(false)
const state = ref({
  role: APP_ROLE,
  selected: 'modbus-tcp',
  running: false,
  startedAt: '',
  lastError: '',
  protocols: [],
})
const logs = ref([])
const busy = ref(false)
const errorText = ref('')
const elapsed = ref('00:00:00')
const panelRef = ref(null)

let startMs = 0
let clockTimer = null

const protoSearch = ref('')
const filteredProtocols = computed(() => {
  const kw = protoSearch.value.trim().toLowerCase()
  const list = state.value.protocols || []
  if (!kw) return list
  return list.filter((p) => {
    const hay = `${p.id || ''} ${p.name || ''} ${protoDisplayName(p)} ${p.version || ''} ${p.description || ''} ${protoDisplayDesc(p)}`.toLowerCase()
    return hay.includes(kw)
  })
})
function onProtoFilter(val) {
  protoSearch.value = val || ''
}

const isServer = computed(() => state.value.role === 'server')
const roleTitle = computed(() => (isServer.value ? t('app.roleServer') : t('app.roleClient')))

function syncWindowTitle() {
  setWindowTitle(t(isServer.value ? 'app.windowTitleServer' : 'app.windowTitleClient'))
  setBackendLanguage(locale.value)
}

function onLocaleChange(next) {
  setLocale(next)
  syncWindowTitle()
}

watch(locale, () => syncWindowTitle())

function updateClock() {
  if (!state.value.running || !startMs) {
    elapsed.value = '00:00:00'
    return
  }
  const sec = Math.max(0, Math.floor((Date.now() - startMs) / 1000))
  const h = String(Math.floor(sec / 3600)).padStart(2, '0')
  const m = String(Math.floor((sec % 3600) / 60)).padStart(2, '0')
  const s = String(sec % 60).padStart(2, '0')
  elapsed.value = `${h}:${m}:${s}`
}

function applyState(st) {
  if (!st) return
  const wasRunning = state.value.running
  state.value = st
  if (st.running && !wasRunning) {
    startMs = Date.now()
  } else if (!st.running) {
    startMs = 0
  }
  if (st.lastError) errorText.value = st.lastError
  updateClock()
}

async function onProtocolChange(id) {
  if (state.value.running) {
    ElMessage.warning(t('app.warnRunningSwitch'))
    return
  }
  try {
    await selectProtocol(id)
    logs.value = []
    errorText.value = ''
    ElMessage.success(t('app.switchedProto', { id }))
  } catch (e) {
    ElMessage.error(formatError(e))
    applyState(await getState())
  }
}

async function onToggleRun() {
  if (busy.value) return
  busy.value = true
  errorText.value = ''
  try {
    if (state.value.running) {
      await stopSim()
    } else {
      const cfg = panelRef.value?.buildConfigPayload?.() || {}
      await startSim(cfg)
    }
  } catch (e) {
    const msg = formatError(e)
    errorText.value = msg
    ElMessage.error(msg)
  } finally {
    busy.value = false
  }
}

async function onClearLogs() {
  logs.value = []
  try {
    await clearLogs()
  } catch {}
}

const unsubs = []
onMounted(async () => {
  await waitForBackend()
  const st = await getState()
  applyState(st)
  syncWindowTitle()
  if (st.running) startMs = Date.now()
  logs.value = (await getLogs(500)) || []

  unsubs.push(onEvent('state', (st) => applyState(st)))
  unsubs.push(
    onEvent('log', (batch) => {
      if (!Array.isArray(batch) || !batch.length) return
      const merged = logs.value.concat(batch)
      logs.value = merged.length > MAX_UI_LOGS ? merged.slice(merged.length - MAX_UI_LOGS) : merged
    }),
  )

  clockTimer = setInterval(updateClock, 1000)
  ready.value = true
})

onBeforeUnmount(() => {
  unsubs.forEach((fn) => fn?.())
  if (clockTimer) clearInterval(clockTimer)
})
</script>

<template>
  <el-config-provider :locale="elementLocale">
  <div class="app-shell">
    <!-- Top Header Bar -->
    <header class="topbar">
      <div class="topbar-left">
        <div class="brand">
          <div class="brand-mark" :class="state.role">PS</div>
          <div>
            <div class="brand-title">{{ t('app.title') }}</div>
          </div>
          <span class="role-badge" :class="state.role">{{ roleTitle }}</span>
        </div>

        <div class="proto-switcher">
          <span class="proto-label">{{ t('app.protocol') }}</span>
          <el-select
            :model-value="state.selected"
            :disabled="state.running"
            filterable
            :filter-method="onProtoFilter"
            :placeholder="t('app.protoPlaceholder')"
            :no-match-text="t('app.protoNoMatch')"
            style="width: 280px"
            @visible-change="(v) => { if (!v) protoSearch = '' }"
            @change="onProtocolChange"
          >
            <el-option
              v-for="p in filteredProtocols"
              :key="p.id"
              :value="p.id"
              :label="protoOptionLabel(p)"
              :disabled="!p.available"
            />
          </el-select>
        </div>
      </div>

      <div class="topbar-right">
        <span class="proto-label">{{ t('app.langLabel') }}</span>
        <el-select
          :model-value="locale"
          :title="t('app.langSwitchTitle')"
          size="small"
          style="width: 102px"
          @change="onLocaleChange"
        >
          <el-option v-for="opt in localeOptions" :key="opt.value" :value="opt.value" :label="opt.label" />
        </el-select>
        <span class="status-pill" :class="{ running: state.running }">
          <span class="dot"></span>
          {{ state.running ? (isServer ? t('app.statusListening') : t('app.statusRunning')) : t('app.statusStopped') }}
        </span>
        <span v-if="state.running" class="runtime-text mono">{{ elapsed }}</span>
        <el-button
          :type="state.running ? 'danger' : 'primary'"
          :icon="state.running ? VideoPause : VideoPlay"
          :loading="busy"
          size="default"
          @click="onToggleRun"
        >
          {{ state.running ? (isServer ? t('app.btnStopServer') : t('app.btnDisconnect')) : (isServer ? t('app.btnStartServer') : t('app.btnConnect')) }}
        </el-button>
      </div>
    </header>

    <!-- Error banner -->
    <div v-if="errorText" class="error-strip">
      <span>{{ errorText }}</span>
      <el-button :icon="Close" text size="small" @click="errorText = ''" />
    </div>

    <!-- Main workspace -->
    <main v-if="ready" class="workspace">
      <div class="main-pane">
        <ModbusServer
          v-if="state.selected === 'modbus-tcp' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <ModbusClient
          v-else-if="state.selected === 'modbus-tcp' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <ModbusRtuServer
          v-else-if="state.selected === 'modbus-rtu' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <ModbusRtuClient
          v-else-if="state.selected === 'modbus-rtu' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <ModbusAsciiServer
          v-else-if="state.selected === 'modbus-ascii' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <ModbusAsciiClient
          v-else-if="state.selected === 'modbus-ascii' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <MmsServer
          v-else-if="state.selected === 'mms' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <MmsClient
          v-else-if="state.selected === 'mms' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <Iec104Server
          v-else-if="state.selected === 'iec104' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <Iec104Client
          v-else-if="state.selected === 'iec104' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <Iec101Server
          v-else-if="state.selected === 'iec101' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <Iec101Client
          v-else-if="state.selected === 'iec101' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <Iec103Server
          v-else-if="state.selected === 'iec103' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <Iec103Client
          v-else-if="state.selected === 'iec103' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <FtpServer
          v-else-if="state.selected === 'ftp' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <FtpClient
          v-else-if="state.selected === 'ftp' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <TftpServer
          v-else-if="state.selected === 'tftp' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <TftpClient
          v-else-if="state.selected === 'tftp' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <Dnp3Server
          v-else-if="state.selected === 'dnp3' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <Dnp3Client
          v-else-if="state.selected === 'dnp3' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <TelnetServer
          v-else-if="state.selected === 'telnet' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <TelnetClient
          v-else-if="state.selected === 'telnet' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <S7Server
          v-else-if="state.selected === 's7' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <S7Client
          v-else-if="state.selected === 's7' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <MqttServer
          v-else-if="state.selected === 'mqtt' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <MqttClient
          v-else-if="state.selected === 'mqtt' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <HttpServer
          v-else-if="state.selected === 'http' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <HttpClient
          v-else-if="state.selected === 'http' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <Http2Server
          v-else-if="state.selected === 'http2' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <Http2Client
          v-else-if="state.selected === 'http2' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <OpcuaServer
          v-else-if="state.selected === 'opcua' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <OpcuaClient
          v-else-if="state.selected === 'opcua' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <EnipServer
          v-else-if="state.selected === 'enip' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <EnipClient
          v-else-if="state.selected === 'enip' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <CoapServer
          v-else-if="state.selected === 'coap' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <CoapClient
          v-else-if="state.selected === 'coap' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <DdsServer v-else-if="state.selected === 'dds' && isServer" ref="panelRef" :running="state.running" />
        <DdsClient v-else-if="state.selected === 'dds' && !isServer" ref="panelRef" :running="state.running" />
        <DhcpServer v-else-if="state.selected === 'dhcp' && isServer" ref="panelRef" :running="state.running" />
        <DhcpClient v-else-if="state.selected === 'dhcp' && !isServer" ref="panelRef" :running="state.running" />
        <ProfibusServer
          v-else-if="state.selected === 'profibus-dp' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <ProfibusClient
          v-else-if="state.selected === 'profibus-dp' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <ProfinetServer
          v-else-if="state.selected === 'profinet-io' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <ProfinetClient
          v-else-if="state.selected === 'profinet-io' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <EthercatServer
          v-else-if="state.selected === 'ethercat' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <EthercatClient
          v-else-if="state.selected === 'ethercat' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <CanServer
          v-else-if="state.selected === 'can' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <CanClient
          v-else-if="state.selected === 'can' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <CanopenServer
          v-else-if="state.selected === 'canopen' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <CanopenClient
          v-else-if="state.selected === 'canopen' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <DevicenetServer
          v-else-if="state.selected === 'devicenet' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <DevicenetClient
          v-else-if="state.selected === 'devicenet' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <SnmpServer
          v-else-if="state.selected === 'snmp' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <SnmpClient
          v-else-if="state.selected === 'snmp' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <SipServer
          v-else-if="state.selected === 'sip' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <SipClient
          v-else-if="state.selected === 'sip' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <TrdpServer
          v-else-if="state.selected === 'trdp' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <TrdpClient
          v-else-if="state.selected === 'trdp' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <OracleServer
          v-else-if="state.selected === 'oracle' && isServer"
          ref="panelRef"
          :running="state.running"
        />
        <OracleClient
          v-else-if="state.selected === 'oracle' && !isServer"
          ref="panelRef"
          :running="state.running"
        />
        <BacnetServer v-else-if="state.selected === 'bacnet-ip' && isServer" ref="panelRef" :running="state.running" />
        <BacnetClient v-else-if="state.selected === 'bacnet-ip' && !isServer" ref="panelRef" :running="state.running" />
        <KnxServer v-else-if="state.selected === 'knxnet-ip' && isServer" ref="panelRef" :running="state.running" />
        <KnxClient v-else-if="state.selected === 'knxnet-ip' && !isServer" ref="panelRef" :running="state.running" />
        <DlmsServer v-else-if="state.selected === 'dlms-cosem' && isServer" ref="panelRef" :running="state.running" />
        <DlmsClient v-else-if="state.selected === 'dlms-cosem' && !isServer" ref="panelRef" :running="state.running" />
        <HartServer v-else-if="state.selected === 'hart-ip' && isServer" ref="panelRef" :running="state.running" />
        <HartClient v-else-if="state.selected === 'hart-ip' && !isServer" ref="panelRef" :running="state.running" />
        <SecsServer v-else-if="state.selected === 'secs-gem' && isServer" ref="panelRef" :running="state.running" />
        <SecsClient v-else-if="state.selected === 'secs-gem' && !isServer" ref="panelRef" :running="state.running" />
        <SparkplugServer v-else-if="state.selected === 'sparkplug-b' && isServer" ref="panelRef" :running="state.running" />
        <SparkplugClient v-else-if="state.selected === 'sparkplug-b' && !isServer" ref="panelRef" :running="state.running" />
        <MtconnectServer v-else-if="state.selected === 'mtconnect' && isServer" ref="panelRef" :running="state.running" />
        <MtconnectClient v-else-if="state.selected === 'mtconnect' && !isServer" ref="panelRef" :running="state.running" />
        <Hj212Server v-else-if="state.selected === 'hj212' && isServer" ref="panelRef" :running="state.running" />
        <Hj212Client v-else-if="state.selected === 'hj212' && !isServer" ref="panelRef" :running="state.running" />
        <OcppServer v-else-if="state.selected === 'ocpp' && isServer" ref="panelRef" :running="state.running" />
        <OcppClient v-else-if="state.selected === 'ocpp' && !isServer" ref="panelRef" :running="state.running" />
        <AmqpServer v-else-if="state.selected === 'amqp' && isServer" ref="panelRef" :running="state.running" />
        <AmqpClient v-else-if="state.selected === 'amqp' && !isServer" ref="panelRef" :running="state.running" />
        <FinsServer v-else-if="state.selected === 'fins' && isServer" ref="panelRef" :running="state.running" />
        <FinsClient v-else-if="state.selected === 'fins' && !isServer" ref="panelRef" :running="state.running" />
        <McServer v-else-if="state.selected === 'mc' && isServer" ref="panelRef" :running="state.running" />
        <McClient v-else-if="state.selected === 'mc' && !isServer" ref="panelRef" :running="state.running" />
        <Jtt808Server v-else-if="state.selected === 'jtt808' && isServer" ref="panelRef" :running="state.running" />
        <Jtt808Client v-else-if="state.selected === 'jtt808' && !isServer" ref="panelRef" :running="state.running" />
        <Gbt32960Server v-else-if="state.selected === 'gbt32960' && isServer" ref="panelRef" :running="state.running" />
        <Gbt32960Client v-else-if="state.selected === 'gbt32960' && !isServer" ref="panelRef" :running="state.running" />
        <Dlt645Server v-else-if="state.selected === 'dlt645' && isServer" ref="panelRef" :running="state.running" />
        <Dlt645Client v-else-if="state.selected === 'dlt645' && !isServer" ref="panelRef" :running="state.running" />
        <Dlt698Server v-else-if="state.selected === 'dlt698' && isServer" ref="panelRef" :running="state.running" />
        <Dlt698Client v-else-if="state.selected === 'dlt698' && !isServer" ref="panelRef" :running="state.running" />
        <Qgdw1376Server v-else-if="state.selected === 'qgdw1376' && isServer" ref="panelRef" :running="state.running" />
        <Qgdw1376Client v-else-if="state.selected === 'qgdw1376' && !isServer" ref="panelRef" :running="state.running" />
        <Qgdw273Server v-else-if="state.selected === 'qgdw273' && isServer" ref="panelRef" :running="state.running" />
        <Qgdw273Client v-else-if="state.selected === 'qgdw273' && !isServer" ref="panelRef" :running="state.running" />
        <Sl651Server v-else-if="state.selected === 'sl651' && isServer" ref="panelRef" :running="state.running" />
        <Sl651Client v-else-if="state.selected === 'sl651' && !isServer" ref="panelRef" :running="state.running" />
        <Szy206Server v-else-if="state.selected === 'szy206' && isServer" ref="panelRef" :running="state.running" />
        <Szy206Client v-else-if="state.selected === 'szy206' && !isServer" ref="panelRef" :running="state.running" />
        <Cjt188Server v-else-if="state.selected === 'cjt188' && isServer" ref="panelRef" :running="state.running" />
        <Cjt188Client v-else-if="state.selected === 'cjt188' && !isServer" ref="panelRef" :running="state.running" />
        <YkcServer v-else-if="state.selected === 'ykc' && isServer" ref="panelRef" :running="state.running" />
        <YkcClient v-else-if="state.selected === 'ykc' && !isServer" ref="panelRef" :running="state.running" />
        <Gbt26875Server v-else-if="state.selected === 'gbt26875' && isServer" ref="panelRef" :running="state.running" />
        <Gbt26875Client v-else-if="state.selected === 'gbt26875' && !isServer" ref="panelRef" :running="state.running" />
        <IpsecServer v-else-if="state.selected === 'ipsec' && isServer" ref="panelRef" :running="state.running" />
        <IpsecClient v-else-if="state.selected === 'ipsec' && !isServer" ref="panelRef" :running="state.running" />
        <RadiusServer v-else-if="state.selected === 'radius' && isServer" ref="panelRef" :running="state.running" />
        <RadiusClient v-else-if="state.selected === 'radius' && !isServer" ref="panelRef" :running="state.running" />
        <Socks5Server v-else-if="state.selected === 'socks5' && isServer" ref="panelRef" :running="state.running" />
        <Socks5Client v-else-if="state.selected === 'socks5' && !isServer" ref="panelRef" :running="state.running" />
        <NtpServer v-else-if="state.selected === 'ntp' && isServer" ref="panelRef" :running="state.running" />
        <NtpClient v-else-if="state.selected === 'ntp' && !isServer" ref="panelRef" :running="state.running" />
        <LdapServer v-else-if="state.selected === 'ldap' && isServer" ref="panelRef" :running="state.running" />
        <LdapClient v-else-if="state.selected === 'ldap' && !isServer" ref="panelRef" :running="state.running" />
        <XmppServer v-else-if="state.selected === 'xmpp' && isServer" ref="panelRef" :running="state.running" />
        <XmppClient v-else-if="state.selected === 'xmpp' && !isServer" ref="panelRef" :running="state.running" />
        <NfsServer v-else-if="state.selected === 'nfs' && isServer" ref="panelRef" :running="state.running" />
        <NfsClient v-else-if="state.selected === 'nfs' && !isServer" ref="panelRef" :running="state.running" />
        <QuicServer v-else-if="state.selected === 'quic' && isServer" ref="panelRef" :running="state.running" />
        <QuicClient v-else-if="state.selected === 'quic' && !isServer" ref="panelRef" :running="state.running" />
        <SyslogServer v-else-if="state.selected === 'syslog' && isServer" ref="panelRef" :running="state.running" />
        <SyslogClient v-else-if="state.selected === 'syslog' && !isServer" ref="panelRef" :running="state.running" />
        <VncServer v-else-if="state.selected === 'vnc' && isServer" ref="panelRef" :running="state.running" />
        <VncClient v-else-if="state.selected === 'vnc' && !isServer" ref="panelRef" :running="state.running" />
        <IccpServer v-else-if="state.selected === 'iccp' && isServer" ref="panelRef" :running="state.running" />
        <IccpClient v-else-if="state.selected === 'iccp' && !isServer" ref="panelRef" :running="state.running" />
        <RtmpServer v-else-if="state.selected === 'rtmp' && isServer" ref="panelRef" :running="state.running" />
        <RtmpClient v-else-if="state.selected === 'rtmp' && !isServer" ref="panelRef" :running="state.running" />
        <RtspServer v-else-if="state.selected === 'rtsp' && isServer" ref="panelRef" :running="state.running" />
        <RtspClient v-else-if="state.selected === 'rtsp' && !isServer" ref="panelRef" :running="state.running" />
        <RdpServer v-else-if="state.selected === 'rdp' && isServer" ref="panelRef" :running="state.running" />
        <RdpClient v-else-if="state.selected === 'rdp' && !isServer" ref="panelRef" :running="state.running" />
        <BeckhoffAdsServer v-else-if="state.selected === 'beckhoff-ads' && isServer" ref="panelRef" :running="state.running" />
        <BeckhoffAdsClient v-else-if="state.selected === 'beckhoff-ads' && !isServer" ref="panelRef" :running="state.running" />
        <OnvifServer v-else-if="state.selected === 'onvif' && isServer" ref="panelRef" :running="state.running" />
        <OnvifClient v-else-if="state.selected === 'onvif' && !isServer" ref="panelRef" :running="state.running" />
        <MoxaNportServer v-else-if="state.selected === 'moxa-nport' && isServer" ref="panelRef" :running="state.running" />
        <MoxaNportClient v-else-if="state.selected === 'moxa-nport' && !isServer" ref="panelRef" :running="state.running" />
        <S7PlusServer v-else-if="state.selected === 's7-plus' && isServer" ref="panelRef" :running="state.running" />
        <S7PlusClient v-else-if="state.selected === 's7-plus' && !isServer" ref="panelRef" :running="state.running" />
        <PcworxServer v-else-if="state.selected === 'pcworx' && isServer" ref="panelRef" :running="state.running" />
        <PcworxClient v-else-if="state.selected === 'pcworx' && !isServer" ref="panelRef" :running="state.running" />
        <ProconosServer v-else-if="state.selected === 'proconos' && isServer" ref="panelRef" :running="state.running" />
        <ProconosClient v-else-if="state.selected === 'proconos' && !isServer" ref="panelRef" :running="state.running" />
        <CrimsonV3Server v-else-if="state.selected === 'crimson-v3' && isServer" ref="panelRef" :running="state.running" />
        <CrimsonV3Client v-else-if="state.selected === 'crimson-v3' && !isServer" ref="panelRef" :running="state.running" />
        <SmtpServer v-else-if="state.selected === 'smtp' && isServer" ref="panelRef" :running="state.running" />
        <SmtpClient v-else-if="state.selected === 'smtp' && !isServer" ref="panelRef" :running="state.running" />
        <Pop3Server v-else-if="state.selected === 'pop3' && isServer" ref="panelRef" :running="state.running" />
        <Pop3Client v-else-if="state.selected === 'pop3' && !isServer" ref="panelRef" :running="state.running" />
        <ImapServer v-else-if="state.selected === 'imap' && isServer" ref="panelRef" :running="state.running" />
        <ImapClient v-else-if="state.selected === 'imap' && !isServer" ref="panelRef" :running="state.running" />
        <SqlServerServer v-else-if="state.selected === 'sqlserver' && isServer" ref="panelRef" :running="state.running" />
        <SqlServerClient v-else-if="state.selected === 'sqlserver' && !isServer" ref="panelRef" :running="state.running" />
        <H323Server v-else-if="state.selected === 'h323' && isServer" ref="panelRef" :running="state.running" />
        <H323Client v-else-if="state.selected === 'h323' && !isServer" ref="panelRef" :running="state.running" />
        <DnsServer v-else-if="state.selected === 'dns' && isServer" ref="panelRef" :running="state.running" />
        <DnsClient v-else-if="state.selected === 'dns' && !isServer" ref="panelRef" :running="state.running" />
        <RedisServer v-else-if="state.selected === 'redis' && isServer" ref="panelRef" :running="state.running" />
        <RedisClient v-else-if="state.selected === 'redis' && !isServer" ref="panelRef" :running="state.running" />
        <MemcachedServer v-else-if="state.selected === 'memcached' && isServer" ref="panelRef" :running="state.running" />
        <MemcachedClient v-else-if="state.selected === 'memcached' && !isServer" ref="panelRef" :running="state.running" />
        <StompServer v-else-if="state.selected === 'stomp' && isServer" ref="panelRef" :running="state.running" />
        <StompClient v-else-if="state.selected === 'stomp' && !isServer" ref="panelRef" :running="state.running" />
        <OsdpServer v-else-if="state.selected === 'osdp' && isServer" ref="panelRef" :running="state.running" />
        <OsdpClient v-else-if="state.selected === 'osdp' && !isServer" ref="panelRef" :running="state.running" />
        <MbusServer v-else-if="state.selected === 'mbus' && isServer" ref="panelRef" :running="state.running" />
        <MbusClient v-else-if="state.selected === 'mbus' && !isServer" ref="panelRef" :running="state.running" />
        <RdnsServer v-else-if="state.selected === 'rdns' && isServer" ref="panelRef" :running="state.running" />
        <RdnsClient v-else-if="state.selected === 'rdns' && !isServer" ref="panelRef" :running="state.running" />
        <GooseServer v-else-if="state.selected === 'goose' && isServer" ref="panelRef" :running="state.running" />
        <GooseClient v-else-if="state.selected === 'goose' && !isServer" ref="panelRef" :running="state.running" />
        <SvServer v-else-if="state.selected === 'sv' && isServer" ref="panelRef" :running="state.running" />
        <SvClient v-else-if="state.selected === 'sv' && !isServer" ref="panelRef" :running="state.running" />
        <C37118Server v-else-if="state.selected === 'c37118' && isServer" ref="panelRef" :running="state.running" />
        <C37118Client v-else-if="state.selected === 'c37118' && !isServer" ref="panelRef" :running="state.running" />
        <DoipServer v-else-if="state.selected === 'doip' && isServer" ref="panelRef" :running="state.running" />
        <DoipClient v-else-if="state.selected === 'doip' && !isServer" ref="panelRef" :running="state.running" />
        <SomeipServer v-else-if="state.selected === 'someip' && isServer" ref="panelRef" :running="state.running" />
        <SomeipClient v-else-if="state.selected === 'someip' && !isServer" ref="panelRef" :running="state.running" />
        <Jtt1078Server v-else-if="state.selected === 'jtt1078' && isServer" ref="panelRef" :running="state.running" />
        <Jtt1078Client v-else-if="state.selected === 'jtt1078' && !isServer" ref="panelRef" :running="state.running" />
        <Jtt809Server v-else-if="state.selected === 'jtt809' && isServer" ref="panelRef" :running="state.running" />
        <Jtt809Client v-else-if="state.selected === 'jtt809' && !isServer" ref="panelRef" :running="state.running" />
        <PostgresqlServer v-else-if="state.selected === 'postgresql' && isServer" ref="panelRef" :running="state.running" />
        <PostgresqlClient v-else-if="state.selected === 'postgresql' && !isServer" ref="panelRef" :running="state.running" />
        <MysqlServer v-else-if="state.selected === 'mysql' && isServer" ref="panelRef" :running="state.running" />
        <MysqlClient v-else-if="state.selected === 'mysql' && !isServer" ref="panelRef" :running="state.running" />
        <KafkaServer v-else-if="state.selected === 'kafka' && isServer" ref="panelRef" :running="state.running" />
        <KafkaClient v-else-if="state.selected === 'kafka' && !isServer" ref="panelRef" :running="state.running" />
        <SmbServer v-else-if="state.selected === 'smb' && isServer" ref="panelRef" :running="state.running" />
        <SmbClient v-else-if="state.selected === 'smb' && !isServer" ref="panelRef" :running="state.running" />
        <MdnsServer v-else-if="state.selected === 'mdns' && isServer" ref="panelRef" :running="state.running" />
        <MdnsClient v-else-if="state.selected === 'mdns' && !isServer" ref="panelRef" :running="state.running" />
        <NatsServer v-else-if="state.selected === 'nats' && isServer" ref="panelRef" :running="state.running" />
        <NatsClient v-else-if="state.selected === 'nats' && !isServer" ref="panelRef" :running="state.running" />
        <BfdServer v-else-if="state.selected === 'bfd' && isServer" ref="panelRef" :running="state.running" />
        <BfdClient v-else-if="state.selected === 'bfd' && !isServer" ref="panelRef" :running="state.running" />
        <NmeaServer v-else-if="state.selected === 'nmea' && isServer" ref="panelRef" :running="state.running" />
        <NmeaClient v-else-if="state.selected === 'nmea' && !isServer" ref="panelRef" :running="state.running" />
        <Dali2Server v-else-if="state.selected === 'dali2' && isServer" ref="panelRef" :running="state.running" />
        <Dali2Client v-else-if="state.selected === 'dali2' && !isServer" ref="panelRef" :running="state.running" />
        <ZeromqServer v-else-if="state.selected === 'zeromq' && isServer" ref="panelRef" :running="state.running" />
        <ZeromqClient v-else-if="state.selected === 'zeromq' && !isServer" ref="panelRef" :running="state.running" />
        <Iec102Server v-else-if="state.selected === 'iec102' && isServer" ref="panelRef" :running="state.running" />
        <Iec102Client v-else-if="state.selected === 'iec102' && !isServer" ref="panelRef" :running="state.running" />
        <PtpServer v-else-if="state.selected === 'ptp' && isServer" ref="panelRef" :running="state.running" />
        <PtpClient v-else-if="state.selected === 'ptp' && !isServer" ref="panelRef" :running="state.running" />
        <Vda5050Server v-else-if="state.selected === 'vda5050' && isServer" ref="panelRef" :running="state.running" />
        <Vda5050Client v-else-if="state.selected === 'vda5050' && !isServer" ref="panelRef" :running="state.running" />
        <NetflowServer v-else-if="state.selected === 'netflow' && isServer" ref="panelRef" :running="state.running" />
        <NetflowClient v-else-if="state.selected === 'netflow' && !isServer" ref="panelRef" :running="state.running" />
        <DiameterServer v-else-if="state.selected === 'diameter' && isServer" ref="panelRef" :running="state.running" />
        <DiameterClient v-else-if="state.selected === 'diameter' && !isServer" ref="panelRef" :running="state.running" />
        <MongodbServer v-else-if="state.selected === 'mongodb' && isServer" ref="panelRef" :running="state.running" />
        <MongodbClient v-else-if="state.selected === 'mongodb' && !isServer" ref="panelRef" :running="state.running" />
        <Gbt28181Server v-else-if="state.selected === 'gbt28181' && isServer" ref="panelRef" :running="state.running" />
        <Gbt28181Client v-else-if="state.selected === 'gbt28181' && !isServer" ref="panelRef" :running="state.running" />
        <div v-else class="placeholder-panel">
          <strong>{{ t('app.notImplemented', { id: state.selected }) }}</strong>
          <span class="muted">{{ t('app.selectHint') }}</span>
        </div>
      </div>

      <FrameLogPanel :logs="logs" :prefix="`${state.selected}-${state.role}`" @clear="onClearLogs" />
    </main>
  </div>
  </el-config-provider>
</template>
