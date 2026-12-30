// Thin bridge wrapper over Wails v2 injected bindings (`window.go.bridge.App` & `window.runtime`).

function getBackend() {
  return window?.go?.bridge?.App ?? null
}

function getRuntime() {
  return window?.runtime ?? null
}

export const APP_ROLE = typeof __APP_ROLE__ !== 'undefined' ? __APP_ROLE__ : 'server'

export async function waitForBackend(timeoutMs = 5000) {
  const start = Date.now()
  while (!getBackend()) {
    if (Date.now() - start > timeoutMs) {
      return false
    }
    await new Promise((r) => setTimeout(r, 30))
  }
  return true
}

export async function getState() {
  const be = getBackend()
  if (!be) {
    return {
      role: APP_ROLE,
      selected: 'modbus-tcp',
      running: false,
      protocols: [
        { id: 'modbus-tcp', name: 'Modbus-TCP', available: true, version: 'V1.1b3 / V1.0b', defaultPort: 502 },
        { id: 'iec104', name: 'IEC 60870-5-104', available: false, version: '待开发', defaultPort: 2404 },
      ],
    }
  }
  return be.GetState()
}

export async function selectProtocol(id) {
  return getBackend().SelectProtocol(id)
}

export async function startSim(cfg = {}) {
  return getBackend().Start(JSON.stringify(cfg))
}

export async function stopSim() {
  return getBackend().Stop()
}

export async function invoke(method, params = null) {
  const raw = params === null || params === undefined ? '' : JSON.stringify(params)
  return getBackend().Invoke(method, raw)
}

export async function getLogs(limit = 500) {
  const be = getBackend()
  if (!be) return []
  return be.GetLogs(limit)
}

export async function clearLogs() {
  const be = getBackend()
  if (!be) return
  return be.ClearLogs()
}

export function setWindowTitle(title) {
  const be = getBackend()
  if (!be?.SetWindowTitle || !title) return
  return be.SetWindowTitle(title)
}

export function setBackendLanguage(lang) {
  const be = getBackend()
  if (!be?.SetLanguage || !lang) return
  return be.SetLanguage(lang)
}

export async function listSerialPorts() {
  const be = getBackend()
  if (!be?.ListSerialPorts) return []
  return (await be.ListSerialPorts()) || []
}

export async function getNpcapInfo() {
  const be = getBackend()
  if (!be?.GetNpcapInfo) return { available: false, error: '当前环境未暴露 Npcap 接口' }
  return be.GetNpcapInfo()
}

export async function listNetworkAdapters() {
  const be = getBackend()
  if (!be?.ListNetworkAdapters) return []
  return (await be.ListNetworkAdapters()) || []
}

export async function saveTextFile(defaultName, content) {
  const be = getBackend()
  if (!be) return ''
  return be.SaveTextFile(defaultName, content)
}

export async function openTextFile(title, pattern = '*.json;*.csv;*.txt') {
  const be = getBackend()
  if (!be) return ''
  return be.OpenTextFile(title, pattern)
}

export async function pickOpenFile(title, pattern = '*.json') {
  const be = getBackend()
  if (!be) return ''
  return be.PickOpenFile(title, pattern)
}

export async function pickSaveFile(defaultName, pattern = '*.json') {
  const be = getBackend()
  if (!be) return ''
  return be.PickSaveFile(defaultName, pattern)
}

export function onEvent(name, handler) {
  const rt = getRuntime()
  if (!rt?.EventsOn) return () => {}
  return rt.EventsOn(name, handler)
}

export function formatError(err) {
  if (!err) return '未知错误'
  if (typeof err === 'string') return err
  return err.message || String(err)
}
