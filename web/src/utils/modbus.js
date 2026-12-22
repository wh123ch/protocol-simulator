export const FC_OPTIONS = [
  { code: 0x01, label: '0x01 读线圈 (Read Coils)', group: 'read_bit' },
  { code: 0x02, label: '0x02 读离散输入 (Read Discrete Inputs)', group: 'read_bit' },
  { code: 0x03, label: '0x03 读保持寄存器 (Read Holding Regs)', group: 'read_reg' },
  { code: 0x04, label: '0x04 读输入寄存器 (Read Input Regs)', group: 'read_reg' },
  { code: 0x05, label: '0x05 写单个线圈 (Write Single Coil)', group: 'write_single_bit' },
  { code: 0x06, label: '0x06 写单个寄存器 (Write Single Reg)', group: 'write_single_reg' },
  { code: 0x0f, label: '0x0F 写多个线圈 (Write Multiple Coils)', group: 'write_multi_bit' },
  { code: 0x10, label: '0x10 写多个寄存器 (Write Multiple Regs)', group: 'write_multi_reg' },
  { code: 0x16, label: '0x16 掩码写寄存器 (Mask Write Reg)', group: 'mask_write' },
  { code: 0x17, label: '0x17 读写多个寄存器 (Read/Write Multi)', group: 'rw_multi_reg' },
  { code: 0x18, label: '0x18 读 FIFO 队列 (Read FIFO Queue)', group: 'fifo' },
  { code: 0x2b, label: '0x2B/0x0E 读设备标识 (Read Device ID)', group: 'dev_id' },
]

export const RTU_FC_OPTIONS = [
  { code: 0x01, label: '0x01 读线圈 (Read Coils)', group: 'read_bit' },
  { code: 0x02, label: '0x02 读离散输入 (Read Discrete Inputs)', group: 'read_bit' },
  { code: 0x03, label: '0x03 读保持寄存器 (Read Holding Regs)', group: 'read_reg' },
  { code: 0x04, label: '0x04 读输入寄存器 (Read Input Regs)', group: 'read_reg' },
  { code: 0x05, label: '0x05 写单个线圈 (Write Single Coil)', group: 'write_single_bit' },
  { code: 0x06, label: '0x06 写单个寄存器 (Write Single Reg)', group: 'write_single_reg' },
  { code: 0x07, label: '0x07 读异常状态 (串口专属)', group: 'serial_none' },
  { code: 0x08, label: '0x08 串口诊断 (串口专属)', group: 'diag' },
  { code: 0x0b, label: '0x0B 获取通信事件计数 (串口专属)', group: 'serial_none' },
  { code: 0x0f, label: '0x0F 写多个线圈 (Write Multiple Coils)', group: 'write_multi_bit' },
  { code: 0x10, label: '0x10 写多个寄存器 (Write Multiple Regs)', group: 'write_multi_reg' },
  { code: 0x11, label: '0x11 报告从站ID (串口专属)', group: 'serial_none' },
  { code: 0x16, label: '0x16 掩码写寄存器 (Mask Write Reg)', group: 'mask_write' },
  { code: 0x17, label: '0x17 读写多个寄存器 (Read/Write Multi)', group: 'rw_multi_reg' },
  { code: 0x18, label: '0x18 读 FIFO 队列 (Read FIFO Queue)', group: 'fifo' },
  { code: 0x2b, label: '0x2B/0x0E 读设备标识 (Read Device ID)', group: 'dev_id' },
]

export const DIAG_SUB_OPTIONS = [
  { value: 0x0000, label: '0x0000 回环查询数据' },
  { value: 0x000a, label: '0x000A 清除计数器' },
  { value: 0x000b, label: '0x000B 总线消息计数' },
  { value: 0x000c, label: '0x000C 通信错误计数' },
  { value: 0x000d, label: '0x000D 异常响应计数' },
  { value: 0x000e, label: '0x000E 从站消息计数' },
  { value: 0x000f, label: '0x000F 无应答计数' },
]

export const EXCEPTION_OPTIONS = [
  { code: 0x01, label: '0x01 非法功能码 (ILLEGAL FUNCTION)' },
  { code: 0x02, label: '0x02 非法数据地址 (ILLEGAL DATA ADDRESS)' },
  { code: 0x03, label: '0x03 非法数据值 (ILLEGAL DATA VALUE)' },
  { code: 0x04, label: '0x04 服务端设备故障 (DEVICE FAILURE)' },
  { code: 0x05, label: '0x05 已确认 (ACKNOWLEDGE)' },
  { code: 0x06, label: '0x06 服务端忙 (DEVICE BUSY)' },
  { code: 0x0a, label: '0x0A 网关路径不可用 (PATH UNAVAILABLE)' },
  { code: 0x0b, label: '0x0B 网关目标无响应 (TARGET NO RESPONSE)' },
]

export const TABLE_OPTIONS = [
  { key: 'coils', label: '线圈 (Coils, 0x01/05/0F)', short: '线圈', isBit: true, rw: true },
  { key: 'discrete_inputs', label: '离散输入 (Discrete Inputs, 0x02)', short: '离散输入', isBit: true, rw: false },
  { key: 'holding_registers', label: '保持寄存器 (Holding Regs, 0x03/06/10/16/17/18)', short: '保持寄存器', isBit: false, rw: true },
  { key: 'input_registers', label: '输入寄存器 (Input Regs, 0x04)', short: '输入寄存器', isBit: false, rw: false },
]

export const BYTE_ORDERS = [
  { value: 'ABCD', label: 'ABCD (大端 Big-Endian)' },
  { value: 'CDAB', label: 'CDAB (字交换 Word Swap)' },
  { value: 'BADC', label: 'BADC (字节交换 Byte Swap)' },
  { value: 'DCBA', label: 'DCBA (小端 Little-Endian)' },
]

export function toInt16(u16) {
  const v = u16 & 0xffff
  return v >= 0x8000 ? v - 0x10000 : v
}

export function toHex16(u16) {
  return '0x' + (u16 & 0xffff).toString(16).toUpperCase().padStart(4, '0')
}

export function toBin16(u16) {
  const s = (u16 & 0xffff).toString(2).padStart(16, '0')
  return s.replace(/(.{4})/g, '$1 ').trim()
}

export function formatReg(u16, fmt) {
  switch (fmt) {
    case 'INT16':
      return String(toInt16(u16))
    case 'HEX':
      return toHex16(u16)
    case 'BIN':
      return toBin16(u16)
    default:
      return String(u16 & 0xffff)
  }
}

export function parseRegInput(text) {
  const s = String(text ?? '').trim()
  if (!s) return null
  let num
  if (/^0x[0-9a-f]+$/i.test(s)) {
    num = parseInt(s, 16)
  } else if (/^0b[01_]+$/i.test(s)) {
    num = parseInt(s.slice(2).replace(/_/g, ''), 2)
  } else if (/^-?\d+$/.test(s)) {
    num = parseInt(s, 10)
  } else {
    return null
  }
  if (!Number.isFinite(num) || num < -32768 || num > 65535) return null
  return num < 0 ? (num + 65536) & 0xffff : num & 0xffff
}

export function regsToBytes(r0, r1, order = 'ABCD') {
  const A = (r0 >> 8) & 0xff
  const B = r0 & 0xff
  const C = (r1 >> 8) & 0xff
  const D = r1 & 0xff
  switch (order) {
    case 'CDAB':
      return new Uint8Array([C, D, A, B])
    case 'BADC':
      return new Uint8Array([B, A, D, C])
    case 'DCBA':
      return new Uint8Array([D, C, B, A])
    default:
      return new Uint8Array([A, B, C, D])
  }
}

export function bytesToRegs(bytes, order = 'ABCD') {
  const [b0, b1, b2, b3] = bytes
  let A, B, C, D
  switch (order) {
    case 'CDAB':
      ;[C, D, A, B] = [b0, b1, b2, b3]
      break
    case 'BADC':
      ;[B, A, D, C] = [b0, b1, b2, b3]
      break
    case 'DCBA':
      ;[D, C, B, A] = [b0, b1, b2, b3]
      break
    default:
      ;[A, B, C, D] = [b0, b1, b2, b3]
  }
  return [((A << 8) | B) & 0xffff, ((C << 8) | D) & 0xffff]
}

export function decodePair(r0, r1, order = 'ABCD') {
  const buf = regsToBytes(r0, r1, order)
  const dv = new DataView(buf.buffer)
  const f32 = dv.getFloat32(0, false)
  return {
    uint32: dv.getUint32(0, false),
    int32: dv.getInt32(0, false),
    float32: Number.isFinite(f32) ? Number(f32.toPrecision(7)) : String(f32),
  }
}

export function encodeValueToRegs(value, type = 'float32', order = 'ABCD') {
  const buf = new ArrayBuffer(4)
  const dv = new DataView(buf)
  const n = Number(value)
  if (!Number.isFinite(n)) return null
  if (type === 'uint32') {
    if (n < 0 || n > 0xffffffff) return null
    dv.setUint32(0, Math.round(n), false)
  } else if (type === 'int32') {
    if (n < -2147483648 || n > 2147483647) return null
    dv.setInt32(0, Math.round(n), false)
  } else {
    dv.setFloat32(0, n, false)
  }
  return bytesToRegs(new Uint8Array(buf), order)
}

export function deviceObjName(id) {
  switch (id) {
    case 0: return 'VendorName'
    case 1: return 'ProductCode'
    case 2: return 'MajorMinorRevision'
    case 3: return 'VendorUrl'
    case 4: return 'ProductName'
    case 5: return 'ModelName'
    case 6: return 'UserApplicationName'
    default: return id >= 0x80 ? `Private_0x${id.toString(16).toUpperCase().padStart(2, '0')}` : `Reserved_0x${id.toString(16).toUpperCase().padStart(2, '0')}`
  }
}

export function logsToCSV(logs) {
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`
  const header = ['ID', '时间', '方向', '对端', 'TID', 'UnitID', '功能码', '摘要', '原始报文(HEX)', '错误']
  const rows = logs.map((l) => [
    l.id,
    l.time,
    l.direction,
    l.peer || '',
    l.txId !== undefined && l.txId !== null ? '0x' + l.txId.toString(16).toUpperCase().padStart(4, '0') : '',
    l.unitId !== undefined && l.unitId !== null ? l.unitId : '',
    l.fc || '',
    l.summary,
    l.rawHex || '',
    l.isError ? 'YES' : 'NO',
  ])
  return '\uFEFF' + [header, ...rows].map((r) => r.map(esc).join(',')).join('\r\n')
}
