// Runtime-only fields pushed by backend periodic polling loops.
// Task list membership and configuration fields (enabled, target/nodeId/address/path,
// intervalMs, etc.) remain strictly owned by the UI draft until the user clicks Apply/Save.
export const POLL_RESULT_FIELDS = [
  'lastValue',
  'lastValues',
  'lastRegs',
  'lastBits',
  'lastError',
  'updatedAt',
  'lastTime',
  'okCount',
  'excCount',
  'errCount',
  'lastLatencyMs',
]

export function mergePollResults(localRows, serverRows, fields = POLL_RESULT_FIELDS) {
  if (!Array.isArray(localRows) || !Array.isArray(serverRows)) return
  const byId = new Map()
  for (const srv of serverRows) {
    if (srv && srv.id !== undefined && srv.id !== '') {
      byId.set(srv.id, srv)
    }
  }
  for (const row of localRows) {
    if (!row) continue
    const srv = byId.get(row.id)
    if (!srv) continue
    for (const key of fields) {
      if (Object.prototype.hasOwnProperty.call(srv, key)) {
        row[key] = srv[key]
      }
    }
  }
}
