package oracle

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"protosim/core"
)

// Binary TTC opcodes & response message tags (no JSON on the wire!).
const (
	TTCFuncOSessKey byte = 0x76
	TTCFuncOAuth    byte = 0x73
	TTCFuncOAll8    byte = 0x5E
	TTCFuncOFetch   byte = 0x05
	TTCFuncOClose   byte = 0x08
	TTCFuncOCommit  byte = 0x0E
	TTCFuncORollbk  byte = 0x0F
	TTCFuncOPing    byte = 0x93

	TTCRetOK       byte = 0x01
	TTCRetError    byte = 0x04
	TTCRetDescribe byte = 0x10
	TTCRetRowData  byte = 0x07
)

func putTTCBytes(buf *bytes.Buffer, b []byte) {
	_ = binary.Write(buf, binary.BigEndian, uint16(len(b)))
	buf.Write(b)
}

func getTTCBytes(b []byte, off int) ([]byte, int, error) {
	if off+2 > len(b) {
		return nil, off, errors.New(core.Tr("TTC length 截断", "TTC length truncated"))
	}
	n := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+n > len(b) {
		return nil, off, errors.New(core.Tr("TTC value 越界", "TTC value out of bounds"))
	}
	return b[off : off+n], off + n, nil
}

func putTTCString(buf *bytes.Buffer, s string) { putTTCBytes(buf, []byte(s)) }

func getTTCString(b []byte, off int) (string, int, error) {
	v, next, err := getTTCBytes(b, off)
	return string(v), next, err
}

func encodeTTCKV(pairs [][2]string) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(pairs)))
	for _, kv := range pairs {
		putTTCString(&buf, kv[0])
		putTTCString(&buf, kv[1])
	}
	return buf.Bytes()
}

func decodeTTCKV(b []byte) (map[string]string, error) {
	if len(b) < 2 {
		return nil, errors.New(core.Tr("TTC KV count 截断", "TTC KV count truncated"))
	}
	cnt := int(binary.BigEndian.Uint16(b[0:2]))
	off := 2
	out := make(map[string]string, cnt)
	for i := 0; i < cnt; i++ {
		k, nOff, err := getTTCString(b, off)
		if err != nil {
			return nil, err
		}
		v, nOff, err := getTTCString(b, nOff)
		if err != nil {
			return nil, err
		}
		out[k] = v
		off = nOff
	}
	return out, nil
}

func newAuthNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func computeAuthProof(user, password, nonce string) string {
	m := hmac.New(sha256.New, []byte(password))
	m.Write([]byte(user))
	m.Write([]byte(":"))
	m.Write([]byte(nonce))
	return hex.EncodeToString(m.Sum(nil))
}

func encodeBinarySQLResult(r SQLResult) []byte {
	var buf bytes.Buffer
	if r.Error != "" {
		buf.WriteByte(TTCRetError)
		putTTCString(&buf, r.Error)
		return buf.Bytes()
	}
	buf.WriteByte(TTCRetDescribe)
	_ = binary.Write(&buf, binary.BigEndian, int32(r.RowsAffected))
	_ = binary.Write(&buf, binary.BigEndian, uint16(len(r.Columns)))
	for _, col := range r.Columns {
		putTTCString(&buf, col)
	}
	buf.WriteByte(TTCRetRowData)
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(r.Rows)))
	for _, row := range r.Rows {
		_ = binary.Write(&buf, binary.BigEndian, uint16(len(row)))
		for _, cell := range row {
			putTTCString(&buf, cell)
		}
	}
	return buf.Bytes()
}

func decodeBinarySQLResult(b []byte) (SQLResult, error) {
	if len(b) < 1 {
		return SQLResult{}, errors.New(core.Tr("TTC SQL 应答为空", "TTC SQL response is empty"))
	}
	var out SQLResult
	if b[0] == TTCRetError {
		msg, _, err := getTTCString(b, 1)
		if err != nil {
			return out, err
		}
		out.Error = msg
		return out, nil
	}
	if b[0] != TTCRetDescribe {
		return out, fmt.Errorf(core.Tr("未知 TTC 应答标签: 0x%02X", "Unknown TTC response tag: 0x%02X"), b[0])
	}
	if len(b) < 7 {
		return out, errors.New(core.Tr("TTC Describe 截断", "TTC Describe truncated"))
	}
	out.RowsAffected = int(int32(binary.BigEndian.Uint32(b[1:5])))
	ncols := int(binary.BigEndian.Uint16(b[5:7]))
	off := 7
	for i := 0; i < ncols; i++ {
		c, nOff, err := getTTCString(b, off)
		if err != nil {
			return out, err
		}
		out.Columns = append(out.Columns, c)
		off = nOff
	}
	if off < len(b) && b[off] == TTCRetRowData {
		off++
		if off+4 > len(b) {
			return out, errors.New(core.Tr("TTC RowCount 截断", "TTC RowCount truncated"))
		}
		nrows := int(binary.BigEndian.Uint32(b[off : off+4]))
		off += 4
		for r := 0; r < nrows; r++ {
			if off+2 > len(b) {
				return out, errors.New(core.Tr("TTC RowLen 截断", "TTC RowLen truncated"))
			}
			nc := int(binary.BigEndian.Uint16(b[off : off+2]))
			off += 2
			row := make([]string, 0, nc)
			for c := 0; c < nc; c++ {
				cell, nOff, err := getTTCString(b, off)
				if err != nil {
					return out, err
				}
				row = append(row, cell)
				off = nOff
			}
			out.Rows = append(out.Rows, row)
		}
	}
	return out, nil
}
