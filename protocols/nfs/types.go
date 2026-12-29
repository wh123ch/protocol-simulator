package nfs

import (
	"encoding/hex"
	"os"
	"strings"
	"time"
)

// nfstime3 encodes seconds/nanoseconds since Unix epoch (RFC 1813 §2.6).
type nfstime3 struct {
	Seconds  uint32
	NSeconds uint32
}

func timeToNFSTime(t time.Time) nfstime3 {
	if t.IsZero() {
		return nfstime3{}
	}
	ns := t.UnixNano()
	if ns < 0 {
		return nfstime3{}
	}
	return nfstime3{
		Seconds:  uint32(ns / 1e9),
		NSeconds: uint32(ns % 1e9),
	}
}

func writeNFSTime(e *XDREncoder, t nfstime3) {
	e.WriteUint32(t.Seconds)
	e.WriteUint32(t.NSeconds)
}

func readNFSTime(d *XDRDecoder) (nfstime3, error) {
	var t nfstime3
	var err error
	if t.Seconds, err = d.ReadUint32(); err != nil {
		return t, err
	}
	if t.NSeconds, err = d.ReadUint32(); err != nil {
		return t, err
	}
	return t, nil
}

// fattr3 encodes NFSv3 file attributes (RFC 1813 §2.6).
type fattr3 struct {
	Type   uint32
	Mode   uint32
	NLink  uint32
	UID    uint32
	GID    uint32
	Size   uint64
	Used   uint64
	RDev1  uint32
	RDev2  uint32
	FSID   uint64
	FileID uint64
	ATime  nfstime3
	MTime  nfstime3
	CTime  nfstime3
}

func (a fattr3) toInfo() FAttrInfo {
	mt := time.Unix(int64(a.MTime.Seconds), int64(a.MTime.NSeconds)).Format("2006-01-02 15:04:05")
	if a.MTime.Seconds == 0 {
		mt = ""
	}
	return FAttrInfo{
		Type:     a.Type,
		TypeName: FTypeName(a.Type),
		Mode:     a.Mode,
		ModeOct:  "0" + formatOctal(a.Mode),
		NLink:    a.NLink,
		UID:      a.UID,
		GID:      a.GID,
		Size:     a.Size,
		Used:     a.Used,
		FSID:     a.FSID,
		FileID:   a.FileID,
		MTimeSec: a.MTime.Seconds,
		MTime:    mt,
	}
}

func formatOctal(v uint32) string {
	if v == 0 {
		return "000"
	}
	var digits [12]byte
	i := len(digits)
	for v > 0 {
		i--
		digits[i] = byte('0' + (v & 7))
		v >>= 3
	}
	return string(digits[i:])
}

func statToFAttr(fi os.FileInfo, rel string, readOnly bool) fattr3 {
	ft := NF3Reg
	mode := uint32(0o644)
	nlink := uint32(1)
	if fi.IsDir() {
		ft = NF3Dir
		mode = 0o755
		nlink = 2
	} else if fi.Mode()&os.ModeSymlink != 0 {
		ft = NF3Lnk
		mode = 0o777
	}
	if perm := uint32(fi.Mode().Perm()); perm != 0 {
		// On Windows Go reports 0666/0777; keep clean UNIX-like bits.
		mode = perm
	}
	if readOnly {
		mode &^= 0o222
	}
	sz := uint64(0)
	if fi.Size() > 0 {
		sz = uint64(fi.Size())
	}
	used := sz
	if used > 0 && used%4096 != 0 {
		used = ((used / 4096) + 1) * 4096
	}
	mt := timeToNFSTime(fi.ModTime())
	return fattr3{
		Type:   ft,
		Mode:   mode,
		NLink:  nlink,
		UID:    0,
		GID:    0,
		Size:   sz,
		Used:   used,
		FSID:   uint64(fhExportID),
		FileID: fileIDForPath(rel),
		ATime:  mt,
		MTime:  mt,
		CTime:  mt,
	}
}

func writeFAttr3(e *XDREncoder, a fattr3) {
	e.WriteUint32(a.Type)
	e.WriteUint32(a.Mode)
	e.WriteUint32(a.NLink)
	e.WriteUint32(a.UID)
	e.WriteUint32(a.GID)
	e.WriteUint64(a.Size)
	e.WriteUint64(a.Used)
	e.WriteUint32(a.RDev1)
	e.WriteUint32(a.RDev2)
	e.WriteUint64(a.FSID)
	e.WriteUint64(a.FileID)
	writeNFSTime(e, a.ATime)
	writeNFSTime(e, a.MTime)
	writeNFSTime(e, a.CTime)
}

func readFAttr3(d *XDRDecoder) (fattr3, error) {
	var a fattr3
	var err error
	if a.Type, err = d.ReadUint32(); err != nil {
		return a, err
	}
	if a.Mode, err = d.ReadUint32(); err != nil {
		return a, err
	}
	if a.NLink, err = d.ReadUint32(); err != nil {
		return a, err
	}
	if a.UID, err = d.ReadUint32(); err != nil {
		return a, err
	}
	if a.GID, err = d.ReadUint32(); err != nil {
		return a, err
	}
	if a.Size, err = d.ReadUint64(); err != nil {
		return a, err
	}
	if a.Used, err = d.ReadUint64(); err != nil {
		return a, err
	}
	if a.RDev1, err = d.ReadUint32(); err != nil {
		return a, err
	}
	if a.RDev2, err = d.ReadUint32(); err != nil {
		return a, err
	}
	if a.FSID, err = d.ReadUint64(); err != nil {
		return a, err
	}
	if a.FileID, err = d.ReadUint64(); err != nil {
		return a, err
	}
	if a.ATime, err = readNFSTime(d); err != nil {
		return a, err
	}
	if a.MTime, err = readNFSTime(d); err != nil {
		return a, err
	}
	if a.CTime, err = readNFSTime(d); err != nil {
		return a, err
	}
	return a, nil
}

func writePostOpAttr(e *XDREncoder, a *fattr3) {
	if a == nil {
		e.WriteBool(false)
		return
	}
	e.WriteBool(true)
	writeFAttr3(e, *a)
}

func readPostOpAttr(d *XDRDecoder) (*fattr3, error) {
	ok, err := d.ReadBool()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	a, err := readFAttr3(d)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

type wccAttr struct {
	Size  uint64
	MTime nfstime3
	CTime nfstime3
}

func fattrToWCC(a *fattr3) *wccAttr {
	if a == nil {
		return nil
	}
	return &wccAttr{Size: a.Size, MTime: a.MTime, CTime: a.CTime}
}

func writeWCCData(e *XDREncoder, before *wccAttr, after *fattr3) {
	if before == nil {
		e.WriteBool(false)
	} else {
		e.WriteBool(true)
		e.WriteUint64(before.Size)
		writeNFSTime(e, before.MTime)
		writeNFSTime(e, before.CTime)
	}
	writePostOpAttr(e, after)
}

func skipWCCData(d *XDRDecoder) error {
	hasBefore, err := d.ReadBool()
	if err != nil {
		return err
	}
	if hasBefore {
		if _, err := d.ReadUint64(); err != nil {
			return err
		}
		if _, err := readNFSTime(d); err != nil {
			return err
		}
		if _, err := readNFSTime(d); err != nil {
			return err
		}
	}
	_, err = readPostOpAttr(d)
	return err
}

func writePostOpFH3(e *XDREncoder, fh []byte) {
	if len(fh) == 0 {
		e.WriteBool(false)
		return
	}
	e.WriteBool(true)
	e.WriteOpaque(fh)
}

func readPostOpFH3(d *XDRDecoder) ([]byte, error) {
	ok, err := d.ReadBool()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	return d.ReadOpaque(NFS3FHSize)
}

type sattr3 struct {
	SetMode   bool
	Mode      uint32
	SetUID    bool
	UID       uint32
	SetGID    bool
	GID       uint32
	SetSize   bool
	Size      uint64
	ATimeHow  uint32
	ATime     nfstime3
	MTimeHow  uint32
	MTime     nfstime3
}

func writeSAttr3(e *XDREncoder, s sattr3) {
	e.WriteBool(s.SetMode)
	if s.SetMode {
		e.WriteUint32(s.Mode)
	}
	e.WriteBool(s.SetUID)
	if s.SetUID {
		e.WriteUint32(s.UID)
	}
	e.WriteBool(s.SetGID)
	if s.SetGID {
		e.WriteUint32(s.GID)
	}
	e.WriteBool(s.SetSize)
	if s.SetSize {
		e.WriteUint64(s.Size)
	}
	e.WriteUint32(s.ATimeHow)
	if s.ATimeHow == TimeSetToClientTime {
		writeNFSTime(e, s.ATime)
	}
	e.WriteUint32(s.MTimeHow)
	if s.MTimeHow == TimeSetToClientTime {
		writeNFSTime(e, s.MTime)
	}
}

func readSAttr3(d *XDRDecoder) (sattr3, error) {
	var s sattr3
	var err error
	if s.SetMode, err = d.ReadBool(); err != nil {
		return s, err
	}
	if s.SetMode {
		if s.Mode, err = d.ReadUint32(); err != nil {
			return s, err
		}
	}
	if s.SetUID, err = d.ReadBool(); err != nil {
		return s, err
	}
	if s.SetUID {
		if s.UID, err = d.ReadUint32(); err != nil {
			return s, err
		}
	}
	if s.SetGID, err = d.ReadBool(); err != nil {
		return s, err
	}
	if s.SetGID {
		if s.GID, err = d.ReadUint32(); err != nil {
			return s, err
		}
	}
	if s.SetSize, err = d.ReadBool(); err != nil {
		return s, err
	}
	if s.SetSize {
		if s.Size, err = d.ReadUint64(); err != nil {
			return s, err
		}
	}
	if s.ATimeHow, err = d.ReadUint32(); err != nil {
		return s, err
	}
	if s.ATimeHow == TimeSetToClientTime {
		if s.ATime, err = readNFSTime(d); err != nil {
			return s, err
		}
	}
	if s.MTimeHow, err = d.ReadUint32(); err != nil {
		return s, err
	}
	if s.MTimeHow == TimeSetToClientTime {
		if s.MTime, err = readNFSTime(d); err != nil {
			return s, err
		}
	}
	return s, nil
}

func readDirOpArgs3(d *XDRDecoder) (fh []byte, name string, err error) {
	if fh, err = d.ReadOpaque(NFS3FHSize); err != nil {
		return nil, "", err
	}
	if name, err = d.ReadString(MntNameLen * 4); err != nil {
		return nil, "", err
	}
	return fh, name, nil
}

func writeDirOpArgs3(e *XDREncoder, fh []byte, name string) {
	e.WriteOpaque(fh)
	e.WriteString(name)
}

func fhToHex(fh []byte) string {
	return strings.ToUpper(hex.EncodeToString(fh))
}
