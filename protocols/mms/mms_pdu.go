package mms

import (
	"errors"
	"fmt"

	"protosim/core"
)

// Default MMS capability bitstrings (aligned with IEC 61850-8-1 / libiec61850).
var (
	// ParameterSupportOptions: str1(0), str2(1), vnam(2), valt(3), vlis(7) -> 1111 0001 0000 0000 (unused=5)
	defaultParamCBB = EncodeBitStringBytes(5, []byte{0xF1, 0x00})
	// ServiceSupportOptions (85 bits = 11 bytes, unused=3):
	// status(0), getNameList(1), identify(2), read(4), write(5), getVarAccessAttrs(6),
	// defineNamedVarList(11), getNamedVarListAttrs(12), deleteNamedVarList(13),
	// obtainFile(46), fileOpen(72), fileRead(73), fileClose(74), fileRename(75),
	// fileDelete(76), fileDirectory(77), informationReport(79)
	defaultServicesSupported = func() []byte {
		bits := make([]byte, 11)
		set := func(pos int) {
			bits[pos/8] |= 1 << uint(7-(pos%8))
		}
		for _, p := range []int{0, 1, 2, 4, 5, 6, 11, 12, 13, 46, 72, 73, 74, 75, 76, 77, 79} {
			set(p)
		}
		return EncodeBitStringBytes(3, bits)
	}()
)

// --- Initiate / Conclude ---

type InitiateParams struct {
	LocalDetail          int64
	MaxOutstandingCall   int64
	MaxOutstandingCalled int64
	DataNestingLevel     int64
	Version              int64
}

func DefaultInitiateParams(maxPDU int) InitiateParams {
	if maxPDU <= 0 {
		maxPDU = 65000
	}
	return InitiateParams{
		LocalDetail:          int64(maxPDU),
		MaxOutstandingCall:   10,
		MaxOutstandingCalled: 10,
		DataNestingLevel:     5,
		Version:              1,
	}
}

func EncodeInitiatePDU(isResponse bool, p InitiateParams) []byte {
	detail := EncodeConcat(
		EncodeContext(0, false, EncodeInt(p.Version)),
		EncodeContext(1, false, defaultParamCBB),
		EncodeContext(2, false, defaultServicesSupported),
	)
	body := EncodeConcat(
		EncodeContext(0, false, EncodeInt(p.LocalDetail)),
		EncodeContext(1, false, EncodeInt(p.MaxOutstandingCall)),
		EncodeContext(2, false, EncodeInt(p.MaxOutstandingCalled)),
		EncodeContext(3, false, EncodeInt(p.DataNestingLevel)),
		EncodeContext(4, true, detail),
	)
	tag := PDUInitiateRequest
	if isResponse {
		tag = PDUInitiateResponse
	}
	return EncodeContext(tag, true, body)
}

func ParseInitiatePDU(tlv TLV) (InitiateParams, error) {
	p := DefaultInitiateParams(65000)
	fields, err := DecodeAllTLVs(tlv.Value)
	if err != nil {
		return p, err
	}
	for _, f := range fields {
		switch {
		case f.Match(ClassContext, 0):
			p.LocalDetail = DecodeInt(f.Value)
		case f.Match(ClassContext, 1):
			p.MaxOutstandingCall = DecodeInt(f.Value)
		case f.Match(ClassContext, 2):
			p.MaxOutstandingCalled = DecodeInt(f.Value)
		case f.Match(ClassContext, 3):
			p.DataNestingLevel = DecodeInt(f.Value)
		case f.Match(ClassContext, 4):
			dFields, err := DecodeAllTLVs(f.Value)
			if err == nil {
				for _, df := range dFields {
					if df.Match(ClassContext, 0) {
						p.Version = DecodeInt(df.Value)
					}
				}
			}
		}
	}
	return p, nil
}

func EncodeConcludeRequest() []byte {
	return EncodeContext(PDUConcludeRequest, false, nil)
}

func EncodeConcludeResponse() []byte {
	return EncodeContext(PDUConcludeResponse, false, nil)
}

// --- Wrapper PDUs ---

func EncodeConfirmedRequest(invokeID uint32, serviceTag uint32, constructed bool, body []byte) []byte {
	return EncodeContext(PDUConfirmedRequest, true, EncodeConcat(
		EncodeUniversal(TagInteger, false, EncodeUint(uint64(invokeID))),
		EncodeContext(serviceTag, constructed, body),
	))
}

func EncodeConfirmedResponse(invokeID uint32, serviceTag uint32, constructed bool, body []byte) []byte {
	return EncodeContext(PDUConfirmedResponse, true, EncodeConcat(
		EncodeUniversal(TagInteger, false, EncodeUint(uint64(invokeID))),
		EncodeContext(serviceTag, constructed, body),
	))
}

func EncodeConfirmedError(invokeID uint32, errClass uint32, errCode int64, desc string) []byte {
	return EncodeConfirmedErrorWithInfo(invokeID, errClass, errCode, desc, nil)
}

func EncodeConfirmedErrorWithInfo(invokeID uint32, errClass uint32, errCode int64, desc string, specificInfo []byte) []byte {
	seParts := [][]byte{
		EncodeContext(0, true, EncodeContext(errClass, false, EncodeInt(errCode))),
	}
	if desc != "" {
		seParts = append(seParts, EncodeContext(2, false, []byte(desc)))
	}
	if len(specificInfo) > 0 {
		seParts = append(seParts, EncodeContext(3, true, specificInfo))
	}
	return EncodeContext(PDUConfirmedError, true, EncodeConcat(
		EncodeContext(0, false, EncodeUint(uint64(invokeID))),
		EncodeContext(2, true, EncodeConcat(seParts...)),
	))
}

func EncodeUnconfirmedInfoReport(vas []byte, results []AccessResult) ([]byte, error) {
	var resParts [][]byte
	for _, r := range results {
		if r.OK && r.Value != nil {
			b, err := EncodeData(*r.Value)
			if err != nil {
				return nil, err
			}
			resParts = append(resParts, b)
		} else {
			resParts = append(resParts, EncodeContext(0, false, EncodeInt(r.ErrorCode)))
		}
	}
	report := EncodeConcat(vas, EncodeContext(0, true, EncodeConcat(resParts...)))
	return EncodeContext(PDUUnconfirmed, true, EncodeContext(UnconfInformationReport, true, report)), nil
}

// --- Service Helpers ---

// VariableAccessSpec abstracts MMS VariableAccessSpecification (list of names or a single variableListName).
type VariableAccessSpec struct {
	IsListName bool         `json:"isListName"`
	ListName   ObjectName   `json:"listName,omitempty"`
	Variables  []ObjectName `json:"variables,omitempty"`
}

func EncodeVarAccessSpec(spec VariableAccessSpec) []byte {
	if spec.IsListName {
		return EncodeContext(1, true, EncodeObjectName(spec.ListName))
	}
	var items [][]byte
	for _, v := range spec.Variables {
		items = append(items, EncodeSeq(EncodeContext(0, true, EncodeObjectName(v))))
	}
	return EncodeContext(0, true, EncodeConcat(items...))
}

func DecodeVarAccessSpec(tlv TLV) (VariableAccessSpec, error) {
	if tlv.Match(ClassContext, 1) {
		inner, _, err := DecodeTLV(tlv.Value)
		if err != nil {
			return VariableAccessSpec{}, err
		}
		on, err := DecodeObjectName(inner)
		if err != nil {
			return VariableAccessSpec{}, err
		}
		return VariableAccessSpec{IsListName: true, ListName: on}, nil
	}
	if tlv.Match(ClassContext, 0) {
		entries, err := DecodeAllTLVs(tlv.Value)
		if err != nil {
			return VariableAccessSpec{}, err
		}
		vars := make([]ObjectName, 0, len(entries))
		for _, entry := range entries {
			if !entry.Match(ClassUniversal, TagSequence) {
				continue
			}
			fields, err := DecodeAllTLVs(entry.Value)
			if err != nil || len(fields) == 0 {
				continue
			}
			if fields[0].Match(ClassContext, 0) {
				onTLV, _, err := DecodeTLV(fields[0].Value)
				if err != nil {
					return VariableAccessSpec{}, err
				}
				on, err := DecodeObjectName(onTLV)
				if err != nil {
					return VariableAccessSpec{}, err
				}
				vars = append(vars, on)
			}
		}
		return VariableAccessSpec{Variables: vars}, nil
	}
	return VariableAccessSpec{}, fmt.Errorf(core.Tr("未知 VariableAccessSpecification tag: 0x%X", "Unknown VariableAccessSpecification tag: 0x%X"), tlv.TagBytes)
}

// --- Request Encoders ---

func EncodeStatusReq(invokeID uint32, extended bool) []byte {
	return EncodeConfirmedRequest(invokeID, SvcStatus, false, EncodeBool(extended))
}

func EncodeGetNameListReq(invokeID uint32, objClass int64, domainID, continueAfter string) []byte {
	var scope []byte
	if domainID == "" {
		scope = EncodeContext(1, true, EncodeContext(0, false, nil)) // vmdSpecific
	} else {
		scope = EncodeContext(1, true, EncodeContext(1, false, []byte(domainID))) // domainSpecific
	}
	parts := [][]byte{
		EncodeContext(0, true, EncodeContext(0, false, EncodeInt(objClass))),
		scope,
	}
	if continueAfter != "" {
		parts = append(parts, EncodeContext(2, false, []byte(continueAfter)))
	}
	return EncodeConfirmedRequest(invokeID, SvcGetNameList, true, EncodeConcat(parts...))
}

func EncodeIdentifyReq(invokeID uint32) []byte {
	return EncodeConfirmedRequest(invokeID, SvcIdentify, false, nil)
}

func EncodeReadReq(invokeID uint32, specWithResult bool, spec VariableAccessSpec) []byte {
	var parts [][]byte
	if specWithResult {
		parts = append(parts, EncodeContext(0, false, EncodeBool(true)))
	}
	parts = append(parts, EncodeContext(1, true, EncodeVarAccessSpec(spec)))
	return EncodeConfirmedRequest(invokeID, SvcRead, true, EncodeConcat(parts...))
}

func EncodeWriteReq(invokeID uint32, spec VariableAccessSpec, values []DataValue) ([]byte, error) {
	var dataParts [][]byte
	for _, v := range values {
		b, err := EncodeData(v)
		if err != nil {
			return nil, err
		}
		dataParts = append(dataParts, b)
	}
	body := EncodeConcat(
		EncodeVarAccessSpec(spec),
		EncodeContext(0, true, EncodeConcat(dataParts...)),
	)
	return EncodeConfirmedRequest(invokeID, SvcWrite, true, body), nil
}

func EncodeGetVarAccessAttrsReq(invokeID uint32, name ObjectName) []byte {
	return EncodeConfirmedRequest(invokeID, SvcGetVariableAccessAttributes, true, EncodeContext(0, true, EncodeObjectName(name)))
}

func EncodeDefineNamedVarListReq(invokeID uint32, listName ObjectName, members []ObjectName) []byte {
	var items [][]byte
	for _, m := range members {
		items = append(items, EncodeSeq(EncodeContext(0, true, EncodeObjectName(m))))
	}
	body := EncodeConcat(
		EncodeObjectName(listName),
		EncodeContext(0, true, EncodeConcat(items...)),
	)
	return EncodeConfirmedRequest(invokeID, SvcDefineNamedVariableList, true, body)
}

func EncodeGetNamedVarListAttrsReq(invokeID uint32, listName ObjectName) []byte {
	return EncodeConfirmedRequest(invokeID, SvcGetNamedVariableListAttributes, true, EncodeObjectName(listName))
}

func EncodeDeleteNamedVarListReq(invokeID uint32, listNames []ObjectName) []byte {
	var items [][]byte
	for _, n := range listNames {
		items = append(items, EncodeObjectName(n))
	}
	body := EncodeConcat(
		EncodeContext(0, false, EncodeInt(0)), // specific
		EncodeContext(1, true, EncodeConcat(items...)),
	)
	return EncodeConfirmedRequest(invokeID, SvcDeleteNamedVariableList, true, body)
}

// --- Response Encoders ---

func EncodeStatusRsp(invokeID uint32, logical, physical int64) []byte {
	body := EncodeConcat(
		EncodeContext(0, false, EncodeInt(logical)),
		EncodeContext(1, false, EncodeInt(physical)),
	)
	return EncodeConfirmedResponse(invokeID, SvcStatus, true, body)
}

func EncodeGetNameListRsp(invokeID uint32, names []string, moreFollows bool) []byte {
	var list [][]byte
	for _, n := range names {
		list = append(list, EncodeUniversal(TagVisibleString, false, []byte(n)))
	}
	body := EncodeConcat(
		EncodeContext(0, true, EncodeConcat(list...)),
		EncodeContext(1, false, EncodeBool(moreFollows)),
	)
	return EncodeConfirmedResponse(invokeID, SvcGetNameList, true, body)
}

func EncodeIdentifyRsp(invokeID uint32, vendor, model, rev string) []byte {
	body := EncodeConcat(
		EncodeContext(0, false, []byte(vendor)),
		EncodeContext(1, false, []byte(model)),
		EncodeContext(2, false, []byte(rev)),
	)
	return EncodeConfirmedResponse(invokeID, SvcIdentify, true, body)
}

func EncodeReadRsp(invokeID uint32, spec *VariableAccessSpec, results []AccessResult) ([]byte, error) {
	var resParts [][]byte
	for _, r := range results {
		if r.OK && r.Value != nil {
			b, err := EncodeData(*r.Value)
			if err != nil {
				return nil, err
			}
			resParts = append(resParts, b)
		} else {
			resParts = append(resParts, EncodeContext(0, false, EncodeInt(r.ErrorCode)))
		}
	}
	var bodyParts [][]byte
	if spec != nil {
		bodyParts = append(bodyParts, EncodeContext(0, true, EncodeVarAccessSpec(*spec)))
	}
	bodyParts = append(bodyParts, EncodeContext(1, true, EncodeConcat(resParts...)))
	return EncodeConfirmedResponse(invokeID, SvcRead, true, EncodeConcat(bodyParts...)), nil
}

func EncodeWriteRsp(invokeID uint32, results []WriteResult) []byte {
	var parts [][]byte
	for _, r := range results {
		if r.OK {
			parts = append(parts, EncodeContext(1, false, nil))
		} else {
			parts = append(parts, EncodeContext(0, false, EncodeInt(r.ErrorCode)))
		}
	}
	return EncodeConfirmedResponse(invokeID, SvcWrite, true, EncodeConcat(parts...))
}

func EncodeGetVarAccessAttrsRsp(invokeID uint32, deletable bool, sample DataValue) []byte {
	body := EncodeConcat(
		EncodeContext(0, false, EncodeBool(deletable)),
		EncodeContext(2, true, EncodeTypeSpec(sample)),
	)
	return EncodeConfirmedResponse(invokeID, SvcGetVariableAccessAttributes, true, body)
}

func EncodeDefineNamedVarListRsp(invokeID uint32) []byte {
	return EncodeConfirmedResponse(invokeID, SvcDefineNamedVariableList, false, nil)
}

func EncodeGetNamedVarListAttrsRsp(invokeID uint32, deletable bool, members []ObjectName) []byte {
	var items [][]byte
	for _, m := range members {
		items = append(items, EncodeSeq(EncodeContext(0, true, EncodeObjectName(m))))
	}
	body := EncodeConcat(
		EncodeContext(0, false, EncodeBool(deletable)),
		EncodeContext(1, true, EncodeConcat(items...)),
	)
	return EncodeConfirmedResponse(invokeID, SvcGetNamedVariableListAttributes, true, body)
}

func EncodeDeleteNamedVarListRsp(invokeID uint32, matched, deleted uint64) []byte {
	body := EncodeConcat(
		EncodeContext(0, false, EncodeUint(matched)),
		EncodeContext(1, false, EncodeUint(deleted)),
	)
	return EncodeConfirmedResponse(invokeID, SvcDeleteNamedVariableList, true, body)
}

// --- Decoders ---

type DecodedConfirmed struct {
	InvokeID   uint32
	ServiceTag uint32
	ServiceTLV TLV
}

func DecodeConfirmedPDU(pduTLV TLV) (DecodedConfirmed, error) {
	fields, err := DecodeAllTLVs(pduTLV.Value)
	if err != nil || len(fields) < 2 {
		return DecodedConfirmed{}, errors.New(core.Tr("Confirmed PDU 缺少 invokeID 或服务体", "Confirmed PDU missing invokeID or service body"))
	}
	if !fields[0].Match(ClassUniversal, TagInteger) {
		return DecodedConfirmed{}, errors.New(core.Tr("Confirmed PDU invokeID 标签错误", "Invalid Confirmed PDU invokeID tag"))
	}
	invID := uint32(DecodeUint(fields[0].Value))
	return DecodedConfirmed{
		InvokeID:   invID,
		ServiceTag: fields[1].Number,
		ServiceTLV: fields[1],
	}, nil
}

type DecodedError struct {
	InvokeID uint32 `json:"invokeId"`
	ErrClass uint32 `json:"errClass"`
	ErrCode  int64  `json:"errCode"`
	Desc     string `json:"desc,omitempty"`
}

func DecodeConfirmedError(pduTLV TLV) (DecodedError, error) {
	fields, err := DecodeAllTLVs(pduTLV.Value)
	if err != nil {
		return DecodedError{}, err
	}
	var out DecodedError
	for _, f := range fields {
		switch {
		case f.Match(ClassContext, 0):
			out.InvokeID = uint32(DecodeUint(f.Value))
		case f.Match(ClassContext, 2):
			seFields, err := DecodeAllTLVs(f.Value)
			if err != nil {
				continue
			}
			for _, sf := range seFields {
				if sf.Match(ClassContext, 0) {
					cls, _, err := DecodeTLV(sf.Value)
					if err == nil {
						out.ErrClass = cls.Number
						out.ErrCode = DecodeInt(cls.Value)
					}
				} else if sf.Match(ClassContext, 2) {
					out.Desc = string(sf.Value)
				}
			}
		}
	}
	return out, nil
}

func DecodeAccessResults(data []byte) ([]AccessResult, error) {
	items, err := DecodeAllTLVs(data)
	if err != nil {
		return nil, err
	}
	out := make([]AccessResult, 0, len(items))
	for _, it := range items {
		if it.Match(ClassContext, 0) {
			code := DecodeInt(it.Value)
			out = append(out, AccessResult{
				OK:        false,
				ErrorCode: code,
				ErrorName: DataAccessErrorName(code),
			})
			continue
		}
		dv, err := DecodeData(it)
		if err != nil {
			return nil, err
		}
		out = append(out, AccessResult{OK: true, Value: &dv})
	}
	return out, nil
}

type DecodedInfoReport struct {
	Spec    VariableAccessSpec `json:"spec"`
	Results []AccessResult     `json:"results"`
}

func DecodeInformationReport(unconfTLV TLV) (DecodedInfoReport, error) {
	fields, err := DecodeAllTLVs(unconfTLV.Value)
	if err != nil || len(fields) == 0 {
		return DecodedInfoReport{}, errors.New(core.Tr("Unconfirmed PDU 为空", "Unconfirmed PDU is empty"))
	}
	if !fields[0].Match(ClassContext, UnconfInformationReport) {
		return DecodedInfoReport{}, fmt.Errorf(core.Tr("非 InformationReport 服务: [%d]", "Not an InformationReport service: [%d]"), fields[0].Number)
	}
	irFields, err := DecodeAllTLVs(fields[0].Value)
	if err != nil || len(irFields) < 2 {
		return DecodedInfoReport{}, errors.New(core.Tr("InformationReport 字段不足", "InformationReport missing fields"))
	}
	spec, err := DecodeVarAccessSpec(irFields[0])
	if err != nil {
		return DecodedInfoReport{}, err
	}
	results, err := DecodeAccessResults(irFields[1].Value)
	if err != nil {
		return DecodedInfoReport{}, err
	}
	return DecodedInfoReport{Spec: spec, Results: results}, nil
}

// --- File Services (mms.asn lines 2244-2316) ---

// EncodeFileNameContent encodes the inner elements of FileName ::= SEQUENCE OF GraphicString.
func EncodeFileNameContent(name string) []byte {
	return EncodeUniversal(TagGraphicString, false, []byte(name))
}

// DecodeFileNameContent decodes the inner elements of FileName ::= SEQUENCE OF GraphicString.
func DecodeFileNameContent(val []byte) (string, error) {
	items, err := DecodeAllTLVs(val)
	if err != nil {
		return "", err
	}
	if len(items) == 0 {
		return "", nil
	}
	if len(items) == 1 {
		return string(items[0].Value), nil
	}
	out := ""
	for i, it := range items {
		seg := string(it.Value)
		if i > 0 && out != "" && out[len(out)-1] != '/' && seg != "" && seg[0] != '/' {
			out += "/"
		}
		out += seg
	}
	return out, nil
}

func EncodeFileAttributes(attrs FileAttributes) []byte {
	parts := [][]byte{
		EncodeContext(0, false, EncodeUint(attrs.SizeOfFile)),
	}
	if attrs.LastModified != "" {
		parts = append(parts, EncodeContext(1, false, []byte(attrs.LastModified)))
	}
	return EncodeConcat(parts...)
}

func DecodeFileAttributes(val []byte) (FileAttributes, error) {
	fields, err := DecodeAllTLVs(val)
	if err != nil {
		return FileAttributes{}, err
	}
	var attrs FileAttributes
	for _, f := range fields {
		if f.Match(ClassContext, 0) {
			attrs.SizeOfFile = DecodeUint(f.Value)
		} else if f.Match(ClassContext, 1) {
			attrs.LastModified = string(f.Value)
		}
	}
	return attrs, nil
}

// FileOpen [72]
func EncodeFileOpenReq(invokeID uint32, fileName string, initialPos uint64) []byte {
	body := EncodeConcat(
		EncodeContext(0, true, EncodeFileNameContent(fileName)),
		EncodeContext(1, false, EncodeUint(initialPos)),
	)
	return EncodeConfirmedRequest(invokeID, SvcFileOpen, true, body)
}

func DecodeFileOpenReq(svcTLV TLV) (fileName string, initialPos uint64, err error) {
	fields, err := DecodeAllTLVs(svcTLV.Value)
	if err != nil {
		return "", 0, err
	}
	for _, f := range fields {
		if f.Match(ClassContext, 0) {
			fileName, err = DecodeFileNameContent(f.Value)
			if err != nil {
				return "", 0, err
			}
		} else if f.Match(ClassContext, 1) {
			initialPos = DecodeUint(f.Value)
		}
	}
	return fileName, initialPos, nil
}

func EncodeFileOpenRsp(invokeID uint32, frsmID int32, attrs FileAttributes) []byte {
	body := EncodeConcat(
		EncodeContext(0, false, EncodeInt(int64(frsmID))),
		EncodeContext(1, true, EncodeFileAttributes(attrs)),
	)
	return EncodeConfirmedResponse(invokeID, SvcFileOpen, true, body)
}

func DecodeFileOpenRsp(svcTLV TLV) (frsmID int32, attrs FileAttributes, err error) {
	fields, err := DecodeAllTLVs(svcTLV.Value)
	if err != nil {
		return 0, FileAttributes{}, err
	}
	for _, f := range fields {
		if f.Match(ClassContext, 0) {
			frsmID = int32(DecodeInt(f.Value))
		} else if f.Match(ClassContext, 1) {
			attrs, err = DecodeFileAttributes(f.Value)
			if err != nil {
				return 0, FileAttributes{}, err
			}
		}
	}
	return frsmID, attrs, nil
}

// FileRead [73]
func EncodeFileReadReq(invokeID uint32, frsmID int32) []byte {
	return EncodeConfirmedRequest(invokeID, SvcFileRead, false, EncodeInt(int64(frsmID)))
}

func EncodeFileReadRsp(invokeID uint32, data []byte, moreFollows bool) []byte {
	body := EncodeConcat(
		EncodeContext(0, false, data),
		EncodeContext(1, false, EncodeBool(moreFollows)),
	)
	return EncodeConfirmedResponse(invokeID, SvcFileRead, true, body)
}

func DecodeFileReadRsp(svcTLV TLV) (data []byte, moreFollows bool, err error) {
	fields, err := DecodeAllTLVs(svcTLV.Value)
	if err != nil {
		return nil, false, err
	}
	moreFollows = true // ASN.1 DEFAULT TRUE (mms.asn line 2272)
	for _, f := range fields {
		if f.Match(ClassContext, 0) {
			data = f.Value
		} else if f.Match(ClassContext, 1) {
			moreFollows = DecodeBool(f.Value)
		}
	}
	return data, moreFollows, nil
}

// FileClose [74]
func EncodeFileCloseReq(invokeID uint32, frsmID int32) []byte {
	return EncodeConfirmedRequest(invokeID, SvcFileClose, false, EncodeInt(int64(frsmID)))
}

func EncodeFileCloseRsp(invokeID uint32) []byte {
	return EncodeConfirmedResponse(invokeID, SvcFileClose, false, nil)
}

// FileRename [75]
func EncodeFileRenameReq(invokeID uint32, currentName, newName string) []byte {
	body := EncodeConcat(
		EncodeContext(0, true, EncodeFileNameContent(currentName)),
		EncodeContext(1, true, EncodeFileNameContent(newName)),
	)
	return EncodeConfirmedRequest(invokeID, SvcFileRename, true, body)
}

func DecodeFileRenameReq(svcTLV TLV) (currentName, newName string, err error) {
	fields, err := DecodeAllTLVs(svcTLV.Value)
	if err != nil {
		return "", "", err
	}
	for _, f := range fields {
		if f.Match(ClassContext, 0) {
			currentName, err = DecodeFileNameContent(f.Value)
			if err != nil {
				return "", "", err
			}
		} else if f.Match(ClassContext, 1) {
			newName, err = DecodeFileNameContent(f.Value)
			if err != nil {
				return "", "", err
			}
		}
	}
	return currentName, newName, nil
}

func EncodeFileRenameRsp(invokeID uint32) []byte {
	return EncodeConfirmedResponse(invokeID, SvcFileRename, false, nil)
}

// FileDelete [76]
func EncodeFileDeleteReq(invokeID uint32, fileName string) []byte {
	return EncodeConfirmedRequest(invokeID, SvcFileDelete, true, EncodeFileNameContent(fileName))
}

func EncodeFileDeleteRsp(invokeID uint32) []byte {
	return EncodeConfirmedResponse(invokeID, SvcFileDelete, false, nil)
}

// FileDirectory [77]
func EncodeFileDirectoryReq(invokeID uint32, fileSpec, continueAfter string) []byte {
	var parts [][]byte
	if fileSpec != "" {
		parts = append(parts, EncodeContext(0, true, EncodeFileNameContent(fileSpec)))
	}
	if continueAfter != "" {
		parts = append(parts, EncodeContext(1, true, EncodeFileNameContent(continueAfter)))
	}
	return EncodeConfirmedRequest(invokeID, SvcFileDirectory, true, EncodeConcat(parts...))
}

func DecodeFileDirectoryReq(svcTLV TLV) (fileSpec, continueAfter string, err error) {
	fields, err := DecodeAllTLVs(svcTLV.Value)
	if err != nil {
		return "", "", err
	}
	for _, f := range fields {
		if f.Match(ClassContext, 0) {
			fileSpec, err = DecodeFileNameContent(f.Value)
			if err != nil {
				return "", "", err
			}
		} else if f.Match(ClassContext, 1) {
			continueAfter, err = DecodeFileNameContent(f.Value)
			if err != nil {
				return "", "", err
			}
		}
	}
	return fileSpec, continueAfter, nil
}

func EncodeFileDirectoryRsp(invokeID uint32, entries []FileDirectoryEntry, moreFollows bool) []byte {
	items := make([][]byte, 0, len(entries))
	for _, e := range entries {
		entryBody := EncodeConcat(
			EncodeContext(0, true, EncodeFileNameContent(e.FileName)),
			EncodeContext(1, true, EncodeFileAttributes(FileAttributes{
				SizeOfFile:   e.SizeOfFile,
				LastModified: e.LastModified,
			})),
		)
		items = append(items, EncodeSeq(entryBody))
	}
	body := EncodeConcat(
		EncodeContext(0, true, EncodeConcat(items...)),
		EncodeContext(1, false, EncodeBool(moreFollows)),
	)
	return EncodeConfirmedResponse(invokeID, SvcFileDirectory, true, body)
}

func DecodeFileDirectoryRsp(svcTLV TLV) ([]FileDirectoryEntry, bool, error) {
	fields, err := DecodeAllTLVs(svcTLV.Value)
	if err != nil {
		return nil, false, err
	}
	entries := []FileDirectoryEntry{}
	moreFollows := false // ASN.1 DEFAULT FALSE (mms.asn line 2304)
	for _, f := range fields {
		if f.Match(ClassContext, 0) {
			listTLVs, err := DecodeAllTLVs(f.Value)
			if err != nil {
				return nil, false, err
			}
			// Handle optional explicit SEQUENCE wrapper around SEQUENCE OF DirectoryEntry.
			if len(listTLVs) == 1 && listTLVs[0].Match(ClassUniversal, TagSequence) {
				inner, ierr := DecodeAllTLVs(listTLVs[0].Value)
				if ierr == nil && len(inner) > 0 && inner[0].Match(ClassUniversal, TagSequence) {
					listTLVs = inner
				}
			}
			for _, it := range listTLVs {
				if !it.Match(ClassUniversal, TagSequence) {
					continue
				}
				ef, err := DecodeAllTLVs(it.Value)
				if err != nil {
					continue
				}
				var e FileDirectoryEntry
				for _, fld := range ef {
					if fld.Match(ClassContext, 0) {
						e.FileName, _ = DecodeFileNameContent(fld.Value)
					} else if fld.Match(ClassContext, 1) {
						attrs, _ := DecodeFileAttributes(fld.Value)
						e.SizeOfFile = attrs.SizeOfFile
						e.LastModified = attrs.LastModified
					}
				}
				if e.FileName != "" {
					entries = append(entries, e)
				}
			}
		} else if f.Match(ClassContext, 1) {
			moreFollows = DecodeBool(f.Value)
		}
	}
	return entries, moreFollows, nil
}

// ObtainFile [46]
func EncodeObtainFileReq(invokeID uint32, sourceFile, destFile string) []byte {
	body := EncodeConcat(
		EncodeContext(1, true, EncodeFileNameContent(sourceFile)),
		EncodeContext(2, true, EncodeFileNameContent(destFile)),
	)
	return EncodeConfirmedRequest(invokeID, SvcObtainFile, true, body)
}

func DecodeObtainFileReq(svcTLV TLV) (hasSourceServer bool, sourceFile, destFile string, err error) {
	fields, err := DecodeAllTLVs(svcTLV.Value)
	if err != nil {
		return false, "", "", err
	}
	for _, f := range fields {
		switch {
		case f.Match(ClassContext, 0):
			hasSourceServer = true
		case f.Match(ClassContext, 1):
			sourceFile, err = DecodeFileNameContent(f.Value)
			if err != nil {
				return false, "", "", err
			}
		case f.Match(ClassContext, 2):
			destFile, err = DecodeFileNameContent(f.Value)
			if err != nil {
				return false, "", "", err
			}
		}
	}
	return hasSourceServer, sourceFile, destFile, nil
}

func EncodeObtainFileRsp(invokeID uint32) []byte {
	return EncodeConfirmedResponse(invokeID, SvcObtainFile, false, nil)
}
