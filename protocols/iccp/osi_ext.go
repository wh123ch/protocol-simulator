package iccp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"protosim/core"
	"protosim/protocols/mms"
)

// Extended OSI/ACSE/MMS constants missing from protocols/mms.
const (
	COTPCodeER byte = 0x70 // COTP Error TPDU (ISO 8073)

	SPDUNotFinish byte = 0x08 // NF
	SPDURefuse    byte = 0x0C // RF
	SPDUAbortAcc  byte = 0x1A // AA

	UnconfEventNotification uint32 = 2 // MMS Unconfirmed EventNotification [2]

	// Extended MMS ServiceError classes
	ErrClassServicePreempt uint32 = 5
	ErrClassTimeResolution uint32 = 6
	ErrClassCancel         uint32 = 10
	ErrClassOthers         uint32 = 12
)

var (
	oidMMSAbsBytes   = []byte{0x28, 0xCA, 0x22, 0x02, 0x01} // 1.0.9506.2.1
	oidMMSAppCtx     = []byte{0x28, 0xCA, 0x22, 0x02, 0x03} // 1.0.9506.2.3
	oidAuthPassBytes = []byte{0x52, 0x03, 0x01}             // 2.2.3.1
)

// ACSEExt holds fully parsed ACSE APDU fields (strictly honoring X.227 / icsnpp-iccp-main).
type ACSEExt struct {
	Tag            byte
	AppContext     string
	CalledAPTitle  string
	CalledAEQual   int64
	HasCalledAE    bool
	CallingAPTitle string
	CallingAEQual  int64
	HasCallingAE   bool
	Result         uint8
	HasResult      bool
	DiagSource     uint8 // 1=service-user, 2=service-provider
	Diagnostic     int64
	HasDiag        bool
	Reason         int64
	HasReason      bool
	HasAuth        bool
	AuthMechOID    []byte
	AuthMechStr    string
	AuthLen        int
	Password       string // Never print directly in logs or FieldDetail!
	DirectRef      string
	IndirectRef    uint8
	MMSUserData    []byte
}

func encodeACSEUserInfoExt(indirectRef uint8, mmsPayload []byte) []byte {
	// Include BOTH direct-reference (1.0.9506.2.1) and indirect-reference for strict parsers.
	ext := mms.EncodeUniversal(mms.TagExternal, true, mms.EncodeConcat(
		mms.EncodeUniversal(mms.TagOID, false, oidMMSAbsBytes),
		mms.EncodeUniversal(mms.TagInteger, false, mms.EncodeUint(uint64(indirectRef))),
		mms.EncodeContext(0, true, mmsPayload),
	))
	return mms.EncodeContext(30, true, ext) // 0xBE
}

// EncodeAARQExt encodes an ACSE AARQ with AP-Title/AE-Qualifier, optional password auth, and direct-reference OID.
func EncodeAARQExt(p mms.OSIParams, mmsCtxID uint8, mmsInitiate []byte) []byte {
	var parts [][]byte
	parts = append(parts, mms.EncodeContext(1, true, mms.EncodeUniversal(mms.TagOID, false, oidMMSAppCtx)))
	if p.CalledAPTitle != "" {
		if oidBytes, err := mms.EncodeOID(p.CalledAPTitle); err == nil {
			parts = append(parts, mms.EncodeContext(2, true, mms.EncodeUniversal(mms.TagOID, false, oidBytes)))
			parts = append(parts, mms.EncodeContext(3, true, mms.EncodeUniversal(mms.TagInteger, false, mms.EncodeInt(int64(p.CalledAEQual)))))
		}
	}
	if p.CallingAPTitle != "" {
		if oidBytes, err := mms.EncodeOID(p.CallingAPTitle); err == nil {
			parts = append(parts, mms.EncodeContext(6, true, mms.EncodeUniversal(mms.TagOID, false, oidBytes)))
			parts = append(parts, mms.EncodeContext(7, true, mms.EncodeUniversal(mms.TagInteger, false, mms.EncodeInt(int64(p.CallingAEQual)))))
		}
	}
	if p.AuthEnabled {
		parts = append(parts, mms.EncodeContext(10, false, []byte{0x04, 0x80})) // authentication(0)
		parts = append(parts, mms.EncodeContext(11, false, oidAuthPassBytes))   // 2.2.3.1
		parts = append(parts, mms.EncodeContext(12, true, mms.EncodeContext(0, false, []byte(p.AuthPassword))))
	}
	parts = append(parts, encodeACSEUserInfoExt(mmsCtxID, mmsInitiate))
	return mms.EncodeApplication(0, true, mms.EncodeConcat(parts...)) // 0x60
}

// EncodeAAREExt encodes an ACSE AARE with direct-reference OID and optional responder AP-Title/AE-Qualifier.
func EncodeAAREExt(result, diag uint8, respondingAPTitle string, respondingAEQual int, mmsCtxID uint8, mmsInitRsp []byte) []byte {
	parts := [][]byte{
		mms.EncodeContext(1, true, mms.EncodeUniversal(mms.TagOID, false, oidMMSAppCtx)),
		mms.EncodeContext(2, true, mms.EncodeUniversal(mms.TagInteger, false, []byte{result})),
		mms.EncodeContext(3, true, mms.EncodeContext(1, true, mms.EncodeUniversal(mms.TagInteger, false, []byte{diag}))),
	}
	if respondingAPTitle != "" {
		if oidBytes, err := mms.EncodeOID(respondingAPTitle); err == nil {
			parts = append(parts, mms.EncodeContext(4, true, mms.EncodeUniversal(mms.TagOID, false, oidBytes)))
			parts = append(parts, mms.EncodeContext(5, true, mms.EncodeUniversal(mms.TagInteger, false, mms.EncodeInt(int64(respondingAEQual)))))
		}
	}
	parts = append(parts, encodeACSEUserInfoExt(mmsCtxID, mmsInitRsp))
	return mms.EncodeApplication(1, true, mms.EncodeConcat(parts...)) // 0x61
}

// ParseACSEExt parses all ACSE APDU fields including AP-Title/AE-Qual, diagnostic, reason, auth, and direct-reference.
func ParseACSEExt(data []byte) (ACSEExt, error) {
	tlv, _, err := mms.DecodeTLV(data)
	if err != nil {
		return ACSEExt{}, err
	}
	if tlv.Class != mms.ClassApplication {
		return ACSEExt{}, fmt.Errorf(core.Tr("ACSE 标签类别错误: 0x%X", "Invalid ACSE tag class: 0x%X"), tlv.TagBytes)
	}
	msg := ACSEExt{Tag: tlv.TagBytes[0]}
	fields, err := mms.DecodeAllTLVs(tlv.Value)
	if err != nil {
		return msg, err
	}
	decodeExplicitOID := func(raw []byte) string {
		inner, _, e := mms.DecodeTLV(raw)
		if e == nil && inner.Match(mms.ClassUniversal, mms.TagOID) {
			if s, oe := mms.DecodeOID(inner.Value); oe == nil {
				return s
			}
		}
		return ""
	}
	decodeExplicitInt := func(raw []byte) (int64, bool) {
		inner, _, e := mms.DecodeTLV(raw)
		if e == nil && inner.Match(mms.ClassUniversal, mms.TagInteger) {
			return mms.DecodeInt(inner.Value), true
		}
		return 0, false
	}

	for _, f := range fields {
		switch {
		case f.Match(mms.ClassContext, 1) && (msg.Tag == mms.ACSEAARQ || msg.Tag == mms.ACSEAARE):
			msg.AppContext = decodeExplicitOID(f.Value)
		case msg.Tag == mms.ACSEAARQ && f.Match(mms.ClassContext, 2):
			msg.CalledAPTitle = decodeExplicitOID(f.Value)
		case msg.Tag == mms.ACSEAARQ && f.Match(mms.ClassContext, 3):
			if v, ok := decodeExplicitInt(f.Value); ok {
				msg.CalledAEQual, msg.HasCalledAE = v, true
			}
		case msg.Tag == mms.ACSEAARE && f.Match(mms.ClassContext, 2):
			if v, ok := decodeExplicitInt(f.Value); ok {
				msg.Result, msg.HasResult = uint8(v), true
			}
		case msg.Tag == mms.ACSEAARE && f.Match(mms.ClassContext, 3):
			srcTLV, _, e := mms.DecodeTLV(f.Value)
			if e == nil && srcTLV.Class == mms.ClassContext {
				msg.DiagSource = uint8(srcTLV.Number)
				if v, ok := decodeExplicitInt(srcTLV.Value); ok {
					msg.Diagnostic, msg.HasDiag = v, true
				}
			}
		case msg.Tag == mms.ACSEAARE && f.Match(mms.ClassContext, 4):
			msg.CallingAPTitle = decodeExplicitOID(f.Value)
		case msg.Tag == mms.ACSEAARE && f.Match(mms.ClassContext, 5):
			if v, ok := decodeExplicitInt(f.Value); ok {
				msg.CallingAEQual, msg.HasCallingAE = v, true
			}
		case msg.Tag == mms.ACSEAARQ && f.Match(mms.ClassContext, 6):
			msg.CallingAPTitle = decodeExplicitOID(f.Value)
		case msg.Tag == mms.ACSEAARQ && f.Match(mms.ClassContext, 7):
			if v, ok := decodeExplicitInt(f.Value); ok {
				msg.CallingAEQual, msg.HasCallingAE = v, true
			}
		case (msg.Tag == mms.ACSERLRQ || msg.Tag == mms.ACSERLRE) && f.Match(mms.ClassContext, 0):
			msg.Reason, msg.HasReason = mms.DecodeInt(f.Value), true
		case msg.Tag == mms.ACSEABRT && f.Match(mms.ClassContext, 0):
			msg.Reason, msg.HasReason = mms.DecodeInt(f.Value), true
		case msg.Tag == mms.ACSEAARQ && f.Match(mms.ClassContext, 11):
			msg.HasAuth = true
			msg.AuthMechOID = append([]byte(nil), f.Value...)
			if s, oe := mms.DecodeOID(f.Value); oe == nil {
				msg.AuthMechStr = s
			}
		case msg.Tag == mms.ACSEAARQ && f.Match(mms.ClassContext, 12):
			inner, _, e := mms.DecodeTLV(f.Value)
			if e == nil && inner.Match(mms.ClassContext, 0) {
				msg.HasAuth = true
				msg.AuthLen = len(inner.Value)
				msg.Password = string(inner.Value)
			}
		case f.Match(mms.ClassContext, 30):
			ext, _, e := mms.DecodeTLV(f.Value)
			if e != nil || !ext.Match(mms.ClassUniversal, mms.TagExternal) {
				return msg, errors.New(core.Tr("ACSE user-information EXTERNAL 格式错误", "Invalid ACSE user-information EXTERNAL format"))
			}
			extFields, e := mms.DecodeAllTLVs(ext.Value)
			if e != nil {
				return msg, e
			}
			for _, ef := range extFields {
				switch {
				case ef.Match(mms.ClassUniversal, mms.TagOID):
					if s, oe := mms.DecodeOID(ef.Value); oe == nil {
						msg.DirectRef = s
					}
				case ef.Match(mms.ClassUniversal, mms.TagInteger):
					msg.IndirectRef = uint8(mms.DecodeUint(ef.Value))
				case ef.Match(mms.ClassContext, 0):
					msg.MMSUserData = ef.Value
				}
			}
		}
	}
	return msg, nil
}

// RedactAARQPasswordBytes replaces ACSE [12] password bytes with '*' so RawHex never leaks credentials.
func RedactAARQPasswordBytes(raw []byte) []byte {
	out := append([]byte(nil), raw...)
	if len(out) < 4 {
		return out
	}
	// Walk top-level AARQ tag=0x60 looking for [12]=0xAC -> [0]=0x80 <len> <secret>.
	for i := 0; i+4 < len(out); i++ {
		if out[i] == 0xAC {
			outerLen := int(out[i+1])
			if out[i+1]&0x80 == 0 && i+2+outerLen <= len(out) && outerLen >= 2 && out[i+2] == 0x80 {
				pwLen := int(out[i+3])
				if out[i+3]&0x80 == 0 && i+4+pwLen <= len(out) {
					for j := 0; j < pwLen; j++ {
						out[i+4+j] = '*'
					}
					return out
				}
			}
		}
	}
	return out
}

// --- Extended COTP / Session / Presentation parsers ---

func ParseCOTPExt(cotp []byte) (mms.COTPPacket, error) {
	if len(cotp) >= 5 && cotp[1] == COTPCodeER {
		li := int(cotp[0])
		if 1+li <= len(cotp) && li >= 4 {
			return mms.COTPPacket{
				Code:   COTPCodeER,
				DstRef: binary.BigEndian.Uint16(cotp[2:4]),
				Reason: cotp[4],
			}, nil
		}
		return mms.COTPPacket{}, errors.New(core.Tr("COTP ER 长度非法", "Invalid COTP ER length"))
	}
	return mms.ParseCOTP(cotp)
}

func ParseSessionExt(data []byte) (mms.SessionSPDU, error) {
	if len(data) >= 2 {
		switch data[0] {
		case SPDUNotFinish, SPDURefuse, SPDUAbortAcc:
			return mms.SessionSPDU{Code: data[0]}, nil
		}
	}
	return mms.ParseSession(data)
}

// ParsePresConnectExt wraps mms.ParsePresConnect and also checks CPA [5] result-list for rejection.
func ParsePresConnectExt(data []byte) (mms.PresConnectInfo, bool, int64, error) {
	info, err := mms.ParsePresConnect(data)
	if err != nil {
		return info, false, 0, err
	}
	root, _, err := mms.DecodeTLV(data)
	if err != nil {
		return info, true, 0, nil
	}
	items, err := mms.DecodeAllTLVs(root.Value)
	if err != nil {
		return info, true, 0, nil
	}
	for _, it := range items {
		if !it.Match(mms.ClassContext, 2) {
			continue
		}
		params, _ := mms.DecodeAllTLVs(it.Value)
		for _, p := range params {
			if !p.Match(mms.ClassContext, 5) {
				continue
			}
			results, _ := mms.DecodeAllTLVs(p.Value)
			for _, r := range results {
				if !r.Match(mms.ClassUniversal, mms.TagSequence) {
					continue
				}
				rf, _ := mms.DecodeAllTLVs(r.Value)
				for _, x := range rf {
					if x.Match(mms.ClassContext, 0) {
						res := mms.DecodeInt(x.Value)
						if res != 0 {
							return info, false, res, nil
						}
					}
				}
			}
		}
	}
	return info, true, 0, nil
}

// --- Initiate Detail Parser ---

type InitiateDetail struct {
	mms.InitiateParams
	ParamCBB          string
	ServicesSupported string
}

func ParseInitiateDetail(tlv mms.TLV) (InitiateDetail, error) {
	base, err := mms.ParseInitiatePDU(tlv)
	det := InitiateDetail{InitiateParams: base}
	if err != nil {
		return det, err
	}
	fields, err := mms.DecodeAllTLVs(tlv.Value)
	if err != nil {
		return det, err
	}
	for _, f := range fields {
		if !f.Match(mms.ClassContext, 4) {
			continue
		}
		df, err := mms.DecodeAllTLVs(f.Value)
		if err != nil {
			continue
		}
		for _, x := range df {
			if x.Match(mms.ClassContext, 1) {
				if bs, _, err := mms.DecodeBitString(x.Value); err == nil {
					det.ParamCBB = bs
				}
			} else if x.Match(mms.ClassContext, 2) {
				if bs, _, err := mms.DecodeBitString(x.Value); err == nil {
					det.ServicesSupported = bs
				}
			}
		}
	}
	return det, nil
}

// --- Extended Confirmed-Error decoder ---

type DecodedErrorExt struct {
	InvokeID         uint32 `json:"invokeId"`
	ErrClass         uint32 `json:"errClass"`
	ErrCode          int64  `json:"errCode"`
	ModifierPosition int64  `json:"modifierPosition,omitempty"`
	HasModifierPos   bool   `json:"hasModifierPos,omitempty"`
	AdditionalCode   int64  `json:"additionalCode,omitempty"`
	HasAddCode       bool   `json:"hasAddCode,omitempty"`
	Desc             string `json:"desc,omitempty"`
}

func ErrorClassNameExt(cls uint32) string {
	switch cls {
	case ErrClassServicePreempt:
		return "service-preempt (5)"
	case ErrClassTimeResolution:
		return "time-resolution (6)"
	case ErrClassCancel:
		return "cancel (10)"
	case ErrClassOthers:
		return "others (12)"
	default:
		return mms.ErrorClassName(cls)
	}
}

func DecodeConfirmedErrorExt(pduTLV mms.TLV) (DecodedErrorExt, error) {
	fields, err := mms.DecodeAllTLVs(pduTLV.Value)
	if err != nil {
		return DecodedErrorExt{}, err
	}
	var out DecodedErrorExt
	for _, f := range fields {
		switch {
		case f.Match(mms.ClassContext, 0):
			out.InvokeID = uint32(mms.DecodeUint(f.Value))
		case f.Match(mms.ClassContext, 1):
			out.ModifierPosition = mms.DecodeInt(f.Value)
			out.HasModifierPos = true
		case f.Match(mms.ClassContext, 2):
			seFields, err := mms.DecodeAllTLVs(f.Value)
			if err != nil {
				continue
			}
			for _, sf := range seFields {
				switch {
				case sf.Match(mms.ClassContext, 0):
					if cls, _, err := mms.DecodeTLV(sf.Value); err == nil {
						out.ErrClass = cls.Number
						out.ErrCode = mms.DecodeInt(cls.Value)
					}
				case sf.Match(mms.ClassContext, 1):
					out.AdditionalCode = mms.DecodeInt(sf.Value)
					out.HasAddCode = true
				case sf.Match(mms.ClassContext, 2):
					out.Desc = string(sf.Value)
				}
			}
		}
	}
	return out, nil
}

// --- AA-specific GetNameList ---

func EncodeGetNameListReqAA(invokeID uint32, objClass int64, continueAfter string) []byte {
	parts := [][]byte{
		mms.EncodeContext(0, true, mms.EncodeContext(0, false, mms.EncodeInt(objClass))),
		mms.EncodeContext(1, true, mms.EncodeContext(2, false, nil)), // aaSpecific
	}
	if continueAfter != "" {
		parts = append(parts, mms.EncodeContext(2, false, []byte(continueAfter)))
	}
	return mms.EncodeConfirmedRequest(invokeID, mms.SvcGetNameList, true, mms.EncodeConcat(parts...))
}

// DecodeGetNameListScope extracts objClass, scope ("vmd"|"domain"|"aa"), domainID, continueAfter.
func DecodeGetNameListReqExt(svcTLV mms.TLV) (objClass int64, scope string, domainID string, continueAfter string, err error) {
	sub, err := mms.DecodeAllTLVs(svcTLV.Value)
	if err != nil {
		return 0, "", "", "", err
	}
	scope = "vmd"
	for _, f := range sub {
		switch {
		case f.Match(mms.ClassContext, 0):
			if c, _, e := mms.DecodeTLV(f.Value); e == nil {
				objClass = mms.DecodeInt(c.Value)
			}
		case f.Match(mms.ClassContext, 1):
			if sc, _, e := mms.DecodeTLV(f.Value); e == nil {
				switch sc.Number {
				case 0:
					scope = "vmd"
				case 1:
					scope = "domain"
					domainID = string(sc.Value)
				case 2:
					scope = "aa"
				}
			}
		case f.Match(mms.ClassContext, 2):
			continueAfter = string(f.Value)
		}
	}
	return objClass, scope, domainID, continueAfter, nil
}

// --- DefineNVL strict AlternateAccess rejection ---

// CheckDefineNVLNoAltAccess parses DefineNamedVariableList members and rejects any AlternateAccess [5].
func CheckDefineNVLNoAltAccess(svcTLV mms.TLV) (listName mms.ObjectName, members []mms.ObjectName, err error) {
	sub, err := mms.DecodeAllTLVs(svcTLV.Value)
	if err != nil || len(sub) < 2 {
		return mms.ObjectName{}, nil, errors.New(core.Tr("DefineNamedVariableList 格式非法", "Invalid DefineNamedVariableList format"))
	}
	listName, err = mms.DecodeObjectName(sub[0])
	if err != nil {
		return mms.ObjectName{}, nil, err
	}
	items, err := mms.DecodeAllTLVs(sub[1].Value)
	if err != nil {
		return mms.ObjectName{}, nil, err
	}
	for _, it := range items {
		fields, err := mms.DecodeAllTLVs(it.Value)
		if err != nil || len(fields) == 0 {
			return mms.ObjectName{}, nil, errors.New(core.Tr("DataSet 成员项为空", "Empty DataSet member item"))
		}
		for _, f := range fields {
			if f.Match(mms.ClassContext, 5) {
				return mms.ObjectName{}, nil, errors.New(core.Tr("TASE.2 禁止在 DataSet 成员中使用 AlternateAccess", "TASE.2 forbids AlternateAccess in DataSet members"))
			}
		}
		if !fields[0].Match(mms.ClassContext, 0) {
			return mms.ObjectName{}, nil, errors.New(core.Tr("DataSet 成员缺少 variableSpecification [0]", "DataSet member missing variableSpecification [0]"))
		}
		onTLV, _, err := mms.DecodeTLV(fields[0].Value)
		if err != nil {
			return mms.ObjectName{}, nil, err
		}
		on, err := mms.DecodeObjectName(onTLV)
		if err != nil {
			return mms.ObjectName{}, nil, err
		}
		members = append(members, on)
	}
	return listName, members, nil
}

// --- Block 5 Unconfirmed EventNotification (tag = 2) ---

type EventNotificationMsg struct {
	Enrollment       mms.ObjectName `json:"enrollment"`
	Condition        mms.ObjectName `json:"condition"`
	Severity         int64          `json:"severity"`
	CurrentState     int64          `json:"currentState"`
	HasCurrentState  bool           `json:"hasCurrentState"`
	TransitionTime   string         `json:"transitionTime"`
	NotificationLost bool           `json:"notificationLost"`
}

func EncodeEventNotification(ev EventNotificationMsg) []byte {
	t := time.Now().UTC()
	tod := EncodeTimeOfDay6(t)
	parts := [][]byte{
		mms.EncodeContext(0, true, mms.EncodeObjectName(ev.Enrollment)),
		mms.EncodeContext(1, true, mms.EncodeObjectName(ev.Condition)),
		mms.EncodeContext(2, false, mms.EncodeInt(ev.Severity)),
	}
	if ev.HasCurrentState {
		parts = append(parts, mms.EncodeContext(3, false, mms.EncodeInt(ev.CurrentState)))
	}
	// [4] transitionTime -> [0] timeOfDay (6-byte BinaryTime)
	parts = append(parts, mms.EncodeContext(4, true, mms.EncodeContext(0, false, tod)))
	if ev.NotificationLost {
		parts = append(parts, mms.EncodeContext(6, false, mms.EncodeBool(true)))
	}
	return mms.EncodeContext(mms.PDUUnconfirmed, true, mms.EncodeContext(UnconfEventNotification, true, mms.EncodeConcat(parts...)))
}

func DecodeEventNotification(unconfTLV mms.TLV) (EventNotificationMsg, error) {
	var ev EventNotificationMsg
	fields, err := mms.DecodeAllTLVs(unconfTLV.Value)
	if err != nil || len(fields) == 0 {
		return ev, errors.New(core.Tr("Unconfirmed PDU 为空", "Unconfirmed PDU is empty"))
	}
	if !fields[0].Match(mms.ClassContext, UnconfEventNotification) {
		return ev, fmt.Errorf(core.Tr("非 EventNotification 服务: [%d]", "Not EventNotification service: [%d]"), fields[0].Number)
	}
	ef, err := mms.DecodeAllTLVs(fields[0].Value)
	if err != nil {
		return ev, err
	}
	for _, f := range ef {
		switch {
		case f.Match(mms.ClassContext, 0):
			if onTLV, _, e := mms.DecodeTLV(f.Value); e == nil {
				if on, oe := mms.DecodeObjectName(onTLV); oe == nil {
					ev.Enrollment = on
				}
			}
		case f.Match(mms.ClassContext, 1):
			if onTLV, _, e := mms.DecodeTLV(f.Value); e == nil {
				if on, oe := mms.DecodeObjectName(onTLV); oe == nil {
					ev.Condition = on
				}
			}
		case f.Match(mms.ClassContext, 2):
			ev.Severity = mms.DecodeInt(f.Value)
		case f.Match(mms.ClassContext, 3):
			ev.CurrentState = mms.DecodeInt(f.Value)
			ev.HasCurrentState = true
		case f.Match(mms.ClassContext, 4):
			if tt, _, e := mms.DecodeTLV(f.Value); e == nil {
				switch tt.Number {
				case 0:
					ev.TransitionTime = DecodeTimeOfDay(tt.Value)
				case 1:
					ev.TransitionTime = fmt.Sprintf("seq:%d", mms.DecodeUint(tt.Value))
				default:
					ev.TransitionTime = "undefined"
				}
			}
		case f.Match(mms.ClassContext, 6):
			ev.NotificationLost = mms.DecodeBool(f.Value)
		}
	}
	return ev, nil
}

// ValidateTASE2Identifier checks TASE.2 identifier rules with the exact TASE.2_Version dot exception.
func ValidateTASE2Identifier(name string) bool {
	if name == VarTASE2Version {
		return true
	}
	if len(name) == 0 || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		isSym := c == '_' || c == '$'
		if i == 0 && isDigit {
			return false
		}
		if !isLetter && !isDigit && !isSym {
			return false
		}
	}
	return true
}

func HasOIDAuthPass(oid []byte) bool {
	return bytes.Equal(oid, oidAuthPassBytes)
}
