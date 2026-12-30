package iec104

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"protosim/core"
)

// IEC 60870-5-101/104 Type Identifiers (aligned with lib60870 iec60870_common.h).
const (
	M_SP_NA_1 uint8 = 1   // Single-point information
	M_SP_TA_1 uint8 = 2   // Single-point with CP24Time2a
	M_DP_NA_1 uint8 = 3   // Double-point information
	M_DP_TA_1 uint8 = 4   // Double-point with CP24Time2a
	M_ST_NA_1 uint8 = 5   // Step position information
	M_ST_TA_1 uint8 = 6   // Step position with CP24Time2a
	M_BO_NA_1 uint8 = 7   // Bitstring of 32 bit
	M_BO_TA_1 uint8 = 8   // Bitstring of 32 bit with CP24Time2a
	M_ME_NA_1 uint8 = 9   // Measured value, normalized
	M_ME_TA_1 uint8 = 10  // Normalized value with CP24Time2a
	M_ME_NB_1 uint8 = 11  // Measured value, scaled
	M_ME_TB_1 uint8 = 12  // Scaled value with CP24Time2a
	M_ME_NC_1 uint8 = 13  // Measured value, short floating point
	M_ME_TC_1 uint8 = 14  // Short float with CP24Time2a
	M_IT_NA_1 uint8 = 15  // Integrated totals
	M_IT_TA_1 uint8 = 16  // Integrated totals with CP24Time2a
	M_EP_TA_1 uint8 = 17  // Event of protection equipment with CP24Time2a
	M_EP_TB_1 uint8 = 18  // Packed start events of protection with CP24Time2a
	M_EP_TC_1 uint8 = 19  // Packed output circuit info with CP24Time2a
	M_PS_NA_1 uint8 = 20  // Packed single-point with status change detection
	M_ME_ND_1 uint8 = 21  // Measured value, normalized without quality
	M_SP_TB_1 uint8 = 30  // Single-point with CP56Time2a
	M_DP_TB_1 uint8 = 31  // Double-point with CP56Time2a
	M_ST_TB_1 uint8 = 32  // Step position with CP56Time2a
	M_BO_TB_1 uint8 = 33  // Bitstring of 32 bit with CP56Time2a
	M_ME_TD_1 uint8 = 34  // Normalized value with CP56Time2a
	M_ME_TE_1 uint8 = 35  // Scaled value with CP56Time2a
	M_ME_TF_1 uint8 = 36  // Short float with CP56Time2a
	M_IT_TB_1 uint8 = 37  // Integrated totals with CP56Time2a
	M_EP_TD_1 uint8 = 38  // Event of protection equipment with CP56Time2a
	M_EP_TE_1 uint8 = 39  // Packed start events of protection with CP56Time2a
	M_EP_TF_1 uint8 = 40  // Packed output circuit info with CP56Time2a
	S_IT_TC_1 uint8 = 41  // Integrated totals containing time tagged security statistics
	C_SC_NA_1 uint8 = 45  // Single command
	C_DC_NA_1 uint8 = 46  // Double command
	C_RC_NA_1 uint8 = 47  // Regulating step command
	C_SE_NA_1 uint8 = 48  // Set-point command, normalized
	C_SE_NB_1 uint8 = 49  // Set-point command, scaled
	C_SE_NC_1 uint8 = 50  // Set-point command, short float
	C_BO_NA_1 uint8 = 51  // Bitstring of 32 bit command
	C_SC_TA_1 uint8 = 58  // Single command with CP56Time2a
	C_DC_TA_1 uint8 = 59  // Double command with CP56Time2a
	C_RC_TA_1 uint8 = 60  // Regulating step command with CP56Time2a
	C_SE_TA_1 uint8 = 61  // Set-point normalized with CP56Time2a
	C_SE_TB_1 uint8 = 62  // Set-point scaled with CP56Time2a
	C_SE_TC_1 uint8 = 63  // Set-point short float with CP56Time2a
	C_BO_TA_1 uint8 = 64  // Bitstring of 32 bit command with CP56Time2a
	M_EI_NA_1 uint8 = 70  // End of initialization
	S_CH_NA_1 uint8 = 81  // Security auth challenge
	S_RP_NA_1 uint8 = 82  // Security auth reply
	S_AR_NA_1 uint8 = 83  // Security auth aggressive mode
	S_KR_NA_1 uint8 = 84  // Security session key status request
	S_KS_NA_1 uint8 = 85  // Security session key status
	S_KC_NA_1 uint8 = 86  // Security session key change
	S_ER_NA_1 uint8 = 87  // Security error
	S_US_NA_1 uint8 = 90  // Security user status change
	S_UQ_NA_1 uint8 = 91  // Security update key change request
	S_UR_NA_1 uint8 = 92  // Security update key change reply
	S_UK_NA_1 uint8 = 93  // Security update key change symmetric
	S_UA_NA_1 uint8 = 94  // Security update key change asymmetric
	S_UC_NA_1 uint8 = 95  // Security update key change confirmation
	C_IC_NA_1 uint8 = 100 // Interrogation command
	C_CI_NA_1 uint8 = 101 // Counter interrogation command
	C_RD_NA_1 uint8 = 102 // Read command
	C_CS_NA_1 uint8 = 103 // Clock synchronization command
	C_TS_NA_1 uint8 = 104 // Test command
	C_RP_NA_1 uint8 = 105 // Reset process command
	C_CD_NA_1 uint8 = 106 // Delay acquisition command
	C_TS_TA_1 uint8 = 107 // Test command with CP56Time2a
	P_ME_NA_1 uint8 = 110 // Parameter of measured values, normalized
	P_ME_NB_1 uint8 = 111 // Parameter of measured values, scaled
	P_ME_NC_1 uint8 = 112 // Parameter of measured values, short float
	P_AC_NA_1 uint8 = 113 // Parameter activation
	F_FR_NA_1 uint8 = 120 // File ready
	F_SR_NA_1 uint8 = 121 // Section ready
	F_SC_NA_1 uint8 = 122 // Call directory, select file, call file, call section
	F_LS_NA_1 uint8 = 123 // Last section, last segment
	F_AF_NA_1 uint8 = 124 // Ack file, ack section
	F_SG_NA_1 uint8 = 125 // Segment
	F_DR_TA_1 uint8 = 126 // Directory
	F_SC_NB_1 uint8 = 127 // QueryLog - Request archive file
)

// File transfer qualifiers (IEC 60870-5-101/104 7.2.6.30..37).
const (
	SCQDefault           uint8 = 0
	SCQSelectFile        uint8 = 1
	SCQRequestFile       uint8 = 2
	SCQDeactivateFile    uint8 = 3
	SCQDeleteFile        uint8 = 4
	SCQSelectSection     uint8 = 5
	SCQRequestSection    uint8 = 6
	SCQDeactivateSection uint8 = 7
	SCQDeleteSection     uint8 = 8

	LSQFileWithoutDeact    uint8 = 1
	LSQFileWithDeact       uint8 = 2
	LSQSectionWithoutDeact uint8 = 3
	LSQSectionWithDeact    uint8 = 4

	AFQAckFilePos    uint8 = 1
	AFQAckFileNeg    uint8 = 2
	AFQAckSectionPos uint8 = 3
	AFQAckSectionNeg uint8 = 4

	SOFLFD uint8 = 0x20
	SOFFOR uint8 = 0x40
	SOFFA  uint8 = 0x80
)

// Cause of Transmission (COT) codes.
const (
	COTPeriodic      uint8 = 1
	COTBackground    uint8 = 2
	COTSpontaneous   uint8 = 3
	COTInitialized   uint8 = 4
	COTRequest       uint8 = 5
	COTActivation    uint8 = 6
	COTActivationCon uint8 = 7
	COTDeactivation  uint8 = 8
	COTDeactCon      uint8 = 9
	COTActTerm       uint8 = 10
	COTReturnRemote  uint8 = 11
	COTReturnLocal   uint8 = 12
	COTFileTransfer  uint8 = 13
	COTInterrogated  uint8 = 20
	COTCounterGI     uint8 = 37
	COTUnknownTypeID uint8 = 44
	COTUnknownCOT    uint8 = 45
	COTUnknownCA     uint8 = 46
	COTUnknownIOA    uint8 = 47
)

// Quality bits (SIQ / DIQ / QDS).
const (
	QualOV byte = 0x01
	QualBL byte = 0x10
	QualSB byte = 0x20
	QualNT byte = 0x40
	QualIV byte = 0x80
)

// AppParams specifies ASDU header field sizes.
type AppParams struct {
	SizeCOT int   `json:"sizeCot"` // 1 or 2 (default 2)
	SizeCA  int   `json:"sizeCa"`  // 1 or 2 (default 2)
	SizeIOA int   `json:"sizeIoa"` // 1, 2 or 3 (default 3)
	OA      uint8 `json:"oa"`      // Originator address
}

func DefaultAppParams() AppParams {
	return AppParams{SizeCOT: 2, SizeCA: 2, SizeIOA: 3, OA: 0}
}

func (p AppParams) normalized() AppParams {
	if p.SizeCOT != 1 && p.SizeCOT != 2 {
		p.SizeCOT = 2
	}
	if p.SizeCA != 1 && p.SizeCA != 2 {
		p.SizeCA = 2
	}
	if p.SizeIOA < 1 || p.SizeIOA > 3 {
		p.SizeIOA = 3
	}
	return p
}

func (p AppParams) headerLen() int {
	p = p.normalized()
	return 2 + p.SizeCOT + p.SizeCA
}

// InfoObject holds one decoded or outgoing IEC 104 information object.
type InfoObject struct {
	IOA        uint32  `json:"ioa"`
	BoolVal    bool    `json:"boolVal,omitempty"`
	DPI        uint8   `json:"dpi,omitempty"`      // 0..3 for double point / double command
	StepVal    int8    `json:"stepVal,omitempty"`  // -64..63 for M_ST_NA_1
	IntVal     int32   `json:"intVal,omitempty"`   // SVA / BCR / bitstring
	FloatVal   float32 `json:"floatVal,omitempty"` // NVA / short float
	UintVal    uint32  `json:"uintVal,omitempty"`  // M_BO_NA_1 / TSC
	Quality    uint8   `json:"quality,omitempty"`  // QDS or upper flags
	Qualifier  uint8   `json:"qualifier,omitempty"` // QOI / QCC / QRP / COI / QU / QL / BCR flags
	SelectExec bool    `json:"selectExec,omitempty"` // S/E bit: true=Select, false=Execute
	HasTime    bool    `json:"hasTime,omitempty"`
	TimeMs     int64   `json:"timeMs,omitempty"`
	TimeText   string  `json:"timeText,omitempty"`
	NOF        uint16  `json:"nof,omitempty"`     // File Name (120..127)
	NOS        uint8   `json:"nos,omitempty"`     // Section Name (121..125)
	FileLen    uint32  `json:"fileLen,omitempty"` // LOF / LOFS (3B LE)
	SegData    []byte  `json:"-"`                 // F_SG_NA_1 payload bytes
	Checksum   uint8   `json:"checksum,omitempty"`
	ElapsedMs  uint16  `json:"elapsedMs,omitempty"` // CP16Time2a (17..19, 38..40, 106)
	CDn        uint16  `json:"cdn,omitempty"`       // M_PS_NA_1 status change detect bits
	StopTimeMs int64   `json:"stopTimeMs,omitempty"`
	RawHex     string  `json:"rawHex,omitempty"`
}

// ASDU represents a decoded or outgoing IEC 104 Application Service Data Unit.
type ASDU struct {
	TypeID     uint8        `json:"typeId"`
	TypeName   string       `json:"typeName"`
	IsSequence bool         `json:"isSequence"`
	COT        uint8        `json:"cot"`
	COTName    string       `json:"cotName"`
	Test       bool         `json:"test"`
	Negative   bool         `json:"negative"`
	OA         uint8        `json:"oa"`
	CA         uint16       `json:"ca"`
	Objects    []InfoObject `json:"objects"`
	RawPayload []byte       `json:"-"`
}

func TypeIDName(id uint8) string {
	switch id {
	case M_SP_NA_1:
		return core.Tr("M_SP_NA_1 (单点信息)", "M_SP_NA_1 (Single-point info)")
	case M_SP_TA_1:
		return core.Tr("M_SP_TA_1 (短时标单点)", "M_SP_TA_1 (Single-point CP24Time2a)")
	case M_DP_NA_1:
		return core.Tr("M_DP_NA_1 (双点信息)", "M_DP_NA_1 (Double-point info)")
	case M_DP_TA_1:
		return core.Tr("M_DP_TA_1 (短时标双点)", "M_DP_TA_1 (Double-point CP24Time2a)")
	case M_ST_NA_1:
		return core.Tr("M_ST_NA_1 (步位置信息)", "M_ST_NA_1 (Step position info)")
	case M_ST_TA_1:
		return core.Tr("M_ST_TA_1 (短时标步位置)", "M_ST_TA_1 (Step position CP24Time2a)")
	case M_BO_NA_1:
		return core.Tr("M_BO_NA_1 (32位比特串)", "M_BO_NA_1 (32-bit bitstring)")
	case M_BO_TA_1:
		return core.Tr("M_BO_TA_1 (短时标比特串)", "M_BO_TA_1 (Bitstring CP24Time2a)")
	case M_ME_NA_1:
		return core.Tr("M_ME_NA_1 (归一化测量值)", "M_ME_NA_1 (Normalized measured value)")
	case M_ME_TA_1:
		return core.Tr("M_ME_TA_1 (短时标归一化)", "M_ME_TA_1 (Normalized CP24Time2a)")
	case M_ME_NB_1:
		return core.Tr("M_ME_NB_1 (标度化测量值)", "M_ME_NB_1 (Scaled measured value)")
	case M_ME_TB_1:
		return core.Tr("M_ME_TB_1 (短时标标度化)", "M_ME_TB_1 (Scaled CP24Time2a)")
	case M_ME_NC_1:
		return core.Tr("M_ME_NC_1 (短浮点数测量值)", "M_ME_NC_1 (Short float measured value)")
	case M_ME_TC_1:
		return core.Tr("M_ME_TC_1 (短时标短浮点)", "M_ME_TC_1 (Short float CP24Time2a)")
	case M_IT_NA_1:
		return core.Tr("M_IT_NA_1 (累计量)", "M_IT_NA_1 (Integrated totals)")
	case M_IT_TA_1:
		return core.Tr("M_IT_TA_1 (短时标累计量)", "M_IT_TA_1 (Integrated totals CP24Time2a)")
	case M_EP_TA_1:
		return core.Tr("M_EP_TA_1 (短时标继电保护事件)", "M_EP_TA_1 (Protection event CP24Time2a)")
	case M_EP_TB_1:
		return core.Tr("M_EP_TB_1 (短时标保护启动成组)", "M_EP_TB_1 (Packed protection start CP24Time2a)")
	case M_EP_TC_1:
		return core.Tr("M_EP_TC_1 (短时标保护输出成组)", "M_EP_TC_1 (Packed protection output CP24Time2a)")
	case M_PS_NA_1:
		return core.Tr("M_PS_NA_1 (成组单点带变位检出)", "M_PS_NA_1 (Packed single-point with SCD)")
	case M_ME_ND_1:
		return core.Tr("M_ME_ND_1 (无品质归一化值)", "M_ME_ND_1 (Normalized without quality)")
	case M_SP_TB_1:
		return core.Tr("M_SP_TB_1 (带时标单点)", "M_SP_TB_1 (Single-point CP56Time2a)")
	case M_DP_TB_1:
		return core.Tr("M_DP_TB_1 (带时标双点)", "M_DP_TB_1 (Double-point CP56Time2a)")
	case M_ST_TB_1:
		return core.Tr("M_ST_TB_1 (带时标步位置)", "M_ST_TB_1 (Step position CP56Time2a)")
	case M_BO_TB_1:
		return core.Tr("M_BO_TB_1 (带时标比特串)", "M_BO_TB_1 (Bitstring CP56Time2a)")
	case M_ME_TD_1:
		return core.Tr("M_ME_TD_1 (带时标归一化)", "M_ME_TD_1 (Normalized CP56Time2a)")
	case M_ME_TE_1:
		return core.Tr("M_ME_TE_1 (带时标标度化)", "M_ME_TE_1 (Scaled CP56Time2a)")
	case M_ME_TF_1:
		return core.Tr("M_ME_TF_1 (带时标短浮点)", "M_ME_TF_1 (Short float CP56Time2a)")
	case M_IT_TB_1:
		return core.Tr("M_IT_TB_1 (带时标累计量)", "M_IT_TB_1 (Integrated totals CP56Time2a)")
	case M_EP_TD_1:
		return core.Tr("M_EP_TD_1 (带时标继电保护事件)", "M_EP_TD_1 (Protection event CP56Time2a)")
	case M_EP_TE_1:
		return core.Tr("M_EP_TE_1 (带时标保护启动成组)", "M_EP_TE_1 (Packed protection start CP56Time2a)")
	case M_EP_TF_1:
		return core.Tr("M_EP_TF_1 (带时标保护输出成组)", "M_EP_TF_1 (Packed protection output CP56Time2a)")
	case S_IT_TC_1:
		return core.Tr("S_IT_TC_1 (安全统计累计量)", "S_IT_TC_1 (Security stats totals)")
	case C_SC_NA_1:
		return core.Tr("C_SC_NA_1 (单点遥控)", "C_SC_NA_1 (Single command)")
	case C_DC_NA_1:
		return core.Tr("C_DC_NA_1 (双点遥控)", "C_DC_NA_1 (Double command)")
	case C_RC_NA_1:
		return core.Tr("C_RC_NA_1 (升降步命令)", "C_RC_NA_1 (Regulating step command)")
	case C_SE_NA_1:
		return core.Tr("C_SE_NA_1 (归一化设点)", "C_SE_NA_1 (Normalized set-point)")
	case C_SE_NB_1:
		return core.Tr("C_SE_NB_1 (标度化设点)", "C_SE_NB_1 (Scaled set-point)")
	case C_SE_NC_1:
		return core.Tr("C_SE_NC_1 (短浮点设点)", "C_SE_NC_1 (Short float set-point)")
	case C_BO_NA_1:
		return core.Tr("C_BO_NA_1 (32位比特串命令)", "C_BO_NA_1 (32-bit bitstring command)")
	case C_SC_TA_1:
		return core.Tr("C_SC_TA_1 (带时标单点遥控)", "C_SC_TA_1 (Single command CP56Time2a)")
	case C_DC_TA_1:
		return core.Tr("C_DC_TA_1 (带时标双点遥控)", "C_DC_TA_1 (Double command CP56Time2a)")
	case C_RC_TA_1:
		return core.Tr("C_RC_TA_1 (带时标升降步命令)", "C_RC_TA_1 (Regulating step CP56Time2a)")
	case C_SE_TA_1:
		return core.Tr("C_SE_TA_1 (带时标归一化设点)", "C_SE_TA_1 (Normalized set-point CP56Time2a)")
	case C_SE_TB_1:
		return core.Tr("C_SE_TB_1 (带时标标度化设点)", "C_SE_TB_1 (Scaled set-point CP56Time2a)")
	case C_SE_TC_1:
		return core.Tr("C_SE_TC_1 (带时标短浮点设点)", "C_SE_TC_1 (Short float set-point CP56Time2a)")
	case C_BO_TA_1:
		return core.Tr("C_BO_TA_1 (带时标比特串命令)", "C_BO_TA_1 (Bitstring command CP56Time2a)")
	case M_EI_NA_1:
		return core.Tr("M_EI_NA_1 (初始化结束)", "M_EI_NA_1 (End of initialization)")
	case S_CH_NA_1:
		return core.Tr("S_CH_NA_1 (安全质询)", "S_CH_NA_1 (Security challenge)")
	case S_RP_NA_1:
		return core.Tr("S_RP_NA_1 (安全响应)", "S_RP_NA_1 (Security reply)")
	case S_AR_NA_1:
		return core.Tr("S_AR_NA_1 (安全主动模式)", "S_AR_NA_1 (Security aggressive mode)")
	case S_KR_NA_1:
		return core.Tr("S_KR_NA_1 (会话密钥状态请求)", "S_KR_NA_1 (Session key status req)")
	case S_KS_NA_1:
		return core.Tr("S_KS_NA_1 (会话密钥状态)", "S_KS_NA_1 (Session key status)")
	case S_KC_NA_1:
		return core.Tr("S_KC_NA_1 (会话密钥变更)", "S_KC_NA_1 (Session key change)")
	case S_ER_NA_1:
		return core.Tr("S_ER_NA_1 (安全认证错误)", "S_ER_NA_1 (Security error)")
	case S_US_NA_1:
		return core.Tr("S_US_NA_1 (用户状态变更)", "S_US_NA_1 (User status change)")
	case S_UQ_NA_1:
		return core.Tr("S_UQ_NA_1 (更新密钥变更请求)", "S_UQ_NA_1 (Update key change req)")
	case S_UR_NA_1:
		return core.Tr("S_UR_NA_1 (更新密钥变更响应)", "S_UR_NA_1 (Update key change reply)")
	case S_UK_NA_1:
		return core.Tr("S_UK_NA_1 (对称更新密钥)", "S_UK_NA_1 (Symmetric update key)")
	case S_UA_NA_1:
		return core.Tr("S_UA_NA_1 (非对称更新密钥)", "S_UA_NA_1 (Asymmetric update key)")
	case S_UC_NA_1:
		return core.Tr("S_UC_NA_1 (更新密钥确认)", "S_UC_NA_1 (Update key confirm)")
	case C_IC_NA_1:
		return core.Tr("C_IC_NA_1 (总召唤)", "C_IC_NA_1 (Interrogation command)")
	case C_CI_NA_1:
		return core.Tr("C_CI_NA_1 (计数量召唤)", "C_CI_NA_1 (Counter interrogation)")
	case C_RD_NA_1:
		return core.Tr("C_RD_NA_1 (读命令)", "C_RD_NA_1 (Read command)")
	case C_CS_NA_1:
		return core.Tr("C_CS_NA_1 (时钟同步)", "C_CS_NA_1 (Clock synchronization)")
	case C_TS_NA_1:
		return core.Tr("C_TS_NA_1 (测试命令)", "C_TS_NA_1 (Test command)")
	case C_RP_NA_1:
		return core.Tr("C_RP_NA_1 (复位进程)", "C_RP_NA_1 (Reset process)")
	case C_CD_NA_1:
		return core.Tr("C_CD_NA_1 (延时获得命令)", "C_CD_NA_1 (Delay acquisition)")
	case C_TS_TA_1:
		return core.Tr("C_TS_TA_1 (带时标测试)", "C_TS_TA_1 (Test command CP56Time2a)")
	case P_ME_NA_1:
		return core.Tr("P_ME_NA_1 (归一化参数)", "P_ME_NA_1 (Normalized parameter)")
	case P_ME_NB_1:
		return core.Tr("P_ME_NB_1 (标度化参数)", "P_ME_NB_1 (Scaled parameter)")
	case P_ME_NC_1:
		return core.Tr("P_ME_NC_1 (短浮点参数)", "P_ME_NC_1 (Short float parameter)")
	case P_AC_NA_1:
		return core.Tr("P_AC_NA_1 (参数激活)", "P_AC_NA_1 (Parameter activation)")
	case F_FR_NA_1:
		return core.Tr("F_FR_NA_1 (文件就绪)", "F_FR_NA_1 (File ready)")
	case F_SR_NA_1:
		return core.Tr("F_SR_NA_1 (节就绪)", "F_SR_NA_1 (Section ready)")
	case F_SC_NA_1:
		return core.Tr("F_SC_NA_1 (召唤/选择文件)", "F_SC_NA_1 (Select/call file/dir)")
	case F_LS_NA_1:
		return core.Tr("F_LS_NA_1 (最后段/节)", "F_LS_NA_1 (Last section/segment)")
	case F_AF_NA_1:
		return core.Tr("F_AF_NA_1 (认可文件/节)", "F_AF_NA_1 (Ack file/section)")
	case F_SG_NA_1:
		return core.Tr("F_SG_NA_1 (文件段)", "F_SG_NA_1 (File segment)")
	case F_DR_TA_1:
		return core.Tr("F_DR_TA_1 (文件目录)", "F_DR_TA_1 (File directory)")
	case F_SC_NB_1:
		return core.Tr("F_SC_NB_1 (查询日志)", "F_SC_NB_1 (Query log)")
	default:
		return fmt.Sprintf("TYPE_%d", id)
	}
}

func COTName(cot uint8) string {
	switch cot {
	case COTPeriodic:
		return core.Tr("周期/循环 (1)", "Periodic/cyclic (1)")
	case COTBackground:
		return core.Tr("背景扫描 (2)", "Background scan (2)")
	case COTSpontaneous:
		return core.Tr("突发/自发 (3)", "Spontaneous (3)")
	case COTInitialized:
		return core.Tr("初始化 (4)", "Initialized (4)")
	case COTRequest:
		return core.Tr("请求/被请求 (5)", "Request (5)")
	case COTActivation:
		return core.Tr("激活 (6)", "Activation (6)")
	case COTActivationCon:
		return core.Tr("激活确认 (7)", "Activation confirm (7)")
	case COTDeactivation:
		return core.Tr("停止激活 (8)", "Deactivation (8)")
	case COTDeactCon:
		return core.Tr("停止激活确认 (9)", "Deactivation confirm (9)")
	case COTActTerm:
		return core.Tr("激活终止 (10)", "Activation termination (10)")
	case COTReturnRemote:
		return core.Tr("远方命令反馈 (11)", "Return info remote cmd (11)")
	case COTReturnLocal:
		return core.Tr("当地命令反馈 (12)", "Return info local cmd (12)")
	case COTFileTransfer:
		return core.Tr("文件传输 (13)", "File transfer (13)")
	case COTInterrogated:
		return core.Tr("响应站召唤 (20)", "Station interrogation (20)")
	case COTCounterGI:
		return core.Tr("响应计数量总召 (37)", "Counter interrogation (37)")
	case COTUnknownTypeID:
		return core.Tr("未知类型标识 (44)", "Unknown type ID (44)")
	case COTUnknownCOT:
		return core.Tr("未知传送原因 (45)", "Unknown COT (45)")
	case COTUnknownCA:
		return core.Tr("未知公共地址 (46)", "Unknown common addr (46)")
	case COTUnknownIOA:
		return core.Tr("未知信息体地址 (47)", "Unknown IOA (47)")
	default:
		if cot >= 21 && cot <= 36 {
			return fmt.Sprintf(core.Tr("响应第%d组召唤 (%d)", "Group %d interrogation (%d)"), cot-20, cot)
		}
		if cot >= 38 && cot <= 41 {
			return fmt.Sprintf(core.Tr("响应第%d组计数 (%d)", "Group %d counter (%d)"), cot-37, cot)
		}
		return fmt.Sprintf("COT(%d)", cot)
	}
}

// ElementDataSize returns the fixed byte size per object excluding IOA, or -1 if variable/unknown.
// Exact sizes verified against lib60870 cs101_asdu.c getElementDataSize().
func ElementDataSize(typeID uint8) int {
	switch typeID {
	case M_SP_NA_1, M_DP_NA_1, C_SC_NA_1, C_DC_NA_1, C_RC_NA_1, M_EI_NA_1, C_IC_NA_1, C_CI_NA_1, C_RP_NA_1, P_AC_NA_1:
		return 1
	case M_ST_NA_1, M_ME_ND_1, C_TS_NA_1, C_CD_NA_1:
		return 2
	case M_ME_NA_1, M_ME_NB_1, C_SE_NA_1, C_SE_NB_1, P_ME_NA_1, P_ME_NB_1:
		return 3
	case M_SP_TA_1, M_DP_TA_1, C_BO_NA_1, F_SC_NA_1, F_AF_NA_1:
		return 4
	case M_ST_TA_1, M_BO_NA_1, M_ME_NC_1, M_IT_NA_1, M_PS_NA_1, C_SE_NC_1, P_ME_NC_1, F_LS_NA_1:
		return 5
	case M_ME_TA_1, M_ME_TB_1, M_EP_TA_1, F_FR_NA_1:
		return 6
	case M_EP_TB_1, M_EP_TC_1, C_CS_NA_1, F_SR_NA_1:
		return 7
	case M_BO_TA_1, M_ME_TC_1, M_IT_TA_1, M_SP_TB_1, M_DP_TB_1, C_SC_TA_1, C_DC_TA_1, C_RC_TA_1:
		return 8
	case M_ST_TB_1, C_TS_TA_1:
		return 9
	case M_ME_TD_1, M_ME_TE_1, M_EP_TD_1, C_SE_TA_1, C_SE_TB_1:
		return 10
	case M_EP_TE_1, M_EP_TF_1, C_BO_TA_1:
		return 11
	case M_BO_TB_1, M_ME_TF_1, M_IT_TB_1, C_SE_TC_1:
		return 12
	case F_DR_TA_1:
		return 13
	case S_IT_TC_1:
		return 14
	case F_SC_NB_1:
		return 16
	case C_RD_NA_1:
		return 0
	default:
		return -1
	}
}

// EncodeCP24Time2a encodes the 3-byte short binary time (ms LE + minute/IV).
func EncodeCP24Time2a(t time.Time) [3]byte {
	var b [3]byte
	if t.IsZero() {
		t = time.Now()
	}
	ms := t.Second()*1000 + t.Nanosecond()/1_000_000
	binary.LittleEndian.PutUint16(b[0:2], uint16(ms))
	b[2] = byte(t.Minute() & 0x3F)
	return b
}

func DecodeCP24Time2a(b []byte) (min, sec, ms int, invalid bool) {
	if len(b) < 3 {
		return 0, 0, 0, true
	}
	msTotal := int(binary.LittleEndian.Uint16(b[0:2]))
	return int(b[2] & 0x3F), msTotal / 1000, msTotal % 1000, (b[2] & 0x80) != 0
}

// --- CP56Time2a (7 bytes) ---

func EncodeCP56Time2a(t time.Time) [7]byte {
	var b [7]byte
	if t.IsZero() {
		t = time.Now()
	}
	ms := t.Second()*1000 + t.Nanosecond()/1_000_000
	binary.LittleEndian.PutUint16(b[0:2], uint16(ms))
	b[2] = byte(t.Minute() & 0x3F)
	b[3] = byte(t.Hour() & 0x1F)
	if _, off := t.Zone(); off == 0 {
		// keep SU=0 unless DST; Go stdlib doesn't expose isDST directly
	}
	dow := int(t.Weekday())
	if dow == 0 {
		dow = 7 // Sunday = 7 in IEC 60870
	}
	b[4] = byte((t.Day() & 0x1F) | ((dow & 0x07) << 5))
	b[5] = byte(int(t.Month()) & 0x0F)
	yr := t.Year() - 2000
	if yr < 0 {
		yr = 0
	}
	if yr > 99 {
		yr = yr % 100
	}
	b[6] = byte(yr & 0x7F)
	return b
}

func DecodeCP56Time2a(b []byte) (t time.Time, invalid bool, summer bool) {
	if len(b) < 7 {
		return time.Time{}, true, false
	}
	msTotal := int(binary.LittleEndian.Uint16(b[0:2]))
	sec := msTotal / 1000
	ms := msTotal % 1000
	invalid = (b[2] & 0x80) != 0
	min := int(b[2] & 0x3F)
	summer = (b[3] & 0x80) != 0
	hour := int(b[3] & 0x1F)
	day := int(b[4] & 0x1F)
	month := int(b[5] & 0x0F)
	year := 2000 + int(b[6]&0x7F)
	if month < 1 || month > 12 {
		month = 1
	}
	if day < 1 || day > 31 {
		day = 1
	}
	if hour > 23 {
		hour = 0
	}
	if min > 59 {
		min = 0
	}
	if sec > 59 {
		sec = 0
	}
	t = time.Date(year, time.Month(month), day, hour, min, sec, ms*1_000_000, time.Local)
	return t, invalid, summer
}

func normalizedToInt16(v float32) int16 {
	if v >= 32767.0/32768.0 {
		return 32767
	}
	if v <= -1.0 {
		return -32768
	}
	s := float64(v) * 32768.0
	if s < 0 {
		return int16(s - 0.5)
	}
	return int16(s + 0.5)
}

func int16ToNormalized(s int16) float32 {
	return float32(s) / 32768.0
}

func appendIOA(buf []byte, ioa uint32, size int) []byte {
	buf = append(buf, byte(ioa&0xFF))
	if size > 1 {
		buf = append(buf, byte((ioa>>8)&0xFF))
	}
	if size > 2 {
		buf = append(buf, byte((ioa>>16)&0xFF))
	}
	return buf
}

func readIOA(buf []byte, off, size int) uint32 {
	v := uint32(buf[off])
	if size > 1 {
		v |= uint32(buf[off+1]) << 8
	}
	if size > 2 {
		v |= uint32(buf[off+2]) << 16
	}
	return v
}

func encodeObjectData(buf []byte, typeID uint8, o InfoObject) ([]byte, error) {
	ts := func() []byte {
		var t time.Time
		if o.TimeMs > 0 {
			t = time.UnixMilli(o.TimeMs)
		} else {
			t = time.Now()
		}
		cp := EncodeCP56Time2a(t)
		return cp[:]
	}
	ts24 := func() []byte {
		var t time.Time
		if o.TimeMs > 0 {
			t = time.UnixMilli(o.TimeMs)
		} else {
			t = time.Now()
		}
		cp := EncodeCP24Time2a(t)
		return cp[:]
	}
	tsStop := func() []byte {
		var t time.Time
		if o.StopTimeMs > 0 {
			t = time.UnixMilli(o.StopTimeMs)
		} else {
			t = time.Now()
		}
		cp := EncodeCP56Time2a(t)
		return cp[:]
	}
	putU16 := func(v uint16) []byte {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], v)
		return b[:]
	}
	putU32 := func(v uint32) []byte {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		return b[:]
	}
	switch typeID {
	case M_SP_NA_1:
		v := o.Quality & 0xF0
		if o.BoolVal {
			v |= 0x01
		}
		return append(buf, v), nil
	case M_SP_TA_1:
		v := o.Quality & 0xF0
		if o.BoolVal {
			v |= 0x01
		}
		return append(append(buf, v), ts24()...), nil
	case M_SP_TB_1:
		v := o.Quality & 0xF0
		if o.BoolVal {
			v |= 0x01
		}
		return append(append(buf, v), ts()...), nil
	case M_DP_NA_1:
		v := (o.Quality & 0xF0) | (o.DPI & 0x03)
		return append(buf, v), nil
	case M_DP_TA_1:
		v := (o.Quality & 0xF0) | (o.DPI & 0x03)
		return append(append(buf, v), ts24()...), nil
	case M_DP_TB_1:
		v := (o.Quality & 0xF0) | (o.DPI & 0x03)
		return append(append(buf, v), ts()...), nil
	case M_ST_NA_1:
		v := byte(o.StepVal) & 0x7F
		if o.BoolVal {
			v |= 0x80 // transient bit
		}
		return append(buf, v, o.Quality), nil
	case M_ST_TA_1:
		v := byte(o.StepVal) & 0x7F
		if o.BoolVal {
			v |= 0x80
		}
		return append(append(buf, v, o.Quality), ts24()...), nil
	case M_ST_TB_1:
		v := byte(o.StepVal) & 0x7F
		if o.BoolVal {
			v |= 0x80
		}
		return append(append(buf, v, o.Quality), ts()...), nil
	case M_BO_NA_1:
		return append(append(buf, putU32(o.UintVal)...), o.Quality), nil
	case M_BO_TA_1:
		return append(append(append(buf, putU32(o.UintVal)...), o.Quality), ts24()...), nil
	case M_BO_TB_1:
		return append(append(append(buf, putU32(o.UintVal)...), o.Quality), ts()...), nil
	case M_ME_NA_1:
		return append(append(buf, putU16(uint16(normalizedToInt16(o.FloatVal)))...), o.Quality), nil
	case M_ME_TA_1:
		return append(append(append(buf, putU16(uint16(normalizedToInt16(o.FloatVal)))...), o.Quality), ts24()...), nil
	case M_ME_TD_1:
		return append(append(append(buf, putU16(uint16(normalizedToInt16(o.FloatVal)))...), o.Quality), ts()...), nil
	case M_ME_ND_1:
		return append(buf, putU16(uint16(normalizedToInt16(o.FloatVal)))...), nil
	case M_ME_NB_1:
		return append(append(buf, putU16(uint16(int16(o.IntVal)))...), o.Quality), nil
	case M_ME_TB_1:
		return append(append(append(buf, putU16(uint16(int16(o.IntVal)))...), o.Quality), ts24()...), nil
	case M_ME_TE_1:
		return append(append(append(buf, putU16(uint16(int16(o.IntVal)))...), o.Quality), ts()...), nil
	case M_ME_NC_1:
		return append(append(buf, putU32(math.Float32bits(o.FloatVal))...), o.Quality), nil
	case M_ME_TC_1:
		return append(append(append(buf, putU32(math.Float32bits(o.FloatVal))...), o.Quality), ts24()...), nil
	case M_ME_TF_1:
		return append(append(append(buf, putU32(math.Float32bits(o.FloatVal))...), o.Quality), ts()...), nil
	case M_IT_NA_1:
		return append(append(buf, putU32(uint32(o.IntVal))...), o.Qualifier), nil
	case M_IT_TA_1:
		return append(append(append(buf, putU32(uint32(o.IntVal))...), o.Qualifier), ts24()...), nil
	case M_IT_TB_1:
		return append(append(append(buf, putU32(uint32(o.IntVal))...), o.Qualifier), ts()...), nil
	case M_EP_TA_1:
		return append(append(append(buf, o.Qualifier), putU16(o.ElapsedMs)...), ts24()...), nil
	case M_EP_TB_1, M_EP_TC_1:
		return append(append(append(buf, o.Qualifier, o.Quality), putU16(o.ElapsedMs)...), ts24()...), nil
	case M_EP_TD_1:
		return append(append(append(buf, o.Qualifier), putU16(o.ElapsedMs)...), ts()...), nil
	case M_EP_TE_1, M_EP_TF_1:
		return append(append(append(buf, o.Qualifier, o.Quality), putU16(o.ElapsedMs)...), ts()...), nil
	case M_PS_NA_1:
		return append(append(append(buf, putU16(uint16(o.UintVal))...), putU16(o.CDn)...), o.Quality), nil
	case C_SC_NA_1:
		sco := (o.Qualifier & 0x1F) << 2
		if o.BoolVal {
			sco |= 0x01
		}
		if o.SelectExec {
			sco |= 0x80
		}
		return append(buf, sco), nil
	case C_SC_TA_1:
		sco := (o.Qualifier & 0x1F) << 2
		if o.BoolVal {
			sco |= 0x01
		}
		if o.SelectExec {
			sco |= 0x80
		}
		return append(append(buf, sco), ts()...), nil
	case C_DC_NA_1:
		dco := ((o.Qualifier & 0x1F) << 2) | (o.DPI & 0x03)
		if o.SelectExec {
			dco |= 0x80
		}
		return append(buf, dco), nil
	case C_DC_TA_1:
		dco := ((o.Qualifier & 0x1F) << 2) | (o.DPI & 0x03)
		if o.SelectExec {
			dco |= 0x80
		}
		return append(append(buf, dco), ts()...), nil
	case C_RC_NA_1:
		rco := ((o.Qualifier & 0x1F) << 2) | (o.DPI & 0x03)
		if o.SelectExec {
			rco |= 0x80
		}
		return append(buf, rco), nil
	case C_RC_TA_1:
		rco := ((o.Qualifier & 0x1F) << 2) | (o.DPI & 0x03)
		if o.SelectExec {
			rco |= 0x80
		}
		return append(append(buf, rco), ts()...), nil
	case C_SE_NA_1, P_ME_NA_1:
		qos := o.Qualifier
		if typeID == C_SE_NA_1 {
			qos &= 0x7F
			if o.SelectExec {
				qos |= 0x80
			}
		}
		return append(append(buf, putU16(uint16(normalizedToInt16(o.FloatVal)))...), qos), nil
	case C_SE_TA_1:
		qos := o.Qualifier & 0x7F
		if o.SelectExec {
			qos |= 0x80
		}
		return append(append(append(buf, putU16(uint16(normalizedToInt16(o.FloatVal)))...), qos), ts()...), nil
	case C_SE_NB_1, P_ME_NB_1:
		qos := o.Qualifier
		if typeID == C_SE_NB_1 {
			qos &= 0x7F
			if o.SelectExec {
				qos |= 0x80
			}
		}
		return append(append(buf, putU16(uint16(int16(o.IntVal)))...), qos), nil
	case C_SE_TB_1:
		qos := o.Qualifier & 0x7F
		if o.SelectExec {
			qos |= 0x80
		}
		return append(append(append(buf, putU16(uint16(int16(o.IntVal)))...), qos), ts()...), nil
	case C_SE_NC_1, P_ME_NC_1:
		qos := o.Qualifier
		if typeID == C_SE_NC_1 {
			qos &= 0x7F
			if o.SelectExec {
				qos |= 0x80
			}
		}
		return append(append(buf, putU32(math.Float32bits(o.FloatVal))...), qos), nil
	case C_SE_TC_1:
		qos := o.Qualifier & 0x7F
		if o.SelectExec {
			qos |= 0x80
		}
		return append(append(append(buf, putU32(math.Float32bits(o.FloatVal))...), qos), ts()...), nil
	case C_BO_NA_1:
		return append(buf, putU32(o.UintVal)...), nil
	case C_BO_TA_1:
		return append(append(buf, putU32(o.UintVal)...), ts()...), nil
	case M_EI_NA_1, C_IC_NA_1, C_CI_NA_1, C_RP_NA_1, P_AC_NA_1:
		return append(buf, o.Qualifier), nil
	case C_CD_NA_1:
		return append(buf, putU16(o.ElapsedMs)...), nil
	case C_RD_NA_1:
		return buf, nil
	case C_CS_NA_1:
		return append(buf, ts()...), nil
	case C_TS_NA_1:
		tsc := uint16(0x55AA)
		if o.UintVal != 0 {
			tsc = uint16(o.UintVal)
		}
		return append(buf, putU16(tsc)...), nil
	case C_TS_TA_1:
		tsc := uint16(0x55AA)
		if o.UintVal != 0 {
			tsc = uint16(o.UintVal)
		}
		return append(append(buf, putU16(tsc)...), ts()...), nil
	case F_SC_NB_1:
		buf = append(buf, putU16(o.NOF)...)
		buf = append(buf, ts()...)
		return append(buf, tsStop()...), nil
	case F_FR_NA_1:
		return append(buf,
			byte(o.NOF&0xFF), byte((o.NOF>>8)&0xFF),
			byte(o.FileLen&0xFF), byte((o.FileLen>>8)&0xFF), byte((o.FileLen>>16)&0xFF),
			o.Qualifier,
		), nil
	case F_SR_NA_1:
		return append(buf,
			byte(o.NOF&0xFF), byte((o.NOF>>8)&0xFF),
			o.NOS,
			byte(o.FileLen&0xFF), byte((o.FileLen>>8)&0xFF), byte((o.FileLen>>16)&0xFF),
			o.Qualifier,
		), nil
	case F_SC_NA_1, F_AF_NA_1:
		return append(buf,
			byte(o.NOF&0xFF), byte((o.NOF>>8)&0xFF),
			o.NOS,
			o.Qualifier,
		), nil
	case F_LS_NA_1:
		return append(buf,
			byte(o.NOF&0xFF), byte((o.NOF>>8)&0xFF),
			o.NOS,
			o.Qualifier,
			o.Checksum,
		), nil
	case F_SG_NA_1:
		if len(o.SegData) > 236 {
			return nil, fmt.Errorf(core.Tr("F_SG_NA_1 段长度超限: %d", "F_SG_NA_1 segment length exceeds limit: %d"), len(o.SegData))
		}
		buf = append(buf,
			byte(o.NOF&0xFF), byte((o.NOF>>8)&0xFF),
			o.NOS,
			byte(len(o.SegData)),
		)
		return append(buf, o.SegData...), nil
	case F_DR_TA_1:
		buf = append(buf,
			byte(o.NOF&0xFF), byte((o.NOF>>8)&0xFF),
			byte(o.FileLen&0xFF), byte((o.FileLen>>8)&0xFF), byte((o.FileLen>>16)&0xFF),
			o.Qualifier,
		)
		return append(buf, ts()...), nil
	default:
		return nil, fmt.Errorf(core.Tr("暂不支持编码 ASDU 类型 %d (%s)", "Encoding ASDU type %d (%s) not yet supported"), typeID, TypeIDName(typeID))
	}
}

func decodeObjectData(typeID uint8, data []byte, ioa uint32) (InfoObject, error) {
	o := InfoObject{IOA: ioa, RawHex: FormatHex(data)}
	applyTime := func(off int) {
		if off+7 <= len(data) {
			t, _, _ := DecodeCP56Time2a(data[off : off+7])
			o.HasTime = true
			o.TimeMs = t.UnixMilli()
			o.TimeText = t.Format("2006-01-02 15:04:05.000")
		}
	}
	applyTime24 := func(off int) {
		if off+3 <= len(data) {
			mn, sec, ms, _ := DecodeCP24Time2a(data[off : off+3])
			o.HasTime = true
			o.TimeText = fmt.Sprintf("%02d:%02d.%03d", mn, sec, ms)
		}
	}
	switch typeID {
	case M_SP_NA_1:
		o.BoolVal = (data[0] & 0x01) != 0
		o.Quality = data[0] & 0xF0
	case M_SP_TA_1:
		o.BoolVal = (data[0] & 0x01) != 0
		o.Quality = data[0] & 0xF0
		applyTime24(1)
	case M_SP_TB_1:
		o.BoolVal = (data[0] & 0x01) != 0
		o.Quality = data[0] & 0xF0
		applyTime(1)
	case M_DP_NA_1:
		o.DPI = data[0] & 0x03
		o.Quality = data[0] & 0xF0
	case M_DP_TA_1:
		o.DPI = data[0] & 0x03
		o.Quality = data[0] & 0xF0
		applyTime24(1)
	case M_DP_TB_1:
		o.DPI = data[0] & 0x03
		o.Quality = data[0] & 0xF0
		applyTime(1)
	case M_ST_NA_1:
		o.StepVal = int8(data[0]<<1) >> 1
		o.BoolVal = (data[0] & 0x80) != 0
		o.Quality = data[1]
	case M_ST_TA_1:
		o.StepVal = int8(data[0]<<1) >> 1
		o.BoolVal = (data[0] & 0x80) != 0
		o.Quality = data[1]
		applyTime24(2)
	case M_ST_TB_1:
		o.StepVal = int8(data[0]<<1) >> 1
		o.BoolVal = (data[0] & 0x80) != 0
		o.Quality = data[1]
		applyTime(2)
	case M_BO_NA_1:
		o.UintVal = binary.LittleEndian.Uint32(data[0:4])
		o.Quality = data[4]
	case M_BO_TA_1:
		o.UintVal = binary.LittleEndian.Uint32(data[0:4])
		o.Quality = data[4]
		applyTime24(5)
	case M_BO_TB_1:
		o.UintVal = binary.LittleEndian.Uint32(data[0:4])
		o.Quality = data[4]
		applyTime(5)
	case M_ME_NA_1:
		o.FloatVal = int16ToNormalized(int16(binary.LittleEndian.Uint16(data[0:2])))
		o.Quality = data[2]
	case M_ME_TA_1:
		o.FloatVal = int16ToNormalized(int16(binary.LittleEndian.Uint16(data[0:2])))
		o.Quality = data[2]
		applyTime24(3)
	case M_ME_TD_1:
		o.FloatVal = int16ToNormalized(int16(binary.LittleEndian.Uint16(data[0:2])))
		o.Quality = data[2]
		applyTime(3)
	case M_ME_ND_1:
		o.FloatVal = int16ToNormalized(int16(binary.LittleEndian.Uint16(data[0:2])))
	case M_ME_NB_1:
		o.IntVal = int32(int16(binary.LittleEndian.Uint16(data[0:2])))
		o.Quality = data[2]
	case M_ME_TB_1:
		o.IntVal = int32(int16(binary.LittleEndian.Uint16(data[0:2])))
		o.Quality = data[2]
		applyTime24(3)
	case M_ME_TE_1:
		o.IntVal = int32(int16(binary.LittleEndian.Uint16(data[0:2])))
		o.Quality = data[2]
		applyTime(3)
	case M_ME_NC_1:
		o.FloatVal = math.Float32frombits(binary.LittleEndian.Uint32(data[0:4]))
		o.Quality = data[4]
	case M_ME_TC_1:
		o.FloatVal = math.Float32frombits(binary.LittleEndian.Uint32(data[0:4]))
		o.Quality = data[4]
		applyTime24(5)
	case M_ME_TF_1:
		o.FloatVal = math.Float32frombits(binary.LittleEndian.Uint32(data[0:4]))
		o.Quality = data[4]
		applyTime(5)
	case M_IT_NA_1:
		o.IntVal = int32(binary.LittleEndian.Uint32(data[0:4]))
		o.Qualifier = data[4]
	case M_IT_TA_1:
		o.IntVal = int32(binary.LittleEndian.Uint32(data[0:4]))
		o.Qualifier = data[4]
		applyTime24(5)
	case M_IT_TB_1:
		o.IntVal = int32(binary.LittleEndian.Uint32(data[0:4]))
		o.Qualifier = data[4]
		applyTime(5)
	case M_EP_TA_1:
		o.Qualifier = data[0]
		o.ElapsedMs = binary.LittleEndian.Uint16(data[1:3])
		applyTime24(3)
	case M_EP_TB_1, M_EP_TC_1:
		o.Qualifier = data[0]
		o.Quality = data[1]
		o.ElapsedMs = binary.LittleEndian.Uint16(data[2:4])
		applyTime24(4)
	case M_EP_TD_1:
		o.Qualifier = data[0]
		o.ElapsedMs = binary.LittleEndian.Uint16(data[1:3])
		applyTime(3)
	case M_EP_TE_1, M_EP_TF_1:
		o.Qualifier = data[0]
		o.Quality = data[1]
		o.ElapsedMs = binary.LittleEndian.Uint16(data[2:4])
		applyTime(4)
	case M_PS_NA_1:
		o.UintVal = uint32(binary.LittleEndian.Uint16(data[0:2]))
		o.CDn = binary.LittleEndian.Uint16(data[2:4])
		o.Quality = data[4]
	case C_SC_NA_1:
		o.BoolVal = (data[0] & 0x01) != 0
		o.Qualifier = (data[0] >> 2) & 0x1F
		o.SelectExec = (data[0] & 0x80) != 0
	case C_SC_TA_1:
		o.BoolVal = (data[0] & 0x01) != 0
		o.Qualifier = (data[0] >> 2) & 0x1F
		o.SelectExec = (data[0] & 0x80) != 0
		applyTime(1)
	case C_DC_NA_1:
		o.DPI = data[0] & 0x03
		o.Qualifier = (data[0] >> 2) & 0x1F
		o.SelectExec = (data[0] & 0x80) != 0
	case C_DC_TA_1:
		o.DPI = data[0] & 0x03
		o.Qualifier = (data[0] >> 2) & 0x1F
		o.SelectExec = (data[0] & 0x80) != 0
		applyTime(1)
	case C_RC_NA_1:
		o.DPI = data[0] & 0x03
		o.Qualifier = (data[0] >> 2) & 0x1F
		o.SelectExec = (data[0] & 0x80) != 0
	case C_RC_TA_1:
		o.DPI = data[0] & 0x03
		o.Qualifier = (data[0] >> 2) & 0x1F
		o.SelectExec = (data[0] & 0x80) != 0
		applyTime(1)
	case C_SE_NA_1, P_ME_NA_1:
		o.FloatVal = int16ToNormalized(int16(binary.LittleEndian.Uint16(data[0:2])))
		if typeID == P_ME_NA_1 {
			o.Qualifier = data[2] // QPM keeps bit7=POP
		} else {
			o.Qualifier = data[2] & 0x7F
			o.SelectExec = (data[2] & 0x80) != 0
		}
	case C_SE_TA_1:
		o.FloatVal = int16ToNormalized(int16(binary.LittleEndian.Uint16(data[0:2])))
		o.Qualifier = data[2] & 0x7F
		o.SelectExec = (data[2] & 0x80) != 0
		applyTime(3)
	case C_SE_NB_1, P_ME_NB_1:
		o.IntVal = int32(int16(binary.LittleEndian.Uint16(data[0:2])))
		if typeID == P_ME_NB_1 {
			o.Qualifier = data[2] // QPM keeps bit7=POP
		} else {
			o.Qualifier = data[2] & 0x7F
			o.SelectExec = (data[2] & 0x80) != 0
		}
	case C_SE_TB_1:
		o.IntVal = int32(int16(binary.LittleEndian.Uint16(data[0:2])))
		o.Qualifier = data[2] & 0x7F
		o.SelectExec = (data[2] & 0x80) != 0
		applyTime(3)
	case C_SE_NC_1, P_ME_NC_1:
		o.FloatVal = math.Float32frombits(binary.LittleEndian.Uint32(data[0:4]))
		if typeID == P_ME_NC_1 {
			o.Qualifier = data[4] // QPM keeps bit7=POP
		} else {
			o.Qualifier = data[4] & 0x7F
			o.SelectExec = (data[4] & 0x80) != 0
		}
	case C_SE_TC_1:
		o.FloatVal = math.Float32frombits(binary.LittleEndian.Uint32(data[0:4]))
		o.Qualifier = data[4] & 0x7F
		o.SelectExec = (data[4] & 0x80) != 0
		applyTime(5)
	case C_BO_NA_1:
		o.UintVal = binary.LittleEndian.Uint32(data[0:4])
	case C_BO_TA_1:
		o.UintVal = binary.LittleEndian.Uint32(data[0:4])
		applyTime(4)
	case M_EI_NA_1, C_IC_NA_1, C_CI_NA_1, C_RP_NA_1, P_AC_NA_1:
		o.Qualifier = data[0]
	case C_CD_NA_1:
		o.ElapsedMs = binary.LittleEndian.Uint16(data[0:2])
	case C_RD_NA_1:
		// no payload
	case C_CS_NA_1:
		applyTime(0)
	case C_TS_NA_1:
		o.UintVal = uint32(binary.LittleEndian.Uint16(data[0:2]))
	case C_TS_TA_1:
		o.UintVal = uint32(binary.LittleEndian.Uint16(data[0:2]))
		applyTime(2)
	case F_SC_NB_1:
		o.NOF = binary.LittleEndian.Uint16(data[0:2])
		applyTime(2)
		if 16 <= len(data) {
			t2, _, _ := DecodeCP56Time2a(data[9:16])
			o.StopTimeMs = t2.UnixMilli()
		}
	case F_FR_NA_1:
		o.NOF = binary.LittleEndian.Uint16(data[0:2])
		o.FileLen = uint32(data[2]) | uint32(data[3])<<8 | uint32(data[4])<<16
		o.Qualifier = data[5]
	case F_SR_NA_1:
		o.NOF = binary.LittleEndian.Uint16(data[0:2])
		o.NOS = data[2]
		o.FileLen = uint32(data[3]) | uint32(data[4])<<8 | uint32(data[5])<<16
		o.Qualifier = data[6]
	case F_SC_NA_1, F_AF_NA_1:
		o.NOF = binary.LittleEndian.Uint16(data[0:2])
		o.NOS = data[2]
		o.Qualifier = data[3]
	case F_LS_NA_1:
		o.NOF = binary.LittleEndian.Uint16(data[0:2])
		o.NOS = data[2]
		o.Qualifier = data[3]
		o.Checksum = data[4]
	case F_DR_TA_1:
		o.NOF = binary.LittleEndian.Uint16(data[0:2])
		o.FileLen = uint32(data[2]) | uint32(data[3])<<8 | uint32(data[4])<<16
		o.Qualifier = data[5]
		applyTime(6)
	}
	return o, nil
}

// EncodeASDU encodes an ASDU into raw bytes (<= MaxASDULen).
func EncodeASDU(a ASDU, p AppParams) ([]byte, error) {
	p = p.normalized()
	if len(a.Objects) > 127 {
		return nil, fmt.Errorf(core.Tr("ASDU 对象数超过 127: %d", "ASDU object count exceeds 127: %d"), len(a.Objects))
	}
	buf := make([]byte, 0, MaxASDULen)
	buf = append(buf, a.TypeID)
	vsq := byte(len(a.Objects) & 0x7F)
	if a.IsSequence {
		vsq |= 0x80
	}
	buf = append(buf, vsq)
	cot := a.COT & 0x3F
	if a.Negative {
		cot |= 0x40
	}
	if a.Test {
		cot |= 0x80
	}
	buf = append(buf, cot)
	if p.SizeCOT == 2 {
		buf = append(buf, a.OA)
	}
	buf = append(buf, byte(a.CA&0xFF))
	if p.SizeCA == 2 {
		buf = append(buf, byte((a.CA>>8)&0xFF))
	}
	for i, obj := range a.Objects {
		if !a.IsSequence || i == 0 {
			buf = appendIOA(buf, obj.IOA, p.SizeIOA)
		}
		var err error
		buf, err = encodeObjectData(buf, a.TypeID, obj)
		if err != nil {
			return nil, err
		}
	}
	if len(buf) > MaxASDULen {
		return nil, fmt.Errorf(core.Tr("ASDU 长度超出 %d 字节: %d", "ASDU length exceeds %d bytes: %d"), MaxASDULen, len(buf))
	}
	return buf, nil
}

// PackASDUs packs a slice of objects of the same typeID into 1..N ASDUs <= MaxASDULen.
func PackASDUs(typeID, cot uint8, ca uint16, p AppParams, objs []InfoObject) ([][]byte, error) {
	p = p.normalized()
	if len(objs) == 0 {
		return nil, nil
	}
	elemSize := ElementDataSize(typeID)
	if elemSize < 0 {
		return nil, fmt.Errorf(core.Tr("未知对象大小: typeID=%d", "Unknown object size: typeID=%d"), typeID)
	}
	perObj := p.SizeIOA + elemSize
	maxPerASDU := (MaxASDULen - p.headerLen()) / perObj
	if maxPerASDU < 1 {
		return nil, errors.New(core.Tr("ASDU 空间不足", "Insufficient ASDU space"))
	}
	if maxPerASDU > 127 {
		maxPerASDU = 127
	}
	var out [][]byte
	for i := 0; i < len(objs); i += maxPerASDU {
		end := i + maxPerASDU
		if end > len(objs) {
			end = len(objs)
		}
		raw, err := EncodeASDU(ASDU{
			TypeID:  typeID,
			COT:     cot,
			OA:      p.OA,
			CA:      ca,
			Objects: objs[i:end],
		}, p)
		if err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, nil
}

// DecodeASDU decodes raw ASDU bytes into an ASDU struct.
func DecodeASDU(raw []byte, p AppParams) (ASDU, error) {
	p = p.normalized()
	hLen := p.headerLen()
	if len(raw) < hLen {
		return ASDU{}, fmt.Errorf(core.Tr("ASDU 长度不足头部 %d 字节: %d", "ASDU length less than %d-byte header: %d"), hLen, len(raw))
	}
	a := ASDU{
		TypeID:     raw[0],
		TypeName:   TypeIDName(raw[0]),
		IsSequence: (raw[1] & 0x80) != 0,
		COT:        raw[2] & 0x3F,
		Negative:   (raw[2] & 0x40) != 0,
		Test:       (raw[2] & 0x80) != 0,
		RawPayload: raw,
	}
	a.COTName = COTName(a.COT)
	count := int(raw[1] & 0x7F)
	off := 3
	if p.SizeCOT == 2 {
		a.OA = raw[off]
		off++
	}
	a.CA = uint16(raw[off])
	if p.SizeCA == 2 {
		a.CA |= uint16(raw[off+1]) << 8
	}
	off += p.SizeCA

	// Variable-length F_SG_NA_1 (File Segment) per lib60870 FileSegment_getFromBuffer.
	if a.TypeID == F_SG_NA_1 && count > 0 {
		if off+p.SizeIOA+4 > len(raw) {
			return a, errors.New(core.Tr("F_SG_NA_1 头部越界", "F_SG_NA_1 header out of bounds"))
		}
		ioa := readIOA(raw, off, p.SizeIOA)
		off += p.SizeIOA
		nof := binary.LittleEndian.Uint16(raw[off : off+2])
		nos := raw[off+2]
		los := int(raw[off+3])
		off += 4
		if off+los > len(raw) {
			return a, fmt.Errorf(core.Tr("F_SG_NA_1 段数据越界: need=%d avail=%d", "F_SG_NA_1 segment data out of bounds: need=%d avail=%d"), los, len(raw)-off)
		}
		seg := make([]byte, los)
		copy(seg, raw[off:off+los])
		a.Objects = []InfoObject{{
			IOA:       ioa,
			NOF:       nof,
			NOS:       nos,
			SegData:   seg,
			Qualifier: uint8(los),
			RawHex:    FormatHex(raw[off-4:]),
		}}
		return a, nil
	}

	elemSize := ElementDataSize(a.TypeID)
	if elemSize < 0 || count == 0 {
		return a, nil
	}
	a.Objects = make([]InfoObject, 0, count)
	var baseIOA uint32
	for i := 0; i < count; i++ {
		var ioa uint32
		if !a.IsSequence || i == 0 {
			if off+p.SizeIOA > len(raw) {
				return a, fmt.Errorf(core.Tr("ASDU IOA 越界 (type=%d idx=%d)", "ASDU IOA out of bounds (type=%d idx=%d)"), a.TypeID, i)
			}
			ioa = readIOA(raw, off, p.SizeIOA)
			off += p.SizeIOA
			baseIOA = ioa
		} else {
			ioa = baseIOA + uint32(i)
		}
		if off+elemSize > len(raw) {
			return a, fmt.Errorf(core.Tr("ASDU 对象数据越界 (type=%d idx=%d)", "ASDU object data out of bounds (type=%d idx=%d)"), a.TypeID, i)
		}
		obj, err := decodeObjectData(a.TypeID, raw[off:off+elemSize], ioa)
		if err != nil {
			return a, err
		}
		off += elemSize
		a.Objects = append(a.Objects, obj)
	}
	return a, nil
}
