package ptp

import (
	"bytes"

	"protosim/core"
)

// BMCA comparison results matching linuxptp bmc.c (dscmp / dscmp2).
const (
	BMCAEqual       = 0
	BMCABetterA     = 1
	BMCABetterTopoA = 2
	BMCABetterB     = -1
	BMCABetterTopoB = -2
)

// BMCADataset holds the foreign-master attributes compared by IEEE 1588-2008 §9.3.4.
type BMCADataset struct {
	GMIdentity     ClockIdentity
	GMPriority1    uint8
	GMClockQuality ClockQuality
	GMPriority2    uint8
	StepsRemoved   uint16
	Sender         PortIdentity
	Receiver       PortIdentity
}

func cmpPortID(a, b PortIdentity) int {
	if d := bytes.Compare(a.ClockID[:], b.ClockID[:]); d != 0 {
		return d
	}
	switch {
	case a.PortNumber < b.PortNumber:
		return -1
	case a.PortNumber > b.PortNumber:
		return 1
	default:
		return 0
	}
}

// CompareBMCA compares two Announce datasets following IEEE 1588-2008 §9.3.4 / linuxptp dscmp().
// Positive return values mean A is better than B; negative mean B is better than A.
func CompareBMCA(a, b BMCADataset) (int, string) {
	idDiff := bytes.Compare(a.GMIdentity[:], b.GMIdentity[:])
	if idDiff == 0 {
		return compareBMCATopology(a, b)
	}
	if a.GMPriority1 != b.GMPriority1 {
		if a.GMPriority1 < b.GMPriority1 {
			return BMCABetterA, "priority1"
		}
		return BMCABetterB, "priority1"
	}
	if a.GMClockQuality.ClockClass != b.GMClockQuality.ClockClass {
		if a.GMClockQuality.ClockClass < b.GMClockQuality.ClockClass {
			return BMCABetterA, "clockClass"
		}
		return BMCABetterB, "clockClass"
	}
	if a.GMClockQuality.ClockAccuracy != b.GMClockQuality.ClockAccuracy {
		if a.GMClockQuality.ClockAccuracy < b.GMClockQuality.ClockAccuracy {
			return BMCABetterA, "clockAccuracy"
		}
		return BMCABetterB, "clockAccuracy"
	}
	if a.GMClockQuality.OffsetScaledLogVariance != b.GMClockQuality.OffsetScaledLogVariance {
		if a.GMClockQuality.OffsetScaledLogVariance < b.GMClockQuality.OffsetScaledLogVariance {
			return BMCABetterA, "offsetScaledLogVariance"
		}
		return BMCABetterB, "offsetScaledLogVariance"
	}
	if a.GMPriority2 != b.GMPriority2 {
		if a.GMPriority2 < b.GMPriority2 {
			return BMCABetterA, "priority2"
		}
		return BMCABetterB, "priority2"
	}
	if idDiff < 0 {
		return BMCABetterA, "gmIdentity"
	}
	return BMCABetterB, "gmIdentity"
}

// compareBMCATopology implements linuxptp bmc.c dscmp2() for identical grandmasterIdentity.
func compareBMCATopology(a, b BMCADataset) (int, string) {
	A := uint32(a.StepsRemoved)
	B := uint32(b.StepsRemoved)
	if A+1 < B {
		return BMCABetterA, "stepsRemoved"
	}
	if B+1 < A {
		return BMCABetterB, "stepsRemoved"
	}
	if A < B {
		d := cmpPortID(b.Receiver, b.Sender)
		if d < 0 {
			return BMCABetterA, "stepsRemoved+portId"
		}
		if d > 0 {
			return BMCABetterTopoA, "stepsRemoved+topo"
		}
		return BMCAEqual, "error-1"
	}
	if A > B {
		d := cmpPortID(a.Receiver, a.Sender)
		if d < 0 {
			return BMCABetterB, "stepsRemoved+portId"
		}
		if d > 0 {
			return BMCABetterTopoB, "stepsRemoved+topo"
		}
		return BMCAEqual, "error-1"
	}
	if d := cmpPortID(a.Sender, b.Sender); d != 0 {
		if d < 0 {
			return BMCABetterTopoA, "senderPortIdentity"
		}
		return BMCABetterTopoB, "senderPortIdentity"
	}
	if a.Receiver.PortNumber != b.Receiver.PortNumber {
		if a.Receiver.PortNumber < b.Receiver.PortNumber {
			return BMCABetterTopoA, "receiverPortNumber"
		}
		return BMCABetterTopoB, "receiverPortNumber"
	}
	return BMCAEqual, "error-2"
}

// DatasetFromAnnounce constructs a BMCADataset from an Announce message and receiving PortIdentity.
func DatasetFromAnnounce(msg Message, receiver PortIdentity) BMCADataset {
	return BMCADataset{
		GMIdentity:     msg.GMIdentity,
		GMPriority1:    msg.GMPriority1,
		GMClockQuality: msg.GMClockQuality,
		GMPriority2:    msg.GMPriority2,
		StepsRemoved:   msg.StepsRemoved,
		Sender:         msg.Header.SourcePortIdentity,
		Receiver:       receiver,
	}
}

// BMCAReasonLabel localizes a BMCA comparison reason code.
func BMCAReasonLabel(reason string) string {
	switch reason {
	case "only":
		return core.Tr("唯一候选主钟", "Only candidate")
	case "priority1":
		return core.Tr("Priority1 更优", "Better Priority1")
	case "clockClass":
		return core.Tr("ClockClass 更优", "Better ClockClass")
	case "clockAccuracy":
		return core.Tr("ClockAccuracy 更优", "Better ClockAccuracy")
	case "offsetScaledLogVariance":
		return core.Tr("Variance 更优", "Better Variance")
	case "priority2":
		return core.Tr("Priority2 更优", "Better Priority2")
	case "gmIdentity":
		return core.Tr("GM Identity 更小", "Lower GM Identity")
	case "stepsRemoved", "stepsRemoved+portId", "stepsRemoved+topo":
		return core.Tr("StepsRemoved 更优", "Fewer StepsRemoved")
	case "senderPortIdentity":
		return core.Tr("Sender PortID 更小", "Lower Sender PortID")
	case "receiverPortNumber":
		return core.Tr("Receiver Port 更小", "Lower Receiver Port")
	default:
		return reason
	}
}
