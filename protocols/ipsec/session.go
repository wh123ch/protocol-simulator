package ipsec

import (
	"fmt"
	"net"
	"sync"
	"time"
)

type fragBuffer struct {
	total    uint16
	received map[uint16][]byte
	plainLen int
	firstNP  byte
	unenc    []V2Payload
}

type ikeV2PendingChild struct {
	isRekeyIKE bool
	rekeySPI   uint32
	inSPI      uint32
	mode       string
	ni         []byte
	ke         *KESession
	addke1     *KESession
	tsi, tsr   []V2TrafficSelector
	newSPIi    [8]byte
}

type ikeV1QMState struct {
	mid     uint32
	iv      []byte
	ni      []byte
	nr      []byte
	inSPI   uint32
	outSPI  uint32
	ke      *KESession
	gqm     []byte
	chosen  chosenV1P2
	idci    V1ID
	idcr    V1ID
	msg1Raw []byte
	saRaw   []byte
}

// ikeSA holds state for one active IKEv2 or IKEv1 Security Association.
type ikeSA struct {
	mu sync.Mutex

	id          string
	profile     TunnelProfile
	isInitiator bool
	ikeVersion  string // "ikev2" | "ikev1"
	state       string // INIT | INIT_DONE | INTERMEDIATE | AUTHING | ESTABLISHED | REKEYING | DELETED | ERROR
	lastError   string
	transport   string // "udp" | "tcp"
	peerIP      net.IP
	peerPort    int
	localIP     net.IP
	localPort   int
	using4500   bool
	natDetected bool
	natHere     bool
	natThere    bool

	// TCP transport (RFC 9329) if active
	tcpConn net.Conn

	// SPIs / Cookies
	spii [8]byte
	spir [8]byte

	// Negotiated algorithms
	encr   EncrSpec
	prf    PRFSpec
	integ  IntegSpec
	keSpec KESpec
	addKE1 KESpec

	// IKEv2 state
	keysV2        *IKEv2Keys
	realMsg1      []byte
	realMsg2      []byte
	ni, nr        []byte
	keInit        *KESession
	addKE1Init    *KESession
	addKE1Shared  []byte
	intAuthI      []byte
	intAuthR      []byte
	fragSupported bool
	mobikeSupp    bool
	cookie2Sent   []byte
	ppkActive     bool
	usePPKPeer    bool
	puzzleSolved  bool
	nextMsgID     uint32
	frags         map[uint32]*fragBuffer
	pendingChild  map[uint32]*ikeV2PendingChild
	pendingFollow map[uint32]byte // link blob -> next action
	pendingLink   []byte
	pendingV2IDi  V2ID
	pendingV2IDr  V2ID
	origInitiator bool // flips on IKE SA Rekey per RFC 7296 §2.2
	localAddrs    []net.IP
	peerAddrs     []net.IP
	rekeyedTo     string
	dpdPendingMID uint32
	dpdSentAt     time.Time

	// IKEv1 state
	keysV1       *IKEv1Keys
	p1IV         []byte // Phase 1 CBC chain IV (committed only after verify!)
	p1LastBlock  []byte // saved after MM Msg 6 for Phase 2 / Informational IV derivation
	saiBody      []byte // Phase 1 SA body (excl. 4B generic header) for HASH_I/HASH_R
	gxi, gxr     []byte
	gxy          []byte
	p1Group      uint16
	dpdSupported bool
	dpdSeq       uint32
	qms          map[uint32]*ikeV1QMState
	v1InfoIVs    map[uint32][]byte

	// Common SA lifecycle & Child SAs
	children      map[uint32]*ChildSA // keyed by InSPI
	establishedAt time.Time
	expiresAt     time.Time
	lastActivity  time.Time
	ikeLifetimeS  int
}

func newIKESA(id string, prof TunnelProfile, initiator bool, transport string, peerIP net.IP, peerPort int) *ikeSA {
	now := time.Now()
	return &ikeSA{
		id:            id,
		profile:       prof,
		isInitiator:   initiator,
		origInitiator: initiator,
		ikeVersion:    prof.IKEVersion,
		state:         "INIT",
		transport:     transport,
		peerIP:        peerIP,
		peerPort:      peerPort,
		using4500:     transport == "tcp" || prof.ForceEncap,
		frags:         make(map[uint32]*fragBuffer),
		pendingChild:  make(map[uint32]*ikeV2PendingChild),
		pendingFollow: make(map[uint32]byte),
		qms:           make(map[uint32]*ikeV1QMState),
		v1InfoIVs:     make(map[uint32][]byte),
		children:      make(map[uint32]*ChildSA),
		lastActivity:  now,
		ikeLifetimeS:  prof.IKELifetimeSec,
	}
}

func (sa *ikeSA) v2HeaderFlags(isResp bool) byte {
	var f byte
	if sa.origInitiator {
		f |= V2FlagInitiator
	}
	if isResp {
		f |= V2FlagResponse
	}
	return f
}

func (sa *ikeSA) myV2SK() (encKey, intKey []byte) {
	if sa.origInitiator {
		return sa.keysV2.SKei, sa.keysV2.SKai
	}
	return sa.keysV2.SKer, sa.keysV2.SKar
}

func (sa *ikeSA) peerV2SK() (encKey, intKey []byte) {
	if sa.origInitiator {
		return sa.keysV2.SKer, sa.keysV2.SKar
	}
	return sa.keysV2.SKei, sa.keysV2.SKai
}

func (sa *ikeSA) viewLocked() IKESAView {
	children := make([]ChildSAView, 0, len(sa.children))
	for _, c := range sa.children {
		children = append(children, c.View())
	}
	est := ""
	if !sa.establishedAt.IsZero() {
		est = sa.establishedAt.Format("15:04:05")
	}
	exp := ""
	if !sa.expiresAt.IsZero() {
		exp = sa.expiresAt.Format("15:04:05")
	}
	peer := ""
	if sa.peerIP != nil {
		peer = fmt.Sprintf("%s:%d", sa.peerIP, sa.peerPort)
	}
	return IKESAView{
		ID:            sa.id,
		ProfileID:     sa.profile.ID,
		ProfileName:   sa.profile.Name,
		IKEVersion:    sa.ikeVersion,
		State:         sa.state,
		PeerAddr:      peer,
		Transport:     sa.transport,
		SPIi:          fmt.Sprintf("%X", sa.spii),
		SPIr:          fmt.Sprintf("%X", sa.spir),
		LocalID:       sa.profile.LocalID,
		RemoteID:      sa.profile.RemoteID,
		Encr:          sa.encr.Name,
		PRF:           sa.prf.Name,
		Integ:         sa.integ.Name,
		KEGroup:       sa.keSpec.Name,
		AddKE1:        sa.addKE1.Name,
		NATDetected:   sa.natDetected,
		Using4500:     sa.using4500,
		FragEnabled:   sa.fragSupported,
		MobikeEnabled: sa.mobikeSupp,
		PPKActive:     sa.ppkActive,
		LastError:     sa.lastError,
		EstablishedAt: est,
		ExpiresAt:     exp,
		Children:      children,
	}
}
