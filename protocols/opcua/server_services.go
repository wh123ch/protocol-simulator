package opcua

import (
	"fmt"
	"strings"
	"time"

	"protosim/core"
)

func (s *Server) dispatchService(sc *secureChannel, reqID uint32, body []byte) {
	d := NewDecoder(body)
	typeID := d.NodeID()
	authToken, reqHandle, timeoutHint := d.RequestHeader()
	if d.Err() != nil {
		s.sendFault(sc, reqID, reqHandle, StatusBadInvalidArgument)
		return
	}
	s.requests.Add(1)
	if typeID.Num != IDPublishReq {
		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      sc.remoteAddr,
			FC:        ServiceName(typeID.Num),
			Summary:   fmt.Sprintf(core.Tr("%s 请求 (reqId=%d, %d B)", "%s request (reqId=%d, %d B)"), ServiceName(typeID.Num), reqID, len(body)),
			RawHex:    FormatHex(body),
			Fields:    DescribeServiceBodyFields(body, typeID.Num, reqID),
		})
	}

	// Discovery & Session creation/close do not require an activated session.
	switch typeID.Num {
	case IDFindServersReq:
		s.svcFindServers(sc, reqID, reqHandle)
		return
	case IDGetEndpointsReq:
		s.svcGetEndpoints(sc, reqID, reqHandle)
		return
	case IDCancelReq:
		e := NewEncoder()
		e.NodeID(NumericNodeID(0, IDCancelRes))
		e.ResponseHeader(reqHandle, StatusGood)
		e.Uint32(0)
		s.sendSym(sc, reqID, IDCancelRes, e.Bytes(), false)
		return
	}

	if sc.discoveryOnly {
		s.sendFault(sc, reqID, reqHandle, StatusBadSecurityPolicyRej)
		return
	}

	switch typeID.Num {
	case IDCreateSessionReq:
		s.svcCreateSession(sc, reqID, reqHandle, d)
		return
	case IDActivateSessionReq:
		s.svcActivateSession(sc, reqID, reqHandle, authToken, d)
		return
	case IDCloseSessionReq:
		s.svcCloseSession(sc, reqID, reqHandle, authToken)
		return
	}

	// All remaining services REQUIRE a valid, activated Session per OPC 10000-4!
	s.mu.Lock()
	sess := s.sessions[authToken.String()]
	if sess != nil {
		sess.lastReqAt = time.Now()
	}
	s.mu.Unlock()
	if sess == nil {
		s.sendFault(sc, reqID, reqHandle, StatusBadSessionIdInvalid)
		return
	}
	if !sess.activated {
		s.sendFault(sc, reqID, reqHandle, StatusBadSessionNotActivated)
		return
	}

	switch typeID.Num {
	case IDBrowseReq:
		s.svcBrowse(sc, sess, reqID, reqHandle, d)
	case IDBrowseNextReq:
		s.svcBrowseNext(sc, sess, reqID, reqHandle, d)
	case IDTranslateBrowsePathsReq:
		s.svcTranslatePaths(sc, reqID, reqHandle, d)
	case IDRegisterNodesReq:
		s.svcEchoNodes(sc, reqID, reqHandle, d, IDRegisterNodesRes)
	case IDUnregisterNodesReq:
		s.svcUnregisterNodes(sc, reqID, reqHandle)
	case IDReadReq:
		s.svcRead(sc, reqID, reqHandle, d)
	case IDWriteReq:
		s.svcWrite(sc, reqID, reqHandle, d)
	case IDHistoryReadReq:
		s.svcHistoryRead(sc, reqID, reqHandle, d)
	case IDCallReq:
		s.svcCall(sc, reqID, reqHandle, d)
	case IDCreateSubscriptionReq:
		s.svcCreateSub(sc, sess, reqID, reqHandle, d)
	case IDModifySubscriptionReq:
		s.svcModifySub(sc, sess, reqID, reqHandle, d)
	case IDSetPublishingModeReq:
		s.svcSetPubMode(sc, sess, reqID, reqHandle, d)
	case IDDeleteSubscriptionsReq:
		s.svcDeleteSubs(sc, sess, reqID, reqHandle, d)
	case IDCreateMonitoredItemsReq:
		s.svcCreateMonItems(sc, sess, reqID, reqHandle, d)
	case IDModifyMonitoredItemsReq:
		s.svcModifyMonItems(sc, sess, reqID, reqHandle, d)
	case IDDeleteMonitoredItemsReq:
		s.svcDeleteMonItems(sc, sess, reqID, reqHandle, d)
	case IDPublishReq:
		s.svcPublish(sc, sess, reqID, reqHandle, timeoutHint, d)
	case IDRepublishReq:
		s.svcRepublish(sc, sess, reqID, reqHandle, d)
	default:
		s.sendFault(sc, reqID, reqHandle, StatusBadServiceUnsupported)
	}
}

func (s *Server) encodeApplicationDescription(e *Encoder, cfg ServerConfig) {
	e.String(cfg.ApplicationURI)
	e.String(cfg.ProductURI)
	e.LocalizedText(LocalizedText{Locale: "en", Text: cfg.ApplicationName})
	e.Uint32(0) // Server
	e.String("")
	e.String("")
	ep := s.EndpointURL()
	e.Int32(1)
	e.String(ep)
}

func (s *Server) encodeEndpointDescriptions(e *Encoder, cfg ServerConfig, epURL string) {
	type epSpec struct {
		policy string
		mode   uint32
		level  byte
	}
	var list []epSpec
	if cfg.AllowNone {
		list = append(list, epSpec{SecurityPolicyNone, SecurityModeNone, 0})
	}
	if cfg.AllowBasic256Sha256 {
		list = append(list, epSpec{SecurityPolicyBasic256Sha256, SecurityModeSign, 10})
		list = append(list, epSpec{SecurityPolicyBasic256Sha256, SecurityModeSignAndEncrypt, 20})
	}
	e.Int32(int32(len(list)))
	for _, sp := range list {
		e.String(epURL)
		s.encodeApplicationDescription(e, cfg)
		if sp.policy == SecurityPolicyNone {
			e.ByteString(nil)
		} else {
			e.ByteString(s.cert.CertDER)
		}
		e.Uint32(sp.mode)
		e.String(sp.policy)
		// UserTokenPolicies
		var tokenCount int32
		if cfg.AllowAnonymous {
			tokenCount++
		}
		if len(cfg.Users) > 0 {
			tokenCount++
		}
		e.Int32(tokenCount)
		if cfg.AllowAnonymous {
			e.String("anonymous")
			e.Uint32(UserTokenAnonymous)
			e.String("")
			e.String("")
			e.String(sp.policy)
		}
		if len(cfg.Users) > 0 {
			e.String("username")
			e.Uint32(UserTokenUserName)
			e.String("")
			e.String("")
			secURI := sp.policy
			if secURI == SecurityPolicyNone && cfg.AllowBasic256Sha256 {
				secURI = SecurityPolicyBasic256Sha256
			}
			e.String(secURI)
		}
		e.String(TransportProfileBinary)
		e.Byte(sp.level)
	}
}

func (s *Server) svcFindServers(sc *secureChannel, reqID, reqHandle uint32) {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDFindServersRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(1)
	s.encodeApplicationDescription(e, cfg)
	s.sendSym(sc, reqID, IDFindServersRes, e.Bytes(), false)
}

func (s *Server) svcGetEndpoints(sc *secureChannel, reqID, reqHandle uint32) {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	ep := sc.endpointURL
	if ep == "" {
		ep = s.EndpointURL()
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDGetEndpointsRes))
	e.ResponseHeader(reqHandle, StatusGood)
	s.encodeEndpointDescriptions(e, cfg, ep)
	s.sendSym(sc, reqID, IDGetEndpointsRes, e.Bytes(), false)
}

func (s *Server) svcCreateSession(sc *secureChannel, reqID, reqHandle uint32, d *Decoder) {
	// Skip ClientDescription
	_ = d.String()
	_ = d.String()
	_ = d.LocalizedText()
	_ = d.Uint32()
	_ = d.String()
	_ = d.String()
	if n := d.Int32(); n > 0 {
		for i := int32(0); i < n; i++ {
			_ = d.String()
		}
	}
	_ = d.String() // serverUri
	epURL := d.String()
	sessName := d.String()
	clientNonce := d.ByteString()
	_ = d.ByteString() // clientCertificate
	reqTimeout := d.Float64()
	maxRespSize := d.Uint32()
	_ = maxRespSize
	if d.Err() != nil {
		s.sendFault(sc, reqID, reqHandle, StatusBadInvalidArgument)
		return
	}
	if sc.policyURI != SecurityPolicyNone && len(clientNonce) < 32 {
		s.sendFault(sc, reqID, reqHandle, StatusBadNonceInvalid)
		return
	}

	s.mu.Lock()
	cfg := s.cfg
	if sc.policyURI == SecurityPolicyNone && !cfg.AllowNone {
		s.mu.Unlock()
		s.sendFault(sc, reqID, reqHandle, StatusBadSecurityPolicyRej)
		return
	}
	if len(s.sessions) >= cfg.MaxSessions {
		s.mu.Unlock()
		s.sendFault(sc, reqID, reqHandle, StatusBadUnexpectedError)
		return
	}
	sidNum := s.nextSID.Add(1)
	sid := NumericNodeID(1, sidNum)
	tok := NumericNodeID(1, 10000+sidNum)
	srvNonce := RandomNonce(32)
	now := time.Now()
	sess := &uaSession{
		id:            sid,
		authToken:     tok,
		name:          sessName,
		serverNonce:   srvNonce,
		clientCertDER: sc.clientCert,
		clientPub:     sc.clientPub,
		policyURI:     sc.policyURI,
		mode:          sc.mode,
		remoteAddr:    sc.remoteAddr,
		createdAt:     now,
		lastReqAt:     now,
		subs:          make(map[uint32]*subscription),
		contPoints:    make(map[string][]RefDesc),
		notifyCh:      make(chan struct{}, 8),
	}
	s.sessions[tok.String()] = sess
	sc.sessions[tok.String()] = sess
	s.mu.Unlock()

	revisedTimeout := reqTimeout
	if revisedTimeout <= 0 || revisedTimeout > float64(cfg.SessionTimeoutMs) {
		revisedTimeout = float64(cfg.SessionTimeoutMs)
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDCreateSessionRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.NodeID(sid)
	e.NodeID(tok)
	e.Float64(revisedTimeout)
	e.ByteString(srvNonce)
	if sc.policyURI == SecurityPolicyNone {
		e.ByteString(nil)
	} else {
		e.ByteString(s.cert.CertDER)
	}
	if epURL == "" {
		epURL = s.EndpointURL()
	}
	s.encodeEndpointDescriptions(e, cfg, epURL)
	e.Int32(-1) // serverSoftwareCertificates
	// ServerSignature (Algorithm + Signature)
	if sc.policyURI != SecurityPolicyNone && len(sc.clientCert) > 0 && len(clientNonce) > 0 {
		sigData := append(append([]byte(nil), sc.clientCert...), clientNonce...)
		sig, err := AsymSignRSASHA256(s.cert.PrivateKey, sigData)
		if err == nil {
			e.String(AlgRSASHA256)
			e.ByteString(sig)
		} else {
			e.String("")
			e.ByteString(nil)
		}
	} else {
		e.String("")
		e.ByteString(nil)
	}
	e.Uint32(16 * 1024 * 1024) // maxRequestMessageSize
	s.sendSym(sc, reqID, IDCreateSessionRes, e.Bytes(), false)
	s.host.Emit("opcua:sessions", s.ListSessions())
}

func (s *Server) svcActivateSession(sc *secureChannel, reqID, reqHandle uint32, authToken NodeID, d *Decoder) {
	sigAlg := d.String()
	sigBytes := d.ByteString()
	if n := d.Int32(); n > 0 { // clientSoftwareCertificates
		for i := int32(0); i < n; i++ {
			_ = d.ByteString()
			_ = d.ByteString()
		}
	}
	if n := d.Int32(); n > 0 { // localeIds
		for i := int32(0); i < n; i++ {
			_ = d.String()
		}
	}
	userToken := d.ExtensionObject()
	_ = d.String() // userTokenSignature.algorithm
	_ = d.ByteString()

	s.mu.RLock()
	cfg := s.cfg
	sess := s.sessions[authToken.String()]
	s.mu.RUnlock()
	if sess == nil {
		s.sendFault(sc, reqID, reqHandle, StatusBadSessionIdInvalid)
		return
	}

	// Verify ClientSignature when channel is secured.
	if sc.policyURI != SecurityPolicyNone && sess.clientPub != nil {
		sigData := append(append([]byte(nil), s.cert.CertDER...), sess.serverNonce...)
		if sigAlg != AlgRSASHA256 || AsymVerifyRSASHA256(sess.clientPub, sigData, sigBytes) != nil {
			s.sendFault(sc, reqID, reqHandle, StatusBadSecurityChecksFailed)
			return
		}
	}

	// Validate IdentityToken (Anonymous 321 or UserName 324).
	userName := "anonymous"
	switch userToken.TypeID.Num {
	case IDAnonymousIdentityToken:
		if !cfg.AllowAnonymous {
			s.sendFault(sc, reqID, reqHandle, StatusBadUserAccessDenied)
			return
		}
	case IDUserNameIdentityToken:
		td := NewDecoder(userToken.Body)
		_ = td.String() // policyId
		u := td.String()
		pwBytes := td.ByteString()
		encAlg := td.String()
		if td.Err() != nil {
			s.sendFault(sc, reqID, reqHandle, StatusBadIdentityTokenInvalid)
			return
		}
		var pw string
		if strings.EqualFold(encAlg, AlgRSAOAEP) {
			var derr error
			pw, derr = DecryptUserPassword(s.cert.PrivateKey, pwBytes, sess.serverNonce)
			if derr != nil {
				s.sendFault(sc, reqID, reqHandle, StatusBadIdentityTokenInvalid)
				return
			}
		} else {
			pw = string(pwBytes)
		}
		ok := false
		for _, acc := range cfg.Users {
			if acc.Username == u && acc.Password == pw {
				ok = true
				break
			}
		}
		if !ok {
			s.sendFault(sc, reqID, reqHandle, StatusBadUserAccessDenied)
			return
		}
		userName = u
	default:
		s.sendFault(sc, reqID, reqHandle, StatusBadIdentityTokenInvalid)
		return
	}

	newNonce := RandomNonce(32)
	s.mu.Lock()
	sess.activated = true
	sess.user = userName
	sess.serverNonce = newNonce
	sess.lastReqAt = time.Now()
	s.mu.Unlock()

	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDActivateSessionRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.ByteString(newNonce)
	e.Int32(-1) // results
	e.Int32(-1) // diagnosticInfos
	s.sendSym(sc, reqID, IDActivateSessionRes, e.Bytes(), false)
	s.host.Emit("opcua:sessions", s.ListSessions())
}

func (s *Server) svcCloseSession(sc *secureChannel, reqID, reqHandle uint32, authToken NodeID) {
	s.mu.Lock()
	delete(s.sessions, authToken.String())
	delete(sc.sessions, authToken.String())
	s.mu.Unlock()
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDCloseSessionRes))
	e.ResponseHeader(reqHandle, StatusGood)
	s.sendSym(sc, reqID, IDCloseSessionRes, e.Bytes(), false)
	s.host.Emit("opcua:sessions", s.ListSessions())
}

func (s *Server) svcBrowse(sc *secureChannel, sess *uaSession, reqID, reqHandle uint32, d *Decoder) {
	_ = d.NodeID() // view.viewId
	_ = d.DateTime()
	_ = d.Uint32()
	maxRefs := d.Uint32()
	count := d.Int32()
	if count <= 0 || d.Err() != nil {
		s.sendFault(sc, reqID, reqHandle, StatusBadNothingToDo)
		return
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDBrowseRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(count)
	for i := int32(0); i < count; i++ {
		nid := d.NodeID()
		dir := d.Uint32()
		_ = d.NodeID() // referenceTypeId
		_ = d.Bool()   // includeSubtypes
		ncMask := d.Uint32()
		_ = d.Uint32() // resultMask
		refs, st := s.as.Browse(nid, dir, ncMask)
		var cp []byte
		if st == StatusGood && maxRefs > 0 && uint32(len(refs)) > maxRefs {
			rem := append([]RefDesc(nil), refs[maxRefs:]...)
			refs = refs[:maxRefs]
			cp = []byte(fmt.Sprintf("cp-%d", s.nextCP.Add(1)))
			s.mu.Lock()
			sess.contPoints[string(cp)] = rem
			s.mu.Unlock()
		}
		e.Uint32(st)
		e.ByteString(cp)
		encodeRefDescs(e, refs)
	}
	e.Int32(-1)
	s.sendSym(sc, reqID, IDBrowseRes, e.Bytes(), false)
}

func (s *Server) svcBrowseNext(sc *secureChannel, sess *uaSession, reqID, reqHandle uint32, d *Decoder) {
	release := d.Bool()
	n := d.Int32()
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDBrowseNextRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(n)
	for i := int32(0); i < n; i++ {
		cp := string(d.ByteString())
		s.mu.Lock()
		refs, ok := sess.contPoints[cp]
		if release || ok {
			delete(sess.contPoints, cp)
		}
		s.mu.Unlock()
		if release {
			e.Uint32(StatusGood)
			e.ByteString(nil)
			e.Int32(0)
			continue
		}
		if !ok {
			e.Uint32(StatusBadNoMatch)
			e.ByteString(nil)
			e.Int32(0)
			continue
		}
		e.Uint32(StatusGood)
		e.ByteString(nil)
		encodeRefDescs(e, refs)
	}
	e.Int32(-1)
	s.sendSym(sc, reqID, IDBrowseNextRes, e.Bytes(), false)
}

func encodeRefDescs(e *Encoder, refs []RefDesc) {
	e.Int32(int32(len(refs)))
	for _, r := range refs {
		e.NodeID(r.RefTypeID)
		e.Bool(r.IsForward)
		e.ExpandedNodeID(r.TargetID)
		e.QualifiedName(r.BrowseName)
		e.LocalizedText(r.DisplayName)
		e.Uint32(r.NodeClass)
		e.ExpandedNodeID(r.TypeDefinition)
	}
}

func (s *Server) svcTranslatePaths(sc *secureChannel, reqID, reqHandle uint32, d *Decoder) {
	n := d.Int32()
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDTranslateBrowsePathsRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(n)
	for i := int32(0); i < n; i++ {
		startID := d.NodeID()
		en := d.Int32()
		var names []QualifiedName
		for j := int32(0); j < en; j++ {
			_ = d.NodeID() // refTypeId
			_ = d.Bool()   // isInverse
			_ = d.Bool()   // includeSubtypes
			names = append(names, d.QualifiedName())
		}
		tid, st := s.as.TranslatePath(startID, names)
		e.Uint32(st)
		if st == StatusGood {
			e.Int32(1)
			e.ExpandedNodeID(tid)
			e.Uint32(0xFFFFFFFF) // remainingPathIndex
		} else {
			e.Int32(0)
		}
	}
	e.Int32(-1)
	s.sendSym(sc, reqID, IDTranslateBrowsePathsRes, e.Bytes(), false)
}

func (s *Server) svcEchoNodes(sc *secureChannel, reqID, reqHandle uint32, d *Decoder, resID uint32) {
	n := d.Int32()
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, resID))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(n)
	for i := int32(0); i < n; i++ {
		e.NodeID(d.NodeID())
	}
	s.sendSym(sc, reqID, resID, e.Bytes(), false)
}

func (s *Server) svcUnregisterNodes(sc *secureChannel, reqID, reqHandle uint32) {
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDUnregisterNodesRes))
	e.ResponseHeader(reqHandle, StatusGood)
	s.sendSym(sc, reqID, IDUnregisterNodesRes, e.Bytes(), false)
}

func (s *Server) svcRead(sc *secureChannel, reqID, reqHandle uint32, d *Decoder) {
	_ = d.Float64() // maxAge
	_ = d.Uint32()  // timestampsToReturn
	n := d.Int32()
	if n <= 0 || d.Err() != nil {
		s.sendFault(sc, reqID, reqHandle, StatusBadNothingToDo)
		return
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDReadRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(n)
	for i := int32(0); i < n; i++ {
		nid := d.NodeID()
		attrID := d.Uint32()
		_ = d.String() // indexRange
		_ = d.QualifiedName()
		e.DataValue(s.as.ReadAttr(nid, attrID))
	}
	e.Int32(-1)
	s.sendSym(sc, reqID, IDReadRes, e.Bytes(), false)
}

func (s *Server) svcWrite(sc *secureChannel, reqID, reqHandle uint32, d *Decoder) {
	n := d.Int32()
	if n <= 0 || d.Err() != nil {
		s.sendFault(sc, reqID, reqHandle, StatusBadNothingToDo)
		return
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDWriteRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(n)
	for i := int32(0); i < n; i++ {
		nid := d.NodeID()
		attrID := d.Uint32()
		_ = d.String()
		dv := d.DataValue()
		e.Uint32(s.as.WriteAttr(nid, attrID, dv))
	}
	e.Int32(-1)
	s.sendSym(sc, reqID, IDWriteRes, e.Bytes(), false)
	s.host.Emit("opcua:nodes", s.ListNodes())
}

func (s *Server) svcHistoryRead(sc *secureChannel, reqID, reqHandle uint32, d *Decoder) {
	details := d.ExtensionObject()
	_ = d.Uint32() // timestampsToReturn
	_ = d.Bool()   // releaseContinuationPoints
	n := d.Int32()
	if n <= 0 || d.Err() != nil {
		s.sendFault(sc, reqID, reqHandle, StatusBadNothingToDo)
		return
	}
	var startTS, endTS time.Time
	var numVals uint32
	if details.TypeID.Num == IDReadRawModifiedDetails {
		dd := NewDecoder(details.Body)
		_ = dd.Bool() // isReadModified
		startTS = dd.DateTime()
		endTS = dd.DateTime()
		numVals = dd.Uint32()
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDHistoryReadRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(n)
	for i := int32(0); i < n; i++ {
		nid := d.NodeID()
		_ = d.String()
		_ = d.QualifiedName()
		_ = d.ByteString()
		vals, st := s.as.HistoryReadRaw(nid, startTS, endTS, numVals)
		e.Uint32(st)
		e.ByteString(nil)
		if st == StatusGood {
			he := NewEncoder()
			he.Int32(int32(len(vals)))
			for _, dv := range vals {
				he.DataValue(dv)
			}
			e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, IDHistoryData), Encoding: 0x01, Body: he.Bytes()})
		} else {
			e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, 0), Encoding: 0})
		}
	}
	e.Int32(-1)
	s.sendSym(sc, reqID, IDHistoryReadRes, e.Bytes(), false)
}

func (s *Server) svcCall(sc *secureChannel, reqID, reqHandle uint32, d *Decoder) {
	n := d.Int32()
	if n <= 0 || d.Err() != nil {
		s.sendFault(sc, reqID, reqHandle, StatusBadNothingToDo)
		return
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDCallRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(n)
	for i := int32(0); i < n; i++ {
		objID := d.NodeID()
		methID := d.NodeID()
		argN := d.Int32()
		var args []Variant
		for j := int32(0); j < argN; j++ {
			args = append(args, d.Variant())
		}
		outs, st := s.as.CallMethod(objID, methID, args)
		e.Uint32(st)
		e.Int32(int32(len(args)))
		for range args {
			e.Uint32(StatusGood)
		}
		e.Int32(-1) // inputArgDiagnosticInfos
		e.Int32(int32(len(outs)))
		for _, ov := range outs {
			e.Variant(ov)
		}
	}
	e.Int32(-1)
	s.sendSym(sc, reqID, IDCallRes, e.Bytes(), false)
	s.host.Emit("opcua:nodes", s.ListNodes())
}

func (s *Server) svcCreateSub(sc *secureChannel, sess *uaSession, reqID, reqHandle uint32, d *Decoder) {
	pubInt := d.Float64()
	if pubInt < 100 {
		pubInt = 500
	}
	life := d.Uint32()
	ka := d.Uint32()
	if ka == 0 {
		ka = 10
	}
	maxNotifs := d.Uint32()
	enabled := d.Bool()
	prio := d.Byte()

	s.mu.Lock()
	subID := s.nextSub.Add(1)
	sess.subs[subID] = &subscription{
		id:           subID,
		sessionID:    sess.id.String(),
		pubInterval:  pubInt,
		lifetimeCnt:  life,
		maxKeepAlive: ka,
		maxNotifs:    maxNotifs,
		enabled:      enabled,
		priority:     prio,
		items:        make(map[uint32]*monitoredItem),
		retransmit:   make(map[uint32]notifMessage),
		lastPublish:  time.Now(),
	}
	s.mu.Unlock()

	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDCreateSubscriptionRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Uint32(subID)
	e.Float64(pubInt)
	e.Uint32(life)
	e.Uint32(ka)
	s.sendSym(sc, reqID, IDCreateSubscriptionRes, e.Bytes(), false)
	s.host.Emit("opcua:sessions", s.ListSessions())
}

func (s *Server) svcModifySub(sc *secureChannel, sess *uaSession, reqID, reqHandle uint32, d *Decoder) {
	subID := d.Uint32()
	pubInt := d.Float64()
	life := d.Uint32()
	ka := d.Uint32()
	maxN := d.Uint32()
	prio := d.Byte()
	s.mu.Lock()
	sub := sess.subs[subID]
	if sub != nil {
		if pubInt >= 100 {
			sub.pubInterval = pubInt
		}
		sub.lifetimeCnt = life
		sub.maxKeepAlive = ka
		sub.maxNotifs = maxN
		sub.priority = prio
	}
	s.mu.Unlock()
	if sub == nil {
		s.sendFault(sc, reqID, reqHandle, StatusBadSubscriptionInvalid)
		return
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDModifySubscriptionRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Float64(sub.pubInterval)
	e.Uint32(sub.lifetimeCnt)
	e.Uint32(sub.maxKeepAlive)
	s.sendSym(sc, reqID, IDModifySubscriptionRes, e.Bytes(), false)
}

func (s *Server) svcSetPubMode(sc *secureChannel, sess *uaSession, reqID, reqHandle uint32, d *Decoder) {
	enabled := d.Bool()
	n := d.Int32()
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDSetPublishingModeRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(n)
	s.mu.Lock()
	for i := int32(0); i < n; i++ {
		sid := d.Uint32()
		if sub := sess.subs[sid]; sub != nil {
			sub.enabled = enabled
			e.Uint32(StatusGood)
		} else {
			e.Uint32(StatusBadSubscriptionInvalid)
		}
	}
	s.mu.Unlock()
	e.Int32(-1)
	s.sendSym(sc, reqID, IDSetPublishingModeRes, e.Bytes(), false)
}

func (s *Server) svcDeleteSubs(sc *secureChannel, sess *uaSession, reqID, reqHandle uint32, d *Decoder) {
	n := d.Int32()
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDDeleteSubscriptionsRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(n)
	s.mu.Lock()
	for i := int32(0); i < n; i++ {
		sid := d.Uint32()
		if _, ok := sess.subs[sid]; ok {
			delete(sess.subs, sid)
			e.Uint32(StatusGood)
		} else {
			e.Uint32(StatusBadSubscriptionInvalid)
		}
	}
	s.mu.Unlock()
	e.Int32(-1)
	s.sendSym(sc, reqID, IDDeleteSubscriptionsRes, e.Bytes(), false)
	s.host.Emit("opcua:sessions", s.ListSessions())
}

func (s *Server) svcCreateMonItems(sc *secureChannel, sess *uaSession, reqID, reqHandle uint32, d *Decoder) {
	subID := d.Uint32()
	_ = d.Uint32() // timestampsToReturn
	n := d.Int32()
	s.mu.Lock()
	sub := sess.subs[subID]
	if sub == nil {
		s.mu.Unlock()
		s.sendFault(sc, reqID, reqHandle, StatusBadSubscriptionInvalid)
		return
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDCreateMonitoredItemsRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(n)
	for i := int32(0); i < n; i++ {
		nid := d.NodeID()
		attrID := d.Uint32()
		_ = d.String()
		_ = d.QualifiedName()
		_ = d.Uint32() // monitoringMode
		clientHandle := d.Uint32()
		sampInt := d.Float64()
		filter := d.ExtensionObject()
		qSize := d.Uint32()
		_ = d.Bool() // discardOldest
		dv := s.as.ReadAttr(nid, attrID)
		if dv.Status == StatusBadNodeIdUnknown {
			e.Uint32(StatusBadNodeIdUnknown)
			e.Uint32(0)
			e.Float64(0)
			e.Uint32(0)
			e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, 0), Encoding: 0})
			continue
		}
		var deadband float64
		if filter.TypeID.Num == IDDataChangeFilter && len(filter.Body) >= 16 {
			fd := NewDecoder(filter.Body)
			_ = fd.Uint32() // trigger
			_ = fd.Uint32() // deadbandType
			deadband = fd.Float64()
		}
		sub.nextItemID++
		miID := sub.nextItemID
		mi := &monitoredItem{
			id:           miID,
			clientHandle: clientHandle,
			nodeID:       nid,
			attrID:       attrID,
			deadband:     deadband,
			hasLast:      true,
			lastVal:      dv,
			dirty:        true,
			pending:      []DataValue{dv}, // initial value notification
		}
		sub.items[miID] = mi
		e.Uint32(StatusGood)
		e.Uint32(miID)
		if sampInt <= 0 {
			sampInt = sub.pubInterval
		}
		e.Float64(sampInt)
		if qSize == 0 {
			qSize = 10
		}
		e.Uint32(qSize)
		e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, 0), Encoding: 0})
	}
	e.Int32(-1)
	s.mu.Unlock()
	select {
	case sess.notifyCh <- struct{}{}:
	default:
	}
	s.sendSym(sc, reqID, IDCreateMonitoredItemsRes, e.Bytes(), false)
}

func (s *Server) svcModifyMonItems(sc *secureChannel, sess *uaSession, reqID, reqHandle uint32, d *Decoder) {
	subID := d.Uint32()
	_ = d.Uint32()
	n := d.Int32()
	s.mu.Lock()
	sub := sess.subs[subID]
	if sub == nil {
		s.mu.Unlock()
		s.sendFault(sc, reqID, reqHandle, StatusBadSubscriptionInvalid)
		return
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDModifyMonitoredItemsRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(n)
	for i := int32(0); i < n; i++ {
		miID := d.Uint32()
		_ = d.Uint32()
		samp := d.Float64()
		_ = d.ExtensionObject()
		q := d.Uint32()
		_ = d.Bool()
		if _, ok := sub.items[miID]; ok {
			e.Uint32(StatusGood)
			e.Float64(samp)
			e.Uint32(q)
			e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, 0), Encoding: 0})
		} else {
			e.Uint32(StatusBadMonitoredItemInvalid)
			e.Float64(0)
			e.Uint32(0)
			e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, 0), Encoding: 0})
		}
	}
	e.Int32(-1)
	s.mu.Unlock()
	s.sendSym(sc, reqID, IDModifyMonitoredItemsRes, e.Bytes(), false)
}

func (s *Server) svcDeleteMonItems(sc *secureChannel, sess *uaSession, reqID, reqHandle uint32, d *Decoder) {
	subID := d.Uint32()
	n := d.Int32()
	s.mu.Lock()
	sub := sess.subs[subID]
	if sub == nil {
		s.mu.Unlock()
		s.sendFault(sc, reqID, reqHandle, StatusBadSubscriptionInvalid)
		return
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDDeleteMonitoredItemsRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Int32(n)
	for i := int32(0); i < n; i++ {
		miID := d.Uint32()
		if _, ok := sub.items[miID]; ok {
			delete(sub.items, miID)
			e.Uint32(StatusGood)
		} else {
			e.Uint32(StatusBadMonitoredItemInvalid)
		}
	}
	e.Int32(-1)
	s.mu.Unlock()
	s.sendSym(sc, reqID, IDDeleteMonitoredItemsRes, e.Bytes(), false)
}

func (s *Server) svcPublish(sc *secureChannel, sess *uaSession, reqID, reqHandle, timeoutHint uint32, d *Decoder) {
	ackN := d.Int32()
	var ackResults []uint32
	s.mu.Lock()
	for i := int32(0); i < ackN; i++ {
		subID := d.Uint32()
		seqNum := d.Uint32()
		if sub := sess.subs[subID]; sub != nil {
			if _, ok := sub.retransmit[seqNum]; ok {
				delete(sub.retransmit, seqNum)
				ackResults = append(ackResults, StatusGood)
			} else {
				ackResults = append(ackResults, StatusBadMessageNotAvailable)
			}
		} else {
			ackResults = append(ackResults, StatusBadSubscriptionInvalid)
		}
	}
	hasSubs := len(sess.subs) > 0
	s.mu.Unlock()

	if !hasSubs {
		s.sendFault(sc, reqID, reqHandle, StatusBadNoSubscription)
		return
	}
	waitMax := time.Duration(timeoutHint) * time.Millisecond
	if waitMax <= 0 || waitMax > 10*time.Second {
		waitMax = 5 * time.Second
	}
	deadline := time.Now().Add(waitMax)

	for {
		s.mu.Lock()
		// Look for any dirty monitored items across subscriptions.
		for _, sub := range sess.subs {
			if !sub.enabled {
				continue
			}
			var notifs []monitoredItemNotif
			for _, mi := range sub.items {
				if len(mi.pending) > 0 {
					for _, dv := range mi.pending {
						notifs = append(notifs, monitoredItemNotif{clientHandle: mi.clientHandle, value: dv})
					}
					mi.pending = nil
					mi.dirty = false
				}
			}
			if len(notifs) > 0 {
				sub.nextSeqNum++
				seq := sub.nextSeqNum
				nm := notifMessage{seqNum: seq, time: time.Now().UTC(), items: notifs}
				sub.retransmit[seq] = nm
				sub.lastPublish = time.Now()
				avail := make([]uint32, 0, len(sub.retransmit))
				for k := range sub.retransmit {
					avail = append(avail, k)
				}
				subID := sub.id
				s.mu.Unlock()
				s.notifications.Add(1)
				s.sendPublishResponse(sc, reqID, reqHandle, subID, avail, nm, ackResults)
				return
			}
		}
		s.mu.Unlock()

		if time.Now().After(deadline) {
			// Keep-alive empty NotificationMessage.
			s.mu.Lock()
			var subID uint32
			var nextSeq uint32
			var avail []uint32
			for _, sub := range sess.subs {
				subID = sub.id
				nextSeq = sub.nextSeqNum + 1
				for k := range sub.retransmit {
					avail = append(avail, k)
				}
				break
			}
			s.mu.Unlock()
			s.sendPublishResponse(sc, reqID, reqHandle, subID, avail, notifMessage{seqNum: nextSeq, time: time.Now().UTC()}, ackResults)
			return
		}
		timer := time.NewTimer(150 * time.Millisecond)
		select {
		case <-s.stopCh:
			timer.Stop()
			return
		case <-sess.notifyCh:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (s *Server) sendPublishResponse(sc *secureChannel, reqID, reqHandle, subID uint32, avail []uint32, nm notifMessage, ackResults []uint32) {
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDPublishRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Uint32(subID)
	e.Int32(int32(len(avail)))
	for _, a := range avail {
		e.Uint32(a)
	}
	e.Bool(false) // moreNotifications
	e.Uint32(nm.seqNum)
	e.DateTime(nm.time)
	if len(nm.items) == 0 {
		e.Int32(0) // empty keep-alive NotificationData
	} else {
		de := NewEncoder()
		de.Int32(int32(len(nm.items)))
		for _, it := range nm.items {
			de.Uint32(it.clientHandle)
			de.DataValue(it.value)
		}
		de.Int32(-1) // diagnosticInfos
		e.Int32(1)
		e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, IDDataChangeNotification), Encoding: 0x01, Body: de.Bytes()})
	}
	e.Int32(int32(len(ackResults)))
	for _, r := range ackResults {
		e.Uint32(r)
	}
	e.Int32(-1)
	s.sendSym(sc, reqID, IDPublishRes, e.Bytes(), false)
}

func (s *Server) svcRepublish(sc *secureChannel, sess *uaSession, reqID, reqHandle uint32, d *Decoder) {
	subID := d.Uint32()
	seq := d.Uint32()
	s.mu.RLock()
	sub := sess.subs[subID]
	var nm notifMessage
	var ok bool
	if sub != nil {
		nm, ok = sub.retransmit[seq]
	}
	s.mu.RUnlock()
	if sub == nil {
		s.sendFault(sc, reqID, reqHandle, StatusBadSubscriptionInvalid)
		return
	}
	if !ok {
		s.sendFault(sc, reqID, reqHandle, StatusBadMessageNotAvailable)
		return
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDRepublishRes))
	e.ResponseHeader(reqHandle, StatusGood)
	e.Uint32(nm.seqNum)
	e.DateTime(nm.time)
	de := NewEncoder()
	de.Int32(int32(len(nm.items)))
	for _, it := range nm.items {
		de.Uint32(it.clientHandle)
		de.DataValue(it.value)
	}
	de.Int32(-1)
	e.Int32(1)
	e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, IDDataChangeNotification), Encoding: 0x01, Body: de.Bytes()})
	s.sendSym(sc, reqID, IDRepublishRes, e.Bytes(), false)
}
