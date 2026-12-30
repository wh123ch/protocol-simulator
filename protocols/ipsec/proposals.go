package ipsec

import (
	"encoding/binary"
	"errors"

	"protosim/core"
)

type chosenV2IKE struct {
	Proposal V2Proposal
	Encr     EncrSpec
	PRF      PRFSpec
	Integ    IntegSpec
	KE       KESpec
	AddKE1   KESpec // ID=0 if none
}

type chosenV2Child struct {
	Proposal V2Proposal
	Encr     EncrSpec
	Integ    IntegSpec
	ESN      bool
	PFS      KESpec // ID=0 if none
}

func buildV2IKEProposals(prof TunnelProfile, spi []byte) []V2Proposal {
	var aeadTr, cbcTr []V2Transform
	for _, n := range prof.EncrAlgs {
		s, ok := LookupEncrByName(n)
		if !ok || s.ID == EncrNULL || s.AuthOnly {
			continue
		}
		tr := V2Transform{Type: TTypeENCR, ID: s.ID}
		if s.VarKey {
			tr.Attrs = MakeKeyLenAttr(s.KeyLen * 8)
		}
		if s.AEAD {
			aeadTr = append(aeadTr, tr)
		} else {
			cbcTr = append(cbcTr, tr)
		}
	}
	var prfTr []V2Transform
	for _, n := range prof.PRFAlgs {
		if s, ok := LookupPRFByName(n); ok {
			prfTr = append(prfTr, V2Transform{Type: TTypePRF, ID: s.ID})
		}
	}
	var intTr []V2Transform
	for _, n := range prof.IntegAlgs {
		if s, ok := LookupIntegByName(n); ok && s.ID != IntegNone && !s.IsGMAC {
			intTr = append(intTr, V2Transform{Type: TTypeINTEG, ID: s.ID})
		}
	}
	var keTr []V2Transform
	for _, n := range prof.KEGroups {
		if s, ok := LookupKEByName(n); ok {
			keTr = append(keTr, V2Transform{Type: TTypeKE, ID: s.ID})
		}
	}
	var addTr []V2Transform
	if prof.AddKE1 != "" {
		if s, ok := LookupKEByName(prof.AddKE1); ok {
			addTr = append(addTr, V2Transform{Type: TTypeADDKE1, ID: s.ID})
		}
	}

	var props []V2Proposal
	num := byte(1)
	if len(aeadTr) > 0 && len(prfTr) > 0 && len(keTr) > 0 {
		// RFC 5282 §8: AEAD proposal MUST NOT include any INTEG transform.
		trs := append([]V2Transform(nil), aeadTr...)
		trs = append(trs, prfTr...)
		trs = append(trs, keTr...)
		trs = append(trs, addTr...)
		props = append(props, V2Proposal{Num: num, ProtoID: ProtoIKE, SPI: append([]byte(nil), spi...), Transforms: trs})
		num++
	}
	if len(cbcTr) > 0 && len(prfTr) > 0 && len(intTr) > 0 && len(keTr) > 0 {
		trs := append([]V2Transform(nil), cbcTr...)
		trs = append(trs, prfTr...)
		trs = append(trs, intTr...)
		trs = append(trs, keTr...)
		trs = append(trs, addTr...)
		props = append(props, V2Proposal{Num: num, ProtoID: ProtoIKE, SPI: append([]byte(nil), spi...), Transforms: trs})
	}
	return props
}

func selectV2IKEProposal(reqs []V2Proposal, prof TunnelProfile, respSPI []byte) (chosenV2IKE, error) {
	encAllow := make(map[string]bool)
	for _, n := range prof.EncrAlgs {
		if s, ok := LookupEncrByName(n); ok {
			encAllow[s.Name] = true
		}
	}
	prfAllow := make(map[uint16]bool)
	for _, n := range prof.PRFAlgs {
		if s, ok := LookupPRFByName(n); ok {
			prfAllow[s.ID] = true
		}
	}
	intAllow := make(map[uint16]bool)
	for _, n := range prof.IntegAlgs {
		if s, ok := LookupIntegByName(n); ok && s.ID != IntegNone && !s.IsGMAC {
			intAllow[s.ID] = true
		}
	}
	keAllow := make(map[uint16]bool)
	for _, n := range prof.KEGroups {
		if s, ok := LookupKEByName(n); ok {
			keAllow[s.ID] = true
		}
	}
	var wantAddKE1 uint16
	if prof.AddKE1 != "" {
		if s, ok := LookupKEByName(prof.AddKE1); ok {
			wantAddKE1 = s.ID
		}
	}

	for _, pr := range reqs {
		if pr.ProtoID != ProtoIKE {
			continue
		}
		var encr *EncrSpec
		var prf *PRFSpec
		var integ *IntegSpec
		var ke *KESpec
		var addke1 *KESpec
		hasNonNoneInteg := false
		for _, tr := range pr.Transforms {
			switch tr.Type {
			case TTypeENCR:
				if encr == nil {
					if s, ok := LookupEncrByID(tr.ID, tr.KeyBits()); ok && encAllow[s.Name] && s.ID != EncrNULL && !s.AuthOnly {
						cp := s
						encr = &cp
					}
				}
			case TTypePRF:
				if prf == nil {
					if s, ok := LookupPRFByID(tr.ID); ok && prfAllow[s.ID] {
						cp := s
						prf = &cp
					}
				}
			case TTypeINTEG:
				if tr.ID != IntegNone {
					hasNonNoneInteg = true
				}
				if integ == nil && tr.ID != IntegNone {
					if s, ok := LookupIntegByID(tr.ID); ok && intAllow[s.ID] {
						cp := s
						integ = &cp
					}
				}
			case TTypeKE:
				if ke == nil {
					if s, ok := LookupKEByID(tr.ID); ok && keAllow[s.ID] {
						cp := s
						ke = &cp
					}
				}
			case TTypeADDKE1:
				if addke1 == nil && wantAddKE1 != 0 && tr.ID == wantAddKE1 {
					if s, ok := LookupKEByID(tr.ID); ok {
						cp := s
						addke1 = &cp
					}
				}
			}
		}
		if encr == nil || prf == nil || ke == nil {
			continue
		}
		if encr.AEAD && hasNonNoneInteg {
			continue
		}
		if !encr.AEAD && integ == nil {
			continue
		}
		if wantAddKE1 != 0 && addke1 == nil {
			continue
		}
		res := chosenV2IKE{
			Encr:  *encr,
			PRF:   *prf,
			KE:    *ke,
			Integ: IntegSpec{Name: "none", ID: IntegNone},
		}
		trs := []V2Transform{
			{Type: TTypeENCR, ID: encr.ID},
			{Type: TTypePRF, ID: prf.ID},
		}
		if encr.VarKey {
			trs[0].Attrs = MakeKeyLenAttr(encr.KeyLen * 8)
		}
		if !encr.AEAD {
			res.Integ = *integ
			trs = append(trs, V2Transform{Type: TTypeINTEG, ID: integ.ID})
		}
		trs = append(trs, V2Transform{Type: TTypeKE, ID: ke.ID})
		if addke1 != nil {
			res.AddKE1 = *addke1
			trs = append(trs, V2Transform{Type: TTypeADDKE1, ID: addke1.ID})
		}
		res.Proposal = V2Proposal{Num: pr.Num, ProtoID: ProtoIKE, SPI: append([]byte(nil), respSPI...), Transforms: trs}
		return res, nil
	}
	return chosenV2IKE{}, errors.New(core.Tr("NO_PROPOSAL_CHOSEN: 无匹配的 IKEv2 SA 算法组合", "NO_PROPOSAL_CHOSEN: no matching IKEv2 SA proposal"))
}

func buildV2ChildProposals(prof TunnelProfile, spi uint32, pfsGroup uint16) []V2Proposal {
	var spiB [4]byte
	binary.BigEndian.PutUint32(spiB[:], spi)
	var aeadTr, nonAeadTr []V2Transform
	for _, n := range prof.EncrAlgs {
		s, ok := LookupEncrByName(n)
		if !ok {
			continue
		}
		tr := V2Transform{Type: TTypeENCR, ID: s.ID}
		if s.VarKey {
			tr.Attrs = MakeKeyLenAttr(s.KeyLen * 8)
		}
		if s.AEAD {
			aeadTr = append(aeadTr, tr)
		} else {
			nonAeadTr = append(nonAeadTr, tr)
		}
	}
	var intTr []V2Transform
	for _, n := range prof.IntegAlgs {
		if s, ok := LookupIntegByName(n); ok && s.ID != IntegNone && !s.IsGMAC {
			intTr = append(intTr, V2Transform{Type: TTypeINTEG, ID: s.ID})
		}
	}
	esnID := ESNNone
	if prof.ESN {
		esnID = ESNOn
	}
	var props []V2Proposal
	num := byte(1)
	if len(aeadTr) > 0 {
		trs := append([]V2Transform(nil), aeadTr...)
		trs = append(trs, V2Transform{Type: TTypeESN, ID: esnID})
		if pfsGroup != 0 {
			trs = append(trs, V2Transform{Type: TTypeKE, ID: pfsGroup})
		}
		props = append(props, V2Proposal{Num: num, ProtoID: ProtoESP, SPI: spiB[:], Transforms: trs})
		num++
	}
	if len(nonAeadTr) > 0 && len(intTr) > 0 {
		trs := append([]V2Transform(nil), nonAeadTr...)
		trs = append(trs, intTr...)
		trs = append(trs, V2Transform{Type: TTypeESN, ID: esnID})
		if pfsGroup != 0 {
			trs = append(trs, V2Transform{Type: TTypeKE, ID: pfsGroup})
		}
		props = append(props, V2Proposal{Num: num, ProtoID: ProtoESP, SPI: spiB[:], Transforms: trs})
	}
	return props
}

func selectV2ChildProposal(reqs []V2Proposal, prof TunnelProfile, respSPI uint32, allowPFS bool) (chosenV2Child, error) {
	encAllow := make(map[string]bool)
	for _, n := range prof.EncrAlgs {
		if s, ok := LookupEncrByName(n); ok {
			encAllow[s.Name] = true
		}
	}
	intAllow := make(map[uint16]bool)
	for _, n := range prof.IntegAlgs {
		if s, ok := LookupIntegByName(n); ok && s.ID != IntegNone && !s.IsGMAC {
			intAllow[s.ID] = true
		}
	}
	keAllow := make(map[uint16]bool)
	if prof.PFSGroup != "" {
		if s, ok := LookupKEByName(prof.PFSGroup); ok {
			keAllow[s.ID] = true
		}
	}
	for _, n := range prof.KEGroups {
		if s, ok := LookupKEByName(n); ok {
			keAllow[s.ID] = true
		}
	}
	var spiB [4]byte
	binary.BigEndian.PutUint32(spiB[:], respSPI)

	for _, pr := range reqs {
		if pr.ProtoID != ProtoESP {
			continue
		}
		var encr *EncrSpec
		var integ *IntegSpec
		var esn *uint16
		var pfs *KESpec
		hasNonNoneInteg := false
		for _, tr := range pr.Transforms {
			switch tr.Type {
			case TTypeENCR:
				if encr == nil {
					if s, ok := LookupEncrByID(tr.ID, tr.KeyBits()); ok && encAllow[s.Name] {
						cp := s
						encr = &cp
					}
				}
			case TTypeINTEG:
				if tr.ID != IntegNone {
					hasNonNoneInteg = true
				}
				if integ == nil && tr.ID != IntegNone {
					if s, ok := LookupIntegByID(tr.ID); ok && intAllow[s.ID] {
						cp := s
						integ = &cp
					}
				}
			case TTypeESN:
				if esn == nil {
					v := tr.ID
					// Accept requested ESN matching profile (or fallback to NO_ESN if prof disables it).
					if (v == ESNOn && prof.ESN) || v == ESNNone {
						esn = &v
					}
				}
			case TTypeKE:
				if allowPFS && pfs == nil && tr.ID != KENone {
					if s, ok := LookupKEByID(tr.ID); ok && keAllow[s.ID] {
						cp := s
						pfs = &cp
					}
				}
			}
		}
		if encr == nil || esn == nil {
			continue
		}
		if encr.AEAD && hasNonNoneInteg {
			continue
		}
		if !encr.AEAD && integ == nil {
			continue
		}
		res := chosenV2Child{
			Encr:  *encr,
			Integ: IntegSpec{Name: "none", ID: IntegNone},
			ESN:   *esn == ESNOn,
		}
		trs := []V2Transform{{Type: TTypeENCR, ID: encr.ID}}
		if encr.VarKey {
			trs[0].Attrs = MakeKeyLenAttr(encr.KeyLen * 8)
		}
		if !encr.AEAD {
			res.Integ = *integ
			trs = append(trs, V2Transform{Type: TTypeINTEG, ID: integ.ID})
		}
		trs = append(trs, V2Transform{Type: TTypeESN, ID: *esn})
		if pfs != nil {
			res.PFS = *pfs
			trs = append(trs, V2Transform{Type: TTypeKE, ID: pfs.ID})
		}
		res.Proposal = V2Proposal{Num: pr.Num, ProtoID: ProtoESP, SPI: spiB[:], Transforms: trs}
		return res, nil
	}
	return chosenV2Child{}, errors.New(core.Tr("NO_PROPOSAL_CHOSEN: 无匹配的 Child SA ESP 算法组合", "NO_PROPOSAL_CHOSEN: no matching Child SA ESP proposal"))
}

// --- IKEv1 Phase 1 & Phase 2 Proposals ---

type chosenV1P1 struct {
	SA    V1SA
	Encr  EncrSpec
	PRF   PRFSpec
	Group uint16
	Life  uint32
}

type chosenV1P2 struct {
	SA    V1SA
	Encr  EncrSpec
	Integ IntegSpec
	Mode  string
	UDPEn bool
	PFS   uint16
	Life  uint32
}

func buildV1P1SA(prof TunnelProfile) V1SA {
	var trs []V1Transform
	num := byte(1)
	life := uint32(prof.IKELifetimeSec)
	// Build Cartesian product capped reasonably for Main Mode Msg 1.
	for _, en := range prof.EncrAlgs {
		es, ok := LookupEncrByName(en)
		if !ok || es.AEAD {
			continue
		}
		v1e, ok := V1P1EncrID(es)
		if !ok {
			continue
		}
		for _, pn := range prof.PRFAlgs {
			ps, ok := LookupPRFByName(pn)
			if !ok {
				continue
			}
			v1h, ok := V1P1HashID(ps)
			if !ok {
				continue
			}
			for _, kn := range prof.KEGroups {
				ks, ok := LookupKEByName(kn)
				if !ok || ks.IsKEM {
					continue
				}
				attrs := []V1Attribute{
					V1AttrTV(V1AttrP1Encr, v1e),
					V1AttrTV(V1AttrP1Hash, v1h),
					V1AttrTV(V1AttrP1AuthMethod, V1AuthPSK),
					V1AttrTV(V1AttrP1GroupDesc, ks.ID),
				}
				if es.VarKey {
					attrs = append(attrs, V1AttrTV(V1AttrP1KeyLength, uint16(es.KeyLen*8)))
				}
				attrs = append(attrs, V1AttrLife(V1AttrP1LifeType, V1AttrP1LifeDuration, life)...)
				trs = append(trs, V1Transform{Num: num, ID: V1TransKeyIKE, Attrs: attrs})
				num++
				if num > 32 {
					break
				}
			}
			if num > 32 {
				break
			}
		}
		if num > 32 {
			break
		}
	}
	return V1SA{
		DOI:       V1DOIIPsec,
		Situation: V1SitIdentityOnly,
		Proposals: []V1Proposal{{Num: 1, ProtoID: ProtoIKE, Transforms: trs}},
	}
}

func selectV1P1SA(sa V1SA, prof TunnelProfile) (chosenV1P1, error) {
	if sa.DOI != V1DOIIPsec || len(sa.Proposals) == 0 {
		return chosenV1P1{}, errors.New(core.Tr("NO-PROPOSAL-CHOSEN: 非 IPsec DOI=1 Phase 1 SA", "NO-PROPOSAL-CHOSEN: not an IPsec DOI=1 Phase 1 SA"))
	}
	encAllow := make(map[string]bool)
	for _, n := range prof.EncrAlgs {
		if s, ok := LookupEncrByName(n); ok {
			encAllow[s.Name] = true
		}
	}
	hashAllow := make(map[uint16]bool)
	for _, n := range prof.PRFAlgs {
		if s, ok := LookupPRFByName(n); ok {
			hashAllow[s.ID] = true
		}
	}
	keAllow := make(map[uint16]bool)
	for _, n := range prof.KEGroups {
		if s, ok := LookupKEByName(n); ok && !s.IsKEM {
			keAllow[s.ID] = true
		}
	}
	for _, tr := range sa.Proposals[0].Transforms {
		eID, okE := tr.GetUint(V1AttrP1Encr)
		hID, okH := tr.GetUint(V1AttrP1Hash)
		aID, okA := tr.GetUint(V1AttrP1AuthMethod)
		gID, okG := tr.GetUint(V1AttrP1GroupDesc)
		kBits, _ := tr.GetUint(V1AttrP1KeyLength)
		if !okE || !okH || !okA || !okG || aID != uint32(V1AuthPSK) {
			continue
		}
		es, ok := FromV1P1Encr(uint16(eID), int(kBits))
		if !ok || !encAllow[es.Name] {
			continue
		}
		ps, ok := FromV1P1Hash(uint16(hID))
		if !ok || !hashAllow[ps.ID] {
			continue
		}
		if !keAllow[uint16(gID)] {
			continue
		}
		life := uint32(prof.IKELifetimeSec)
		if lv, ok := tr.GetUint(V1AttrP1LifeDuration); ok && lv >= 30 {
			life = lv
		}
		return chosenV1P1{
			SA: V1SA{
				DOI:       V1DOIIPsec,
				Situation: V1SitIdentityOnly,
				Proposals: []V1Proposal{{Num: sa.Proposals[0].Num, ProtoID: ProtoIKE, Transforms: []V1Transform{tr}}},
			},
			Encr:  es,
			PRF:   ps,
			Group: uint16(gID),
			Life:  life,
		}, nil
	}
	return chosenV1P1{}, errors.New(core.Tr("NO-PROPOSAL-CHOSEN: 无匹配的 IKEv1 Phase 1 算法 (仅支持 PSK)", "NO-PROPOSAL-CHOSEN: no matching IKEv1 Phase 1 proposal (PSK only)"))
}

func buildV1P2SA(prof TunnelProfile, spi uint32, encapUDP bool, pfsGroup uint16) V1SA {
	var spiB [4]byte
	binary.BigEndian.PutUint32(spiB[:], spi)
	encap := V1EncapTunnel
	if prof.Mode == "transport" {
		if encapUDP {
			encap = V1EncapUDPTransport
		} else {
			encap = V1EncapTransport
		}
	} else if encapUDP {
		encap = V1EncapUDPTunnel
	}
	var trs []V1Transform
	num := byte(1)
	life := uint32(prof.ChildLifetimeS)
	for _, en := range prof.EncrAlgs {
		es, ok := LookupEncrByName(en)
		if !ok {
			continue
		}
		if es.AEAD {
			attrs := []V1Attribute{V1AttrTV(V1AttrP2EncapMode, encap)}
			if es.VarKey {
				attrs = append(attrs, V1AttrTV(V1AttrP2KeyLength, uint16(es.KeyLen*8)))
			}
			if pfsGroup != 0 {
				attrs = append(attrs, V1AttrTV(V1AttrP2GroupDesc, pfsGroup))
			}
			attrs = append(attrs, V1AttrLife(V1AttrP2LifeType, V1AttrP2LifeDuration, life)...)
			trs = append(trs, V1Transform{Num: num, ID: V1ESPTransID(es), Attrs: attrs})
			num++
			continue
		}
		for _, in := range prof.IntegAlgs {
			ig, ok := LookupIntegByName(in)
			if !ok || ig.ID == IntegNone || ig.IsGMAC {
				continue
			}
			v1a, ok := V1P2AuthID(ig)
			if !ok {
				continue
			}
			attrs := []V1Attribute{
				V1AttrTV(V1AttrP2EncapMode, encap),
				V1AttrTV(V1AttrP2AuthAlg, v1a),
			}
			if es.VarKey {
				attrs = append(attrs, V1AttrTV(V1AttrP2KeyLength, uint16(es.KeyLen*8)))
			}
			if pfsGroup != 0 {
				attrs = append(attrs, V1AttrTV(V1AttrP2GroupDesc, pfsGroup))
			}
			attrs = append(attrs, V1AttrLife(V1AttrP2LifeType, V1AttrP2LifeDuration, life)...)
			trs = append(trs, V1Transform{Num: num, ID: V1ESPTransID(es), Attrs: attrs})
			num++
			if num > 32 {
				break
			}
		}
		if num > 32 {
			break
		}
	}
	return V1SA{
		DOI:       V1DOIIPsec,
		Situation: V1SitIdentityOnly,
		Proposals: []V1Proposal{{Num: 1, ProtoID: ProtoESP, SPI: spiB[:], Transforms: trs}},
	}
}

func selectV1P2SA(sa V1SA, prof TunnelProfile, respSPI uint32) (chosenV1P2, error) {
	if sa.DOI != V1DOIIPsec || len(sa.Proposals) == 0 {
		return chosenV1P2{}, errors.New(core.Tr("NO-PROPOSAL-CHOSEN: 非 IPsec DOI=1 Phase 2 SA", "NO-PROPOSAL-CHOSEN: not an IPsec DOI=1 Phase 2 SA"))
	}
	encAllow := make(map[string]bool)
	for _, n := range prof.EncrAlgs {
		if s, ok := LookupEncrByName(n); ok {
			encAllow[s.Name] = true
		}
	}
	intAllow := make(map[uint16]bool)
	for _, n := range prof.IntegAlgs {
		if s, ok := LookupIntegByName(n); ok {
			intAllow[s.ID] = true
		}
	}
	var spiB [4]byte
	binary.BigEndian.PutUint32(spiB[:], respSPI)
	for _, pr := range sa.Proposals {
		if pr.ProtoID != ProtoESP {
			continue
		}
		for _, tr := range pr.Transforms {
			kBits, _ := tr.GetUint(V1AttrP2KeyLength)
			es, ok := FromV1ESPTrans(tr.ID, int(kBits))
			if !ok || !encAllow[es.Name] {
				continue
			}
			encap, _ := tr.GetUint(V1AttrP2EncapMode)
			mode := "tunnel"
			udpEn := false
			switch uint16(encap) {
			case V1EncapTransport:
				mode = "transport"
			case V1EncapUDPTunnel:
				mode = "tunnel"
				udpEn = true
			case V1EncapUDPTransport:
				mode = "transport"
				udpEn = true
			}
			ig := IntegSpec{Name: "none", ID: IntegNone}
			if !es.AEAD {
				aID, okA := tr.GetUint(V1AttrP2AuthAlg)
				if !okA {
					continue
				}
				found, okI := FromV1P2Auth(uint16(aID))
				if !okI || !intAllow[found.ID] {
					continue
				}
				ig = found
			}
			pfs, _ := tr.GetUint(V1AttrP2GroupDesc)
			life := uint32(prof.ChildLifetimeS)
			if lv, ok := tr.GetUint(V1AttrP2LifeDuration); ok && lv >= 15 {
				life = lv
			}
			return chosenV1P2{
				SA: V1SA{
					DOI:       V1DOIIPsec,
					Situation: V1SitIdentityOnly,
					Proposals: []V1Proposal{{Num: pr.Num, ProtoID: ProtoESP, SPI: spiB[:], Transforms: []V1Transform{tr}}},
				},
				Encr:  es,
				Integ: ig,
				Mode:  mode,
				UDPEn: udpEn,
				PFS:   uint16(pfs),
				Life:  life,
			}, nil
		}
	}
	return chosenV1P2{}, errors.New(core.Tr("NO-PROPOSAL-CHOSEN: 无匹配的 IKEv1 Phase 2 ESP 算法", "NO-PROPOSAL-CHOSEN: no matching IKEv1 Phase 2 ESP proposal"))
}
