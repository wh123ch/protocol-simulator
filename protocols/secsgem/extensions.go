package secsgem

import (
	"strconv"
	"sync"
)

// GEMExtensionStore holds dynamic S2F33/35/37 reports and S7 recipes.
type GEMExtensionStore struct {
	mu      sync.RWMutex
	reports map[uint32][]uint32 // RPTID -> []SVID
	links   map[uint32][]uint32 // CEID -> []RPTID
	enabled map[uint32]bool     // CEID -> enabled
	recipes map[string][]byte   // PPID -> recipe body
}

func NewGEMExtensionStore() *GEMExtensionStore {
	return &GEMExtensionStore{
		reports: make(map[uint32][]uint32),
		links:   make(map[uint32][]uint32),
		enabled: make(map[uint32]bool),
		recipes: map[string][]byte{"ETCH_V3": []byte("STEP1:TEMP=350;STEP2:TIME=60;")},
	}
}

// HandleExtendedSF handles S2F33/F35/F37 (Dynamic Event Reporting) and S7F1/F3/F5/F17/F19 (Recipes).
func (g *GEMExtensionStore) HandleExtendedSF(stream, fn byte, body []byte) ([]byte, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	switch {
	case stream == 2 && fn == 33: // Define Report (DRACK=0)
		if it, _, err := DecodeItem(body); err == nil && it.Type == "L" && len(it.Items) >= 2 {
			rlist := it.Items[1]
			if len(rlist.Items) == 0 {
				g.reports = make(map[uint32][]uint32)
			} else {
				for _, r := range rlist.Items {
					if len(r.Items) >= 2 {
						id, _ := strconv.ParseUint(r.Items[0].Value, 10, 32)
						var vids []uint32
						for _, v := range r.Items[1].Items {
							vid, _ := strconv.ParseUint(v.Value, 10, 32)
							vids = append(vids, uint32(vid))
						}
						if len(vids) == 0 {
							delete(g.reports, uint32(id))
						} else {
							g.reports[uint32(id)] = vids
						}
					}
				}
			}
		}
		return EncodeItem(B(0)), true

	case stream == 2 && fn == 35: // Link Event Report (LRACK=0)
		if it, _, err := DecodeItem(body); err == nil && it.Type == "L" && len(it.Items) >= 2 {
			for _, lk := range it.Items[1].Items {
				if len(lk.Items) >= 2 {
					ceid, _ := strconv.ParseUint(lk.Items[0].Value, 10, 32)
					var rids []uint32
					for _, r := range lk.Items[1].Items {
						rid, _ := strconv.ParseUint(r.Value, 10, 32)
						rids = append(rids, uint32(rid))
					}
					g.links[uint32(ceid)] = rids
				}
			}
		}
		return EncodeItem(B(0)), true

	case stream == 2 && fn == 37: // Enable/Disable Event Report (ERACK=0)
		if it, _, err := DecodeItem(body); err == nil && it.Type == "L" && len(it.Items) >= 2 {
			ceed := it.Items[0].Value == "true" || it.Items[0].Value == "1"
			for _, c := range it.Items[1].Items {
				ceid, _ := strconv.ParseUint(c.Value, 10, 32)
				g.enabled[uint32(ceid)] = ceed
			}
		}
		return EncodeItem(B(0)), true

	case stream == 7 && fn == 1: // Process Program Load Inquire -> PPGNT=0 (OK)
		return EncodeItem(B(0)), true

	case stream == 7 && fn == 3: // Process Program Send -> ACKC7=0
		if it, _, err := DecodeItem(body); err == nil && it.Type == "L" && len(it.Items) >= 2 {
			g.recipes[it.Items[0].Value] = []byte(it.Items[1].Value)
		}
		return EncodeItem(B(0)), true

	case stream == 7 && fn == 5: // Process Program Request -> S7F6 <L [2] <A PPID> <B/A body>>
		ppid := ""
		if it, _, err := DecodeItem(body); err == nil {
			ppid = it.Value
		}
		data, ok := g.recipes[ppid]
		if !ok {
			return EncodeItem(L()), true
		}
		return EncodeItem(L(A(ppid), A(string(data)))), true

	case stream == 7 && fn == 17: // Delete Process Program -> ACKC7=0
		if it, _, err := DecodeItem(body); err == nil && it.Type == "L" {
			for _, p := range it.Items {
				delete(g.recipes, p.Value)
			}
		}
		return EncodeItem(B(0)), true

	case stream == 7 && fn == 19: // Current EPPD Request -> S7F20 <L [N] <A PPID>...>
		var items []Item
		for k := range g.recipes {
			items = append(items, A(k))
		}
		return EncodeItem(L(items...)), true

	default:
		return nil, false
	}
}
