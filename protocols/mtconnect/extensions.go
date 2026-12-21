package mtconnect

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var pathAttrRe = regexp.MustCompile(`@([a-zA-Z]+)=['"]([^'"]+)['"]`)

// FilterItems supports MTConnect-style path= filtering such as:
// //DataItem[@type='POSITION'], //DataItem[@category='EVENT'], //DataItem[@id='xpos'], //DataItem[@name='Xact']
// Multiple comma/space/bracket predicates use AND semantics.
func FilterItems(items []DataItem, pathExpr string) []DataItem {
	expr := strings.TrimSpace(pathExpr)
	if expr == "" || expr == "/" || expr == "//*" || expr == "//DataItem" {
		return items
	}
	matches := pathAttrRe.FindAllStringSubmatch(expr, -1)
	if len(matches) == 0 {
		// Fallback: treat plain identifier as id/name/type match
		want := strings.ToLower(strings.Trim(expr, "/"))
		var out []DataItem
		for _, it := range items {
			if strings.ToLower(it.ID) == want || strings.ToLower(it.Name) == want || strings.ToLower(it.Type) == want || strings.ToLower(it.Category) == want {
				out = append(out, it)
			}
		}
		return out
	}
	var out []DataItem
	for _, it := range items {
		ok := true
		for _, m := range matches {
			k, v := strings.ToLower(m[1]), strings.ToUpper(m[2])
			switch k {
			case "id":
				ok = strings.EqualFold(it.ID, v)
			case "name":
				ok = strings.EqualFold(it.Name, v)
			case "type":
				ok = strings.EqualFold(it.Type, v)
			case "category":
				ok = strings.EqualFold(it.Category, v)
			}
			if !ok {
				break
			}
		}
		if ok {
			out = append(out, it)
		}
	}
	return out
}

func FilterHistory(hist []HistoryEntry, pathExpr string) []HistoryEntry {
	expr := strings.TrimSpace(pathExpr)
	if expr == "" || expr == "/" || expr == "//*" || expr == "//DataItem" {
		return hist
	}
	matches := pathAttrRe.FindAllStringSubmatch(expr, -1)
	var out []HistoryEntry
	for _, h := range hist {
		if len(matches) == 0 {
			want := strings.ToLower(strings.Trim(expr, "/"))
			if strings.ToLower(h.ItemID) == want || strings.ToLower(h.Name) == want || strings.ToLower(h.Type) == want || strings.ToLower(h.Category) == want {
				out = append(out, h)
			}
			continue
		}
		ok := true
		for _, m := range matches {
			k, v := strings.ToLower(m[1]), m[2]
			switch k {
			case "id":
				ok = strings.EqualFold(h.ItemID, v)
			case "name":
				ok = strings.EqualFold(h.Name, v)
			case "type":
				ok = strings.EqualFold(h.Type, v)
			case "category":
				ok = strings.EqualFold(h.Category, v)
			}
			if !ok {
				break
			}
		}
		if ok {
			out = append(out, h)
		}
	}
	return out
}

// conditionTag maps a CONDITION item's value prefix to Normal/Warning/Fault/Unavailable per MTConnect 1.4 XSD.
func conditionTag(val string) string {
	u := strings.ToUpper(strings.TrimSpace(val))
	switch {
	case strings.HasPrefix(u, "FAULT"):
		return "Fault"
	case strings.HasPrefix(u, "WARNING"):
		return "Warning"
	case strings.HasPrefix(u, "UNAVAILABLE"):
		return "Unavailable"
	default:
		return "Normal"
	}
}

func wantsJSON(r *http.Request) bool {
	if strings.EqualFold(r.URL.Query().Get("format"), "json") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) buildSampleXML(cfg ServerConfig, inst, first, last uint64, picked []HistoryEntry) string {
	var samples, events, conds strings.Builder
	for _, h := range picked {
		switch strings.ToUpper(h.Category) {
		case "EVENT":
			fmt.Fprintf(&events, `          <DataItem dataItemId="%s" name="%s" type="%s" sequence="%d" timestamp="%s">%s</DataItem>`+"\n",
				xmlEsc(h.ItemID), xmlEsc(h.Name), xmlEsc(h.Type), h.Seq, h.Timestamp, xmlEsc(h.Value))
		case "CONDITION":
			tag := conditionTag(h.Value)
			fmt.Fprintf(&conds, `          <%s dataItemId="%s" name="%s" type="%s" sequence="%d" timestamp="%s">%s</%s>`+"\n",
				tag, xmlEsc(h.ItemID), xmlEsc(h.Name), xmlEsc(h.Type), h.Seq, h.Timestamp, xmlEsc(h.Value), tag)
		default:
			fmt.Fprintf(&samples, `          <DataItem dataItemId="%s" name="%s" type="%s" sequence="%d" timestamp="%s">%s</DataItem>`+"\n",
				xmlEsc(h.ItemID), xmlEsc(h.Name), xmlEsc(h.Type), h.Seq, h.Timestamp, xmlEsc(h.Value))
		}
	}
	condBlock := ""
	if conds.Len() > 0 {
		condBlock = fmt.Sprintf("        <Condition>\n%s        </Condition>\n", conds.String())
	}
	eventBlock := ""
	if events.Len() > 0 {
		eventBlock = fmt.Sprintf("        <Events>\n%s        </Events>\n", events.String())
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<MTConnectStreams xmlns="urn:mtconnect.org:MTConnectStreams:1.4">
  <Header creationTime="%s" sender="ProtoSim-Agent" instanceId="%d" version="1.4.0.0" bufferSize="500" nextSequence="%d" firstSequence="%d" lastSequence="%d"/>
  <Streams>
    <DeviceStream name="%s" uuid="%s">
      <ComponentStream component="Device" name="%s" componentId="%s">
        <Samples>
%s        </Samples>
%s%s      </ComponentStream>
    </DeviceStream>
  </Streams>
</MTConnectStreams>`, time.Now().UTC().Format(time.RFC3339), inst, last+1, first, last, xmlEsc(cfg.DeviceName), xmlEsc(cfg.UUID), xmlEsc(cfg.DeviceName), xmlEsc(cfg.DeviceID), samples.String(), eventBlock, condBlock)
}

const multipartBoundary = "MTConnectBoundary"

// handleSampleStream serves HTTP multipart/x-mixed-replace streaming for /sample?interval=<ms>.
// Optional chunks=<N> caps emitted frames for bounded clients/tests.
func (s *Server) handleSampleStream(w http.ResponseWriter, r *http.Request, intervalMS int, from uint64, count int, pathExpr string) {
	if intervalMS < 20 {
		intervalMS = 20
	}
	if intervalMS > 5000 {
		intervalMS = 5000
	}
	maxChunks, _ := strconv.Atoi(r.URL.Query().Get("chunks"))
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary="+multipartBoundary)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	ticker := time.NewTicker(time.Duration(intervalMS) * time.Millisecond)
	defer ticker.Stop()

	nextFrom := from
	for sent := 0; ; {
		s.mu.RLock()
		cfg := s.cfg
		inst := s.instanceID
		last := s.seq.Load()
		first := uint64(1)
		if len(s.history) > 0 {
			first = s.history[0].Seq
		}
		var picked []HistoryEntry
		for _, h := range s.history {
			if h.Seq >= nextFrom {
				picked = append(picked, h)
				if len(picked) >= count {
					break
				}
			}
		}
		s.mu.RUnlock()
		picked = FilterHistory(picked, pathExpr)
		if len(picked) > 0 {
			nextFrom = picked[len(picked)-1].Seq + 1
		}
		xmlBody := s.buildSampleXML(cfg, inst, first, last, picked)
		fmt.Fprintf(w, "--%s\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s\r\n", multipartBoundary, len(xmlBody), xmlBody)
		flusher.Flush()
		sent++
		if maxChunks > 0 && sent >= maxChunks {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
		}
	}
}
