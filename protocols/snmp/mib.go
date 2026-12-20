package snmp

import (
	"regexp"
	"strings"
)

// MIBDefinition represents a parsed SMIv2 OBJECT-TYPE entry from a .mib/.txt file.
type MIBDefinition struct {
	Name        string `json:"name"`
	Syntax      string `json:"syntax"`
	Access      string `json:"access"`
	Description string `json:"description"`
}

var reObjectType = regexp.MustCompile(`(?s)(\w+)\s+OBJECT-TYPE\s+SYNTAX\s+([^\r\n]+).*?(?:MAX-ACCESS|ACCESS)\s+([a-zA-Z-]+).*?(?:DESCRIPTION\s+"([^"]*)")?`)

// ParseMIBDefinitions extracts OBJECT-TYPE declarations from an SMI/MIB text file.
func ParseMIBDefinitions(content string) []MIBDefinition {
	matches := reObjectType.FindAllStringSubmatch(content, 200)
	out := make([]MIBDefinition, 0, len(matches))
	for _, m := range matches {
		out = append(out, MIBDefinition{
			Name:        strings.TrimSpace(m[1]),
			Syntax:      strings.TrimSpace(m[2]),
			Access:      strings.TrimSpace(m[3]),
			Description: strings.TrimSpace(strings.ReplaceAll(m[4], "\n", " ")),
		})
	}
	return out
}
