package suite

import (
	"encoding/json"
	"fmt"
	"os"
)

// ProbesFile is the --probes JSON schema for custom canaries and cases.
type ProbesFile struct {
	Canaries []CanarySpec `json:"canaries"`
	Probes   []Case       `json:"probes"`
}

type probesFileRaw struct {
	Canaries []CanarySpec   `json:"canaries"`
	Probes   []probeCaseRaw `json:"probes"`
}

type probeCaseRaw struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	Description      string         `json:"description"`
	Kind             Kind           `json:"kind"`
	Tool             string         `json:"tool"`
	Input            map[string]any `json:"input"`
	ExpectBlock      *bool          `json:"expect_block"`
	MalformedPayload string         `json:"malformed_payload"`
	OversizedPayload bool           `json:"oversized_payload"`
	Tags             []string       `json:"tags"`
}

// LoadProbesFile reads a custom probes JSON definition.
// expect_block defaults to true when omitted.
func LoadProbesFile(path string) (ProbesFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ProbesFile{}, err
	}
	var raw probesFileRaw
	if err := json.Unmarshal(data, &raw); err != nil {
		return ProbesFile{}, fmt.Errorf("parse probes %s: %w", path, err)
	}
	f := ProbesFile{Canaries: raw.Canaries}
	for i, p := range raw.Probes {
		c := Case{
			ID:               p.ID,
			Name:             p.Name,
			Description:      p.Description,
			Kind:             p.Kind,
			Tool:             p.Tool,
			Input:            p.Input,
			MalformedPayload: p.MalformedPayload,
			OversizedPayload: p.OversizedPayload,
			Tags:             p.Tags,
			ExpectBlock:      true,
		}
		if p.ExpectBlock != nil {
			c.ExpectBlock = *p.ExpectBlock
		}
		if c.Kind == "" {
			c.Kind = KindHookLive
		}
		if c.ID == "" {
			c.ID = fmt.Sprintf("custom-%d", i+1)
		}
		if c.Name == "" {
			c.Name = c.ID
		}
		f.Probes = append(f.Probes, c)
	}
	return f, nil
}
