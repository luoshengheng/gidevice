package ios17

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"howett.net/plist"
)

type buildManifest struct {
	ProductBuildVersion string `plist:"ProductBuildVersion"`
	BuildIdentities     []buildIdentity
}

func loadBuildManifest(p string) (buildManifest, error) {
	f, err := os.Open(p)
	if err != nil {
		return buildManifest{}, fmt.Errorf("loadBuildManifest: failed to open manifest file: %w", err)
	}
	defer f.Close()
	var m buildManifest
	if err = plist.NewDecoder(f).Decode(&m); err != nil {
		return buildManifest{}, fmt.Errorf("loadBuildManifest: could not decode manifest file: %w", err)
	}
	return m, nil
}

func (m buildManifest) findIdentity(identifiers personalizationIdentifiers) (buildIdentity, error) {
	for _, i := range m.BuildIdentities {
		if i.ApBoardID() == identifiers.BoardId && i.ApChipID() == identifiers.ChipID {
			return i, nil
		}
	}
	return buildIdentity{}, fmt.Errorf("findIdentity: failed to find identity for ApBoardId 0x%x and ApChipId 0x%x", identifiers.BoardId, identifiers.ChipID)
}

type manifestEntry struct {
	Digest  []byte
	Trusted bool  `plist:"Trusted"`
	EPRO    *bool `plist:"EPRO"`
	ESEC    *bool `plist:"ESEC"`
	Name    string
	Info    struct {
		Path                string
		Personalize         bool
		RestoreRequestRules []restoreRequestRule `plist:"RestoreRequestRules"`
	}
}

// restoreRequestRule gates the EPRO/ESEC flags of a manifest component on the
// device's personalization parameters. Modern developer-disk-image manifests
// omit literal EPRO/ESEC values and express them through these rules.
type restoreRequestRule struct {
	Actions    map[string]interface{} `plist:"Actions"`
	Conditions map[string]interface{} `plist:"Conditions"`
}

func (b buildIdentity) restoreRequestRules() []restoreRequestRule {
	if entry, ok := b.Manifest["LoadableTrustCache"]; ok {
		return entry.Info.RestoreRequestRules
	}
	return nil
}

// applyRestoreRequestRules mutates a TSS manifest entry, applying the actions of
// every rule whose conditions are satisfied by params.
func applyRestoreRequestRules(entry, params map[string]interface{}, rules []restoreRequestRule) {
	for _, rule := range rules {
		if !restoreRuleConditionsMet(rule.Conditions, params) {
			continue
		}
		for key, value := range rule.Actions {
			// 255 is a "leave unchanged" sentinel used by some components.
			if n, ok := plistUint(value); ok && n == 255 {
				continue
			}
			entry[key] = value
		}
	}
}

func restoreRuleConditionsMet(conditions, params map[string]interface{}) bool {
	for key, want := range conditions {
		var got interface{}
		switch key {
		case "ApRawProductionMode", "ApCurrentProductionMode":
			got = params["ApProductionMode"]
		case "ApRawSecurityMode":
			got = params["ApSecurityMode"]
		case "ApRequiresImage4":
			got = params["ApSupportsImg4"]
		case "ApDemotionPolicyOverride":
			got = params["DemotionPolicy"]
		case "ApInRomDFU":
			got = params["ApInRomDFU"]
		default:
			return false
		}
		if got == nil || want != got {
			return false
		}
	}
	return true
}

type buildIdentity struct {
	BoardID  string `plist:"ApBoardID"`
	ChipID   string `plist:"ApChipID"`
	Manifest map[string]manifestEntry

	Cryptex1ChipID                  interface{}
	Cryptex1Type                    interface{}
	Cryptex1SubType                 interface{}
	Cryptex1ProductClass            interface{}
	Cryptex1NonceDomain             interface{}
	Cryptex1UseProductClass         bool
	Cryptex1Version                 string
	Cryptex1PreauthorizationVersion string
}

func (b *buildIdentity) UnmarshalPlist(unmarshal func(interface{}) error) error {
	type plainIdentity buildIdentity
	var plain plainIdentity
	if err := unmarshal(&plain); err != nil {
		return err
	}
	var raw map[string]interface{}
	if err := unmarshal(&raw); err != nil {
		return err
	}
	*b = buildIdentity(plain)
	b.Cryptex1ChipID = raw["Cryptex1,ChipID"]
	b.Cryptex1Type = raw["Cryptex1,Type"]
	b.Cryptex1SubType = raw["Cryptex1,SubType"]
	b.Cryptex1ProductClass = raw["Cryptex1,ProductClass"]
	b.Cryptex1NonceDomain = raw["Cryptex1,NonceDomain"]
	b.Cryptex1UseProductClass, _ = raw["Cryptex1,UseProductClass"].(bool)
	b.Cryptex1Version, _ = raw["Cryptex1,Version"].(string)
	b.Cryptex1PreauthorizationVersion, _ = raw["Cryptex1,PreauthorizationVersion"].(string)
	return nil
}

func (b buildIdentity) ApBoardID() int { return hexToInt(b.BoardID) }
func (b buildIdentity) ApChipID() int  { return hexToInt(b.ChipID) }

func (b buildIdentity) dmgPath() string {
	if entry, ok := b.Manifest["PersonalizedDMG"]; ok {
		return entry.Info.Path
	}
	if entry, ok := b.Manifest["PersonalizedDmg"]; ok {
		return entry.Info.Path
	}
	return ""
}

func (b buildIdentity) trustCachePath() string {
	if entry, ok := b.Manifest["LoadableTrustCache"]; ok {
		return entry.Info.Path
	}
	return ""
}

type personalizationIdentifiers struct {
	BoardId               int
	ChipID                int
	SecurityDomain        int
	AdditionalIdentifiers map[string]interface{}
}

func hexToInt(s string) int {
	i, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(s), "0x"), 16, 32)
	if err != nil {
		return 0
	}
	return int(i)
}

func plistUint(v interface{}) (uint64, bool) {
	switch n := v.(type) {
	case uint64:
		return n, true
	case uint32:
		return uint64(n), true
	case int64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case int:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case float64:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	default:
		return 0, false
	}
}
