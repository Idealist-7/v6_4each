//go:build windows

package firewall

import "testing"

func TestParseNetshProfileStatesLocalized(t *testing.T) {
	zhOut := `
域配置文件设置:
----------------------------------------------------------------------
状态                                  启用

专用配置文件设置:
----------------------------------------------------------------------
状态                                  启用

公用配置文件设置:
----------------------------------------------------------------------
状态                                  关闭
`
	dom, priv, pub, ok := parseNetshProfileStates(zhOut)
	if !ok || !dom || !priv || pub {
		t.Fatalf("zh parse mismatch: dom=%v priv=%v pub=%v ok=%v", dom, priv, pub, ok)
	}

	enOut := `
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
----------------------------------------------------------------------
State                                 OFF

Public Profile Settings:
----------------------------------------------------------------------
State                                 ON
`
	dom2, priv2, pub2, ok2 := parseNetshProfileStates(enOut)
	if !ok2 || !dom2 || priv2 || !pub2 {
		t.Fatalf("en parse mismatch: dom=%v priv=%v pub=%v ok=%v", dom2, priv2, pub2, ok2)
	}
}

func TestReplaceNonTransportRulesPreservesUDPAndTCP(t *testing.T) {
	existing := []string{ruleVNICICMP, ruleTransportUDP, ruleTransportTCP}
	fresh := []string{ruleVNICICMP, ruleVNICLANUDP, ruleVNICLANTCP}
	got := replaceNonTransportRules(existing, fresh)
	hasUDP, hasTCP := false, false
	for _, r := range got {
		if r == ruleTransportUDP {
			hasUDP = true
		}
		if r == ruleTransportTCP {
			hasTCP = true
		}
	}
	if !hasUDP || !hasTCP || len(got) != 5 {
		t.Fatalf("expected both transport UDP and TCP rules preserved alongside fresh vNIC rules, got %v", got)
	}
}
