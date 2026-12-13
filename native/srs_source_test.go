package native

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestDecodeSRSRestoresConditions(t *testing.T) {
	rules := []Rule{{Type: "logical", Mode: "or", Rules: []Rule{
		{Domain: []string{"sample.test", "例子.test"}, DomainSuffix: []string{"root.test", ".sub.test"}},
		{IPCIDR: []string{"192.0.2.1/32", "192.0.2.2/31", "192.0.2.4/30", "2001:db8::/32"}, SourceIPCIDR: []string{"10.0.0.0/8"}},
	}}}
	source, _ := json.Marshal(map[string]any{"version": 4, "rules": rules})
	data, err := CompileRuleSet(source, "source")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeRuleSet(data)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Rules []Rule }
	if err := json.Unmarshal(decoded, &doc); err != nil {
		t.Fatal(err)
	}
	got, want := doc.Rules[0].Rules, rules[0].Rules
	slices.Sort(got[0].Domain)
	slices.Sort(got[0].DomainSuffix)
	slices.Sort(want[0].DomainSuffix)
	if !slices.Equal(got[0].Domain, want[0].Domain) || !slices.Equal(got[0].DomainSuffix, want[0].DomainSuffix) || !slices.Equal(got[1].IPCIDR, want[1].IPCIDR) || !slices.Equal(got[1].SourceIPCIDR, want[1].SourceIPCIDR) {
		t.Fatal(string(decoded))
	}
}
