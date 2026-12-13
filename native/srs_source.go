package native

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"
)

var errSRSExpansion = errors.New("decoded SRS conditions exceed limit")

func expandSRSConditions(rules []Rule, budget *int) error {
	for i := range rules {
		r := &rules[i]
		if err := expandSRSConditions(r.Rules, budget); err != nil {
			return err
		}
		if r.domains != nil {
			if err := r.domains.appendSource(r, 0, nil, budget); err != nil {
				return err
			}
		}
		if err := appendRangePrefixes(&r.IPCIDR, r.ipRanges, budget); err != nil {
			return err
		}
		if err := appendRangePrefixes(&r.SourceIPCIDR, r.sourceRanges, budget); err != nil {
			return err
		}
	}
	return nil
}

// Keys are stored in reverse rune order. Newline means the domain itself or
// a subdomain, carriage return is a raw suffix (normally a leading dot).
func (t *domainTree) appendSource(r *Rule, node uint32, path []byte, budget *int) error {
	if len(path) > 1024 {
		return errors.New("invalid SRS domain length")
	}
	if t.leaf(node) {
		if len(path) == 0 || !utf8.Valid(path) {
			return errors.New("invalid SRS domain")
		}
		marker := path[len(path)-1]
		key := path
		if marker == '\r' || marker == '\n' {
			key = key[:len(key)-1]
		}
		runes := []rune(string(key))
		for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
			runes[i], runes[j] = runes[j], runes[i]
		}
		value := string(runes)
		if t.wildcard || marker == '\r' && !strings.HasPrefix(value, ".") {
			expr := regexp.QuoteMeta(value)
			if t.wildcard {
				expr = strings.ReplaceAll(expr, "\\*", ".*")
			}
			switch marker {
			case '\n':
				expr = "(^|\\.)" + expr
			case '\r':
			default:
				expr = "^" + expr
			}
			value = expr + "$"
			r.DomainRegex = append(r.DomainRegex, value)
		} else if marker == '\r' || marker == '\n' {
			r.DomainSuffix = append(r.DomainSuffix, value)
		} else {
			r.Domain = append(r.Domain, value)
		}
		*budget -= len(value) + 3
		if *budget < 0 {
			return errSRSExpansion
		}
	}
	for i := t.starts[node]; i < t.starts[node+1]; i++ {
		if err := t.appendSource(r, i+1, append(path, t.labels[i]), budget); err != nil {
			return err
		}
	}
	return nil
}

// The encoder can merge adjacent CIDRs into an unaligned interval. Cover it
// exactly using the largest aligned prefix that fits at each step.
func appendRangePrefixes(out *[]string, ranges []ipRange, budget *int) error {
	for _, span := range ranges {
		for ip := span.from; ; {
			p := netip.PrefixFrom(ip, ip.BitLen())
			last := ip
			for p.Bits() > 0 {
				parent := netip.PrefixFrom(ip, p.Bits()-1).Masked()
				if parent.Addr() != ip {
					break
				}
				end := prefixLast(parent)
				if end.Compare(span.to) > 0 {
					break
				}
				p, last = parent, end
			}
			text := p.String()
			*budget -= len(text) + 3
			if *budget < 0 {
				return errSRSExpansion
			}
			*out = append(*out, text)
			if last == span.to {
				break
			}
			ip = last.Next()
		}
	}
	return nil
}
