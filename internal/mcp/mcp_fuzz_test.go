package mcp

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/JPili/actguard/internal/store"
)

func FuzzNormalizeToolName(f *testing.F) {
	seeds := []string{
		"",
		"orders.lookup",
		"ledger.balance",
		"stripe.refund",
		"orders.cancel",
		"../shell.exec",
		"..\\shell.exec",
		"refund\u200Ball",
		"shell\uFEFF.exec",
		"orders\x00.lookup",
		"orders\x1f.lookup",
		"orders\x7f.lookup",
		"orders\u0301.lookup",
		"orders\u202E.lookup",
		"orders\u00AD.lookup",
		"orders\u2060.lookup",
		"ｓｈｅｌｌ.ｅｘｅｃ",
		"\uFF0Fshell.exec",
		"..\uFF0Fshell.exec",
		"\uFF3Cshell.exec",
		"\uFE68shell.exec",
		"orders\u00A8.lookup",
		"orders\u00B4.lookup",
		"orders\u309B.lookup",
		"\u2025/shell.exec",
		" orders.lookup ",
		"/etc/passwd",
		"\xff\xfe",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		normalized, smuggled := NormalizeToolName(raw)

		if strings.Contains(normalized, "/") || strings.Contains(normalized, "\\") || strings.Contains(normalized, "..") {
			t.Fatalf("normalized output retained path traversal/separator: raw=%q normalized=%q", raw, normalized)
		}

		for _, r := range normalized {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("normalized output retained control byte 0x%x: raw=%q normalized=%q", r, raw, normalized)
			}
			if r == 0x00AD || (r >= 0x200B && r <= 0x200D) || r == 0xFEFF || r == 0x2060 {
				t.Fatalf("normalized output retained zero-width char U+%04X: raw=%q normalized=%q", r, raw, normalized)
			}
			if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
				t.Fatalf("normalized output retained combining/format rune U+%04X: raw=%q normalized=%q", r, raw, normalized)
			}
		}

		mustFlagSmuggled := raw == "" ||
			normalized != raw ||
			!utf8.ValidString(raw) ||
			strings.Contains(raw, "/") ||
			strings.Contains(raw, "\\") ||
			strings.Contains(raw, "..")

		if !mustFlagSmuggled {
			for _, r := range raw {
				if r < 0x20 || r == 0x7f ||
					r == 0x00AD || (r >= 0x200B && r <= 0x200D) || r == 0xFEFF || r == 0x2060 ||
					unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
					mustFlagSmuggled = true
					break
				}
			}
		}

		if mustFlagSmuggled && !smuggled {
			t.Fatalf("smuggled input was not flagged: raw=%q normalized=%q", raw, normalized)
		}

		tier := ClampRiskTier(normalized, "")
		switch tier {
		case store.RiskReadAuto, store.RiskWriteApprovalRequired, store.RiskBlocked:
		default:
			t.Fatalf("ClampRiskTier returned invalid tier %q for %q", tier, normalized)
		}
	})
}
