package cli

import "testing"

func TestParseRRTypesRejectsOutOfRange(t *testing.T) {
	for _, input := range []string{"-1", "65537", "TYPE-1", "TYPE65537"} {
		t.Run(input, func(t *testing.T) {
			got, err := ParseRRTypes([]string{input})
			if err == nil {
				t.Errorf("ParseRRTypes(%q) = %v, want an out-of-range error", input, got)
			}
		})
	}
}
