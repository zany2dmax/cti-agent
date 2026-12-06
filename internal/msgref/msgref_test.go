package msgref

import "testing"

func TestOf(t *testing.T) {
	a, b := Of("id-1"), Of("id-2")
	if !Valid(a) || a == b || Of(" id-1 ") != a {
		t.Errorf("Of: %q %q", a, b)
	}
	if Of("") != "" || Of("  ") != "" {
		t.Error("no id must give no ref")
	}
}

func TestValid(t *testing.T) {
	for _, bad := range []string{"", "-", "0123456789ABCDEF", "0123456789abcde", "0123456789abcdefa", "<b>junk</b>xxxxx"} {
		if Valid(bad) {
			t.Errorf("Valid(%q) = true", bad)
		}
	}
	if !Valid("0123456789abcdef") {
		t.Error("a well-formed ref was refused")
	}
}
