package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAttachmentTypes(t *testing.T) {
	dir := t.TempDir()
	want := map[string]string{"a.html": "text/html", "a.pdf": "application/pdf", "a.zip": "application/zip",
		"a.md": "text/markdown", "a.txt": "text/plain"}
	for name, ct := range want {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, skipped := loadAttachments([]string{p})
		if len(got) != 1 || len(skipped) != 0 || got[0].Name != name || got[0].ContentType != ct {
			t.Errorf("%s: %+v, skipped %v", name, got, skipped)
		}
	}
}
