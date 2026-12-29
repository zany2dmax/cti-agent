package source

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/graph"
)

var now = time.Date(2027, 1, 13, 7, 0, 0, 0, time.UTC)

func item(id, name, etag string, day int) graph.DriveItem {
	return graph.DriveItem{ID: id, Name: name, ETag: etag, Size: 10, LastModified: time.Date(2027, 1, day, 0, 0, 0, 0, time.UTC)}
}

func TestPicksTheNewestFinalAndSkipsDraftsAndOthers(t *testing.T) {
	items := []graph.DriveItem{
		item("A1", "Example Assessment 2026.11.10.pptx", "e1", 1),
		item("A2", "Example Assessment 2026.12.10.pptx", "e2", 5),
		item("A3", "DRAFT_Example Assessment 2027.01.05.pptx", "e3", 9),
		item("A4", "Example Assessment 2026.12.10.pdf", "e4", 9),
		item("A5", "~$Example Assessment.pptx", "e5", 9),
		{ID: "F1", Name: "Archive.pptx", Folder: true},
	}
	pk := Choose(items, Processed{})
	if pk.Deck == nil || pk.Deck.ID != "A2" || len(pk.Skipped) != 1 || pk.Skipped[0].ID != "A1" || !pk.First || pk.Finals != 2 {
		t.Fatalf("pick = %+v", pk)
	}
	next := Next(Processed{}, pk, "findings-A2.json", now)
	if len(next.Files) != 2 || next.Files[0].Outcome != Baseline || next.Files[1].Outcome != Mailed {
		t.Fatalf("next = %+v", next)
	}
	if last, ok := next.Last(); !ok || last.ID != "A2" || last.Findings != "findings-A2.json" {
		t.Errorf("last = %+v", last)
	}
	// Nothing new on the next run; an edit in place (new eTag) is new again.
	if pk2 := Choose(items, next); pk2.Deck != nil {
		t.Errorf("an unchanged folder picked %+v", pk2.Deck)
	}
	items[1].ETag = "e2b"
	if pk3 := Choose(items, next); pk3.Deck == nil || pk3.Deck.ID != "A2" || pk3.First {
		t.Errorf("an edited deck was not picked: %+v", pk3)
	}
}

func TestTheRecordRoundTripsPrivatelyAndRefusesNonsense(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "assess", "processed.json")
	p, err := Load(path, now)
	if err != nil || len(p.Files) != 0 {
		t.Fatalf("missing file: %+v %v", p, err)
	}
	p = Processed{Files: []Record{{ID: "A2", Name: "x.pptx", ETag: `"{X},2"`, At: now, Outcome: Mailed, Findings: "findings-A2.json"}}}
	if err := Save(path, p, now); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if got, err := Load(path, now); err != nil || len(got.Files) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range []Record{
		{ID: "../x", Outcome: Mailed},
		{ID: "A", Outcome: "deleted"},
		{ID: "A", Outcome: Mailed, Findings: "../../etc/passwd.json"},
		{ID: "A", Outcome: Mailed, At: now.AddDate(1, 0, 0)},
	} {
		if err := Save(path, Processed{Files: []Record{bad}}, now); err == nil {
			t.Errorf("saved %+v", bad)
		}
	}
}

type fakeDrive struct{ body []byte }

func (f fakeDrive) DriveFolderChildren(context.Context, string, string) ([]graph.DriveItem, error) {
	return nil, nil
}
func (f fakeDrive) DriveItemContent(context.Context, string, string, int64) ([]byte, error) {
	return f.body, nil
}

func TestDownloadKeepsAPrivateCopy(t *testing.T) {
	dir := t.TempDir()
	b, path, err := Download(context.Background(), fakeDrive{[]byte("deck")}, "b!d", item("A2", "x.pptx", "e", 1), dir)
	if err != nil || string(b) != "deck" || filepath.Base(path) != "A2.pptx" {
		t.Fatalf("%q %q %v", b, path, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if _, _, err := Download(context.Background(), fakeDrive{}, "b!d", item("../A", "x.pptx", "e", 1), dir); err == nil {
		t.Error("downloaded under an unsafe id")
	}
}

func TestARenameIsNotNewAndAnOldDeckIsNeverMailedAgain(t *testing.T) {
	jan := item("J1", "Example Assessment 2027.01.12.pptx", "e1", 12)
	jan.CTag = "c1"
	dec := item("D1", "Example Assessment 2026.12.10.pptx", "e0", 10)
	dec.CTag = "c0"
	p := Next(Processed{}, Choose([]graph.DriveItem{dec, jan}, Processed{}), "findings-J1.json", now)
	if last, _ := p.Last(); last.ID != "J1" || last.Date != "2027-01-12" {
		t.Fatalf("last = %+v", last)
	}
	// Renamed (eTag changes, cTag does not): not new.
	jan.ETag, jan.Name = "e1-renamed", "Example Assessment 2027.01.12 final.pptx"
	if pk := Choose([]graph.DriveItem{dec, jan}, p); pk.Deck != nil {
		t.Errorf("a rename was picked: %+v", pk.Deck)
	}
	// December's content edited today: older than January, so never mailed.
	dec.CTag, dec.LastModified = "c0b", now
	pk := Choose([]graph.DriveItem{dec, jan}, p)
	if pk.Deck != nil || len(pk.Older) != 1 || pk.Older[0].ID != "D1" {
		t.Errorf("an old deck's edit: %+v", pk)
	}
	// February arrives while January is edited the same day: February wins.
	jan.CTag, jan.LastModified = "c1b", now.Add(time.Hour)
	feb := item("F1", "Example Assessment 2027.02.09.pptx", "e2", 13)
	pk = Choose([]graph.DriveItem{dec, jan, feb}, p)
	if pk.Deck == nil || pk.Deck.ID != "F1" || len(pk.Skipped) != 1 || pk.Skipped[0].ID != "J1" {
		t.Errorf("pick = %+v", pk)
	}
	// An edited January compares with December, not with itself.
	p.Files = append(p.Files, Record{ID: "D0", Name: "older.pptx", Outcome: Mailed, At: now, Findings: "findings-D0.json"})
	p.Files[len(p.Files)-1], p.Files[len(p.Files)-2] = p.Files[len(p.Files)-2], p.Files[len(p.Files)-1]
	if prev, ok := p.LastOther("J1"); !ok || prev.ID != "D0" {
		t.Errorf("LastOther = %+v", prev)
	}
}
