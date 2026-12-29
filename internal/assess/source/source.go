// Package source finds the deck to read: it lists the assessment folder on
// SharePoint (read-only, through the fleet's Graph app and its Sites.Selected
// grant), picks the newest final .pptx that is new or changed since the lane
// last mailed one, and downloads it into the lane's state (0600).
//
// It remembers what it has processed (Processed) by drive item ID and cTag
// (the content tag; eTag also changes on a rename or a column edit), so a
// file whose content is edited in place is read again, and one that was only
// renamed or relabelled never. Decks are ordered by the date in their file
// name, and one older than the last deck mailed is never mailed again.
package source

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/graph"
	"github.com/zany2dmax/cti-agent/internal/statefile"
)

// Drive is what this package needs from the Graph client.
type Drive interface {
	DriveFolderChildren(ctx context.Context, driveID, folderPath string) ([]graph.DriveItem, error)
	DriveItemContent(ctx context.Context, driveID, itemID string, maxBytes int64) ([]byte, error)
}

// Record is one file the lane has dealt with.
type Record struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	ETag     string    `json:"etag"`
	CTag     string    `json:"ctag,omitempty"`
	Date     string    `json:"date,omitempty"` // the deck's date, YYYY-MM-DD, from its name or its last change
	At       time.Time `json:"at"`
	Outcome  string    `json:"outcome"`            // mailed, superseded, baseline
	Findings string    `json:"findings,omitempty"` // file name of its findings JSON in the state directory
}

// Outcomes.
const (
	Mailed     = "mailed"
	Superseded = "superseded" // an older deck that was new at the same time as a newer one
	Baseline   = "baseline"   // on the first run, every deck but the newest
)

// Processed is the lane's record of files, newest last. Last gives the most
// recent mailed deck, the one next month compares against.
type Processed struct {
	Files []Record `json:"files"`
}

// maxRecords bounds the record: years of monthly decks.
const maxRecords = 500

var (
	reEtag = regexp.MustCompile(`^[\x20-\x7e]{0,200}$`)
	reDay  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	// A date in a file name: 2026.12.10, 2026-12-10 or 2026_12_10.
	reNameDate = regexp.MustCompile(`(20\d{2})[._-](\d{2})[._-](\d{2})`)
)

// DeckDate is the deck's date, YYYY-MM-DD: the date in its file name, else
// the day it last changed.
func DeckDate(it graph.DriveItem) string {
	if m := reNameDate.FindStringSubmatch(it.Name); m != nil {
		if t, err := time.Parse("2006-01-02", m[1]+"-"+m[2]+"-"+m[3]); err == nil {
			return t.Format("2006-01-02")
		}
	}
	if it.LastModified.IsZero() {
		return ""
	}
	return it.LastModified.UTC().Format("2006-01-02")
}

// contentTag is what says the content changed: the cTag, or the eTag when
// Graph gave no cTag.
func contentTag(it graph.DriveItem) string {
	if it.CTag != "" {
		return it.CTag
	}
	return it.ETag
}

// Validate refuses a record a later run should not trust.
func (p Processed) Validate(now time.Time) error {
	if len(p.Files) > maxRecords {
		return fmt.Errorf("%d records, over %d", len(p.Files), maxRecords)
	}
	for _, r := range p.Files {
		if !validID(r.ID) {
			return fmt.Errorf("record with a bad item id %q", r.ID)
		}
		if !reEtag.MatchString(r.ETag) || !reEtag.MatchString(r.CTag) || (r.Date != "" && !reDay.MatchString(r.Date)) || len(r.Name) > 400 || strings.ContainsAny(r.Name, "\r\n") {
			return fmt.Errorf("record %s has a bad name or eTag", r.ID)
		}
		if r.At.After(now.Add(24 * time.Hour)) {
			return fmt.Errorf("record %s is dated in the future (%s)", r.ID, r.At.Format(time.RFC3339))
		}
		switch r.Outcome {
		case Mailed, Superseded, Baseline:
		default:
			return fmt.Errorf("record %s has an unknown outcome %q", r.ID, r.Outcome)
		}
		if r.Findings != "" && (filepath.Base(r.Findings) != r.Findings || !strings.HasSuffix(r.Findings, ".json")) {
			return fmt.Errorf("record %s names a findings file outside the state directory", r.ID)
		}
	}
	return nil
}

var reID = regexp.MustCompile(`^[A-Za-z0-9!_-]{1,120}$`)

func validID(id string) bool { return reID.MatchString(id) }

// Load reads the record; a missing file is an empty record (the first run).
// A damaged one is an error: guessing would mail every deck again.
func Load(path string, now time.Time) (Processed, error) {
	var p Processed
	err := statefile.Read(path, &p, statefile.Options{Validate: func() error { return p.Validate(now) }})
	if errors.Is(err, os.ErrNotExist) {
		return Processed{}, nil
	}
	return p, err
}

// Save writes the record (0600, atomic).
func Save(path string, p Processed, now time.Time) error {
	if len(p.Files) > maxRecords {
		p.Files = p.Files[len(p.Files)-maxRecords:]
	}
	return statefile.Write(path, p, statefile.Options{Validate: func() error { return p.Validate(now) }})
}

// Seen reports whether this file, with this content, has been dealt with.
func (p Processed) Seen(it graph.DriveItem) bool {
	tag := contentTag(it)
	for _, r := range p.Files {
		rt := r.CTag
		if rt == "" {
			rt = r.ETag
		}
		if r.ID == it.ID && rt == tag {
			return true
		}
	}
	return false
}

// Last is the most recent mailed deck, if any.
func (p Processed) Last() (Record, bool) { return p.LastOther("") }

// LastOther is the most recent mailed deck that is not the item skip: the
// month a deck edited in place is compared with is the one before it, not
// its own earlier version.
func (p Processed) LastOther(skip string) (Record, bool) {
	for i := len(p.Files) - 1; i >= 0; i-- {
		if p.Files[i].Outcome == Mailed && p.Files[i].ID != skip {
			return p.Files[i], true
		}
	}
	return Record{}, false
}

// lastDate is the latest date of a mailed deck ("" when none).
func (p Processed) lastDate() string {
	d := ""
	for _, r := range p.Files {
		if r.Outcome == Mailed && r.Date > d {
			d = r.Date
		}
	}
	return d
}

// IsFinal reports whether a folder entry is a final deck: a .pptx whose name
// does not start with DRAFT (drafts wait for Q3).
func IsFinal(it graph.DriveItem) bool {
	n := strings.ToLower(strings.TrimSpace(it.Name))
	return !it.Folder && strings.HasSuffix(n, ".pptx") && !strings.HasPrefix(n, "draft") && !strings.HasPrefix(n, "~$")
}

// Pick is the run's choice: the deck to read (nil when nothing is new) and
// the older new decks it passes over.
type Pick struct {
	Deck    *graph.DriveItem
	Skipped []graph.DriveItem
	First   bool              // no record yet: the skipped ones are the baseline
	Finals  int               // final decks in the folder
	Older   []graph.DriveItem // changed decks older than the last one mailed: logged, never mailed
}

// Choose picks the newest final deck, by the date in its name, that is new
// or changed. Older new ones are skipped, not mailed: one email per run, and
// on the first run the folder's history is not mailed at all. A changed deck
// dated before the last deck mailed is never picked (Pick.Older): an edit to
// last year's deck is not this month's news.
func Choose(items []graph.DriveItem, p Processed) Pick {
	var fresh []graph.DriveItem
	pk := Pick{First: len(p.Files) == 0}
	last := p.lastDate()
	for _, it := range items {
		if !IsFinal(it) || !validID(it.ID) {
			continue
		}
		pk.Finals++
		if p.Seen(it) {
			continue
		}
		if d := DeckDate(it); last != "" && d != "" && d < last {
			pk.Older = append(pk.Older, it)
			continue
		}
		fresh = append(fresh, it)
	}
	if len(fresh) == 0 {
		return pk
	}
	sort.SliceStable(fresh, func(i, j int) bool {
		if di, dj := DeckDate(fresh[i]), DeckDate(fresh[j]); di != dj {
			return di < dj
		}
		if !fresh[i].LastModified.Equal(fresh[j].LastModified) {
			return fresh[i].LastModified.Before(fresh[j].LastModified)
		}
		return fresh[i].Name < fresh[j].Name
	})
	newest := fresh[len(fresh)-1]
	pk.Deck = &newest
	pk.Skipped = fresh[:len(fresh)-1]
	return pk
}

// Download reads the deck and keeps a copy in dir as <item id>.pptx (0600).
func Download(ctx context.Context, d Drive, driveID string, it graph.DriveItem, dir string) ([]byte, string, error) {
	if !validID(it.ID) {
		return nil, "", fmt.Errorf("the deck has an item id that is not safe as a file name")
	}
	if it.Size > deck.MaxFileBytes {
		return nil, "", fmt.Errorf("the deck is %d bytes, over the %d byte limit - not downloading it", it.Size, deck.MaxFileBytes)
	}
	b, err := d.DriveItemContent(ctx, driveID, it.ID, deck.MaxFileBytes)
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	path := filepath.Join(dir, it.ID+".pptx")
	if err := writePrivate(path, b); err != nil {
		return nil, "", err
	}
	return b, path, nil
}

// writePrivate writes a file 0600 through a temp file and a rename.
func writePrivate(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Next is the record after a mailed run: the deck mailed, the skipped ones
// as superseded (or baseline on the first run).
func Next(p Processed, pk Pick, findings string, now time.Time) Processed {
	out := Processed{Files: append([]Record(nil), p.Files...)}
	skip := Superseded
	if pk.First {
		skip = Baseline
	}
	for _, it := range pk.Skipped {
		out.Files = append(out.Files, Record{ID: it.ID, Name: it.Name, ETag: it.ETag, CTag: it.CTag, Date: DeckDate(it), At: now, Outcome: skip})
	}
	if pk.Deck != nil {
		out.Files = append(out.Files, Record{ID: pk.Deck.ID, Name: pk.Deck.Name, ETag: pk.Deck.ETag, CTag: pk.Deck.CTag,
			Date: DeckDate(*pk.Deck), At: now, Outcome: Mailed, Findings: findings})
	}
	return out
}
