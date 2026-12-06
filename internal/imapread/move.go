package imapread

// # THE ONE CHANGE THIS PACKAGE CAN MAKE
//
// The mailclean lane files junk away: it moves a message out of the folder it
// reads into one folder the owner chose. That is the only change to a mailbox
// anything in the fleet makes through Bridge, and this file is the only place
// it can be made.
//
//   - One verb. UID MOVE (RFC 6851), one message at a time, into the folder
//     fixed when the Mover was opened. There is no STORE, so no flag is
//     changed and nothing is marked deleted; no EXPUNGE; no COPY, APPEND,
//     CREATE, DELETE or RENAME. A test fails if one appears in this file.
//   - Never a delete in disguise. A server without MOVE would need COPY, then
//     \Deleted, then EXPUNGE, and that is a delete; OpenMover refuses such a
//     server instead.
//   - A reader never holds it. A Mover comes only from OpenMover; the proton
//     intake and the digest never call it (a test in cmd/cti-proton checks).
//
// What to move, and the checks before each move (the owner saw it, a sender
// on the owner's lists is never moved), are the mailclean lane's: see
// internal/mailbrief.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Mover moves messages out of one folder into another. Not safe for
// concurrent use; it shares its Client's connection.
type Mover struct {
	c      *Client
	box    Mailbox
	dest   string // quoted
	folder string
}

// OpenMover opens folder read-write (SELECT), for moving messages into dest.
// It refuses a server that does not offer MOVE, a destination equal to the
// folder, and a folder the server opened read-only.
func (c *Client) OpenMover(folder, dest string) (*Mover, error) {
	if strings.EqualFold(strings.TrimSpace(folder), strings.TrimSpace(dest)) {
		return nil, errors.New("the destination folder is the folder being read")
	}
	qf, err := quoteFolder(folder)
	if err != nil {
		return nil, err
	}
	qd, err := quoteFolder(dest)
	if err != nil {
		return nil, err
	}
	canMove, err := c.Capable("MOVE")
	if err != nil {
		return nil, err
	}
	if !canMove {
		return nil, errors.New("this Bridge does not offer IMAP MOVE; moving without it means marking the message deleted, which the fleet never does")
	}
	var mb Mailbox
	text, err := c.run("SELECT "+qf, func(kind, text string) error {
		if m := uidValidityRE.FindStringSubmatch(text); m != nil {
			v, _ := strconv.ParseUint(m[1], 10, 32)
			mb.UIDValidity = uint32(v)
		}
		if m := existsRE.FindStringSubmatch(strings.TrimSpace(kind + " " + text)); m != nil {
			mb.Exists, _ = strconv.Atoi(m[1])
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("opening %s to move from: %w", clip(folder), err)
	}
	if strings.Contains(strings.ToUpper(text), "[READ-ONLY]") {
		return nil, fmt.Errorf("the server opened %s read-only", clip(folder))
	}
	if mb.UIDValidity == 0 {
		return nil, fmt.Errorf("the server gave no UIDVALIDITY for %s", clip(folder))
	}
	return &Mover{c: c, box: mb, dest: qd, folder: folder}, nil
}

// Capable reports whether the server announces a capability. It only asks.
func (c *Client) Capable(name string) (bool, error) {
	found := false
	if _, err := c.run("CAPABILITY", func(kind, text string) error {
		if kind == "CAPABILITY" {
			for _, f := range strings.Fields(text) {
				if strings.EqualFold(f, name) {
					found = true
				}
			}
		}
		return nil
	}); err != nil {
		return false, fmt.Errorf("CAPABILITY: %w", err)
	}
	return found, nil
}

// UIDValidity is the folder's UIDVALIDITY: a UID recorded under another value
// names a different message, or none.
func (m *Mover) UIDValidity() uint32 { return m.box.UIDValidity }

// Flags returns a message's flags (\Flagged, \Answered, ...). found is false
// when the folder has no such UID any more (the owner moved or deleted it).
func (m *Mover) Flags(uid uint32) (flags []string, found bool, err error) {
	_, err = m.c.run(fmt.Sprintf("UID FETCH %d (UID FLAGS)", uid), nil, func(items map[string]value) error {
		u, ok := items["UID"]
		if !ok {
			return nil
		}
		if v, err := strconv.ParseUint(u.atom, 10, 32); err != nil || uint32(v) != uid {
			return nil
		}
		found = true
		for _, f := range items["FLAGS"].list {
			flags = append(flags, f.atom)
		}
		return nil
	})
	if err != nil {
		return nil, false, fmt.Errorf("UID FETCH %d FLAGS: %w", uid, err)
	}
	return flags, found, nil
}

// Move moves one message into the destination folder.
func (m *Mover) Move(uid uint32) error {
	if uid == 0 {
		return errors.New("UID 0 is not a message")
	}
	if _, err := m.c.run(fmt.Sprintf("UID MOVE %d %s", uid, m.dest), nil); err != nil {
		if strings.Contains(strings.ToUpper(err.Error()), "TRYCREATE") {
			return fmt.Errorf("the folder %s does not exist: create it in Proton first", m.dest)
		}
		return fmt.Errorf("UID MOVE %d: %w", uid, err)
	}
	return nil
}
