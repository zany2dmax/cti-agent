package supplier

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/graph"
)

// This file is the lane's spine, kept free of Graph and Jira clients so every
// decision in it is tested against fakes: which messages are one request, which
// message carries it, whether its form was read, linked or missing, and what is
// filed. The command in cmd/cti-supplier supplies the real clients.

// Mail is the read-only view of the mailbox the lane needs.
type Mail interface {
	// Addressed returns the messages received since a time that have the
	// supplier-request address in To or Cc.
	Addressed(ctx context.Context, since time.Time) ([]graph.AddressedMessage, error)
}

// Item is one new request the lane collected: the request as far as code could
// establish it, and the input the model is shown.
type Item struct {
	Request Request `json:"request"`
	// Update is true when the request was reported before and has a newer
	// message now; Prior is what was remembered about it.
	Update bool      `json:"update,omitempty"`
	Prior  SeenEntry `json:"prior,omitempty"`
	// Input is the rendered file for the model.
	Input string `json:"input"`
	// Source is the untrusted text, kept so evidence can be checked at finish.
	Source string `json:"source"`
	// Held is the phrase that kept this thread from the model (see
	// Config.HoldPhrase). A held item has no Input and no Source: nothing of it
	// is written for a model, and finish judges it by code alone.
	Held string `json:"held,omitempty"`
	// Messages are the thread's messages the lane read, for the record the
	// mailbox cleanup uses (see OwnedRefs).
	Messages []MsgRef `json:"messages,omitempty"`
	// LastChance is true when this is the last daily run whose window holds the
	// thread's newest message, so a request the runner defers at its deadline
	// can be named as about to be lost (see lastChance).
	LastChance bool `json:"last_chance,omitempty"`
}

// MsgRef names one message, enough for the cleanup lane's record of mail the
// supplier lane owns.
type MsgRef struct {
	ID       string    `json:"id"`
	Subject  string    `json:"subject"`
	Received time.Time `json:"received"`
}

func refs(t thread) []MsgRef {
	out := make([]MsgRef, 0, len(t))
	for _, m := range t {
		out = append(out, MsgRef{ID: m.ID, Subject: oneLine(m.Subject, 100), Received: m.Received})
	}
	return out
}

// settled says whether a request has been dealt with, so its mail may be filed
// away: it was judged not critical, or it is critical or unsure and has its
// Kanban item. A request set aside as not being a supplier request is not
// settled: that thread is for a person, and stays in the inbox. Nothing unknown
// (an old record with no verdict, an item that failed to file) is settled.
func settled(verdict, ticket string) bool {
	switch verdict {
	case No:
		return true
	case Yes, Unsure:
		return strings.TrimSpace(ticket) != ""
	}
	return false
}

// SettledEntry is settled for a remembered request.
func SettledEntry(e SeenEntry) bool { return settled(e.Verdict, e.Ticket) }

// linkRE finds a form that was shared as a link instead of attached.
var linkRE = regexp.MustCompile(`(?i)(sharepoint\.com|onedrive|1drv\.ms)`)

// namedFormRE finds a spreadsheet named in the text. When no form could be read
// from the attachments, a name like that is a form shared as a link: Graph's
// text rendering drops the link and keeps the name.
var namedFormRE = regexp.MustCompile(`(?i)\b[\w .()\-]+\.xls[xm]\b`)

func isReply(subject string) bool {
	s := strings.ToLower(strings.TrimSpace(subject))
	return strings.HasPrefix(s, "re:") || strings.HasPrefix(s, "fw:") || strings.HasPrefix(s, "fwd:")
}

// thread is the messages of one conversation, oldest first.
type thread []graph.AddressedMessage

// group splits messages into conversations, each oldest first, the conversations
// oldest first. A message with no conversation id is a conversation of its own.
func group(msgs []graph.AddressedMessage) []thread {
	by := map[string]thread{}
	var keys []string
	for _, m := range msgs {
		k := m.ConversationID
		if k == "" {
			k = "msg:" + m.ID
		}
		if _, ok := by[k]; !ok {
			keys = append(keys, k)
		}
		by[k] = append(by[k], m)
	}
	out := make([]thread, 0, len(keys))
	for _, k := range keys {
		t := by[k]
		sort.SliceStable(t, func(i, j int) bool { return t[i].Received.Before(t[j].Received) })
		out = append(out, t)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i][0].Received.Before(out[j][0].Received) })
	return out
}

// maxReplies bounds how many later messages of a thread are shown to the model.
const maxReplies = 5

// contextLookback is how far before the window the lane reads, so a thread that
// has new activity in the window is judged with its earlier messages - the one
// that carries the form is usually the first, and a window that started after it
// would judge the request on a reply that says only "Approved".
const contextLookback = 21 * 24 * time.Hour

// Handling is what the lane did with a message it read.
const (
	HandledNew       = "new"       // a new request, judged
	HandledUpdate    = "update"    // a reported request with a newer message, judged again
	HandledReported  = "reported"  // a request reported before, nothing newer
	HandledAutomatic = "automatic" // one of the fleet's own machine senders, left out
	HandledDeferred  = "deferred"  // over this run's caps: not judged, filed or recorded, so the next run takes it
)

// MailRow is one message the lane read in the window, for the digest's list of
// emails read. Handling is set at collect; Result is filled in at finish, when
// the verdicts exist (see Annotate).
type MailRow struct {
	Label    string    `json:"label,omitempty"`
	Received time.Time `json:"received"`
	From     string    `json:"from"`
	Subject  string    `json:"subject"`
	Handling string    `json:"handling"`
	Result   string    `json:"result,omitempty"`
	// LastChance marks a deferred request whose newest message leaves the
	// window before the next run: unless someone forwards it, it is not read
	// again (see lastChance).
	LastChance bool `json:"last_chance,omitempty"`
}

// Collected is what one collect pass found.
type Collected struct {
	Items []Item
	// Automatic counts the machine-sender messages inside the window.
	Automatic int
	// Read lists every message inside the window that the lane looked at, including
	// the automatic ones and the ones already reported, so the digest can answer
	// "what did it actually read?".
	Read []MailRow
	// Settled holds the messages of requests reported earlier that were dealt
	// with (see settled) and have nothing newer: the cleanup may file them away.
	Settled []MsgRef
	// Deferred lists the requests over this run's caps (Config.MaxNew,
	// MaxPerSender). They are not judged, filed or recorded as seen, so the
	// next run inside the window takes them; the runner tells the operator.
	Deferred []MailRow
}

// Default caps on what one run takes on. An outside sender could mail the
// request address any number of fresh threads, each a model call and a Jira
// item, until the run was killed before filing anything (Prime threat
// 11583479, 2026-12-01). Oldest first, so a flood does not push back the
// requests that came before it.
//
// Which requests a run takes on when there are more than the caps allow:
// replies on a request already reported, and requests from the company's own
// staff (Config.InternalDomains, and only when the receiving server vouched
// for the From: Prime threat 15934966), go before first-time outside senders, and
// within each group the oldest go first. The per-sender cap is keyed on the
// From address, which an outside sender chooses, so a sender rotating
// addresses is bounded only by MaxNew; this ordering means such a flood can
// delay other first-time senders but not a known request or a colleague
// (Prime threat 14508215, 2026-12-03). A deferred request that would leave
// the window before the next run is marked LastChance, so the operator's
// alert names it while it can still be forwarded.
const (
	DefaultMaxNew       = 20
	DefaultMaxPerSender = 3
)

// runGap is how far the window moves between two runs: the lane runs daily.
const runGap = 24 * time.Hour

// lastChance is true when a thread whose newest message arrived at newest is
// inside this run's window (since) but will be outside the next run's.
func lastChance(newest, since time.Time) bool {
	return !newest.Before(since) && newest.Before(since.Add(runGap))
}

// ownMessages splits a thread into the messages that could be a request and
// the fleet's own automatic ones; the mailbox's own mail is in neither.
//
// Both drops need the receiving server to vouch for the sender (see
// graph.AddressedMessage.Vouched): a message carrying the fleet's signed
// header, or one from the mailbox's address or the digest sender that
// Exchange took from a signed-in sender or that passed DMARC. On the From
// header alone, anyone who got a forged From of the mailbox or of the digest
// sender delivered had their message left out before judgement and filing
// (Prime threat 14508219). A message that claims one of those senders without
// that evidence is kept, and is judged like any other.
//
// The digest may instead have its From domain listed in
// FLEET_UNAUTHENTICATED_SENDERS (graph.AddressedMessage.VouchedOrListed), for
// a tenant whose gateway hides the digest's real sender from Exchange; that
// acceptance is written to the audit trail, as in the other lanes. The
// mailbox's own address is never accepted on that list.
func ownMessages(t thread, mailbox string, isAutomatic func(from, subject string) bool) (mine, automatic thread) {
	for _, m := range t {
		switch {
		case m.SelfVerified:
		case strings.EqualFold(strings.TrimSpace(m.From), strings.TrimSpace(mailbox)) && m.Vouched():
		case isAutomatic != nil && isAutomatic(m.From, m.Subject) && m.VouchedOrListed():
			automatic = append(automatic, m)
		default:
			mine = append(mine, m)
		}
	}
	return mine, automatic
}

// alreadyReported is true when the thread was reported and nothing newer has
// arrived since it was judged: it costs nothing and is not a candidate.
func alreadyReported(mine thread, seen Seen) (SeenEntry, bool, bool) {
	pre := Request{ConversationID: mine[0].ConversationID, MessageID: mine[0].ID}
	prior, wasSeen := seen[pre.Label()]
	return prior, wasSeen, wasSeen && (prior.LastReceived.IsZero() || !mine[len(mine)-1].Received.After(prior.LastReceived))
}

// takeOrder decides which candidate threads this run takes on, by label:
// known requests and internal senders first, then the rest, oldest first in
// each group, within MaxNew in all and MaxPerSender from one From address.
func takeOrder(groups []thread, mailbox string, isAutomatic func(from, subject string) bool, seen Seen, cfg Config, since time.Time, maxNew, maxSender int) map[string]bool {
	type cand struct {
		label, sender string
		known         bool
	}
	var cands []cand
	for _, t := range groups {
		mine, _ := ownMessages(t, mailbox, isAutomatic)
		if len(mine) == 0 || mine[len(mine)-1].Received.Before(since) {
			continue
		}
		_, wasSeen, reported := alreadyReported(mine, seen)
		if reported {
			continue
		}
		sender := strings.ToLower(strings.TrimSpace(mine[0].From))
		staff := cfg.internalSender(sender)
		vouched := mine[0].Vouched()
		if staff && !vouched {
			// A From at a staff domain the receiving server did not vouch
			// for is anyone's to write, so it is not staff (Prime threat
			// 15934966): it waits with the other first-time senders, and
			// every such address at one domain shares one per-sender cap,
			// so changing the name before the @ does not buy more threads.
			sender = sender[strings.LastIndex(sender, "@"):]
		}
		pre := Request{ConversationID: mine[0].ConversationID, MessageID: mine[0].ID}
		cands = append(cands, cand{label: pre.Label(), sender: sender, known: wasSeen || (staff && vouched)})
	}
	// groups are oldest first, so a stable sort on known keeps that order inside each group.
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].known && !cands[j].known })
	take := map[string]bool{}
	taken, bySender := 0, map[string]int{}
	for _, c := range cands {
		if taken >= maxNew || bySender[c.sender] >= maxSender {
			continue
		}
		taken++
		bySender[c.sender]++
		take[c.label] = true
	}
	return take
}

// Collect finds the new supplier requests: see CollectRead. It returns the items
// and the count of automatic messages left out.
func Collect(ctx context.Context, mail Mail, src Source, p Policy, cfg Config, seen Seen, mailbox string, since time.Time, isAutomatic func(from, subject string) bool) ([]Item, int, error) {
	c, err := CollectRead(ctx, mail, src, p, cfg, seen, mailbox, since, isAutomatic)
	return c.Items, c.Automatic, err
}

// CollectRead finds the new supplier requests: threads addressed to the list that
// have a message since the given time and whose label is not in seen. Each
// thread is read whole, back to contextLookback before that time. It reads each
// thread's form through ReadForms, the only path to attachment bytes, and
// builds the model's input. It changes nothing in the mailbox.
//
// isAutomatic says whether a message is one of the fleet's own machine senders
// (the mail filter's quarantine digest): such a message is not a request and is
// left out, and the Automatic count is those inside the window so the digest
// can say how many were skipped. It decides by sender address and subject only,
// never by what a message says, so nothing a requester writes can use it; and
// it is applied only to a message the receiving server vouches for (see
// ownMessages), so a forged From cannot use it either.
//
// Read records each message inside the window (not the older ones read for
// context) with what was done with it. The mailbox's own mail is not listed.
func CollectRead(ctx context.Context, mail Mail, src Source, p Policy, cfg Config, seen Seen, mailbox string, since time.Time, isAutomatic func(from, subject string) bool) (Collected, error) {
	var out Collected
	msgs, err := mail.Addressed(ctx, since.Add(-contextLookback))
	if err != nil {
		return Collected{}, fmt.Errorf("reading the mailbox: %w", err)
	}
	row := func(m graph.AddressedMessage, label, handling string) MailRow {
		return MailRow{Label: label, Received: m.Received, From: m.From, Subject: m.Subject, Handling: handling}
	}
	maxNew, maxSender := cfg.MaxNew, cfg.MaxPerSender
	if maxNew <= 0 {
		maxNew = DefaultMaxNew
	}
	if maxSender <= 0 {
		maxSender = DefaultMaxPerSender
	}
	groups := group(msgs)
	take := takeOrder(groups, mailbox, isAutomatic, seen, cfg, since, maxNew, maxSender)
	for _, t := range groups {
		// The fleet's own mail is not a request, and neither is its quarantine digest.
		mine, auto := ownMessages(t, mailbox, isAutomatic)
		for _, m := range auto {
			if !m.Received.Before(since) {
				out.Automatic++
				out.Read = append(out.Read, row(m, "", HandledAutomatic))
			}
		}
		if len(mine) == 0 {
			continue
		}
		// Only a thread with something new in the window is a candidate; the
		// older messages are there for context, not to bring back an old thread.
		//
		// A quiet thread is still claimed for the mailbox cleanup when it was
		// reported and settled and nothing has arrived since it was judged.
		// Without this a thread was claimed only by a run that saw it inside
		// the window, so one that went quiet unclaimed - judged before claiming
		// shipped (9 Nov 2026), or on a run whose claim failed - stayed in the
		// inbox for good (12 such threads on 16 Nov). Matched by label alone,
		// so no attachment is opened; a single message with no conversation id
		// is its own thread, and buildItem's label for it is the same.
		if mine[len(mine)-1].Received.Before(since) {
			req := Request{ConversationID: mine[0].ConversationID, MessageID: mine[0].ID}
			if prior, ok := seen[req.Label()]; ok && SettledEntry(prior) &&
				!prior.LastReceived.IsZero() && !mine[len(mine)-1].Received.After(prior.LastReceived) {
				out.Settled = append(out.Settled, refs(mine)...)
			}
			continue
		}
		// The caps, before any attachment is opened. A thread reported before
		// with nothing newer costs nothing and is not counted.
		pre := Request{ConversationID: mine[0].ConversationID, MessageID: mine[0].ID}
		prior, _, reported := alreadyReported(mine, seen)
		// Reported before, with nothing newer: settled here, before buildItem,
		// so its attachments are not downloaded and parsed again on every run
		// (Prime safeguard 14145477, 2026-12-01).
		if reported {
			if SettledEntry(prior) {
				out.Settled = append(out.Settled, refs(mine)...)
			}
			for _, m := range mine {
				if !m.Received.Before(since) {
					out.Read = append(out.Read, row(m, pre.Label(), HandledReported))
				}
			}
			continue
		}
		last := lastChance(mine[len(mine)-1].Received, since)
		if !take[pre.Label()] {
			for _, m := range mine {
				if !m.Received.Before(since) {
					out.Read = append(out.Read, row(m, pre.Label(), HandledDeferred))
				}
			}
			d := row(mine[0], pre.Label(), HandledDeferred)
			d.LastChance = last
			out.Deferred = append(out.Deferred, d)
			continue
		}
		it, err := buildItem(ctx, mine, src, p, cfg)
		if err != nil {
			return Collected{}, err
		}
		it.LastChance = last
		label := it.Request.Label()
		handling := HandledNew
		// A request reported before is skipped unless a message newer than the one
		// last judged has arrived: that is new information, and it is judged again
		// (a request recorded without a last-received time is reported once only).
		if prior, ok := seen[label]; ok {
			if prior.LastReceived.IsZero() || !it.Request.LastReceived.After(prior.LastReceived) {
				handling = HandledReported
				if SettledEntry(prior) {
					out.Settled = append(out.Settled, refs(mine)...)
				}
			} else {
				handling = HandledUpdate
				it.Update, it.Prior = true, prior
			}
		}
		for _, m := range mine {
			if !m.Received.Before(since) {
				out.Read = append(out.Read, row(m, label, handling))
			}
		}
		if handling != HandledReported {
			out.Items = append(out.Items, it)
		}
	}
	return out, nil
}

// maxListingsPerThread is the most messages of one thread whose attachments
// are listed in one run. Past it the thread is reported with its form
// unreadable rather than listing on (Prime threat 14508216).
const maxListingsPerThread = 10

// messageCaused is true for a listing error the message itself causes: more
// attachments, or a bigger listing, than the lane reads. Retrying would fail
// the same way, so the thread is reported instead of the run failing.
func messageCaused(err error) bool {
	return errors.Is(err, graph.ErrTooManyAttachments) || errors.Is(err, graph.ErrResponseTooLarge)
}

// listingFailure is the reason given for a message whose attachments could not
// be listed. Fixed words: the error itself can carry a Graph URL, and this goes
// into the digest and the Jira item.
func listingFailure(err error) string {
	if errors.Is(err, graph.ErrTooManyAttachments) {
		return "not listed: more attachments than the lane lists for one message"
	}
	return "not listed: the attachment list is larger than the lane reads"
}

func buildItem(ctx context.Context, t thread, src Source, p Policy, cfg Config) (Item, error) {
	req := Request{ConversationID: t[0].ConversationID, State: StateNone}
	primary := t[0]
	var skipped []Skipped
	sawUnreadable := false
	var unreadableMsg *graph.AddressedMessage

	opened, listed := 0, 0
	for i := range t {
		m := t[i]
		if !m.HasAttachments {
			continue
		}
		// One budget for the whole thread: the per-message cap reset for every
		// message, so a long thread of unreadable attachments was downloaded
		// and parsed whole on every run (Prime safeguard 14145477).
		if opened >= maxFormsPerThread {
			break // every one opened failed to read, so sawUnreadable is set
		}
		// Listing costs a Graph call even when nothing is opened, so the
		// listings of one thread are bounded too.
		if listed >= maxListingsPerThread {
			skipped = append(skipped, Skipped{Name: "(attachments of later messages)", Reason: "not listed: too many messages with attachments in one thread"})
			sawUnreadable = true
			if unreadableMsg == nil {
				unreadableMsg = &t[i]
			}
			break
		}
		listed++
		reads, sk, err := ReadForms(ctx, src, p, m.ID)
		opened += len(reads)
		if err != nil {
			// Throttling, a 5xx, a timeout, a network error or the run's
			// deadline are not this message's doing: the run fails as before,
			// nothing is recorded as seen, and the next run tries again.
			if !messageCaused(err) {
				return Item{}, fmt.Errorf("reading the attachments of %q: %w", oneLine(m.Subject, 60), err)
			}
			// A list the message itself makes too long or too big costs this
			// thread only. One such message failed the whole collect, so no
			// digest was sent and no seen state written, run after run while
			// it stayed in the window (Prime threat 14508216). The thread is
			// reported with its form unreadable, an Unsure for a person, like
			// any other form the lane cannot read.
			skipped = append(skipped, Skipped{Name: "(attachments of one message)", Reason: listingFailure(err)})
			sawUnreadable = true
			if unreadableMsg == nil {
				unreadableMsg = &t[i]
			}
			continue
		}
		skipped = append(skipped, sk...)
		for _, r := range reads {
			if r.Err == nil {
				f := r.Form
				req.State, req.Form, primary = StateRead, &f, m
				break
			}
			sawUnreadable = true
			if unreadableMsg == nil {
				unreadableMsg = &t[i]
			}
		}
		if req.State == StateRead {
			break
		}
	}
	if req.State != StateRead {
		linked := false
		for _, m := range t {
			if linkRE.MatchString(m.BodyText) || namedFormRE.MatchString(m.BodyText) {
				linked = true
			}
		}
		switch {
		case sawUnreadable:
			req.State, primary = StateUnreadable, *unreadableMsg
		case linked:
			req.State = StateLinked
			for _, m := range t {
				if !isReply(m.Subject) {
					primary = m
					break
				}
			}
		default:
			for _, m := range t {
				if !isReply(m.Subject) {
					primary = m
					break
				}
			}
		}
	}

	req.MessageID, req.Subject, req.From, req.Received = primary.ID, primary.Subject, primary.From, primary.Received
	req.SenderVouched = primary.Vouched()
	req.LastReceived = t[len(t)-1].Received
	req.Skipped = skipped

	body := primary.BodyText
	var replies []string
	for _, m := range t {
		if m.ID == primary.ID || len(replies) >= maxReplies {
			continue
		}
		// The reply's sender as a domain, never an address: the model is told the
		// same about the thread's starter (see senderDomain).
		replies = append(replies, fmt.Sprintf("REPLY from %s: %s", senderDomain(m.From), oneLine(m.BodyText, 1000)))
		// A reply whose sender is not staff, or whose staff From the receiving
		// server does not stand behind, put words in front of the model that
		// staff did not write: a No cannot rest on them (Prime threat
		// 14508220; see judge).
		if !cfg.internalSender(m.From) || !m.Vouched() {
			req.OutsideText = true
		}
	}
	if len(replies) > 0 {
		body += "\n\n" + strings.Join(replies, "\n")
	}
	in := Input{MessageID: req.MessageID, Received: req.Received.UTC().Format(time.RFC3339),
		Sender: req.From, Subject: req.Subject, Body: body, State: req.State, Form: req.Form,
		SenderVouched: req.SenderVouched, OutsideText: req.OutsideText}
	if phrase := cfg.HoldPhrase(in); phrase != "" {
		return Item{Request: req, Held: phrase, Messages: refs(t)}, nil
	}
	return Item{Request: req, Input: Render(in, cfg), Source: in.Source(), Messages: refs(t)}, nil
}

// Tickets is what the lane needs from Jira.
type Tickets interface {
	// Find returns the item already filed for a request, in any state.
	Find(ctx context.Context, jql string) (key, url string, found bool, err error)
	// Create files one item and returns its key and link.
	Create(ctx context.Context, summary, description string, labels []string) (key, url string, err error)
	// Comment adds a comment to an existing item. The lane never closes,
	// reopens or edits an item: that stays with a person.
	Comment(ctx context.Context, key, text string) error
}

// Outcome is one request after judgement, with what happened to its item.
type Outcome struct {
	Request Request
	// Ticket is "" (none needed), "found", "created", "commented", "unchanged",
	// "would-create", "would-comment" or "error".
	Ticket string
	// Err is the reason an item could not be filed or updated.
	Err string
	// Update is true for a request reported before; Changed is true when the new
	// judgement or form state differs from the last, which is what is acted on.
	Update, Changed bool
}

// Reported says whether the digest should list this outcome: every new request,
// and an update only when something changed.
func (o Outcome) Reported() bool { return !o.Update || o.Changed }

// Finish judges every item and files or updates the Kanban items that need it.
//
// results holds the model's raw output by item index; an item with none is
// Unsure, so a model that is down turns every request into a to-do for a
// person. tickets may be nil (no Jira configured) and fileJira false (a dry
// run) - either way nothing is written. A failure on one item is recorded on
// that item and does not stop the others or the digest.
//
// A request reported before (an Update) is acted on only when its judgement or
// its form state changed: a comment is added to the item it already has, saying
// what changed. Nothing is ever closed, reopened or edited.
func Finish(ctx context.Context, items []Item, results map[int][]byte, cfg Config, tickets Tickets, project string, fileJira bool) []Outcome {
	out := make([]Outcome, 0, len(items))
	for i, it := range items {
		req := it.Request
		raw, ok := results[i]
		if it.Held != "" {
			req.Decision = HeldDecision(it.Held)
		} else if !ok || len(raw) == 0 {
			req.Decision = Decision{Verdict: Unsure,
				Reason: "No judgement was available for this request, so it needs a person.",
				Notes:  []string{"no model judgement was run"}}
		} else {
			in := Input{MessageID: req.MessageID, Sender: req.From, Subject: req.Subject, State: req.State, Form: req.Form,
				SenderVouched: req.SenderVouched, OutsideText: req.OutsideText}
			req.Decision = judgeAgainst(raw, in, it.Source, cfg)
		}

		o := Outcome{Request: req, Update: it.Update}
		if it.Update {
			o.Changed = it.Prior.Verdict != req.Decision.Verdict ||
				(it.Prior.FormState != StateRead && req.State == StateRead)
			o.Request.PriorVerdict = it.Prior.Verdict
			o.Request.TicketKey, o.Request.TicketURL = it.Prior.Ticket, it.Prior.TicketURL
		}
		switch {
		case it.Update && !o.Changed:
			o.Ticket = "unchanged"
		case it.Update && it.Prior.Ticket != "":
			o.Request.Updated = true
			switch {
			case tickets == nil || project == "":
				o.Ticket, o.Err = "error", "no Jira project is set for this lane (SUPPLIER_JIRA_PROJECT)"
			case !fileJira:
				o.Ticket = "would-comment"
			default:
				if err := tickets.Comment(ctx, it.Prior.Ticket, UpdateComment(o.Request, it.Prior, cfg)); err != nil {
					o.Ticket, o.Err = "error", "commenting on "+it.Prior.Ticket+": "+err.Error()
				} else {
					o.Ticket = "commented"
				}
			}
		default:
			o.Request.Updated = it.Update
			if req.NeedsTicket(false) {
				o.fileTicket(ctx, tickets, project, fileJira, cfg)
			}
		}
		out = append(out, o)
	}
	return out
}

// fileTicket finds the item already filed for the request or files one.
func (o *Outcome) fileTicket(ctx context.Context, tickets Tickets, project string, fileJira bool, cfg Config) {
	req := o.Request
	switch {
	case tickets == nil || project == "":
		o.Ticket, o.Err = "error", "no Jira project is set for this lane (SUPPLIER_JIRA_PROJECT)"
	case !fileJira:
		o.Ticket = "would-create"
	default:
		key, url, found, err := tickets.Find(ctx, FindJQL(project, req))
		switch {
		case err != nil:
			o.Ticket, o.Err = "error", "looking for an existing item: "+err.Error()
		case found:
			o.Ticket = "found"
			o.Request.TicketKey, o.Request.TicketURL = key, url
		default:
			key, url, err := tickets.Create(ctx, TicketSummary(req), TicketDescription(req, cfg, project), req.Labels())
			if err != nil {
				o.Ticket, o.Err = "error", "creating the item: "+err.Error()
			} else {
				o.Ticket = "created"
				o.Request.TicketKey, o.Request.TicketURL = key, url
			}
		}
	}
}

// SeenRecords is what to remember after a send: every outcome that did not
// fail. One whose item could not be filed or commented is left out, so the next
// run collects it again and tries again instead of the lane believing it done.
func SeenRecords(outs []Outcome) []SeenRecord { return SeenRecordsFor(outs, true) }

// SeenRecordsFor is SeenRecords for a run that did or did not send a digest.
//
// With no digest, an outcome the digest would have listed (Reported) is left
// out: it has not been shown to anyone, and recording it would drop it from
// every later digest. That is the thread set aside as not a supplier request, on
// a day whose only news is such threads. What is still recorded is a reply that
// changed nothing, which is quiet by design: leaving it out re-judged it, with a
// model call, every day until some other request caused a digest.
func SeenRecordsFor(outs []Outcome, digestSent bool) []SeenRecord {
	out := []SeenRecord{}
	for _, o := range outs {
		if o.Err != "" || (!digestSent && o.Reported()) {
			continue
		}
		r := o.Request
		out = append(out, SeenRecord{Label: r.Label(), Entry: SeenEntry{
			LastReceived: r.LastReceived, Verdict: r.Decision.Verdict, FormState: r.State,
			Ticket: r.TicketKey, TicketURL: r.TicketURL,
		}})
	}
	return out
}

// judgeAgainst is Judge with the evidence checked against the exact text the
// model was shown, which Collect stored, rather than a rebuild of it.
func judgeAgainst(raw []byte, in Input, source string, cfg Config) Decision {
	return judge(raw, in, source, cfg)
}

// OwnedRefs returns the messages of the requests this run dealt with, for the
// mailbox cleanup to file away: a request judged not critical, or critical or
// unsure with its item in hand, and not one that failed to file or was set
// aside. outs is Finish's result for items, in the same order.
func OwnedRefs(items []Item, outs []Outcome) []MsgRef {
	var out []MsgRef
	for i, o := range outs {
		if i >= len(items) || o.Err != "" {
			continue
		}
		if settled(o.Request.Decision.Verdict, o.Request.TicketKey) {
			out = append(out, items[i].Messages...)
		}
	}
	return out
}

// Requests returns the requests of a set of outcomes, for the digest.
func Requests(outs []Outcome) []Request {
	out := make([]Request, 0, len(outs))
	for _, o := range outs {
		if !o.Reported() {
			continue
		}
		out = append(out, o.Request)
	}
	return out
}

// Annotate fills in what each message of the list came to, from the finished
// outcomes: the verdict for a request judged now, a plain note for one reported
// earlier, one that could not be filed, or a machine sender. It returns a new
// slice, newest message first.
func Annotate(rows []MailRow, outs []Outcome) []MailRow {
	by := map[string]Outcome{}
	for _, o := range outs {
		by[o.Request.Label()] = o
	}
	res := make([]MailRow, len(rows))
	copy(res, rows)
	for i := range res {
		r := &res[i]
		switch r.Handling {
		case HandledAutomatic:
			r.Result = "Left out: automatic message from the mail filter"
			continue
		case HandledReported:
			r.Result = "Reported earlier, nothing new"
			continue
		}
		o, ok := by[r.Label]
		switch {
		case !ok:
			r.Result = "Not judged"
		case o.Err != "":
			r.Result = "Could not be filed, will be tried again"
		case o.Update && !o.Changed:
			r.Result = "New reply, judgement unchanged (" + strings.ToLower(VerdictLabel(o.Request.Decision.Verdict)) + ")"
		case o.Update:
			r.Result = "Updated: " + strings.ToLower(VerdictLabel(o.Request.Decision.Verdict))
		default:
			r.Result = VerdictLabel(o.Request.Decision.Verdict)
		}
	}
	sort.SliceStable(res, func(i, j int) bool { return res[i].Received.After(res[j].Received) })
	return res
}
