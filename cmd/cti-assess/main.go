// cti-assess reads the monthly compromise-assessment deck and writes the one
// email about it: the executive summary as the body and the full brief as an
// attachment, in HTML and as a PDF with the same content. Read-only against
// SharePoint; it sends nothing.
//
//	cti-assess --check
//	cti-assess --out s.html --text-out s.txt --subject-out s.subject --brief-out b.html \
//	           --brief-pdf-out b.pdf --state-out next.json --deck-dir DIR --findings-dir DIR
//	cti-assess --commit-state next.json          # after the send
//	cti-assess --file deck.pptx --out s.html ...  # a local deck, for testing
//
// It lists the assessment folder (ASSESS_DRIVE_ID, ASSESS_FOLDER) through the
// fleet's Graph app and its Sites.Selected grant, and picks the newest final
// .pptx that is new, or changed since the lane last mailed one (by drive item
// and content tag). Drafts are left alone. It downloads that deck to --deck-dir,
// parses it (internal/assess/deck), checks it against itself
// (internal/assess/validate), asks the model about any slide the parser could
// not read (ASSESS_MODEL; unset means none is asked), sets each number beside
// what CrowdStrike says now (internal/assess/live), scores the findings
// (internal/assess/rank), has the model choose the top list from the best of
// them (internal/assess/judge; without ASSESS_MODEL, or when it fails, the
// score's order stands) and renders the email (internal/assess/render).
// CrowdStrike failing, or not being set up, never stops the email: it says
// which numbers were not checked and why.
//
// An empty --subject-out means there is nothing new to send. run-assess hands
// the files to cti-mailer, then runs --commit-state, so a deck counts as
// mailed only once the email went out.
//
// Credentials: TENANT_ID, CLIENT_ID and CLIENT_SECRET (the fleet's Graph app),
// and optionally FALCON_BASE_URL, FALCON_CLIENT_ID and FALCON_CLIENT_SECRET
// (the fleet's read-only CrowdStrike API client).
// Settings in assess.env: ASSESS_DRIVE_ID, ASSESS_FOLDER, ASSESS_TOP_N
// (default 10), ASSESS_ASSESSOR (the name shown for the assessor, default
// "Assessor"), ASSESS_MODEL and CLAUDE_BIN.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/assess/airead"
	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/assess/judge"
	"github.com/zany2dmax/cti-agent/internal/assess/live"
	"github.com/zany2dmax/cti-agent/internal/assess/rank"
	"github.com/zany2dmax/cti-agent/internal/assess/render"
	"github.com/zany2dmax/cti-agent/internal/assess/source"
	"github.com/zany2dmax/cti-agent/internal/assess/ticket"
	"github.com/zany2dmax/cti-agent/internal/assess/validate"
	"github.com/zany2dmax/cti-agent/internal/emailkit"
	"github.com/zany2dmax/cti-agent/internal/falcon"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/graph"
	"github.com/zany2dmax/cti-agent/internal/modelcall"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/statefile"
)

const (
	exitOK    = 0
	exitErr   = 1
	exitUsage = 2
)

func main() { os.Exit(run(os.Args[1:])) }

func logf(format string, a ...any) { fmt.Fprintf(os.Stderr, "[assess] "+format+"\n", a...) }

func die(format string, a ...any) int {
	logf("error  : "+format, a...)
	return exitErr
}

type options struct {
	out, textOut, subjectOut, briefOut, briefPDFOut, briefNameOut string
	statePath, stateOut                                           string
	deckDir, findingsDir                                          string
	ticketsOut, reportOut, reportIn                               string
	file                                                          string
	driveID, folder, assessor, model                              string
	topN                                                          int
}

func run(args []string) int {
	fs := flag.NewFlagSet("cti-assess", flag.ContinueOnError)
	check := fs.Bool("check", false, "list the assessment folder and say which deck a run would read; read and send nothing")
	file := fs.String("file", "", "read this local .pptx instead of SharePoint (for testing); records nothing")
	out := fs.String("out", "", "write the email's HTML body here")
	textOut := fs.String("text-out", "", "write the email's plain-text body here")
	subjectOut := fs.String("subject-out", "", "write the subject here; left empty when there is nothing new to send")
	briefOut := fs.String("brief-out", "", "write the full brief (the attachment, HTML) here")
	briefPDFOut := fs.String("brief-pdf-out", "", "write the same brief as a PDF here, for readers who cannot open the HTML one (optional)")
	briefNameOut := fs.String("brief-name-out", "", "write the attachment's file name here (assessment-brief-YYYY-MM.html)")
	stateFile := fs.String("state", "", "the record of decks dealt with (default $FLEET_HOME/state/assess/processed.json)")
	stateOut := fs.String("state-out", "", "write the record this run leads to here, for --commit-state after the send")
	commitState := fs.String("commit-state", "", "replace the record with this --state-out file (validated), after the send; then exit")
	deckDir := fs.String("deck-dir", "", "keep the downloaded deck here (0600; default $FLEET_HOME/state/assess/decks)")
	findingsDir := fs.String("findings-dir", "", "write the parsed findings (findings-<item>.json) here (default the state file's folder)")
	ticketsOut := fs.String("tickets-out", "", "write the top list here for cti-jira --assess-tickets; the email then shows each action's ticket, not a preview")
	reportOut := fs.String("report-out", "", "keep what the email was made from here, for --stamp-tickets")
	reportIn := fs.String("report-in", "", "with --stamp-tickets: the --report-out file")
	stampTickets := fs.String("stamp-tickets", "", "write the email's files again from --report-in with the tickets in this cti-jira --ref-out file, then exit")
	topN := fs.Int("top", 0, "how many actions the top list holds (default ASSESS_TOP_N, else 10)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() > 0 {
		logf("error  : unexpected argument %q", safelog.LineMax(fs.Arg(0), 60))
		return exitUsage
	}
	fleetenv.Load()
	o := options{out: *out, textOut: *textOut, subjectOut: *subjectOut, briefOut: *briefOut, briefPDFOut: *briefPDFOut, briefNameOut: *briefNameOut,
		statePath: *stateFile, stateOut: *stateOut, deckDir: *deckDir, findingsDir: *findingsDir, file: *file,
		ticketsOut: *ticketsOut, reportOut: *reportOut, reportIn: *reportIn,
		driveID: strings.TrimSpace(os.Getenv("ASSESS_DRIVE_ID")), folder: strings.TrimSpace(os.Getenv("ASSESS_FOLDER")),
		assessor: strings.TrimSpace(os.Getenv("ASSESS_ASSESSOR")), model: strings.TrimSpace(os.Getenv("ASSESS_MODEL")), topN: *topN}
	if *stampTickets != "" {
		return doStamp(o, *stampTickets)
	}
	if o.topN == 0 {
		o.topN = 10
		if v := strings.TrimSpace(os.Getenv("ASSESS_TOP_N")); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 50 {
				return die("ASSESS_TOP_N %q is not a number from 1 to 50", safelog.LineMax(v, 20))
			}
			o.topN = n
		}
	}
	if o.topN < 1 || o.topN > 50 {
		logf("error  : --top must be from 1 to 50")
		return exitUsage
	}
	home := strings.TrimSpace(os.Getenv("FLEET_HOME"))
	if o.statePath == "" {
		if home == "" {
			return die("FLEET_HOME is not set, so the state file cannot be found (or pass --state)")
		}
		o.statePath = filepath.Join(home, "state", "assess", "processed.json")
	}
	if o.deckDir == "" {
		o.deckDir = filepath.Join(filepath.Dir(o.statePath), "decks")
	}
	if o.findingsDir == "" {
		o.findingsDir = filepath.Dir(o.statePath)
	}
	if *commitState != "" {
		return doCommit(*commitState, o.statePath)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if *check {
		return doCheck(ctx, o)
	}
	if o.out == "" || o.textOut == "" || o.subjectOut == "" || o.briefOut == "" || (o.file == "" && o.stateOut == "") {
		logf("error  : --out, --text-out, --subject-out, --brief-out and --state-out are all required (or --check, --commit-state, or --file without --state-out)")
		return exitUsage
	}
	return doReport(ctx, o)
}

// newDrive is the Graph client; tests put a fake here.
var newDrive = graphClient

func graphClient() (source.Drive, error) {
	tenant, id, secret := fleetenv.Secret("TENANT_ID"), fleetenv.Secret("CLIENT_ID"), fleetenv.Secret("CLIENT_SECRET")
	if strings.TrimSpace(tenant) == "" || strings.TrimSpace(id) == "" || secret == "" {
		return nil, errors.New("TENANT_ID, CLIENT_ID and CLIENT_SECRET must all be stored (sudo cti-agent-secrets set NAME); " +
			"they are the fleet's Graph app")
	}
	return graph.New(tenant, id, secret), nil
}

func (o options) needFolder() error {
	if o.driveID == "" || o.folder == "" {
		return errors.New("ASSESS_DRIVE_ID and ASSESS_FOLDER must both be set in assess.env")
	}
	return nil
}

// doCheck proves the folder can be listed and says what a run would do.
func doCheck(ctx context.Context, o options) int {
	if err := o.needFolder(); err != nil {
		return die("%s", err)
	}
	g, err := newDrive()
	if err != nil {
		return die("%s", err)
	}
	items, err := g.DriveFolderChildren(ctx, o.driveID, o.folder)
	if err != nil {
		return die("could not list the assessment folder: %s", safelog.Line(err.Error()))
	}
	p, err := source.Load(o.statePath, time.Now())
	if err != nil {
		return die("the record of decks is unreadable: %s", safelog.Line(err.Error()))
	}
	pk := source.Choose(items, p)
	logf("folder : %d entries, %d final decks", len(items), pk.Finals)
	for _, it := range pk.Older {
		logf("older  : %s changed but is older than the last deck mailed - a run would not mail it", safelog.LineMax(it.Name, 120))
	}
	if pk.Deck == nil {
		logf("next   : nothing new - a run would send nothing")
	} else {
		logf("next   : a run would read %s (%d bytes), skipping %d older new deck(s)",
			safelog.LineMax(pk.Deck.Name, 120), pk.Deck.Size, len(pk.Skipped))
	}
	if bad := checkFalcon(ctx); bad != "" {
		return die("CrowdStrike cannot be read (%s) - a run would still mail, and say what was not checked", bad)
	}
	if o.model == "" {
		logf("ranking: ASSESS_MODEL is not set - a run would rank by points alone")
	} else {
		logf("ranking: a run would ask the model %s", safelog.LineMax(o.model, 60))
	}
	logf("check OK")
	return exitOK
}

// doReport reads one deck and writes the email's files.
func doReport(ctx context.Context, o options) int {
	now := time.Now()
	for _, p := range []string{o.out, o.textOut, o.subjectOut, o.briefOut, o.briefPDFOut, o.briefNameOut} {
		if p != "" {
			if err := writePrivate(p, nil); err != nil {
				return die("%s", safelog.Line(err.Error()))
			}
		}
	}
	var (
		data     []byte
		name     string
		deckURL  string
		pk       source.Pick
		prev     *deck.Deck
		record   source.Processed
		findings string
	)
	if o.file != "" {
		b, err := os.ReadFile(o.file) // #nosec G304 -- a deck the operator named with --file, for testing
		if err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
		data, name = b, filepath.Base(o.file)
	} else {
		if err := o.needFolder(); err != nil {
			return die("%s", err)
		}
		var err error
		if record, err = source.Load(o.statePath, now); err != nil {
			return die("the record of decks is unreadable, so nothing was read (a guess would mail old decks again): %s",
				safelog.Line(err.Error()))
		}
		g, err := newDrive()
		if err != nil {
			return die("%s", err)
		}
		items, err := g.DriveFolderChildren(ctx, o.driveID, o.folder)
		if err != nil {
			return die("could not list the assessment folder: %s", safelog.Line(err.Error()))
		}
		pk = source.Choose(items, record)
		for _, it := range pk.Older {
			logf("WARNING: %s changed but is older than the last deck mailed - not mailed again", safelog.LineMax(it.Name, 120))
		}
		if pk.Deck == nil {
			logf("deck   : nothing new in the folder (%d final decks) - no email", pk.Finals)
			return exitOK
		}
		logf("deck   : %s, skipping %d older new deck(s)", safelog.LineMax(pk.Deck.Name, 120), len(pk.Skipped))
		if data, _, err = source.Download(ctx, g, o.driveID, *pk.Deck, o.deckDir); err != nil {
			return die("could not download the deck: %s", safelog.Line(err.Error()))
		}
		name = pk.Deck.Name
		// SharePoint's own address opens the deck for editing: a reader wants to read.
		deckURL = ticket.SafeDeckURL(strings.Replace(pk.Deck.WebURL, "action=edit", "action=view", 1))
		if deckURL == "" {
			logf("WARNING: SharePoint gave no usable address for the deck - the email has no link to it")
		}
		if last, ok := record.LastOther(pk.Deck.ID); ok && last.Findings != "" {
			var pd deck.Deck
			if err := statefile.Read(filepath.Join(filepath.Dir(o.statePath), last.Findings), &pd, statefile.Options{MaxBytes: 32 << 20}); err != nil {
				logf("WARNING: last month's findings are unreadable, so there is no comparison: %s", safelog.Line(err.Error()))
			} else {
				prev = &pd
			}
		}
	}

	slides, err := deck.ReadSlides(data)
	if err != nil {
		return die("the deck could not be read: %s", safelog.Line(err.Error()))
	}
	d := deck.Parse(slides)
	logf("parsed : %s", d)
	if o.model != "" {
		if res, ok := fillByAI(ctx, o, &d); ok {
			logf("ai     : %d slide(s) asked, %d read, %d item(s) refused by the checks; %s", res.Asked, res.Read, res.Dropped, res.Usage)
			for _, e := range res.Errors {
				logf("WARNING: ai: %s", safelog.Line(e))
			}
		}
	}
	compared, why := compare(ctx, d, now)
	problems := validate.Check(d)
	cs, leads := rank.Rank(d)
	cs = withReadings(cs, compared)
	choice, choiceWhy, err := chooseOnce(ctx, o, pk.Deck, d, cs, compared)
	if err != nil {
		return die("could not keep the top list, so no ticket is filed from it: %s", safelog.Line(err.Error()))
	}

	if o.file == "" {
		findings = "findings-" + pk.Deck.ID + ".json"
		if err := statefile.Write(filepath.Join(o.findingsDir, findings), d, statefile.Options{MaxBytes: 32 << 20, DirMode: 0o700}); err != nil {
			return die("could not write the findings: %s", safelog.Line(err.Error()))
		}
	}

	org := emailkit.Org()
	in := render.Input{Deck: d, Prev: prev, Problems: problems, Candidates: cs, Leads: leads, TopN: o.topN,
		Live: compared, LiveWhy: why, Choice: choice, ChoiceWhy: choiceWhy,
		FileName: name, DeckURL: deckURL, Tickets: o.ticketsOut != "", Assessor: o.assessor, Org: org, Generated: now,
		Credit:     emailkit.Credit(org, "cti-assess", "cti-agent assess lane"),
		CreditText: emailkit.CreditText(org, "cti-assess", "cti-agent assess lane")}
	if o.ticketsOut != "" {
		tf := render.Tickets(in)
		if err := ticket.Write(o.ticketsOut, tf); err != nil {
			// A ticket failure never stops the email. The list goes out as a
			// preview, so the email does not promise tickets nobody files.
			logf("WARNING: could not write the tickets file, so no ticket is filed this run and the email says so: %s", safelog.Line(err.Error()))
			_ = os.Remove(o.ticketsOut) // nothing older for cti-jira to act on
			in.Tickets = false
		} else {
			logf("tickets: %d action(s) for cti-jira", len(tf.Actions))
		}
	}
	if o.reportOut != "" {
		if err := statefile.Write(o.reportOut, in, statefile.Options{MaxBytes: maxReport}); err != nil {
			return die("could not keep the report's input: %s", safelog.Line(err.Error()))
		}
	}
	if o.stateOut != "" && o.file == "" {
		next := source.Next(record, pk, findings, now)
		if err := source.Save(o.stateOut, next, now); err != nil {
			return die("could not write the next record: %s", safelog.Line(err.Error()))
		}
	}
	if err := writeReport(o, in); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	logf("subject: %s", safelog.Line(render.Subject(in)))
	logf("report : %d problem(s), %d candidate(s), %d lead(s)", len(problems), len(cs), len(leads))
	return exitOK
}

// maxReport bounds the --report-out file: the parsed deck and the readings.
const maxReport = 64 << 20

// doStamp writes the email's files again with each action's ticket. The report
// is the run's own, so nothing is read or ranked twice, and the model's list
// is the one the tickets were filed from. A refs file that is missing or
// unreadable is not fatal: every ticket then reads "status unavailable".
func doStamp(o options, refsPath string) int {
	if o.reportIn == "" || o.out == "" || o.textOut == "" || o.briefOut == "" {
		logf("error  : --stamp-tickets needs --report-in, --out, --text-out and --brief-out")
		return exitUsage
	}
	var in render.Input
	if err := statefile.Read(o.reportIn, &in, statefile.Options{MaxBytes: maxReport}); err != nil {
		return die("the report's input is unreadable: %s", safelog.Line(err.Error()))
	}
	refs, err := ticket.ReadRefs(refsPath)
	if err != nil {
		logf("WARNING: what happened to the tickets is unreadable: %s", safelog.Line(err.Error()))
	} else {
		in.Refs = refs.Actions
	}
	if err := writeReport(o, in); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	logf("tickets: %d put in the report", len(in.Refs))
	return exitOK
}

// writeReport writes the email's files. A path left out is skipped.
func writeReport(o options, in render.Input) error {
	files := []struct{ path, body string }{
		{o.out, render.HTML(in)}, {o.textOut, render.Text(in)}, {o.briefOut, render.Brief(in)},
		{o.briefPDFOut, briefPDF(o, in)},
		{o.briefNameOut, render.BriefName(in) + "\n"}, {o.subjectOut, render.Subject(in) + "\n"},
	}
	for _, f := range files { // the subject last: its presence means "send"
		if f.path == "" {
			continue
		}
		if err := writePrivate(f.path, []byte(f.body)); err != nil {
			return err
		}
	}
	return nil
}

// briefPDF is the PDF of the brief, "" when none was asked for. It is a copy
// for convenience, so a fault in it costs the PDF and never the email.
func briefPDF(o options, in render.Input) (pdf string) {
	if o.briefPDFOut == "" {
		return ""
	}
	defer func() {
		if r := recover(); r != nil {
			logf("WARNING: the PDF of the brief could not be made, only the HTML goes out: %s", safelog.LineMax(fmt.Sprint(r), 200))
			pdf = ""
		}
	}()
	return string(render.BriefPDF(in))
}

// falconClient is what the lane uses of the CrowdStrike client.
type falconClient interface {
	live.Reader
	RunProbe(context.Context, falcon.Probe) falcon.ProbeResult
	Revoke(context.Context) error
}

// newFalcon is the CrowdStrike client, nil when none is set up; tests put a
// fake here.
var newFalcon = crowdStrike

func crowdStrike() (falconClient, error) {
	base, id, secret := fleetenv.Secret("FALCON_BASE_URL"), fleetenv.Secret("FALCON_CLIENT_ID"), fleetenv.Secret("FALCON_CLIENT_SECRET")
	if strings.TrimSpace(base) == "" && strings.TrimSpace(id) == "" && strings.TrimSpace(secret) == "" {
		return nil, nil
	}
	c, err := falcon.New(base, id, secret)
	if err != nil {
		return nil, err
	}
	return c, nil
}

const (
	noFalcon = "no CrowdStrike API client is stored on this host"
	// liveTime bounds the CrowdStrike reads, so a slow API costs the
	// comparison and not the email.
	liveTime = 5 * time.Minute
)

// compare sets the deck's numbers beside CrowdStrike's, or says why not.
func compare(ctx context.Context, d deck.Deck, now time.Time) (*live.Result, string) {
	c, err := newFalcon()
	if err != nil {
		why := safelog.LineMax(err.Error(), 200)
		logf("WARNING: crowdstrike: %s - the numbers are not checked", why)
		return nil, "the CrowdStrike API client's settings are not usable"
	}
	if c == nil {
		logf("falcon : %s - the numbers are not checked", noFalcon)
		return nil, noFalcon
	}
	defer revoke(c)
	lctx, cancel := context.WithTimeout(ctx, liveTime)
	defer cancel()
	s := live.Read(lctx, c, now)
	for src, e := range s.Detail {
		logf("WARNING: crowdstrike: %s: %s", src, e)
	}
	r := live.Compare(d, s)
	t := r.Tally()
	logf("falcon : %d same, %d higher, %d lower, %d still failing, %d passing, %d approximate; %d not measured, %d not matched, %d not comparable, %d no source, %d not read",
		t[live.Same], t[live.Higher], t[live.Lower], t[live.Failing], t[live.Passing], t[live.Approximate],
		t[live.NotMeasured], t[live.NotMatched], t[live.NotComparable], t[live.NoSource], t[live.NotRead])
	return r, ""
}

// revoke ends the token; the context is its own, since the run's may be over.
func revoke(c falconClient) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := c.Revoke(ctx); err != nil {
		logf("WARNING: crowdstrike: could not end the token (it expires in 30 minutes): %s", safelog.Line(err.Error()))
	}
}

// checkFalcon tries each read the comparison needs. No client is fine: the
// comparison is optional. It returns what failed, "" for nothing.
func checkFalcon(ctx context.Context) string {
	c, err := newFalcon()
	if err != nil {
		logf("falcon : %s", safelog.Line(err.Error()))
		return "the API client's settings"
	}
	if c == nil {
		logf("falcon : %s - a run would mail the deck's numbers unchecked", noFalcon)
		return ""
	}
	defer revoke(c)
	var bad []string
	for _, p := range falcon.PostureProbes {
		r := c.RunProbe(ctx, p)
		if r.Result != falcon.ProbeOK {
			bad = append(bad, p.Scope)
			logf("falcon : %s %s: %s", r.Result, p.Scope, safelog.Line(r.Detail))
			continue
		}
		logf("falcon : ok %s", p.Scope)
	}
	return strings.Join(bad, ", ")
}

func fillByAI(ctx context.Context, o options, d *deck.Deck) (airead.Result, bool) {
	needed := false
	for _, u := range d.Unread {
		if u.Slide > 0 && strings.Contains(u.Reason, "no lettered item") {
			needed = true
		}
	}
	if !needed {
		return airead.Result{}, false
	}
	mc, err := newModel(o.model, airead.Instructions, 90*time.Second)
	if err != nil {
		logf("WARNING: ai: no trusted claude CLI (%s) - the unread slides stay unread", safelog.Line(err.Error()))
		return airead.Result{}, false
	}
	return airead.Fill(ctx, mc, d), true
}

// newModel is one locked-down model call; tests put a fake here.
var newModel = func(model, instructions string, timeout time.Duration) (judge.Runner, error) {
	bin, err := modelcall.FindTrusted(os.Getenv("CLAUDE_BIN"))
	if err != nil {
		return nil, err
	}
	return modelcall.ModelCall{Bin: bin, Model: model, ModelVar: "ASSESS_MODEL", Instructions: instructions,
		Timeout: timeout, MaxInput: 32 << 10}, nil
}

// withReadings adds to the points what only CrowdStrike knows.
func withReadings(cs []rank.Candidate, r *live.Result) []rank.Candidate {
	if r == nil || r.Vulns == nil {
		return cs
	}
	return rank.WithExploited(cs, r.Vulns.KEV)
}

// chooseTime bounds the ranking call: past it the points' order stands.
const chooseTime = 2 * time.Minute

// choose has the model choose the top list, or says in words fit for the
// email why the points' order stands. It never stops the email.
func choose(ctx context.Context, o options, d deck.Deck, cs []rank.Candidate, r *live.Result) (*judge.Choice, string) {
	if o.model == "" {
		logf("ranking: by points (ASSESS_MODEL is not set)")
		return nil, "no AI model is set"
	}
	mc, err := newModel(o.model, judge.Instructions, chooseTime)
	if err != nil {
		logf("WARNING: ranking: by points: no trusted claude CLI (%s)", safelog.Line(err.Error()))
		return nil, "the AI could not be run"
	}
	pool, _ := judge.Pool(rank.Group(cs), r)
	c, err := judge.Ask(ctx, mc, pool, cs, r, o.topN, d.ReportDate+d.CurrentPull)
	for _, n := range c.Notes {
		logf("ranking: %s", safelog.Line(n))
	}
	switch {
	case errors.Is(err, judge.ErrNoChoice):
		logf("ranking: by points: %s", err)
		return nil, err.Error()
	case errors.Is(err, judge.ErrRefused):
		logf("WARNING: ranking: by points: %s; %s", safelog.LineMax(err.Error(), 300), c.Usage)
		return nil, "the AI refused the deck's text, which may hold a line meant to steer it"
	case err != nil:
		logf("WARNING: ranking: by points: %s; %s", safelog.Line(err.Error()), c.Usage)
		return nil, "the AI gave no usable answer"
	}
	logf("ranking: by AI, %d places, %d note(s); %s", len(c.Picks), len(c.Notes), c.Usage)
	return &c, ""
}

// keptChoice is the top list made for one deck.
type keptChoice struct {
	Tag    string        `json:"tag"` // the deck's content tag
	TopN   int           `json:"top_n"`
	Choice *judge.Choice `json:"choice"` // nil: by points
	Why    string        `json:"why,omitempty"`
}

// chooseOnce keeps the list once tickets come from it. They are filed before
// the email, so when the send fails the next run does it all again, and a
// model asked twice can answer twice: that would file extra tickets.
func chooseOnce(ctx context.Context, o options, it *graph.DriveItem, d deck.Deck, cs []rank.Candidate, r *live.Result) (*judge.Choice, string, error) {
	if o.ticketsOut == "" || it == nil {
		c, why := choose(ctx, o, d, cs, r)
		return c, why, nil
	}
	path := filepath.Join(o.findingsDir, "choice-"+it.ID+".json")
	tag := it.CTag
	if tag == "" {
		tag = it.ETag
	}
	var k keptChoice
	switch err := statefile.Read(path, &k, statefile.Options{MaxBytes: 1 << 20}); {
	case err == nil && k.Tag == tag && k.TopN == o.topN:
		logf("ranking: the list an earlier run made for this deck, not asked again")
		return k.Choice, k.Why, nil
	case err != nil && !errors.Is(err, os.ErrNotExist):
		logf("WARNING: ranking: the list kept for this deck is unreadable, so it is made again: %s", safelog.Line(err.Error()))
	}
	k = keptChoice{Tag: tag, TopN: o.topN}
	k.Choice, k.Why = choose(ctx, o, d, cs, r)
	return k.Choice, k.Why, statefile.Write(path, k, statefile.Options{MaxBytes: 1 << 20, DirMode: 0o700})
}

func doCommit(from, to string) int {
	now := time.Now()
	if _, err := os.Stat(from); err != nil {
		return die("--commit-state %s: %s", safelog.Line(from), safelog.Line(err.Error()))
	}
	p, err := source.Load(from, now)
	if err != nil {
		return die("--commit-state %s: %s", safelog.Line(from), safelog.Line(err.Error()))
	}
	if err := source.Save(to, p, now); err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	logf("state  : %d deck record(s)", len(p.Files))
	return exitOK
}

// writePrivate writes a file 0600, creating it if need be.
func writePrivate(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- operator-supplied output path
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
