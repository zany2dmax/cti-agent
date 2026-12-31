package ssllabs

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/httpx"
)

// Invented address and hosts only: this repository is public.
const testEmail = "security@example.test"

func testClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := newClient(srv.URL+"/api/v4/", testEmail, "cti-test", httpx.New(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEveryCallCarriesTheAddressAndNeverPublishes(t *testing.T) {
	var seen []*http.Request
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Clone(context.Background()))
		switch r.URL.Path {
		case "/api/v4/info":
			_, _ = io.WriteString(w, `{"engineVersion":"2.2.0","maxAssessments":25,"currentAssessments":0,"newAssessmentCoolOff":1000}`)
		default:
			_, _ = io.WriteString(w, `{"host":"www.example.test","status":"DNS"}`)
		}
	})
	ctx := context.Background()
	if i, err := c.Info(ctx); err != nil || i.MaxAssessments != 25 || i.CoolOff() != time.Second {
		t.Fatalf("info: %+v %v", i, err)
	}
	if _, err := c.Start(ctx, "www.example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Poll(ctx, "www.example.test"); err != nil {
		t.Fatal(err)
	}
	for _, r := range seen {
		if got := r.Header.Get("email"); got != testEmail {
			t.Errorf("%s: email header %q", r.URL.Path, got)
		}
		if r.URL.Query().Has("publish") {
			t.Errorf("%s: publish was sent - it must stay at its default, off", r.URL)
		}
	}
	if q := seen[1].URL.Query(); q.Get("startNew") != "on" || q.Get("all") != "done" || q.Get("host") != "www.example.test" {
		t.Errorf("start query: %s", seen[1].URL.RawQuery)
	}
	if seen[2].URL.Query().Has("startNew") {
		t.Errorf("a poll repeated startNew, which loops the test: %s", seen[2].URL.RawQuery)
	}
}

func TestStatusCodesAreNamed(t *testing.T) {
	for code, want := range map[int]func(error) bool{429: RateLimited, 441: Unregistered, 503: Unavailable, 529: Unavailable} {
		c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_, _ = io.WriteString(w, `{"errors":[{"field":"host","message":"qp.mandatory\n"}]}`)
		})
		_, err := c.Info(context.Background())
		if !want(err) {
			t.Errorf("%d: not recognised: %v", code, err)
		}
		if strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), "host: qp.mandatory") {
			t.Errorf("%d: error text %q", code, err)
		}
	}
}

func TestRegisterPostsTheFourFieldsAndChecksSuccess(t *testing.T) {
	var got Registration
	var method, ctype string
	status := "success"
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		method, ctype = r.Method, r.Header.Get("Content-Type")
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = io.WriteString(w, `{"message":"done","status":"`+status+`"}`)
	})
	reg := Registration{FirstName: "Ada", LastName: "Example", Email: testEmail, Organization: "Example Org"}
	if _, err := c.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPost || ctype != "application/json" || got != reg {
		t.Errorf("sent %s %s %+v", method, ctype, got)
	}
	status = "failure"
	if _, err := c.Register(context.Background(), reg); err == nil {
		t.Error("a failure status was taken as success")
	}
	if _, err := c.Register(context.Background(), Registration{Email: testEmail}); err == nil ||
		!strings.Contains(err.Error(), "first name") {
		t.Errorf("missing fields: %v", err)
	}
}

func TestNewRefusesSomethingThatIsNotAnAddress(t *testing.T) {
	for _, s := range []string{"", "nobody", "a@b", "x@example.test\r\nX-Injected: 1"} {
		if _, err := New(s, ""); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestTheWorstEndpointIsTheGrade(t *testing.T) {
	h := Host{Status: "READY", Endpoints: []Endpoint{
		{Grade: "A+", StatusMessage: "Ready"}, {Grade: "B", StatusMessage: "Ready"},
		{StatusMessage: "Unable to connect to the server"},
	}}
	g, graded, total, _ := Worst(h)
	if g != "B" || graded != 2 || total != 3 {
		t.Errorf("got %s %d/%d", g, graded, total)
	}
	g, _, _, why := Worst(Host{Status: "ERROR", StatusMessage: "Unable to resolve domain name"})
	if g != "" || why != "Unable to resolve domain name" {
		t.Errorf("error host: %q %q", g, why)
	}
}

func TestOnlyAnAPasses(t *testing.T) {
	for g, want := range map[string]bool{"A+": true, "A": true, "A-": true, "B": false, "F": false, "T": false, "M": false, "": false, "Z": false} {
		if Passing(g) != want {
			t.Errorf("%q: passing %v", g, !want)
		}
	}
	if !Worse("T", "F") || !Worse("M", "F") || Worse("A", "B") {
		t.Error("T and M must rank below F, and A above B")
	}
}

// fakeAPI is an API: each host is DNS, then IN_PROGRESS, then READY.
type fakeAPI struct {
	mu        sync.Mutex
	info      Info
	infoErr   error
	starts    map[string]int
	polls     map[string]int
	startErr  map[string]error
	public    map[string]bool
	grades    map[string]string
	running   int
	maxSeen   int
	neverDone bool
}

func newFake() *fakeAPI {
	return &fakeAPI{info: Info{MaxAssessments: 25}, starts: map[string]int{}, polls: map[string]int{},
		startErr: map[string]error{}, public: map[string]bool{}, grades: map[string]string{}}
}

func (f *fakeAPI) Info(context.Context) (Info, error) { return f.info, f.infoErr }

func (f *fakeAPI) Start(_ context.Context, h string) (Host, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts[h]++
	if err := f.startErr[h]; err != nil {
		return Host{}, err
	}
	f.running++
	if f.running > f.maxSeen {
		f.maxSeen = f.running
	}
	return Host{Host: h, Status: "DNS"}, nil
}

func (f *fakeAPI) Poll(_ context.Context, h string) (Host, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.polls[h]++
	if f.neverDone || f.polls[h] < 2 {
		return Host{Host: h, Status: "IN_PROGRESS"}, nil
	}
	f.running--
	g := f.grades[h]
	if g == "" {
		g = "A"
	}
	return Host{Host: h, Status: "READY", IsPublic: f.public[h], TestTime: 1_767_139_200_000,
		Endpoints: []Endpoint{{Grade: g, StatusMessage: "Ready"}}}, nil
}

func fastOpts() Options {
	return Options{MaxConcurrent: 3, Sleep: func(ctx context.Context, d time.Duration) error { return ctx.Err() }}
}

func TestGradeStartsEachHostOnceAndKeepsWithinTheLimit(t *testing.T) {
	f := newFake()
	f.info.MaxAssessments, f.info.CurrentAssessments = 3, 1 // two free
	f.grades["b.example.test"] = "C"
	f.public["c.example.test"] = true
	hosts := []string{"a.example.test", "b.example.test", "c.example.test", "d.example.test"}
	res, sum, err := Grade(context.Background(), f, hosts, fastOpts())
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 4 || len(sum.Unreached) != 0 || sum.Stopped != "" {
		t.Fatalf("results %d, summary %+v", len(res), sum)
	}
	for _, h := range hosts {
		if f.starts[h] != 1 {
			t.Errorf("%s started %d times", h, f.starts[h])
		}
	}
	if f.maxSeen > 2 {
		t.Errorf("%d tests at once with only 2 free", f.maxSeen)
	}
	by := map[string]Result{}
	for _, r := range res {
		by[r.Host] = r
	}
	if by["b.example.test"].Grade != "C" || !by["c.example.test"].Public || by["a.example.test"].Tested.IsZero() {
		t.Errorf("results: %+v", res)
	}
}

func TestOverloadStopsNewTests(t *testing.T) {
	f := newFake()
	f.startErr["a.example.test"] = &StatusError{Code: 529}
	o := fastOpts()
	o.MaxConcurrent = 1
	res, sum, err := Grade(context.Background(), f, []string{"a.example.test", "b.example.test", "c.example.test"}, o)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sum.Stopped, "wait") || len(sum.Unreached) != 2 || f.starts["b.example.test"] != 0 {
		t.Errorf("summary %+v, starts %v", sum, f.starts)
	}
	if len(res) != 1 || !res[0].Failed {
		t.Errorf("results %+v", res)
	}
}

func TestRateLimitIsRetriedNotFatal(t *testing.T) {
	f := newFake()
	calls := 0
	api := &limitOnce{fakeAPI: f, calls: &calls}
	res, _, err := Grade(context.Background(), api, []string{"a.example.test"}, fastOpts())
	if err != nil || len(res) != 1 || res[0].Grade != "A" || calls != 2 {
		t.Errorf("res %+v err %v calls %d", res, err, calls)
	}
}

type limitOnce struct {
	*fakeAPI
	calls *int
}

func (l *limitOnce) Start(ctx context.Context, h string) (Host, error) {
	*l.calls++
	if *l.calls == 1 {
		return Host{}, &StatusError{Code: 429}
	}
	return l.fakeAPI.Start(ctx, h)
}

func TestTheBudgetLeavesTheRestUnreached(t *testing.T) {
	f := newFake()
	f.neverDone = true
	ctx, cancel := context.WithCancel(context.Background())
	polls := 0
	o := fastOpts()
	o.MaxConcurrent = 1
	o.Sleep = func(c context.Context, d time.Duration) error {
		if polls++; polls > 3 {
			cancel()
		}
		return c.Err()
	}
	res, sum, err := Grade(ctx, f, []string{"a.example.test", "b.example.test"}, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 0 || len(sum.Unreached) != 2 || sum.Stopped == "" {
		t.Errorf("res %+v sum %+v", res, sum)
	}
}

func TestInfoFailingStopsEverything(t *testing.T) {
	f := newFake()
	f.infoErr = &StatusError{Code: 441}
	if _, _, err := Grade(context.Background(), f, []string{"a.example.test"}, fastOpts()); !Unregistered(err) {
		t.Errorf("err %v", err)
	}
	if f.starts["a.example.test"] != 0 {
		t.Error("a test was started without info")
	}
}
