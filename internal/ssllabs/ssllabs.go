// Package ssllabs is a small client for the Qualys SSL Labs API, version 4:
// register an address once, then grade a list of hosts.
//
// # WHAT IT SENDS, AND WHERE
//
// Only to api.ssllabs.com, fixed here and not configurable, over the fleet's
// HTTPS client (internal/httpx). Every call but register carries the
// registered address in the `email` header; SSL Labs has no other credential.
// The address is a setting on the box (the AppSec lane's), never in this
// repository, which is public.
//
// # NEVER PUBLISHED
//
// `publish` is never sent, so it stays at its default, off. A result that
// still comes back with isPublic true is reported as a fault by the caller:
// a grade on the public boards is a list of our hosts and their weaknesses.
//
// # BEING A GOOD CLIENT
//
// The API's own advice, followed: `info` first to learn the limits;
// `startNew=on` exactly once per host, then polling without it (repeating it
// loops the test); 5 seconds between polls until the test is under way, 10
// after; few tests at once; the cool-off between new tests; 429 means slow
// down, and 503 or 529 mean stop starting tests for a while.
package ssllabs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/httpx"
)

// BaseURL is the production API. Not a setting: the one place the address is
// ever sent is the service it was registered with.
const BaseURL = "https://api.ssllabs.com/api/v4/"

// maxBody caps every response. A finished assessment with all=done is tens of
// kilobytes per endpoint; a host with many endpoints stays well under this.
const maxBody = 4 << 20

// Client talks to the API for one registered address.
type Client struct {
	email string
	base  string
	ua    string
	http  *http.Client
}

var emailShape = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)

// ValidEmail says whether s looks like an address the API could accept.
// SSL Labs itself refuses free-mail providers; that is its check, not ours.
func ValidEmail(s string) bool { return emailShape.MatchString(strings.TrimSpace(s)) }

// New is a client for the registered address email. userAgent may be empty.
func New(email, userAgent string) (*Client, error) {
	return newClient(BaseURL, email, userAgent, httpx.New(60*time.Second))
}

// newClient is New against another base, for tests (an httptest server).
func newClient(base, email, userAgent string, hc *http.Client) (*Client, error) {
	email = strings.TrimSpace(email)
	if !ValidEmail(email) {
		return nil, errors.New("the SSL Labs address is not an email address")
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	return &Client{email: email, base: base, ua: strings.TrimSpace(userAgent), http: hc}, nil
}

// StatusError is a response other than 200.
type StatusError struct {
	Code int
	// Msg is the API's own error text, one line and bounded, or "".
	Msg string
}

func (e *StatusError) Error() string {
	what := map[int]string{
		400: "the request was refused as invalid",
		429: "too many requests or new tests too fast",
		441: "the address is not registered with SSL Labs - run cti-appscan --ssllabs-register",
		500: "SSL Labs had an internal error",
		503: "SSL Labs is unavailable (maintenance)",
		529: "SSL Labs is overloaded",
	}[e.Code]
	if what == "" {
		what = "unexpected response"
	}
	s := fmt.Sprintf("SSL Labs answered %d: %s", e.Code, what)
	if e.Msg != "" {
		s += " (" + e.Msg + ")"
	}
	return s
}

// Unavailable says the service asked clients to stay away for a while (503,
// 529): start no new test this run.
func Unavailable(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && (se.Code == 503 || se.Code == 529)
}

// RateLimited is 429: too fast or too many at once.
func RateLimited(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == 429
}

// Unregistered is 441: the address was never registered (or was refused).
func Unregistered(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == 441
}

// Info is the API's state for this client.
type Info struct {
	EngineVersion      string `json:"engineVersion"`
	CriteriaVersion    string `json:"criteriaVersion"`
	MaxAssessments     int    `json:"maxAssessments"`
	CurrentAssessments int    `json:"currentAssessments"`
	// NewAssessmentCoolOff is in milliseconds.
	NewAssessmentCoolOff int64    `json:"newAssessmentCoolOff"`
	Messages             []string `json:"messages"`
}

// CoolOff is NewAssessmentCoolOff as a duration.
func (i Info) CoolOff() time.Duration {
	return time.Duration(i.NewAssessmentCoolOff) * time.Millisecond
}

// Host is one assessment: a hostname and every server (IP) behind it.
type Host struct {
	Host          string     `json:"host"`
	Port          int        `json:"port"`
	Protocol      string     `json:"protocol"`
	IsPublic      bool       `json:"isPublic"`
	Status        string     `json:"status"` // DNS, ERROR, IN_PROGRESS, READY
	StatusMessage string     `json:"statusMessage"`
	StartTime     int64      `json:"startTime"` // ms since 1970
	TestTime      int64      `json:"testTime"`  // ms since 1970
	Endpoints     []Endpoint `json:"endpoints"`
}

// Done says the assessment has finished, well or not.
func (h Host) Done() bool { return h.Status == "READY" || h.Status == "ERROR" }

// Tested is when the assessment finished, or the zero time.
func (h Host) Tested() time.Time {
	if h.TestTime <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(h.TestTime).UTC()
}

// Endpoint is one server behind the host.
type Endpoint struct {
	IPAddress         string `json:"ipAddress"`
	ServerName        string `json:"serverName"`
	StatusMessage     string `json:"statusMessage"` // "Ready" when graded
	Grade             string `json:"grade"`
	GradeTrustIgnored string `json:"gradeTrustIgnored"`
	HasWarnings       bool   `json:"hasWarnings"`
	IsExceptional     bool   `json:"isExceptional"`
}

// Registration is the register call's body. Every field is required.
type Registration struct {
	FirstName    string `json:"firstName"`
	LastName     string `json:"lastName"`
	Email        string `json:"email"`
	Organization string `json:"organization"`
}

// Check says what is missing, or "".
func (r Registration) Check() string {
	var miss []string
	for _, f := range []struct{ name, v string }{
		{"first name", r.FirstName}, {"last name", r.LastName},
		{"email", r.Email}, {"organization", r.Organization},
	} {
		if strings.TrimSpace(f.v) == "" {
			miss = append(miss, f.name)
		}
	}
	if len(miss) > 0 {
		return "missing " + strings.Join(miss, ", ")
	}
	if !ValidEmail(r.Email) {
		return "the email is not an email address"
	}
	return ""
}

// RegisterResult is what the register call answered.
type RegisterResult struct {
	Message string `json:"message"`
	Status  string `json:"status"` // "success" or "failure"
}

// Register registers the address. Once per address, by hand.
func (c *Client) Register(ctx context.Context, r Registration) (RegisterResult, error) {
	var out RegisterResult
	if why := r.Check(); why != "" {
		return out, errors.New("registration: " + why)
	}
	body, err := json.Marshal(r)
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"register", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := c.do(req, &out); err != nil {
		return out, err
	}
	if !strings.EqualFold(strings.TrimSpace(out.Status), "success") {
		return out, fmt.Errorf("SSL Labs refused the registration: %s", oneLine(out.Message))
	}
	return out, nil
}

// Info reads the API's limits for this address.
func (c *Client) Info(ctx context.Context) (Info, error) {
	var out Info
	err := c.get(ctx, "info", nil, &out)
	return out, err
}

// Start begins a new assessment of host. Call it once per host per run; poll
// with Poll after that.
func (c *Client) Start(ctx context.Context, host string) (Host, error) {
	return c.analyze(ctx, host, true)
}

// Poll reads an assessment's progress without starting one.
func (c *Client) Poll(ctx context.Context, host string) (Host, error) {
	return c.analyze(ctx, host, false)
}

func (c *Client) analyze(ctx context.Context, host string, start bool) (Host, error) {
	var out Host
	q := url.Values{}
	q.Set("host", host)
	q.Set("all", "done")
	if start {
		q.Set("startNew", "on")
	}
	err := c.get(ctx, "analyze", q, &out)
	return out, err
}

func (c *Client) get(ctx context.Context, path string, q url.Values, v any) error {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("email", c.email)
	return c.do(req, v)
}

func (c *Client) do(req *http.Request, v any) error {
	req.Header.Set("Accept", "application/json")
	if c.ua != "" {
		req.Header.Set("User-Agent", c.ua)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// The URL is ours and carries no secret, but say only the service.
		return fmt.Errorf("SSL Labs unreachable: %w", unwrapURL(err))
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := httpx.ReadBody(resp.Body, maxBody)
	if err != nil {
		return fmt.Errorf("SSL Labs response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return &StatusError{Code: resp.StatusCode, Msg: errorText(b)}
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("SSL Labs response does not parse: %w", err)
	}
	return nil
}

// unwrapURL drops *url.Error's "Get <url>:" prefix: the URL holds the host
// being tested, which the caller already names.
func unwrapURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// errorText is the API's {"errors":[{"field":..,"message":..}]} as one line.
func errorText(b []byte) string {
	var e struct {
		Errors []struct {
			Field   string `json:"field"`
			Message string `json:"message"`
		} `json:"errors"`
		Message string `json:"message"`
	}
	if json.Unmarshal(b, &e) != nil {
		return ""
	}
	var p []string
	for _, x := range e.Errors {
		s := x.Message
		if x.Field != "" {
			s = x.Field + ": " + s
		}
		p = append(p, s)
	}
	if len(p) == 0 && e.Message != "" {
		p = append(p, e.Message)
	}
	return oneLine(strings.Join(p, "; "))
}

// oneLine makes text from the API one printable line of at most 200 runes.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "..."
	}
	return s
}
