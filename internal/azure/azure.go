// Package azure is the fleet's read-only Azure client: an app-only token for
// Azure Resource Manager and Azure Resource Graph queries. The defender lane
// is its only caller.
//
// # READ-ONLY BY CONSTRUCTION
//
// The app registration holds one role, Reader on the management group, so
// Azure itself refuses any change. The client also cannot ask for one: its
// only request besides the token is a Resource Graph query, a POST that reads.
// There is no method that sends PUT, PATCH or DELETE, and the endpoints are
// fixed in code, never taken from a setting, so a mistyped or hostile
// setting cannot send the token anywhere but Microsoft.
//
// # LIMITS
//
// Every response body is capped (httpx.ReadBody). Resource Graph pages are
// followed by $skipToken up to maxPages, and a 429 or 5xx is retried a few
// times with its Retry-After. The token is never logged; an error names the
// HTTP status and Azure's error code, not the response body.
package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zany2dmax/cti-agent/internal/httpx"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

const (
	loginBase = "https://login.microsoftonline.com"
	armBase   = "https://management.azure.com"
	armScope  = "https://management.azure.com/.default"
	// argAPI is the Resource Graph API version the queries were written against.
	argAPI = "2022-10-01"

	maxTokenBytes = 64 << 10
	// maxPageBytes caps one Resource Graph page. A software-update
	// assessment carries its CVE list as a JSON string, and one VM's list
	// can be half a megabyte, so a page of them is large; far larger is
	// the wrong answer.
	maxPageBytes = 48 << 20
	maxPages     = 50
	maxTries     = 4
)

var (
	tenantRE = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$|^[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$`)
	guidRE   = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
)

// IsGUID reports whether s is a GUID, the form of a subscription or client ID.
func IsGUID(s string) bool { return guidRE.MatchString(s) }

// Client reads Azure as one app registration.
type Client struct {
	tenant, clientID, secret string

	http      *http.Client
	tokenURL  string
	queryURL  string
	sleep     func(time.Duration)
	mu        sync.Mutex
	tok       string
	tokExpiry time.Time
}

// New is a client for the app clientID in tenant. Both are checked here, so a
// value that does not look like one fails before any request.
func New(tenant, clientID, secret string) (*Client, error) {
	tenant, clientID = strings.TrimSpace(tenant), strings.TrimSpace(clientID)
	if !tenantRE.MatchString(tenant) {
		return nil, errors.New("azure: the tenant ID is not a GUID or a domain name")
	}
	if !IsGUID(clientID) {
		return nil, errors.New("azure: the app's client ID is not a GUID")
	}
	if secret == "" {
		return nil, errors.New("azure: the app's client secret is empty")
	}
	return &Client{
		tenant:   tenant,
		clientID: clientID,
		secret:   secret,
		http:     httpx.New(90 * time.Second),
		tokenURL: loginBase + "/" + url.PathEscape(tenant) + "/oauth2/v2.0/token",
		queryURL: armBase + "/providers/Microsoft.ResourceGraph/resources?api-version=" + argAPI,
		sleep:    time.Sleep,
	}, nil
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
}

// token returns a cached token, or a new one when the cached one has under
// five minutes left.
func (c *Client) token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tok != "" && time.Until(c.tokExpiry) > 5*time.Minute {
		return c.tok, nil
	}
	form := url.Values{}
	form.Set("client_id", c.clientID)
	form.Set("client_secret", c.secret)
	form.Set("scope", armScope)
	form.Set("grant_type", "client_credentials")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("azure token request failed (outbound 443 to login.microsoftonline.com?): %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := httpx.ReadBody(resp.Body, maxTokenBytes)
	if err != nil {
		return "", fmt.Errorf("azure token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("azure token request refused: HTTP %d%s", resp.StatusCode, entraCode(body))
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" {
		return "", errors.New("azure token response had no access_token")
	}
	c.tok = tr.AccessToken
	c.tokExpiry = time.Now().Add(time.Duration(tr.ExpiresIn) * time.Second)
	return c.tok, nil
}

// entraCode is the AADSTS code from a refused token request, which says what
// is wrong (AADSTS7000215: wrong secret; AADSTS7000222: expired) without
// echoing the rest of the response.
func entraCode(body []byte) string {
	var e struct {
		Error string `json:"error"`
		Codes []int  `json:"error_codes"`
	}
	if json.Unmarshal(body, &e) != nil {
		return ""
	}
	out := ""
	if e.Error != "" {
		out = " " + safelog.LineMax(e.Error, 60)
	}
	if len(e.Codes) > 0 {
		out += " (AADSTS" + strconv.Itoa(e.Codes[0]) + ")"
	}
	return out
}

// Query runs a Resource Graph query and returns every row, following
// $skipToken. Subscriptions narrows it; empty means every subscription the app
// can read. pageSize is the rows per page (Resource Graph allows 1 to 1000).
func (c *Client) Query(ctx context.Context, query string, subscriptions []string, pageSize int) ([]json.RawMessage, error) {
	for _, s := range subscriptions {
		if !IsGUID(s) {
			return nil, fmt.Errorf("azure: %q is not a subscription ID", safelog.LineMax(s, 60))
		}
	}
	if pageSize < 1 || pageSize > 1000 {
		pageSize = 1000
	}
	var rows []json.RawMessage
	skip := ""
	for page := 0; ; page++ {
		if page == maxPages {
			return nil, fmt.Errorf("azure: query still had more pages after %d; refusing a partial answer", maxPages)
		}
		body := map[string]any{
			"query":   query,
			"options": map[string]any{"resultFormat": "objectArray", "$top": pageSize},
		}
		if len(subscriptions) > 0 {
			body["subscriptions"] = subscriptions
		}
		if skip != "" {
			body["options"].(map[string]any)["$skipToken"] = skip
		}
		raw, err := c.post(ctx, body)
		if err != nil {
			return nil, err
		}
		var res struct {
			Data      []json.RawMessage `json:"data"`
			SkipToken string            `json:"$skipToken"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, fmt.Errorf("azure: Resource Graph answer would not parse: %w", err)
		}
		rows = append(rows, res.Data...)
		if res.SkipToken == "" {
			return rows, nil
		}
		skip = res.SkipToken
	}
}

func (c *Client) post(ctx context.Context, body any) ([]byte, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	for try := 1; ; try++ {
		tok, err := c.token(ctx)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.queryURL, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, fmt.Errorf("azure Resource Graph request failed (outbound 443 to management.azure.com?): %w", err)
		}
		out, rerr := httpx.ReadBody(resp.Body, maxPageBytes)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			if rerr != nil {
				return nil, fmt.Errorf("azure Resource Graph answer: %w", rerr)
			}
			return out, nil
		}
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		if !retry || try >= maxTries {
			return nil, fmt.Errorf("azure Resource Graph refused the query: HTTP %d%s", resp.StatusCode, armCode(out))
		}
		c.sleep(backoff(resp.Header.Get("Retry-After"), try))
	}
}

// armCode is Azure's error code and a short message from an ARM error body:
// AuthorizationFailed says the role is missing, InvalidQuery says the query
// is wrong.
func armCode(body []byte) string {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || e.Error.Code == "" {
		return ""
	}
	return ": " + safelog.LineMax(e.Error.Code+" "+e.Error.Message, 200)
}

func backoff(retryAfter string, try int) time.Duration {
	if s, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && s >= 0 {
		if s > 60 {
			s = 60
		}
		return time.Duration(s) * time.Second
	}
	return time.Duration(try*try) * 2 * time.Second
}
