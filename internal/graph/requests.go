package graph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// AddressedMessage is a message with the people it was sent to, for a lane that
// owns mail by the address it was written to (the supplier-request lane) rather
// than by who sent it or what it says.
type AddressedMessage struct {
	ID             string
	ConversationID string
	Subject        string
	// From is the sender's address alone.
	From     string
	FromName string
	// To and Cc are addresses alone. Bcc is not read: a copy the sender hid is
	// not mail addressed to this mailbox's list.
	To       []string
	Cc       []string
	Received time.Time
	// BodyText is Graph's plain-text rendering of the body.
	BodyText       string
	HasAttachments bool

	// AuthenticationResults, AuthAs and SelfVerified are the receiving
	// server's evidence about the sender, read from internetMessageHeaders
	// the way recentMessages reads them (see Message): the FIRST
	// Authentication-Results header, the X-MS-Exchange-Organization-AuthAs
	// header (empty when there is more than one), and whether the message
	// carries a correctly signed SelfHeader. The From address alone is a
	// claim the sender makes; Vouched is what a lane checks before acting on it.
	AuthenticationResults string
	AuthAs                string
	SelfVerified          bool
}

// Vouched reports whether the receiving server stands behind the message's
// From address: the fleet signed it (SelfVerified), Exchange Online took it
// from a sender signed in to this tenant (AuthAs Internal), or the From
// domain passed DMARC or composite authentication (SenderAuthenticated). The
// supplier lane drops a message as its own mail or as the quarantine digest
// only when this is true (Prime threat 14508219), and counts a reply's words
// as staff's only when this is true (Prime threat 14508220).
func (m AddressedMessage) Vouched() bool {
	if m.SelfVerified {
		return true
	}
	msg := Message{From: m.From, AuthenticationResults: m.AuthenticationResults, AuthAs: m.AuthAs}
	if msg.Internal() {
		return true
	}
	ok, _ := msg.SenderAuthenticated()
	return ok
}

// VouchedOrListed is Vouched, or else true when the From domain is listed in
// FLEET_UNAUTHENTICATED_SENDERS, through Message.VouchedFor: the same setting
// and the same audit line (sender.unauthenticated.accepted, or
// sender.authentication refused) as the other lanes that act on a sender. It
// is for a sender a gateway may hide from Exchange, such as the mail filter's
// quarantine digest.
func (m AddressedMessage) VouchedOrListed() bool {
	if m.Vouched() {
		return true
	}
	ok, _ := Message{From: m.From, AuthenticationResults: m.AuthenticationResults, AuthAs: m.AuthAs}.VouchedFor()
	return ok
}

type addressedResponse struct {
	Value []struct {
		ID               string    `json:"id"`
		ConversationID   string    `json:"conversationId"`
		Subject          string    `json:"subject"`
		ReceivedDateTime time.Time `json:"receivedDateTime"`
		HasAttachments   bool      `json:"hasAttachments"`
		From             struct {
			EmailAddress struct {
				Name    string `json:"name"`
				Address string `json:"address"`
			} `json:"emailAddress"`
		} `json:"from"`
		ToRecipients []recipientJSON `json:"toRecipients"`
		CcRecipients []recipientJSON `json:"ccRecipients"`
		Body         struct {
			Content string `json:"content"`
		} `json:"body"`
		InternetMessageHeaders []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"internetMessageHeaders"`
	} `json:"value"`
	NextLink string `json:"@odata.nextLink"`
}

type recipientJSON struct {
	EmailAddress struct {
		Address string `json:"address"`
	} `json:"emailAddress"`
}

func addresses(rs []recipientJSON) []string {
	var out []string
	for _, r := range rs {
		if a := strings.TrimSpace(r.EmailAddress.Address); a != "" {
			out = append(out, a)
		}
	}
	return out
}

func containsAddress(list []string, addr string) bool {
	for _, a := range list {
		if sameAddress(a, addr) {
			return true
		}
	}
	return false
}

// get does one authorized GET and returns the body, or graphError for a
// non-2xx answer.
func (c *Client) get(ctx context.Context, endpoint string, header map[string]string, maxBytes int64) ([]byte, error) {
	tok, err := c.token(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read the graph response: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return nil, tooLargeError{max: maxBytes}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, graphError(resp.StatusCode, body, endpoint)
	}
	return body, nil
}

// ErrResponseTooLarge matches (errors.Is) the error get returns for a
// response over the caller's size limit, so a caller can tell a response
// that is too big, which the content caused, from a failed call.
var ErrResponseTooLarge = errors.New("the graph response is over its size limit")

type tooLargeError struct{ max int64 }

func (e tooLargeError) Error() string {
	return fmt.Sprintf("the graph response is larger than %d bytes - not reading it", e.max)
}

func (e tooLargeError) Is(target error) bool { return target == ErrResponseTooLarge }

// maxPageBytes bounds one page of message listings, whose bodies can be large.
const maxPageBytes = 64 << 20

// maxAddressedPages bounds MessagesAddressedTo: 40 pages of 50 messages.
const maxAddressedPages = 40

// MessagesAddressedTo reads the messages received since a time in one folder
// and returns those with the address in To or Cc, newest first as Graph gives
// them. The match is done here, by address and ignoring case, rather than in
// the query: a server-side filter on a recipient collection is the kind of
// query Graph is picky about, and a mailbox this size does not need it.
//
// Read-only. It never moves or marks a message. It reads at most
// maxAddressedPages pages, and past that returns an error and nothing.
func (c *Client) MessagesAddressedTo(ctx context.Context, mailbox, folder, address string, since time.Time) ([]AddressedMessage, error) {
	if strings.TrimSpace(address) == "" {
		return nil, fmt.Errorf("no address to look for: an unset address means the lane does nothing")
	}
	// internetMessageHeaders carries the receiver's authentication verdict,
	// so the lane never drops a message on its From address alone (Prime
	// threat 14508219).
	selectFields := "id,conversationId,subject,receivedDateTime,from,toRecipients,ccRecipients,body,hasAttachments,internetMessageHeaders"
	params := []string{
		"$top=50",
		"$select=" + url.QueryEscape(selectFields),
		"$orderby=" + url.QueryEscape("receivedDateTime desc"),
		"$filter=" + url.QueryEscape(fmt.Sprintf("receivedDateTime ge %s", since.UTC().Format(time.RFC3339))),
	}
	endpoint := fmt.Sprintf("%s/users/%s/mailFolders/%s/messages?%s",
		c.graphBase, url.PathEscape(mailbox), url.PathEscape(folder), strings.Join(params, "&"))

	var out []AddressedMessage
	for pages := 0; endpoint != ""; pages++ {
		// Bounded: a flood in the window would otherwise grow this read without
		// limit (Prime threat 11583479). Past the bound the lane stops, loudly,
		// rather than judging a window it did not read whole.
		if pages == maxAddressedPages {
			return nil, fmt.Errorf("more than %d messages in the window: the mailbox is being flooded, or the lane's window is too long; nothing was read", maxAddressedPages*50)
		}
		body, err := c.get(ctx, endpoint, map[string]string{"Prefer": `outlook.body-content-type="text"`}, maxPageBytes)
		if err != nil {
			return nil, err
		}
		var r addressedResponse
		if err := json.Unmarshal(body, &r); err != nil {
			return nil, err
		}
		for _, m := range r.Value {
			to, cc := addresses(m.ToRecipients), addresses(m.CcRecipients)
			if !containsAddress(to, address) && !containsAddress(cc, address) {
				continue
			}
			am := AddressedMessage{
				ID: m.ID, ConversationID: m.ConversationID, Subject: m.Subject,
				From: strings.TrimSpace(m.From.EmailAddress.Address), FromName: m.From.EmailAddress.Name,
				To: to, Cc: cc, Received: m.ReceivedDateTime,
				BodyText: m.Body.Content, HasAttachments: m.HasAttachments,
			}
			// Read as recentMessages reads them: the first
			// Authentication-Results (Exchange's own), AuthAs only when there
			// is exactly one copy, the self header only when signed.
			authAsSeen := 0
			for _, h := range m.InternetMessageHeaders {
				switch strings.ToLower(strings.TrimSpace(h.Name)) {
				case "authentication-results":
					if am.AuthenticationResults == "" {
						am.AuthenticationResults = h.Value
					}
				case "x-ms-exchange-organization-authas":
					authAsSeen++
					am.AuthAs = h.Value
				case selfHeaderLower:
					if verifySelfHeader(c.clientSecret, h.Value) {
						am.SelfVerified = true
					}
				}
			}
			if authAsSeen > 1 {
				am.AuthAs = ""
			}
			out = append(out, am)
		}
		endpoint = r.NextLink
	}
	return out, nil
}

// AttachmentInfo describes one attachment without its content: the lane decides
// from this whether a file is one it may open.
type AttachmentInfo struct {
	ID          string
	Name        string
	ContentType string
	Size        int64
	Inline      bool
	// IsFile is false for an item attachment (a whole message) or a link
	// attachment, neither of which has file bytes to read.
	IsFile bool
}

// Bounds on one message's attachment listing. A real supplier request carries
// a form and a couple of PDFs; a message that needs more pages, more entries
// or a bigger page than this is refused, so one sender's message cannot keep
// the listing running for the whole collect (Prime threat 14508216). The
// supplier lane treats the refusal as that message's attachments being
// unreadable, not as a failed run.
const (
	maxAttachmentPages     = 5
	maxAttachmentsListed   = 200
	maxAttachmentPageBytes = 4 << 20
)

// ErrTooManyAttachments is returned when a message's attachment list runs past
// maxAttachmentPages pages or maxAttachmentsListed entries.
var ErrTooManyAttachments = fmt.Errorf("the message has more attachments than are listed (over %d, or over %d pages)", maxAttachmentsListed, maxAttachmentPages)

// Attachments lists a message's attachments by name, type and size only. It
// never asks for content, so listing is safe whatever the files are. It reads
// at most maxAttachmentPages pages of at most maxAttachmentPageBytes, and at
// most maxAttachmentsListed entries; past a bound it returns
// ErrTooManyAttachments (or the size error) and nothing.
func (c *Client) Attachments(ctx context.Context, mailbox, messageID string) ([]AttachmentInfo, error) {
	endpoint := fmt.Sprintf("%s/users/%s/messages/%s/attachments?$select=%s",
		c.graphBase, url.PathEscape(mailbox), url.PathEscape(messageID),
		url.QueryEscape("id,name,contentType,size,isInline"))
	var out []AttachmentInfo
	for pages := 0; endpoint != ""; pages++ {
		if pages == maxAttachmentPages {
			return nil, ErrTooManyAttachments
		}
		body, err := c.get(ctx, endpoint, nil, maxAttachmentPageBytes)
		if err != nil {
			return nil, err
		}
		var r struct {
			Value []struct {
				Type        string `json:"@odata.type"`
				ID          string `json:"id"`
				Name        string `json:"name"`
				ContentType string `json:"contentType"`
				Size        int64  `json:"size"`
				IsInline    bool   `json:"isInline"`
			} `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			return nil, err
		}
		for _, a := range r.Value {
			out = append(out, AttachmentInfo{
				ID: a.ID, Name: a.Name, ContentType: a.ContentType, Size: a.Size,
				Inline: a.IsInline, IsFile: strings.HasSuffix(a.Type, "fileAttachment"),
			})
		}
		if len(out) > maxAttachmentsListed {
			return nil, ErrTooManyAttachments
		}
		endpoint = r.NextLink
	}
	return out, nil
}

// AttachmentContent downloads one attachment's bytes. A caller must decide the
// file is one it may open BEFORE calling this: the supplier lane does so with
// supplier.Policy, and never opens the tax and bank forms. maxBytes bounds the
// read; a larger file is an error, never a truncated one.
func (c *Client) AttachmentContent(ctx context.Context, mailbox, messageID, attachmentID string, maxBytes int64) ([]byte, error) {
	endpoint := fmt.Sprintf("%s/users/%s/messages/%s/attachments/%s/$value",
		c.graphBase, url.PathEscape(mailbox), url.PathEscape(messageID), url.PathEscape(attachmentID))
	return c.get(ctx, endpoint, nil, maxBytes)
}
