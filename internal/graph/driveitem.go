package graph

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DriveItemContent downloads one file from a SharePoint or OneDrive drive by
// its drive and item ids, read-only.
//
// The fleet's Graph app registration needs permission to read that file as an
// APPLICATION: Sites.Selected with a read grant on the one site is the narrow
// way, Files.Read.All or Sites.Read.All the broad one. Without it Graph answers
// 403 and the error says which to add, since the mail permissions the lanes
// already hold do not reach files.
//
// maxBytes bounds the read; a file larger than that is an error, never a
// truncated workbook.
func (c *Client) DriveItemContent(ctx context.Context, driveID, itemID string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(driveID) == "" || strings.TrimSpace(itemID) == "" {
		return nil, fmt.Errorf("a drive id and an item id are both needed to read a file")
	}
	tok, err := c.token(ctx)
	if err != nil {
		return nil, err
	}
	endpoint := c.graphBase + "/drives/" + url.PathEscape(driveID) + "/items/" + url.PathEscape(itemID) + "/content"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	// Graph answers with a redirect to a short-lived download URL on another
	// host; Go drops the Authorization header on that hop, which is what is wanted.
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read the file: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("the file is larger than %d bytes - not reading it", maxBytes)
	}
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
		return body, nil
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized:
		return nil, fmt.Errorf("graph refused to read the file (HTTP %d). The app registration needs an application "+
			"permission that reaches SharePoint files: Sites.Selected with a read grant on the site that holds it "+
			"(preferred), or Files.Read.All / Sites.Read.All, with admin consent. The mail permissions do not cover files",
			resp.StatusCode)
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("graph found no file with that drive and item id (HTTP 404) - check the ids, " +
			"and that the file was not moved or recreated")
	}
	return nil, graphError(resp.StatusCode, body, endpoint)
}

// DriveItem is one entry of a drive folder: enough to tell a new or changed
// file from one already read, and to download it.
type DriveItem struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	ETag         string    `json:"eTag"`
	CTag         string    `json:"cTag"` // changes only when the content does, unlike eTag
	Size         int64     `json:"size"`
	LastModified time.Time `json:"lastModifiedDateTime"`
	Folder       bool      `json:"folder"`
	WebURL       string    `json:"webUrl"` // where a person opens it in a browser
}

// maxFolderPages bounds DriveFolderChildren: 20 pages of up to 200 entries.
const maxFolderPages = 20

// maxFolderPageBytes bounds one page of a folder listing (metadata only).
const maxFolderPageBytes = 8 << 20

// DriveFolderChildren lists the entries of one folder of a drive, read-only,
// by its path from the drive root ("Shared/Monthly reports"). Each path segment is
// escaped, so a folder name with spaces needs no quoting by the caller.
//
// It reads at most maxFolderPages pages and follows a next link only to the
// Graph host it started on, since the request carries the token.
func (c *Client) DriveFolderChildren(ctx context.Context, driveID, folderPath string) ([]DriveItem, error) {
	if strings.TrimSpace(driveID) == "" {
		return nil, fmt.Errorf("a drive id is needed to list a folder")
	}
	var segs []string
	for _, s := range strings.Split(strings.Trim(folderPath, "/"), "/") {
		if s == "" || s == "." || s == ".." {
			continue
		}
		segs = append(segs, url.PathEscape(s))
	}
	endpoint := c.graphBase + "/drives/" + url.PathEscape(driveID) + "/root"
	if len(segs) > 0 {
		endpoint += ":/" + strings.Join(segs, "/") + ":"
	}
	endpoint += "/children?$top=200&$select=id,name,eTag,cTag,size,lastModifiedDateTime,folder,webUrl"
	base, err := url.Parse(c.graphBase)
	if err != nil {
		return nil, err
	}
	tok, err := c.token(ctx)
	if err != nil {
		return nil, err
	}
	var out []DriveItem
	for page := 0; endpoint != ""; page++ {
		if page >= maxFolderPages {
			return nil, fmt.Errorf("the folder has more than %d pages of entries - not listing it", maxFolderPages)
		}
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != base.Scheme || u.Host != base.Host {
			return nil, fmt.Errorf("graph gave a next link to another host - not following it")
		}
		body, err := c.folderPage(ctx, tok, endpoint)
		if err != nil {
			return nil, err
		}
		var r struct {
			Value []struct {
				ID           string    `json:"id"`
				Name         string    `json:"name"`
				ETag         string    `json:"eTag"`
				CTag         string    `json:"cTag"`
				Size         int64     `json:"size"`
				LastModified time.Time `json:"lastModifiedDateTime"`
				Folder       *struct{} `json:"folder"`
				WebURL       string    `json:"webUrl"`
			} `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			return nil, fmt.Errorf("failed to read the folder listing: %w", err)
		}
		for _, v := range r.Value {
			out = append(out, DriveItem{ID: v.ID, Name: v.Name, ETag: v.ETag, CTag: v.CTag, Size: v.Size,
				LastModified: v.LastModified, Folder: v.Folder != nil, WebURL: v.WebURL})
		}
		endpoint = r.NextLink
	}
	return out, nil
}

// folderPage does one GET of a folder listing and says what to check when
// Graph refuses it.
func (c *Client) folderPage(ctx context.Context, tok, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFolderPageBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read the folder listing: %w", err)
	}
	if int64(len(body)) > maxFolderPageBytes {
		return nil, fmt.Errorf("a page of the folder listing is larger than %d bytes - not reading it", maxFolderPageBytes)
	}
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
		return body, nil
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized:
		return nil, fmt.Errorf("graph refused to list the folder (HTTP %d). The app registration needs "+
			"Sites.Selected with a read grant on the site that holds it (or Files.Read.All / Sites.Read.All), "+
			"with admin consent", resp.StatusCode)
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("graph found no such folder (HTTP 404) - check the drive id and the folder path")
	}
	return nil, fmt.Errorf("graph folder listing failed: HTTP %d", resp.StatusCode)
}
