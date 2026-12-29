package graph

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func driveStub(t *testing.T, status int, body string) (*Client, *string) {
	t.Helper()
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
			return
		}
		gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.Path
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c := New("tenant", "id", "secret")
	c.tokenEndpoint = srv.URL + "/tenant/oauth2/v2.0/token"
	c.graphBase = srv.URL
	_ = gotAuth
	return c, &gotPath
}

func TestReadsAFileByDriveAndItemId(t *testing.T) {
	c, path := driveStub(t, 200, "workbook bytes")
	got, err := c.DriveItemContent(context.Background(), "b!drive", "ITEM1", 1<<20)
	if err != nil || string(got) != "workbook bytes" {
		t.Fatalf("%q %v", got, err)
	}
	if !strings.Contains(*path, "/drives/b!drive/items/ITEM1/content") {
		t.Errorf("path = %q", *path)
	}
}

func TestAFileReadRefusedSaysWhichPermissionToAdd(t *testing.T) {
	c, _ := driveStub(t, 403, `{"error":{"code":"accessDenied","message":"no"}}`)
	_, err := c.DriveItemContent(context.Background(), "d", "i", 1<<20)
	if err == nil || !strings.Contains(err.Error(), "Sites.Selected") {
		t.Errorf("the error does not name the permission: %v", err)
	}
}

func TestAnOversizeFileIsAnErrorNotATruncatedWorkbook(t *testing.T) {
	c, _ := driveStub(t, 200, strings.Repeat("x", 100))
	if _, err := c.DriveItemContent(context.Background(), "d", "i", 50); err == nil {
		t.Error("a file over the limit was returned")
	}
	if _, err := c.DriveItemContent(context.Background(), "", "i", 50); err == nil {
		t.Error("an empty drive id was accepted")
	}
}

func TestListsAFolderByPathAndFollowsItsNextLink(t *testing.T) {
	var paths []string
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
			return
		}
		paths = append(paths, r.URL.EscapedPath())
		if r.URL.Query().Get("page") == "2" {
			_, _ = w.Write([]byte(`{"value":[{"id":"F1","name":"Sub","folder":{}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"value":[{"id":"I1","name":"Report 2026.01.05.pptx","eTag":"\"{A},3\"","size":1234,` +
			`"lastModifiedDateTime":"2026-01-05T10:00:00Z"}],"@odata.nextLink":"` + srvURL + `/next?page=2"}`))
	}))
	t.Cleanup(srv.Close)
	srvURL = srv.URL
	c := New("tenant", "id", "secret")
	c.tokenEndpoint = srv.URL + "/tenant/oauth2/v2.0/token"
	c.graphBase = srv.URL
	got, err := c.DriveFolderChildren(context.Background(), "b!drive", "/Team Share/Monthly Reports/")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "I1" || got[0].ETag != `"{A},3"` || got[0].Size != 1234 || got[0].Folder ||
		got[0].LastModified.IsZero() || !got[1].Folder {
		t.Fatalf("got %+v", got)
	}
	if len(paths) != 2 || paths[0] != "/drives/b%21drive/root:/Team%20Share/Monthly%20Reports:/children" {
		t.Errorf("paths = %q", paths)
	}
}

func TestAFolderNextLinkToAnotherHostIsNotFollowed(t *testing.T) {
	c, _ := driveStub(t, 200, `{"value":[],"@odata.nextLink":"https://attacker.example.net/steal"}`)
	if _, err := c.DriveFolderChildren(context.Background(), "b!drive", "x"); err == nil ||
		!strings.Contains(err.Error(), "another host") {
		t.Fatalf("err = %v", err)
	}
}

func TestARefusedFolderListingSaysWhatToGrant(t *testing.T) {
	c, _ := driveStub(t, 403, `{"error":{"code":"accessDenied"}}`)
	if _, err := c.DriveFolderChildren(context.Background(), "b!drive", "x"); err == nil ||
		!strings.Contains(err.Error(), "Sites.Selected") {
		t.Fatalf("err = %v", err)
	}
}
