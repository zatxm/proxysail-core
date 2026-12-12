package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestXDriveHTTPStorage(t *testing.T) {
	for _, service := range []string{"s3", "template"} {
		t.Run(service, func(t *testing.T) {
			objects := map[string][]byte{}
			var mu sync.Mutex
			h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch service {
				case "s3":
					if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=test-access/") || r.Header.Get("X-Amz-Security-Token") != "test-token" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
				case "template":
					if user, pass, ok := r.BasicAuth(); !ok || user != "test-user" || pass != "test-password" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
				}
				if prefix := r.URL.Query().Get("prefix"); prefix != "" {
					if service == "s3" {
						io.WriteString(w, "<ListBucketResult>")
						for name := range objects {
							if strings.HasPrefix(name, "/bucket/"+prefix) {
								fmt.Fprintf(w, "<Contents><Key>%s</Key></Contents>", strings.TrimPrefix(name, "/bucket/"))
							}
						}
						io.WriteString(w, "</ListBucketResult>")
						return
					}
					var names []string
					for name := range objects {
						if base, ok := strings.CutPrefix(name, "/store/"+prefix+"/"); ok {
							names = append(names, base)
						}
					}
					json.NewEncoder(w).Encode(names)
					return
				}
				switch r.Method {
				case http.MethodPut:
					objects[r.URL.Path], _ = io.ReadAll(r.Body)
				case http.MethodGet:
					if b, ok := objects[r.URL.Path]; ok {
						w.Write(b)
					} else {
						w.WriteHeader(http.StatusNotFound)
					}
				case http.MethodDelete:
					delete(objects, r.URL.Path)
					w.WriteHeader(http.StatusNoContent)
				default:
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer h.Close()
			opt := &XDriveOptions{Service: service, RemoteFolder: "fixture"}
			if service == "s3" {
				pathStyle := true
				opt.S3 = &XDriveS3Options{Endpoint: h.URL, Bucket: "bucket", PathStyle: &pathStyle}
				opt.Secrets = []string{"test-access", "test-secret", "test-token"}
			} else {
				opt.Template, _ = json.Marshal(map[string]any{
					"auth":   map[string]string{"type": "basic", "username": "test-user", "password": "{secret0}"},
					"put":    map[string]string{"method": "PUT", "url": h.URL + "/store/{name}"},
					"get":    map[string]string{"url": h.URL + "/store/{name}"},
					"delete": map[string]string{"method": "DELETE", "url": h.URL + "/store/{name}"},
					"list":   map[string]string{"url": h.URL + "/store?prefix={prefix}", "namesRegex": `"([^"]+)"`},
				})
				opt.Secrets = []string{"test-password"}
			}
			s, err := opt.open()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			checkXDriveStorage(t, s)
		})
	}
}

func checkXDriveStorage(t *testing.T, store xdriveStore) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	const name = "sessions/123-test"
	data := []byte("session metadata")
	if err := store.Put(ctx, name, data); err != nil {
		t.Fatal(err)
	}
	files, err := store.List(ctx, "sessions")
	if err != nil || !slices.Equal(files, []string{"123-test"}) {
		t.Fatalf("list sessions = %v, %v", files, err)
	}
	got, err := store.Get(ctx, name)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("session payload = %q, %v", got, err)
	}
	if err = store.Delete(ctx, name); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Get(ctx, name); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("read deleted session: %v", err)
	}
}

func TestXDriveGoogleSlots(t *testing.T) {
	type object struct {
		xdriveDriveFile
		body []byte
	}
	objects := map[string]object{}
	var mu sync.Mutex
	nextID := 0
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/token" {
			io.WriteString(w, `{"access_token":"test-token","expires_in":3600}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		resource := strings.TrimPrefix(r.URL.Path, "/upload")
		id := strings.TrimPrefix(resource, "/files/")
		if resource == "/files" && r.Method == http.MethodGet {
			query := r.URL.Query().Get("q")
			_, expression, _ := strings.Cut(query, "trashed = false and ")
			name := strings.Trim(strings.TrimPrefix(strings.TrimPrefix(expression, "name = "), "name contains "), "'")
			page := struct {
				Files []xdriveDriveFile `json:"files"`
			}{}
			for _, obj := range objects {
				if obj.Name == name || strings.HasPrefix(expression, "name contains ") && strings.HasPrefix(obj.Name, name) {
					page.Files = append(page.Files, obj.xdriveDriveFile)
				}
			}
			json.NewEncoder(w).Encode(page)
			return
		}
		switch r.Method {
		case http.MethodPost, http.MethodPatch:
			obj := objects[id]
			meta := io.Reader(r.Body)
			if strings.HasPrefix(r.URL.Path, "/upload/") {
				_, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
				reader := multipart.NewReader(r.Body, params["boundary"])
				part, err := reader.NextPart()
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				content, _ := io.ReadAll(part)
				meta = bytes.NewReader(content)
				part, err = reader.NextPart()
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				obj.body, _ = io.ReadAll(part)
			}
			if json.NewDecoder(meta).Decode(&obj.xdriveDriveFile) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.Method == http.MethodPost {
				nextID++
				id = fmt.Sprintf("file_%d", nextID)
			}
			obj.ID = id
			objects[id] = obj
			json.NewEncoder(w).Encode(obj.xdriveDriveFile)
		case http.MethodGet:
			obj, ok := objects[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.URL.Query().Get("alt") == "media" {
				w.Write(obj.body)
			} else {
				json.NewEncoder(w).Encode(obj.xdriveDriveFile)
			}
		case http.MethodDelete:
			delete(objects, id)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer h.Close()

	options := &XDriveOptions{
		Service: "google-drive", RemoteFolder: "fixture", Secrets: []string{"client", "secret", "refresh"},
		Concurrency: 2, PollIntervalMS: 5, SegmentBytes: 16 << 10,
	}
	open := func() *xdriveGoogle {
		s := newXDriveGoogle(options)
		s.filesURL, s.uploadURL, s.oauth.url = h.URL+"/files", h.URL+"/upload/files", h.URL+"/token"
		return s
	}
	checkXDriveStorage(t, open())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const id = "test-session"
	client := newXDriveConn(ctx, open(), options, id, false)
	defer client.abort()
	wire, err := client.makeSlotRing(ctx, client.store.(*xdriveGoogle), id)
	if err != nil {
		t.Fatal(err)
	}
	server := newXDriveConn(ctx, open(), options, id, true)
	defer server.abort()
	if err = server.acceptSlotRing(ctx, server.store.(*xdriveGoogle), id, wire); err != nil {
		t.Fatal(err)
	}
	for _, peers := range [][2]*xdriveConn{{client, server}, {server, client}} {
		in, out := peers[0], peers[1]
		for _, size := range []int{1, 16 << 10, 10, 16 << 10, 15} {
			want := bytes.Repeat([]byte{byte(size)}, size)
			if _, err := in.Write(want); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, size)
			if _, err := io.ReadFull(out, got); err != nil || !bytes.Equal(want, got) {
				t.Fatalf("ring payload of %d bytes: %v", size, err)
			}
		}
		if err := in.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if _, err := out.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("ring EOF: %v", err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(objects) != 0 {
		t.Fatalf("Google Drive retained %d session objects", len(objects))
	}

}
