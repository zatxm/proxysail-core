package native

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"
)

type xdriveOAuth struct {
	mu                 sync.Mutex
	url, field, expiry string
	form               url.Values
	token              string
	expires            time.Time
}

func (o *xdriveOAuth) get(ctx context.Context, client *http.Client) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if time.Now().Before(o.expires) && o.token != "" {
		return o.token, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.url, strings.NewReader(o.form.Encode()))
	if err != nil {
		return "", errors.New("invalid XDRIVE OAuth token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	body, status, err := xdriveHTTPSend(client, req)
	if err != nil {
		return "", err
	}
	if err = xdriveHTTPStatus(status); err != nil {
		return "", err
	}
	field := o.field
	if field == "" {
		field = "access_token"
	}
	token, _ := xdriveJSONValue(body, field).(string)
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return "", errors.New("invalid XDRIVE OAuth access token")
	}
	lifetime := 3600.0
	if seconds, ok := xdriveJSONValue(body, o.expiry).(float64); ok && seconds > 0 {
		lifetime = min(seconds, 86400)
	}
	o.token = token
	o.expires = time.Now().Add(time.Duration(lifetime * 0.9 * float64(time.Second)))
	return token, nil
}

func (o *xdriveOAuth) invalidate(token string) {
	o.mu.Lock()
	if o.token == token {
		o.expires = time.Time{}
	}
	o.mu.Unlock()
}

type xdriveGoogle struct {
	folder, filesURL, uploadURL string
	oauth                       xdriveOAuth
	client                      *http.Client
	objects                     sync.Map
}

func newXDriveGoogle(o *XDriveOptions) *xdriveGoogle {
	return &xdriveGoogle{
		folder: o.RemoteFolder, filesURL: "https://www.googleapis.com/drive/v3/files",
		uploadURL: "https://www.googleapis.com/upload/drive/v3/files", client: xdriveHTTPClient(),
		oauth: xdriveOAuth{
			url: "https://oauth2.googleapis.com/token", expiry: "expires_in",
			form: url.Values{"grant_type": {"refresh_token"}, "client_id": {o.Secrets[0]}, "client_secret": {o.Secrets[1]}, "refresh_token": {o.Secrets[2]}},
		},
	}
}

func xdriveDriveID(id string) bool {
	return len(id) > 0 && len(id) <= 128 && strings.Trim(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") == ""
}

func (s *xdriveGoogle) request(ctx context.Context, method, target, content string, body []byte) ([]byte, error) {
	for attempt := range 3 {
		token, err := s.oauth.get(ctx, s.client)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if content != "" {
			req.Header.Set("Content-Type", content)
		}
		b, status, err := xdriveHTTPSend(s.client, req)
		if err != nil {
			return nil, err
		}
		if status == http.StatusUnauthorized && attempt == 0 {
			s.oauth.invalidate(token)
			continue
		}
		if (status == http.StatusTooManyRequests || status >= 500) && method != http.MethodPost && attempt < 2 {
			if err = xdriveWait(ctx, 200*time.Millisecond<<attempt); err != nil {
				return nil, err
			}
			continue
		}
		return b, xdriveHTTPStatus(status)
	}
	return nil, errors.New("XDRIVE Google Drive authentication failed")
}

type xdriveDriveFile struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

func (s *xdriveGoogle) query(ctx context.Context, expression string) ([]xdriveDriveFile, error) {
	q := url.Values{
		"q": {"'" + s.folder + "' in parents and trashed = false and " + expression}, "fields": {"nextPageToken,files(id,name,description)"},
		"supportsAllDrives": {"true"}, "includeItemsFromAllDrives": {"true"}, "pageSize": {"1000"},
	}
	var found []xdriveDriveFile
	for range 8 {
		b, err := s.request(ctx, http.MethodGet, s.filesURL+"?"+q.Encode(), "", nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Files         []xdriveDriveFile
			NextPageToken string
		}
		if err = json.Unmarshal(b, &page); err != nil {
			return nil, err
		}
		for _, file := range page.Files {
			if xdriveDriveID(file.ID) {
				found = append(found, file)
			}
		}
		if page.NextPageToken == "" {
			return found, nil
		}
		if page.NextPageToken == q.Get("pageToken") {
			break
		}
		q.Set("pageToken", page.NextPageToken)
	}
	return nil, errors.New("XDRIVE Google Drive listing failed to complete")
}

func xdriveFlat(name string) string { return strings.ReplaceAll(name, "/", "~") }
func xdriveDriveQuote(s string) string {
	return strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(s)
}
func (s *xdriveGoogle) find(ctx context.Context, name string) (string, error) {
	flat := xdriveFlat(name)
	if id, ok := s.objects.Load(flat); ok {
		return id.(string), nil
	}
	list, err := s.query(ctx, "name = '"+xdriveDriveQuote(flat)+"'")
	if err != nil {
		return "", err
	}
	for _, file := range list {
		if file.Name == flat {
			s.objects.Store(flat, file.ID)
			return file.ID, nil
		}
	}
	return "", fs.ErrNotExist
}

func (s *xdriveGoogle) create(ctx context.Context, name, description string, body []byte) (string, error) {
	meta, _ := json.Marshal(map[string]any{"name": xdriveFlat(name), "parents": []string{s.folder}, "description": description, "mimeType": "application/octet-stream"})
	target := s.filesURL + "?supportsAllDrives=true&fields=id"
	content := "application/json"
	if body != nil {
		target = s.uploadURL + "?uploadType=multipart&supportsAllDrives=true&fields=id"
		meta, content = xdriveMultipart(meta, body)
	}
	data, err := s.request(ctx, http.MethodPost, target, content, meta)
	if err != nil {
		return "", err
	}
	var result xdriveDriveFile
	if json.Unmarshal(data, &result) != nil || !xdriveDriveID(result.ID) {
		return "", errors.New("invalid XDRIVE Google Drive file ID")
	}
	return result.ID, nil
}

func xdriveMultipart(meta, body []byte) ([]byte, string) {
	var data bytes.Buffer
	m := multipart.NewWriter(&data)
	for i, part := range [][]byte{meta, body} {
		content := []string{"application/json", "application/octet-stream"}[i]
		w, _ := m.CreatePart(textproto.MIMEHeader{"Content-Type": {content}})
		_, _ = w.Write(part)
	}
	_ = m.Close()
	return data.Bytes(), "multipart/related; boundary=" + m.Boundary()
}

func (s *xdriveGoogle) Put(ctx context.Context, name string, data []byte) error {
	var description string
	if len(data) < 9000 {
		description = base64.StdEncoding.EncodeToString(data)
		data = nil
	}
	_, err := s.create(ctx, name, description, data)
	return err
}
func (s *xdriveGoogle) Get(ctx context.Context, name string) ([]byte, error) {
	id, err := s.find(ctx, name)
	if err != nil {
		return nil, err
	}
	desc, err := s.readDescription(ctx, id)
	if err != nil {
		return nil, err
	}
	if desc == "" {
		return s.readBody(ctx, id)
	}
	return base64.StdEncoding.DecodeString(desc)
}
func (s *xdriveGoogle) readBody(ctx context.Context, id string) ([]byte, error) {
	return s.request(ctx, http.MethodGet, s.filesURL+"/"+id+"?supportsAllDrives=true&alt=media", "", nil)
}
func (s *xdriveGoogle) readDescription(ctx context.Context, id string) (string, error) {
	b, err := s.request(ctx, http.MethodGet, s.filesURL+"/"+id+"?supportsAllDrives=true&fields=description", "", nil)
	if err != nil {
		return "", err
	}
	var file xdriveDriveFile
	err = json.Unmarshal(b, &file)
	return file.Description, err
}
func (s *xdriveGoogle) setSlot(ctx context.Context, id, desc string, data []byte) error {
	meta, _ := json.Marshal(map[string]string{"description": desc})
	target := s.filesURL + "/" + id + "?supportsAllDrives=true"
	content := "application/json"
	if data != nil {
		target = s.uploadURL + "/" + id + "?supportsAllDrives=true&uploadType=multipart"
		meta, content = xdriveMultipart(meta, data)
	}
	_, err := s.request(ctx, http.MethodPatch, target, content, meta)
	return err
}
func (s *xdriveGoogle) deleteID(ctx context.Context, id string) error {
	_, err := s.request(ctx, http.MethodDelete, s.filesURL+"/"+id+"?supportsAllDrives=true", "", nil)
	return err
}

func (s *xdriveGoogle) Delete(ctx context.Context, name string) error {
	id, err := s.find(ctx, name)
	if err == nil {
		err = s.deleteID(ctx, id)
	}
	s.objects.Delete(xdriveFlat(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
func (s *xdriveGoogle) List(ctx context.Context, name string) ([]string, error) {
	prefix := xdriveFlat(name) + "~"
	files, err := s.query(ctx, "name contains '"+xdriveDriveQuote(prefix)+"'")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, file := range files {
		if suffix, ok := strings.CutPrefix(file.Name, prefix); ok && !strings.Contains(suffix, "~") {
			names = append(names, suffix)
		}
	}
	return names, nil
}
func (s *xdriveGoogle) Close() error { return nil }
