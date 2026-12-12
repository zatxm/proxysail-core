package native

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type XDriveS3Options struct {
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket"`
	PathStyle *bool  `json:"path_style,omitempty"`
}

type xdriveS3 struct {
	base                           *url.URL
	prefix, region, access, secret string
	token                          string
	client                         *http.Client
}

func xdriveHTTPClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func xdriveHTTPURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("invalid XDRIVE HTTP endpoint")
	}
	return u, nil
}

func xdriveHTTPSend(client *http.Client, req *http.Request) ([]byte, int, error) {
	response, err := client.Do(req)
	if err != nil {
		var requestError *url.Error
		if errors.As(err, &requestError) {
			err = requestError.Err
		}
		return nil, 0, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, xdriveMaxSegment+1))
	if len(body) > xdriveMaxSegment {
		return nil, response.StatusCode, errors.New("XDRIVE HTTP response exceeds 16 MiB")
	}
	return body, response.StatusCode, err
}

func xdriveHTTPStatus(status int) error {
	if status >= 200 && status < 300 {
		return nil
	}
	if status == http.StatusNotFound {
		return fs.ErrNotExist
	}
	return fmt.Errorf("XDRIVE storage HTTP status %d", status)
}

func newXDriveS3(o *XDriveOptions) (*xdriveS3, error) {
	if o.S3 == nil || len(o.Secrets) < 2 || len(o.Secrets) > 3 || o.Secrets[0] == "" || o.Secrets[1] == "" || strings.ContainsAny(o.Secrets[0], "/ ,\r\n\t") {
		return nil, errors.New("XDRIVE S3 requires bucket settings, access key and secret key")
	}
	u, err := xdriveHTTPURL(o.S3.Endpoint)
	if err != nil || u.RawQuery != "" || u.ForceQuery || !xdriveObjectName(strings.TrimSuffix(o.RemoteFolder, "/")) {
		return nil, errors.New("invalid XDRIVE S3 endpoint or object prefix")
	}
	bucket := o.S3.Bucket
	if bucket == "" || strings.Trim(bucket, "abcdefghijklmnopqrstuvwxyz0123456789-.") != "" || strings.Contains(bucket, "..") || strings.HasPrefix(bucket, ".") || strings.HasSuffix(bucket, ".") {
		return nil, errors.New("invalid XDRIVE S3 bucket")
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/"
	if o.S3.PathStyle != nil && *o.S3.PathStyle {
		u.Path += bucket + "/"
	} else if net.ParseIP(u.Hostname()) != nil {
		return nil, errors.New("XDRIVE S3 IP endpoints require path_style")
	} else {
		u.Host = bucket + "." + u.Host
	}
	region := o.S3.Region
	if region == "" {
		region = "us-east-1"
	}
	if strings.Trim(region, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return nil, errors.New("invalid XDRIVE S3 region")
	}
	s := &xdriveS3{base: u, prefix: strings.TrimSuffix(o.RemoteFolder, "/") + "/", region: region, access: o.Secrets[0], secret: o.Secrets[1], client: xdriveHTTPClient()}
	if len(o.Secrets) == 3 {
		s.token = o.Secrets[2]
		if strings.ContainsAny(s.token, "\r\n") {
			return nil, errors.New("invalid XDRIVE S3 session token")
		}
	}
	return s, nil
}

func xdriveObjectName(name string) bool {
	if strings.ContainsAny(name, "\r\n\x00\\") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func xdriveAWSPath(s string) string {
	const digits = "0123456789ABCDEF"
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.ContainsRune("-_.~/", rune(b)) {
			out.WriteByte(b)
		} else {
			out.WriteByte('%')
			out.WriteByte(digits[b>>4])
			out.WriteByte(digits[b&15])
		}
	}
	return out.String()
}

func xdriveHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func xdriveHMAC(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(s))
	return h.Sum(nil)
}

func (s *xdriveS3) request(ctx context.Context, method, key string, q url.Values, data []byte) ([]byte, error) {
	u := *s.base
	u.Path += key
	u.RawPath = xdriveAWSPath(u.Path)
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	date, timestamp := now.Format("20060102"), now.Format("20060102T150405Z")
	sum := xdriveHash(data)
	req.Header.Set("X-Amz-Date", timestamp)
	req.Header.Set("X-Amz-Content-Sha256", sum)
	headers := "host:" + u.Host + "\nx-amz-content-sha256:" + sum + "\nx-amz-date:" + timestamp + "\n"
	signed := "host;x-amz-content-sha256;x-amz-date"
	if s.token != "" {
		req.Header.Set("X-Amz-Security-Token", s.token)
		headers += "x-amz-security-token:" + s.token + "\n"
		signed += ";x-amz-security-token"
	}
	scope := date + "/" + s.region + "/s3/aws4_request"
	canonical := strings.Join([]string{method, u.EscapedPath(), u.RawQuery, headers, signed, sum}, "\n")
	signing := "AWS4-HMAC-SHA256\n" + timestamp + "\n" + scope + "\n" + xdriveHash([]byte(canonical))
	keyDate := xdriveHMAC([]byte("AWS4"+s.secret), date)
	keyRegion := xdriveHMAC(keyDate, s.region)
	keyService := xdriveHMAC(keyRegion, "s3")
	signature := xdriveHMAC(xdriveHMAC(keyService, "aws4_request"), signing)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+s.access+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(signature))
	body, status, err := xdriveHTTPSend(s.client, req)
	if err != nil {
		return nil, err
	}
	return body, xdriveHTTPStatus(status)
}

func (s *xdriveS3) Put(ctx context.Context, name string, data []byte) error {
	_, err := s.request(ctx, http.MethodPut, s.prefix+name, nil, data)
	return err
}
func (s *xdriveS3) Get(ctx context.Context, name string) ([]byte, error) {
	return s.request(ctx, http.MethodGet, s.prefix+name, nil, nil)
}
func (s *xdriveS3) Delete(ctx context.Context, name string) error {
	_, err := s.request(ctx, http.MethodDelete, s.prefix+name, nil, nil)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
func (s *xdriveS3) Close() error { return nil }

func (s *xdriveS3) List(ctx context.Context, name string) ([]string, error) {
	prefix := s.prefix + name + "/"
	q := url.Values{"list-type": {"2"}, "prefix": {prefix}, "delimiter": {"/"}}
	var names []string
	for range 8 {
		body, err := s.request(ctx, http.MethodGet, "", q, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			IsTruncated           bool
			NextContinuationToken string
			Contents              []struct{ Key string }
		}
		if err = xml.Unmarshal(body, &page); err != nil {
			return nil, err
		}
		for _, item := range page.Contents {
			if name, ok := strings.CutPrefix(item.Key, prefix); ok && xdriveObjectName(name) && !strings.Contains(name, "/") {
				names = append(names, name)
			}
		}
		if !page.IsTruncated {
			return names, nil
		}
		if page.NextContinuationToken == "" || q.Get("continuation-token") == page.NextContinuationToken {
			return nil, errors.New("invalid XDRIVE S3 list continuation")
		}
		q.Set("continuation-token", page.NextContinuationToken)
	}
	return nil, errors.New("XDRIVE S3 listing exceeded 8 pages")
}
