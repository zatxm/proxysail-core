package native

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type xdriveTemplateOperation struct {
	Method     string
	URL        string
	Headers    map[string]string
	Body       string
	NamesRegex string
	HrefPath   string
	HrefMethod string
}

type xdriveTemplate struct {
	config struct {
		Flatten                bool
		Put, Get, Delete, List xdriveTemplateOperation
		Auth                   struct {
			Type, Username, Password, TokenURL, TokenPath, ExpiryPath string
			Header, Form                                              map[string]string
		}
		Retry struct {
			Status     []int
			RateReason string
		}
	}
	variables map[string]string
	names     *regexp.Regexp
	oauth     *xdriveOAuth
	client    *http.Client
}

func newXDriveTemplate(o *XDriveOptions) (*xdriveTemplate, error) {
	s := &xdriveTemplate{client: xdriveHTTPClient(), variables: map[string]string{"folder": o.RemoteFolder}}
	if err := json.Unmarshal(o.Template, &s.config); err != nil {
		return nil, errors.New("invalid XDRIVE storage template")
	}
	for i, secret := range o.Secrets {
		s.variables["secret"+strconv.Itoa(i)] = secret
	}
	for _, op := range []xdriveTemplateOperation{s.config.Put, s.config.Get, s.config.List, s.config.Delete} {
		if op.URL == "" {
			return nil, errors.New("XDRIVE storage template requires put, get, list and delete URLs")
		}
	}
	names, err := regexp.Compile(s.config.List.NamesRegex)
	if err != nil || names.NumSubexp() < 1 {
		return nil, errors.New("XDRIVE storage namesRegex must capture a file name")
	}
	s.names = names
	switch auth := s.config.Auth; auth.Type {
	case "", "none", "static", "basic":
	case "oauth2":
		target := xdriveSubstitute(auth.TokenURL, s.variables)
		if _, err := xdriveHTTPURL(target); err != nil {
			return nil, err
		}
		form := make(url.Values, len(auth.Form))
		for name, value := range auth.Form {
			form.Set(name, xdriveSubstitute(value, s.variables))
		}
		s.oauth = &xdriveOAuth{url: target, field: auth.TokenPath, expiry: auth.ExpiryPath, form: form}
	default:
		return nil, errors.New("unsupported XDRIVE template authentication")
	}
	return s, nil
}

func xdriveSubstitute(template string, vars map[string]string) string {
	replacements := make([]string, 0, len(vars)*2)
	for k, value := range vars {
		replacements = append(replacements, "{"+k+"}", value)
	}
	return strings.NewReplacer(replacements...).Replace(template)
}

func xdriveJSONValue(body []byte, path string) any {
	if path == "" {
		return nil
	}
	var value any
	if json.Unmarshal(body, &value) != nil {
		return nil
	}
	path = strings.TrimPrefix(strings.TrimPrefix(path, "$"), ".")
	path = strings.NewReplacer("[", ".", "]", "").Replace(path)
	for _, key := range strings.Split(path, ".") {
		switch current := value.(type) {
		case map[string]any:
			value = current[key]
		case []any:
			i, err := strconv.Atoi(key)
			if err != nil || i < 0 || i >= len(current) {
				return nil
			}
			value = current[i]
		default:
			return nil
		}
	}
	return value
}

func (s *xdriveTemplate) request(ctx context.Context, op xdriveTemplateOperation, target string, vars map[string]string, data []byte, signed bool) ([]byte, error) {
	if _, err := xdriveHTTPURL(target); err != nil {
		return nil, err
	}
	method := op.Method
	if method == "" {
		method = http.MethodGet
	}
	for attempt := range 3 {
		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		var token string
		if !signed {
			auth := &s.config.Auth
			if s.oauth != nil {
				token, err = s.oauth.get(ctx, s.client)
				if err != nil {
					return nil, err
				}
				vars["token"] = token
			}
			if auth.Type == "basic" {
				req.SetBasicAuth(xdriveSubstitute(auth.Username, vars), xdriveSubstitute(auth.Password, vars))
			}
			if auth.Type == "static" || auth.Type == "oauth2" {
				for name, val := range auth.Header {
					req.Header.Set(name, xdriveSubstitute(val, vars))
				}
			}
			for name, val := range op.Headers {
				req.Header.Set(name, xdriveSubstitute(val, vars))
			}
		}
		body, status, err := xdriveHTTPSend(s.client, req)
		if err != nil {
			return nil, err
		}
		if attempt < 2 {
			if status == http.StatusUnauthorized && token != "" {
				s.oauth.invalidate(token)
				continue
			}
			if slices.Contains(s.config.Retry.Status, status) || status == http.StatusForbidden && xdriveJSONValue(body, s.config.Retry.RateReason) != nil {
				if err = xdriveWait(ctx, 200*time.Millisecond<<attempt); err != nil {
					return nil, err
				}
				continue
			}
		}
		return body, xdriveHTTPStatus(status)
	}
	return nil, errors.New("XDRIVE template request failed")
}

func (s *xdriveTemplate) run(ctx context.Context, op xdriveTemplateOperation, variable, name string, data []byte) ([]byte, error) {
	vars := make(map[string]string, len(s.variables)+3)
	for k, value := range s.variables {
		vars[k] = value
	}
	if s.config.Flatten {
		name = xdriveFlat(name)
	}
	vars[variable] = name
	if op.Body != "" {
		vars["data"] = base64.StdEncoding.EncodeToString(data)
		data = []byte(xdriveSubstitute(op.Body, vars))
	}
	target := xdriveSubstitute(op.URL, vars)
	if op.HrefPath == "" {
		return s.request(ctx, op, target, vars, data, false)
	}
	res, err := s.request(ctx, op, target, vars, nil, false)
	if err != nil {
		return nil, err
	}
	presigned, _ := xdriveJSONValue(res, op.HrefPath).(string)
	return s.request(ctx, xdriveTemplateOperation{Method: op.HrefMethod}, presigned, vars, data, true)
}

func (s *xdriveTemplate) Put(ctx context.Context, name string, data []byte) error {
	_, err := s.run(ctx, s.config.Put, "name", name, data)
	return err
}
func (s *xdriveTemplate) Get(ctx context.Context, name string) ([]byte, error) {
	return s.run(ctx, s.config.Get, "name", name, nil)
}
func (s *xdriveTemplate) Delete(ctx context.Context, name string) error {
	_, err := s.run(ctx, s.config.Delete, "name", name, nil)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
func (s *xdriveTemplate) List(ctx context.Context, name string) ([]string, error) {
	b, err := s.run(ctx, s.config.List, "prefix", name, nil)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, match := range s.names.FindAllSubmatch(b, 4096) {
		item := string(match[1])
		if s.config.Flatten {
			rest, ok := strings.CutPrefix(item, xdriveFlat(name)+"~")
			if !ok {
				continue
			}
			item, _, _ = strings.Cut(rest, "~")
		}
		if xdriveObjectName(item) && !strings.Contains(item, "/") {
			names = append(names, item)
		}
	}
	return names, nil
}
func (s *xdriveTemplate) Close() error { return nil }
