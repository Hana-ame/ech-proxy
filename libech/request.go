package main

// Pure-Go core for the generic function-based ECH library (libech).
//
// Kept separate from main.go (which imports "C") so `CGO_ENABLED=0 go vet ./...`
// and `go test ./libech/...` work cleanly across all OS/arch targets in CI.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	defaultRequestTimeout = 30 * time.Second
	maxRequestTimeout     = 5 * time.Minute
	maxRedirects          = 10
	maxLogLines           = 500
)

// RequestSpec is the JSON payload passed to ECHDoRequest.
type RequestSpec struct {
	Method          string              `json:"method"`
	URL             string              `json:"url"`
	Headers         map[string][]string `json:"headers,omitempty"`
	TimeoutMs       int                 `json:"timeout_ms,omitempty"`
	FollowRedirects bool                `json:"follow_redirects,omitempty"`
	IPMode          string              `json:"ip_mode,omitempty"`
	// Mode 指定传输通道："" (自动)、"ech"、"sni"、"fragment"、"direct"、"auto"。
	// 留空时由宿主按解析结果决策：Cloudflare 站点直接盲探 ECH，非 CF 站点走 auto 自适应降级。
	Mode string `json:"mode,omitempty"`
}

// ResponseMeta is the JSON metadata returned by ECHDoRequest.
type ResponseMeta struct {
	Status     int                 `json:"status"`
	StatusText string              `json:"status_text,omitempty"`
	Protocol   string              `json:"protocol,omitempty"`
	FinalURL   string              `json:"final_url,omitempty"`
	Headers    map[string][]string `json:"headers,omitempty"`
	Error      string              `json:"error,omitempty"`
}

// doFunc 执行单次上游请求。mode 为空表示按域名自适应（Cloudflare 站点盲探 ECH，
// 非 Cloudflare 站点走 fragment/SNI/ECH 竞速）。
type doFunc func(req *http.Request, mode string, ipMode ...string) (*http.Response, error)

// Transport mode 常量，与 echproxy/ech.RoundTrip 的 mode 参数一致。
const (
	ModeAuto     = ""
	ModeECH      = "ech"
	ModeSNI      = "sni"
	ModeFragment = "fragment"
	ModeDirect   = "direct"
)

var (
	logMu     sync.RWMutex
	logBuffer []string
)

type ringLogWriter struct{}

func (w *ringLogWriter) Write(p []byte) (int, error) {
	line := strings.TrimRight(string(p), "\n")
	fmt.Fprintln(os.Stderr, line)
	logMu.Lock()
	logBuffer = append(logBuffer, line)
	if len(logBuffer) > maxLogLines {
		logBuffer = logBuffer[len(logBuffer)-maxLogLines:]
	}
	logMu.Unlock()
	return len(p), nil
}

func init() {
	log.SetOutput(&ringLogWriter{})
	log.SetFlags(log.Ltime | log.Lmicroseconds)
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func resolveRedirectURL(baseURL, location string) (string, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(location)
	if err != nil {
		return "", err
	}
	next := base.ResolveReference(ref)
	if next.Scheme != "https" && next.Scheme != "http" {
		return "", fmt.Errorf("unsupported redirect scheme: %s", next.Scheme)
	}
	return next.String(), nil
}

func buildHTTPRequest(ctx context.Context, method, rawURL string, headers map[string][]string, body []byte) (*http.Request, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.ContentLength = int64(len(body))
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(body)), nil
		}
	}
	hasAcceptEncoding := false
	for k, vals := range headers {
		if strings.EqualFold(k, "Host") {
			if len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
				req.Host = strings.TrimSpace(vals[0])
			}
			continue
		}
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		if strings.EqualFold(k, "Accept-Encoding") {
			hasAcceptEncoding = true
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if !hasAcceptEncoding {
		// Prevent Go's transport from transparently adding gzip and stripping Content-Length
		// unless the caller explicitly requested an encoding.
		req.Header.Set("Accept-Encoding", "identity")
	}
	return req, nil
}

// executeRequest parses the JSON spec, executes the HTTPS request via doFn,
// optionally follows redirects, and returns response metadata JSON + raw binary body.
//
// doFn receives the requested transport mode ("" = adaptive) and the requested
// IP family ("" = library default); the concrete dispatch lives in newDispatcher.
func executeRequest(reqJSON string, body []byte, doFn doFunc) (ResponseMeta, []byte, error) {
	if doFn == nil {
		return ResponseMeta{Error: "ech do function is nil"}, nil, errors.New("ech do function is nil")
	}
	var spec RequestSpec
	if err := json.Unmarshal([]byte(reqJSON), &spec); err != nil {
		msg := fmt.Sprintf("invalid request json: %v", err)
		return ResponseMeta{Error: msg}, nil, errors.New(msg)
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	if method == "" {
		method = http.MethodGet
	}
	targetURL := strings.TrimSpace(spec.URL)
	if targetURL == "" {
		msg := "request url is empty"
		return ResponseMeta{Error: msg}, nil, errors.New(msg)
	}
	parsed, err := url.Parse(targetURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		msg := fmt.Sprintf("invalid request url: %q", targetURL)
		return ResponseMeta{Error: msg}, nil, errors.New(msg)
	}

	timeout := defaultRequestTimeout
	if spec.TimeoutMs > 0 {
		timeout = time.Duration(spec.TimeoutMs) * time.Millisecond
		if timeout > maxRequestTimeout {
			timeout = maxRequestTimeout
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	curMethod := method
	curURL := targetURL
	curBody := body
	curHeaders := spec.Headers

	var resp *http.Response
	for attempt := 0; attempt <= maxRedirects; attempt++ {
		req, rerr := buildHTTPRequest(ctx, curMethod, curURL, curHeaders, curBody)
		if rerr != nil {
			msg := fmt.Sprintf("build request failed: %v", rerr)
			return ResponseMeta{Error: msg}, nil, errors.New(msg)
		}

		resp, err = doFn(req, spec.Mode, spec.IPMode)
		if err != nil {
			msg := fmt.Sprintf("ech request failed: %v", err)
			return ResponseMeta{Error: msg}, nil, errors.New(msg)
		}

		if !spec.FollowRedirects || !isRedirectStatus(resp.StatusCode) {
			break
		}
		loc := resp.Header.Get("Location")
		if loc == "" || attempt == maxRedirects {
			break
		}
		nextURL, lerr := resolveRedirectURL(curURL, loc)
		if lerr != nil {
			break
		}
		_ = resp.Body.Close()

		// Preserve method & body only for 307/308; downgrade 301/302/303 to GET.
		if resp.StatusCode != http.StatusTemporaryRedirect && resp.StatusCode != http.StatusPermanentRedirect {
			curMethod = http.MethodGet
			curBody = nil
		}
		// Strip sensitive headers on cross-host redirect.
		prevParsed, _ := url.Parse(curURL)
		nextParsed, _ := url.Parse(nextURL)
		if prevParsed != nil && nextParsed != nil && !strings.EqualFold(prevParsed.Host, nextParsed.Host) {
			filtered := make(map[string][]string, len(curHeaders))
			for k, v := range curHeaders {
				if strings.EqualFold(k, "Cookie") || strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Host") {
					continue
				}
				filtered[k] = v
			}
			curHeaders = filtered
		}
		curURL = nextURL
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		msg := fmt.Sprintf("read response body failed: %v", err)
		return ResponseMeta{Error: msg}, nil, errors.New(msg)
	}

	headers := make(map[string][]string, len(resp.Header))
	for k, vs := range resp.Header {
		copied := make([]string, len(vs))
		copy(copied, vs)
		headers[k] = copied
	}

	meta := ResponseMeta{
		Status:     resp.StatusCode,
		StatusText: resp.Status,
		Protocol:   resp.Proto,
		FinalURL:   curURL,
		Headers:    headers,
	}
	return meta, respBody, nil
}

func marshalResponseMeta(meta ResponseMeta) string {
	b, err := json.Marshal(meta)
	if err != nil {
		return `{"status":0,"error":"failed to marshal response metadata"}`
	}
	return string(b)
}
