package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
)

func TestExecuteRequestGETBinary(t *testing.T) {
	wantBody := []byte{0x89, 0x50, 0x4E, 0x47, 0x00, 0xFF, 0x10}
	var gotUA, gotCookie, gotAcceptEnc string

	mockDo := func(req *http.Request, _ string, ipMode ...string) (*http.Response, error) {
		gotUA = req.Header.Get("User-Agent")
		gotCookie = req.Header.Get("Cookie")
		gotAcceptEnc = req.Header.Get("Accept-Encoding")
		hdr := http.Header{}
		hdr.Add("Content-Type", "image/png")
		hdr.Add("Set-Cookie", "a=1; Path=/")
		hdr.Add("Set-Cookie", "b=2; Path=/")
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Proto:      "HTTP/2.0",
			Header:     hdr,
			Body:       io.NopCloser(bytes.NewReader(wantBody)),
		}, nil
	}

	reqJSON, _ := json.Marshal(RequestSpec{
		Method: "GET",
		URL:    "https://ehgt.org/t/ab/cd/test.jpg",
		Headers: map[string][]string{
			"User-Agent": {"TestAgent/1.0"},
			"Cookie":     {"nw=1"},
		},
		TimeoutMs: 5000,
	})

	meta, body, err := executeRequest(string(reqJSON), nil, mockDo)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if meta.Status != 200 {
		t.Fatalf("status = %d, want 200", meta.Status)
	}
	if !bytes.Equal(body, wantBody) {
		t.Fatalf("body mismatch: got %x, want %x", body, wantBody)
	}
	if gotUA != "TestAgent/1.0" || gotCookie != "nw=1" || gotAcceptEnc != "identity" {
		t.Fatalf("headers mismatch: ua=%q cookie=%q accept-encoding=%q", gotUA, gotCookie, gotAcceptEnc)
	}
	if len(meta.Headers["Set-Cookie"]) != 2 {
		t.Fatalf("expected 2 Set-Cookie headers, got %v", meta.Headers["Set-Cookie"])
	}
}

func TestExecuteRequestPOSTWithBody(t *testing.T) {
	sentBody := []byte(`{"method":"gdata","gidlist":[[1,"abc"]]}`)
	var recvBody []byte
	var recvMethod string

	mockDo := func(req *http.Request, _ string, ipMode ...string) (*http.Response, error) {
		recvMethod = req.Method
		recvBody, _ = io.ReadAll(req.Body)
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Proto:      "HTTP/2.0",
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(bytes.NewReader([]byte(`{"ok":true}`))),
		}, nil
	}

	reqJSON, _ := json.Marshal(RequestSpec{
		Method: "POST",
		URL:    "https://api.e-hentai.org/api.php",
		Headers: map[string][]string{
			"Content-Type": {"application/json"},
		},
	})

	meta, respBody, err := executeRequest(string(reqJSON), sentBody, mockDo)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if recvMethod != http.MethodPost {
		t.Fatalf("method = %s, want POST", recvMethod)
	}
	if !bytes.Equal(recvBody, sentBody) {
		t.Fatalf("request body mismatch: got %q, want %q", recvBody, sentBody)
	}
	if meta.Status != 200 || string(respBody) != `{"ok":true}` {
		t.Fatalf("unexpected response: status=%d body=%q", meta.Status, respBody)
	}
}

func TestExecuteRequestFollowRedirects(t *testing.T) {
	calls := 0
	mockDo := func(req *http.Request, _ string, ipMode ...string) (*http.Response, error) {
		calls++
		if calls == 1 {
			return &http.Response{
				StatusCode: http.StatusFound,
				Status:     "302 Found",
				Proto:      "HTTP/2.0",
				Header:     http.Header{"Location": {"https://raw.githubusercontent.com/final.json"}},
				Body:       io.NopCloser(bytes.NewReader(nil)),
			}, nil
		}
		if req.Header.Get("Cookie") != "" {
			t.Errorf("Cookie header leaked on cross-host redirect")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Proto:      "HTTP/2.0",
			Header:     http.Header{},
			Body:       io.NopCloser(bytes.NewReader([]byte("done"))),
		}, nil
	}

	reqJSON, _ := json.Marshal(RequestSpec{
		Method:          "GET",
		URL:             "https://github.com/redirect",
		Headers:         map[string][]string{"Cookie": {"secret=1"}},
		FollowRedirects: true,
	})

	meta, body, err := executeRequest(string(reqJSON), nil, mockDo)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls != 2 || meta.Status != 200 || string(body) != "done" || meta.FinalURL != "https://raw.githubusercontent.com/final.json" {
		t.Fatalf("redirect failed: calls=%d meta=%+v body=%q", calls, meta, body)
	}
}

func TestExecuteRequestErrors(t *testing.T) {
	if _, _, err := executeRequest("{bad", nil, func(*http.Request, string, ...string) (*http.Response, error) { return nil, nil }); err == nil {
		t.Fatal("expected error for invalid json")
	}
	if _, _, err := executeRequest(`{"url":"ftp://example.com"}`, nil, func(*http.Request, string, ...string) (*http.Response, error) { return nil, nil }); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
	meta, _, err := executeRequest(`{"url":"https://ehgt.org/test"}`, nil, func(*http.Request, string, ...string) (*http.Response, error) {
		return nil, errors.New("boom")
	})
	if err == nil || meta.Error == "" {
		t.Fatalf("expected transport error, got err=%v meta=%+v", err, meta)
	}
}
