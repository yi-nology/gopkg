package usercenter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNew_DisabledWithout要素(t *testing.T) {
	if _, err := New(Config{}); !errors.Is(err, ErrDisabled) {
		t.Fatalf("empty config: err = %v, want ErrDisabled", err)
	}
	if _, err := New(Config{BaseURL: "https://uc.example.com"}); !errors.Is(err, ErrDisabled) {
		t.Fatalf("missing DetailPath: err = %v, want ErrDisabled", err)
	}
	if _, err := New(Config{DetailPath: "/detail"}); !errors.Is(err, ErrDisabled) {
		t.Fatalf("missing BaseURL: err = %v, want ErrDisabled", err)
	}
}

func TestDetail_Success(t *testing.T) {
	var gotAuth, gotPath string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotBody, _ = io.ReadAll(r.Body)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "ok",
			"data": map[string]any{
				"user": map[string]any{
					"id":       int64(42),
					"mobile":   "13800000000",
					"nickname": "zhang",
					"sex":      int64(1),
					"avatar":   "https://a.example/1.png",
					"info":     "hello",
				},
			},
		})
	}))
	defer srv.Close()

	c, err := New(Config{BaseURL: srv.URL + "/", DetailPath: "/api/v1/user/detail"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	u, err := c.Detail(context.Background(), "tok-abc")
	if err != nil {
		t.Fatalf("Detail: %v", err)
	}
	if gotAuth != "Bearer tok-abc" {
		t.Fatalf("Authorization = %q, want Bearer tok-abc", gotAuth)
	}
	if gotPath != "/api/v1/user/detail" {
		t.Fatalf("path = %q", gotPath)
	}
	if len(gotBody) == 0 {
		t.Fatal("request body is empty")
	}
	if u.ID != 42 || u.Mobile != "13800000000" || u.Nickname != "zhang" {
		t.Fatalf("user = %+v", u)
	}
	if u.Sex != 1 || u.Avatar == "" || u.Info != "hello" {
		t.Fatalf("user fields = %+v", u)
	}
}

func TestDetail_EmptyTokenNoRequest(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()

	c, err := New(Config{BaseURL: srv.URL, DetailPath: "/detail"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := c.Detail(context.Background(), ""); err == nil {
		t.Fatal("empty token: want error")
	}
	if called {
		t.Fatal("empty token must not hit network")
	}
}

func TestDetail_BusinessErrorCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 1001,
			"msg":  "token expired",
			"data": nil,
		})
	}))
	defer srv.Close()

	c, err := New(Config{BaseURL: srv.URL, DetailPath: "/detail"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = c.Detail(context.Background(), "tok")
	if err == nil || !strings.Contains(err.Error(), "token expired") {
		t.Fatalf("err = %v, want business msg", err)
	}
}

func TestDetail_HttpErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("nope"))
	}))
	defer srv.Close()

	c, err := New(Config{BaseURL: srv.URL, DetailPath: "/detail"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = c.Detail(context.Background(), "tok")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v, want http 401", err)
	}
}

func TestDetail_MalformedData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"msg":  "ok",
			"data": "not-an-object",
		})
	}))
	defer srv.Close()

	c, err := New(Config{BaseURL: srv.URL, DetailPath: "/detail"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := c.Detail(context.Background(), "tok"); err == nil {
		t.Fatal("malformed data: want error")
	}
}

func TestDetail_EmptyData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":0,"msg":"ok","data":null}`))
	}))
	defer srv.Close()

	c, err := New(Config{BaseURL: srv.URL, DetailPath: "/detail"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := c.Detail(context.Background(), "tok"); err == nil {
		t.Fatal("null data: want error")
	}
}
