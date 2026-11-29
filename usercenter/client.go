package usercenter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// 默认超时：单次详情查询，10s 上限（fail-loud 起点，不是安全边界）。
const defaultTimeout = 10 * time.Second

// ErrDisabled 用户中心未配置（BaseURL/DetailPath 缺一）。
var ErrDisabled = errors.New("usercenter: BaseURL/DetailPath 未配置，用户中心关闭")

// User 用户中心用户详情（详情接口 data.user 形态）。
type User struct {
	ID       int64  `json:"id"`
	Mobile   string `json:"mobile"`
	Nickname string `json:"nickname"`
	Sex      int64  `json:"sex"`
	Avatar   string `json:"avatar"`
	Info     string `json:"info"`
}

// API 用户中心查询面。宿主依赖此接口而非具体实现，便于测试替身注入。
type API interface {
	// Detail 用 Bearer token 换取用户详情。
	Detail(ctx context.Context, token string) (*User, error)
}

// Config 用户中心客户端配置。BaseURL 与 DetailPath 是启停二要素
// （任一空 = 整体关闭）。HTTPClient 是宿主测试与代理注入点，零值落
// 10s 超时的缺省 client。
type Config struct {
	BaseURL    string
	DetailPath string
	HTTPClient *http.Client
}

// Enabled 二要素齐才启用（任一空=关闭，零网络行为）。
func (c Config) Enabled() bool {
	return c.BaseURL != "" && c.DetailPath != ""
}

// Client 用户中心 HTTP 客户端。无状态，可被多 goroutine 共享。
type Client struct {
	baseURL    string
	detailPath string
	hc         *http.Client
}

// New 构造客户端。二要素任一为空返回 [ErrDisabled]。
func New(cfg Config) (*Client, error) {
	if !cfg.Enabled() {
		return nil, ErrDisabled
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: defaultTimeout}
	}
	return &Client{
		baseURL:    strings.TrimRight(cfg.BaseURL, "/"),
		detailPath: cfg.DetailPath,
		hc:         hc,
	}, nil
}

// apiResp 用户中心统一响应信封。Data 用 json.RawMessage 延迟解码——
// 直接放 interface{} 会让 encoding/json 落成 map[string]any，后续类型
// 断言恒失败（原 sdk 实现的缺陷）。
type apiResp struct {
	Code int64           `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

// dataDetail 详情接口 data 字段形态。
type dataDetail struct {
	User User `json:"user"`
}

// Detail 实现 [API]。token 为空直接返回 error（不发请求）。
func (c *Client) Detail(ctx context.Context, token string) (*User, error) {
	if token == "" {
		return nil, errors.New("usercenter: empty bearer token")
	}
	body, err := json.Marshal(map[string]any{})
	if err != nil {
		return nil, fmt.Errorf("usercenter: marshal request: %w", err)
	}
	url := c.baseURL + c.detailPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("usercenter: new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("usercenter: do request: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MiB 上限
	if err != nil {
		return nil, fmt.Errorf("usercenter: read body: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("usercenter: http %d: %s", resp.StatusCode, truncate(raw, 256))
	}

	var envelope apiResp
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("usercenter: decode envelope: %w", err)
	}
	if envelope.Code != 0 {
		return nil, fmt.Errorf("usercenter: code %d: %s", envelope.Code, envelope.Msg)
	}
	if len(envelope.Data) == 0 || string(envelope.Data) == "null" {
		return nil, errors.New("usercenter: empty data")
	}
	var detail dataDetail
	if err := json.Unmarshal(envelope.Data, &detail); err != nil {
		return nil, fmt.Errorf("usercenter: decode data: %w", err)
	}
	return &detail.User, nil
}

func truncate(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n]) + "…"
}
