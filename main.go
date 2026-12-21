package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func newBaseTransport() *http.Transport {
	return &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
	}
}

var httpClient = &http.Client{
	Timeout:   600 * time.Second,
	Transport: newBaseTransport(),
}

var streamHTTPClient = &http.Client{
	Timeout:   0,
	Transport: newBaseTransport(),
}

// 拉取模型列表是管理面板的交互操作，不能像聊天请求那样挂 10 分钟。
const modelsFetchTimeout = 10 * time.Second

var modelsHTTPClient = &http.Client{
	Timeout:   modelsFetchTimeout,
	Transport: newBaseTransport(),
}

// ======================== SOCKS5 代理 ========================

type Socks5Proxy struct {
	Addr     string `json:"addr"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Name     string `json:"name,omitempty"`
}

// Billing header regex for stripping Anthropic system message headers
var reBillingHeader = regexp.MustCompile(`(?m)^x-anthropic-billing-header:\s*.*$`)

var (
	socks5Proxies []Socks5Proxy
	socks5Mu      sync.RWMutex
)

type socks5ClientKey struct {
	Addr     string
	Username string
	Password string
	Stream   bool
}

var (
	socks5ClientsMu sync.Mutex
	socks5Clients   = map[socks5ClientKey]*http.Client{}
)

func socks5Dial(proxy Socks5Proxy) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		conn, err := dialer.DialContext(ctx, network, proxy.Addr)
		if err != nil {
			return nil, fmt.Errorf("socks5 connect to %s: %w", proxy.Addr, err)
		}
		fail := func(format string, args ...any) (net.Conn, error) {
			conn.Close()
			return nil, fmt.Errorf(format, args...)
		}

		deadline := time.Now().Add(15 * time.Second)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		if err := conn.SetDeadline(deadline); err != nil {
			return fail("socks5 set deadline: %w", err)
		}

		authMethod := byte(0x00)
		if proxy.Username != "" {
			authMethod = 0x02
		}
		if _, err := conn.Write([]byte{0x05, 0x01, authMethod}); err != nil {
			return fail("socks5 handshake write: %w", err)
		}
		handshake := make([]byte, 2)
		if _, err := io.ReadFull(conn, handshake); err != nil {
			return fail("socks5 handshake read: %w", err)
		}
		if handshake[0] != 0x05 {
			return fail("socks5: unexpected protocol version 0x%02x", handshake[0])
		}
		switch handshake[1] {
		case 0x00:
		case 0x02:
			if proxy.Username == "" {
				return fail("socks5: server requires authentication")
			}
			if len(proxy.Username) > 255 || len(proxy.Password) > 255 {
				return fail("socks5: username or password is too long")
			}
			auth := []byte{0x01, byte(len(proxy.Username))}
			auth = append(auth, proxy.Username...)
			auth = append(auth, byte(len(proxy.Password)))
			auth = append(auth, proxy.Password...)
			if _, err := conn.Write(auth); err != nil {
				return fail("socks5 auth write: %w", err)
			}
			authResponse := make([]byte, 2)
			if _, err := io.ReadFull(conn, authResponse); err != nil {
				return fail("socks5 auth read: %w", err)
			}
			if authResponse[1] != 0x00 {
				return fail("socks5: authentication failed")
			}
		default:
			return fail("socks5: unsupported authentication method 0x%02x", handshake[1])
		}

		host, portText, err := net.SplitHostPort(target)
		if err != nil {
			return fail("socks5: invalid target %s: %w", target, err)
		}
		portNumber, err := strconv.Atoi(portText)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return fail("socks5: invalid target port %q", portText)
		}
		request := []byte{0x05, 0x01, 0x00}
		if ip := net.ParseIP(host); ip != nil {
			if ipv4 := ip.To4(); ipv4 != nil {
				request = append(request, 0x01)
				request = append(request, ipv4...)
			} else {
				request = append(request, 0x04)
				request = append(request, ip.To16()...)
			}
		} else {
			if len(host) == 0 || len(host) > 255 {
				return fail("socks5: invalid target hostname")
			}
			request = append(request, 0x03, byte(len(host)))
			request = append(request, host...)
		}
		request = append(request, byte(portNumber>>8), byte(portNumber))
		if _, err := conn.Write(request); err != nil {
			return fail("socks5 connect write: %w", err)
		}

		response := make([]byte, 4)
		if _, err := io.ReadFull(conn, response); err != nil {
			return fail("socks5 connect read: %w", err)
		}
		if response[0] != 0x05 || response[1] != 0x00 {
			return fail("socks5: connect failed, status 0x%02x", response[1])
		}
		addressLength := 0
		switch response[3] {
		case 0x01:
			addressLength = 4
		case 0x03:
			length := make([]byte, 1)
			if _, err := io.ReadFull(conn, length); err != nil {
				return fail("socks5: read bind hostname length: %w", err)
			}
			addressLength = int(length[0])
		case 0x04:
			addressLength = 16
		default:
			return fail("socks5: unknown bind address type 0x%02x", response[3])
		}
		if _, err := io.ReadFull(conn, make([]byte, addressLength+2)); err != nil {
			return fail("socks5: read bind address: %w", err)
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			return fail("socks5 clear deadline: %w", err)
		}
		return conn, nil
	}
}

// socks5ProxyRef is the identifier aliases use to reference a proxy. Several proxies may share one
// address and differ only by username (e.g. one local SOCKS5 port that picks the exit by account),
// so the ref is "username@addr", or just the addr when there is no username (the legacy format).
func socks5ProxyRef(proxy Socks5Proxy) string {
	if proxy.Username != "" {
		return proxy.Username + "@" + proxy.Addr
	}
	return proxy.Addr
}

// findSocks5Proxy resolves a ref against list: exact ref first, then a legacy addr-only ref (first
// proxy with that address), then a proxy name.
func findSocks5Proxy(list []Socks5Proxy, ref string) (Socks5Proxy, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return Socks5Proxy{}, false
	}
	for _, match := range []func(Socks5Proxy) bool{
		func(p Socks5Proxy) bool { return socks5ProxyRef(p) == ref },
		func(p Socks5Proxy) bool { return p.Addr == ref },
		func(p Socks5Proxy) bool { return p.Name != "" && p.Name == ref },
	} {
		for _, p := range list {
			if match(p) {
				return p, true
			}
		}
	}
	return Socks5Proxy{}, false
}

func configuredSocks5Proxy(ref string) (Socks5Proxy, bool) {
	socks5Mu.RLock()
	defer socks5Mu.RUnlock()
	return findSocks5Proxy(socks5Proxies, ref)
}

func socks5ProxyLabel(proxy Socks5Proxy) string {
	if proxy.Name != "" {
		return proxy.Name + " (" + socks5ProxyRef(proxy) + ")"
	}
	return socks5ProxyRef(proxy)
}

func getModelHTTPClient(proxyAddr string, stream bool) (*http.Client, string) {
	proxy, ok := configuredSocks5Proxy(proxyAddr)
	if !ok {
		if stream {
			return streamHTTPClient, "direct"
		}
		return httpClient, "direct"
	}
	key := socks5ClientKey{
		Addr:     proxy.Addr,
		Username: proxy.Username,
		Password: proxy.Password,
		Stream:   stream,
	}
	socks5ClientsMu.Lock()
	defer socks5ClientsMu.Unlock()
	if client := socks5Clients[key]; client != nil {
		return client, socks5ProxyLabel(proxy)
	}
	transport := newBaseTransport()
	transport.DialContext = socks5Dial(proxy)
	client := &http.Client{Transport: transport, Timeout: 600 * time.Second}
	if stream {
		client.Timeout = 0
	}
	socks5Clients[key] = client
	return client, socks5ProxyLabel(proxy)
}

func modelProxyLabel(proxyAddr string) string {
	if proxy, ok := configuredSocks5Proxy(proxyAddr); ok {
		return socks5ProxyLabel(proxy)
	}
	return "direct"
}

func clearSocks5ClientCache() {
	socks5ClientsMu.Lock()
	defer socks5ClientsMu.Unlock()
	for _, client := range socks5Clients {
		if transport, ok := client.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
	}
	socks5Clients = map[socks5ClientKey]*http.Client{}
}

// ======================== 随机 ID ========================

func randomString(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = letters[b[i]%byte(len(letters))]
	}
	return string(b)
}

// ======================== OpenCode 会话 ========================

var (
	upstreamCfgs = map[string]*UpstreamConfig{}
	requestCount atomic.Int64
)

// ======================== 模型 ========================

type ModelInfo struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int64  `json:"created"`
	OwnedBy string `json:"owned_by"`
}

var (
	upstreamKeyCursorMu sync.Mutex
	upstreamKeyCursor   = map[string]int{}
)

func splitUpstreamAPIKeys(raw string) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	seen := map[string]struct{}{}
	keys := make([]string, 0, strings.Count(raw, "\n")+1)
	for _, line := range strings.Split(raw, "\n") {
		key := strings.TrimSpace(line)
		if key == "" {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	return keys
}

func getUpstreamAPIKeys(upstream *UpstreamConfig) []string {
	if upstream == nil {
		return nil
	}
	return splitUpstreamAPIKeys(upstream.APIKey)
}

func nextUpstreamAPIKeyIndex(name string, total int) int {
	if total <= 1 {
		return 0
	}
	resolvedName := effectiveUpstreamName(name)
	upstreamKeyCursorMu.Lock()
	defer upstreamKeyCursorMu.Unlock()
	idx := upstreamKeyCursor[resolvedName] % total
	upstreamKeyCursor[resolvedName] = (idx + 1) % total
	return idx
}

// KeyMode 取值：默认（空）为故障后切换，round_robin 为顺序循环。
const (
	KeyModeRoundRobin = "round_robin"
	KeyModeFailover   = "failover"
)

func upstreamKeyMode(upstream *UpstreamConfig) string {
	if upstream != nil && strings.EqualFold(strings.TrimSpace(upstream.KeyMode), KeyModeRoundRobin) {
		return KeyModeRoundRobin
	}
	return KeyModeFailover
}

// 用实际模型分组，避免某个模型的 429 让其他模型也切换固定 Key。
type upstreamModel struct {
	name, model string
}

var (
	stickyUpstreamKeyMu sync.Mutex
	stickyUpstreamKey   = map[upstreamModel]string{}
)

func upstreamStickyKey(name, model string) (string, bool) {
	stickyUpstreamKeyMu.Lock()
	defer stickyUpstreamKeyMu.Unlock()
	key, ok := stickyUpstreamKey[upstreamModel{effectiveUpstreamName(name), model}]
	return key, ok
}

func setStickyUpstreamKey(name, model, key string) {
	stickyUpstreamKeyMu.Lock()
	stickyUpstreamKey[upstreamModel{effectiveUpstreamName(name), model}] = key
	stickyUpstreamKeyMu.Unlock()
}

func clearStickyUpstreamKeys() {
	stickyUpstreamKeyMu.Lock()
	stickyUpstreamKey = map[upstreamModel]string{}
	stickyUpstreamKeyMu.Unlock()
}

// advanceStickyUpstreamKey 在 failover 模式下把固定 Key 指向 failed 之后的第一把可用 Key。
func advanceStickyUpstreamKey(name, model string, upstream *UpstreamConfig, failed string) {
	if upstreamKeyMode(upstream) != KeyModeFailover {
		return
	}
	valid := validUpstreamAPIKeys(name, upstream)
	if len(valid) == 0 {
		return
	}
	all := getUpstreamAPIKeys(upstream)
	pos := -1
	for i, k := range all {
		if k == failed {
			pos = i
			break
		}
	}
	for step := 1; step <= len(all); step++ {
		cand := all[((pos+step)%len(all)+len(all))%len(all)]
		for _, k := range valid {
			if k == cand {
				setStickyUpstreamKey(name, model, cand)
				return
			}
		}
	}
	setStickyUpstreamKey(name, model, valid[0])
}

func selectUpstreamAPIKey(name string, upstream *UpstreamConfig) (string, int, []string) {
	return selectModelAPIKey(name, "", upstream)
}

func selectModelAPIKey(name, model string, upstream *UpstreamConfig) (string, int, []string) {
	keys := validUpstreamAPIKeys(name, upstream)
	if len(keys) == 0 {
		return "", -1, nil
	}
	if upstreamKeyMode(upstream) == KeyModeFailover {
		// 固定模式：优先沿用当前 Key，只有它不可用了才换。
		if sticky, ok := upstreamStickyKey(name, model); ok {
			for i, k := range keys {
				if k == sticky {
					return k, i, keys
				}
			}
		}
		setStickyUpstreamKey(name, model, keys[0])
		return keys[0], 0, keys
	}
	idx := nextUpstreamAPIKeyIndex(name, len(keys))
	return keys[idx], idx, keys
}

// disabledUpstreamKeys 记录被上游以 401 拒绝的 Key（按上游名分组）。
// 401 代表凭据本身失效，剔除后不再参与轮询；配置重新保存 / 重载时清空。
// 402 只在本次请求内跳过，429 则按上游、实际模型和 Key 单独冷却。
var (
	disabledUpstreamKeysMu sync.Mutex
	disabledUpstreamKeys   = map[string]map[string]struct{}{}
)

func markUpstreamAPIKeyDisabled(name, key string) {
	name = effectiveUpstreamName(name)
	disabledUpstreamKeysMu.Lock()
	defer disabledUpstreamKeysMu.Unlock()
	set := disabledUpstreamKeys[name]
	if set == nil {
		set = map[string]struct{}{}
		disabledUpstreamKeys[name] = set
	}
	set[key] = struct{}{}
}

func upstreamAPIKeyDisabled(name, key string) bool {
	name = effectiveUpstreamName(name)
	disabledUpstreamKeysMu.Lock()
	defer disabledUpstreamKeysMu.Unlock()
	_, ok := disabledUpstreamKeys[name][key]
	return ok
}

func clearDisabledUpstreamKeys() {
	disabledUpstreamKeysMu.Lock()
	disabledUpstreamKeys = map[string]map[string]struct{}{}
	disabledUpstreamKeysMu.Unlock()
}

// validUpstreamAPIKeys 只剔除 401 拒绝的 Key。429 冷却中的 Key 仍是有效候选。
func validUpstreamAPIKeys(name string, upstream *UpstreamConfig) []string {
	keys := getUpstreamAPIKeys(upstream)
	if len(keys) == 0 {
		return nil
	}
	disabledUpstreamKeysMu.Lock()
	defer disabledUpstreamKeysMu.Unlock()
	set := disabledUpstreamKeys[effectiveUpstreamName(name)]
	if len(set) == 0 {
		return keys
	}
	valid := make([]string, 0, len(keys))
	for _, k := range keys {
		if _, bad := set[k]; bad {
			continue
		}
		valid = append(valid, k)
	}
	return valid
}

// allUpstreamAPIKeysDisabled 表示上游配置了 Key，但全部被 401 剔除。
// 用于在发请求前就直接返回失败，不再浪费一次注定失败的调用。
func allUpstreamAPIKeysDisabled(name string, upstream *UpstreamConfig) bool {
	return len(getUpstreamAPIKeys(upstream)) > 0 && len(validUpstreamAPIKeys(name, upstream)) == 0
}

// nextUntriedUpstreamAPIKey 在可用 Key 中挑一把本轮还没试过的（用于 402 的换 Key 重试）。
func nextUntriedUpstreamAPIKey(name string, upstream *UpstreamConfig, tried map[string]struct{}) (string, int, []string, bool) {
	keys := validUpstreamAPIKeys(name, upstream)
	for i, k := range keys {
		if _, used := tried[k]; used {
			continue
		}
		return k, i, keys, true
	}
	return "", -1, keys, false
}

// maskAPIKey 只用于日志，保留首尾少量字符。
func maskAPIKey(key string) string {
	if key == "" {
		return "(空)"
	}
	if len(key) <= 10 {
		return "***"
	}
	return key[:6] + "…" + key[len(key)-4:]
}

func rotateUpstreamAPIKey(keys []string, current int) (string, int) {
	if len(keys) == 0 {
		return "", -1
	}
	if current < 0 {
		current = 0
	}
	next := (current + 1) % len(keys)
	return keys[next], next
}

func formatUpstreamAPIKeySlot(index int, total int) string {
	if index < 0 || total <= 0 {
		return "0/0"
	}
	return fmt.Sprintf("%d/%d", index+1, total)
}

// 流式首字探测参数。
const (
	// firstByteTimeout：上游建立连接后多久还没有任何有效 data 行就断开重试。
	firstByteTimeout = 60 * time.Second
	// maxStreamProbeBytes：首字探测阶段最多缓冲多少字节（防止非 SSE 的错误体无限增长）。
	maxStreamProbeBytes = 1 << 20
	// streamEmptyRetryLimit：空流 / 首字超时允许重试的次数。
	streamEmptyRetryLimit = 1
)

type streamProbe struct {
	hasData  bool
	timedOut bool
	errBody  []byte
}

type multiReadCloser struct {
	r io.Reader
	c io.Closer
}

func (m *multiReadCloser) Read(p []byte) (int, error) { return m.r.Read(p) }
func (m *multiReadCloser) Close() error               { return m.c.Close() }

// prefetchStreamStart 在把流交给下游 handler 之前，读到第一个有效 data 行。
// 目的：
//
//	① 上游返回 200 但内容是 JSON 错误体（不是 SSE）时识别出来；
//	② 上游 200 后直接关闭、一个 data 行都没有时识别为空流；
//	③ 超过 firstByteTimeout 仍无首字时主动断开。
//
// 返回的 ReadCloser 已把探测期间读到的字节放回头部，调用方照常读取。
func prefetchStreamStart(rc io.ReadCloser) (io.ReadCloser, streamProbe) {
	return prefetchStreamStartWithTimeout(rc, firstByteTimeout)
}

func prefetchStreamStartWithTimeout(rc io.ReadCloser, timeout time.Duration) (io.ReadCloser, streamProbe) {
	br := bufio.NewReaderSize(rc, 64*1024)
	var buf bytes.Buffer
	var timedOut atomic.Bool
	watchdog := time.AfterFunc(timeout, func() {
		timedOut.Store(true)
		rc.Close()
	})
	defer watchdog.Stop()

	wrap := func() io.ReadCloser {
		return &multiReadCloser{r: io.MultiReader(bytes.NewReader(buf.Bytes()), br), c: rc}
	}
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			buf.Write(line)
			trimmed := bytes.TrimSpace(line)
			if payload, ok := bytes.CutPrefix(trimmed, []byte("data: ")); ok {
				payload = bytes.TrimSpace(payload)
				if len(payload) > 0 && !bytes.Equal(payload, []byte("[DONE]")) {
					return wrap(), streamProbe{hasData: true}
				}
			}
			if buf.Len() > maxStreamProbeBytes {
				return wrap(), streamProbe{errBody: append([]byte(nil), buf.Bytes()...)}
			}
		}
		if err != nil {
			if timedOut.Load() {
				return wrap(), streamProbe{timedOut: true}
			}
			body := buf.Bytes()
			if looksLikeJSONErrorBody(body) {
				return wrap(), streamProbe{errBody: append([]byte(nil), body...)}
			}
			return wrap(), streamProbe{}
		}
	}
}

// looksLikeJSONErrorBody 判断响应体是否形如 {"error":{...}}。
func looksLikeJSONErrorBody(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var payload map[string]any
	if json.Unmarshal(trimmed, &payload) != nil {
		return false
	}
	_, ok := payload["error"]
	return ok
}

// upstreamKeysErrorBody 生成"所有 Key 都不可用"时回给下游的明确错误体。
func upstreamKeysErrorBody(status int, message string) []byte {
	b, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"message": message,
			"type":    "upstream_error",
			"code":    status,
		},
	})
	return b
}

func waitForRetry(ctx context.Context, baseDelay time.Duration) error {
	delay := baseDelay
	if delay <= 0 {
		delay = time.Second
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func nextRetryDelay(delay time.Duration) time.Duration {
	if delay <= 0 {
		return time.Second
	}
	if delay >= 30*time.Second {
		return 30 * time.Second
	}
	delay *= 2
	if delay > 30*time.Second {
		return 30 * time.Second
	}
	return delay
}

type upstreamRateLimitScope struct {
	upstreamModel
	baseURL string
}

func rateLimitScope(name, model string, upstream *UpstreamConfig) upstreamRateLimitScope {
	return upstreamRateLimitScope{upstreamModel{effectiveUpstreamName(name), model}, upstream.BaseURL}
}

type upstreamRateLimitKey struct {
	upstreamRateLimitScope
	key string
}

type upstreamKeyCooldown struct {
	until    time.Time
	fallback time.Duration
}

var (
	upstreamCooldownMu        sync.Mutex
	upstreamCooldowns         = map[upstreamRateLimitKey]upstreamKeyCooldown{}
	upstreamCooldownLastPrune time.Time
)

// Retry-After 支持整秒和 HTTP 日期。已到期的日期允许立即重试。
func parseRetryAfter(value string, now time.Time) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			date, err := http.ParseTime(value)
			if err != nil {
				return 0, false
			}
			return max(date.Sub(now), 0), true
		}
	}
	const maxDelay = time.Duration(1<<63 - 1)
	seconds, err := strconv.ParseUint(value, 10, 64)
	if err != nil || seconds > uint64(maxDelay/time.Second) {
		return maxDelay, true
	}
	return time.Duration(seconds) * time.Second, true
}

func (scope upstreamRateLimitScope) record429(key, retryAfter string, started time.Time) time.Time {
	now := time.Now()
	delay, hasRetryAfter := parseRetryAfter(retryAfter, now)
	upstreamCooldownMu.Lock()
	defer upstreamCooldownMu.Unlock()
	// 保留短期的退避历史，空闲的旧模型或 Key 不会长期累积。
	if now.Sub(upstreamCooldownLastPrune) >= time.Minute {
		for k, c := range upstreamCooldowns {
			if now.Sub(c.until) >= time.Minute {
				delete(upstreamCooldowns, k)
			}
		}
		upstreamCooldownLastPrune = now
	}
	id := upstreamRateLimitKey{scope, key}
	cooldown := upstreamCooldowns[id]
	if !hasRetryAfter {
		// 同一批在途请求只推进一次退避，避免并发 429 将 1 秒瞬间累加到 30 秒。
		if cooldown.until.After(started) {
			return cooldown.until
		}
		if now.Sub(cooldown.until) >= time.Minute {
			cooldown.fallback = 0
		}
		delay = nextRetryDelay(cooldown.fallback)
		cooldown.fallback = delay
	}
	// 同时收到多个 429 时，较短的通知不可覆盖较长的冷却。
	if until := now.Add(delay); until.After(cooldown.until) {
		cooldown.until = until
	}
	upstreamCooldowns[id] = cooldown
	return cooldown.until
}

func (scope upstreamRateLimitScope) recordSuccess(key string, started time.Time) {
	upstreamCooldownMu.Lock()
	defer upstreamCooldownMu.Unlock()
	id := upstreamRateLimitKey{scope, key}
	if c, ok := upstreamCooldowns[id]; ok && !c.until.After(started) {
		delete(upstreamCooldowns, id)
	}
}

type upstreamKeyChoice struct {
	key     string
	index   int
	keys    []string
	wait    time.Duration
	blocked int
}

func (scope upstreamRateLimitScope) handle429(ctx context.Context, resp *http.Response, choice upstreamKeyChoice, started time.Time, clientAPI, proxyLabel string) (string, int) {
	until := scope.record429(choice.key, resp.Header.Get("Retry-After"), started)
	resp.Body.Close()
	logWithClientKeyf(ctx, "[upstream retry] api=%s ip=%s upstream=%s model=%s key=%s proxy=%s status=429 retry_at=%s", clientAPI, clientIPFromContext(ctx), scope.name, scope.model, formatUpstreamAPIKeySlot(choice.index, len(choice.keys)), proxyLabel, until.Format(time.RFC3339Nano))
	return rotateUpstreamAPIKey(choice.keys, choice.index)
}

// 从当前首选 Key 开始找。全部冷却时记住最早恢复的 Key，唤醒后优先检查它。
func (scope upstreamRateLimitScope) readyUpstreamKey(upstream *UpstreamConfig, preferred string, triedPaymentKeys map[string]struct{}) upstreamKeyChoice {
	keys := validUpstreamAPIKeys(scope.name, upstream)
	if len(keys) == 0 && len(getUpstreamAPIKeys(upstream)) > 0 {
		return upstreamKeyChoice{blocked: http.StatusUnauthorized}
	}
	if len(triedPaymentKeys) > 0 {
		eligible := keys[:0]
		for _, key := range keys {
			if _, tried := triedPaymentKeys[key]; !tried {
				eligible = append(eligible, key)
			}
		}
		if len(eligible) == 0 {
			return upstreamKeyChoice{blocked: http.StatusPaymentRequired}
		}
		keys = eligible
	}
	upstreamCooldownMu.Lock()
	defer upstreamCooldownMu.Unlock()
	now := time.Now()
	if len(keys) == 0 {
		// 不要求鉴权的上游也按单 Key 冷却。
		return upstreamKeyChoice{index: -1, wait: max(upstreamCooldowns[upstreamRateLimitKey{scope, ""}].until.Sub(now), 0)}
	}
	start := 0
	for i, k := range keys {
		if k == preferred {
			start = i
			break
		}
	}
	var earliest upstreamKeyChoice
	for offset := range keys {
		i := (start + offset) % len(keys)
		key := keys[i]
		wait := max(upstreamCooldowns[upstreamRateLimitKey{scope, key}].until.Sub(now), 0)
		choice := upstreamKeyChoice{key: key, index: i, keys: keys, wait: wait}
		if wait == 0 {
			return choice
		}
		if earliest.wait == 0 || wait < earliest.wait {
			earliest = choice
		}
	}
	return earliest
}

func waitForKeyCooldown(ctx context.Context, delay time.Duration, configChanged <-chan struct{}) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-configChanged:
		return nil
	case <-timer.C:
		return nil
	}
}

func shouldRetryUpstream5xx(status int) bool {
	switch status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout, http.StatusInternalServerError:
		return true
	default:
		return false
	}
}

func cloneUpstreamConfig(cfg *UpstreamConfig) *UpstreamConfig {
	if cfg == nil {
		return nil
	}
	cp := *cfg
	if cfg.CustomModels != nil {
		cp.CustomModels = append([]string(nil), cfg.CustomModels...)
	}
	return &cp
}

func sameStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameUpstreamConfig(a, b *UpstreamConfig) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.BaseURL == b.BaseURL &&
		a.APIKey == b.APIKey &&
		a.APIType == b.APIType &&
		a.ResponsesReasoningFormat == b.ResponsesReasoningFormat &&
		a.KeyMode == b.KeyMode &&
		sameStringSlice(a.CustomModels, b.CustomModels)
}

// upstreamsConfigChanged 判断上游连接相关配置是否变化（模型列表依赖这些字段）。
// 别名、推理映射、代理等不影响上游模型列表。
func upstreamsConfigChanged(oldMap map[string]*UpstreamConfig, newMap map[string]*UpstreamConfig) bool {
	if len(oldMap) != len(newMap) {
		return true
	}
	for name, newCfg := range newMap {
		oldCfg, ok := oldMap[name]
		if !ok || !sameUpstreamConfig(oldCfg, newCfg) {
			return true
		}
	}
	return false
}

func normalizeSingleUpstream(cfg *UpstreamConfig) bool {
	if cfg == nil {
		return false
	}
	cfg.BaseURL = strings.TrimSpace(cfg.BaseURL)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	if cfg.APIType == "" {
		cfg.APIType = UpstreamOpenAI
	}
	cfg.ResponsesReasoningFormat = strings.TrimSpace(cfg.ResponsesReasoningFormat)
	switch strings.ToLower(strings.TrimSpace(cfg.KeyMode)) {
	case KeyModeRoundRobin:
		cfg.KeyMode = KeyModeRoundRobin
	default:
		cfg.KeyMode = "" // 默认故障后切换，保持配置文件干净
	}
	if len(cfg.CustomModels) > 0 {
		cleaned := make([]string, 0, len(cfg.CustomModels))
		for _, model := range cfg.CustomModels {
			model = strings.TrimSpace(model)
			if model != "" {
				cleaned = append(cleaned, model)
			}
		}
		cfg.CustomModels = cleaned
	}
	return cfg.BaseURL != ""
}

func sortedUpstreamNames(m map[string]*UpstreamConfig) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func getUpstreamModelsEndpoint(upstream *UpstreamConfig) string {
	if upstream == nil || upstream.BaseURL == "" {
		return ""
	}
	base := strings.TrimRight(upstream.BaseURL, "/")
	return base + "/models"
}

// ttfbReadCloser wraps an io.ReadCloser and logs the time-to-first-byte
// on the first Read call, then delegates all subsequent calls to the inner ReadCloser.
type ttfbReadCloser struct {
	inner      io.ReadCloser
	once       sync.Once
	start      time.Time
	upstream   string
	model      string
	clientAPI  string
	keySlot    string
	proxyLabel string
	ip         string
	clientKey  string
}

func (r *ttfbReadCloser) Read(p []byte) (int, error) {
	n, err := r.inner.Read(p)
	r.once.Do(func() {
		ttfb := time.Since(r.start)
		log.Printf("[ttfb] api=%s ip=%s upstream=%s model=%s key=%s proxy=%s ttfb=%s client_key=%s", r.clientAPI, r.ip, r.upstream, r.model, r.keySlot, r.proxyLabel, ttfb.Round(time.Millisecond), r.clientKey)
	})
	return n, err
}

func (r *ttfbReadCloser) Close() error {
	return r.inner.Close()
}

func fetchModelsFromUpstream(name string, cfg *UpstreamConfig) ([]ModelInfo, error) {
	if cfg == nil || cfg.BaseURL == "" {
		return []ModelInfo{}, nil
	}
	ownedBy := effectiveUpstreamName(name)
	if len(cfg.CustomModels) > 0 {
		var models []ModelInfo
		now := time.Now().Unix()
		for _, m := range cfg.CustomModels {
			models = append(models, ModelInfo{ID: m, Object: "model", Created: now, OwnedBy: ownedBy})
		}
		return models, nil
	}
	endpoint := getUpstreamModelsEndpoint(cfg)
	apiKeys := getUpstreamAPIKeys(cfg)
	if len(apiKeys) == 0 {
		apiKeys = []string{""}
	}
	// 整个拉取过程（含多 Key 轮换）共用一个 10 秒预算，避免上游不响应时页面一直转圈。
	ctx, cancel := context.WithTimeout(context.Background(), modelsFetchTimeout)
	defer cancel()
	start := nextUpstreamAPIKeyIndex(name, len(apiKeys))
	var lastErr error
	for i := 0; i < len(apiKeys); i++ {
		if ctx.Err() != nil {
			lastErr = fmt.Errorf("拉取模型列表超时（%s）", modelsFetchTimeout)
			break
		}
		apiKeyIndex := (start + i) % len(apiKeys)
		apiKey := apiKeys[apiKeyIndex]
		req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
		if err != nil {
			return nil, err
		}
		if apiKey != "" {
			if cfg.APIType == UpstreamAnthropic {
				req.Header.Set("x-api-key", apiKey)
				req.Header.Set("anthropic-version", "2023-06-01")
				req.Header.Set("anthropic-beta", "prompt-caching-2025-01-31")
			} else {
				req.Header.Set("Authorization", "Bearer "+apiKey)
			}
		}
		resp, err := modelsHTTPClient.Do(req)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				lastErr = fmt.Errorf("拉取模型列表超时（%s）", modelsFetchTimeout)
				break
			}
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			var result struct {
				Data []struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			if err := json.Unmarshal(body, &result); err != nil {
				return nil, err
			}
			var models []ModelInfo
			now := time.Now().Unix()
			for _, m := range result.Data {
				models = append(models, ModelInfo{ID: m.ID, Object: "model", Created: now, OwnedBy: ownedBy})
			}
			return models, nil
		}
		if (resp.StatusCode == http.StatusTooManyRequests || shouldRetryUpstream5xx(resp.StatusCode)) && len(apiKeys) > 1 {
			lastErr = fmt.Errorf("models endpoint retryable status %d on key %s", resp.StatusCode, formatUpstreamAPIKeySlot(apiKeyIndex, len(apiKeys)))
			continue
		}
		lastErr = fmt.Errorf("models endpoint status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		break
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("models endpoint request failed")
	}
	return nil, lastErr
}

// emptyCustomModelUpstreams 返回 normalize 后 custom_models 仍为空的上游名（已按名排序）。
// 仅统计 normalize 后保留下来的上游（有名字、有 BaseURL）；custom_models 是模型唯一来源，留空视为未配好。
func emptyCustomModelUpstreams(m map[string]*UpstreamConfig) []string {
	var empty []string
	for _, name := range sortedUpstreamNames(m) {
		if cfg := m[name]; cfg != nil && cfg.BaseURL != "" && len(cfg.CustomModels) == 0 {
			empty = append(empty, name)
		}
	}
	return empty
}

func effectiveUpstreamName(name string) string {
	if strings.TrimSpace(name) != "" {
		return strings.TrimSpace(name)
	}
	return "default"
}

func getConfiguredUpstreams() map[string]*UpstreamConfig {
	configMu.RLock()
	defer configMu.RUnlock()
	upstreams := make(map[string]*UpstreamConfig, len(upstreamCfgs))
	for name, cfg := range upstreamCfgs {
		upstreams[name] = cloneUpstreamConfig(cfg)
	}
	return upstreams
}

func resolveUpstream(name string) (string, *UpstreamConfig) {
	configMu.RLock()
	defer configMu.RUnlock()
	resolvedName := strings.TrimSpace(name)
	if resolvedName == "" {
		return "", nil
	}
	if cfg := cloneUpstreamConfig(upstreamCfgs[resolvedName]); cfg != nil {
		return resolvedName, cfg
	}
	return resolvedName, nil
}

// 上游可达性探测（仅 TCP 拨号，结果缓存 30 秒，避免 /health 频繁请求打爆上游）。
const healthCacheTTL = 30 * time.Second

var (
	healthCacheMu sync.Mutex
	healthCacheAt time.Time
	healthCache   map[string]bool
)

func upstreamReachability() map[string]bool {
	healthCacheMu.Lock()
	if healthCache != nil && time.Since(healthCacheAt) < healthCacheTTL {
		cached := healthCache
		healthCacheMu.Unlock()
		return cached
	}
	healthCacheMu.Unlock()

	upstreams := getConfiguredUpstreams()
	result := make(map[string]bool, len(upstreams))
	for name, cfg := range upstreams {
		if cfg == nil || cfg.BaseURL == "" {
			result[name] = false
			continue
		}
		result[name] = dialUpstreamHost(cfg.BaseURL)
	}

	healthCacheMu.Lock()
	healthCache = result
	healthCacheAt = time.Now()
	healthCacheMu.Unlock()
	return result
}

// dialUpstreamHost 只做 TCP 连接，不发送请求，也不计费。
// 注意：走 SOCKS5 代理的别名，直连探测可能失败，此处反映的是网关到上游地址的可达性。
func dialUpstreamHost(baseURL string) bool {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Host
	if u.Port() == "" {
		port := "80"
		if u.Scheme == "https" {
			port = "443"
		}
		host = net.JoinHostPort(u.Hostname(), port)
	}
	conn, err := net.DialTimeout("tcp", host, 3*time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func countConfiguredModels() int {
	upstreams := getConfiguredUpstreams()
	seen := make(map[string]struct{}, 8)
	for _, cfg := range upstreams {
		for _, m := range cfg.CustomModels {
			trimmed := strings.TrimSpace(m)
			if trimmed == "" {
				continue
			}
			seen[trimmed] = struct{}{}
		}
	}
	return len(seen)
}

func getAliasModelInfos() []ModelInfo {
	configMu.RLock()
	defer configMu.RUnlock()
	if len(modelAlias) == 0 {
		return []ModelInfo{}
	}
	names := make([]string, 0, len(modelAlias))
	for name := range modelAlias {
		name = strings.TrimSpace(name)
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	now := time.Now().Unix()
	models := make([]ModelInfo, 0, len(names))
	for _, name := range names {
		models = append(models, ModelInfo{
			ID:      name,
			Object:  "model",
			Created: now,
			OwnedBy: "alias",
		})
	}
	return models
}

// ======================== 配置 ========================

var (
	port       string
	configPath = "config.json"
	modelAlias = map[string]ModelAlias{}
	// clientKeys 是客户端访问 /v1/* 用的密钥列表；为空时保持开放访问。
	clientKeys = []ClientKey{}

	reasoningEffortMap = map[string]string{}
	debugMode          bool
	configMu           sync.RWMutex
	configFileMu       sync.Mutex // 串行化管理面板保存、重载及其对应的内存更新
	configChanged      = make(chan struct{})
)

func configChangeSignal() <-chan struct{} {
	configMu.RLock()
	defer configMu.RUnlock()
	return configChanged
}

// ======================== 客户端来源 IP ========================

// clientIPKey 是 context 中携带客户端来源 IP 的私有键。
type clientIPKey struct{}

// withClientIP 把已解析的来源 IP 写入 context，供下游转发/日志复用。
func withClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, clientIPKey{}, ip)
}

// clientIPFromContext 读取 context 中的来源 IP；缺失时返回 "-"。
func clientIPFromContext(ctx context.Context) string {
	if ctx == nil {
		return "-"
	}
	if v, ok := ctx.Value(clientIPKey{}).(string); ok && v != "" {
		return v
	}
	return "-"
}

// clientIP 解析请求的真实来源 IP。
// 本站通过 Cloudflare 反代，优先取 Cloudflare 写入的来源头（CF-Connecting-IP、
// True-Client-IP），其次 X-Real-IP 与 X-Forwarded-For 链首地址；
// 都没有时回退到 TCP 层的 RemoteAddr（形如 1.2.3.4:5678，含端口）。
// 注意：CF 头仅在请求确实经由 Cloudflare 时可信；若源站可被直连，
// 客户端可伪造这些头，建议用防火墙限制源站只接受 Cloudflare 回源网段。
func clientIP(r *http.Request) string {
	if r == nil {
		return "-"
	}
	if v := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); v != "" {
		return v
	}
	if v := strings.TrimSpace(r.Header.Get("True-Client-IP")); v != "" {
		return v
	}
	if v := strings.TrimSpace(r.Header.Get("X-Real-IP")); v != "" {
		return v
	}
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		for _, part := range strings.Split(v, ",") {
			if ip := strings.TrimSpace(part); ip != "" {
				return ip
			}
		}
	}
	if v := strings.TrimSpace(r.RemoteAddr); v != "" {
		return v
	}
	return "-"
}

// ======================== 客户端 API 密钥认证 ========================

type clientKeyInfo struct {
	Name string
	Key  string
}

type clientKeyCtxKey struct{}

func withClientKeyInfo(ctx context.Context, info clientKeyInfo) context.Context {
	return context.WithValue(ctx, clientKeyCtxKey{}, info)
}

func clientKeyInfoFromContext(ctx context.Context) (clientKeyInfo, bool) {
	if ctx == nil {
		return clientKeyInfo{}, false
	}
	info, ok := ctx.Value(clientKeyCtxKey{}).(clientKeyInfo)
	return info, ok
}

// clientKeyLogLabel 返回日志用的密钥标识："名称(掩码)"；未启用密钥认证时为 "-"。
func clientKeyLogLabel(ctx context.Context) string {
	if info, ok := clientKeyInfoFromContext(ctx); ok {
		if info.Name != "" {
			return info.Name + "(" + maskAPIKey(info.Key) + ")"
		}
		return maskAPIKey(info.Key)
	}
	return "-"
}

// logWithClientKeyf 在日志行末追加 client_key=<名称(掩码)>，便于按密钥用户排查。
func logWithClientKeyf(ctx context.Context, format string, args ...any) {
	log.Printf(format+" client_key=%s", append(args, clientKeyLogLabel(ctx))...)
}

// clientAPIKeyFromRequest 从请求头取客户端 API Key，兼容 OpenAI（Authorization: Bearer）与 Anthropic（x-api-key）。
func clientAPIKeyFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if v := strings.TrimSpace(r.Header.Get("x-api-key")); v != "" {
		return v
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" {
		return ""
	}
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return auth
}

// findClientKey 按 Key 匹配已配置的客户端密钥（常量时间比较）。
func findClientKey(key string) (ClientKey, bool) {
	configMu.RLock()
	keys := append([]ClientKey{}, clientKeys...)
	configMu.RUnlock()
	for _, ck := range keys {
		if subtle.ConstantTimeCompare([]byte(ck.Key), []byte(key)) == 1 {
			return ck, true
		}
	}
	return ClientKey{}, false
}

func clientKeyAuthError(w http.ResponseWriter, r *http.Request, message string) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="llm2api"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	if strings.HasSuffix(strings.TrimRight(r.URL.Path, "/"), "/messages") {
		json.NewEncoder(w).Encode(map[string]any{
			"type":  "error",
			"error": map[string]any{"type": "authentication_error", "message": message},
		})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{"message": message, "type": "invalid_request_error", "code": "invalid_api_key"},
	})
}

// requireClientKey 校验客户端 API Key：未配置任何密钥时保持开放访问；
// 一旦配置了密钥，所有 /v1/* 请求必须携带匹配的密钥。
func requireClientKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		configMu.RLock()
		configured := len(clientKeys) > 0
		configMu.RUnlock()
		if !configured {
			next(w, r)
			return
		}
		key := clientAPIKeyFromRequest(r)
		if key == "" {
			log.Printf("[client auth] ip=%s path=%s missing api key", clientIP(r), r.URL.Path)
			clientKeyAuthError(w, r, "missing api key")
			return
		}
		ck, ok := findClientKey(key)
		if !ok {
			log.Printf("[client auth] ip=%s path=%s invalid api key=%s", clientIP(r), r.URL.Path, maskAPIKey(key))
			clientKeyAuthError(w, r, "invalid api key")
			return
		}
		next(w, r.WithContext(withClientKeyInfo(r.Context(), clientKeyInfo{Name: ck.Name, Key: ck.Key})))
	}
}

// ======================== 管理面板认证 ========================

const adminSessionIdleTimeout = 7 * 24 * time.Hour

var (
	adminPassword string
	adminSessions = &adminSessionStore{lastSeen: make(map[string]time.Time)}
)

type adminSessionStore struct {
	mu       sync.Mutex
	lastSeen map[string]time.Time
}

// 会话表仅在内存中保存令牌的校验值和最后活跃时间。
func adminSessionKey(token string) string {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("llm2api/admin-session/v1\x00" + adminPassword))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *adminSessionStore) pruneLocked(now time.Time) {
	for key, lastSeen := range s.lastSeen {
		if !now.Before(lastSeen.Add(adminSessionIdleTimeout)) {
			delete(s.lastSeen, key)
		}
	}
}

// 只有成功登录创建新会话时才集中清理过期记录。
func (s *adminSessionStore) create(key string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	s.lastSeen[key] = now
}

// check 的 touch 参数只用于管理页面和普通 API，SSE 不刷新最后活跃时间。
func (s *adminSessionStore) check(key string, now time.Time, touch bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	lastSeen, ok := s.lastSeen[key]
	if !ok || !now.Before(lastSeen.Add(adminSessionIdleTimeout)) {
		return false
	}
	if touch && now.After(lastSeen) {
		s.lastSeen[key] = now
	}
	return true
}

func (s *adminSessionStore) revoke(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.lastSeen, key)
}

const legacyAdminSessionCookie = "session"

func adminSessionCookieName(r *http.Request) string {
	// 同一主机上的 Cookie 跨端口共享。优先使用浏览器访问的端口，兼容容器端口映射。
	p := port
	if _, external, err := net.SplitHostPort(r.Host); err == nil {
		p = external
	}
	if n, err := strconv.ParseUint(p, 10, 16); err == nil {
		return "llm2api_session_" + strconv.FormatUint(n, 10)
	}
	return "llm2api_session"
}

func readAdminSessionCookie(r *http.Request) (*http.Cookie, error) {
	cookie, err := r.Cookie(adminSessionCookieName(r))
	if errors.Is(err, http.ErrNoCookie) {
		return r.Cookie(legacyAdminSessionCookie)
	}
	return cookie, err
}

func setAdminSessionCookie(w http.ResponseWriter, r *http.Request, name, token string, now time.Time) {
	c := &http.Cookie{
		Name:     name,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https"),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(adminSessionIdleTimeout / time.Second),
		Expires:  now.Add(adminSessionIdleTimeout),
	}
	if token == "" {
		c.MaxAge = -1
		c.Expires = time.Unix(1, 0).UTC()
	}
	http.SetCookie(w, c)
}

// 仅迁移或清除本实例已经验证过的旧 Cookie。
// 其它端口或服务也可能使用 session，不能因校验失败就删除它。
func clearOwnedLegacyAdminCookie(w http.ResponseWriter, r *http.Request, now time.Time) {
	if cookie, err := r.Cookie(legacyAdminSessionCookie); err == nil && cookie.Value != "" {
		if adminSessions.check(adminSessionKey(cookie.Value), now, false) {
			setAdminSessionCookie(w, r, legacyAdminSessionCookie, "", now)
		}
	}
}

func requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if adminPassword != "" {
			cookie, err := readAdminSessionCookie(r)
			if err != nil || cookie.Value == "" {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			now := time.Now().UTC()
			if !adminSessions.check(adminSessionKey(cookie.Value), now, true) {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			setAdminSessionCookie(w, r, adminSessionCookieName(r), cookie.Value, now)
			if cookie.Name == legacyAdminSessionCookie {
				setAdminSessionCookie(w, r, legacyAdminSessionCookie, "", now)
			}
		}
		next(w, r)
	}
}

func hasAdminSession(r *http.Request) bool {
	if adminPassword == "" {
		return true
	}
	cookie, err := readAdminSessionCookie(r)
	if err != nil || cookie.Value == "" {
		return false
	}
	return adminSessions.check(adminSessionKey(cookie.Value), time.Now(), false)
}

// GET 只检查（例如 SSE 重连失败后），POST 仅由用户在页面内交互时触发。
func adminSessionHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		if !hasAdminSession(r) {
			w.Header().Set("X-LLM2API-Session", "invalid")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPost:
		requireAuth(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func generateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if adminPassword == "" {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			renderLoginPage(w, "表单解析失败")
			return
		}
		if r.FormValue("password") != adminPassword {
			renderLoginPage(w, "密码错误")
			return
		}
		token, err := generateToken()
		if err != nil {
			renderLoginPage(w, "创建会话失败")
			return
		}
		now := time.Now().UTC()
		adminSessions.create(adminSessionKey(token), now)
		setAdminSessionCookie(w, r, adminSessionCookieName(r), token, now)
		clearOwnedLegacyAdminCookie(w, r, now)
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	if hasAdminSession(r) {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	renderLoginPage(w, "")
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	now := time.Now().UTC()
	cookie, err := readAdminSessionCookie(r)
	if err == nil && cookie.Value != "" {
		// 校验旧 Cookie 归属后再撤销，避免误删其他实例的旧 Cookie。
		key := adminSessionKey(cookie.Value)
		valid := adminSessions.check(key, now, false)
		adminSessions.revoke(key)
		if valid && cookie.Name == legacyAdminSessionCookie {
			setAdminSessionCookie(w, r, legacyAdminSessionCookie, "", now)
		}
		adminEvents.publish(adminSessionChanged)
	}
	clearOwnedLegacyAdminCookie(w, r, now)
	setAdminSessionCookie(w, r, adminSessionCookieName(r), "", now)
	http.Redirect(w, r, "/login", http.StatusFound)
}

// ======================== 管理面板实时事件 ========================

type adminEventFlags uint8

const (
	adminRequestsChanged adminEventFlags = 1 << iota
	adminStatsChanged
	adminSessionChanged
)

type adminEventSubscriber struct {
	wake    chan struct{}
	pending adminEventFlags // 由 adminEventHub.mu 保护
}

type adminEventHub struct {
	mu          sync.Mutex
	subscribers map[*adminEventSubscriber]struct{}
}

var adminEvents = adminEventHub{subscribers: make(map[*adminEventSubscriber]struct{})}

func (h *adminEventHub) subscribe() *adminEventSubscriber {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := &adminEventSubscriber{wake: make(chan struct{}, 1)}
	h.subscribers[s] = struct{}{}
	return s
}

func (h *adminEventHub) unsubscribe(s *adminEventSubscriber) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.subscribers, s)
}

func (h *adminEventHub) publish(flags adminEventFlags) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subscribers {
		s.pending |= flags
		select {
		case s.wake <- struct{}{}:
		default: // 客户端慢时合并变更，业务请求无需等待 SSE 写入。
		}
	}
}

func (h *adminEventHub) take(s *adminEventSubscriber) adminEventFlags {
	h.mu.Lock()
	defer h.mu.Unlock()
	flags := s.pending
	s.pending = 0
	return flags
}

type activeRequest struct {
	ID         int64  `json:"id"`
	Alias      string `json:"alias"`
	Model      string `json:"model"`
	Upstream   string `json:"upstream"`
	IP         string `json:"ip"`
	ClientName string `json:"client_name,omitempty"`
	Endpoint   string `json:"endpoint"`
	Stream     bool   `json:"stream"`
	StartedAt  int64  `json:"started_at"`
	State      string `json:"state"`
	RetryAt    int64  `json:"retry_at,omitempty"`
}

var (
	activeRequestsMu sync.Mutex
	activeRequests   = make(map[int64]activeRequest)
)

type activeRequestKey struct{}

func trackActiveRequest(r *http.Request, id int64, alias, model, upstream string, stream bool) (*http.Request, func()) {
	client, _ := clientKeyInfoFromContext(r.Context())
	ip := clientIPFromContext(r.Context())
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	// 来源头的解析沿用现有优先级，面板只展示合法 IP，避免将任意头文本带入事件。
	if net.ParseIP(ip) == nil {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err == nil && net.ParseIP(host) != nil {
			ip = host
		} else {
			ip = "-"
		}
	}
	entry := activeRequest{
		ID: id, Alias: strings.TrimSpace(alias), Model: model, Upstream: upstream,
		IP: ip, ClientName: client.Name, Endpoint: r.URL.Path, Stream: stream,
		StartedAt: time.Now().UnixMilli(), State: "preparing",
	}
	activeRequestsMu.Lock()
	activeRequests[id] = entry
	activeRequestsMu.Unlock()
	adminEvents.publish(adminRequestsChanged)
	return r.WithContext(context.WithValue(r.Context(), activeRequestKey{}, id)), func() {
		activeRequestsMu.Lock()
		delete(activeRequests, id)
		activeRequestsMu.Unlock()
		adminEvents.publish(adminRequestsChanged)
	}
}

func updateActiveRequest(ctx context.Context, model, upstream, state string, wait time.Duration) {
	id, ok := ctx.Value(activeRequestKey{}).(int64)
	if !ok {
		return
	}
	var retryAt int64
	if wait > 0 {
		retryAt = time.Now().Add(wait).UnixMilli()
	}
	activeRequestsMu.Lock()
	entry, ok := activeRequests[id]
	changed := ok && (entry.Model != model || entry.Upstream != upstream || entry.State != state || entry.RetryAt != retryAt)
	if changed {
		entry.Model, entry.Upstream, entry.State, entry.RetryAt = model, upstream, state, retryAt
		activeRequests[id] = entry
	}
	activeRequestsMu.Unlock()
	if changed {
		adminEvents.publish(adminRequestsChanged)
	}
}

func activeRequestsSnapshot() ([]byte, error) {
	activeRequestsMu.Lock()
	requests := make([]activeRequest, 0, len(activeRequests))
	for _, entry := range activeRequests {
		requests = append(requests, entry)
	}
	activeRequestsMu.Unlock()
	sort.Slice(requests, func(i, j int) bool { return requests[i].ID > requests[j].ID })
	return json.Marshal(map[string]any{"now": time.Now().UnixMilli(), "requests": requests})
}

// ======================== Token 统计 ========================

type ModelStats struct {
	RequestCount     int64 `json:"request_count"`
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	TotalTokens      int64 `json:"total_tokens"`
}

// DailyStats 单日统计，每天0点自动重置
type DailyStats struct {
	Date          string                 `json:"date"`
	TotalRequests int64                  `json:"total_requests"`
	Models        map[string]*ModelStats `json:"models"`
}

type TokenStatsData struct {
	Today  *DailyStats  `json:"today,omitempty"`
	Recent []DailyStats `json:"recent,omitempty"` // 最近 7 天（不含今日），新→旧排列
}

// maxRecentDays 最近 7 天统计保留的天数（不含今日）。
const maxRecentDays = 7

var (
	tokenStats     = &TokenStatsData{Today: newDailyStats(getToday())}
	tokenStatsMu   sync.Mutex
	tokenStatsPath = "stats.json"
)

// ======================== 数据模型 ========================

type OpenAIRequest struct {
	Model           string         `json:"model"`
	Messages        []Message      `json:"messages"`
	Stream          bool           `json:"stream"`
	Temperature     *float64       `json:"temperature,omitempty"`
	MaxTokens       int            `json:"max_tokens,omitempty"`
	TopP            *float64       `json:"top_p,omitempty"`
	Thinking        any            `json:"thinking,omitempty"`
	ReasoningEffort string         `json:"reasoning_effort,omitempty"`
	ExtraBody       map[string]any `json:"extra_body,omitempty"`
	StreamOptions   any            `json:"stream_options,omitempty"`
	Tools           []Tool         `json:"tools,omitempty"`
	ToolChoice      any            `json:"tool_choice,omitempty"`
}

type Message struct {
	Role             string     `json:"role,omitempty"`
	Content          any        `json:"content,omitempty"`
	ToolCalls        []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID       string     `json:"tool_call_id,omitempty"`
	Name             string     `json:"name,omitempty"`
	ReasoningContent *string    `json:"reasoning_content,omitempty"`
}

type ToolCall struct {
	ID       string       `json:"id"`
	Type     string       `json:"type"`
	Function FunctionCall `json:"function"`
}

type FunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type Tool struct {
	Type     string       `json:"type"`
	Function ToolFunction `json:"function"`
	// CacheControl 是 Anthropic prompt caching 的断点标记，客户端可能挂在
	// tool 层或 function 层（见 convertOpenAIToolsToAnthropic 的两种读取路径）。
	// 必须显式声明，否则序列化时会丢掉 —— 缺了它缓存永远不命中。
	CacheControl any `json:"cache_control,omitempty"`
}

type ToolFunction struct {
	Name         string         `json:"name"`
	Description  string         `json:"description"`
	Parameters   map[string]any `json:"parameters"`
	CacheControl any            `json:"cache_control,omitempty"`
}

type UpstreamType string

const (
	UpstreamOpenAI    UpstreamType = "openai"
	UpstreamAnthropic UpstreamType = "anthropic"
	UpstreamResponses UpstreamType = "openai-responses"
)

type UpstreamConfig struct {
	BaseURL                  string       `json:"base_url"`
	APIKey                   string       `json:"api_key"`
	APIType                  UpstreamType `json:"api_type"`
	CustomModels             []string     `json:"custom_models,omitempty"`
	ResponsesReasoningFormat string       `json:"responses_reasoning_format,omitempty"`
	// KeyMode 控制多 Key 的使用方式：
	//   "" / "failover"（默认）：固定用当前这把，只有它失败（401/402/429/5xx）才切到下一把并固定下来；
	//   "round_robin"：每请求按顺序轮换下一把。
	KeyMode string `json:"key_mode,omitempty"`
	// DisableAnthropicAutoCache 关闭「Anthropic 上游自动 prompt caching」。
	// 默认关闭(false)即启用自动缓存：请求顶层注入 cache_control，
	// 由上游自动把断点放到最后一个可缓存块并随对话前移。
	// 之所以默认开启：下游客户端（Cherry Studio / WorkBuddy 等）说的是
	// OpenAI 协议，不会打 cache_control 断点，不注入则命中率恒为 0。
	DisableAnthropicAutoCache bool `json:"disable_anthropic_auto_cache,omitempty"`
}

type AppConfig struct {
	ModelAlias map[string]ModelAlias `json:"model_alias"`

	ReasoningEffortMap map[string]string          `json:"reasoning_effort_map"`
	Socks5Proxies      []Socks5Proxy              `json:"socks5_proxies,omitempty"`
	Upstreams          map[string]*UpstreamConfig `json:"upstreams,omitempty"`
	ClientKeys         []ClientKey                `json:"client_keys,omitempty"`
}

// ClientKey 是客户端访问 /v1/* 时使用的 API Key，Name 仅用于后台展示与日志标识。
type ClientKey struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

type ModelAlias struct {
	TargetModel string `json:"target_model"`
	Upstream    string `json:"upstream,omitempty"`
	Socks5Proxy string `json:"socks5_proxy,omitempty"`
}

// ======================== Anthropic Messages API 类型 ========================

type AnthropicRequest struct {
	Model       string             `json:"model"`
	Messages    []AnthropicMessage `json:"messages"`
	System      any                `json:"system,omitempty"`
	MaxTokens   int                `json:"max_tokens,omitempty"`
	Temperature *float64           `json:"temperature,omitempty"`
	TopP        *float64           `json:"top_p,omitempty"`
	Stream      bool               `json:"stream,omitempty"`
	Tools       []AnthropicTool    `json:"tools,omitempty"`
	ToolChoice  any                `json:"tool_choice,omitempty"`
	Metadata    any                `json:"metadata,omitempty"`
	Thinking    any                `json:"thinking,omitempty"`
}

type AnthropicMessage struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

type AnthropicContent struct {
	Type      string `json:"type"`
	Text      string `json:"text,omitempty"`
	Thinking  string `json:"thinking,omitempty"`
	Signature string `json:"signature,omitempty"`
	ID        string `json:"id,omitempty"`
	Name      string `json:"name,omitempty"`
	Input     any    `json:"input,omitempty"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	Content   any    `json:"content,omitempty"`
}

type AnthropicTool struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	InputSchema any    `json:"input_schema"`
}

type AnthropicResponse struct {
	ID           string             `json:"id"`
	Type         string             `json:"type"`
	Role         string             `json:"role"`
	Content      []AnthropicContent `json:"content"`
	Model        string             `json:"model"`
	StopReason   string             `json:"stop_reason"`
	StopSequence *string            `json:"stop_sequence"`
	Usage        *AnthropicUsage    `json:"usage,omitempty"`
}

type AnthropicUsage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

// ======================== Responses API 类型 ========================

type ResponsesAPIRequest struct {
	Model             string          `json:"model"`
	Input             any             `json:"input"`
	Messages          []Message       `json:"messages,omitempty"`
	Instructions      string          `json:"instructions,omitempty"`
	Stream            bool            `json:"stream,omitempty"`
	Temperature       float64         `json:"temperature,omitempty"`
	MaxTokens         int             `json:"max_output_tokens,omitempty"`
	TopP              float64         `json:"top_p,omitempty"`
	FrequencyPenalty  float64         `json:"frequency_penalty,omitempty"`
	PresencePenalty   float64         `json:"presence_penalty,omitempty"`
	Reasoning         ReasonEffort    `json:"reasoning,omitempty"`
	Include           []string        `json:"include,omitempty"`
	Store             *bool           `json:"store,omitempty"`
	Tools             []ResponsesTool `json:"tools,omitempty"`
	ToolChoice        any             `json:"tool_choice,omitempty"`
	ParallelToolCalls *bool           `json:"parallel_tool_calls,omitempty"`
	// PromptCacheKey 是 Codex 等客户端用于缓存路由的标识，原样转给 Chat 上游。
	PromptCacheKey string `json:"prompt_cache_key,omitempty"`
	Stop           any    `json:"stop,omitempty"`
	User           string `json:"user,omitempty"`
	StreamOptions  any    `json:"stream_options,omitempty"`
	Metadata       any    `json:"metadata,omitempty"`
}

type ResponsesTool struct {
	Type         string          `json:"type"`
	Name         string          `json:"name,omitempty"`
	Description  string          `json:"description,omitempty"`
	Parameters   map[string]any  `json:"parameters,omitempty"`
	Format       map[string]any  `json:"format,omitempty"`
	Function     *ToolFunction   `json:"function,omitempty"`
	Tools        []ResponsesTool `json:"tools,omitempty"`
	CacheControl any             `json:"cache_control,omitempty"`
}

type ResponseToolNameMapping struct {
	Namespace string
	Name      string
	// Custom 表示该工具在 Responses 里是 custom（自由文本）工具，发给 chat 上游时被编码成
	// 只有一个字符串参数 customToolInputArg 的 function；响应方向要还原成 custom_tool_call。
	Custom bool
}

// customToolInputArg 是 custom 工具编码成 function 后唯一的字符串参数名。
const customToolInputArg = "input"

// defaultResponsesToolNamespace 是 Codex 的默认命名空间，展平时不加前缀（与 new-api 一致），
// 这样 functions.exec 发给上游的名字就是 exec，而不是 functions__exec。
const defaultResponsesToolNamespace = "functions"

type ReasonEffort struct {
	Effort string `json:"effort,omitempty"`
}

// ======================== 配置管理 ========================

// loadConfig 只读配置，解析失败时不返回部分解码的配置。
func loadConfig(path string) (AppConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return AppConfig{}, err
	}
	var cfg *AppConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return AppConfig{}, fmt.Errorf("配置文件解析失败: %w", err)
	}
	if cfg == nil {
		return AppConfig{}, errors.New("配置文件必须是 JSON 对象，不能为 null")
	}
	normalizeConfig(cfg)
	return *cfg, nil
}

// 仅启动时初始化缺失文件。独占创建，避免覆盖读取后由其他进程创建的文件。
func loadOrCreateConfig(path string) (AppConfig, error) {
	cfg, err := loadConfig(path)
	if !errors.Is(err, os.ErrNotExist) {
		return cfg, err
	}
	normalizeConfig(&cfg)
	return cfg, writeConfigFile(path, cfg, os.O_EXCL)
}

func normalizeConfig(cfg *AppConfig) {
	if cfg.ModelAlias == nil {
		cfg.ModelAlias = map[string]ModelAlias{}
	}
	for key, alias := range cfg.ModelAlias {
		trimmedKey := strings.TrimSpace(key)
		alias.TargetModel = strings.TrimSpace(alias.TargetModel)
		alias.Upstream = strings.TrimSpace(alias.Upstream)
		alias.Socks5Proxy = strings.TrimSpace(alias.Socks5Proxy)
		if trimmedKey == "" {
			delete(cfg.ModelAlias, key)
			continue
		}
		if trimmedKey != key {
			delete(cfg.ModelAlias, key)
		}
		cfg.ModelAlias[trimmedKey] = alias
	}

	if cfg.ReasoningEffortMap == nil {
		cfg.ReasoningEffortMap = map[string]string{}
	}
	// Proxies are keyed by socks5ProxyRef, so entries sharing an address but using different
	// usernames are all kept. adminConfigHandler rejects blank or duplicate rows before this runs.
	normalizedProxies := make([]Socks5Proxy, 0, len(cfg.Socks5Proxies))
	proxyRefs := make(map[string]struct{}, len(cfg.Socks5Proxies))
	for _, proxy := range cfg.Socks5Proxies {
		proxy.Addr = strings.TrimSpace(proxy.Addr)
		proxy.Name = strings.TrimSpace(proxy.Name)
		proxy.Username = strings.TrimSpace(proxy.Username)
		if proxy.Addr == "" {
			continue
		}
		if _, exists := proxyRefs[socks5ProxyRef(proxy)]; exists {
			continue
		}
		proxyRefs[socks5ProxyRef(proxy)] = struct{}{}
		normalizedProxies = append(normalizedProxies, proxy)
	}
	cfg.Socks5Proxies = normalizedProxies
	// Rewrite legacy addr-only / name references to the canonical ref so they keep pointing at the
	// same proxy once more proxies share that address. Unknown refs stay for the orphan check.
	for key, alias := range cfg.ModelAlias {
		if p, ok := findSocks5Proxy(cfg.Socks5Proxies, alias.Socks5Proxy); ok {
			alias.Socks5Proxy = socks5ProxyRef(p)
		}
		cfg.ModelAlias[key] = alias
	}
	// 不静默清空 alias.Socks5Proxy：保留引用，交由 adminConfigHandler POST 阶段
	// 校验"孤儿代理引用"并返回 400，避免用户不知情地丢失配置。
	if cfg.Upstreams == nil {
		cfg.Upstreams = map[string]*UpstreamConfig{}
	}
	normalizedUpstreams := make(map[string]*UpstreamConfig, len(cfg.Upstreams))
	for name, upstream := range cfg.Upstreams {
		trimmedName := strings.TrimSpace(name)
		copied := cloneUpstreamConfig(upstream)
		if trimmedName == "" || !normalizeSingleUpstream(copied) {
			continue
		}
		normalizedUpstreams[trimmedName] = copied
	}
	cfg.Upstreams = normalizedUpstreams
	// 客户端密钥：去空白、按 Key 去重；缺名称的补默认名（后台保存时会先校验，不会走到这里）。
	if cfg.ClientKeys != nil {
		normalizedKeys := make([]ClientKey, 0, len(cfg.ClientKeys))
		seenKeys := make(map[string]struct{}, len(cfg.ClientKeys))
		for _, ck := range cfg.ClientKeys {
			ck.Name = strings.TrimSpace(ck.Name)
			ck.Key = strings.TrimSpace(ck.Key)
			if ck.Key == "" {
				continue
			}
			if _, dup := seenKeys[ck.Key]; dup {
				continue
			}
			seenKeys[ck.Key] = struct{}{}
			if ck.Name == "" {
				ck.Name = "未命名"
			}
			normalizedKeys = append(normalizedKeys, ck)
		}
		cfg.ClientKeys = normalizedKeys
	}
	if len(cfg.Upstreams) == 0 {
		return
	}
}

func writeConfigFile(path string, cfg AppConfig, extraFlags int) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|extraFlags, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

func saveAndApplyConfig(path string, cfg AppConfig) (bool, error) {
	configFileMu.Lock()
	defer configFileMu.Unlock()
	if err := writeConfigFile(path, cfg, os.O_TRUNC); err != nil {
		return false, err
	}
	return applyConfig(cfg), nil
}

func reloadConfig(path string) (upstreams, models int, err error) {
	configFileMu.Lock()
	defer configFileMu.Unlock()
	cfg, err := loadConfig(path)
	if err != nil {
		return 0, 0, err
	}
	applyConfig(cfg)
	return len(cfg.Upstreams), countConfiguredModels(), nil
}

func applyConfig(cfg AppConfig) bool {
	configMu.Lock()
	defer configMu.Unlock()
	if cfg.ModelAlias != nil {
		modelAlias = cfg.ModelAlias
	}

	if cfg.ReasoningEffortMap != nil {
		reasoningEffortMap = cfg.ReasoningEffortMap
	}
	if cfg.ClientKeys != nil {
		clientKeys = cfg.ClientKeys
	} else {
		clientKeys = []ClientKey{}
	}
	upstreamsChanged := upstreamsConfigChanged(upstreamCfgs, cfg.Upstreams)
	upstreamCfgs = make(map[string]*UpstreamConfig, len(cfg.Upstreams))
	for name, upstream := range cfg.Upstreams {
		upstreamCfgs[name] = cloneUpstreamConfig(upstream)
	}
	// 配置（重新）应用时清空 401 黑名单与 failover 固定 Key：
	// 用户可能已经修正或替换了 Key。
	clearDisabledUpstreamKeys()
	clearStickyUpstreamKeys()

	socks5Mu.Lock()
	if cfg.Socks5Proxies != nil {
		socks5Proxies = cfg.Socks5Proxies
	}
	socks5Mu.Unlock()
	clearSocks5ClientCache()

	close(configChanged)
	configChanged = make(chan struct{})
	return upstreamsChanged
}

// isKnownAlias 判断 model 是否为已配置且填写了 target_model 的别名。
// 严格模式下客户端 model 必须是有效别名，否则推理请求将被拒绝。
func isKnownAlias(model string) bool {
	m := strings.TrimSpace(model)
	if m == "" {
		return false
	}
	configMu.RLock()
	alias, ok := modelAlias[m]
	configMu.RUnlock()
	return ok && alias.TargetModel != ""
}

func resolveModel(model string) (string, ModelAlias, string, *UpstreamConfig) {
	m := strings.TrimSpace(model)
	alias := ModelAlias{}
	configMu.RLock()
	if found, ok := modelAlias[m]; ok {
		alias = found
	}
	configMu.RUnlock()
	if alias.TargetModel != "" {
		m = alias.TargetModel
	}
	upstreamName, upstream := resolveUpstream(alias.Upstream)
	if m == "" {
		m = strings.TrimSpace(model)
	}
	return m, alias, upstreamName, upstream
}

// resolveProxyAddr 将代理名（name）解析为 addr；若传入的已是 addr 则原样返回。
// socks5 配置里 name 与 addr 都可能被引用，这里统一处理。
func resolveProxyAddr(proxyRef string) string {
	ref := strings.TrimSpace(proxyRef)
	if p, ok := configuredSocks5Proxy(ref); ok {
		return socks5ProxyRef(p)
	}
	return ref
}

func getConfiguredUpstreamCount() int {
	configMu.RLock()
	defer configMu.RUnlock()
	return len(upstreamCfgs)
}

func getReasoningEffortMap() map[string]string {
	configMu.RLock()
	defer configMu.RUnlock()
	cp := make(map[string]string, len(reasoningEffortMap))
	for k, v := range reasoningEffortMap {
		cp[k] = v
	}
	return cp
}

// ======================== Token 统计 ========================

func getToday() string {
	return time.Now().Format("2006-01-02")
}

func newDailyStats(date string) *DailyStats {
	return &DailyStats{Date: date, Models: map[string]*ModelStats{}}
}

// prependRecent 把某天统计放到 Recent 头部（同日期去重），并裁剪到最近 7 天。
func prependRecent(recent []DailyStats, day DailyStats, limit int) []DailyStats {
	out := make([]DailyStats, 0, len(recent)+1)
	out = append(out, day)
	for _, d := range recent {
		if d.Date == day.Date {
			continue
		}
		out = append(out, d)
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func checkAndResetDailyStats() bool {
	today := getToday()
	tokenStatsMu.Lock()
	defer tokenStatsMu.Unlock()
	if tokenStats.Today == nil {
		tokenStats.Today = newDailyStats(today)
		return true
	}
	if tokenStats.Today.Date == today {
		return false
	}
	old := tokenStats.Today
	oldDate := old.Date
	if oldDate != "" && old.TotalRequests > 0 {
		tokenStats.Recent = prependRecent(tokenStats.Recent, *old, maxRecentDays)
	}
	log.Printf("[统计] 日期变更 %s -> %s，归档昨日统计并重置", oldDate, today)
	tokenStats.Today = newDailyStats(today)
	return true
}

func loadTokenStats() {
	reset := func() {
		tokenStatsMu.Lock()
		tokenStats = &TokenStatsData{Today: newDailyStats(getToday())}
		tokenStatsMu.Unlock()
	}
	data, err := os.ReadFile(tokenStatsPath)
	if err != nil {
		reset()
		return
	}
	var st TokenStatsData
	if err := json.Unmarshal(data, &st); err != nil {
		reset()
		return
	}
	if st.Today == nil {
		st.Today = newDailyStats(getToday())
	}
	if st.Today.Models == nil {
		st.Today.Models = map[string]*ModelStats{}
	}
	if len(st.Recent) > maxRecentDays {
		st.Recent = st.Recent[:maxRecentDays]
	}
	for i := range st.Recent {
		if st.Recent[i].Models == nil {
			st.Recent[i].Models = map[string]*ModelStats{}
		}
	}
	tokenStatsMu.Lock()
	tokenStats = &st
	tokenStatsMu.Unlock()
	// 如果 stats.json 里的今日已是旧日期，归档进 Recent 并重置今日
	checkAndResetDailyStats()
}

// statsSaveSignal 用于把多次落盘请求合并成一次写入：
// 每个请求都启动一个 goroutine 并发写同一个文件，既浪费也可能写出损坏内容。
var statsSaveSignal = make(chan struct{}, 1)

func scheduleSaveTokenStats() {
	select {
	case statsSaveSignal <- struct{}{}:
	default: // 已有待处理的写入
	}
}

func startStatsSaver() {
	go func() {
		for range statsSaveSignal {
			saveTokenStats()
		}
	}()
}

// statsFileMu 串行化落盘：后台合并写入与手动保存（清空统计）可能同时发生，
// 两个写入者共用同一个临时文件名。
var statsFileMu sync.Mutex

func saveTokenStats() {
	tokenStatsMu.Lock()
	data, err := json.MarshalIndent(tokenStats, "", "  ")
	tokenStatsMu.Unlock()
	if err != nil {
		return
	}
	statsFileMu.Lock()
	defer statsFileMu.Unlock()
	// 先写临时文件再改名：写到一半崩溃或并发替换都不会留下半截 JSON。
	tmp := tokenStatsPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		log.Printf("写入 Token 统计失败: %v", err)
		return
	}
	if err := os.Rename(tmp, tokenStatsPath); err != nil {
		log.Printf("替换 Token 统计文件失败: %v", err)
		os.Remove(tmp)
	}
}

func recordTokenUsage(model string, promptTokens, completionTokens, totalTokens int64) {
	checkAndResetDailyStats()
	tokenStatsMu.Lock()
	if tokenStats.Today == nil {
		tokenStats.Today = newDailyStats(getToday())
	}
	tokenStats.Today.TotalRequests++
	dms, ok := tokenStats.Today.Models[model]
	if !ok {
		dms = &ModelStats{}
		tokenStats.Today.Models[model] = dms
	}
	dms.RequestCount++
	dms.PromptTokens += promptTokens
	dms.CompletionTokens += completionTokens
	dms.TotalTokens += totalTokens
	tokenStatsMu.Unlock()
	adminEvents.publish(adminStatsChanged)
	scheduleSaveTokenStats()
}

// recordUsageFromMap 从 usage map 中提取 token 计数并记录统计。
// 自动检测 Anthropic 格式（input_tokens）与 OpenAI 格式（prompt_tokens）。
func recordUsageFromMap(model string, usage map[string]any) {
	if usage == nil {
		return
	}
	var pt, ct float64
	if _, isAnthropic := usage["input_tokens"]; isAnthropic {
		inputTokens, _ := getFloat(usage, "input_tokens")
		cc, _ := getFloat(usage, "cache_creation_input_tokens")
		cr, _ := getFloat(usage, "cache_read_input_tokens")
		ct, _ = getFloat(usage, "output_tokens")
		pt = inputTokens + cc + cr
	} else {
		pt, _ = getFloat(usage, "prompt_tokens")
		ct, _ = getFloat(usage, "completion_tokens")
	}
	tt := pt + ct
	if tt > 0 {
		recordTokenUsage(model, int64(pt), int64(ct), int64(tt))
	}
}

// ======================== Thinking/Reasoning 判断 ========================

func numberFromAny(value any) (float64, bool) {
	switch v := value.(type) {
	case float64:
		return v, true
	case float32:
		return float64(v), true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case int32:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func reasoningEffortFromThinking(value any) string {
	switch v := value.(type) {
	case map[string]any:
		t, _ := v["type"].(string)
		switch strings.ToLower(t) {
		case "disabled":
			return "none"
		case "adaptive":
			return "xhigh"
		case "enabled":
			if budget, ok := numberFromAny(v["budget_tokens"]); ok && budget > 0 {
				switch {
				case budget < 4000:
					return "low"
				case budget <= 16000:
					return "medium"
				default:
					return "high"
				}
			}
			return "medium"
		}
	case map[string]string:
		switch strings.ToLower(v["type"]) {
		case "disabled":
			return "none"
		case "adaptive":
			return "xhigh"
		case "enabled":
			return "medium"
		}
	case bool:
		if v {
			return "medium"
		}
		return "none"
	}
	return ""
}

func ensureReasoningEffort(req *OpenAIRequest, alias ModelAlias) {
	if req == nil || req.ReasoningEffort != "" {
		return
	}
	if effort := reasoningEffortFromThinking(req.Thinking); effort != "" {
		if effort != "none" {
			req.ReasoningEffort = effort
		}
		return
	}
	if req.ExtraBody != nil {
		if effort := reasoningEffortFromThinking(req.ExtraBody["thinking"]); effort != "" {
			if effort != "none" {
				req.ReasoningEffort = effort
			}
			return
		}
	}
}

func shouldUseLegacyResponsesReasoningEffort(upstream *UpstreamConfig) bool {
	if upstream == nil {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(upstream.ResponsesReasoningFormat))
	return v == "reasoning_effort" || v == "legacy" || v == "legacy_reasoning_effort"
}

func setResponsesReasoningEffort(req map[string]any, effort string, upstream *UpstreamConfig) {
	if effort == "" || effort == "none" {
		return
	}
	if shouldUseLegacyResponsesReasoningEffort(upstream) {
		req["reasoning_effort"] = effort
		return
	}
	req["reasoning"] = map[string]any{"effort": effort}
}

func mapConfiguredReasoningEffort(effort string) string {
	if effort == "" {
		return ""
	}
	effortMap := getReasoningEffortMap()
	if mapped, ok := effortMap[effort]; ok {
		return mapped
	}
	return effort
}

// ======================== 上游格式转换 ========================

// reasoningEffortToAnthropicThinking maps OpenAI-compatible reasoning_effort
// to Anthropic thinking with a default budget_tokens (required by Anthropic API).
func reasoningEffortToAnthropicThinking(effort string) map[string]any {
	switch strings.ToLower(effort) {
	case "low":
		return map[string]any{"type": "enabled", "budget_tokens": 4000}
	case "medium":
		return map[string]any{"type": "enabled", "budget_tokens": 16000}
	case "high":
		return map[string]any{"type": "enabled", "budget_tokens": 32000}
	case "xhigh":
		return map[string]any{"type": "enabled", "budget_tokens": 64000}
	case "adaptive":
		return map[string]any{"type": "enabled", "budget_tokens": 32000}
	case "":
		return nil
	default:
		return map[string]any{"type": "enabled", "budget_tokens": 16000}
	}
}

// buildAnthropicThinking picks the Anthropic thinking config from an OpenAI-style
// request body: prefer explicit thinking, fall back to reasoning_effort.
func buildAnthropicThinking(req map[string]any) any {
	if thinking, ok := req["thinking"]; ok {
		if tm, ok := thinking.(map[string]any); ok {
			if t, _ := tm["type"].(string); strings.EqualFold(t, "enabled") {
				if _, has := tm["budget_tokens"]; !has {
					tm["budget_tokens"] = 16000
				}
			}
			return tm
		}
		if tm, ok := thinking.(map[string]string); ok {
			switch strings.ToLower(tm["type"]) {
			case "disabled":
				return nil
			case "enabled":
				return map[string]any{"type": "enabled", "budget_tokens": 16000}
			default:
				return map[string]any{"type": tm["type"]}
			}
		}
		return thinking
	}
	if re, ok := req["reasoning_effort"].(string); ok && re != "" && re != "none" {
		return reasoningEffortToAnthropicThinking(re)
	}
	return nil
}

// openAIToAnthropicRequest 将 OpenAI Chat 请求转为 Anthropic Messages 格式。
// autoCache 为 true 时注入顶层 cache_control 启用 Anthropic 自动 prompt caching
// （断点由上游自动放在最后一个可缓存块，并随对话增长前移）。
func openAIToAnthropicRequest(body []byte) []byte {
	return openAIToAnthropicRequestEx(body, false)
}

// openAIToAnthropicRequestEx 是 openAIToAnthropicRequest 的扩展版，可控制自动缓存注入。
func openAIToAnthropicRequestEx(body []byte, autoCache bool) []byte {
	var req map[string]any
	if err := json.Unmarshal(body, &req); err != nil {
		return body
	}

	model, _ := req["model"].(string)
	msgs, _ := req["messages"].([]any)

	// system 在 OpenAI 里是 messages 里的一个 role，在 Anthropic 里是顶层字段。
	// 上游是 Anthropic 时 system 必须提升到顶层，且要保留 cache_control 断点
	// （Anthropic 的 prompt caching 只在显式断点处生效，剥掉就永远不命中）。
	var systemBlocks []map[string]any
	var anthropicMsgs []map[string]any

	// anthropicTextBlock 构造 text block，透传 cache_control（若客户端带了）。
	anthropicTextBlock := func(text string, src map[string]any) map[string]any {
		block := map[string]any{"type": "text", "text": text}
		if cc, ok := src["cache_control"]; ok && cc != nil {
			block["cache_control"] = cc
		}
		return block
	}

	handleContent := func(content any, role string) []map[string]any {
		var blocks []map[string]any
		switch c := content.(type) {
		case string:
			if c != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": c})
			}
		case []any:
			for _, item := range c {
				if p, ok := item.(map[string]any); ok {
					switch p["type"] {
					case "text":
						if t, ok := p["text"].(string); ok && t != "" {
							blocks = append(blocks, anthropicTextBlock(t, p))
						}
					case "image_url":
						blocks = append(blocks, convertOpenAIImageToAnthropic(p))
					}
				}
			}
		}
		return blocks
	}

	// Anthropic 协议要求：assistant 消息中所有 tool_use 的 tool_result，
	// 必须全部出现在紧接着的下一条消息里。OpenAI 协议的并行工具调用会产生
	// 多条连续的 role=tool 消息，若逐个转成独立 user 消息，上游会拒收：
	//   messages.N: `tool_use` ids were found without `tool_result` blocks
	//   immediately after: toolu_xxx
	// 因此把连续的 tool 消息合并进同一条 user 消息（Anthropic 允许一条消息
	// 携带多个 tool_result 块）。
	var pendingToolResults []map[string]any
	flushToolResults := func() {
		if len(pendingToolResults) == 0 {
			return
		}
		anthropicMsgs = append(anthropicMsgs, map[string]any{
			"role":    "user",
			"content": pendingToolResults,
		})
		pendingToolResults = nil
	}

	for _, m := range msgs {
		msg, _ := m.(map[string]any)
		if msg == nil {
			continue
		}
		role, _ := msg["role"].(string)
		content := msg["content"]

		if role == "system" {
			// 两种形态都要接：字符串（常见）与 block 数组（带 cache_control 的客户端）。
			// 原实现只处理字符串，数组形态被静默丢弃 —— 整个 system 消息消失。
			for _, blk := range handleContent(content, role) {
				if bt, _ := blk["type"].(string); bt == "text" {
					systemBlocks = append(systemBlocks, blk)
				}
			}
			continue
		}

		// 注意：flush 必须放在 tool 分支之后 —— 若放在这里，每条 tool 消息
		// 到达时都会先把上一条冲出去，导致连续的 tool_result 仍被拆成多条消息。
		if role == "assistant" {
			flushToolResults()
			var blocks []map[string]any

			if rc, ok := msg["reasoning_content"].(string); ok && rc != "" {
				blocks = append(blocks, map[string]any{"type": "thinking", "thinking": rc})
			}

			blocks = append(blocks, handleContent(content, role)...)

			if tcs, ok := msg["tool_calls"].([]any); ok && len(tcs) > 0 {
				for _, tc := range tcs {
					tcMap, _ := tc.(map[string]any)
					id, _ := tcMap["id"].(string)
					fn, _ := tcMap["function"].(map[string]any)
					name, _ := fn["name"].(string)
					var args any = map[string]any{}
					if rawArgs, ok := fn["arguments"]; ok && rawArgs != nil {
						switch v := rawArgs.(type) {
						case string:
							if v != "" {
								var parsed any
								if json.Unmarshal([]byte(v), &parsed) == nil {
									args = parsed
								}
							}
						default:
							b, _ := json.Marshal(v)
							var parsed any
							if json.Unmarshal(b, &parsed) == nil {
								args = parsed
							}
						}
					}
					blocks = append(blocks, map[string]any{
						"type": "tool_use", "id": id, "name": name, "input": args,
					})
				}
			}

			if len(blocks) == 0 {
				blocks = append(blocks, map[string]any{"type": "text", "text": ""})
			}
			anthropicMsgs = append(anthropicMsgs, map[string]any{"role": "assistant", "content": blocks})
			continue
		}

		if role == "tool" {
			toolCallID, _ := msg["tool_call_id"].(string)
			var resultText string
			if s, ok := content.(string); ok {
				resultText = s
			} else {
				b, _ := json.Marshal(content)
				resultText = string(b)
			}
			// 攒着不立即发出：连续的多个 tool 消息最终会合并成同一条
			// user 消息，满足 Anthropic「所有 tool_result 必须在紧邻的
			// 下一条消息中」的约束。
			pendingToolResults = append(pendingToolResults, map[string]any{
				"type": "tool_result", "tool_use_id": toolCallID, "content": resultText,
			})
			continue
		}

		if role == "user" {
			flushToolResults()
			blocks := handleContent(content, role)
			if len(blocks) == 0 {
				continue
			}
			anthropicMsgs = append(anthropicMsgs, map[string]any{"role": "user", "content": blocks})
		}
	}

	flushToolResults()

	if len(anthropicMsgs) == 0 {
		return body
	}
	anthropicReq := map[string]any{
		"model":      model,
		"messages":   anthropicMsgs,
		"max_tokens": 4096,
	}
	// system：统一发数组块形态。
	// ① 断点是块级属性，只有数组形态能承载 cache_control；
	// ② 实测部分 Anthropic 中转上游对字符串形态的 system 处理有缺陷
	//    （长文本被整个忽略，input_tokens 只剩几十），数组形态才可靠。
	// Anthropic 官方 Messages API 两种形态都接受，数组形态是更通用的写法。
	if len(systemBlocks) > 0 {
		anthropicReq["system"] = systemBlocks
	}
	if stream, _ := req["stream"].(bool); stream {
		anthropicReq["stream"] = true
	}
	// 同 openAIToResponsesRequest：按 key 存在性判断，保留显式传入的 0
	if temp, ok := req["temperature"].(float64); ok {
		anthropicReq["temperature"] = temp
	}
	if topP, ok := req["top_p"].(float64); ok {
		anthropicReq["top_p"] = topP
	}
	if mt, _ := req["max_tokens"].(float64); mt > 0 {
		anthropicReq["max_tokens"] = int(mt)
	}
	if tools, ok := req["tools"].([]any); ok && len(tools) > 0 {
		anthropicReq["tools"] = convertOpenAIToolsToAnthropic(tools)
	}
	if tc, ok := req["tool_choice"]; ok {
		switch v := tc.(type) {
		case string:
			// OpenAI: "auto", "none", "required" -> Anthropic: {type: ...}
			switch v {
			case "auto":
				anthropicReq["tool_choice"] = map[string]any{"type": "auto"}
			case "none":
				anthropicReq["tool_choice"] = map[string]any{"type": "none"}
			case "required":
				anthropicReq["tool_choice"] = map[string]any{"type": "any"}
			default:
				anthropicReq["tool_choice"] = tc
			}
		case map[string]any:
			// OpenAI: {"type": "function", "function": {"name": "xxx"}}
			// Anthropic: {"type": "tool", "name": "xxx"}
			if fn, ok := v["function"].(map[string]any); ok {
				if name, ok := fn["name"].(string); ok && name != "" {
					anthropicReq["tool_choice"] = map[string]any{"type": "tool", "name": name}
				} else {
					anthropicReq["tool_choice"] = map[string]any{"type": "auto"}
				}
			} else {
				anthropicReq["tool_choice"] = tc
			}
		default:
			anthropicReq["tool_choice"] = tc
		}
	}
	if t := buildAnthropicThinking(req); t != nil {
		anthropicReq["thinking"] = t
	}

	// Anthropic 自动 prompt caching：顶层注入 cache_control 后，上游自动把断点
	// 放在「最后一个可缓存块」（本场景即 system 末尾）并随对话增长前移。
	// 实测（WorkBuddy 真实请求 46K system + 24 tools）：启用后首轮写入 61924 tokens，
	// 后续请求全部命中 cache_read=61924，首包延迟从 41s 降到 10s；不注入则恒为 0。
	// 若客户端已自带断点（任一层级），则不再注入，避免占用 4 个断点槽位。
	if autoCache && !anthropicReqHasCacheControl(anthropicReq) {
		injectAnthropicCacheBreakpoint(anthropicReq)
	}

	result, _ := json.Marshal(anthropicReq)
	return result
}

// anthropicReqHasCacheControl 检查请求里是否已有任何层级的 cache_control 断点
// （顶层 / system 块 / tools / messages 块）。已有则说明客户端自己在管缓存，
// 网关不再注入，避免抢占 4 个断点槽位或改写客户端刻意安排的布局。
// 兼容两种数据形态：转换路径产出的 []map[string]any，与直通路径从任意 JSON
// 反序列化出的 []any / string。
func anthropicReqHasCacheControl(req map[string]any) bool {
	if _, ok := req["cache_control"]; ok { // 旧版顶层注入或异常字段
		return true
	}
	if blocksHaveCacheControl(req["system"]) {
		return true
	}
	if blocksHaveCacheControl(req["tools"]) {
		return true
	}
	switch msgs := req["messages"].(type) {
	case []map[string]any:
		for _, m := range msgs {
			if blocksHaveCacheControl(m["content"]) {
				return true
			}
		}
	case []any:
		for _, mm := range msgs {
			if m, ok := mm.(map[string]any); ok && blocksHaveCacheControl(m["content"]) {
				return true
			}
		}
	}
	return false
}

// blocksHaveCacheControl 判断一个 block 列表（system / tools / message.content）里
// 是否有任一块带 cache_control。非数组形态（如 string content）返回 false。
func blocksHaveCacheControl(blocks any) bool {
	switch b := blocks.(type) {
	case []map[string]any:
		for _, blk := range b {
			if cc, ok := blk["cache_control"]; ok && cc != nil {
				return true
			}
		}
	case []any:
		for _, it := range b {
			if blk, ok := it.(map[string]any); ok {
				if cc, ok := blk["cache_control"]; ok && cc != nil {
					return true
				}
			}
		}
	}
	return false
}

// injectAnthropicCacheBreakpoint 按 Anthropic 官方推荐布局注入「块级」cache_control
// 断点。Anthropic prompt caching 只认块级断点（挂在 system / tools / messages 的 block
// 上），缓存覆盖「从头到该断点」的整段前缀；顶层 cache_control 字段不是合法字段，会被
// 官方 API 及多数透传中转直接丢弃，命中率恒为 0（这正是旧实现无法命中缓存的原因）。
//
// prompt 前缀顺序为 tools → system → messages，上限 4 个断点。本函数最多打 3 个：
//
//	① tools 末尾  —— 工具定义独立成一段缓存；system 偶尔带时间戳等变化时，tools 仍命中；
//	② system 末尾 —— 覆盖 tools+system 整段最大静态前缀（最大收益点）；
//	③ 最后一条 message 末尾 —— 把当前轮的完整历史写入缓存，下一轮按前缀增量命中，
//	   多轮对话每轮几乎全量 cache_read。
//
// 仅在请求尚无任何断点时调用（见 anthropicReqHasCacheControl），不与客户端自管缓存冲突。
func injectAnthropicCacheBreakpoint(req map[string]any) {
	// ③ 对话末尾：最后一条 message 的最后一个 content block。
	switch msgs := req["messages"].(type) {
	case []map[string]any:
		if len(msgs) > 0 {
			setCacheControlOnLastBlock(ensureMessageContentBlocks(msgs[len(msgs)-1]))
		}
	case []any:
		if len(msgs) > 0 {
			if last, ok := msgs[len(msgs)-1].(map[string]any); ok {
				setCacheControlOnLastBlock(ensureMessageContentBlocks(last))
			}
		}
	}

	// ② system 末尾（string 形态先提升为单块数组才能承载块级断点）。
	switch sys := req["system"].(type) {
	case string:
		if strings.TrimSpace(sys) != "" {
			req["system"] = []map[string]any{{
				"type": "text", "text": sys,
				"cache_control": map[string]any{"type": "ephemeral"},
			}}
		}
	default:
		setCacheControlOnLastBlock(sys)
	}

	// ① tools 末尾。
	setCacheControlOnLastBlock(req["tools"])
}

// setCacheControlOnLastBlock 给 block 列表的最后一个块对象挂 cache_control 断点。
// 兼容 []map[string]any 与 []any 两种形态；非数组或空列表时不做任何事。
func setCacheControlOnLastBlock(blocks any) {
	switch b := blocks.(type) {
	case []map[string]any:
		if len(b) > 0 {
			b[len(b)-1]["cache_control"] = map[string]any{"type": "ephemeral"}
		}
	case []any:
		for i := len(b) - 1; i >= 0; i-- {
			if m, ok := b[i].(map[string]any); ok {
				m["cache_control"] = map[string]any{"type": "ephemeral"}
				return
			}
		}
	}
}

// ensureMessageContentBlocks 返回可挂断点的 content block 列表。若 content 是纯字符串
// （直通路径常见），就地提升为单个 text block 数组并写回 msg；空字符串返回 nil。
func ensureMessageContentBlocks(msg map[string]any) any {
	switch c := msg["content"].(type) {
	case string:
		if strings.TrimSpace(c) == "" {
			return nil
		}
		blocks := []map[string]any{{"type": "text", "text": c}}
		msg["content"] = blocks
		return blocks
	default:
		return c
	}
}

func convertOpenAIImageToAnthropic(part map[string]any) map[string]any {
	imgURL, _ := part["image_url"].(map[string]any)
	if imgURL == nil {
		return part
	}
	url, _ := imgURL["url"].(string)
	if strings.HasPrefix(url, "data:") {
		parts := strings.SplitN(url, ",", 2)
		if len(parts) == 2 {
			mediaType := strings.TrimPrefix(parts[0], "data:")
			if idx := strings.Index(mediaType, ";"); idx >= 0 {
				mediaType = mediaType[:idx]
			}
			return map[string]any{
				"type": "image",
				"source": map[string]any{
					"type":       "base64",
					"media_type": mediaType,
					"data":       parts[1],
				},
			}
		}
	}
	return map[string]any{
		"type": "image",
		"source": map[string]any{
			"type": "url",
			"url":  url,
		},
	}
}

// convertOpenAIToolsToAnthropic 把 OpenAI tools 转成 Anthropic tools。
// cache_control 断点透传：工具定义常是 prompt 里最大的一块静态前缀，
// Anthropic 官方就推荐把断点打在最后一个 tool 上；剥掉断点等于关掉缓存。
func convertOpenAIToolsToAnthropic(tools []any) []map[string]any {
	var result []map[string]any
	for _, t := range tools {
		tc, _ := t.(map[string]any)
		if tc == nil {
			continue
		}
		fn, _ := tc["function"].(map[string]any)
		if fn == nil {
			continue
		}
		name, _ := fn["name"].(string)
		desc, _ := fn["description"].(string)
		params := fn["parameters"]
		if params == nil {
			params = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		converted := map[string]any{
			"name": name, "description": desc, "input_schema": params,
		}
		// 断点可能挂在 tool 层（OpenAI 风格扩展）或 function 层
		if cc, ok := tc["cache_control"]; ok && cc != nil {
			converted["cache_control"] = cc
		} else if cc, ok := fn["cache_control"]; ok && cc != nil {
			converted["cache_control"] = cc
		}
		result = append(result, converted)
	}
	return result
}

// openAIToResponsesRequest 将 OpenAI Chat 请求转为 OpenAI Responses API 格式
// chatContentToResponsesInput 把 Chat 的 content 转为 Responses 的 content。
// 纯文本返回 string（与历史行为一致）；含图片时返回 Responses parts 数组，
// 避免多模态内容在转发到 Responses 上游时被丢弃。
func chatContentToResponsesInput(content any) any {
	parts, ok := content.([]any)
	if !ok {
		if s, ok := content.(string); ok {
			return s
		}
		return extractTextFromContentParts(content)
	}
	var converted []any
	var textParts []string
	hasImage := false
	for _, p := range parts {
		part, ok := p.(map[string]any)
		if !ok {
			continue
		}
		switch part["type"] {
		case "input_text", "output_text", "summary_text", "text":
			if t, ok := part["text"].(string); ok && t != "" {
				textParts = append(textParts, t)
				converted = append(converted, map[string]any{"type": "input_text", "text": t})
			}
		case "image_url", "input_image":
			imageURL := responsesImageURLFromPart(part)
			if imageURL == nil {
				continue
			}
			hasImage = true
			// Responses 协议的 input_image.image_url 是字符串，不是对象
			image := map[string]any{"type": "input_image", "image_url": imageURL["url"]}
			if detail, ok := imageURL["detail"].(string); ok && detail != "" {
				image["detail"] = detail
			}
			converted = append(converted, image)
		}
	}
	if hasImage {
		return converted
	}
	return strings.Join(textParts, "\n")
}

func openAIToResponsesRequest(body []byte, upstream *UpstreamConfig) []byte {
	var req map[string]any
	if err := json.Unmarshal(body, &req); err != nil {
		return body
	}
	if err := normalizeRawMessagesToolCallArguments(req["messages"]); err != nil {
		log.Printf("Warning: normalizeRawMessagesToolCallArguments failed: %v", err)
	}

	msgs, _ := req["messages"].([]any)
	var instructions string
	var input []map[string]any

	for _, m := range msgs {
		msg, _ := m.(map[string]any)
		if msg == nil {
			continue
		}
		role, _ := msg["role"].(string)
		content := msg["content"]

		if role == "system" {
			// content 可能是 string，也可能是 multi-part 数组，两种都要拍平进 instructions
			if s := extractTextFromContentParts(content); s != "" {
				if instructions == "" {
					instructions = s
				} else {
					instructions += "\n" + s
				}
			}
			continue
		}

		if role == "assistant" {
			if rc, ok := msg["reasoning_content"].(string); ok && rc != "" {
				input = append(input, map[string]any{
					"type":    "reasoning",
					"summary": []any{map[string]any{"type": "summary_text", "text": rc}},
				})
			}
			text := extractTextFromContentParts(content)
			if text != "" {
				input = append(input, map[string]any{
					"role":    "assistant",
					"content": text,
				})
			}
			// Responses 协议要求 function_call 作为独立 item，不能挂在 assistant 消息上
			if tcs, ok := msg["tool_calls"].([]any); ok && len(tcs) > 0 {
				for _, tc := range tcs {
					tcMap, _ := tc.(map[string]any)
					id, _ := tcMap["id"].(string)
					fn, _ := tcMap["function"].(map[string]any)
					name, _ := fn["name"].(string)
					args, _ := fn["arguments"].(string)
					input = append(input, map[string]any{
						"type":      "function_call",
						"call_id":   id,
						"name":      name,
						"arguments": args,
					})
				}
			}
			continue
		}

		if role == "tool" {
			// Responses 协议使用 function_call_output 而不是 role=tool 消息
			toolCallID, _ := msg["tool_call_id"].(string)
			input = append(input, map[string]any{
				"type":    "function_call_output",
				"call_id": toolCallID,
				"output":  extractTextFromContentParts(content),
			})
			continue
		}

		// user / 其他角色（保留图片等非文本 part）
		input = append(input, map[string]any{
			"role":    role,
			"content": chatContentToResponsesInput(content),
		})
	}

	respReq := map[string]any{
		"model": req["model"],
	}
	if instructions != "" {
		respReq["instructions"] = instructions
	}
	if len(input) > 0 {
		respReq["input"] = input
	}
	if stream, _ := req["stream"].(bool); stream {
		respReq["stream"] = true
	}
	// key 存在即代表调用方显式设置过（convertRequest 只在非 nil 时写入），
	// 因此按 key 存在性判断，不能用零值判断，否则显式的 0 会被丢掉
	if temp, ok := req["temperature"].(float64); ok {
		respReq["temperature"] = temp
	}
	if topP, ok := req["top_p"].(float64); ok {
		respReq["top_p"] = topP
	}
	if mt, _ := req["max_tokens"].(float64); mt > 0 {
		respReq["max_output_tokens"] = int(mt)
	}
	if tools, ok := req["tools"].([]any); ok && len(tools) > 0 {
		respReq["tools"] = convertChatToolsToResponses(tools)
	}
	if tc, ok := req["tool_choice"]; ok {
		respReq["tool_choice"] = convertChatToolChoiceToResponses(tc)
	}
	if ptc, ok := req["parallel_tool_calls"]; ok {
		respReq["parallel_tool_calls"] = ptc
	}
	if re, ok := req["reasoning_effort"].(string); ok && re != "" {
		setResponsesReasoningEffort(respReq, mapConfiguredReasoningEffort(re), upstream)
	} else if effort := reasoningEffortFromThinking(req["thinking"]); effort != "" && effort != "none" {
		setResponsesReasoningEffort(respReq, mapConfiguredReasoningEffort(effort), upstream)
	}

	result, _ := json.Marshal(respReq)
	return result
}

// convertResponsesToChat 将 OpenAI Responses API 响应转为 OpenAI Chat 格式
func convertResponsesToChat(body []byte, modelID string) []byte {
	var resp map[string]any
	if err := json.Unmarshal(body, &resp); err != nil {
		return body
	}

	totalText := ""
	totalReasoning := ""
	var toolCalls []map[string]any
	if output, ok := resp["output"].([]any); ok {
		for _, item := range output {
			if m, ok := item.(map[string]any); ok {
				switch m["type"] {
				case "reasoning":
					reasoning := ""
					if summary, ok := m["summary"].([]any); ok {
						for _, s := range summary {
							if sm, ok := s.(map[string]any); ok {
								if t, ok := sm["text"].(string); ok {
									reasoning += t
								}
							}
						}
					}
					if reasoning == "" {
						if ec, ok := m["encrypted_content"].(string); ok && ec != "" {
							reasoning = ec
						}
					}
					if reasoning != "" {
						totalReasoning += reasoning
					}
				case "message":
					if content, ok := m["content"].([]any); ok {
						for _, block := range content {
							if b, ok := block.(map[string]any); ok {
								switch b["type"] {
								case "output_text":
									if t, ok := b["text"].(string); ok {
										totalText += t
									}
								}
							}
						}
					}
				case "function_call":
					callID, _ := m["call_id"].(string)
					name, _ := m["name"].(string)
					args, _ := m["arguments"].(string)
					toolCalls = append(toolCalls, map[string]any{
						"id":   callID,
						"type": "function",
						"function": map[string]any{
							"name":      name,
							"arguments": args,
						},
					})
				}
			}
		}
	}

	finishReason := "stop"
	if len(toolCalls) > 0 {
		finishReason = "tool_calls"
	}
	if status, _ := resp["status"].(string); status == "incomplete" {
		finishReason = "length"
	}
	message := map[string]any{
		"role":    "assistant",
		"content": totalText,
	}
	if totalReasoning != "" {
		message["reasoning_content"] = totalReasoning
	}
	choice := map[string]any{
		"index":         0,
		"message":       message,
		"finish_reason": finishReason,
	}
	if resp["id"] == nil {
		resp["id"] = "resp_" + randomString(16)
	}
	if len(toolCalls) > 0 {
		choice["message"].(map[string]any)["tool_calls"] = toolCalls
	}

	chatResp := map[string]any{
		"id":      resp["id"],
		"object":  "chat.completion",
		"created": time.Now().Unix(),
		"model":   modelID,
		"choices": []map[string]any{choice},
	}
	if usage, ok := resp["usage"]; ok {
		// Responses 用 input_tokens/output_tokens，Chat 客户端读 prompt_tokens/completion_tokens。
		// 归一成 Chat 字段名，同时保留原始字段（含 *_tokens_details 等细节）供下游转换使用。
		if um, ok := usage.(map[string]any); ok {
			merged := responsesUsageToChatUsage(um)
			for k, v := range um {
				if _, exists := merged[k]; !exists {
					merged[k] = v
				}
			}
			chatResp["usage"] = merged
		} else {
			chatResp["usage"] = usage
		}
	}

	result, _ := json.Marshal(chatResp)
	return result
}

// ======================== 消息处理 ========================
// normalizeContent 是 dumb pipe 透传：保留 string 与 []any 两种入参形状
// （其它非常规类型走 json.Marshal 兜底），不解析或过滤任何 multimodal part。
// 能力协商由 opencode 客户端 + 上游负责；这里既不"硬降级"也不"补全"。
func normalizeContent(content any) any {
	if content == nil {
		return nil
	}
	if s, ok := content.(string); ok {
		return s
	}
	if arr, ok := content.([]any); ok {
		return arr
	}
	b, err := json.Marshal(content)
	if err != nil {
		return nil
	}
	return string(b)
}

func fixToolCallGaps(messages []Message) []Message {
	toolResponses := map[string]*Message{}
	for i := range messages {
		if messages[i].Role == "tool" && messages[i].ToolCallID != "" {
			toolResponses[messages[i].ToolCallID] = &messages[i]
		}
	}
	fixed := make([]Message, 0, len(messages)+len(messages)/4)
	emitted := map[string]bool{}
	for _, msg := range messages {
		if msg.Role == "tool" && msg.ToolCallID != "" {
			if emitted[msg.ToolCallID] {
				continue
			}
		}
		fixed = append(fixed, msg)
		if msg.Role == "assistant" && len(msg.ToolCalls) > 0 {
			for _, tc := range msg.ToolCalls {
				if resp, found := toolResponses[tc.ID]; found {
					fixed = append(fixed, *resp)
				} else {
					fixed = append(fixed, Message{Role: "tool", ToolCallID: tc.ID, Content: "Tool call result not available"})
				}
				emitted[tc.ID] = true
			}
		}
	}
	return fixed
}

func normalizeToolCallArguments(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "{}", nil
	}
	var parsed any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return "", err
	}
	obj, ok := parsed.(map[string]any)
	if !ok {
		return "", fmt.Errorf("must decode to JSON object, got %T", parsed)
	}
	normalized, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	return string(normalized), nil
}

func toolCallArgumentsPreview(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	return truncatePreview(raw, 160)
}

func truncatePreview(raw string, limit int) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	runes := []rune(raw)
	if limit > 0 && len(runes) > limit {
		return string(runes[:limit]) + "..."
	}
	return raw
}

func messageContentPreview(content any) string {
	switch v := content.(type) {
	case nil:
		return ""
	case string:
		return truncatePreview(v, 160)
	case []any:
		return truncatePreview(extractTextFromContentParts(v), 160)
	default:
		b, _ := json.Marshal(v)
		return truncatePreview(string(b), 160)
	}
}

func logToolCallArgumentsValidationFailure(source string, messageIndex, toolCallIndex int, toolCallID, toolName, rawArgs string, content any, err error) {
	log.Printf("[tool-call arguments invalid] source=%s message_index=%d tool_call_index=%d tool_call_id=%q tool_name=%q arguments_len=%d arguments_preview=%q content_preview=%q err=%v",
		source,
		messageIndex,
		toolCallIndex,
		toolCallID,
		toolName,
		len(rawArgs),
		toolCallArgumentsPreview(rawArgs),
		messageContentPreview(content),
		err,
	)
}

func logStreamToolCallArgumentsValidationFailure(source, itemID, callID, toolName, rawArgs string, outputIndex int, err error) {
	log.Printf("[tool-call stream invalid] source=%s item_id=%q output_index=%d tool_call_id=%q tool_name=%q arguments_len=%d arguments_preview=%q err=%v",
		source,
		itemID,
		outputIndex,
		callID,
		toolName,
		len(rawArgs),
		toolCallArgumentsPreview(rawArgs),
		err,
	)
}

func normalizeMessagesToolCallArguments(messages []Message) ([]Message, error) {
	for i := range messages {
		if messages[i].Role != "assistant" || len(messages[i].ToolCalls) == 0 {
			continue
		}
		for j := range messages[i].ToolCalls {
			normalized, err := normalizeToolCallArguments(messages[i].ToolCalls[j].Function.Arguments)
			if err != nil {
				logToolCallArgumentsValidationFailure(
					"normalizeMessagesToolCallArguments",
					i,
					j,
					messages[i].ToolCalls[j].ID,
					messages[i].ToolCalls[j].Function.Name,
					messages[i].ToolCalls[j].Function.Arguments,
					messages[i].Content,
					err,
				)
				return nil, fmt.Errorf("messages[%d].tool_calls[%d].function.arguments invalid JSON object string: %w; preview=%q", i, j, err, toolCallArgumentsPreview(messages[i].ToolCalls[j].Function.Arguments))
			}
			messages[i].ToolCalls[j].Function.Arguments = normalized
		}
	}
	return messages, nil
}

func normalizeRawMessagesToolCallArguments(rawMessages any) error {
	msgs, ok := rawMessages.([]any)
	if !ok {
		return nil
	}
	for i, rawMsg := range msgs {
		msg, ok := rawMsg.(map[string]any)
		if !ok || msg == nil {
			continue
		}
		role, _ := msg["role"].(string)
		if role != "assistant" {
			continue
		}
		rawToolCalls, ok := msg["tool_calls"].([]any)
		if !ok {
			continue
		}
		for j, rawToolCall := range rawToolCalls {
			tc, ok := rawToolCall.(map[string]any)
			if !ok || tc == nil {
				continue
			}
			toolCallID, _ := tc["id"].(string)
			fn, ok := tc["function"].(map[string]any)
			if !ok || fn == nil {
				continue
			}
			toolName, _ := fn["name"].(string)
			var rawArgs string
			switch v := fn["arguments"].(type) {
			case string:
				rawArgs = v
			case nil:
				rawArgs = ""
			default:
				b, _ := json.Marshal(v)
				rawArgs = string(b)
			}
			normalized, err := normalizeToolCallArguments(rawArgs)
			if err != nil {
				logToolCallArgumentsValidationFailure(
					"normalizeRawMessagesToolCallArguments",
					i,
					j,
					toolCallID,
					toolName,
					rawArgs,
					msg["content"],
					err,
				)
				return fmt.Errorf("messages[%d].tool_calls[%d].function.arguments invalid JSON object string: %w; preview=%q", i, j, err, toolCallArgumentsPreview(rawArgs))
			}
			fn["arguments"] = normalized
		}
	}
	return nil
}

// ensureReasoningContent 为历史 assistant 消息补齐空的 reasoning_content 占位。
// 对标 opencode2api：thinking 模式上游（DeepSeek）要求所有历史 assistant 消息
// 必须回传 reasoning_content（可为空串），缺失会报 invalid_request_error。
// 始终生效：对标 opencode2api，thinking 模式上游要求回传 reasoning_content。
func ensureReasoningContent(messages []Message) []Message {
	for i := range messages {
		if messages[i].Role == "assistant" && messages[i].ReasoningContent == nil {
			empty := ""
			messages[i].ReasoningContent = &empty
		}
	}
	return messages
}

func convertMessagesForUpstream(messages []Message) []map[string]any {
	converted := make([]map[string]any, 0, len(messages))
	for _, msg := range messages {
		clean := map[string]any{}
		if msg.Role != "" {
			clean["role"] = msg.Role
		}
		content := normalizeContent(msg.Content)
		reasoningContent := msg.ReasoningContent
		// Strip x-anthropic-billing-header from system messages
		if msg.Role == "system" {
			if s, ok := content.(string); ok {
				content = strings.TrimSpace(reBillingHeader.ReplaceAllString(s, ""))
				if content == "" {
					continue
				}
			} else if s, ok := content.([]any); ok {
				// Handle multi-part content in system messages
				var cleaned []any
				for _, part := range s {
					p, ok := part.(map[string]any)
					if !ok {
						continue
					}
					if txt, ok := p["text"].(string); ok {
						txt = strings.TrimSpace(reBillingHeader.ReplaceAllString(txt, ""))
						if txt != "" {
							p["text"] = txt
							cleaned = append(cleaned, p)
						}
					}
				}
				if len(cleaned) == 0 {
					continue
				}
				content = cleaned
			}
		}
		shouldSendContent := content != nil
		if msg.Role == "assistant" && len(msg.ToolCalls) > 0 {
			switch v := content.(type) {
			case string:
				shouldSendContent = strings.TrimSpace(v) != ""
			case []any:
				shouldSendContent = len(v) > 0
			}
		}
		if content != nil {
			// 兼容严格要求 content 全为 block 数组的上游（如 zen/serde）：
			// ① 字符串 content → text block 数组（OpenAI 上游也接受，无副作用）
			// ② content 数组内若有裸字符串元素（混合结构残留）→ 包成 text block
			// 注意：带 cache_control 的 content 必须保持数组形态 —— 断点是块级属性，
			// 展开成字符串或重建 block 时丢掉它，Anthropic 上游就永远不会命中 prompt cache。
			if msg.Role != "tool" {
				if s, ok := content.(string); ok {
					content = []any{map[string]any{"type": "text", "text": s}}
				} else if arr, ok := content.([]any); ok {
					normalized := make([]any, 0, len(arr))
					changed := false
					for _, item := range arr {
						if s, ok := item.(string); ok {
							normalized = append(normalized, map[string]any{"type": "text", "text": s})
							changed = true
							continue
						}
						normalized = append(normalized, item)
					}
					if changed {
						content = normalized
					}
				}
			}
		}
		if shouldSendContent {
			clean["content"] = content
		}
		if reasoningContent != nil && *reasoningContent != "" {
			clean["reasoning_content"] = *reasoningContent
		}
		if len(msg.ToolCalls) > 0 {
			clean["tool_calls"] = msg.ToolCalls
		}
		if msg.ToolCallID != "" {
			clean["tool_call_id"] = msg.ToolCallID
		}
		if msg.Name != "" {
			clean["name"] = msg.Name
		}
		converted = append(converted, clean)
	}
	return converted
}

// ======================== 完整请求转换（含 thinking/reasoning_effort/ExtraBody） ========================

func convertRequest(req *OpenAIRequest) map[string]any {
	converted := map[string]any{
		"model":    req.Model,
		"messages": convertMessagesForUpstream(req.Messages),
		"stream":   req.Stream,
	}
	if req.Temperature != nil {
		converted["temperature"] = *req.Temperature
	}
	if req.MaxTokens != 0 {
		converted["max_tokens"] = req.MaxTokens
	}
	// Inject stream_options.include_usage for streaming requests.
	if req.Stream {
		streamOptions := map[string]any{"include_usage": true}
		if existing, ok := req.StreamOptions.(map[string]any); ok {
			for k, v := range existing {
				streamOptions[k] = v
			}
			streamOptions["include_usage"] = true
		}
		converted["stream_options"] = streamOptions
	}
	if req.TopP != nil {
		converted["top_p"] = *req.TopP
	}
	if len(req.Tools) > 0 {
		converted["tools"] = req.Tools
	}
	if req.ToolChoice != nil {
		converted["tool_choice"] = req.ToolChoice
	}

	// thinking/reasoning_effort describe the current request and are independent
	if req.Thinking != nil {
		converted["thinking"] = req.Thinking
	} else if req.ExtraBody != nil {
		if thinking, ok := req.ExtraBody["thinking"]; ok && thinking != nil {
			converted["thinking"] = thinking
		}
	}
	effort := req.ReasoningEffort
	if effort == "" && req.ExtraBody != nil {
		effort, _ = req.ExtraBody["reasoning_effort"].(string)
	}
	if effort != "" {
		effortMap := getReasoningEffortMap()
		if mapped, ok := effortMap[effort]; ok {
			converted["reasoning_effort"] = mapped
		} else {
			converted["reasoning_effort"] = effort
		}
	}

	if req.ExtraBody != nil {
		for k, v := range req.ExtraBody {
			if k == "thinking" || k == "reasoning_effort" {
				continue
			}
			if _, exists := converted[k]; !exists {
				converted[k] = v
			}
		}
	}
	return converted
}
func buildUpstreamBody(req *OpenAIRequest) []byte {
	converted := convertRequest(req)
	b, err := json.Marshal(converted)
	if err != nil {
		log.Printf("Error marshaling upstream body: %v", err)
	}
	return b
}

// ======================== Anthropic 格式兼容 ========================

func isAnthropicFormat(body []byte) bool {
	var obj map[string]any
	if json.Unmarshal(body, &obj) == nil {
		if typ, _ := obj["type"].(string); typ == "message" {
			return true
		}
	}
	lines := bytes.Split(body, []byte("\n"))
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var event map[string]any
		if err := json.Unmarshal(line, &event); err != nil {
			continue
		}
		typ, _ := event["type"].(string)
		switch typ {
		case "message_start", "content_block_start", "content_block_delta",
			"content_block_stop", "message_delta", "message_stop", "ping":
			return true
		}
		return false
	}
	return false
}

func parseAnthropicSSE(body []byte) (map[string]any, string, string, []map[string]any) {
	lines := bytes.Split(body, []byte("\n"))
	var anthropicMsg map[string]any
	var textBuilder, thinkingBuilder, currentToolInputBuilder strings.Builder
	var currentToolUse map[string]any
	var toolUseBlocks []map[string]any
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var event map[string]any
		if err := json.Unmarshal(line, &event); err != nil {
			continue
		}
		typ, _ := event["type"].(string)
		switch typ {
		case "message_start":
			if m, ok := event["message"].(map[string]any); ok {
				anthropicMsg = m
			}
		case "content_block_start":
			if cb, ok := event["content_block"].(map[string]any); ok {
				if cbType, _ := cb["type"].(string); cbType == "tool_use" {
					currentToolUse = cb
					currentToolInputBuilder.Reset()
				}
			}
		case "content_block_delta":
			if delta, ok := event["delta"].(map[string]any); ok {
				if t, ok := delta["text"].(string); ok {
					textBuilder.WriteString(t)
				}
				if dt, _ := delta["type"].(string); dt == "thinking_delta" {
					if th, ok := delta["thinking"].(string); ok {
						thinkingBuilder.WriteString(th)
					}
				}
				if dt, _ := delta["type"].(string); dt == "input_json_delta" {
					if partial, ok := delta["partial_json"].(string); ok {
						currentToolInputBuilder.WriteString(partial)
					}
				}
			}
		case "content_block_stop":
			if currentToolUse != nil {
				inputStr := currentToolInputBuilder.String()
				var input any = inputStr
				var parsed any
				if json.Unmarshal([]byte(inputStr), &parsed) == nil {
					input = parsed
				}
				currentToolUse["input"] = input
				toolUseBlocks = append(toolUseBlocks, currentToolUse)
				currentToolUse = nil
			}
		case "message_delta":
			if delta, ok := event["delta"].(map[string]any); ok {
				if anthropicMsg == nil {
					anthropicMsg = map[string]any{}
				}
				if stop, ok := delta["stop_reason"].(string); ok {
					anthropicMsg["stop_reason"] = stop
				}
				if usage, ok := delta["usage"].(map[string]any); ok {
					anthropicMsg["usage"] = usage
				}
			}
			// stop_details（拒答类别与解释）与 delta 同级，不在 delta 内部；
			// 要抬到顶层，否则 buildOpenAIResponse 拼不出拒答说明。
			if anthropicMsg != nil {
				if sd, ok := event["stop_details"]; ok && sd != nil {
					anthropicMsg["stop_details"] = sd
				}
			}
		case "message_stop":
		case "error":
			return nil, "", "", nil
		}
	}
	return anthropicMsg, textBuilder.String(), thinkingBuilder.String(), toolUseBlocks
}

// anthropicUsageToOpenAI 把 Anthropic 口径的 usage 换算成 OpenAI 口径。
//
// Anthropic 把输入 token 拆成三段记账：input_tokens（未命中缓存的输入）、
// cache_creation_input_tokens（写入缓存的部分）、cache_read_input_tokens（命中缓存的部分）。
// 只取 input_tokens 会把带 prompt cache 的请求严重低估（缓存生效时它常常只剩个位数）。
// OpenAI 口径下 prompt_tokens 是三段之和，命中缓存的部分另放
// prompt_tokens_details.cached_tokens；completion_tokens 对应 output_tokens。
func anthropicUsageToOpenAI(usage map[string]any) map[string]any {
	if usage == nil {
		return nil
	}
	inputTokens, _ := getFloat(usage, "input_tokens")
	cacheCreation, _ := getFloat(usage, "cache_creation_input_tokens")
	cacheRead, _ := getFloat(usage, "cache_read_input_tokens")
	outputTokens, _ := getFloat(usage, "output_tokens")

	promptTokens := int64(inputTokens + cacheCreation + cacheRead)
	completionTokens := int64(outputTokens)
	return map[string]any{
		"prompt_tokens":     promptTokens,
		"completion_tokens": completionTokens,
		"total_tokens":      promptTokens + completionTokens,
		"prompt_tokens_details": map[string]any{
			"cached_tokens": int64(cacheRead),
		},
	}
}

// refusalNoticeText 从 Anthropic 的 message_delta 事件里提取拒答信息，拼成可读文本。
//
// 上游结构（HTTP 200 的正常响应，不是错误）：
//
//	"delta": {"stop_reason": "refusal"},
//	"stop_details": {"type": "refusal", "category": "cyber", "explanation": "..."}
//
// stop_details 也可能挂在 delta 对象内部，两处都找。取不到就返回空串，
// 由调用方决定是否跳过（此时客户端只能看到空内容 + refusal 终止原因）。
func refusalNoticeText(event map[string]any) string {
	details, _ := event["stop_details"].(map[string]any)
	if details == nil {
		if deltaObj, ok := event["delta"].(map[string]any); ok {
			details, _ = deltaObj["stop_details"].(map[string]any)
		}
	}
	if details == nil {
		return ""
	}
	category, _ := details["category"].(string)
	explanation, _ := details["explanation"].(string)
	if category == "" && explanation == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("[upstream refused this request]")
	if category != "" {
		b.WriteString(" category=")
		b.WriteString(category)
	}
	if explanation != "" {
		b.WriteString("\n")
		b.WriteString(explanation)
	}
	return b.String()
}

// anthropicStopReasonToFinishReason 把 Anthropic 的 stop_reason 映射为 OpenAI 的 finish_reason。
//
// Anthropic 的完整枚举：end_turn / max_tokens / stop_sequence / tool_use / pause_turn / refusal。
// refusal 是「模型按安全策略拒答」，属于 HTTP 200 的正常终态（不是网络/服务错误）。
// 这里**原样保留 refusal**，不映射成 content_filter —— 后者在 OpenAI 语义里指
// 「输出被内容过滤器拦截」，与 Anthropic 的模型主动拒答是两回事，混用会让调用方
// 误解拒答发生的环节（过滤 vs 模型决策）。
// 已实测：下游 responses 流式处理器按「非空 finish_reason 即终态」处理，能正确识别 refusal。
func anthropicStopReasonToFinishReason(stopReason string) string {
	switch stopReason {
	case "tool_use":
		return "tool_calls"
	case "end_turn":
		return "stop"
	case "max_tokens":
		return "length"
	case "stop_sequence":
		return "stop"
	case "pause_turn":
		// pause_turn 是服务端工具循环的中途暂停，语义上等同本轮正常结束
		return "stop"
	case "refusal":
		return "refusal"
	default:
		return stopReason
	}
}

func buildOpenAIResponse(anthropicMsg map[string]any, text string, reasoning string, toolUseBlocks []map[string]any, modelID string) []byte {
	if anthropicMsg == nil {
		return nil
	}
	now := time.Now().Unix()
	role, _ := anthropicMsg["role"].(string)
	if role == "" {
		role = "assistant"
	}
	finishReason, _ := anthropicMsg["stop_reason"].(string)
	finishReason = anthropicStopReasonToFinishReason(finishReason)
	// 拒答时上游 content 为空，只给 finish_reason 客户端会显示一片空白。
	// Anthropic 把原因放在顶层 stop_details（category/explanation），合成可读文本。
	if finishReason == "refusal" && text == "" {
		if notice := refusalNoticeText(anthropicMsg); notice != "" {
			text = notice
		}
	}
	message := map[string]any{"role": role, "content": text}
	if reasoning != "" {
		message["reasoning_content"] = reasoning
	}
	choice := map[string]any{
		"index":         0,
		"message":       message,
		"finish_reason": finishReason,
	}
	if len(toolUseBlocks) > 0 {
		var toolCalls []map[string]any
		for _, tb := range toolUseBlocks {
			toolInput := tb["input"]
			argsJSON, _ := json.Marshal(toolInput)
			toolCalls = append(toolCalls, map[string]any{
				"id":   tb["id"],
				"type": "function",
				"function": map[string]any{
					"name":      tb["name"],
					"arguments": string(argsJSON),
				},
			})
		}
		choice["message"].(map[string]any)["tool_calls"] = toolCalls
		if text == "" {
			choice["message"].(map[string]any)["content"] = nil
		}
	}
	resp := map[string]any{
		"id":      anthropicMsg["id"],
		"object":  "chat.completion",
		"created": now,
		"model":   modelID,
		"choices": []map[string]any{choice},
	}
	if usage, ok := anthropicMsg["usage"].(map[string]any); ok {
		if openAIUsage := anthropicUsageToOpenAI(usage); openAIUsage != nil {
			resp["usage"] = openAIUsage
		}
	}
	result, _ := json.Marshal(resp)
	return result
}

func convertAnthropicMessageToOpenAI(msg map[string]any, modelID string) []byte {
	if msg["model"] == nil {
		msg["model"] = modelID
	}
	var textBuilder strings.Builder
	var thinkingBuilder strings.Builder
	var toolUses []map[string]any
	if content, ok := msg["content"].([]any); ok {
		for _, c := range content {
			if block, ok := c.(map[string]any); ok {
				switch block["type"] {
				case "text":
					if t, ok := block["text"].(string); ok {
						textBuilder.WriteString(t)
					}
				case "thinking":
					if t, ok := block["thinking"].(string); ok {
						thinkingBuilder.WriteString(t)
					}
				case "tool_use":
					toolUses = append(toolUses, block)
				}
			}
		}
	}
	return buildOpenAIResponse(msg, textBuilder.String(), thinkingBuilder.String(), toolUses, modelID)
}

func convertAnthropicToOpenAI(body []byte, modelID string) []byte {
	var singleMsg map[string]any
	if json.Unmarshal(body, &singleMsg) == nil {
		if typ, _ := singleMsg["type"].(string); typ == "message" {
			return convertAnthropicMessageToOpenAI(singleMsg, modelID)
		}
	}
	msg, text, reasoning, toolUses := parseAnthropicSSE(body)
	if msg == nil {
		return body
	}
	if msg["model"] == nil {
		msg["model"] = modelID
	}
	return buildOpenAIResponse(msg, text, reasoning, toolUses, modelID)
}

// ======================== 响应清理 ========================

func cleanNulls(m map[string]any) {
	for k, v := range m {
		if v == nil {
			delete(m, k)
			continue
		}
		if s, ok := v.(string); ok && s == "" {
			delete(m, k)
		}
	}
}

func hasNonEmptyString(value any) bool {
	s, ok := value.(string)
	return ok && s != ""
}

func normalizeReasoningContent(m map[string]any) {
	if m == nil || hasNonEmptyString(m["reasoning_content"]) {
		return
	}
	if v, ok := m["reasoning"]; ok {
		m["reasoning_content"] = v
	}
}

func cleanStreamDelta(delta map[string]any) {
	normalizeReasoningContent(delta)
	if v, ok := delta["content"]; ok && v == nil {
		delete(delta, "content")
	}
	if s, ok := delta["content"].(string); ok && s == "" {
		delete(delta, "content")
	}
	if v, ok := delta["reasoning_content"]; ok && v == nil {
		delete(delta, "reasoning_content")
	}
	if s, ok := delta["reasoning_content"].(string); ok && s == "" {
		delete(delta, "reasoning_content")
	}
	// 删除与 reasoning_content 重复的 reasoning 字段
	if rc, ok := delta["reasoning_content"].(string); ok && rc != "" {
		delete(delta, "reasoning")
	}
	if v, ok := delta["reasoning"]; ok && v == nil {
		delete(delta, "reasoning")
	}
	if s, ok := delta["reasoning"].(string); ok && s == "" {
		delete(delta, "reasoning")
	}
	if s, ok := delta["role"].(string); ok && s == "" {
		delete(delta, "role")
	}
}

// convertStreamChunkWithUsage 转换流式 chunk 并同时提取 usage，避免二次解析
func convertStreamChunkWithUsage(line string) (string, map[string]any) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "data: [DONE]" || trimmed == "[DONE]" {
		return line, nil
	}
	if !strings.HasPrefix(line, "data: ") {
		return line, nil
	}
	data := line[6:]
	var raw map[string]any
	if err := json.Unmarshal([]byte(data), &raw); err != nil {
		return line, nil
	}

	// 提取 usage
	var usage map[string]any
	if u, ok := raw["usage"].(map[string]any); ok {
		usage = u
	}

	choices, ok := raw["choices"].([]any)
	if !ok || len(choices) == 0 {
		// choices 为空但有 usage 时，仍需转发给客户端
		if usage != nil {
			raw["choices"] = []any{}
			delete(raw, "cost")
			delete(raw, "service_tier")
			delete(raw, "prompt_logprobs")
			delete(raw, "prompt_token_ids")
			delete(raw, "kv_transfer_params")
			if v, ok := raw["usage"]; ok && v == nil {
				delete(raw, "usage")
			}
			converted, err := json.Marshal(raw)
			if err != nil {
				return "", usage
			}
			return "data: " + string(converted), usage
		}
		return "", usage
	}
	for i, c := range choices {
		choice, ok := c.(map[string]any)
		if !ok {
			continue
		}
		if delta, ok := choice["delta"].(map[string]any); ok {
			cleanStreamDelta(delta)
			choice["delta"] = delta
		}
		if msg, ok := choice["message"].(map[string]any); ok {
			normalizeReasoningContent(msg)
			cleanNulls(msg)
			choice["message"] = msg
		}
		if v, ok := choice["logprobs"]; ok && v == nil {
			delete(choice, "logprobs")
		}
		if v, ok := choice["finish_reason"]; ok && v == nil {
			delete(choice, "finish_reason")
		}
		if s, ok := choice["finish_reason"].(string); ok && s == "" {
			delete(choice, "finish_reason")
		}
		// 清理上游扩展字段
		delete(choice, "stop_reason")
		delete(choice, "token_ids")
		choices[i] = choice
	}
	raw["choices"] = choices
	if v, ok := raw["usage"]; ok && v == nil {
		delete(raw, "usage")
	}
	delete(raw, "cost")
	delete(raw, "service_tier")
	delete(raw, "prompt_logprobs")
	delete(raw, "prompt_token_ids")
	delete(raw, "kv_transfer_params")
	converted, err := json.Marshal(raw)
	if err != nil {
		return line, usage
	}
	return "data: " + string(converted), usage
}

func convertResponse(data []byte) ([]byte, error) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		log.Printf("Warning: convertResponse unmarshal failed: %v", err)
		return data, nil
	}
	if choices, ok := raw["choices"].([]any); ok {
		for i, c := range choices {
			if choice, ok := c.(map[string]any); ok {
				if msg, ok := choice["message"].(map[string]any); ok {
					normalizeReasoningContent(msg)
					// 删除与 reasoning_content 重复的 reasoning 字段
					if rc, ok := msg["reasoning_content"].(string); ok && rc != "" {
						delete(msg, "reasoning")
					}
					cleanNulls(msg)
					choice["message"] = msg
				}
				if v, ok := choice["logprobs"]; ok && v == nil {
					delete(choice, "logprobs")
				}
				// 清理上游扩展字段
				delete(choice, "stop_reason")
				delete(choice, "token_ids")
				choices[i] = choice
			}
		}
		raw["choices"] = choices
	}
	if usage, ok := raw["usage"].(map[string]any); ok {
		cleanU := map[string]any{}
		if v, ok := usage["prompt_tokens"]; ok && v != nil {
			cleanU["prompt_tokens"] = v
		}
		if v, ok := usage["completion_tokens"]; ok && v != nil {
			cleanU["completion_tokens"] = v
		}
		if v, ok := usage["total_tokens"]; ok && v != nil {
			cleanU["total_tokens"] = v
		}
		// 缓存命中明细：Anthropic 上游转过来时由 anthropicUsageToOpenAI 生成，
		// 客户端（如 Cherry Studio）据此显示缓存命中率，不能在这一步丢掉。
		if v, ok := usage["prompt_tokens_details"]; ok && v != nil {
			cleanU["prompt_tokens_details"] = v
		}
		if v, ok := usage["completion_tokens_details"]; ok && v != nil {
			cleanU["completion_tokens_details"] = v
		}
		if len(cleanU) > 0 {
			raw["usage"] = cleanU
		} else {
			delete(raw, "usage")
		}
	}
	// 清理上游顶层扩展字段
	delete(raw, "cost")
	delete(raw, "service_tier")
	delete(raw, "prompt_logprobs")
	delete(raw, "prompt_token_ids")
	delete(raw, "kv_transfer_params")
	return json.Marshal(raw)
}

// ======================== 上游端点 ========================

func getUpstreamEndpoint(upstream *UpstreamConfig) string {
	if upstream == nil || upstream.BaseURL == "" {
		return ""
	}
	base := strings.TrimRight(upstream.BaseURL, "/")
	switch upstream.APIType {
	case UpstreamOpenAI:
		return base + "/chat/completions"
	case UpstreamAnthropic:
		return base + "/messages"
	case UpstreamResponses:
		return base + "/responses"
	default:
		return base + "/chat/completions"
	}
}

// getUpstreamImagesEndpoint 返回上游的图片生成端点。
// OpenAI 兼容上游走 /images/generations；Anthropic / Responses 型上游
// 没有标准图像生成端点，无法转发，返回空字符串。
func getUpstreamImagesEndpoint(upstream *UpstreamConfig) string {
	if upstream == nil || upstream.BaseURL == "" {
		return ""
	}
	switch upstream.APIType {
	case UpstreamOpenAI:
		return strings.TrimRight(upstream.BaseURL, "/") + "/images/generations"
	default:
		return ""
	}
}

// getUpstreamImagesEditsEndpoint 返回上游的图片编辑端点（multipart/form-data）。
// 与 generations 相同，仅 OpenAI 兼容上游支持。
func getUpstreamImagesEditsEndpoint(upstream *UpstreamConfig) string {
	if upstream == nil || upstream.BaseURL == "" {
		return ""
	}
	switch upstream.APIType {
	case UpstreamOpenAI:
		return strings.TrimRight(upstream.BaseURL, "/") + "/images/edits"
	default:
		return ""
	}
}

// hopByHopHeaders 是 RFC 7230 §6.1 定义的逐跳头，不能透传给上游。
// hopConnectHeaders 与之类似（非标准但客户端常发，一并过滤）。
var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// copyClientHeaders 把客户端请求中可透传的头复制到上游请求。
// 不传：认证头（Authorization/x-api-key）、逐跳头、以及由本网关统一管理的
// Host/Content-Length/Content-Type/Accept。anthropic-version/anthropic-beta
// 等协议协商头原样透传，客户端不带则不发送。
func copyClientHeaders(dst http.Header, src http.Header) {
	if src == nil {
		return
	}
	blocked := map[string]struct{}{
		"authorization":  {},
		"x-api-key":      {},
		"host":           {},
		"content-length": {},
		"content-type":   {},
		"accept":         {},
		// 内容编码必须交给 Go transport 自己协商：调用方一旦手动设置 Accept-Encoding，
		// transport 就不再自动解压。Codex 带 "zstd,gzip" 透传到会压缩流的上游（如 DeepSeek 官方），
		// 网关拿到的是压缩字节，找不到任何 "data: " 行，表现为 ttfb 正常、0 个 chunk、
		// stream_ended_early。
		"accept-encoding": {},
	}
	for _, name := range hopByHopHeaders {
		blocked[strings.ToLower(name)] = struct{}{}
	}
	// Connection 头里点名的头也属于逐跳头，需要一并排除
	for _, val := range src.Values("Connection") {
		for _, name := range strings.Split(val, ",") {
			name = strings.TrimSpace(name)
			if name != "" {
				blocked[strings.ToLower(name)] = struct{}{}
			}
		}
	}
	for key, values := range src {
		if _, skip := blocked[strings.ToLower(key)]; skip {
			continue
		}
		for _, v := range values {
			dst.Add(key, v)
		}
	}
}

func buildUpstreamRequest(endpoint, apiKey string, body []byte, upstream *UpstreamConfig, clientHeaders http.Header) (*http.Request, error) {
	return buildUpstreamRequestCT(endpoint, apiKey, body, upstream, clientHeaders, "application/json")
}

// buildUpstreamRequestCT 与 buildUpstreamRequest 相同，但允许调用方指定
// Content-Type（图片编辑等 multipart/form-data 场景需要保留 multipart boundary）。
// content-type 为空时按 json 处理。
func buildUpstreamRequestCT(endpoint, apiKey string, body []byte, upstream *UpstreamConfig, clientHeaders http.Header, contentType string) (*http.Request, error) {
	req, err := http.NewRequest("POST", endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		ct = "application/json"
	}
	// 先透传客户端可控的头，再用本网关统一管理的头覆盖，
	// 保证认证与内容协商始终由服务端配置决定。
	copyClientHeaders(req.Header, clientHeaders)
	req.Header.Set("Content-Type", ct)
	if apiKey != "" {
		if upstream != nil && upstream.APIType == UpstreamAnthropic {
			req.Header.Set("x-api-key", apiKey)
		} else {
			req.Header.Set("Authorization", "Bearer "+apiKey)
		}
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func prepareOpenAIUpstreamBody(reqBody []byte, modelID string, upstream *UpstreamConfig) ([]byte, error) {
	var bodyMap map[string]any
	if err := json.Unmarshal(reqBody, &bodyMap); err != nil {
		return nil, fmt.Errorf("invalid request body")
	}
	bodyMap["model"] = modelID
	marshaled, _ := json.Marshal(bodyMap)
	tryBody := marshaled
	if upstream != nil {
		switch upstream.APIType {
		case UpstreamAnthropic:
			// 默认启用自动 prompt caching（客户端打不了断点，网关代劳）
			tryBody = openAIToAnthropicRequestEx(marshaled, !upstream.DisableAnthropicAutoCache)
		case UpstreamResponses:
			tryBody = openAIToResponsesRequest(marshaled, upstream)
		}
	}
	return tryBody, nil
}

func callPreparedUpstream(ctx context.Context, preparedBody []byte, upstreamName, modelID, clientAPI string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header, rawResponse ...bool) ([]byte, int, http.Header, error) {
	return callPreparedUpstreamE(ctx, preparedBody, upstreamName, modelID, clientAPI, upstream, proxyAddr, clientHeaders, getUpstreamEndpoint, rawResponse...)
}

// ======================== 重试期间配置热刷新 ========================

// retryTarget 是按最新配置重新解析出的请求目标。
type retryTarget struct {
	UpstreamName string
	Upstream     *UpstreamConfig
	ModelID      string
	ProxyAddr    string
	Body         []byte
	ContentType  string
}

// retryRefresher 在每次重试前重新读取别名配置：切换上游 / 模型 / 代理后，
// 下一次重试立即使用最新配置；别名被删除时返回 errRetryAliasGone 终止重试。
type retryRefresher func() (retryTarget, error)

var (
	errRetryAliasGone    = errors.New("model alias no longer configured")
	errRetryUpstreamGone = errors.New("upstream no longer available")
)

// resolveAliasForRetry 重新读取客户端请求名对应的别名。
func resolveAliasForRetry(clientModel string) (string, ModelAlias, string, *UpstreamConfig, bool) {
	m := strings.TrimSpace(clientModel)
	configMu.RLock()
	alias, ok := modelAlias[m]
	configMu.RUnlock()
	if !ok || alias.TargetModel == "" {
		return "", alias, "", nil, false
	}
	target := alias.TargetModel
	upstreamName, upstream := resolveUpstream(alias.Upstream)
	return target, alias, upstreamName, upstream, true
}

// retryAbortResponse 生成重试因配置变化而中止时返回给下游的错误体。
func retryAbortResponse(clientAPI string, err error) ([]byte, int) {
	status := http.StatusInternalServerError
	errType := "server_error"
	message := err.Error()
	if errors.Is(err, errRetryAliasGone) {
		status = http.StatusBadRequest
		errType = "invalid_request_error"
		message = "model not found; only configured aliases are accepted"
	} else if errors.Is(err, errRetryUpstreamGone) {
		errType = "invalid_request_error"
		message = "upstream not configured"
	}
	var body []byte
	if clientAPI == "messages" {
		body, _ = json.Marshal(map[string]any{"type": "error", "error": map[string]any{"type": errType, "message": message}})
	} else {
		body, _ = json.Marshal(map[string]any{"error": map[string]any{"message": message, "type": errType}})
	}
	return body, status
}

// retryTargetChanged 判断刷新后的目标是否换了上游（或上游 Key 配置有变），
// 需要按新上游重新选 Key。
func retryTargetChanged(oldName string, oldUpstream *UpstreamConfig, t retryTarget) bool {
	if t.UpstreamName != oldName || oldUpstream == nil || t.Upstream == nil {
		return true
	}
	return t.Upstream.BaseURL != oldUpstream.BaseURL || t.Upstream.APIKey != oldUpstream.APIKey || t.Upstream.KeyMode != oldUpstream.KeyMode
}

func upstreamKeyChoiceError(status int) ([]byte, error) {
	if status == http.StatusUnauthorized {
		return upstreamKeysErrorBody(status, "all upstream api keys were rejected with 401; check the configured api_key values"), errors.New("upstream error: all api keys rejected (401)")
	}
	return upstreamKeysErrorBody(status, "all upstream api keys have insufficient balance or quota (402)"), errors.New("upstream error: insufficient balance or quota (402)")
}

// callPreparedUpstreamE 与 callPreparedUpstream 相同，但允许调用方指定端点选择函数，
// 用于图片生成（/images/generations）等需要转发到非 chat/completions 端点的场景。
// endpointFn 每轮重试都会基于当前 newest upstream 重新计算，配置热更新后同样生效。
// bodyFn 可注入每轮重试时重建 body / content-type 的夹具（如 multipart 改写）。
func callPreparedUpstreamE(ctx context.Context, preparedBody []byte, upstreamName, modelID, clientAPI string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header, endpointFn func(*UpstreamConfig) string, rawResponse ...bool) ([]byte, int, http.Header, error) {
	return callPreparedUpstreamEFR(ctx, preparedBody, upstreamName, modelID, clientAPI, upstream, proxyAddr, clientHeaders, endpointFn, nil, nil, rawResponse...)
}

// callPreparedUpstreamEF 保留旧签名（不带重试刷新），供图片接口与测试使用。
func callPreparedUpstreamEF(ctx context.Context, preparedBody []byte, upstreamName, modelID, clientAPI string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header, endpointFn func(*UpstreamConfig) string, fixture *bodyFixture, rawResponse ...bool) ([]byte, int, http.Header, error) {
	return callPreparedUpstreamEFR(ctx, preparedBody, upstreamName, modelID, clientAPI, upstream, proxyAddr, clientHeaders, endpointFn, fixture, nil, rawResponse...)
}

// bodyFixture 描述每轮请求的 body 重建方式。contentType 为 multipart 等非 json
// 类型时，buildBody 返回的原始字节直接作为请求体，不再 JSON 序列化。
type bodyFixture struct {
	contentType string
	buildBody   func() ([]byte, error)
}

// callPreparedUpstreamEFR 是 callPreparedUpstreamE 的泛化版，支持 body 夹具与重试刷新。
// refresh 非空时，每次重试前都会重新解析别名（切换模型 / 上游 / 代理后立即生效，
// 别名被删除则立即返回错误，不再继续重试）。
func callPreparedUpstreamEFR(ctx context.Context, preparedBody []byte, upstreamName, modelID, clientAPI string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header, endpointFn func(*UpstreamConfig) string, fixture *bodyFixture, refresh retryRefresher, rawResponse ...bool) ([]byte, int, http.Header, error) {
	if upstream == nil || upstream.BaseURL == "" {
		return nil, 500, nil, fmt.Errorf("upstream not configured")
	}
	if allUpstreamAPIKeysDisabled(upstreamName, upstream) {
		logWithClientKeyf(ctx, "[upstream unauthorized] api=%s upstream=%s model=%s all keys already rejected with 401", clientAPI, effectiveUpstreamName(upstreamName), modelID)
		return upstreamKeysErrorBody(http.StatusUnauthorized, "all upstream api keys were rejected with 401; check the configured api_key values"), http.StatusUnauthorized, nil, fmt.Errorf("upstream error: all api keys rejected (401)")
	}

	apiKey, apiKeyIndex, apiKeys := selectModelAPIKey(upstreamName, modelID, upstream)
	// 本轮请求内已返回过 402 的 Key，用于避免对同一把 Key 反复重试。
	triedPaymentKeys := map[string]struct{}{}
	retryDelay := 1 * time.Second
	proxyLabel := modelProxyLabel(proxyAddr)
	ip := clientIPFromContext(ctx)
	firstAttempt := true
	skipRefresh := false
	var pendingWait time.Duration
	var refreshedContentType string
	// applyRefresh 在重试前按最新配置刷新别名目标（模型 / 上游 / 代理）。
	applyRefresh := func() (upstreamChanged bool, targetChanged bool, rerr error) {
		t, err := refresh()
		if err != nil {
			return false, false, err
		}
		upstreamChanged = retryTargetChanged(upstreamName, upstream, t)
		modelChanged := t.ModelID != modelID
		targetChanged = upstreamChanged || modelChanged || t.ProxyAddr != proxyAddr
		upstreamName, upstream, modelID, proxyAddr = t.UpstreamName, t.Upstream, t.ModelID, t.ProxyAddr
		if len(t.Body) > 0 {
			preparedBody = t.Body
		}
		refreshedContentType = t.ContentType
		proxyLabel = modelProxyLabel(proxyAddr)
		if upstreamChanged || modelChanged {
			triedPaymentKeys = map[string]struct{}{}
			apiKey, apiKeyIndex, apiKeys = selectModelAPIKey(upstreamName, modelID, upstream)
		}
		if targetChanged {
			logWithClientKeyf(ctx, "[upstream retry refreshed] api=%s ip=%s upstream=%s model=%s", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID)
		}
		return upstreamChanged, targetChanged, nil
	}
	abortOnRefreshErr := func(rerr error) ([]byte, int, http.Header, error) {
		logWithClientKeyf(ctx, "[upstream retry abort] api=%s ip=%s upstream=%s model=%s reason=%v", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, rerr)
		abortBody, abortStatus := retryAbortResponse(clientAPI, rerr)
		return abortBody, abortStatus, nil, rerr
	}
	for {
		select {
		case <-ctx.Done():
			logWithClientKeyf(ctx, "[client disconnect] api=%s ip=%s upstream=%s model=%s key=%s proxy=%s", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, formatUpstreamAPIKeySlot(apiKeyIndex, len(apiKeys)), proxyLabel)
			return nil, 0, nil, ctx.Err()
		default:
		}
		changed := configChangeSignal()
		if refresh != nil && !firstAttempt && !skipRefresh {
			if _, _, rerr := applyRefresh(); rerr != nil {
				return abortOnRefreshErr(rerr)
			}
		}
		skipRefresh = false
		firstAttempt = false
		if pendingWait > 0 {
			updateActiveRequest(ctx, modelID, upstreamName, "retry_wait", pendingWait)
			if err := waitForRetry(ctx, pendingWait); err != nil {
				return nil, 0, nil, err
			}
			pendingWait = 0
		}
		scope := rateLimitScope(upstreamName, modelID, upstream)
		choice := scope.readyUpstreamKey(upstream, apiKey, triedPaymentKeys)
		if choice.blocked != 0 {
			body, err := upstreamKeyChoiceError(choice.blocked)
			return body, choice.blocked, nil, err
		}
		apiKey, apiKeyIndex, apiKeys = choice.key, choice.index, choice.keys
		if choice.wait > 0 {
			updateActiveRequest(ctx, modelID, upstreamName, "rate_limited", choice.wait)
			if err := waitForKeyCooldown(ctx, choice.wait, changed); err != nil {
				return nil, 0, nil, err
			}
			continue // 再检查配置和冷却截止时间，期间其他请求可能延长了冷却。
		}
		if upstreamKeyMode(upstream) == KeyModeFailover && apiKey != "" {
			setStickyUpstreamKey(upstreamName, modelID, apiKey)
		}
		// body: 每轮重试重建（fixture 可能依赖当前 upstream）
		reqBody := preparedBody
		contentType := "application/json"
		if refreshedContentType != "" {
			contentType = refreshedContentType
		}
		if fixture != nil && fixture.buildBody != nil && refreshedContentType == "" {
			rebuilt, err := fixture.buildBody()
			if err != nil {
				return nil, 500, nil, err
			}
			reqBody = rebuilt
			if fixture.contentType != "" {
				contentType = fixture.contentType
			}
		}
		up, err := buildUpstreamRequestCT(endpointFn(upstream), apiKey, reqBody, upstream, clientHeaders, contentType)
		if err != nil {
			if refresh != nil {
				pendingWait = retryDelay
				retryDelay = 1 * time.Second
				continue
			}
			if err := waitForRetry(ctx, retryDelay); err != nil {
				return nil, 0, nil, err
			}
			// Refresh upstream config on build error too
			newUpstreamName, newUpstream := resolveUpstream(upstreamName)
			if newUpstream == nil || newUpstream.BaseURL == "" {
				logWithClientKeyf(ctx, "[upstream retry abort] api=%s ip=%s upstream=%s no longer available, giving up", clientAPI, ip, upstreamName)
				return nil, 500, nil, fmt.Errorf("upstream %q no longer available", upstreamName)
			}
			upstreamName, upstream = newUpstreamName, newUpstream
			apiKey, apiKeyIndex, apiKeys = selectModelAPIKey(upstreamName, modelID, upstream)
			retryDelay = 1 * time.Second
			continue
		}
		var c *http.Client
		c, proxyLabel = getModelHTTPClient(proxyAddr, false)
		logWithClientKeyf(ctx, "[upstream request] api=%s ip=%s upstream=%s model=%s key=%s proxy=%s", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, formatUpstreamAPIKeySlot(apiKeyIndex, len(apiKeys)), proxyLabel)
		updateActiveRequest(ctx, modelID, upstreamName, "awaiting_upstream", 0)
		startTTFB := time.Now()
		// 绑定客户端 ctx：客户端断开/取消时 Go transport 会立即关闭上游连接。
		// 不绑定的话流式请求（streamHTTPClient.Timeout=0）会永久挂住，
		// 每个挂住的请求都泄漏一个 goroutine、一条 TCP 连接和读缓冲区。
		up = up.WithContext(ctx)
		resp, err := c.Do(up)
		if err != nil {
			if refresh != nil {
				pendingWait = retryDelay
				retryDelay = 1 * time.Second
				continue
			}
			if err := waitForRetry(ctx, retryDelay); err != nil {
				return nil, 0, nil, err
			}
			// Refresh upstream config on connection error too
			newUpstreamName, newUpstream := resolveUpstream(upstreamName)
			if newUpstream == nil || newUpstream.BaseURL == "" {
				logWithClientKeyf(ctx, "[upstream retry abort] api=%s ip=%s upstream=%s no longer available, giving up", clientAPI, ip, upstreamName)
				return nil, 500, nil, fmt.Errorf("upstream %q no longer available", upstreamName)
			}
			upstreamName, upstream = newUpstreamName, newUpstream
			apiKey, apiKeyIndex, apiKeys = selectModelAPIKey(upstreamName, modelID, upstream)
			retryDelay = 1 * time.Second
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			apiKey, apiKeyIndex = scope.handle429(ctx, resp, choice, startTTFB, clientAPI, proxyLabel)
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			scope.recordSuccess(apiKey, startTTFB)
			ttfb := time.Since(startTTFB)
			logWithClientKeyf(ctx, "[ttfb] api=%s ip=%s upstream=%s model=%s key=%s proxy=%s ttfb=%s", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, formatUpstreamAPIKeySlot(apiKeyIndex, len(apiKeys)), proxyLabel, ttfb.Round(time.Millisecond))
			updateActiveRequest(ctx, modelID, upstreamName, "receiving", 0)
			b, readErr := io.ReadAll(resp.Body)
			resp.Body.Close()
			if readErr != nil {
				return nil, 0, nil, readErr
			}
			if len(rawResponse) > 0 && rawResponse[0] {
				// rawResponse: skip conversion, return as-is
			} else if upstream != nil && upstream.APIType == UpstreamResponses {
				b = convertResponsesToChat(b, modelID)
			} else if isAnthropicFormat(b) {
				b = convertAnthropicToOpenAI(b, modelID)
			}
			return b, resp.StatusCode, resp.Header, nil
		}
		errBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			// 401 表示这把 Key 已失效：从轮询中剔除并立刻换下一把重试，
			// 不把 401 暴露给下游；只有所有 Key 都被拒时才向下游返回 401。
			markUpstreamAPIKeyDisabled(upstreamName, apiKey)
			remaining := validUpstreamAPIKeys(upstreamName, upstream)
			logWithClientKeyf(ctx, "[upstream key disabled] api=%s ip=%s upstream=%s model=%s key=%s status=401 remaining=%d", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, maskAPIKey(apiKey), len(remaining))
			if len(remaining) > 0 {
				advanceStickyUpstreamKey(upstreamName, modelID, upstream, apiKey)
				apiKey, apiKeyIndex, apiKeys = selectModelAPIKey(upstreamName, modelID, upstream)
				continue
			}
			if refresh != nil {
				upstreamChanged, _, rerr := applyRefresh()
				if rerr != nil {
					return abortOnRefreshErr(rerr)
				}
				if upstreamChanged {
					skipRefresh = true
					continue
				}
			}
			logWithClientKeyf(ctx, "[upstream unauthorized] api=%s ip=%s upstream=%s model=%s all keys rejected with 401, returning 401 downstream", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID)
			errBody = upstreamKeysErrorBody(resp.StatusCode, "all upstream api keys were rejected with 401; check the configured api_key values")
			return errBody, resp.StatusCode, resp.Header.Clone(), fmt.Errorf("upstream error: all api keys rejected (401)")
		}
		if resp.StatusCode == http.StatusPaymentRequired {
			// 402（余额 / 额度不足）不永久剔除 Key，
			// 只在本轮请求内换一把还没试过的 Key 立即重试。
			// 与 429 的区别是不做无限等待——所有 Key 都 402 时直接返回下游，
			// 否则客户端会一直挂到超时（余额不足不会在几十秒内自行恢复）。
			triedPaymentKeys[apiKey] = struct{}{}
			if nextKey, nextIdx, nextKeys, ok := nextUntriedUpstreamAPIKey(upstreamName, upstream, triedPaymentKeys); ok {
				logWithClientKeyf(ctx, "[upstream payment required] api=%s ip=%s upstream=%s model=%s key=%s status=402, trying next key", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, maskAPIKey(apiKey))
				apiKey, apiKeyIndex, apiKeys = nextKey, nextIdx, nextKeys
				setStickyUpstreamKey(upstreamName, modelID, nextKey)
				continue
			}
			if refresh != nil {
				upstreamChanged, _, rerr := applyRefresh()
				if rerr != nil {
					return abortOnRefreshErr(rerr)
				}
				if upstreamChanged {
					skipRefresh = true
					continue
				}
			}
			logWithClientKeyf(ctx, "[upstream payment required] api=%s ip=%s upstream=%s model=%s all keys returned 402, returning 402 downstream", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID)
			errBody = upstreamKeysErrorBody(resp.StatusCode, "all upstream api keys have insufficient balance or quota (402)")
			return errBody, resp.StatusCode, resp.Header.Clone(), fmt.Errorf("upstream error: insufficient balance or quota (402)")
		}
		if shouldRetryUpstream5xx(resp.StatusCode) {
			logWithClientKeyf(ctx, "[upstream retry] api=%s ip=%s upstream=%s model=%s key=%s proxy=%s status=%d retry_after=%q body=%s", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, formatUpstreamAPIKeySlot(apiKeyIndex, len(apiKeys)), proxyLabel, resp.StatusCode, resp.Header.Get("Retry-After"), string(errBody))
			manyKeys := len(apiKeys) > 1
			if manyKeys {
				// 多 key：5xx 时尝试下一把可用 Key
				apiKey, apiKeyIndex = rotateUpstreamAPIKey(apiKeys, apiKeyIndex)
				setStickyUpstreamKey(upstreamName, modelID, apiKey)
			}
			if refresh != nil {
				if manyKeys {
					retryDelay = 1 * time.Second
				} else {
					// 单 key：按指数退避；先进入下一轮刷新配置，再等待
					pendingWait = retryDelay
					retryDelay = nextRetryDelay(retryDelay)
				}
				continue
			}
			if !manyKeys {
				// 单 key：按指数退避，下一轮用更长的退避等待
				if err := waitForRetry(ctx, retryDelay); err != nil {
					return nil, 0, nil, err
				}
			}
			// Refresh upstream config: user may have re-mapped or deleted this upstream
			newUpstreamName, newUpstream := resolveUpstream(upstreamName)
			if newUpstream == nil || newUpstream.BaseURL == "" {
				logWithClientKeyf(ctx, "[upstream retry abort] api=%s ip=%s upstream=%s no longer available, giving up", clientAPI, ip, upstreamName)
				return errBody, resp.StatusCode, resp.Header.Clone(), fmt.Errorf("upstream %q no longer available", upstreamName)
			}
			upstreamName, upstream = newUpstreamName, newUpstream
			if manyKeys {
				// 多 key：沿用 rotate 选定的 Key，不重新按游标选
				apiKeys = validUpstreamAPIKeys(upstreamName, upstream)
			} else {
				// 单 key：按指数退避，下一轮用更长的退避等待
				apiKey, apiKeyIndex, apiKeys = selectModelAPIKey(upstreamName, modelID, upstream)
				retryDelay = nextRetryDelay(retryDelay)
			}
			if manyKeys {
				retryDelay = 1 * time.Second
			}
			continue
		}
		// Non-retryable error: return immediately
		errBody = mapUpstreamErrorBody(errBody, upstream.APIType)
		return errBody, resp.StatusCode, resp.Header.Clone(), fmt.Errorf("upstream error: %s", string(errBody))
	}
}

// callImagesUpstream 转发 OpenAI 图片生成请求到上游 /images/generations。
// 非 OpenAI 类型上游（Anthropic / Responses 等）没有该端点，直接报不支持。
// 响应整体原样透传（不做任何 JSON 改写），body 按内存读取，复用现有
// key 轮换 / 退避重试 / socks5 代理体系。
func callImagesUpstream(ctx context.Context, reqBody []byte, upstreamName, modelID string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header) ([]byte, int, http.Header, error) {
	return callImagesUpstreamR(ctx, reqBody, upstreamName, modelID, upstream, proxyAddr, clientHeaders, nil)
}

// callImagesUpstreamR 与 callImagesUpstream 相同，额外支持重试前按最新配置刷新目标。
func callImagesUpstreamR(ctx context.Context, reqBody []byte, upstreamName, modelID string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header, refresh retryRefresher) ([]byte, int, http.Header, error) {
	if upstream == nil || upstream.BaseURL == "" {
		return nil, 500, nil, fmt.Errorf("upstream not configured")
	}
	if upstream.APIType != UpstreamOpenAI {
		return nil, http.StatusNotImplemented, nil, fmt.Errorf("upstream %q (api_type=%s) does not support image generation; only openai-type upstreams can serve /v1/images/generations", upstreamName, upstream.APIType)
	}
	var bodyMap map[string]any
	if err := json.Unmarshal(reqBody, &bodyMap); err != nil {
		return nil, http.StatusBadRequest, nil, fmt.Errorf("invalid request body")
	}
	bodyMap["model"] = modelID
	marshaled, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, http.StatusInternalServerError, nil, err
	}
	// rawResponse=true: 图片接口的响应结构与 chat 不同，不做 convertResponse 改写
	return callPreparedUpstreamEFR(ctx, marshaled, upstreamName, modelID, "images", upstream, proxyAddr, clientHeaders, getUpstreamImagesEndpoint, nil, refresh, true)
}

// callImagesEditsUpstream 转发 OpenAI 图片编辑请求到上游 /images/edits。
// 与 generations 不同，edits 是 multipart/form-data（含 image/mask 文件字段），
// 这里把原始 multipart body 中的 model 字段改写为目标模型名后重建 multipart，
// 其余字段（image、mask、prompt、n、size、response_format 等）原样保留。
// Content-Type 带上 multipart boundary，响应整体原样透传。
func callImagesEditsUpstream(ctx context.Context, reqBody []byte, contentType string, upstreamName, modelID string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header, refresh retryRefresher) ([]byte, int, http.Header, error) {
	if upstream == nil || upstream.BaseURL == "" {
		return nil, 500, nil, fmt.Errorf("upstream not configured")
	}
	if upstream.APIType != UpstreamOpenAI {
		return nil, http.StatusNotImplemented, nil, fmt.Errorf("upstream %q (api_type=%s) does not support image editing; only openai-type upstreams can serve /v1/images/edits", upstreamName, upstream.APIType)
	}
	rebuilt, newCT, err := rebuildImagesEditsBody(reqBody, contentType, modelID)
	if err != nil {
		return nil, http.StatusBadRequest, nil, err
	}
	return callPreparedUpstreamEFR(ctx, rebuilt, upstreamName, modelID, "images-edit", upstream, proxyAddr, clientHeaders, getUpstreamImagesEditsEndpoint,
		&bodyFixture{contentType: newCT, buildBody: func() ([]byte, error) {
			return rebuilt, nil
		}}, refresh, true)
}

// rebuildImagesEditsBody 解析 multipart 请求，把 model 字段改写为目标模型后重建。
// 文件字段保留原 filename / content-type，其余字段原样写回。
func rebuildImagesEditsBody(reqBody []byte, contentType, modelID string) ([]byte, string, error) {
	if !strings.HasPrefix(strings.ToLower(contentType), "multipart/form-data") {
		return nil, "", fmt.Errorf("invalid content type: /v1/images/edits requires multipart/form-data")
	}
	boundary := ""
	if idx := strings.Index(contentType, "boundary="); idx >= 0 {
		boundary = strings.Trim(strings.TrimSpace(contentType[idx+len("boundary="):]), `"`)
	}
	if boundary == "" {
		return nil, "", fmt.Errorf("invalid multipart boundary in content-type")
	}

	mr := multipart.NewReader(bytes.NewReader(reqBody), boundary)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	modelReplaced := false
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("failed to parse multipart body: %v", err)
		}
		data, readErr := io.ReadAll(part)
		if readErr != nil {
			return nil, "", fmt.Errorf("failed to read multipart part: %v", readErr)
		}
		fieldName := part.FormName()
		if fieldName == "model" {
			// 改写 model 字段为路由后的目标模型名
			if err := mw.WriteField("model", modelID); err != nil {
				return nil, "", err
			}
			modelReplaced = true
			continue
		}
		// 文件字段保留原 filename/content-type，普通字段原样写回
		fname := part.FileName()
		h := make(textproto.MIMEHeader)
		if fname != "" {
			h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, escapeMultipartQuotes(fieldName), escapeMultipartQuotes(fname)))
			if ct := part.Header.Get("Content-Type"); ct != "" {
				h.Set("Content-Type", ct)
			}
			wp, werr := mw.CreatePart(h)
			if werr != nil {
				return nil, "", werr
			}
			if _, werr := wp.Write(data); werr != nil {
				return nil, "", werr
			}
		} else {
			// 非文件字段：若头部还有除 Content-Disposition 外的自定义头，尽量保留；标准字段直接 WriteField
			if len(part.Header) > 1 {
				nh := make(textproto.MIMEHeader)
				for k, vv := range part.Header {
					if k == "Content-Disposition" {
						continue
					}
					nh[k] = vv
				}
				if len(nh) > 0 {
					wp, werr := mw.CreatePart(nh)
					if werr != nil {
						return nil, "", werr
					}
					if _, werr := wp.Write(data); werr != nil {
						return nil, "", werr
					}
					continue
				}
			}
			if err := mw.WriteField(fieldName, string(data)); err != nil {
				return nil, "", err
			}
		}
	}
	if !modelReplaced {
		// 客户端没传 model 字段：直接补上（与 generations 的"必填 model"语义一致）
		if err := mw.WriteField("model", modelID); err != nil {
			return nil, "", err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), "multipart/form-data; boundary=" + mw.Boundary(), nil
}

// escapeMultipartQuotes 转义 multipart 字段/文件名中的引号与反斜杠，
// 避免构造 Content-Disposition 时破坏格式。
func escapeMultipartQuotes(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

func callUpstream(ctx context.Context, reqBody []byte, upstreamName, modelID, clientAPI string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header, rawResponse ...bool) ([]byte, int, http.Header, error) {
	return callUpstreamR(ctx, reqBody, upstreamName, modelID, clientAPI, upstream, proxyAddr, clientHeaders, nil, rawResponse...)
}

// callUpstreamR 与 callUpstream 相同，额外支持重试前按最新配置刷新目标。
func callUpstreamR(ctx context.Context, reqBody []byte, upstreamName, modelID, clientAPI string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header, refresh retryRefresher, rawResponse ...bool) ([]byte, int, http.Header, error) {
	tryBody, err := prepareOpenAIUpstreamBody(reqBody, modelID, upstream)
	if err != nil {
		return nil, 500, nil, err
	}
	return callPreparedUpstreamEFR(ctx, tryBody, upstreamName, modelID, clientAPI, upstream, proxyAddr, clientHeaders, getUpstreamEndpoint, nil, refresh, rawResponse...)
}

func callPreparedUpstreamStream(ctx context.Context, preparedBody []byte, upstreamName, modelID, clientAPI string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header, endpointFn ...func(*UpstreamConfig) string) (io.ReadCloser, int, http.Header, error) {
	epFn := getUpstreamEndpoint
	if len(endpointFn) > 0 && endpointFn[0] != nil {
		epFn = endpointFn[0]
	}
	return callPreparedUpstreamStreamR(ctx, preparedBody, upstreamName, modelID, clientAPI, upstream, proxyAddr, clientHeaders, epFn, nil)
}

// callPreparedUpstreamStreamR 与 callPreparedUpstreamStream 相同，额外支持重试前按最新配置刷新目标。
func callPreparedUpstreamStreamR(ctx context.Context, preparedBody []byte, upstreamName, modelID, clientAPI string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header, epFn func(*UpstreamConfig) string, refresh retryRefresher) (io.ReadCloser, int, http.Header, error) {
	if upstream == nil || upstream.BaseURL == "" {
		return nil, 500, nil, fmt.Errorf("upstream not configured")
	}
	if allUpstreamAPIKeysDisabled(upstreamName, upstream) {
		logWithClientKeyf(ctx, "[upstream unauthorized] api=%s upstream=%s model=%s all keys already rejected with 401", clientAPI, effectiveUpstreamName(upstreamName), modelID)
		return io.NopCloser(bytes.NewReader(upstreamKeysErrorBody(http.StatusUnauthorized, "all upstream api keys were rejected with 401; check the configured api_key values"))), http.StatusUnauthorized, nil, fmt.Errorf("upstream error: all api keys rejected (401)")
	}
	if epFn == nil {
		epFn = getUpstreamEndpoint
	}

	apiKey, apiKeyIndex, apiKeys := selectModelAPIKey(upstreamName, modelID, upstream)
	// 本轮请求内已返回过 402 的 Key，用于避免对同一把 Key 反复重试。
	triedPaymentKeys := map[string]struct{}{}
	// 空流 / 首字超时的剩余重试次数（只在还没向客户端写任何内容时消耗）。
	emptyStreamRetriesLeft := streamEmptyRetryLimit
	retryDelay := 1 * time.Second
	proxyLabel := modelProxyLabel(proxyAddr)
	ip := clientIPFromContext(ctx)
	firstAttempt := true
	skipRefresh := false
	var pendingWait time.Duration
	applyRefresh := func() (upstreamChanged bool, targetChanged bool, rerr error) {
		t, err := refresh()
		if err != nil {
			return false, false, err
		}
		upstreamChanged = retryTargetChanged(upstreamName, upstream, t)
		modelChanged := t.ModelID != modelID
		targetChanged = upstreamChanged || modelChanged || t.ProxyAddr != proxyAddr
		upstreamName, upstream, modelID, proxyAddr = t.UpstreamName, t.Upstream, t.ModelID, t.ProxyAddr
		if len(t.Body) > 0 {
			preparedBody = t.Body
		}
		proxyLabel = modelProxyLabel(proxyAddr)
		if upstreamChanged || modelChanged {
			triedPaymentKeys = map[string]struct{}{}
			apiKey, apiKeyIndex, apiKeys = selectModelAPIKey(upstreamName, modelID, upstream)
		}
		if targetChanged {
			logWithClientKeyf(ctx, "[upstream retry refreshed] api=%s ip=%s upstream=%s model=%s", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID)
		}
		return upstreamChanged, targetChanged, nil
	}
	abortOnRefreshErr := func(rerr error) (io.ReadCloser, int, http.Header, error) {
		logWithClientKeyf(ctx, "[upstream retry abort] api=%s ip=%s upstream=%s model=%s reason=%v", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, rerr)
		abortBody, abortStatus := retryAbortResponse(clientAPI, rerr)
		return io.NopCloser(bytes.NewReader(abortBody)), abortStatus, nil, rerr
	}
	for {
		select {
		case <-ctx.Done():
			logWithClientKeyf(ctx, "[client disconnect] api=%s ip=%s upstream=%s model=%s key=%s proxy=%s", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, formatUpstreamAPIKeySlot(apiKeyIndex, len(apiKeys)), proxyLabel)
			return nil, 0, nil, ctx.Err()
		default:
		}
		changed := configChangeSignal()
		if refresh != nil && !firstAttempt && !skipRefresh {
			if _, _, rerr := applyRefresh(); rerr != nil {
				return abortOnRefreshErr(rerr)
			}
		}
		skipRefresh = false
		firstAttempt = false
		if pendingWait > 0 {
			updateActiveRequest(ctx, modelID, upstreamName, "retry_wait", pendingWait)
			if err := waitForRetry(ctx, pendingWait); err != nil {
				return nil, 0, nil, err
			}
			pendingWait = 0
		}
		scope := rateLimitScope(upstreamName, modelID, upstream)
		choice := scope.readyUpstreamKey(upstream, apiKey, triedPaymentKeys)
		if choice.blocked != 0 {
			body, err := upstreamKeyChoiceError(choice.blocked)
			return io.NopCloser(bytes.NewReader(body)), choice.blocked, nil, err
		}
		apiKey, apiKeyIndex, apiKeys = choice.key, choice.index, choice.keys
		if choice.wait > 0 {
			updateActiveRequest(ctx, modelID, upstreamName, "rate_limited", choice.wait)
			if err := waitForKeyCooldown(ctx, choice.wait, changed); err != nil {
				return nil, 0, nil, err
			}
			continue // 再检查配置和冷却截止时间，期间其他请求可能延长了冷却。
		}
		if upstreamKeyMode(upstream) == KeyModeFailover && apiKey != "" {
			setStickyUpstreamKey(upstreamName, modelID, apiKey)
		}
		up, err := buildUpstreamRequest(epFn(upstream), apiKey, preparedBody, upstream, clientHeaders)
		if err != nil {
			if refresh != nil {
				pendingWait = retryDelay
				retryDelay = 1 * time.Second
				continue
			}
			if err := waitForRetry(ctx, retryDelay); err != nil {
				return nil, 0, nil, err
			}
			// Refresh upstream config on build error too
			newUpstreamName, newUpstream := resolveUpstream(upstreamName)
			if newUpstream == nil || newUpstream.BaseURL == "" {
				logWithClientKeyf(ctx, "[upstream retry abort] api=%s ip=%s upstream=%s no longer available, giving up", clientAPI, ip, upstreamName)
				return nil, 500, nil, fmt.Errorf("upstream %q no longer available", upstreamName)
			}
			upstreamName, upstream = newUpstreamName, newUpstream
			apiKey, apiKeyIndex, apiKeys = selectModelAPIKey(upstreamName, modelID, upstream)
			retryDelay = 1 * time.Second
			continue
		}
		var c *http.Client
		c, proxyLabel = getModelHTTPClient(proxyAddr, true)
		logWithClientKeyf(ctx, "[upstream request] api=%s ip=%s upstream=%s model=%s key=%s proxy=%s", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, formatUpstreamAPIKeySlot(apiKeyIndex, len(apiKeys)), proxyLabel)
		updateActiveRequest(ctx, modelID, upstreamName, "awaiting_upstream", 0)
		startTTFB := time.Now()
		// 绑定客户端 ctx：客户端断开/取消时 Go transport 会立即关闭上游连接。
		// 不绑定的话流式请求（streamHTTPClient.Timeout=0）会永久挂住，
		// 每个挂住的请求都泄漏一个 goroutine、一条 TCP 连接和读缓冲区。
		up = up.WithContext(ctx)
		resp, err := c.Do(up)
		if err != nil {
			if refresh != nil {
				pendingWait = retryDelay
				retryDelay = 1 * time.Second
				continue
			}
			if err := waitForRetry(ctx, retryDelay); err != nil {
				return nil, 0, nil, err
			}
			// Refresh upstream config on connection error too
			newUpstreamName, newUpstream := resolveUpstream(upstreamName)
			if newUpstream == nil || newUpstream.BaseURL == "" {
				logWithClientKeyf(ctx, "[upstream retry abort] api=%s ip=%s upstream=%s no longer available, giving up", clientAPI, ip, upstreamName)
				return nil, 500, nil, fmt.Errorf("upstream %q no longer available", upstreamName)
			}
			upstreamName, upstream = newUpstreamName, newUpstream
			apiKey, apiKeyIndex, apiKeys = selectModelAPIKey(upstreamName, modelID, upstream)
			retryDelay = 1 * time.Second
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			apiKey, apiKeyIndex = scope.handle429(ctx, resp, choice, startTTFB, clientAPI, proxyLabel)
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			scope.recordSuccess(apiKey, startTTFB)
			wrappedBody := &ttfbReadCloser{
				inner:      resp.Body,
				start:      startTTFB,
				upstream:   effectiveUpstreamName(upstreamName),
				model:      modelID,
				clientAPI:  clientAPI,
				keySlot:    formatUpstreamAPIKeySlot(apiKeyIndex, len(apiKeys)),
				proxyLabel: proxyLabel,
				ip:         ip,
				clientKey:  clientKeyLogLabel(ctx),
			}
			// 先读到第一个有效 data 行再交给下游：识别空流 / 非 SSE 错误体 / 首字超时。
			streamBody, probe := prefetchStreamStart(wrappedBody)
			if probe.hasData {
				updateActiveRequest(ctx, modelID, upstreamName, "streaming", 0)
				return streamBody, resp.StatusCode, resp.Header, nil
			}
			streamBody.Close()
			if len(probe.errBody) > 0 {
				logWithClientKeyf(ctx, "[upstream non-sse body] api=%s ip=%s upstream=%s model=%s key=%s status=%d body=%s", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, formatUpstreamAPIKeySlot(apiKeyIndex, len(apiKeys)), resp.StatusCode, truncatePreview(string(probe.errBody), 300))
				return io.NopCloser(bytes.NewReader(probe.errBody)), http.StatusBadGateway, resp.Header.Clone(), fmt.Errorf("upstream returned non-SSE body")
			}
			reason := "closed without any data"
			if probe.timedOut {
				reason = fmt.Sprintf("no first byte within %s", firstByteTimeout)
			}
			logWithClientKeyf(ctx, "[upstream empty stream] api=%s ip=%s upstream=%s model=%s key=%s reason=%s retries_left=%d", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, formatUpstreamAPIKeySlot(apiKeyIndex, len(apiKeys)), reason, emptyStreamRetriesLeft)
			if emptyStreamRetriesLeft > 0 {
				emptyStreamRetriesLeft--
				continue
			}
			return nil, http.StatusGatewayTimeout, resp.Header.Clone(), fmt.Errorf("upstream stream produced no data (%s)", reason)
		}
		errBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			// 401 表示这把 Key 已失效：从轮询中剔除并立刻换下一把重试，
			// 不把 401 暴露给下游；只有所有 Key 都被拒时才向下游返回 401。
			markUpstreamAPIKeyDisabled(upstreamName, apiKey)
			remaining := validUpstreamAPIKeys(upstreamName, upstream)
			logWithClientKeyf(ctx, "[upstream key disabled] api=%s ip=%s upstream=%s model=%s key=%s status=401 remaining=%d", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, maskAPIKey(apiKey), len(remaining))
			if len(remaining) > 0 {
				advanceStickyUpstreamKey(upstreamName, modelID, upstream, apiKey)
				apiKey, apiKeyIndex, apiKeys = selectModelAPIKey(upstreamName, modelID, upstream)
				continue
			}
			if refresh != nil {
				upstreamChanged, _, rerr := applyRefresh()
				if rerr != nil {
					return abortOnRefreshErr(rerr)
				}
				if upstreamChanged {
					skipRefresh = true
					continue
				}
			}
			logWithClientKeyf(ctx, "[upstream unauthorized] api=%s ip=%s upstream=%s model=%s all keys rejected with 401, returning 401 downstream", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID)
			errBody = upstreamKeysErrorBody(resp.StatusCode, "all upstream api keys were rejected with 401; check the configured api_key values")
			return io.NopCloser(bytes.NewReader(errBody)), resp.StatusCode, resp.Header.Clone(), fmt.Errorf("upstream error: all api keys rejected (401)")
		}
		if resp.StatusCode == http.StatusPaymentRequired {
			// 402（余额 / 额度不足）不永久剔除 Key，
			// 只在本轮请求内换一把还没试过的 Key 立即重试。
			// 与 429 的区别是不做无限等待——所有 Key 都 402 时直接返回下游，
			// 否则客户端会一直挂到超时（余额不足不会在几十秒内自行恢复）。
			triedPaymentKeys[apiKey] = struct{}{}
			if nextKey, nextIdx, nextKeys, ok := nextUntriedUpstreamAPIKey(upstreamName, upstream, triedPaymentKeys); ok {
				logWithClientKeyf(ctx, "[upstream payment required] api=%s ip=%s upstream=%s model=%s key=%s status=402, trying next key", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, maskAPIKey(apiKey))
				apiKey, apiKeyIndex, apiKeys = nextKey, nextIdx, nextKeys
				setStickyUpstreamKey(upstreamName, modelID, nextKey)
				continue
			}
			if refresh != nil {
				upstreamChanged, _, rerr := applyRefresh()
				if rerr != nil {
					return abortOnRefreshErr(rerr)
				}
				if upstreamChanged {
					skipRefresh = true
					continue
				}
			}
			logWithClientKeyf(ctx, "[upstream payment required] api=%s ip=%s upstream=%s model=%s all keys returned 402, returning 402 downstream", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID)
			errBody = upstreamKeysErrorBody(resp.StatusCode, "all upstream api keys have insufficient balance or quota (402)")
			return io.NopCloser(bytes.NewReader(errBody)), resp.StatusCode, resp.Header.Clone(), fmt.Errorf("upstream error: insufficient balance or quota (402)")
		}
		if shouldRetryUpstream5xx(resp.StatusCode) {
			logWithClientKeyf(ctx, "[upstream retry] api=%s ip=%s upstream=%s model=%s key=%s proxy=%s status=%d retry_after=%q body=%s", clientAPI, ip, effectiveUpstreamName(upstreamName), modelID, formatUpstreamAPIKeySlot(apiKeyIndex, len(apiKeys)), proxyLabel, resp.StatusCode, resp.Header.Get("Retry-After"), string(errBody))
			manyKeys := len(apiKeys) > 1
			if manyKeys {
				// 多 key：5xx 时尝试下一把可用 Key
				apiKey, apiKeyIndex = rotateUpstreamAPIKey(apiKeys, apiKeyIndex)
				setStickyUpstreamKey(upstreamName, modelID, apiKey)
			}
			if refresh != nil {
				if manyKeys {
					retryDelay = 1 * time.Second
				} else {
					// 单 key：按指数退避；先进入下一轮刷新配置，再等待
					pendingWait = retryDelay
					retryDelay = nextRetryDelay(retryDelay)
				}
				continue
			}
			if !manyKeys {
				// 单 key：按指数退避，下一轮用更长的退避等待
				if err := waitForRetry(ctx, retryDelay); err != nil {
					return nil, 0, nil, err
				}
			}
			// Refresh upstream config: user may have re-mapped or deleted this upstream
			newUpstreamName, newUpstream := resolveUpstream(upstreamName)
			if newUpstream == nil || newUpstream.BaseURL == "" {
				logWithClientKeyf(ctx, "[upstream retry abort] api=%s ip=%s upstream=%s no longer available, giving up", clientAPI, ip, upstreamName)
				return io.NopCloser(bytes.NewReader(errBody)), resp.StatusCode, resp.Header.Clone(), fmt.Errorf("upstream %q no longer available", upstreamName)
			}
			upstreamName, upstream = newUpstreamName, newUpstream
			if manyKeys {
				// 多 key：沿用 rotate 选定的 Key，不重新按游标选
				apiKeys = validUpstreamAPIKeys(upstreamName, upstream)
			} else {
				// 单 key：按指数退避，下一轮用更长的退避等待
				apiKey, apiKeyIndex, apiKeys = selectModelAPIKey(upstreamName, modelID, upstream)
				retryDelay = nextRetryDelay(retryDelay)
			}
			if manyKeys {
				retryDelay = 1 * time.Second
			}
			continue
		}
		// Non-retryable error: return immediately
		errBody = mapUpstreamErrorBody(errBody, upstream.APIType)
		return io.NopCloser(bytes.NewReader(errBody)), resp.StatusCode, resp.Header.Clone(), fmt.Errorf("upstream error")
	}
}

func callUpstreamStream(ctx context.Context, reqBody []byte, upstreamName, modelID, clientAPI string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header) (io.ReadCloser, int, http.Header, error) {
	return callUpstreamStreamR(ctx, reqBody, upstreamName, modelID, clientAPI, upstream, proxyAddr, clientHeaders, nil)
}

// callUpstreamStreamR 与 callUpstreamStream 相同，额外支持重试前按最新配置刷新目标。
func callUpstreamStreamR(ctx context.Context, reqBody []byte, upstreamName, modelID, clientAPI string, upstream *UpstreamConfig, proxyAddr string, clientHeaders http.Header, refresh retryRefresher) (io.ReadCloser, int, http.Header, error) {
	tryBody, err := prepareOpenAIUpstreamBody(reqBody, modelID, upstream)
	if err != nil {
		return nil, 500, nil, err
	}
	return callPreparedUpstreamStreamR(ctx, tryBody, upstreamName, modelID, clientAPI, upstream, proxyAddr, clientHeaders, getUpstreamEndpoint, refresh)
}

func stripBillingHeaderText(s string) string {
	return strings.TrimSpace(reBillingHeader.ReplaceAllString(s, ""))
}

func stripBillingHeaderFromResponsesItems(items any) {
	arr, ok := items.([]any)
	if !ok {
		return
	}
	for _, item := range arr {
		msg, ok := item.(map[string]any)
		if !ok {
			continue
		}
		role, _ := msg["role"].(string)
		if role != "system" && role != "developer" {
			continue
		}
		switch content := msg["content"].(type) {
		case string:
			msg["content"] = stripBillingHeaderText(content)
		case []any:
			for _, part := range content {
				pm, ok := part.(map[string]any)
				if !ok {
					continue
				}
				if text, ok := pm["text"].(string); ok {
					pm["text"] = stripBillingHeaderText(text)
				}
			}
		}
	}
}

func ensureResponsesIncludeUsage(req map[string]any) {
	stream, _ := req["stream"].(bool)
	if !stream {
		return
	}
	if so, ok := req["stream_options"].(map[string]any); ok {
		so["include_usage"] = true
		req["stream_options"] = so
		return
	}
	req["stream_options"] = map[string]any{"include_usage": true}
}

func prepareAnthropicPassthroughBody(body []byte, modelID string, autoCache bool) ([]byte, error) {
	var req map[string]any
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	req["model"] = modelID
	if err := normalizeRawMessagesToolCallArguments(req["messages"]); err != nil {
		return nil, err
	}
	// 原生 Claude 入口直通 Anthropic 上游：Claude Code 这类客户端自带断点，
	// anthropicReqHasCacheControl 命中后原样透传、一字不改；裸客户端（不打断点）
	// 则由网关补齐块级断点，和转换路径享受同样的 prompt caching。
	if autoCache && !anthropicReqHasCacheControl(req) {
		injectAnthropicCacheBreakpoint(req)
	}
	return json.Marshal(req)
}

func proxyAnthropicPassthroughStream(w http.ResponseWriter, body io.ReadCloser, model string) error {
	defer body.Close()
	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReader(body)
	currentEvent := ""
	var inputTokens, outputTokens, cacheCreationInputTokens, cacheReadInputTokens float64
	recordedUsage := false

	updateAnthropicUsage := func(usage map[string]any) {
		if usage == nil {
			return
		}
		if v, ok := getFloat(usage, "input_tokens"); ok && v > 0 {
			inputTokens = v
		}
		if v, ok := getFloat(usage, "cache_creation_input_tokens"); ok && v > 0 {
			cacheCreationInputTokens = v
		}
		if v, ok := getFloat(usage, "cache_read_input_tokens"); ok && v > 0 {
			cacheReadInputTokens = v
		}
		if v, ok := getFloat(usage, "output_tokens"); ok && v >= 0 {
			outputTokens = v
		}
	}

	recordAnthropicUsage := func() {
		if recordedUsage {
			return
		}
		promptTokens := inputTokens + cacheCreationInputTokens + cacheReadInputTokens
		totalTokens := promptTokens + outputTokens
		if totalTokens <= 0 {
			return
		}
		recordedUsage = true
		recordTokenUsage(model, int64(promptTokens), int64(outputTokens), int64(totalTokens))
	}
	defer func() {
		// If the stream ended after message_delta but before message_stop, still
		// keep the gateway stats consistent. Claude Code receives the raw stream;
		// this only affects this gateway's admin stats.
		if outputTokens > 0 {
			recordAnthropicUsage()
		}
	}()

	for {
		line, err := reader.ReadString('\n')
		if line != "" {
			if _, writeErr := io.WriteString(w, line); writeErr != nil {
				return writeErr
			}
			if strings.HasPrefix(line, "event:") {
				currentEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
				if data != "" && data != "[DONE]" {
					var payload map[string]any
					if json.Unmarshal([]byte(data), &payload) == nil {
						switch currentEvent {
						case "message_start":
							if msg, ok := payload["message"].(map[string]any); ok {
								if usage, ok := msg["usage"].(map[string]any); ok {
									updateAnthropicUsage(usage)
								}
							}
						case "message_delta":
							if usage, ok := payload["usage"].(map[string]any); ok {
								updateAnthropicUsage(usage)
							}
						case "message_stop":
							recordAnthropicUsage()
						}
					}
				}
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func prepareResponsesPassthroughBody(body []byte, modelID string, alias ModelAlias) ([]byte, error) {
	var req map[string]any
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	req["model"] = modelID
	if err := normalizeRawMessagesToolCallArguments(req["messages"]); err != nil {
		return nil, err
	}
	if instructions, ok := req["instructions"].(string); ok {
		req["instructions"] = stripBillingHeaderText(instructions)
	}
	stripBillingHeaderFromResponsesItems(req["input"])
	stripBillingHeaderFromResponsesItems(req["messages"])
	ensureResponsesIncludeUsage(req)

	return json.Marshal(req)
}

func proxyResponsesPassthroughStream(w http.ResponseWriter, body io.ReadCloser, model string) error {
	defer body.Close()
	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReader(body)
	currentEvent := ""
	for {
		line, err := reader.ReadString('\n')
		if line != "" {
			if _, writeErr := io.WriteString(w, line); writeErr != nil {
				return writeErr
			}
			if strings.HasPrefix(line, "event:") {
				currentEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
				if data != "" && data != "[DONE]" && (currentEvent == "response.completed" || currentEvent == "response.incomplete") {
					var payload map[string]any
					if json.Unmarshal([]byte(data), &payload) == nil {
						if u := extractResponsesUsage(payload); u != nil {
							recordUsageMap(model, u)
						}
					}
				}
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func extractResponsesUsage(payload map[string]any) map[string]any {
	if u, ok := payload["usage"].(map[string]any); ok {
		return u
	}
	if resp, ok := payload["response"].(map[string]any); ok {
		if u, ok := resp["usage"].(map[string]any); ok {
			return u
		}
	}
	return nil
}

func recordUsageMap(model string, u map[string]any) {
	recordUsageFromMap(model, u)
}

func responsesUsageToChatUsage(u map[string]any) map[string]any {
	if u == nil {
		return nil
	}
	pt, _ := getFloat(u, "prompt_tokens", "input_tokens")
	ct, _ := getFloat(u, "completion_tokens", "output_tokens")
	tt, _ := getFloat(u, "total_tokens")
	if tt == 0 && pt+ct > 0 {
		tt = pt + ct
	}
	return map[string]any{
		"prompt_tokens":     int64(pt),
		"completion_tokens": int64(ct),
		"total_tokens":      int64(tt),
	}
}

func responsesStreamToChatHandler(w http.ResponseWriter, respBody io.ReadCloser, model string, recordUsage bool) {
	defer respBody.Close()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReader(respBody)
	chunkID := "chatcmpl-" + randomString(16)
	created := time.Now().Unix()
	currentEvent := ""
	roleSent := false
	doneSent := false
	hasToolCalls := false
	toolIndexes := map[string]int{}
	nextToolIndex := 0

	emit := func(delta map[string]any, finishReason any, usage map[string]any) {
		if !roleSent {
			chunk := map[string]any{
				"id":      chunkID,
				"object":  "chat.completion.chunk",
				"created": created,
				"model":   model,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant"}, "finish_reason": nil}},
			}
			b, _ := json.Marshal(chunk)
			w.Write([]byte("data: " + string(b) + "\n\n"))
			roleSent = true
		}
		if delta == nil {
			delta = map[string]any{}
		}
		chunk := map[string]any{
			"id":      chunkID,
			"object":  "chat.completion.chunk",
			"created": created,
			"model":   model,
			"choices": []map[string]any{{"index": 0, "delta": delta, "finish_reason": finishReason}},
		}
		if usage != nil {
			chunk["usage"] = usage
		}
		b, _ := json.Marshal(chunk)
		w.Write([]byte("data: " + string(b) + "\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
	}

	// arguments.delta 事件可能用 item_id 回指，也可能用 call_id，
	// 因此两个 key 都登记到同一个索引，避免同一个工具调用被拆成两个索引
	getToolIndex := func(item map[string]any) int {
		itemID, _ := item["id"].(string)
		callID, _ := item["call_id"].(string)
		if itemID != "" {
			if idx, ok := toolIndexes[itemID]; ok {
				return idx
			}
		}
		if callID != "" {
			if idx, ok := toolIndexes[callID]; ok {
				return idx
			}
		}
		idx := nextToolIndex
		nextToolIndex++
		if itemID != "" {
			toolIndexes[itemID] = idx
		}
		if callID != "" {
			toolIndexes[callID] = idx
		}
		if itemID == "" && callID == "" {
			toolIndexes[fmt.Sprintf("tool_%d", idx)] = idx
		}
		return idx
	}

	for {
		line, err := reader.ReadString('\n')
		if line != "" {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "event:") {
				currentEvent = strings.TrimSpace(strings.TrimPrefix(trimmed, "event:"))
			} else if strings.HasPrefix(trimmed, "data:") {
				data := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
				if data == "[DONE]" {
					doneSent = true
					break
				}
				if data != "" {
					var payload map[string]any
					if json.Unmarshal([]byte(data), &payload) == nil {
						eventType, _ := payload["type"].(string)
						if eventType == "" {
							eventType = currentEvent
						}
						switch eventType {
						case "response.output_text.delta":
							if text, _ := payload["delta"].(string); text != "" {
								emit(map[string]any{"content": text}, nil, nil)
							}
						case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
							if text, _ := payload["delta"].(string); text != "" {
								emit(map[string]any{"reasoning_content": text}, nil, nil)
							}
						case "response.output_item.added":
							if item, ok := payload["item"].(map[string]any); ok {
								if typ, _ := item["type"].(string); typ == "function_call" {
									idx := getToolIndex(item)
									callID, _ := item["call_id"].(string)
									if callID == "" {
										callID, _ = item["id"].(string)
									}
									name, _ := item["name"].(string)
									hasToolCalls = true
									emit(map[string]any{"tool_calls": []map[string]any{{
										"index": float64(idx),
										"id":    callID,
										"type":  "function",
										"function": map[string]any{
											"name":      name,
											"arguments": "",
										},
									}}}, nil, nil)
								}
							}
						case "response.function_call_arguments.delta":
							itemID, _ := payload["item_id"].(string)
							if itemID == "" {
								itemID, _ = payload["call_id"].(string)
							}
							idx, ok := toolIndexes[itemID]
							if !ok {
								idx = nextToolIndex
								toolIndexes[itemID] = idx
								nextToolIndex++
							}
							if delta, _ := payload["delta"].(string); delta != "" {
								emit(map[string]any{"tool_calls": []map[string]any{{
									"index":    float64(idx),
									"function": map[string]any{"arguments": delta},
								}}}, nil, nil)
							}
						case "response.completed", "response.incomplete":
							usage := responsesUsageToChatUsage(extractResponsesUsage(payload))
							if recordUsage && usage != nil {
								recordUsageMap(model, usage)
							}
							finishReason := "stop"
							if hasToolCalls {
								finishReason = "tool_calls"
							}
							if eventType == "response.incomplete" {
								finishReason = "length"
							}
							emit(map[string]any{}, finishReason, usage)
						}
					}
				}
			}
		}
		if err != nil {
			break
		}
	}
	if !doneSent {
		w.Write([]byte("data: [DONE]\n\n"))
	}
	if flusher != nil {
		flusher.Flush()
	}
}

// ======================== 安全响应头过滤 ========================

var safeResponseHeaders = map[string]bool{
	"Content-Type":          true,
	"Retry-After":           true,
	"RateLimit-Limit":       true,
	"RateLimit-Remaining":   true,
	"RateLimit-Reset":       true,
	"X-RateLimit-Limit":     true,
	"X-RateLimit-Remaining": true,
	"X-RateLimit-Reset":     true,
}

func filterResponseHeaders(h http.Header) http.Header {
	filtered := make(http.Header)
	for k, v := range h {
		if safeResponseHeaders[k] {
			filtered[k] = v
		}
	}
	return filtered
}

func copyFilteredResponseHeaders(dst http.Header, src http.Header) {
	for k, values := range filterResponseHeaders(src) {
		dst.Del(k)
		for _, v := range values {
			dst.Add(k, v)
		}
	}
}

func normalizeUpstreamStatus(status int) int {
	if status < 100 || status > 999 {
		return http.StatusBadGateway
	}
	return status
}

// ======================== 请求体大小限制 ========================

const (
	// maxJSONRequestBodyBytes 是 chat / messages / responses 等 JSON 接口的请求体上限。
	// Codex 长上下文会话（大量工具输出、内嵌图片）实测可达 30MB+，10MB 会把正常请求挡成 413。
	maxJSONRequestBodyBytes int64 = 100 * 1024 * 1024
	// maxMultipartRequestBodyBytes 图片编辑含 base64 文件，单独放宽。
	maxMultipartRequestBodyBytes int64 = 100 * 1024 * 1024
)

// requestBodyTooLargeError 表示请求体超过上限。
// 单独定义类型，是为了让调用方判定后回 413 而不是笼统的 400。
type requestBodyTooLargeError struct {
	Limit  int64
	Actual int64 // Content-Length 或实际读到的字节数；未知为 0
}

func (e *requestBodyTooLargeError) Error() string {
	size := formatByteSize(e.Limit)
	if e.Actual > 0 {
		return fmt.Sprintf("request body too large: %d bytes exceeds the %d-byte limit (%s)",
			e.Actual, e.Limit, size)
	}
	return fmt.Sprintf("request body too large: exceeds the %d-byte limit (%s)", e.Limit, size)
}

// readRequestBody 读取请求体，超限时返回 *requestBodyTooLargeError。
//
// 原实现是 io.ReadAll(io.LimitReader(r.Body, limit))：超过上限的部分被静默丢弃，
// 得到半截 JSON，后续 Unmarshal 失败，客户端只看到 "Invalid JSON" —— 完全不知道
// 是体积超限、超了多少、上限是多少。这里多读 1 字节来判定超限，并带回具体数字。
func readRequestBody(r *http.Request, limit int64) ([]byte, error) {
	// Content-Length 已知且已超限：直接拒绝，不把几十 MB 读进内存
	if r.ContentLength > limit {
		return nil, &requestBodyTooLargeError{Limit: limit, Actual: r.ContentLength}
	}
	// 多读 1 字节：chunked 请求没有 Content-Length，只能靠实际读取判定
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, &requestBodyTooLargeError{Limit: limit, Actual: int64(len(body))}
	}
	return body, nil
}

// writeRequestBodyTooLarge 以 OpenAI 兼容结构返回 413，
// 字段风格与上游错误一致（message/type/code/details），下游同一套逻辑就能读。
func writeRequestBodyTooLarge(w http.ResponseWriter, e *requestBodyTooLargeError) {
	// 请求体没读完，连接状态不可靠，明确让客户端重开连接
	w.Header().Set("Connection", "close")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"message": e.Error(),
			"type":    "invalid_request_error",
			"code":    "request_too_large",
			"details": map[string]any{
				"type":   "request_body_too_large",
				"limit":  e.Limit,
				"actual": e.Actual,
			},
		},
	})
}

// formatByteSize 把字节数转成人读形式（如 10.0 MB）。
func formatByteSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func applyUpstreamErrorHeaders(w http.ResponseWriter, upstreamHeaders http.Header, status int) int {
	status = normalizeUpstreamStatus(status)
	copyFilteredResponseHeaders(w.Header(), upstreamHeaders)
	w.Header().Set("X-Upstream-Status", strconv.Itoa(status))
	if status == http.StatusTooManyRequests {
		w.Header().Set("X-Upstream-Rate-Limited", "true")
	}
	return status
}

// mapUpstreamErrorBody converts upstream error responses to standard OpenAI format
func mapUpstreamErrorBody(body []byte, upstreamType UpstreamType) []byte {
	if len(body) == 0 {
		return nil
	}
	trimmed := bytes.TrimSpace(body)
	if bytes.HasPrefix(trimmed, []byte("data:")) {
		for _, line := range bytes.Split(trimmed, []byte{'\n'}) {
			line = bytes.TrimSpace(line)
			if !bytes.HasPrefix(line, []byte("data:")) {
				continue
			}
			payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
			if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
				continue
			}
			trimmed = payload
			break
		}
	}
	var parsed map[string]any
	if json.Unmarshal(trimmed, &parsed) != nil {
		return trimmed
	}
	// Already has OpenAI-format error
	if errObj, ok := parsed["error"].(map[string]any); ok {
		if _, hasMsg := errObj["message"]; hasMsg {
			return trimmed
		}
	}
	// Anthropic: { "error": { "type": "...", "message": "..." } }
	if errObj, ok := parsed["error"].(map[string]any); ok {
		if msg, ok := errObj["message"].(string); ok {
			b, _ := json.Marshal(map[string]any{
				"error": map[string]any{
					"message": msg,
					"type":    errObj["type"],
				},
			})
			return b
		}
	}
	// Top-level message（NVIDIA NIM / vLLM 等扁平结构：{message,type,code,details}）
	if msg, ok := parsed["message"].(string); ok {
		errObj := map[string]any{"message": msg}
		if t, ok := parsed["type"]; ok && t != nil {
			errObj["type"] = t
		}
		// 保留上游原始 code（通常是有意义的数字，如 400），不要拿 type 字符串顶替
		if c, ok := parsed["code"]; ok && c != nil {
			errObj["code"] = c
		}
		// details 必须原样保留：NVIDIA NIM 把上下文超限的具体数据放在这里
		//   {"type":"context_length","limit":262144,"actual":455289}
		// 丢掉它下游只能看到笼统的 "Invalid request"，完全不知道是超了上下文、
		// 更不知道上限和实际用量 —— 这正是「上游超上下文但下游不知道」的根因。
		if d, ok := parsed["details"]; ok && d != nil {
			errObj["details"] = d
			errObj["message"] = enrichUpstreamErrorMessage(msg, d)
		}
		b, _ := json.Marshal(map[string]any{"error": errObj})
		return b
	}
	// msg field
	if msg, ok := parsed["msg"].(string); ok {
		errObj := map[string]any{"message": msg}
		if d, ok := parsed["details"]; ok && d != nil {
			errObj["details"] = d
			errObj["message"] = enrichUpstreamErrorMessage(msg, d)
		}
		b, _ := json.Marshal(map[string]any{"error": errObj})
		return b
	}
	return trimmed
}

// enrichUpstreamErrorMessage 把结构化 details 里的关键数字拼进 message。
//
// 背景：NVIDIA NIM 等上游在请求超出上下文窗口时只回一句 "Invalid request"，
// 真正的原因（context_length / limit / actual）藏在 details 里。下游客户端
// 通常只展示 error.message，不解析 details，所以必须把数字写进 message，
// 否则用户看到的就是「不知道哪里错了」。
func enrichUpstreamErrorMessage(msg string, details any) string {
	d, ok := details.(map[string]any)
	if !ok {
		return msg
	}
	kind, _ := d["type"].(string)
	switch kind {
	case "context_length":
		limit, hasLimit := toFloat64OK(d["limit"])
		actual, hasActual := toFloat64OK(d["actual"])
		switch {
		case hasLimit && hasActual:
			return fmt.Sprintf("%s: context length exceeded (limit=%d, actual=%d tokens)",
				msg, int64(limit), int64(actual))
		case hasLimit:
			return fmt.Sprintf("%s: context length exceeded (limit=%d tokens)", msg, int64(limit))
		case hasActual:
			return fmt.Sprintf("%s: context length exceeded (actual=%d tokens)", msg, int64(actual))
		}
	default:
		if kind != "" {
			return fmt.Sprintf("%s (%s)", msg, kind)
		}
	}
	return msg
}

// toFloat64OK 是带 ok 返回的数值取值，避免把缺失字段误当成 0。
func toFloat64OK(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// ======================== Chat Completions Handler ========================

func chatCompletionsHandler(w http.ResponseWriter, r *http.Request) {
	// 解析来源 IP 并注入 context，供下游转发日志复用（Cloudflare 反代取 CF-Connecting-IP）
	ip := clientIP(r)
	r = r.WithContext(withClientIP(r.Context(), ip))
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	defer r.Body.Close()
	body, err := readRequestBody(r, maxJSONRequestBodyBytes)
	if err != nil {
		if tooLarge, ok := err.(*requestBodyTooLargeError); ok {
			writeRequestBodyTooLarge(w, tooLarge)
			return
		}
		http.Error(w, "Failed to read request body", http.StatusBadRequest)
		return
	}

	cnt := requestCount.Add(1)
	if debugMode {
		logWithClientKeyf(r.Context(), "[request #%d] POST /v1/chat/completions ip=%s\n%s", cnt, ip, string(body))
	}

	var req OpenAIRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	clientModel := req.Model
	resolvedModel, modelAliasInfo, upstreamName, upstream := resolveModel(req.Model)
	if !isKnownAlias(req.Model) {
		http.Error(w, `{"error":{"message":"model not found; only configured aliases are accepted","type":"invalid_request_error"}}`, http.StatusBadRequest)
		return
	}
	req.Model = resolvedModel
	if req.Model == "" {
		http.Error(w, `{"error":"model is required"}`, http.StatusBadRequest)
		return
	}

	r, finish := trackActiveRequest(r, cnt, clientModel, resolvedModel, upstreamName, req.Stream)
	defer finish()

	req.Messages = fixToolCallGaps(req.Messages)
	var toolArgsErr error
	req.Messages, toolArgsErr = normalizeMessagesToolCallArguments(req.Messages)
	if toolArgsErr != nil {
		log.Printf("[request invalid] path=/v1/chat/completions ip=%s model=%q err=%v", ip, req.Model, toolArgsErr)
		http.Error(w, toolArgsErr.Error(), http.StatusBadRequest)
		return
	}
	ensureReasoningEffort(&req, modelAliasInfo)
	req.Messages = ensureReasoningContent(req.Messages)
	upstreamBody := buildUpstreamBody(&req)

	// 重试前按最新配置重新解析别名：切模型 / 上游后下一次重试立即生效，删除别名则直接报错。
	refresh := func() (retryTarget, error) {
		target, alias, upName, up, ok := resolveAliasForRetry(clientModel)
		if !ok {
			return retryTarget{}, errRetryAliasGone
		}
		if up == nil || up.BaseURL == "" {
			return retryTarget{}, errRetryUpstreamGone
		}
		body, err := prepareOpenAIUpstreamBody(upstreamBody, target, up)
		if err != nil {
			return retryTarget{}, err
		}
		modelAliasInfo, upstreamName, upstream = alias, upName, up
		req.Model = target
		return retryTarget{UpstreamName: upName, Upstream: up, ModelID: target, ProxyAddr: alias.Socks5Proxy, Body: body}, nil
	}

	if req.Stream {
		upResp, status, upHeader, err := callUpstreamStreamR(r.Context(), upstreamBody, upstreamName, req.Model, "chat", upstream, modelAliasInfo.Socks5Proxy, r.Header, refresh)
		if err != nil || status < 200 || status >= 300 {
			w.Header().Set("Content-Type", "application/json")
			status = applyUpstreamErrorHeaders(w, upHeader, status)
			w.WriteHeader(status)
			if upResp != nil {
				errBody, _ := io.ReadAll(upResp)
				if len(errBody) > 0 {
					w.Write(errBody)
					return
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "upstream error", "type": "upstream_error"}})
			return
		}
		defer upResp.Close()
		// 如果上游是 Anthropic，需要将 Anthropic SSE 流转为 OpenAI Chat SSE 格式
		if upstream != nil && upstream.APIType == UpstreamAnthropic {
			// chat 入口是唯一记账方，这里记统计
			anthropicStreamToChatHandler(w, upResp, req.Model, true)
			return
		}
		if upstream != nil && upstream.APIType == UpstreamResponses {
			responsesStreamToChatHandler(w, upResp, req.Model, true)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)
		reader := bufio.NewReader(upResp)
		doneSeen := false
		// 上游（如 opencode 中转）可能在每个 chunk 都带 usage（累积值），
		// 若逐个累加会把一个流式请求统计成多次。这里只保留最后一次 usage，
		// 流结束后按最终累积值记一次。
		var lastUsage map[string]any
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				if err == io.EOF {
					break
				}
				log.Printf("Error reading stream: %v", err)
				// 发送错误事件通知客户端
				w.Write([]byte("data: {\"error\":\"stream read error\"}\n\n"))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				return
			}
			if doneSeen {
				continue
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "data: [DONE]" {
				doneSeen = true
				w.Write([]byte("data: [DONE]\n\n"))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				continue
			}

			out, usage := convertStreamChunkWithUsage(line)
			if usage != nil {
				lastUsage = usage
			}
			if out == "" {
				// 空choices chunk，但可能有 usage
				continue
			}

			w.Write([]byte(out))
			w.Write([]byte("\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
		// 流结束后按最后一次 usage（上游通常为整轮累积值）记一次统计
		if lastUsage != nil {
			recordUsageFromMap(req.Model, lastUsage)
		}
		return
	}

	respBody, status, upHeader, err := callUpstreamR(r.Context(), upstreamBody, upstreamName, req.Model, "chat", upstream, modelAliasInfo.Socks5Proxy, r.Header, refresh)
	if err != nil || status < 200 || status >= 300 {
		w.Header().Set("Content-Type", "application/json")
		status = applyUpstreamErrorHeaders(w, upHeader, status)
		w.WriteHeader(status)
		if len(respBody) > 0 {
			w.Write(respBody)
		} else {
			json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "upstream error", "type": "upstream_error"}})
		}
		return
	}
	outBody := respBody
	convertedResp, err := convertResponse(respBody)
	if err == nil {
		outBody = convertedResp
	}
	// Record token usage
	var usageResp2 map[string]any
	if json.Unmarshal(respBody, &usageResp2) == nil {
		if u, ok := usageResp2["usage"].(map[string]any); ok {
			recordUsageFromMap(req.Model, u)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(outBody)
}

// ======================== Images Handler ========================

// imagesGenerationsHandler 实现 OpenAI 兼容的 POST /v1/images/generations。
// 模型名必须命中已配置别名（同 /v1/chat/completions 的校验），请求体仅替换
// model 字段后透传到上游 /images/generations，响应原样返回。
// 响应格式（b64_json 或 url）由客户端请求的 response_format 决定，不做改写。
func imagesGenerationsHandler(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	r = r.WithContext(withClientIP(r.Context(), ip))
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	defer r.Body.Close()
	body, err := readRequestBody(r, maxJSONRequestBodyBytes)
	if err != nil {
		if tooLarge, ok := err.(*requestBodyTooLargeError); ok {
			writeRequestBodyTooLarge(w, tooLarge)
			return
		}
		http.Error(w, "Failed to read request body", http.StatusBadRequest)
		return
	}

	cnt := requestCount.Add(1)
	if debugMode {
		logWithClientKeyf(r.Context(), "[request #%d] POST /v1/images/generations ip=%s\n%s", cnt, ip, string(body))
	}

	var req struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	if !isKnownAlias(req.Model) {
		http.Error(w, `{"error":{"message":"model not found; only configured aliases are accepted","type":"invalid_request_error"}}`, http.StatusBadRequest)
		return
	}
	clientModel := req.Model
	resolvedModel, modelAliasInfo, upstreamName, upstream := resolveModel(req.Model)
	req.Model = resolvedModel
	if req.Model == "" {
		http.Error(w, `{"error":"model is required"}`, http.StatusBadRequest)
		return
	}
	if upstream == nil || upstream.BaseURL == "" || upstream.APIType != UpstreamOpenAI {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
			"message": "the upstream for model " + req.Model + " does not support image generation (api_type must be openai)",
			"type":    "invalid_request_error",
		}})
		return
	}
	r, finish := trackActiveRequest(r, cnt, clientModel, resolvedModel, upstreamName, false)
	defer finish()

	refresh := func() (retryTarget, error) {
		target, alias, upName, up, ok := resolveAliasForRetry(clientModel)
		if !ok {
			return retryTarget{}, errRetryAliasGone
		}
		if up == nil || up.BaseURL == "" {
			return retryTarget{}, errRetryUpstreamGone
		}
		if up.APIType != UpstreamOpenAI {
			return retryTarget{}, fmt.Errorf("upstream %q (api_type=%s) does not support image generation", upName, up.APIType)
		}
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			return retryTarget{}, err
		}
		m["model"] = target
		b, err := json.Marshal(m)
		if err != nil {
			return retryTarget{}, err
		}
		req.Model, modelAliasInfo, upstreamName, upstream = target, alias, upName, up
		return retryTarget{UpstreamName: upName, Upstream: up, ModelID: target, ProxyAddr: alias.Socks5Proxy, Body: b}, nil
	}

	respBody, status, upHeader, err := callImagesUpstreamR(r.Context(), body, upstreamName, req.Model, upstream, modelAliasInfo.Socks5Proxy, r.Header, refresh)
	if err != nil || status < 200 || status >= 300 {
		w.Header().Set("Content-Type", "application/json")
		status = applyUpstreamErrorHeaders(w, upHeader, status)
		w.WriteHeader(status)
		if len(respBody) > 0 {
			w.Write(respBody)
		} else {
			json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "upstream error", "type": "upstream_error"}})
		}
		return
	}
	// 图片生成按次数统计（无 token 计量），token 字段留 0 只增 RequestCount。
	recordTokenUsage(req.Model, 0, 0, 0)
	copyFilteredResponseHeaders(w.Header(), upHeader)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(respBody)
}

// imagesEditsHandler 实现 OpenAI 兼容的 POST /v1/images/edits（multipart/form-data）。
// 与 generations 相同：模型名必须命中已配置别名；multipart 内的 model 字段
// 改写为路由后的目标模型名，image/mask 等文件字段与其余字段原样透传，
// Content-Type 保留 multipart boundary，响应整体原样返回。
func imagesEditsHandler(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	r = r.WithContext(withClientIP(r.Context(), ip))
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	defer r.Body.Close()
	body, err := readRequestBody(r, maxMultipartRequestBodyBytes)
	if err != nil {
		if tooLarge, ok := err.(*requestBodyTooLargeError); ok {
			writeRequestBodyTooLarge(w, tooLarge)
			return
		}
		http.Error(w, "Failed to read request body", http.StatusBadRequest)
		return
	}
	contentType := r.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(contentType), "multipart/form-data") {
		http.Error(w, `{"error":{"message":"Content-Type must be multipart/form-data for /v1/images/edits","type":"invalid_request_error"}}`, http.StatusBadRequest)
		return
	}

	cnt := requestCount.Add(1)
	if debugMode {
		logWithClientKeyf(r.Context(), "[request #%d] POST /v1/images/edits ip=%s (multipart, %d bytes, ct=%s)", cnt, ip, len(body), contentType)
	}

	// 从 multipart 中取 model 字段用于别名路由；body 后续整体交给转发层改写
	var reqModel string
	{
		b := boundaryFromContentType(contentType)
		if b == "" {
			http.Error(w, `{"error":{"message":"invalid multipart boundary","type":"invalid_request_error"}}`, http.StatusBadRequest)
			return
		}
		mr := multipart.NewReader(bytes.NewReader(body), b)
		for {
			part, perr := mr.NextPart()
			if perr == io.EOF {
				break
			}
			if perr != nil {
				http.Error(w, `{"error":{"message":"invalid multipart body","type":"invalid_request_error"}}`, http.StatusBadRequest)
				return
			}
			if part.FormName() == "model" {
				mb, rerr := io.ReadAll(io.LimitReader(part, 1<<20))
				if rerr == nil {
					reqModel = strings.TrimSpace(string(mb))
				}
				break
			}
		}
	}
	if !isKnownAlias(reqModel) {
		http.Error(w, `{"error":{"message":"model not found; only configured aliases are accepted","type":"invalid_request_error"}}`, http.StatusBadRequest)
		return
	}
	clientModel := reqModel
	resolvedModel, modelAliasInfo, upstreamName, upstream := resolveModel(reqModel)
	if resolvedModel == "" {
		http.Error(w, `{"error":"model is required"}`, http.StatusBadRequest)
		return
	}
	if upstream == nil || upstream.BaseURL == "" || upstream.APIType != UpstreamOpenAI {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
			"message": "the upstream for model " + reqModel + " does not support image editing (api_type must be openai)",
			"type":    "invalid_request_error",
		}})
		return
	}
	r, finish := trackActiveRequest(r, cnt, clientModel, resolvedModel, upstreamName, false)
	defer finish()

	refresh := func() (retryTarget, error) {
		target, alias, upName, up, ok := resolveAliasForRetry(clientModel)
		if !ok {
			return retryTarget{}, errRetryAliasGone
		}
		if up == nil || up.BaseURL == "" {
			return retryTarget{}, errRetryUpstreamGone
		}
		if up.APIType != UpstreamOpenAI {
			return retryTarget{}, fmt.Errorf("upstream %q (api_type=%s) does not support image editing", upName, up.APIType)
		}
		rebuilt, newCT, err := rebuildImagesEditsBody(body, contentType, target)
		if err != nil {
			return retryTarget{}, err
		}
		resolvedModel, modelAliasInfo, upstreamName, upstream = target, alias, upName, up
		return retryTarget{UpstreamName: upName, Upstream: up, ModelID: target, ProxyAddr: alias.Socks5Proxy, Body: rebuilt, ContentType: newCT}, nil
	}

	respBody, status, upHeader, err := callImagesEditsUpstream(r.Context(), body, contentType, upstreamName, resolvedModel, upstream, modelAliasInfo.Socks5Proxy, r.Header, refresh)
	if err != nil || status < 200 || status >= 300 {
		w.Header().Set("Content-Type", "application/json")
		status = applyUpstreamErrorHeaders(w, upHeader, status)
		w.WriteHeader(status)
		if len(respBody) > 0 {
			w.Write(respBody)
		} else {
			json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "upstream error", "type": "upstream_error"}})
		}
		return
	}
	// 图片编辑按次数统计（无 token 计量），token 字段留 0 只增 RequestCount。
	recordTokenUsage(resolvedModel, 0, 0, 0)
	copyFilteredResponseHeaders(w.Header(), upHeader)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(respBody)
}

// boundaryFromContentType 解析 Content-Type 头中的 multipart boundary。
func boundaryFromContentType(contentType string) string {
	low := strings.ToLower(contentType)
	idx := strings.Index(low, "boundary=")
	if idx < 0 {
		return ""
	}
	return strings.Trim(strings.TrimSpace(contentType[idx+len("boundary="):]), `"`)
}

// ======================== Models Handler ========================

func listModelsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	models := getAliasModelInfos()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"object": "list",
		"data":   models,
	})
}

// ======================== Anthropic Messages API ========================

func extractAnthropicSystemText(system any) string {
	if system == nil {
		return ""
	}
	switch v := system.(type) {
	case string:
		return v
	case []any:
		var parts []string
		for _, item := range v {
			if block, ok := item.(map[string]any); ok {
				if block["type"] == "text" {
					if text, ok := block["text"].(string); ok {
						parts = append(parts, text)
					}
				}
			}
		}
		return strings.Join(parts, "\n")
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func cleanJSONSchema(schema any) any {
	m, ok := schema.(map[string]any)
	if !ok {
		return schema
	}
	delete(m, "$schema")
	delete(m, "title")
	delete(m, "examples")
	delete(m, "additionalProperties")
	if m["type"] == "string" {
		delete(m, "format")
	}
	for k, v := range m {
		if sub, ok := v.(map[string]any); ok {
			m[k] = cleanJSONSchema(sub)
		}
		if arr, ok := v.([]any); ok {
			for i, elem := range arr {
				if sub, ok := elem.(map[string]any); ok {
					arr[i] = cleanJSONSchema(sub)
				}
			}
			m[k] = arr
		}
	}
	return m
}

func anthropicToOpenAIMessages(anthropicMsgs []AnthropicMessage, system any) []Message {
	var messages []Message
	if sysText := extractAnthropicSystemText(system); sysText != "" {
		messages = append(messages, Message{Role: "system", Content: sysText})
	}
	for _, msg := range anthropicMsgs {
		switch content := msg.Content.(type) {
		case string:
			messages = append(messages, Message{Role: msg.Role, Content: content})
		case []any:
			var textParts []string
			var reasoningParts []string
			var toolCalls []ToolCall
			var toolResults []Message
			var imageParts []map[string]any
			for _, item := range content {
				block, ok := item.(map[string]any)
				if !ok {
					continue
				}
				blockType, _ := block["type"].(string)
				switch blockType {
				case "text":
					if text, ok := block["text"].(string); ok && text != "" {
						textParts = append(textParts, text)
					}
				case "image":
					source, _ := block["source"].(map[string]any)
					if source != nil {
						srcType, _ := source["type"].(string)
						mediaType, _ := source["media_type"].(string)
						data, _ := source["data"].(string)
						if srcType == "base64" && data != "" {
							if mediaType == "" {
								mediaType = "image/png"
							}
							imageParts = append(imageParts, map[string]any{
								"type": "image_url",
								"image_url": map[string]string{
									"url": "data:" + mediaType + ";base64," + data,
								},
							})
						} else if srcType == "url" {
							if url, ok := source["url"].(string); ok && url != "" {
								imageParts = append(imageParts, map[string]any{
									"type": "image_url",
									"image_url": map[string]string{
										"url": url,
									},
								})
							}
						}
					}
				case "thinking":
					if thinking, ok := block["thinking"].(string); ok && thinking != "" {
						reasoningParts = append(reasoningParts, thinking)
					}
				case "tool_use":
					id, _ := block["id"].(string)
					name, _ := block["name"].(string)
					var args string
					switch input := block["input"].(type) {
					case string:
						args = input
					default:
						if input != nil {
							b, _ := json.Marshal(input)
							args = string(b)
						}
					}
					if args == "" {
						args = "{}"
					}
					toolCalls = append(toolCalls, ToolCall{
						ID:   id,
						Type: "function",
						Function: FunctionCall{
							Name:      name,
							Arguments: args,
						},
					})
				case "tool_result":
					toolUseID, _ := block["tool_use_id"].(string)
					var resultText string
					switch c := block["content"].(type) {
					case string:
						resultText = c
					case []any:
						var parts []string
						for _, p := range c {
							if pb, ok := p.(map[string]any); ok && pb["type"] == "text" {
								if t, ok := pb["text"].(string); ok {
									parts = append(parts, t)
								}
							}
						}
						resultText = strings.Join(parts, "\n")
					default:
						if c != nil {
							b, _ := json.Marshal(c)
							resultText = string(b)
						}
					}
					toolResults = append(toolResults, Message{
						Role:       "tool",
						ToolCallID: toolUseID,
						Content:    resultText,
					})
				}
			}
			om := Message{Role: msg.Role}
			if len(imageParts) > 0 {
				var contentArr []any
				for _, img := range imageParts {
					contentArr = append(contentArr, img)
				}
				if len(textParts) > 0 {
					contentArr = append(contentArr, map[string]any{
						"type": "text",
						"text": strings.Join(textParts, "\n"),
					})
				}
				om.Content = contentArr
			} else if len(textParts) > 0 {
				om.Content = strings.Join(textParts, "\n")
			} else if len(toolCalls) == 0 {
				om.Content = ""
			}
			if len(reasoningParts) > 0 {
				rc := strings.Join(reasoningParts, "\n")
				om.ReasoningContent = &rc
			}
			if len(toolCalls) > 0 {
				om.ToolCalls = toolCalls
			}
			messages = append(messages, om)
			messages = append(messages, toolResults...)
		default:
			b, _ := json.Marshal(content)
			messages = append(messages, Message{Role: msg.Role, Content: string(b)})
		}
	}
	return messages
}

func anthropicToOpenAITools(anthropicTools []AnthropicTool) []Tool {
	tools := make([]Tool, 0, len(anthropicTools))
	for _, ct := range anthropicTools {
		params := ct.InputSchema
		if params == nil {
			params = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		params = cleanJSONSchema(params)
		paramsMap, ok := params.(map[string]any)
		if !ok {
			// 非对象类型（如数组、字符串）的 input_schema 退化为空对象
			paramsMap = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		tools = append(tools, Tool{
			Type: "function",
			Function: ToolFunction{
				Name:        ct.Name,
				Description: ct.Description,
				Parameters:  paramsMap,
			},
		})
	}
	return tools
}

func convertAnthropicToolChoice(choice any) any {
	if choice == nil {
		return nil
	}
	switch v := choice.(type) {
	case string:
		// Anthropic 也允许字符串，但标准是对象；直接透传
		return v
	case map[string]any:
		t, _ := v["type"].(string)
		switch t {
		case "auto", "none":
			return t
		case "any":
			// Anthropic any -> OpenAI required
			return "required"
		case "tool":
			name, _ := v["name"].(string)
			if name == "" {
				return "auto"
			}
			return map[string]any{
				"type":     "function",
				"function": map[string]any{"name": name},
			}
		default:
			return choice
		}
	default:
		return choice
	}
}

func buildAnthropicErrorBody(errorType, message string) []byte {
	if strings.TrimSpace(errorType) == "" {
		errorType = "api_error"
	}
	if strings.TrimSpace(message) == "" {
		message = "upstream error"
	}
	b, _ := json.Marshal(map[string]any{
		"type": "error",
		"error": map[string]any{
			"type":    errorType,
			"message": message,
		},
	})
	return b
}

func upstreamErrorToAnthropic(errObj any, fallback string) (string, string) {
	errType := "api_error"
	msg := fallback
	if m, ok := errObj.(map[string]any); ok {
		if s, ok := m["type"].(string); ok && strings.TrimSpace(s) != "" {
			errType = s
		}
		if s, ok := m["message"].(string); ok && strings.TrimSpace(s) != "" {
			msg = s
		}
		if code, ok := m["code"]; ok && code != nil {
			msg = fmt.Sprintf("%s (upstream code: %v)", msg, code)
		}
	} else if s, ok := errObj.(string); ok && strings.TrimSpace(s) != "" {
		msg = s
	}
	if strings.TrimSpace(msg) == "" {
		msg = "upstream error"
	}
	return errType, msg
}

func openAIToAnthropicResponse(chatBody []byte, model string) ([]byte, bool) {
	var raw map[string]any
	if err := json.Unmarshal(chatBody, &raw); err == nil {
		if errObj, ok := raw["error"]; ok {
			errType, msg := upstreamErrorToAnthropic(errObj, "upstream returned error")
			log.Printf("Warning: upstream returned error object: type=%s message=%s", errType, msg)
			return buildAnthropicErrorBody(errType, msg), false
		}
	}

	var chat struct {
		ID      string `json:"id"`
		Model   string `json:"model"`
		Created int64  `json:"created"`
		Choices []struct {
			Message struct {
				Content          string     `json:"content"`
				ReasoningContent string     `json:"reasoning_content"`
				Reasoning        string     `json:"reasoning"`
				ToolCalls        []ToolCall `json:"tool_calls"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage map[string]any `json:"usage"`
	}
	if err := json.Unmarshal(chatBody, &chat); err != nil {
		log.Printf("Warning: openAIToAnthropicResponse unmarshal failed: %v", err)
		return buildAnthropicErrorBody("api_error", "upstream returned invalid JSON: "+err.Error()), false
	}
	if len(chat.Choices) == 0 {
		preview := truncatePreview(string(chatBody), 500)
		log.Printf("Warning: upstream returned chat completion without choices: %s", preview)
		return buildAnthropicErrorBody("api_error", "upstream returned chat completion without choices"), false
	}

	content := []AnthropicContent{}
	stopReason := "end_turn"

	msg := chat.Choices[0].Message
	fr := chat.Choices[0].FinishReason
	reasoning := msg.ReasoningContent
	if reasoning == "" {
		reasoning = msg.Reasoning
	}
	if reasoning != "" {
		content = append(content, AnthropicContent{
			Type:     "thinking",
			Thinking: reasoning,
		})
	}
	if msg.Content != "" {
		content = append(content, AnthropicContent{
			Type: "text",
			Text: msg.Content,
		})
	}
	for _, tc := range msg.ToolCalls {
		var input any
		json.Unmarshal([]byte(tc.Function.Arguments), &input)
		if input == nil {
			input = map[string]any{}
		}
		content = append(content, AnthropicContent{
			Type:  "tool_use",
			ID:    tc.ID,
			Name:  tc.Function.Name,
			Input: input,
		})
	}
	switch fr {
	case "stop":
		stopReason = "end_turn"
	case "length":
		stopReason = "max_tokens"
	case "tool_calls", "function_call":
		stopReason = "tool_use"
	}

	if len(content) == 0 {
		log.Printf("Warning: upstream returned empty assistant message for model %s", model)
		return buildAnthropicErrorBody("api_error", "upstream returned empty assistant message"), false
	}

	resp := AnthropicResponse{
		ID:           fmt.Sprintf("msg_%s", randomString(24)),
		Type:         "message",
		Role:         "assistant",
		Content:      content,
		Model:        model,
		StopReason:   stopReason,
		StopSequence: nil,
	}
	if chat.Usage != nil {
		inputTokens, _ := getFloat(chat.Usage, "input_tokens", "prompt_tokens")
		outputTokens, _ := getFloat(chat.Usage, "output_tokens", "completion_tokens")
		resp.Usage = &AnthropicUsage{
			InputTokens:  int(toFloat64(inputTokens)),
			OutputTokens: int(toFloat64(outputTokens)),
		}
	}
	result, _ := json.Marshal(resp)
	return result, true
}

func toFloat64(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	default:
		return 0
	}
}

func getFloat(m map[string]any, keys ...string) (float64, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch n := v.(type) {
			case float64:
				return n, true
			case float32:
				return float64(n), true
			case int:
				return float64(n), true
			case int64:
				return float64(n), true
			case int32:
				return float64(n), true
			}
		}
	}
	return 0, false
}

func anthropicMessagesHandler(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	r = r.WithContext(withClientIP(r.Context(), ip))
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	defer r.Body.Close()
	body, err := readRequestBody(r, maxJSONRequestBodyBytes)
	if err != nil {
		if tooLarge, ok := err.(*requestBodyTooLargeError); ok {
			writeRequestBodyTooLarge(w, tooLarge)
			return
		}
		http.Error(w, "Failed to read request body", http.StatusBadRequest)
		return
	}

	cnt := requestCount.Add(1)
	if debugMode {
		logWithClientKeyf(r.Context(), "[request #%d] POST /v1/messages ip=%s\n%s", cnt, ip, string(body))
	}

	var anthropicReq AnthropicRequest
	if err := json.Unmarshal(body, &anthropicReq); err != nil {
		http.Error(w, `{"type":"error","error":{"type":"invalid_request_error","message":"Invalid JSON"}}`, http.StatusBadRequest)
		return
	}
	clientModel := anthropicReq.Model
	resolvedModel, modelAliasInfo, upstreamName, upstream := resolveModel(anthropicReq.Model)
	if !isKnownAlias(anthropicReq.Model) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": map[string]any{"type": "invalid_request_error", "message": "model not found; only configured aliases are accepted"}})
		return
	}
	anthropicReq.Model = resolvedModel

	r, finish := trackActiveRequest(r, cnt, clientModel, resolvedModel, upstreamName, anthropicReq.Stream)
	defer finish()

	// 按需把 Anthropic 请求转换为 Chat 中间格式（仅当上游不是 Anthropic 时使用）。
	var chatBodyOnce sync.Once
	var chatBodyRaw []byte
	var chatBodyErr error
	ensureChatBody := func() ([]byte, error) {
		chatBodyOnce.Do(func() {
			messages := anthropicToOpenAIMessages(anthropicReq.Messages, anthropicReq.System)
			messages = fixToolCallGaps(messages)
			var err error
			messages, err = normalizeMessagesToolCallArguments(messages)
			if err != nil {
				chatBodyErr = err
				return
			}
			chatReq := OpenAIRequest{
				Model:    anthropicReq.Model,
				Messages: messages,
				Stream:   anthropicReq.Stream,
				Thinking: anthropicReq.Thinking,
			}
			if anthropicReq.MaxTokens > 0 {
				chatReq.MaxTokens = anthropicReq.MaxTokens
			}
			if anthropicReq.Temperature != nil {
				chatReq.Temperature = anthropicReq.Temperature
			}
			if anthropicReq.TopP != nil {
				chatReq.TopP = anthropicReq.TopP
			}
			if len(anthropicReq.Tools) > 0 {
				chatReq.Tools = anthropicToOpenAITools(anthropicReq.Tools)
			}
			if anthropicReq.ToolChoice != nil {
				chatReq.ToolChoice = convertAnthropicToolChoice(anthropicReq.ToolChoice)
			} else if len(chatReq.Tools) > 0 {
				chatReq.ToolChoice = "auto"
			}
			ensureReasoningEffort(&chatReq, modelAliasInfo)
			chatReq.Messages = ensureReasoningContent(chatReq.Messages)
			chatBodyRaw = buildUpstreamBody(&chatReq)
		})
		return chatBodyRaw, chatBodyErr
	}
	buildBodyFor := func(target string, alias ModelAlias, up *UpstreamConfig) ([]byte, error) {
		if up != nil && up.APIType == UpstreamAnthropic {
			return prepareAnthropicPassthroughBody(body, target, !up.DisableAnthropicAutoCache)
		}
		rawChat, err := ensureChatBody()
		if err != nil {
			return nil, err
		}
		return prepareOpenAIUpstreamBody(rawChat, target, up)
	}

	rawBody, err := buildBodyFor(resolvedModel, modelAliasInfo, upstream)
	if err != nil {
		log.Printf("[request invalid] path=/v1/messages ip=%s model=%q err=%v", ip, anthropicReq.Model, err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": map[string]string{"type": "invalid_request_error", "message": err.Error()}})
		return
	}

	// 重试前按最新配置重新解析别名：切模型 / 上游后下一次重试立即生效，删除别名则直接报错。
	refresh := func() (retryTarget, error) {
		target, alias, upName, up, ok := resolveAliasForRetry(clientModel)
		if !ok {
			return retryTarget{}, errRetryAliasGone
		}
		if up == nil || up.BaseURL == "" {
			return retryTarget{}, errRetryUpstreamGone
		}
		b, err := buildBodyFor(target, alias, up)
		if err != nil {
			return retryTarget{}, err
		}
		anthropicReq.Model, modelAliasInfo, upstreamName, upstream = target, alias, upName, up
		return retryTarget{UpstreamName: upName, Upstream: up, ModelID: target, ProxyAddr: alias.Socks5Proxy, Body: b}, nil
	}

	if anthropicReq.Stream {
		upResp, status, upHeader, err := callPreparedUpstreamStreamR(r.Context(), rawBody, upstreamName, anthropicReq.Model, "messages", upstream, modelAliasInfo.Socks5Proxy, r.Header, nil, refresh)
		if err != nil || status < 200 || status >= 300 {
			errResp := map[string]any{
				"type":  "error",
				"error": map[string]string{"type": "api_error", "message": "upstream error"},
			}
			w.Header().Set("Content-Type", "application/json")
			status = applyUpstreamErrorHeaders(w, upHeader, status)
			w.WriteHeader(status)
			if upResp != nil {
				errBody, _ := io.ReadAll(upResp)
				if len(errBody) > 0 {
					w.Write(errBody)
					return
				}
			}
			json.NewEncoder(w).Encode(errResp)
			return
		}
		defer upResp.Close()
		// 按最终生效的上游类型（重试期间可能已切换）选择响应流转换方式
		if upstream != nil && upstream.APIType == UpstreamAnthropic {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Connection", "keep-alive")
			w.WriteHeader(http.StatusOK)
			if err := proxyAnthropicPassthroughStream(w, upResp, anthropicReq.Model); err != nil && debugMode {
				log.Printf("[anthropic raw stream passthrough error] %v", err)
			}
			return
		}
		if upstream != nil && upstream.APIType == UpstreamResponses {
			pr2, pw2 := io.Pipe()
			go func() {
				defer pw2.Close()
				chatW2 := &pipeResponseWriter{w: pw2}
				// The outer anthropicStreamHandler records the converted usage.
				// Avoid double-counting gateway stats for Responses -> Anthropic.
				responsesStreamToChatHandler(chatW2, upResp, anthropicReq.Model, false)
			}()
			// 传 pr2 本体（不是 NopCloser）：anthropicStreamHandler 退出时关闭读端，
			// 让阻塞在 pw2.Write 的 goroutine 立刻收到 ErrClosedPipe 退出
			anthropicStreamHandler(w, pr2, anthropicReq.Model)
			return
		}
		// OpenAI 上游：Chat SSE 流直接转为 Anthropic SSE 流
		anthropicStreamHandler(w, upResp, anthropicReq.Model)
		return
	}

	respBody, status, upHeader, err := callPreparedUpstreamEFR(r.Context(), rawBody, upstreamName, anthropicReq.Model, "messages", upstream, modelAliasInfo.Socks5Proxy, r.Header, getUpstreamEndpoint, nil, refresh, true)
	if err != nil || status < 200 || status >= 300 {
		w.Header().Set("Content-Type", "application/json")
		status = applyUpstreamErrorHeaders(w, upHeader, status)
		w.WriteHeader(status)
		if len(respBody) > 0 {
			w.Write(respBody)
		} else {
			json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": map[string]string{"type": "api_error", "message": "upstream error"}})
		}
		return
	}

	// Anthropic 上游：响应本身就是 Anthropic 格式，原样返回
	if upstream != nil && upstream.APIType == UpstreamAnthropic {
		var usageResp map[string]any
		if json.Unmarshal(respBody, &usageResp) == nil {
			if u, ok := usageResp["usage"].(map[string]any); ok {
				recordUsageFromMap(anthropicReq.Model, u)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if debugMode {
			logWithClientKeyf(r.Context(), "[client response] (Anthropic passthrough) ip=%s\n%s", ip, string(respBody))
		}
		w.Write(respBody)
		return
	}

	chatRespBody := respBody
	if upstream != nil && upstream.APIType == UpstreamResponses {
		chatRespBody = convertResponsesToChat(respBody, anthropicReq.Model)
	}
	anthropicRespBody, convertedOK := openAIToAnthropicResponse(chatRespBody, anthropicReq.Model)
	if !convertedOK {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		w.Write(anthropicRespBody)
		return
	}

	// Record token usage
	var usageResp2 map[string]any
	if json.Unmarshal(chatRespBody, &usageResp2) == nil {
		if u, ok := usageResp2["usage"].(map[string]any); ok {
			recordUsageFromMap(anthropicReq.Model, u)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if debugMode {
		logWithClientKeyf(r.Context(), "[client response] ip=%s\n%s", ip, string(anthropicRespBody))
	}
	w.Write(anthropicRespBody)
}

func anthropicStreamHandler(w http.ResponseWriter, respBody io.ReadCloser, model string) {
	// 必须关闭：作为 pipe 读端时，提前 return 会让写端 goroutine 永久阻塞
	defer respBody.Close()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReader(respBody)

	msgID := fmt.Sprintf("msg_%s", randomString(24))
	// blockIndex 是下一个可用的块序号；每个已开启的块都要记住自己拿到的真实序号，
	// 不能用 blockIndex-1 反推——否则块交错时 delta/stop 会打到别的块上。
	blockIndex := 0
	thinkingBlockOpen := false
	textBlockOpen := false
	thinkingBlockIndex := -1
	textBlockIndex := -1
	toolCallAccumulator := map[int]map[string]string{}
	toolBlockIndex := map[int]int{}
	toolCallOrder := []int{}
	messageStartSent := false
	finishSeen := false
	finalStopReason := "end_turn"
	fullUsage := map[string]any{}
	defer func() {
		if len(fullUsage) > 0 {
			recordUsageFromMap(model, fullUsage)
		}
	}()

	emitAnthropicEvent := func(event string, data any) {
		jsonData, err := json.Marshal(data)
		if err != nil {
			log.Printf("Error marshaling Anthropic SSE event: %v", err)
			return
		}
		w.Write([]byte("event: " + event + "\n"))
		w.Write([]byte("data: " + string(jsonData) + "\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
	}

	closeThinkingBlock := func() {
		if !thinkingBlockOpen {
			return
		}
		emitAnthropicEvent("content_block_stop", map[string]any{
			"type":          "content_block_stop",
			"index":         thinkingBlockIndex,
			"content_block": map[string]any{"type": "thinking"},
		})
		thinkingBlockOpen = false
	}

	closeTextBlock := func() {
		if !textBlockOpen {
			return
		}
		emitAnthropicEvent("content_block_stop", map[string]any{
			"type":          "content_block_stop",
			"index":         textBlockIndex,
			"content_block": map[string]any{"type": "text"},
		})
		textBlockOpen = false
	}

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				break
			}
			log.Printf("Error reading stream: %v", err)
			break
		}
		if debugMode && strings.HasPrefix(line, "data: ") {
			log.Printf("[upstream raw chunk] %s", strings.TrimSpace(line[6:]))
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "data: [DONE]" || trimmed == "[DONE]" {
			break
		}
		if !strings.HasPrefix(line, "data: ") {
			continue
		}

		var chunk map[string]any
		if err := json.Unmarshal([]byte(line[6:]), &chunk); err != nil {
			continue
		}
		if errObj, ok := chunk["error"]; ok {
			errType, msg := upstreamErrorToAnthropic(errObj, "upstream stream returned error")
			emitAnthropicEvent("error", map[string]any{
				"type": "error",
				"error": map[string]any{
					"type":    errType,
					"message": msg,
				},
			})
			return
		}

		choices, ok := chunk["choices"].([]any)
		if !ok || len(choices) == 0 {
			if usage, ok := chunk["usage"].(map[string]any); ok {
				fullUsage = usage
			}
			continue
		}

		choice, _ := choices[0].(map[string]any)
		delta, _ := choice["delta"].(map[string]any)
		normalizeReasoningContent(delta)
		finishReason, _ := choice["finish_reason"].(string)

		if !messageStartSent {
			messageStartSent = true
			emitAnthropicEvent("message_start", map[string]any{
				"type": "message_start",
				"message": map[string]any{
					"id":            msgID,
					"type":          "message",
					"role":          "assistant",
					"content":       []any{},
					"model":         model,
					"stop_reason":   nil,
					"stop_sequence": nil,
					"usage":         map[string]any{"input_tokens": 0, "output_tokens": 0},
				},
			})
			emitAnthropicEvent("ping", map[string]any{"type": "ping"})
		}

		if rc, ok := delta["reasoning_content"]; ok {
			rcStr, _ := rc.(string)
			if rcStr != "" {
				closeTextBlock()
				if !thinkingBlockOpen {
					emitAnthropicEvent("content_block_start", map[string]any{
						"type":  "content_block_start",
						"index": blockIndex,
						"content_block": map[string]any{
							"type":     "thinking",
							"thinking": "",
						},
					})
					thinkingBlockOpen = true
					thinkingBlockIndex = blockIndex
					blockIndex++
				}
				emitAnthropicEvent("content_block_delta", map[string]any{
					"type":  "content_block_delta",
					"index": thinkingBlockIndex,
					"delta": map[string]any{
						"type":     "thinking_delta",
						"thinking": rcStr,
					},
				})
			}
		}

		if c, ok := delta["content"]; ok && c != nil {
			contentStr, _ := c.(string)
			if contentStr != "" {
				closeThinkingBlock()
				if !textBlockOpen {
					emitAnthropicEvent("content_block_start", map[string]any{
						"type":  "content_block_start",
						"index": blockIndex,
						"content_block": map[string]any{
							"type": "text",
							"text": "",
						},
					})
					textBlockOpen = true
					textBlockIndex = blockIndex
					blockIndex++
				}
				emitAnthropicEvent("content_block_delta", map[string]any{
					"type":  "content_block_delta",
					"index": textBlockIndex,
					"delta": map[string]any{
						"type": "text_delta",
						"text": contentStr,
					},
				})
			}
		}

		if rawToolCalls, ok := delta["tool_calls"].([]any); ok {
			for _, rawTC := range rawToolCalls {
				tc, ok := rawTC.(map[string]any)
				if !ok {
					continue
				}
				idxFloat, _ := tc["index"].(float64)
				upstreamIndex := int(idxFloat)

				closeThinkingBlock()
				closeTextBlock()

				if _, exists := toolCallAccumulator[upstreamIndex]; !exists {
					callID, _ := tc["id"].(string)
					if callID == "" {
						callID = "toolu_" + randomString(12)
					}
					fn, _ := tc["function"].(map[string]any)
					name, _ := fn["name"].(string)
					toolCallAccumulator[upstreamIndex] = map[string]string{
						"id":   callID,
						"name": name,
						"args": "",
					}
					toolCallOrder = append(toolCallOrder, upstreamIndex)
					emitAnthropicEvent("content_block_start", map[string]any{
						"type":  "content_block_start",
						"index": blockIndex,
						"content_block": map[string]any{
							"type":  "tool_use",
							"id":    callID,
							"name":  name,
							"input": map[string]any{},
						},
					})
					toolBlockIndex[upstreamIndex] = blockIndex
					blockIndex++
				}

				fn, _ := tc["function"].(map[string]any)
				if argDelta, ok := fn["arguments"].(string); ok && argDelta != "" {
					toolCallAccumulator[upstreamIndex]["args"] += argDelta
					emitAnthropicEvent("content_block_delta", map[string]any{
						"type":  "content_block_delta",
						"index": toolBlockIndex[upstreamIndex],
						"delta": map[string]any{
							"type":         "input_json_delta",
							"partial_json": argDelta,
						},
					})
				}
			}
		}

		if usage, ok := chunk["usage"].(map[string]any); ok {
			fullUsage = usage
		}

		// 非空 finish_reason 即视为本轮终止（同 responsesStreamHandler 的处理）：
		// 白名单会漏掉上游新增或第三方扩展的停止原因，导致流不收尾、客户端一直挂起。
		if finishReason != "" {
			closeThinkingBlock()
			closeTextBlock()

			for _, idx := range toolCallOrder {
				acc := toolCallAccumulator[idx]
				emitAnthropicEvent("content_block_stop", map[string]any{
					"type":  "content_block_stop",
					"index": toolBlockIndex[idx],
					"content_block": map[string]any{
						"type":  "tool_use",
						"id":    acc["id"],
						"name":  acc["name"],
						"input": map[string]any{},
					},
				})
			}
			// 已收尾的工具块不再重复 stop（上游异常多发 finish_reason 时会重复）
			toolCallOrder = nil

			// finish_reason -> Anthropic stop_reason。
			// refusal 必须原样保留：它是 Anthropic 的合法终态，代表模型按安全策略拒答
			// （HTTP 200 的正常响应）。若归入 default 变成 end_turn，客户端会把
			// 「拒答」误读成「回答完了但内容是空的」。
			switch finishReason {
			case "length":
				finalStopReason = "max_tokens"
			case "tool_calls", "function_call":
				finalStopReason = "tool_use"
			case "refusal":
				finalStopReason = "refusal"
			case "stop", "content_filter":
				finalStopReason = "end_turn"
			default:
				finalStopReason = "end_turn"
			}
			finishSeen = true
			// continue reading remaining chunks (usage chunk arrives after finish_reason)
		}
	}
	closeThinkingBlock()
	closeTextBlock()
	if !messageStartSent {
		emitAnthropicEvent("error", map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "api_error",
				"message": "upstream stream ended without message_start",
			},
		})
		return
	}

	inputTokens := 0
	if v, ok := fullUsage["prompt_tokens"]; ok {
		inputTokens = int(toFloat64(v))
	}
	outputTokens := 0
	if v, ok := fullUsage["completion_tokens"]; ok {
		outputTokens = int(toFloat64(v))
	}

	if !finishSeen {
		finalStopReason = "end_turn"
	}

	emitAnthropicEvent("message_delta", map[string]any{
		"type": "message_delta",
		"delta": map[string]any{
			"stop_reason":   finalStopReason,
			"stop_sequence": nil,
		},
		"usage": map[string]any{
			"input_tokens":  inputTokens,
			"output_tokens": outputTokens,
		},
	})
	emitAnthropicEvent("message_stop", map[string]any{"type": "message_stop"})
}

// ======================== Anthropic 流式转换 ========================

// pipeResponseWriter 适配 io.Writer 到 http.ResponseWriter 接口
type pipeResponseWriter struct {
	w      io.Writer
	header http.Header
}

func (p *pipeResponseWriter) Header() http.Header {
	if p.header == nil {
		p.header = make(http.Header)
	}
	return p.header
}

func (p *pipeResponseWriter) Write(data []byte) (int, error) {
	return p.w.Write(data)
}

func (p *pipeResponseWriter) WriteHeader(code int) {}

func (p *pipeResponseWriter) Flush() {
	// no-op for pipe; writes are synchronous
}

// anthropicStreamToChatHandler 将上游 Anthropic SSE 流实时转为 OpenAI Chat SSE 格式并写入客户端
// recordUsage 为 false 时只做 Anthropic→Chat 流转换、不记统计，供外层 handler
// （如 responsesStreamHandler）独自记账，避免 responses→anthropic 流式路径双计。
func anthropicStreamToChatHandler(w http.ResponseWriter, respBody io.ReadCloser, model string, recordUsage bool) {
	// 同 anthropicStreamHandler：作为 pipe 读端时必须关闭，否则写端 goroutine 泄漏
	defer respBody.Close()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReader(respBody)

	chunkID := "chatcmpl-" + randomString(16)
	created := time.Now().Unix()
	roleSent := false
	toolCallAccumulator := map[int]map[string]string{}
	// toolCallOrder 记录上游 content block 索引的出现顺序；
	// toolCallOutIndex 把「上游全局 block 索引」映射到「发给客户端的连续 tool_calls index」。
	// 必须分开：上游的 block index 是全局的（thinking/text 块也占号，例如
	// thinking=0、tool_use=1），而 OpenAI 的 tool_calls[].index 必须从 0 连续递增。
	var toolCallOrder []int
	toolCallOutIndex := map[int]int{}
	fullUsage := map[string]any{}

	defer func() {
		if recordUsage && len(fullUsage) > 0 {
			recordUsageFromMap(model, fullUsage)
		}
	}()

	emitChatChunk := func(delta map[string]any, finishReason any, usage map[string]any) {
		// 清理空 content，避免客户端收到 content:"" 的 chunk
		if c, ok := delta["content"].(string); ok && c == "" {
			delete(delta, "content")
		}
		if finishReason == nil || finishReason == "" {
			finishReason = nil
		}
		chunk := map[string]any{
			"id":      chunkID,
			"object":  "chat.completion.chunk",
			"created": created,
			"model":   model,
			"choices": []map[string]any{
				{
					"index":         0,
					"delta":         delta,
					"finish_reason": finishReason,
				},
			},
		}
		if usage != nil {
			chunk["usage"] = usage
		}
		jsonData, _ := json.Marshal(chunk)
		w.Write([]byte("data: " + string(jsonData) + "\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
	}

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				break
			}
			log.Printf("Error reading Anthropic stream: %v", err)
			break
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if trimmed == "data: [DONE]" || trimmed == "[DONE]" {
			break
		}

		// Parse Anthropic SSE data lines
		if !strings.HasPrefix(line, "data: ") {
			continue
		}

		var event map[string]any
		if json.Unmarshal([]byte(line[6:]), &event) != nil {
			continue
		}

		eventType, _ := event["type"].(string)

		switch eventType {
		case "message_start":
			if msg, ok := event["message"].(map[string]any); ok {
				if id, ok := msg["id"].(string); ok && id != "" {
					chunkID = "chatcmpl-" + id
				}
				if u, ok := msg["usage"].(map[string]any); ok {
					fullUsage = u
				}
			}
			if !roleSent {
				emitChatChunk(map[string]any{"role": "assistant", "content": ""}, nil, nil)
				roleSent = true
			}

		case "content_block_start":
			block, _ := event["content_block"].(map[string]any)
			if block != nil {
				blockType, _ := block["type"].(string)
				switch blockType {
				case "tool_use":
					// 用上游全局 block index 做累加键，避免 thinking/text 块占号导致错位；
					// 另建 outIndex 映射，保证发给客户端的 index 仍从 0 连续。
					upstreamIdx := 0
					if v, ok := event["index"].(float64); ok {
						upstreamIdx = int(v)
					}
					outIndex, exists := toolCallOutIndex[upstreamIdx]
					if !exists {
						outIndex = len(toolCallOrder)
						toolCallOutIndex[upstreamIdx] = outIndex
						toolCallOrder = append(toolCallOrder, upstreamIdx)
					}
					callID, _ := block["id"].(string)
					name, _ := block["name"].(string)
					toolCallAccumulator[upstreamIdx] = map[string]string{
						"id":   callID,
						"name": name,
						"args": "",
					}
					if !roleSent {
						emitChatChunk(map[string]any{"role": "assistant", "content": ""}, nil, nil)
						roleSent = true
					}
					delta := map[string]any{
						"tool_calls": []map[string]any{
							{
								"index": float64(outIndex),
								"id":    callID,
								"type":  "function",
								"function": map[string]any{
									"name":      name,
									"arguments": "",
								},
							},
						},
					}
					emitChatChunk(delta, nil, nil)
				}
			}

		case "content_block_delta":
			deltaObj, _ := event["delta"].(map[string]any)
			if deltaObj == nil {
				continue
			}
			deltaType, _ := deltaObj["type"].(string)
			switch deltaType {
			case "thinking_delta":
				thinking, _ := deltaObj["thinking"].(string)
				if thinking != "" {
					if !roleSent {
						emitChatChunk(map[string]any{"role": "assistant", "content": ""}, nil, nil)
						roleSent = true
					}
					emitChatChunk(map[string]any{"reasoning_content": thinking}, nil, nil)
				}
			case "text_delta":
				text, _ := deltaObj["text"].(string)
				if text != "" {
					if !roleSent {
						emitChatChunk(map[string]any{"role": "assistant", "content": ""}, nil, nil)
						roleSent = true
					}
					emitChatChunk(map[string]any{"content": text}, nil, nil)
				}
			case "input_json_delta":
				partialJSON, _ := deltaObj["partial_json"].(string)
				index, _ := event["index"].(float64)
				upstreamIdx := int(index)
				if tc, ok := toolCallAccumulator[upstreamIdx]; ok {
					tc["args"] += partialJSON
					if partialJSON != "" {
						delta := map[string]any{
							"tool_calls": []map[string]any{
								{
									"index":    float64(toolCallOutIndex[upstreamIdx]),
									"function": map[string]any{"arguments": partialJSON},
								},
							},
						}
						emitChatChunk(delta, nil, nil)
					}
				}
			}

		case "message_delta":
			deltaObj, _ := event["delta"].(map[string]any)
			if deltaObj != nil {
				stopReason, _ := deltaObj["stop_reason"].(string)
				finishReason := anthropicStopReasonToFinishReason(stopReason)
				usage, _ := event["usage"].(map[string]any)
				if usage != nil {
					// message_delta 的 usage 是整轮最终值：input/cache 各段与 output 一并并入，
					// 只取 output_tokens 会把缓存口径下的输入统计丢掉。
					for _, k := range []string{"input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens"} {
						if v, ok := usage[k]; ok {
							fullUsage[k] = v
						}
					}
				}
				chatUsage := anthropicUsageToOpenAI(fullUsage)
				if chatUsage == nil {
					chatUsage = map[string]any{}
				}
				if !roleSent {
					emitChatChunk(map[string]any{"role": "assistant", "content": ""}, nil, nil)
					roleSent = true
				}
				// 拒答时上游 content 为空，只给 finish_reason 会让用户看到「一片空白」。
				// Anthropic 在 message_delta 里带 stop_details（category/explanation），
				// 把它合成一段可读文本，客户端才能展示拒绝原因。
				if stopReason == "refusal" {
					if text := refusalNoticeText(event); text != "" {
						emitChatChunk(map[string]any{"content": text}, nil, nil)
					}
				}
				emitChatChunk(map[string]any{}, finishReason, chatUsage)
			}

		case "message_stop":
			// nothing extra
		case "ping":
			// ignore
		}
	}

	w.Write([]byte("data: [DONE]\n\n"))
	if flusher != nil {
		flusher.Flush()
	}
}

// ======================== Responses API ========================

// contentHasImage 检查单个消息的 content 是否包含图片 part。
// 兼容 OpenAI（image_url）、Responses（input_image）、Claude（image）三种类型。
func contentHasImage(content any) bool {
	arr, ok := content.([]any)
	if !ok {
		return false
	}
	for _, item := range arr {
		if block, ok := item.(map[string]any); ok {
			switch block["type"] {
			case "image_url", "input_image", "image":
				return true
			}
		}
	}
	return false
}

func responsesInputToMessages(input any, instructions string) []Message {
	var messages []Message
	if instructions != "" {
		messages = append(messages, Message{Role: "system", Content: instructions})
	}
	switch v := input.(type) {
	case string:
		messages = append(messages, Message{Role: "user", Content: v})
	case []any:
		var pendingAssistant *Message
		// pendingOutputs 缓存当前 assistant turn 的工具输出（方案A：不立即 flush，
		// 等同一 turn 的所有 function_call 聚合完成后统一输出，避免拆分出无
		// reasoning_content 的 assistant 消息导致 DeepSeek thinking 模式拒绝）。
		var pendingOutputs []struct {
			CallID string
			Output any
		}
		// pendingImages 暂存从 tool 输出提取的图片 part（mimo 等上游不接受
		// tool 消息携带 image_url）。等下一个 user 消息时附加进去。
		var pendingImages []map[string]any
		ensurePendingAssistant := func() *Message {
			if pendingAssistant == nil {
				pendingAssistant = &Message{Role: "assistant", Content: ""}
			}
			return pendingAssistant
		}
		flushPendingAssistant := func() {
			if pendingAssistant == nil {
				return
			}
			if pendingAssistant.Content == nil {
				pendingAssistant.Content = ""
			}
			messages = append(messages, *pendingAssistant)
			pendingAssistant = nil
			// assistant turn 聚合完成后，按序输出缓存的工具结果；
			// 若 tool 输出含图片 part，提取到 pendingImages（tool 消息不能带图）。
			for _, po := range pendingOutputs {
				toolMsg := Message{Role: "tool", ToolCallID: po.CallID, Content: po.Output}
				if parts, ok := po.Output.([]any); ok {
					var kept []any
					for _, p := range parts {
						if block, ok := p.(map[string]any); ok {
							if block["type"] == "image_url" {
								pendingImages = append(pendingImages, block)
								continue
							}
						}
						kept = append(kept, p)
					}
					if len(kept) > 0 {
						toolMsg.Content = kept
					} else {
						toolMsg.Content = "[tool output image]"
					}
				}
				messages = append(messages, toolMsg)
			}
			pendingOutputs = nil
		}
		appendPendingReasoning := func(text string) {
			if text == "" {
				return
			}
			msg := ensurePendingAssistant()
			if msg.ReasoningContent == nil || *msg.ReasoningContent == "" {
				rc := text
				msg.ReasoningContent = &rc
				return
			}
			rc := *msg.ReasoningContent + "\n" + text
			msg.ReasoningContent = &rc
		}
		appendPendingText := func(text string) {
			if text == "" {
				return
			}
			msg := ensurePendingAssistant()
			if existing, ok := msg.Content.(string); ok && existing != "" {
				msg.Content = existing + "\n" + text
			} else {
				msg.Content = text
			}
		}
		for _, item := range v {
			switch elem := item.(type) {
			case string:
				flushPendingAssistant()
				// 若之前有 tool 输出的图片，附加到本 user 消息（图片作为普通 user 内容或跟随上下文）
				if len(pendingImages) > 0 {
					parts := []any{map[string]any{"type": "text", "text": elem}}
					for _, img := range pendingImages {
						parts = append(parts, img)
					}
					messages = append(messages, Message{Role: "user", Content: parts})
					pendingImages = nil
				} else {
					messages = append(messages, Message{Role: "user", Content: elem})
				}
			case map[string]any:
				itemType, _ := elem["type"].(string)
				switch itemType {
				case "additional_tools":
					// 工具目录由 recoverResponsesInputTools 恢复并放进 chat 的 tools，
					// 不能再当文本消息发给上游（实测会变成 7 万字符的 JSON 文本，模型照着
					// 文本里的工具说明自己输出 DSML 调用格式）。
					continue
				case "function_call", "tool_call", "custom_tool_call":
					if pendingAssistant != nil {
						if existing, ok := pendingAssistant.Content.(string); ok && strings.TrimSpace(existing) != "" && len(pendingAssistant.ToolCalls) == 0 {
							flushPendingAssistant()
						}
					}
					if tc, ok := responsesToolCallFromItem(elem); ok {
						msg := ensurePendingAssistant()
						msg.ToolCalls = append(msg.ToolCalls, tc)
					}
				case "function_call_output", "tool_result", "custom_tool_call_output":
					// 不立即 flush：同一 assistant turn 内可能有多个 function_call
					// （codex 串行调工具时是 CO-CO 交替排布），立即 flush 会把它们
					// 拆成多条 assistant 消息，导致后续消息丢失 reasoning_content
					// （DeepSeek thinking 模式会拒绝）。先缓存输出，等当前 turn
					// 聚合完成后再统一输出。
					callID, output := responsesToolOutputFromItem(elem)
					if callID != "" {
						pendingOutputs = append(pendingOutputs, struct {
							CallID string
							Output any
						}{callID, output})
					}
					continue
				case "reasoning":
					// 前一个 assistant turn 若还有未输出的 tool_calls（同一 turn
					// 聚合中被新的 reasoning 打断），先 flush 它，避免新 reasoning
					// 错误合并进旧 turn。连续 reasoning（无 tool_calls）时不 flush。
					if pendingAssistant != nil && len(pendingAssistant.ToolCalls) > 0 {
						flushPendingAssistant()
					}
					text := extractTextFromContentParts(elem["summary"])
					if text == "" {
						text = extractTextFromContentParts(elem["content"])
					}
					if text == "" {
						text, _ = elem["text"].(string)
					}
					appendPendingReasoning(text)
					continue
				case "message", "":
					role := "user"
					if r, ok := elem["role"].(string); ok && r != "" {
						role = r
					}
					if role == "developer" {
						role = "system"
					}
					if role == "assistant" {
						text := extractTextFromContentParts(elem["content"])
						if pendingAssistant != nil && len(pendingAssistant.ToolCalls) > 0 && text != "" {
							flushPendingAssistant()
						}
						appendPendingText(text)
					} else {
						flushPendingAssistant()
						content := responsesContentToChatContent(elem["content"])
						// system 用 responsesContentToChatContent 的结果而非
						// extractTextFromContentParts 压平 —— 后者会丢掉
						// cache_control 断点（块级属性，压平即失效）。
						// 纯文本场景该函数同样返回字符串，行为不变。
						// tool 输出的图片附加到 user 消息（mimo 等上游不接受 tool 消息带图）
						if role == "user" && len(pendingImages) > 0 {
							parts := []any{content}
							for _, img := range pendingImages {
								parts = append(parts, img)
							}
							content = parts
							pendingImages = nil
						}
						messages = append(messages, Message{Role: role, Content: content})
					}
				default:
					flushPendingAssistant()
					role := "user"
					if r, ok := elem["role"].(string); ok && r != "" {
						role = r
					}
					content := responsesContentToChatContent(elem["content"])
					if content == "" {
						b, _ := json.Marshal(elem)
						content = string(b)
					}
					messages = append(messages, Message{Role: role, Content: content})
				}
			default:
				flushPendingAssistant()
				b, _ := json.Marshal(elem)
				messages = append(messages, Message{Role: "user", Content: string(b)})
			}
		}
		flushPendingAssistant()
	default:
		b, _ := json.Marshal(v)
		messages = append(messages, Message{Role: "user", Content: string(b)})
	}
	return messages
}

func responsesToolCallFromItem(elem map[string]any) (ToolCall, bool) {
	callID, _ := elem["call_id"].(string)
	if callID == "" {
		callID, _ = elem["id"].(string)
	}
	name, _ := elem["name"].(string)
	args, _ := elem["arguments"].(string)
	if args == "" {
		if rawArgs, ok := elem["arguments"]; ok && rawArgs != nil {
			b, _ := json.Marshal(rawArgs)
			args = string(b)
		}
	}
	// custom_tool_call：input 是裸字符串，chat 上游里该工具被编码成单参数 function，
	// 历史里的调用也要包成同样的 {"input": "..."}，否则模型看到的调用与定义不一致。
	if t, _ := elem["type"].(string); t == "custom_tool_call" {
		var input string
		switch v := elem["input"].(type) {
		case string:
			input = v
		case nil:
		default:
			b, _ := json.Marshal(v)
			input = string(b)
		}
		b, _ := json.Marshal(map[string]string{customToolInputArg: input})
		args = string(b)
	}
	if ns, _ := elem["namespace"].(string); ns != "" && name != "" {
		name = flattenNamespaceToolName(ns, name)
	}
	if name == "" {
		if tu, ok := elem["tool_use"].(map[string]any); ok {
			name, _ = tu["name"].(string)
			if callID == "" {
				callID, _ = tu["id"].(string)
			}
			if a, ok := tu["arguments"].(string); ok {
				args = a
			} else if inp, ok := tu["input"]; ok {
				b, _ := json.Marshal(inp)
				args = string(b)
			}
		}
	}
	if callID == "" || name == "" {
		return ToolCall{}, false
	}
	if args == "" {
		args = "{}"
	}
	return ToolCall{
		ID:   callID,
		Type: "function",
		Function: FunctionCall{
			Name:      name,
			Arguments: args,
		},
	}, true
}

func responsesToolOutputFromItem(elem map[string]any) (string, any) {
	callID, _ := elem["call_id"].(string)
	if callID == "" {
		callID, _ = elem["tool_use_id"].(string)
	}
	if callID == "" {
		return "", ""
	}
	var output any
	switch o := elem["output"].(type) {
	case string:
		output = o
	case []any:
		if converted := responsesContentToChatContent(o); converted != "" {
			output = converted
		} else {
			b, _ := json.Marshal(o)
			output = string(b)
		}
	default:
		if o != nil {
			b, _ := json.Marshal(o)
			output = string(b)
		}
	}
	switch v := output.(type) {
	case nil:
		output = "[tool output missing]"
	case string:
		if v == "" {
			output = "[tool output missing]"
		}
	case []any:
		if len(v) == 0 {
			output = "[tool output missing]"
		}
	}
	return callID, output
}

// convertChatToolsToResponses 将 OpenAI Chat tools 转为 Responses tools 格式
func convertChatToolsToResponses(tools []any) []map[string]any {
	out := make([]map[string]any, 0, len(tools))
	for _, raw := range tools {
		tool, ok := raw.(map[string]any)
		if !ok || tool == nil {
			continue
		}
		t, _ := tool["type"].(string)
		if t == "" {
			t = "function"
		}
		// Chat: {type:function, function:{name,description,parameters}}
		// Responses: {type:function, name, description, parameters}
		if fn, ok := tool["function"].(map[string]any); ok && fn != nil {
			item := map[string]any{"type": "function"}
			if name, ok := fn["name"].(string); ok {
				item["name"] = name
			}
			if desc, ok := fn["description"].(string); ok {
				item["description"] = desc
			}
			if params, ok := fn["parameters"]; ok {
				item["parameters"] = params
			} else {
				item["parameters"] = map[string]any{"type": "object", "properties": map[string]any{}}
			}
			out = append(out, item)
			continue
		}
		// 已是 Responses 形态则尽量保留
		item := map[string]any{"type": t}
		for _, k := range []string{"name", "description", "parameters", "function"} {
			if v, ok := tool[k]; ok {
				item[k] = v
			}
		}
		out = append(out, item)
	}
	return out
}

// convertChatToolChoiceToResponses 将 OpenAI Chat tool_choice 转为 Responses tool_choice
func convertChatToolChoiceToResponses(choice any) any {
	if choice == nil {
		return nil
	}
	switch v := choice.(type) {
	case string:
		return v
	case map[string]any:
		// Chat: {"type":"function","function":{"name":"xxx"}}
		// Responses: {"type":"function","name":"xxx"}
		if t, _ := v["type"].(string); t == "function" {
			if fn, ok := v["function"].(map[string]any); ok {
				if name, ok := fn["name"].(string); ok && name != "" {
					return map[string]any{"type": "function", "name": name}
				}
			}
			if name, ok := v["name"].(string); ok && name != "" {
				return map[string]any{"type": "function", "name": name}
			}
		}
		return v
	default:
		return choice
	}
}

// ======================== Codex Responses Lite 工具目录 ========================

var (
	reToolsRemovedNotice      = regexp.MustCompile(`(?s)The following tools are no longer available\..*?:\s*\n(.*)`)
	reNamespacesRemovedNotice = regexp.MustCompile(`(?s)The following namespaces are no longer available\..*?:\s*\n(.*)`)
)

// parseRemovalList 取出删除通知里 "- name" 逐行列出的名字。
func parseRemovalList(block string) []string {
	var names []string
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-") {
			// 列表在遇到第一个非列表行时结束，避免把后面的无关文字当工具名
			if len(names) > 0 {
				break
			}
			continue
		}
		if n := strings.TrimSpace(strings.TrimPrefix(line, "-")); n != "" {
			names = append(names, n)
		}
	}
	return names
}

// developerItemText 取 input 里 developer/system 消息的纯文本，用来识别工具删除通知。
func developerItemText(elem map[string]any) string {
	if t, _ := elem["type"].(string); t != "message" && t != "" {
		return ""
	}
	if r, _ := elem["role"].(string); r != "developer" && r != "system" {
		return ""
	}
	return extractTextFromContentParts(elem["content"])
}

// recoverResponsesInputTools 实现 Codex Responses Lite 的工具目录恢复：
// Lite 请求没有顶层 tools，工具作为 type=additional_tools 的 input 项出现，
// 自 2026-10-19 起默认增量发送，后续请求可能只带新增/变更的定义，也可能完全不带。
// 按 input 顺序重放：同键覆盖（顶层以 type+name、命名空间内以 namespace+type+name 为键），
// 遇到 developer 的删除通知则移除对应键或整个命名空间。
// 返回 (目录, 是否发现 additional_tools)。目录里的顶层工具和命名空间保持首次出现的顺序。
func recoverResponsesInputTools(input any) ([]ResponsesTool, bool) {
	items, ok := input.([]any)
	if !ok {
		return nil, false
	}
	type entry struct {
		key       string
		namespace string
		tool      ResponsesTool
	}
	var order []string
	catalog := map[string]entry{}
	nsMeta := map[string]ResponsesTool{} // 命名空间自身的 description
	found := false
	put := func(namespace string, t ResponsesTool) {
		key := namespace + "\x00" + t.Type + "\x00" + t.Name
		if _, exists := catalog[key]; !exists {
			order = append(order, key)
		}
		catalog[key] = entry{key: key, namespace: namespace, tool: t}
	}
	remove := func(match func(e entry) bool) {
		for k, e := range catalog {
			if match(e) {
				delete(catalog, k)
			}
		}
	}
	for _, raw := range items {
		elem, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if t, _ := elem["type"].(string); t == "additional_tools" {
			found = true
			b, err := json.Marshal(elem["tools"])
			if err != nil {
				continue
			}
			var defs []ResponsesTool
			if json.Unmarshal(b, &defs) != nil {
				continue
			}
			for _, d := range defs {
				if d.Type == "namespace" {
					ns := strings.TrimSpace(d.Name)
					nsMeta[ns] = ResponsesTool{Type: "namespace", Name: ns, Description: d.Description}
					for _, child := range d.Tools {
						put(ns, child)
					}
					continue
				}
				put("", d)
			}
			continue
		}
		text := developerItemText(elem)
		if text == "" {
			continue
		}
		if m := reNamespacesRemovedNotice.FindStringSubmatch(text); m != nil {
			for _, ns := range parseRemovalList(m[1]) {
				remove(func(e entry) bool { return e.namespace == ns })
			}
		}
		if m := reToolsRemovedNotice.FindStringSubmatch(text); m != nil {
			for _, name := range parseRemovalList(m[1]) {
				remove(func(e entry) bool { return e.tool.Name == name })
			}
		}
	}
	if !found {
		return nil, false
	}
	// 重新装配：顶层工具原样，命名空间工具按命名空间聚合
	var out []ResponsesTool
	nsIndex := map[string]int{}
	for _, key := range order {
		e, ok := catalog[key]
		if !ok {
			continue
		}
		if e.namespace == "" {
			out = append(out, e.tool)
			continue
		}
		idx, exists := nsIndex[e.namespace]
		if !exists {
			meta := nsMeta[e.namespace]
			out = append(out, ResponsesTool{Type: "namespace", Name: e.namespace, Description: meta.Description})
			idx = len(out) - 1
			nsIndex[e.namespace] = idx
		}
		out[idx].Tools = append(out[idx].Tools, e.tool)
	}
	return out, true
}

func convertResponsesToolsWithMappings(tools []ResponsesTool) ([]Tool, map[string]ResponseToolNameMapping) {
	converted := make([]Tool, 0, len(tools))
	mappings := map[string]ResponseToolNameMapping{}
	seen := map[string]bool{}
	add := func(tool ResponsesTool, namespace string) {
		var fn ToolFunction
		var ok bool
		custom := false
		switch tool.Type {
		case "function", "":
			fn, ok = responsesToolFunction(tool, namespace)
		case "custom":
			fn, ok = responsesCustomToolFunction(tool, namespace)
			custom = true
		}
		// 同名工具后者覆盖前者没有意义（chat 上游会拒绝重名），保留先出现的
		if !ok || seen[fn.Name] {
			return
		}
		seen[fn.Name] = true
		converted = append(converted, Tool{Type: "function", Function: fn})
		bare := responseToolName(tool)
		if namespace != "" || custom || fn.Name != bare {
			mappings[fn.Name] = ResponseToolNameMapping{Namespace: namespace, Name: bare, Custom: custom}
		}
	}
	for _, tool := range tools {
		switch tool.Type {
		case "namespace":
			namespace := strings.TrimSpace(tool.Name)
			for _, nested := range tool.Tools {
				add(nested, namespace)
			}
		default:
			// tool_search、web_search 等 chat 上游无法表达的托管工具在 add 里被忽略
			add(tool, "")
		}
	}
	return converted, mappings
}

// responsesCustomToolFunction 把 Responses 的 custom（自由文本）工具编码成 chat function：
// 单个必填字符串参数 input。grammar（如 Codex exec 的 lark 语法）无法结构化传递，
// 以文字形式追加到描述里，提示模型输出必须符合该语法。
func responsesCustomToolFunction(tool ResponsesTool, namespace string) (ToolFunction, bool) {
	name := strings.TrimSpace(tool.Name)
	if name == "" {
		return ToolFunction{}, false
	}
	parts := []string{}
	if d := strings.TrimSpace(tool.Description); d != "" {
		parts = append(parts, d)
	}
	parts = append(parts, `This tool takes freeform text. Put the complete raw text in the "`+customToolInputArg+`" argument.`)
	if tool.Format != nil {
		if t, _ := tool.Format["type"].(string); t == "grammar" {
			syntax, _ := tool.Format["syntax"].(string)
			def, _ := tool.Format["definition"].(string)
			if strings.TrimSpace(def) != "" {
				switch syntax {
				case "lark":
					parts = append(parts, "The input must match this Lark grammar:\n"+def)
				case "regex":
					parts = append(parts, "The input must match this regular expression:\n"+def)
				default:
					parts = append(parts, "The input must match this "+syntax+" grammar:\n"+def)
				}
			}
		}
	}
	return ToolFunction{
		Name:        flattenNamespaceToolName(namespace, name),
		Description: strings.Join(parts, "\n\n"),
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				customToolInputArg: map[string]any{"type": "string", "description": "Raw input for the tool."},
			},
			"required":             []any{customToolInputArg},
			"additionalProperties": false,
		},
		CacheControl: tool.CacheControl,
	}, true
}

func responsesToolFunction(tool ResponsesTool, namespace string) (ToolFunction, bool) {
	fn := ToolFunction{
		Name:         tool.Name,
		Description:  tool.Description,
		Parameters:   tool.Parameters,
		CacheControl: tool.CacheControl,
	}
	if tool.Function != nil {
		fn = *tool.Function
		// tool 层的断点优先级低于 function 层，仅在 function 未声明时补上
		if fn.CacheControl == nil {
			fn.CacheControl = tool.CacheControl
		}
	}
	fn.Name = strings.TrimSpace(fn.Name)
	if fn.Name == "" {
		return ToolFunction{}, false
	}
	if namespace != "" {
		fn.Name = flattenNamespaceToolName(namespace, fn.Name)
	}
	if fn.Parameters == nil {
		fn.Parameters = map[string]any{"type": "object", "properties": map[string]any{}}
	}
	return fn, true
}

func responseToolName(tool ResponsesTool) string {
	if tool.Function != nil {
		return strings.TrimSpace(tool.Function.Name)
	}
	return strings.TrimSpace(tool.Name)
}

func flattenNamespaceToolName(namespace, toolName string) string {
	ns := strings.TrimSuffix(strings.TrimSpace(namespace), "__")
	name := strings.TrimSpace(toolName)
	// 默认命名空间不加前缀：Codex 的 functions.exec 对上游就是 exec
	if ns == "" || ns == defaultResponsesToolNamespace {
		return name
	}
	return ns + "__" + name
}

func convertResponsesToolChoice(choice any) any {
	if choice == nil {
		return nil
	}
	choiceMap, ok := choice.(map[string]any)
	if !ok {
		return choice
	}
	if choiceMap["type"] == "function" {
		if name, ok := choiceMap["name"].(string); ok && name != "" {
			return map[string]any{
				"type":     "function",
				"function": map[string]any{"name": name},
			}
		}
	}
	if choiceMap["type"] == "namespace" {
		namespace, _ := choiceMap["name"].(string)
		toolName, _ := choiceMap["tool"].(string)
		if toolName == "" {
			toolName, _ = choiceMap["tool_name"].(string)
		}
		if namespace != "" && toolName != "" {
			return map[string]any{
				"type":     "function",
				"function": map[string]any{"name": flattenNamespaceToolName(namespace, toolName)},
			}
		}
	}
	return choice
}

func responseFunctionCallItem(itemID, status, arguments, callID, name string, mappings map[string]ResponseToolNameMapping) map[string]any {
	mapping, mapped := responseToolNameMapping(name, mappings)
	if mapped && mapping.Custom {
		// custom 工具在 chat 上游里是单参数 function，这里把 {"input":"..."} 拆回裸字符串，
		// 还原成 Codex 期望的 custom_tool_call。
		item := map[string]any{
			"id":      itemID,
			"type":    "custom_tool_call",
			"status":  status,
			"call_id": callID,
			"name":    mapping.Name,
			"input":   customToolInputFromArguments(arguments),
		}
		if mapping.Namespace != "" {
			item["namespace"] = mapping.Namespace
		}
		return item
	}
	item := map[string]any{
		"id":        itemID,
		"type":      "function_call",
		"status":    status,
		"arguments": arguments,
		"call_id":   callID,
		"name":      name,
	}
	if mapped {
		item["name"] = mapping.Name
		item["namespace"] = mapping.Namespace
	}
	return item
}

// customToolInputFromArguments 从 chat 工具调用的 JSON 参数里取出 custom 工具的裸输入。
// 模型偶尔不按 schema 输出（缺 input、给了裸文本），此时尽量保留原文而不是丢掉调用。
func customToolInputFromArguments(arguments string) string {
	raw := strings.TrimSpace(arguments)
	if raw == "" {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return arguments
	}
	if v, ok := obj[customToolInputArg]; ok {
		if s, ok := v.(string); ok {
			return s
		}
		b, _ := json.Marshal(v)
		return string(b)
	}
	return arguments
}

func responseToolNameMapping(name string, mappings map[string]ResponseToolNameMapping) (ResponseToolNameMapping, bool) {
	if len(mappings) == 0 {
		return ResponseToolNameMapping{}, false
	}
	if mapping, ok := mappings[name]; ok {
		return mapping, true
	}
	normalized := normalizeResponseToolCallKey(name)
	if mapping, ok := mappings[normalized]; ok {
		return mapping, true
	}
	return ResponseToolNameMapping{}, false
}

func normalizeResponseToolCallKey(name string) string {
	normalized := strings.NewReplacer(":", "__", ".", "__", "/", "__", "-", "_").Replace(strings.TrimSpace(name))
	for strings.Contains(normalized, "___") {
		normalized = strings.ReplaceAll(normalized, "___", "__")
	}
	return normalized
}

func responsesContentToChatContent(content any) any {
	if content == nil {
		return ""
	}
	if s, ok := content.(string); ok {
		return s
	}
	parts, ok := content.([]any)
	if !ok {
		text := extractTextFromContentParts(content)
		if text != "" {
			return text
		}
		return ""
	}

	var converted []any
	var textParts []string
	hasImage := false
	// hasBreakpoint：任一块带 cache_control 时不能压平成纯字符串 ——
	// 断点是块级属性，压平后 Anthropic 上游永远不命中 prompt cache。
	hasBreakpoint := false
	for _, p := range parts {
		part, ok := p.(map[string]any)
		if !ok {
			continue
		}
		partType, _ := part["type"].(string)
		switch partType {
		case "input_text", "output_text", "summary_text", "text":
			if text, ok := part["text"].(string); ok && text != "" {
				textParts = append(textParts, text)
				block := map[string]any{"type": "text", "text": text}
				if cc, hasCC := part["cache_control"]; hasCC && cc != nil {
					block["cache_control"] = cc
					hasBreakpoint = true
				}
				converted = append(converted, block)
			}
		case "input_image", "image_url":
			imageURL := responsesImageURLFromPart(part)
			if imageURL != nil {
				hasImage = true
				converted = append(converted, map[string]any{"type": "image_url", "image_url": imageURL})
			}
		}
	}
	if len(converted) == 0 {
		return ""
	}
	if hasImage || hasBreakpoint {
		return converted
	}
	return strings.Join(textParts, "\n")
}

func responsesImageURLFromPart(part map[string]any) map[string]any {
	url := ""
	detail := ""
	if v, ok := part["image_url"].(string); ok {
		url = v
	}
	if imageURL, ok := part["image_url"].(map[string]any); ok {
		if u, ok := imageURL["url"].(string); ok {
			url = u
		}
		if d, ok := imageURL["detail"].(string); ok {
			detail = d
		}
	}
	if url == "" {
		if v, ok := part["url"].(string); ok {
			url = v
		}
	}
	if detail == "" {
		detail, _ = part["detail"].(string)
	}
	if url == "" {
		return nil
	}
	imageURL := map[string]any{"url": url}
	if detail != "" {
		imageURL["detail"] = detail
	}
	return imageURL
}

func extractTextFromContentParts(content any) string {
	parts, ok := content.([]any)
	if !ok {
		if s, ok := content.(string); ok {
			return s
		}
		return ""
	}
	var texts []string
	for _, p := range parts {
		if part, ok := p.(map[string]any); ok {
			if part["type"] == "input_text" || part["type"] == "output_text" || part["type"] == "summary_text" || part["type"] == "text" {
				if t, ok := part["text"].(string); ok {
					texts = append(texts, t)
				}
			}
		}
	}
	return strings.Join(texts, "\n")
}

func responsesHandler(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	r = r.WithContext(withClientIP(r.Context(), ip))
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	defer r.Body.Close()
	body, err := readRequestBody(r, maxJSONRequestBodyBytes)
	if err != nil {
		if tooLarge, ok := err.(*requestBodyTooLargeError); ok {
			writeRequestBodyTooLarge(w, tooLarge)
			return
		}
		http.Error(w, "Failed to read request body", http.StatusBadRequest)
		return
	}

	cnt := requestCount.Add(1)
	if debugMode {
		logWithClientKeyf(r.Context(), "[request #%d] POST /v1/responses ip=%s\n%s", cnt, ip, string(body))
	}

	var respReq ResponsesAPIRequest
	if err := json.Unmarshal(body, &respReq); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	clientModel := respReq.Model
	resolvedModel, modelAliasInfo, upstreamName, upstream := resolveModel(respReq.Model)
	if !isKnownAlias(respReq.Model) {
		http.Error(w, `{"error":{"message":"model not found; only configured aliases are accepted","type":"invalid_request_error"}}`, http.StatusBadRequest)
		return
	}
	respReq.Model = resolvedModel
	if respReq.Model == "" {
		http.Error(w, `{"error":"model is required"}`, http.StatusBadRequest)
		return
	}

	r, finish := trackActiveRequest(r, cnt, clientModel, resolvedModel, upstreamName, respReq.Stream)
	defer finish()

	// 按需把 Responses 请求转换为 Chat 中间格式（仅当上游不是 Responses 时使用）。
	var chatOnce sync.Once
	var chatReq OpenAIRequest
	var toolNameMappings map[string]ResponseToolNameMapping
	var chatBodyRaw []byte
	var chatErr error
	ensureChat := func() error {
		chatOnce.Do(func() {
			messages := respReq.Messages
			if len(messages) == 0 {
				messages = responsesInputToMessages(respReq.Input, respReq.Instructions)
			} else if respReq.Instructions != "" {
				messages = append([]Message{{Role: "system", Content: respReq.Instructions}}, messages...)
			}
			chatReq = OpenAIRequest{
				Model:    respReq.Model,
				Messages: messages,
				Stream:   respReq.Stream,
			}
			toolNameMappings = map[string]ResponseToolNameMapping{}
			if respReq.Temperature != 0 {
				chatReq.Temperature = &respReq.Temperature
			}
			if respReq.MaxTokens != 0 {
				chatReq.MaxTokens = respReq.MaxTokens
			}
			if respReq.TopP != 0 {
				chatReq.TopP = &respReq.TopP
			}
			// Codex Responses Lite（gpt-5.6-* / gpt-6.2-* 等）没有顶层 tools，工具目录在
			// input 的 additional_tools 里（增量发送，需按历史顺序重放恢复）。
			// 顶层 tools 与 additional_tools 并存时两者合并，顶层在前。
			allTools := respReq.Tools
			if recovered, found := recoverResponsesInputTools(respReq.Input); found {
				allTools = append(append([]ResponsesTool{}, respReq.Tools...), recovered...)
			}
			if len(allTools) > 0 {
				chatReq.Tools, toolNameMappings = convertResponsesToolsWithMappings(allTools)
			}
			if respReq.ToolChoice != nil {
				chatReq.ToolChoice = convertResponsesToolChoice(respReq.ToolChoice)
			}
			if respReq.ParallelToolCalls != nil {
				chatReq.ExtraBody = map[string]any{"parallel_tool_calls": *respReq.ParallelToolCalls}
			}
			if respReq.PromptCacheKey != "" {
				if chatReq.ExtraBody == nil {
					chatReq.ExtraBody = map[string]any{}
				}
				chatReq.ExtraBody["prompt_cache_key"] = respReq.PromptCacheKey
			}
			// reasoning.effort describes the current request and is independent from
			if respReq.Reasoning.Effort != "" {
				if respReq.Reasoning.Effort != "none" {
					chatReq.ReasoningEffort = respReq.Reasoning.Effort
				}
			}
			chatReq.Messages = fixToolCallGaps(chatReq.Messages)
			chatReq.Messages, chatErr = normalizeMessagesToolCallArguments(chatReq.Messages)
			if chatErr != nil {
				return
			}
			ensureReasoningEffort(&chatReq, modelAliasInfo)
			chatReq.Messages = ensureReasoningContent(chatReq.Messages)
			chatBodyRaw = buildUpstreamBody(&chatReq)
		})
		return chatErr
	}
	buildBodyFor := func(target string, alias ModelAlias, up *UpstreamConfig) ([]byte, error) {
		if up != nil && up.APIType == UpstreamResponses {
			return prepareResponsesPassthroughBody(body, target, alias)
		}
		if err := ensureChat(); err != nil {
			return nil, err
		}
		return prepareOpenAIUpstreamBody(chatBodyRaw, target, up)
	}
	if upstream == nil || upstream.APIType != UpstreamResponses {
		if err := ensureChat(); err != nil {
			log.Printf("[request invalid] path=/v1/responses ip=%s model=%q err=%v", ip, respReq.Model, err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	rawBody, err := buildBodyFor(resolvedModel, modelAliasInfo, upstream)
	if err != nil {
		log.Printf("[request invalid] path=/v1/responses ip=%s model=%q err=%v", ip, respReq.Model, err)
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// 重试前按最新配置重新解析别名：切模型 / 上游后下一次重试立即生效，删除别名则直接报错。
	refresh := func() (retryTarget, error) {
		target, alias, upName, up, ok := resolveAliasForRetry(clientModel)
		if !ok {
			return retryTarget{}, errRetryAliasGone
		}
		if up == nil || up.BaseURL == "" {
			return retryTarget{}, errRetryUpstreamGone
		}
		b, err := buildBodyFor(target, alias, up)
		if err != nil {
			return retryTarget{}, err
		}
		respReq.Model, modelAliasInfo, upstreamName, upstream = target, alias, upName, up
		return retryTarget{UpstreamName: upName, Upstream: up, ModelID: target, ProxyAddr: alias.Socks5Proxy, Body: b}, nil
	}

	if respReq.Stream {
		upResp, status, upHeader, err := callPreparedUpstreamStreamR(r.Context(), rawBody, upstreamName, respReq.Model, "responses", upstream, modelAliasInfo.Socks5Proxy, r.Header, nil, refresh)
		if err != nil || status < 200 || status >= 300 {
			w.Header().Set("Content-Type", "application/json")
			status = applyUpstreamErrorHeaders(w, upHeader, status)
			w.WriteHeader(status)
			if upResp != nil {
				errBody, _ := io.ReadAll(upResp)
				if len(errBody) > 0 {
					w.Write(errBody)
					return
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "upstream error"}})
			return
		}
		defer upResp.Close()

		// 按最终生效的上游类型（重试期间可能已切换）选择响应流转换方式
		if upstream != nil && upstream.APIType == UpstreamResponses {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Connection", "keep-alive")
			w.WriteHeader(http.StatusOK)
			if err := proxyResponsesPassthroughStream(w, upResp, respReq.Model); err != nil && debugMode {
				log.Printf("[responses raw stream proxy error] %v", err)
			}
			return
		}
		if err := ensureChat(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := &http.Response{
			StatusCode: status,
			Body:       upResp,
			Header:     make(http.Header),
		}
		if upstream != nil && upstream.APIType == UpstreamAnthropic {
			// Anthropic 上游：先转为 Chat SSE 流，再转为 Responses SSE 流
			pr, pw := io.Pipe()
			go func() {
				defer pw.Close()
				chatW := &pipeResponseWriter{w: pw}
				// 外层 responsesStreamHandler 记账，这里不记，避免双计
				anthropicStreamToChatHandler(chatW, upResp, respReq.Model, false)
			}()
			chatResp := &http.Response{
				StatusCode: status,
				Body:       pr,
				Header:     make(http.Header),
			}
			responsesStreamHandler(w, r, chatResp, respReq.Model, chatReq.Tools, chatReq.ToolChoice, toolNameMappings)
		} else {
			// OpenAI 上游：Chat SSE 流直接转为 Responses SSE 流
			responsesStreamHandler(w, r, resp, respReq.Model, chatReq.Tools, chatReq.ToolChoice, toolNameMappings)
		}
		return
	}

	respBody, status, upHeader, err := callPreparedUpstreamEFR(r.Context(), rawBody, upstreamName, respReq.Model, "responses", upstream, modelAliasInfo.Socks5Proxy, r.Header, getUpstreamEndpoint, nil, refresh, true)
	if err != nil || status < 200 || status >= 300 {
		w.Header().Set("Content-Type", "application/json")
		status = applyUpstreamErrorHeaders(w, upHeader, status)
		w.WriteHeader(status)
		if len(respBody) > 0 {
			w.Write(respBody)
		} else {
			json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "upstream error"}})
		}
		return
	}

	// Responses 上游：响应本身就是 Responses 格式，原样返回
	if upstream != nil && upstream.APIType == UpstreamResponses {
		var usageResp map[string]any
		if json.Unmarshal(respBody, &usageResp) == nil {
			if u, ok := usageResp["usage"].(map[string]any); ok {
				recordUsageFromMap(respReq.Model, u)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if debugMode {
			logWithClientKeyf(r.Context(), "[responses raw response]\n%s", string(respBody))
		}
		w.Write(respBody)
		return
	}

	if err := ensureChat(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	chatRespBody := respBody
	if upstream != nil && upstream.APIType == UpstreamAnthropic {
		chatRespBody = convertAnthropicToOpenAI(respBody, respReq.Model)
	}
	responsesBody := convertChatToResponses(chatRespBody, respReq.Model, chatReq.Tools, chatReq.ToolChoice, toolNameMappings)

	var usageResp2 map[string]any
	if json.Unmarshal(chatRespBody, &usageResp2) == nil {
		if u, ok := usageResp2["usage"].(map[string]any); ok {
			recordUsageFromMap(respReq.Model, u)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if debugMode {
		logWithClientKeyf(r.Context(), "[responses response]\n%s", string(responsesBody))
	}
	w.Write(responsesBody)
}

// ======================== Responses Stream Handler ========================

func responsesStreamHandler(w http.ResponseWriter, _ *http.Request, resp *http.Response, model string, tools []Tool, toolChoice any, toolNameMappings map[string]ResponseToolNameMapping) {
	// 必须关闭：作为 pipe 读端时，提前 return 会让写端 goroutine 永久阻塞
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReader(resp.Body)

	responseID := "resp_" + time.Now().Format("20060102150405") + "_" + randomString(8)
	reasoningID := "rs_" + responseID
	msgID := "msg_" + responseID + "_0"
	createdAt := time.Now().Unix()
	seq := 0

	reasoningStarted := false
	reasoningDone := false
	messageStarted := false
	messageDone := false
	isIncomplete := false
	incompleteReason := ""
	terminalFinishSeen := false
	fullReasoning := ""
	fullText := ""
	totalUsage := map[string]any{}
	createdSent := false
	toolCalls := map[int]map[string]any{}
	toolOrder := []int{}

	messageOutputIndex := func() int {
		if reasoningStarted {
			return 1
		}
		return 0
	}

	reasoningItem := func(status string) map[string]any {
		item := map[string]any{
			"id":      reasoningID,
			"type":    "reasoning",
			"summary": []any{},
		}
		if status != "" {
			item["status"] = status
		}
		if status == "completed" {
			item["encrypted_content"] = ""
		}
		if fullReasoning != "" {
			item["summary"] = []any{map[string]any{"type": "summary_text", "text": fullReasoning}}
		}
		return item
	}

	messageItem := func(status string) map[string]any {
		content := []any{map[string]any{
			"type":        "output_text",
			"annotations": []any{},
			"logprobs":    []any{},
			"text":        fullText,
		}}
		return map[string]any{
			"id":      msgID,
			"type":    "message",
			"status":  status,
			"content": content,
			"role":    "assistant",
		}
	}

	emitReasoningDone := func() {
		if !reasoningStarted || reasoningDone {
			return
		}
		seq++
		emitSSEEvent(w, flusher, "response.reasoning_summary_text.done", map[string]any{
			"type":            "response.reasoning_summary_text.done",
			"sequence_number": seq,
			"item_id":         reasoningID,
			"output_index":    0,
			"summary_index":   0,
			"text":            fullReasoning,
		})
		seq++
		emitSSEEvent(w, flusher, "response.reasoning_summary_part.done", map[string]any{
			"type":            "response.reasoning_summary_part.done",
			"sequence_number": seq,
			"item_id":         reasoningID,
			"output_index":    0,
			"summary_index":   0,
			"part":            map[string]any{"type": "summary_text", "text": fullReasoning},
		})
		seq++
		emitSSEEvent(w, flusher, "response.output_item.done", map[string]any{
			"type":            "response.output_item.done",
			"sequence_number": seq,
			"output_index":    0,
			"item":            reasoningItem("completed"),
		})
		reasoningDone = true
	}

	emitMessageDone := func() {
		if !messageStarted || messageDone {
			return
		}
		idx := messageOutputIndex()
		seq++
		emitSSEEvent(w, flusher, "response.output_text.done", map[string]any{
			"type":            "response.output_text.done",
			"sequence_number": seq,
			"item_id":         msgID,
			"output_index":    idx,
			"content_index":   0,
			"text":            fullText,
			"logprobs":        []any{},
		})
		seq++
		emitSSEEvent(w, flusher, "response.content_part.done", map[string]any{
			"type":            "response.content_part.done",
			"sequence_number": seq,
			"item_id":         msgID,
			"output_index":    idx,
			"content_index":   0,
			"part":            map[string]any{"type": "output_text", "annotations": []any{}, "logprobs": []any{}, "text": fullText},
		})
		seq++
		emitSSEEvent(w, flusher, "response.output_item.done", map[string]any{
			"type":            "response.output_item.done",
			"sequence_number": seq,
			"output_index":    idx,
			"item":            messageItem("completed"),
		})
		messageDone = true
	}

	emitToolCallDone := func(idx int, call map[string]any) {
		if done, _ := call["done"].(bool); done {
			return
		}
		itemID, _ := call["item_id"].(string)
		callID, _ := call["call_id"].(string)
		name, _ := call["name"].(string)
		args, _ := call["arguments"].(string)
		normalizedArgs, err := normalizeToolCallArguments(args)
		if err != nil {
			logStreamToolCallArgumentsValidationFailure("responsesStreamHandler.emitToolCallDone", itemID, callID, name, args, idx, err)
			isIncomplete = true
			if incompleteReason == "" {
				incompleteReason = "tool_call_arguments_incomplete"
			}
			return
		}
		call["arguments"] = normalizedArgs
		call["done"] = true
		if mp, ok := responseToolNameMapping(name, toolNameMappings); ok && mp.Custom {
			// custom 工具：流式期间只缓冲参数，结束时从完整 JSON 里取出 input，
			// 一次性发 delta + done（边流边解析不完整的 JSON 取 input 不可靠）。
			input := customToolInputFromArguments(normalizedArgs)
			if input != "" {
				seq++
				emitSSEEvent(w, flusher, "response.custom_tool_call_input.delta", map[string]any{
					"type":            "response.custom_tool_call_input.delta",
					"sequence_number": seq,
					"item_id":         itemID,
					"output_index":    idx,
					"call_id":         callID,
					"delta":           input,
				})
			}
			seq++
			emitSSEEvent(w, flusher, "response.custom_tool_call_input.done", map[string]any{
				"type":            "response.custom_tool_call_input.done",
				"sequence_number": seq,
				"item_id":         itemID,
				"output_index":    idx,
				"call_id":         callID,
				"input":           input,
			})
		} else {
			seq++
			emitSSEEvent(w, flusher, "response.function_call_arguments.done", map[string]any{
				"type":            "response.function_call_arguments.done",
				"sequence_number": seq,
				"item_id":         itemID,
				"output_index":    idx,
				"arguments":       normalizedArgs,
			})
		}
		seq++
		emitSSEEvent(w, flusher, "response.output_item.done", map[string]any{
			"type":            "response.output_item.done",
			"sequence_number": seq,
			"output_index":    idx,
			"item":            responseFunctionCallItem(itemID, "completed", normalizedArgs, callID, name, toolNameMappings),
		})
	}

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				break
			}
			log.Printf("Error reading stream: %v", err)
			return
		}
		if debugMode && strings.HasPrefix(line, "data: ") {
			log.Printf("[upstream raw chunk] %s", strings.TrimSpace(line[6:]))
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "data: [DONE]" || trimmed == "[DONE]" {
			break
		}
		if !strings.HasPrefix(line, "data: ") {
			continue
		}

		var chunk map[string]any
		if err := json.Unmarshal([]byte(line[6:]), &chunk); err != nil {
			continue
		}
		if !createdSent {
			if id, ok := chunk["id"].(string); ok && id != "" {
				responseID = id
				reasoningID = "rs_" + responseID + "_0"
				msgID = "msg_" + responseID + "_0"
			}
			if created, ok := chunk["created"].(float64); ok {
				createdAt = int64(created)
			}
			seq++
			emitSSEEvent(w, flusher, "response.created", map[string]any{
				"type":            "response.created",
				"sequence_number": seq,
				"response":        map[string]any{"id": responseID, "object": "response", "created_at": createdAt, "status": "in_progress", "background": false, "error": nil, "output": []any{}},
			})
			seq++
			emitSSEEvent(w, flusher, "response.in_progress", map[string]any{
				"type":            "response.in_progress",
				"sequence_number": seq,
				"response":        map[string]any{"id": responseID, "object": "response", "created_at": createdAt, "status": "in_progress"},
			})
			createdSent = true
		}
		choices, ok := chunk["choices"].([]any)
		if !ok || len(choices) == 0 {
			if usage, ok := chunk["usage"].(map[string]any); ok {
				totalUsage = usage
			}
			continue
		}

		choice, _ := choices[0].(map[string]any)
		delta, _ := choice["delta"].(map[string]any)
		normalizeReasoningContent(delta)
		finishReason, _ := choice["finish_reason"].(string)

		if rc, ok := delta["reasoning_content"]; ok {
			rcStr, _ := rc.(string)
			if rcStr != "" {
				if !reasoningStarted {
					seq++
					emitSSEEvent(w, flusher, "response.output_item.added", map[string]any{
						"type":            "response.output_item.added",
						"sequence_number": seq,
						"output_index":    0,
						"item":            reasoningItem("in_progress"),
					})
					seq++
					emitSSEEvent(w, flusher, "response.reasoning_summary_part.added", map[string]any{
						"type":            "response.reasoning_summary_part.added",
						"sequence_number": seq,
						"item_id":         reasoningID,
						"output_index":    0,
						"summary_index":   0,
						"part":            map[string]any{"type": "summary_text", "text": ""},
					})
					reasoningStarted = true
				}
				fullReasoning += rcStr
				seq++
				emitSSEEvent(w, flusher, "response.reasoning_summary_text.delta", map[string]any{
					"type":            "response.reasoning_summary_text.delta",
					"sequence_number": seq,
					"item_id":         reasoningID,
					"output_index":    0,
					"summary_index":   0,
					"delta":           rcStr,
				})
			}
		}

		contentStr := ""
		if c, ok := delta["content"]; ok && c != nil {
			contentStr, _ = c.(string)
		}
		if contentStr != "" {
			emitReasoningDone()
			if !messageStarted {
				idx := messageOutputIndex()
				seq++
				emitSSEEvent(w, flusher, "response.output_item.added", map[string]any{
					"type":            "response.output_item.added",
					"sequence_number": seq,
					"output_index":    idx,
					"item":            map[string]any{"id": msgID, "type": "message", "status": "in_progress", "content": []any{}, "role": "assistant"},
				})
				seq++
				emitSSEEvent(w, flusher, "response.content_part.added", map[string]any{
					"type":            "response.content_part.added",
					"sequence_number": seq,
					"item_id":         msgID,
					"output_index":    idx,
					"content_index":   0,
					"part":            map[string]any{"type": "output_text", "annotations": []any{}, "logprobs": []any{}, "text": ""},
				})
				messageStarted = true
			}
			fullText += contentStr
			seq++
			emitSSEEvent(w, flusher, "response.output_text.delta", map[string]any{
				"type":            "response.output_text.delta",
				"sequence_number": seq,
				"item_id":         msgID,
				"output_index":    messageOutputIndex(),
				"content_index":   0,
				"delta":           contentStr,
				"logprobs":        []any{},
			})
		}

		rawToolCalls, _ := delta["tool_calls"].([]any)
		for _, rawToolCall := range rawToolCalls {
			tc, ok := rawToolCall.(map[string]any)
			if !ok {
				continue
			}
			idxFloat, _ := tc["index"].(float64)
			upstreamIndex := int(idxFloat)
			call, exists := toolCalls[upstreamIndex]
			if !exists {
				outputIndex := messageOutputIndex()
				if messageStarted {
					outputIndex++
				}
				outputIndex += len(toolOrder)
				callID, _ := tc["id"].(string)
				if callID == "" {
					callID = "call_" + randomString(12)
				}
				fn, _ := tc["function"].(map[string]any)
				name, _ := fn["name"].(string)
				call = map[string]any{
					"output_index": outputIndex,
					"item_id":      "fc_" + callID,
					"call_id":      callID,
					"name":         name,
					"arguments":    "",
					"done":         false,
				}
				toolCalls[upstreamIndex] = call
				toolOrder = append(toolOrder, upstreamIndex)
				seq++
				emitSSEEvent(w, flusher, "response.output_item.added", map[string]any{
					"type":            "response.output_item.added",
					"sequence_number": seq,
					"output_index":    outputIndex,
					"item":            responseFunctionCallItem(call["item_id"].(string), "in_progress", "", callID, name, toolNameMappings),
				})
			}
			fn, _ := tc["function"].(map[string]any)
			if name, _ := fn["name"].(string); name != "" {
				call["name"] = name
			}
			if argDelta, _ := fn["arguments"].(string); argDelta != "" {
				call["arguments"] = call["arguments"].(string) + argDelta
				// custom 工具的参数是 {"input":"..."} 的 JSON 外壳，增量发给客户端没有意义，
				// 只缓冲，结束时在 emitToolCallDone 里解包后一次性发出。
				callName, _ := call["name"].(string)
				if mp, isCustom := responseToolNameMapping(callName, toolNameMappings); !(isCustom && mp.Custom) {
					seq++
					emitSSEEvent(w, flusher, "response.function_call_arguments.delta", map[string]any{
						"type":            "response.function_call_arguments.delta",
						"sequence_number": seq,
						"item_id":         call["item_id"],
						"output_index":    call["output_index"],
						"delta":           argDelta,
					})
				}
			}
		}

		if usage, ok := chunk["usage"].(map[string]any); ok {
			totalUsage = usage
		}
		// 只要上游给出了非空 finish_reason，就说明本轮已正常终止 —— 用白名单会让
		// 未列举的值（如上游新增的停止原因）被误判成「流异常中断」，最终
		// status=incomplete 且 output 为空。改用「非空即终态」，白名单仅用于区分
		// length（截断）这类需要标记 incomplete 的特殊情况。
		if finishReason != "" {
			terminalFinishSeen = true
			if finishReason == "length" {
				isIncomplete = true
				incompleteReason = "max_output_tokens"
			}
			emitReasoningDone()
			if !messageStarted && len(toolCalls) == 0 {
				idx := messageOutputIndex()
				seq++
				emitSSEEvent(w, flusher, "response.output_item.added", map[string]any{
					"type":            "response.output_item.added",
					"sequence_number": seq,
					"output_index":    idx,
					"item":            map[string]any{"id": msgID, "type": "message", "status": "in_progress", "content": []any{}, "role": "assistant"},
				})
				seq++
				emitSSEEvent(w, flusher, "response.content_part.added", map[string]any{
					"type":            "response.content_part.added",
					"sequence_number": seq,
					"item_id":         msgID,
					"output_index":    idx,
					"content_index":   0,
					"part":            map[string]any{"type": "output_text", "annotations": []any{}, "logprobs": []any{}, "text": ""},
				})
				messageStarted = true
			}
			emitMessageDone()
			for _, idx := range toolOrder {
				emitToolCallDone(toolCalls[idx]["output_index"].(int), toolCalls[idx])
			}
		}
	}

	if !terminalFinishSeen {
		isIncomplete = true
		if incompleteReason == "" {
			incompleteReason = "stream_ended_early"
		}
		log.Printf("[responses stream incomplete] model=%q reason=%s message_started=%t tool_calls=%d", model, incompleteReason, messageStarted, len(toolOrder))
	}

	emitReasoningDone()
	emitMessageDone()
	if terminalFinishSeen {
		for _, idx := range toolOrder {
			emitToolCallDone(toolCalls[idx]["output_index"].(int), toolCalls[idx])
		}
	}

	output := []any{}
	if reasoningStarted {
		output = append(output, reasoningItem("completed"))
	}
	if messageStarted {
		output = append(output, messageItem("completed"))
	}
	for _, idx := range toolOrder {
		call := toolCalls[idx]
		args, _ := call["arguments"].(string)
		normalizedArgs, err := normalizeToolCallArguments(args)
		if err != nil {
			itemID, _ := call["item_id"].(string)
			callID, _ := call["call_id"].(string)
			name, _ := call["name"].(string)
			logStreamToolCallArgumentsValidationFailure("responsesStreamHandler.output", itemID, callID, name, args, call["output_index"].(int), err)
			isIncomplete = true
			if incompleteReason == "" {
				incompleteReason = "tool_call_arguments_incomplete"
			}
			continue
		}
		call["arguments"] = normalizedArgs
		itemStatus := "completed"
		if !terminalFinishSeen {
			itemStatus = "in_progress"
		}
		output = append(output, responseFunctionCallItem(
			call["item_id"].(string),
			itemStatus,
			normalizedArgs,
			call["call_id"].(string),
			call["name"].(string),
			toolNameMappings,
		))
	}

	responseStatus := "completed"
	incompleteDetails := any(nil)
	if isIncomplete {
		responseStatus = "incomplete"
		reason := incompleteReason
		if reason == "" {
			reason = "max_output_tokens"
		}
		incompleteDetails = map[string]any{"reason": reason}
	}
	completedResponse := map[string]any{
		"id":                 responseID,
		"object":             "response",
		"created_at":         createdAt,
		"status":             responseStatus,
		"background":         false,
		"error":              nil,
		"incomplete_details": incompleteDetails,
		"model":              model,
		"output":             output,
	}
	if len(tools) > 0 {
		rawTools := make([]any, 0, len(tools))
		for _, t := range tools {
			rawTools = append(rawTools, map[string]any{
				"type": t.Type,
				"function": map[string]any{
					"name":        t.Function.Name,
					"description": t.Function.Description,
					"parameters":  t.Function.Parameters,
				},
			})
		}
		completedResponse["tools"] = convertChatToolsToResponses(rawTools)
	}
	if toolChoice != nil {
		completedResponse["tool_choice"] = convertChatToolChoiceToResponses(toolChoice)
	}

	usage := map[string]any{}
	if len(totalUsage) > 0 {
		if v, ok := totalUsage["prompt_tokens"]; ok {
			usage["input_tokens"] = v
		}
		if v, ok := totalUsage["prompt_tokens_details"]; ok {
			usage["input_tokens_details"] = v
		} else {
			usage["input_tokens_details"] = map[string]any{"cached_tokens": 0}
		}
		if v, ok := totalUsage["completion_tokens"]; ok {
			usage["output_tokens"] = v
		}
		if v, ok := totalUsage["completion_tokens_details"]; ok {
			usage["output_tokens_details"] = v
		}
		if v, ok := totalUsage["total_tokens"]; ok {
			usage["total_tokens"] = v
		}
		if v, ok := totalUsage["input_tokens"]; ok && usage["input_tokens"] == nil {
			usage["input_tokens"] = v
		}
		if v, ok := totalUsage["output_tokens"]; ok && usage["output_tokens"] == nil {
			usage["output_tokens"] = v
		}
	}
	// Always ensure total_tokens is present
	if _, ok := usage["total_tokens"]; !ok {
		pt := float64(0)
		ct := float64(0)
		if v, ok := usage["input_tokens"].(float64); ok {
			pt = v
		} else if v, ok := usage["input_tokens"].(int64); ok {
			pt = float64(v)
		}
		if v, ok := usage["output_tokens"].(float64); ok {
			ct = v
		} else if v, ok := usage["output_tokens"].(int64); ok {
			ct = float64(v)
		}
		usage["total_tokens"] = pt + ct
	}
	// 确保 usage 字段完整
	if _, ok := usage["input_tokens"]; !ok {
		usage["input_tokens"] = float64(0)
	}
	if _, ok := usage["output_tokens"]; !ok {
		usage["output_tokens"] = float64(0)
	}
	// 补齐必填嵌套字段（对标 opencode2api 的 normalizeUsageDetails）：
	// codex 客户端反序列化 response.completed 时 input_tokens_details.cached_tokens
	// 与 output_tokens_details.reasoning_tokens 均为必填，上游缺失会报
	// "missing field cached_tokens/reasoning_tokens"。
	if od, ok := usage["output_tokens_details"].(map[string]any); ok {
		if _, ok := od["reasoning_tokens"]; !ok {
			od["reasoning_tokens"] = float64(0)
		}
	} else if usage["output_tokens_details"] == nil {
		usage["output_tokens_details"] = map[string]any{"reasoning_tokens": 0}
	}
	completedResponse["usage"] = usage

	if len(totalUsage) > 0 {
		recordUsageFromMap(model, totalUsage)
	}

	emitSSEEvent(w, flusher, "response."+responseStatus, map[string]any{
		"type":     "response." + responseStatus,
		"response": completedResponse,
	})

	if flusher != nil {
		flusher.Flush()
	}
}

func convertChatToResponses(chatBody []byte, model string, tools []Tool, toolChoice any, toolNameMappings map[string]ResponseToolNameMapping) []byte {
	var chat struct {
		ID      string `json:"id"`
		Created int64  `json:"created"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content          string     `json:"content"`
				ReasoningContent string     `json:"reasoning_content"`
				Reasoning        string     `json:"reasoning"`
				ToolCalls        []ToolCall `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage map[string]any `json:"usage"`
	}
	if err := json.Unmarshal(chatBody, &chat); err != nil {
		log.Printf("Warning: convertChatToResponses unmarshal failed: %v", err)
	}

	text := ""
	reasoning := ""
	finishReason := ""
	var toolCalls []ToolCall
	if len(chat.Choices) > 0 {
		text = chat.Choices[0].Message.Content
		reasoning = chat.Choices[0].Message.ReasoningContent
		if reasoning == "" {
			reasoning = chat.Choices[0].Message.Reasoning
		}
		toolCalls = chat.Choices[0].Message.ToolCalls
		finishReason = chat.Choices[0].FinishReason
	}

	status := "completed"
	if finishReason == "length" {
		status = "incomplete"
	}

	responses := map[string]any{
		"id":                 chat.ID,
		"object":             "response",
		"status":             status,
		"background":         false,
		"error":              nil,
		"incomplete_details": nil,
		"model":              model,
		"created_at":         chat.Created,
	}
	if len(tools) > 0 {
		// 回显时使用 Responses tools 形态
		rawTools := make([]any, 0, len(tools))
		for _, t := range tools {
			rawTools = append(rawTools, map[string]any{
				"type": t.Type,
				"function": map[string]any{
					"name":        t.Function.Name,
					"description": t.Function.Description,
					"parameters":  t.Function.Parameters,
				},
			})
		}
		responses["tools"] = convertChatToolsToResponses(rawTools)
	}
	if toolChoice != nil {
		responses["tool_choice"] = convertChatToolChoiceToResponses(toolChoice)
	}
	outputID := "msg_" + chat.ID + "_0"
	output := []any{}
	if reasoning != "" {
		output = append(output, map[string]any{
			"id":                "rs_" + chat.ID,
			"type":              "reasoning",
			"encrypted_content": "",
			"summary":           []any{map[string]any{"type": "summary_text", "text": reasoning}},
		})
	}
	// 有文本时输出 message；仅有 tool_calls 时不注入空 message（与流式路径一致）
	if text != "" || len(toolCalls) == 0 {
		output = append(output, map[string]any{
			"id":     outputID,
			"type":   "message",
			"status": "completed",
			"role":   "assistant",
			"content": []any{map[string]any{
				"type":        "output_text",
				"text":        text,
				"annotations": []any{},
				"logprobs":    []any{},
			}},
		})
	}
	for _, tc := range toolCalls {
		output = append(output, responseFunctionCallItem("fc_"+tc.ID, "completed", tc.Function.Arguments, tc.ID, tc.Function.Name, toolNameMappings))
	}
	responses["output"] = output
	usage := map[string]any{}
	if chat.Usage != nil {
		if v, ok := chat.Usage["prompt_tokens"]; ok {
			usage["input_tokens"] = v
		}
		if v, ok := chat.Usage["prompt_tokens_details"]; ok {
			usage["input_tokens_details"] = v
		} else {
			usage["input_tokens_details"] = map[string]any{"cached_tokens": 0}
		}
		if v, ok := chat.Usage["completion_tokens"]; ok {
			usage["output_tokens"] = v
		}
		if v, ok := chat.Usage["completion_tokens_details"]; ok {
			usage["output_tokens_details"] = v
		}
		if v, ok := chat.Usage["total_tokens"]; ok {
			usage["total_tokens"] = v
		}
		if v, ok := chat.Usage["input_tokens"]; ok && usage["input_tokens"] == nil {
			usage["input_tokens"] = v
		}
		if v, ok := chat.Usage["output_tokens"]; ok && usage["output_tokens"] == nil {
			usage["output_tokens"] = v
		}
	}
	// Always ensure total_tokens is present
	if _, ok := usage["total_tokens"]; !ok {
		pt := float64(0)
		ct := float64(0)
		if v, ok := usage["input_tokens"].(float64); ok {
			pt = v
		} else if v, ok := usage["input_tokens"].(int64); ok {
			pt = float64(v)
		}
		if v, ok := usage["output_tokens"].(float64); ok {
			ct = v
		} else if v, ok := usage["output_tokens"].(int64); ok {
			ct = float64(v)
		}
		usage["total_tokens"] = pt + ct
	}
	// 确保 usage 字段完整
	if _, ok := usage["input_tokens"]; !ok {
		usage["input_tokens"] = float64(0)
	}
	if _, ok := usage["output_tokens"]; !ok {
		usage["output_tokens"] = float64(0)
	}
	// 补齐必填嵌套字段（对标 opencode2api 的 normalizeUsageDetails）：
	// output_tokens_details.reasoning_tokens 对 codex 客户端反序列化是必填。
	if od, ok := usage["output_tokens_details"].(map[string]any); ok {
		if _, ok := od["reasoning_tokens"]; !ok {
			od["reasoning_tokens"] = float64(0)
		}
	} else if usage["output_tokens_details"] == nil {
		usage["output_tokens_details"] = map[string]any{"reasoning_tokens": 0}
	}
	responses["usage"] = usage

	// 非流式 Responses API 直接返回 response 对象，不包成 SSE 事件外壳
	result, _ := json.Marshal(responses)
	return result
}

func emitSSEEvent(w http.ResponseWriter, flusher http.Flusher, event string, data map[string]any) {
	jsonData, err := json.Marshal(data)
	if err != nil {
		log.Printf("Error marshaling SSE event: %v", err)
		return
	}
	w.Write([]byte("event: " + event + "\n"))
	w.Write([]byte("data: " + string(jsonData) + "\n\n"))
	if flusher != nil {
		flusher.Flush()
	}
}

// ======================== Admin 管理页面 ========================

// upstreamModelTestHandler probes the draft configuration without saving it or updating usage stats.
func upstreamModelTestHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var input struct {
		UpstreamConfig
		Model               string       `json:"model"`
		TokenLimitParameter string       `json:"token_limit_parameter"`
		Proxy               *Socks5Proxy `json:"proxy"` // optional SOCKS5 exit from the (unsaved) form; nil means direct
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&input); err != nil {
		http.Error(w, "无效或过大的测试配置", http.StatusBadRequest)
		return
	}
	input.Model = strings.TrimSpace(input.Model)
	input.BaseURL = strings.TrimSpace(input.BaseURL)
	u, err := url.Parse(input.BaseURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || input.Model == "" {
		http.Error(w, "请填写有效的 HTTP(S) Base URL 和模型名称", http.StatusBadRequest)
		return
	}
	if input.APIType == "" {
		input.APIType = UpstreamOpenAI
	}
	var proxy *Socks5Proxy
	if input.Proxy != nil && strings.TrimSpace(input.Proxy.Addr) != "" {
		p := *input.Proxy
		p.Addr = strings.TrimSpace(p.Addr)
		if _, port, err := net.SplitHostPort(p.Addr); err != nil || port == "" {
			http.Error(w, "代理地址格式应为 host:port", http.StatusBadRequest)
			return
		}
		proxy = &p
	}
	payload := map[string]any{"model": input.Model, "stream": false}
	switch input.APIType {
	case UpstreamOpenAI:
		payload["messages"] = []map[string]string{{"role": "user", "content": "Reply with OK only."}}
		limitParameter := input.TokenLimitParameter
		if limitParameter == "" {
			limitParameter = "max_tokens"
		}
		if limitParameter != "max_tokens" && limitParameter != "max_completion_tokens" {
			http.Error(w, "无效的 Token 限制参数", http.StatusBadRequest)
			return
		}
		payload[limitParameter] = 256
	case UpstreamAnthropic:
		payload["messages"] = []map[string]string{{"role": "user", "content": "Reply with OK only."}}
		payload["max_tokens"] = 256
	case UpstreamResponses:
		payload["input"] = "Reply with OK only."
		payload["max_output_tokens"] = 256
	default:
		http.Error(w, "不支持的接口类型", http.StatusBadRequest)
		return
	}
	keys := getUpstreamAPIKeys(&input.UpstreamConfig)
	key := ""
	if len(keys) > 0 {
		key = keys[0]
	}
	body, _ := json.Marshal(payload)
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	started := time.Now()
	// key_status: valid | invalid (401/403) | limited (402/429) | unknown (network, upstream or format errors).
	result := map[string]any{"success": false, "model": input.Model, "key_status": "unknown"}
	defer func() {
		result["latency_ms"] = time.Since(started).Milliseconds()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(result)
	}()
	req, err := buildUpstreamRequest(getUpstreamEndpoint(&input.UpstreamConfig), key, body, &input.UpstreamConfig, nil)
	if err != nil {
		result["error"] = "无法构建上游请求"
		return
	}
	if input.APIType == UpstreamAnthropic {
		req.Header.Set("anthropic-version", "2023-06-01")
	}
	// Do not follow redirects with credentials or mutate the shared client.
	client := *httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if proxy != nil {
		// One-shot transport so draft proxy settings are tested without touching the cached clients.
		transport := newBaseTransport()
		transport.DialContext = socks5Dial(*proxy)
		defer transport.CloseIdleConnections()
		client.Transport = transport
		result["proxy"] = proxy.Addr
	} else {
		result["proxy"] = "direct"
	}
	var firstByte time.Time
	trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { firstByte = time.Now() }}
	resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if err != nil {
		if ctx.Err() != nil {
			result["error"] = "测试超时（60 秒）或已取消"
		} else if proxy != nil && strings.Contains(err.Error(), "socks5") {
			// socks5Dial errors describe the proxy hop, not the upstream; credentials are never included.
			msg := err.Error()
			if i := strings.Index(msg, "socks5"); i >= 0 {
				msg = msg[i:]
			}
			result["error"] = "代理出口失败: " + msg
			result["proxy_error"] = true
		} else {
			result["error"] = "连接上游失败，请检查地址、网络及 TLS 配置"
		}
		return
	}
	defer resp.Body.Close()
	if !firstByte.IsZero() {
		result["ttfb_ms"] = firstByte.Sub(started).Milliseconds()
	}
	result["status_code"] = resp.StatusCode
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		result["error"] = "上游响应读取失败或超过 1 MiB"
		return
	}
	redact := func(s string) string {
		for _, k := range keys {
			s = strings.ReplaceAll(s, k, "[REDACTED]")
		}
		runes := []rune(s)
		if len(runes) > 500 {
			return string(runes[:500]) + "…"
		}
		return s
	}
	if code := upstreamErrorCode(data); code != "" {
		result["error_code"] = redact(code)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			result["key_status"] = "invalid"
		case http.StatusPaymentRequired, http.StatusTooManyRequests:
			result["key_status"] = "limited"
		}
		result["error"] = redact(fmt.Sprintf("上游 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data))))
		return
	}
	text, err := modelTestResponseText(data, input.APIType)
	if err != nil {
		// A recognized model response without text still proves the key was accepted.
		if errors.Is(err, errModelTestNoText) {
			result["key_status"] = "valid"
		}
		result["error"] = redact(err.Error())
		return
	}
	result["success"] = true
	result["key_status"] = "valid"
	result["reply"] = redact(text)
}

// upstreamErrorCode returns error.code, falling back to error.type, so the UI can group failed keys.
func upstreamErrorCode(data []byte) string {
	var body struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(data, &body) != nil || len(body.Error) == 0 {
		return ""
	}
	var e struct {
		Code any    `json:"code"`
		Type string `json:"type"`
	}
	if json.Unmarshal(body.Error, &e) != nil {
		return ""
	}
	code := ""
	switch v := e.Code.(type) {
	case string:
		code = strings.TrimSpace(v)
	case float64:
		code = strconv.FormatFloat(v, 'f', -1, 64)
	}
	if code == "" {
		code = strings.TrimSpace(e.Type)
	}
	if runes := []rune(code); len(runes) > 80 {
		code = string(runes[:80])
	}
	return code
}

var errModelTestNoText = errors.New("未收到有效文本回复（可能是模型不支持文本、推理预算不足或响应格式不兼容）")

// modelTestResponseText extracts reply text from a non-streaming response. It decodes
// generically so provider variations (null or array content) do not hide a working key.
func modelTestResponseText(data []byte, apiType UpstreamType) (string, error) {
	excerpt := func() string {
		runes := []rune(strings.TrimSpace(string(data)))
		if len(runes) > 200 {
			return string(runes[:200]) + "…"
		}
		return string(runes)
	}
	var obj map[string]any
	if json.Unmarshal(data, &obj) != nil {
		return "", fmt.Errorf("上游未返回有效的 JSON 模型响应: %s", excerpt())
	}
	if e, ok := obj["error"]; ok && e != nil {
		b, _ := json.Marshal(e)
		return "", fmt.Errorf("上游返回错误: %s", b)
	}
	collect := func(blocks any, kind string, text *strings.Builder) {
		switch v := blocks.(type) {
		case string:
			text.WriteString(v)
		case []any:
			for _, item := range v {
				if m, ok := item.(map[string]any); ok && m["type"] == kind {
					if s, ok := m["text"].(string); ok {
						text.WriteString(s)
					}
				}
			}
		}
	}
	var text strings.Builder
	recognized := false
	switch apiType {
	case UpstreamOpenAI:
		if choices, ok := obj["choices"].([]any); ok {
			recognized = true
			if len(choices) > 0 {
				choice, _ := choices[0].(map[string]any)
				message, _ := choice["message"].(map[string]any)
				collect(message["content"], "text", &text)
			}
		}
	case UpstreamAnthropic:
		if _, ok := obj["content"].([]any); ok {
			recognized = true
			collect(obj["content"], "text", &text)
		}
	case UpstreamResponses:
		if status, _ := obj["status"].(string); status == "failed" || status == "cancelled" {
			return "", fmt.Errorf("上游响应状态: %s", status)
		}
		if output, ok := obj["output"].([]any); ok {
			recognized = true
			for _, item := range output {
				if m, ok := item.(map[string]any); ok {
					collect(m["content"], "output_text", &text)
				}
			}
		}
	}
	if !recognized {
		return "", fmt.Errorf("上游响应格式无法识别: %s", excerpt())
	}
	if strings.TrimSpace(text.String()) == "" {
		return "", errModelTestNoText
	}
	return text.String(), nil
}

func upstreamModelsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	var probe *UpstreamConfig
	if r.Method == http.MethodPost && r.Body != nil {
		// 优先用请求体里的临时配置(未保存也能拉取),实现"填好 URL+key 直接试拉"。
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body failed", http.StatusBadRequest)
			return
		}
		if len(strings.TrimSpace(string(data))) > 0 {
			probe = &UpstreamConfig{}
			if err := json.Unmarshal(data, probe); err != nil {
				http.Error(w, "invalid config json", http.StatusBadRequest)
				return
			}
		}
	}
	if probe == nil {
		// 没传请求体时回退用已保存配置(name 必填)。
		if name == "" {
			http.Error(w, "missing name", http.StatusBadRequest)
			return
		}
		_, up := resolveUpstream(name)
		if up == nil || up.BaseURL == "" {
			http.Error(w, "upstream not found", http.StatusNotFound)
			return
		}
		probe = cloneUpstreamConfig(up)
	}
	if probe.BaseURL == "" {
		http.Error(w, "missing base_url", http.StatusBadRequest)
		return
	}
	if name == "" {
		name = "preview"
	}
	// 始终向上游 /models 实时拉取,忽略已配置的 custom_models 快照。
	probe.CustomModels = nil
	models, err := fetchModelsFromUpstream(name, probe)
	if err != nil {
		log.Printf("上游 %s 模型拉取失败: %v", name, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	ids := make([]string, 0, len(models))
	seen := map[string]struct{}{}
	for _, m := range models {
		trimmed := strings.TrimSpace(m.ID)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		ids = append(ids, trimmed)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"upstream": name,
		"models":   ids,
		"count":    len(ids),
	})
}

func reloadHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	upstreams, models, err := reloadConfig(configPath)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		log.Printf("重载配置 %s 失败: %v", configPath, err)
		msg := err.Error()
		var fileErr *os.PathError
		if errors.As(err, &fileErr) {
			msg = "读取配置文件失败，请检查文件路径和权限"
		}
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": msg})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{
		"status":    "ok",
		"upstreams": upstreams,
		"models":    models,
	})
}

func adminConfigHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		configMu.RLock()
		cfg := AppConfig{
			ModelAlias:         modelAlias,
			ReasoningEffortMap: reasoningEffortMap,
			Upstreams:          map[string]*UpstreamConfig{},
			ClientKeys:         append([]ClientKey{}, clientKeys...),
		}
		for name, upstream := range upstreamCfgs {
			cfg.Upstreams[name] = cloneUpstreamConfig(upstream)
		}
		socks5Mu.RLock()
		cfg.Socks5Proxies = socks5Proxies
		socks5Mu.RUnlock()
		configMu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"model_alias":          cfg.ModelAlias,
			"reasoning_effort_map": cfg.ReasoningEffortMap,
			"socks5_proxies":       cfg.Socks5Proxies,
			"upstreams":            cfg.Upstreams,
			"client_keys":          cfg.ClientKeys,
		}
		json.NewEncoder(w).Encode(resp)
	case http.MethodPost:
		var cfg AppConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, `{"error":"Invalid JSON"}`, http.StatusBadRequest)
			return
		}
		// Reject blank or duplicate proxy rows instead of letting normalizeConfig drop them silently.
		seenProxyRefs := map[string]int{}
		for i, proxy := range cfg.Socks5Proxies {
			proxy.Addr = strings.TrimSpace(proxy.Addr)
			proxy.Username = strings.TrimSpace(proxy.Username)
			if proxy.Addr == "" {
				writeJSONError(w, fmt.Sprintf("SOCKS5 代理第 %d 行未填写地址", i+1))
				return
			}
			ref := socks5ProxyRef(proxy)
			if first, dup := seenProxyRefs[ref]; dup {
				writeJSONError(w, fmt.Sprintf("SOCKS5 代理第 %d 行与第 %d 行的地址和用户名都相同（%s）；同一地址的多个代理需要使用不同的用户名", i+1, first, ref))
				return
			}
			seenProxyRefs[ref] = i + 1
		}
		// 客户端密钥：名称和密钥都必填，且名称 / 密钥不能重复。
		seenClientKeyValues := map[string]int{}
		seenClientKeyNames := map[string]int{}
		for i, ck := range cfg.ClientKeys {
			name := strings.TrimSpace(ck.Name)
			key := strings.TrimSpace(ck.Key)
			if name == "" && key == "" {
				continue
			}
			if name == "" {
				writeJSONError(w, fmt.Sprintf("API 密钥第 %d 行未填写名称", i+1))
				return
			}
			if key == "" {
				writeJSONError(w, fmt.Sprintf("API 密钥第 %d 行未填写密钥", i+1))
				return
			}
			if first, dup := seenClientKeyValues[key]; dup {
				writeJSONError(w, fmt.Sprintf("API 密钥第 %d 行与第 %d 行的密钥重复", i+1, first))
				return
			}
			seenClientKeyValues[key] = i + 1
			if first, dup := seenClientKeyNames[name]; dup {
				writeJSONError(w, fmt.Sprintf("API 密钥第 %d 行与第 %d 行的名称重复", i+1, first))
				return
			}
			seenClientKeyNames[name] = i + 1
		}
		normalizeConfig(&cfg)
		if empty := emptyCustomModelUpstreams(cfg.Upstreams); len(empty) > 0 {
			msg := "以下上游未配置模型，请点击\"获取模型列表\"或手动填写：" + strings.Join(empty, "、")
			http.Error(w, `{"error":"`+msg+`"}`, http.StatusBadRequest)
			return
		}
		// 校验别名引用的上游是否存在（前端已拦空 key/重复 key，这里后端兜底孤儿上游）
		for aliasKey, alias := range cfg.ModelAlias {
			if aliasUpstream := strings.TrimSpace(alias.Upstream); aliasUpstream != "" {
				if _, ok := cfg.Upstreams[aliasUpstream]; !ok {
					http.Error(w, `{"error":"别名 `+aliasKey+` 引用的上游 `+aliasUpstream+` 不存在"}`, http.StatusBadRequest)
					return
				}
			}
		}
		// 校验别名引用的 SOCKS5 代理是否存在（不再静默清空，避免用户不知情丢失配置）
		proxyAddrSet := make(map[string]struct{}, len(cfg.Socks5Proxies))
		for _, proxy := range cfg.Socks5Proxies {
			proxyAddrSet[socks5ProxyRef(proxy)] = struct{}{}
		}
		for aliasKey, alias := range cfg.ModelAlias {
			if aliasProxy := strings.TrimSpace(alias.Socks5Proxy); aliasProxy != "" {
				if _, ok := proxyAddrSet[aliasProxy]; !ok {
					http.Error(w, `{"error":"别名 `+aliasKey+` 引用的代理 `+aliasProxy+` 不存在"}`, http.StatusBadRequest)
					return
				}
			}
		}
		upstreamsChanged, err := saveAndApplyConfig(configPath, cfg)
		if err != nil {
			http.Error(w, `{"error":"Failed to save config"}`, http.StatusInternalServerError)
			return
		}
		if debugMode {
			log.Printf("Config updated: aliases=%d, effort_map=%d, upstreams=%d, upstreams_changed=%v", len(cfg.ModelAlias), len(cfg.ReasoningEffortMap), len(cfg.Upstreams), upstreamsChanged)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// writeJSONError sends a 400 with {"error": msg}, escaping msg properly.
func writeJSONError(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func adminStatsSnapshot() ([]byte, error) {
	if checkAndResetDailyStats() {
		adminEvents.publish(adminStatsChanged)
	}
	yesterdayDate := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	tokenStatsMu.Lock()
	defer tokenStatsMu.Unlock()
	var yesterday *DailyStats
	if len(tokenStats.Recent) > 0 && tokenStats.Recent[0].Date == yesterdayDate {
		yesterday = &tokenStats.Recent[0]
	}
	return json.Marshal(map[string]any{
		"today":          tokenStats.Today,
		"yesterday":      yesterday,
		"yesterday_date": yesterdayDate,
		"recent":         tokenStats.Recent,
	})
}

func adminStatsHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		data, err := adminStatsSnapshot()
		if err != nil {
			http.Error(w, `{"error":"marshal error"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
	case http.MethodDelete:
		tokenStatsMu.Lock()
		tokenStats = &TokenStatsData{Today: newDailyStats(getToday())}
		tokenStatsMu.Unlock()
		adminEvents.publish(adminStatsChanged)
		saveTokenStats()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func adminEventsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !hasAdminSession(r) {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rc := http.NewResponseController(w)
	write := func(frame string) error {
		// 把写入截止时间限制在 SSE 连接上，避免慢订阅者长期占住资源。
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		defer rc.SetWriteDeadline(time.Time{}) // 空闲等待心跳期间不保留写入超时
		_, err := io.WriteString(w, frame)
		if err != nil {
			return err
		}
		return rc.Flush()
	}
	send := func(event string, snapshot func() ([]byte, error)) error {
		data, err := snapshot()
		if err != nil {
			return err
		}
		return write("event: " + event + "\ndata: " + string(data) + "\n\n")
	}
	sendChanges := func(flags adminEventFlags) error {
		if flags&adminRequestsChanged != 0 {
			if err := send("requests", activeRequestsSnapshot); err != nil {
				return err
			}
		}
		if flags&adminStatsChanged != 0 {
			return send("stats", adminStatsSnapshot)
		}
		return nil
	}
	sessionEnded := func() bool {
		if hasAdminSession(r) {
			return false
		}
		_ = write("event: session-ended\ndata: {}\n\n")
		return true
	}

	header := w.Header()
	header.Set("Content-Type", "text/event-stream")
	header.Set("Cache-Control", "no-cache, no-store, no-transform")
	header.Set("X-Accel-Buffering", "no")
	s := adminEvents.subscribe()
	defer adminEvents.unsubscribe(s)
	if !hasAdminSession(r) {
		header.Del("Content-Type")
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if err := sendChanges(adminRequestsChanged | adminStatsChanged); err != nil {
		return
	}
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	nextUpdate := time.Now().Add(100 * time.Millisecond)
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.wake:
			// 首次变化立即发出，后续突发变化每 100ms 合并为一次最新快照。
			if delay := time.Until(nextUpdate); delay > 0 {
				if err := waitForRetry(r.Context(), delay); err != nil {
					return
				}
			}
			flags := adminEvents.take(s)
			if sessionEnded() {
				return
			}
			if err := sendChanges(flags); err != nil {
				return
			}
			if flags != 0 {
				nextUpdate = time.Now().Add(100 * time.Millisecond)
			}
		case <-heartbeat.C:
			if sessionEnded() {
				return
			}
			if checkAndResetDailyStats() {
				adminEvents.publish(adminStatsChanged)
			}
			if err := write(": heartbeat\n\n"); err != nil {
				return
			}
		}
	}
}

func adminPageHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	page := adminHTML
	if adminPassword != "" {
		page = strings.Replace(page, "<body>", `<body data-session>`, 1)
	}
	w.Write([]byte(page))
}

func renderLoginPage(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(adminLoginHTML))
	if msg != "" {
		w.Write([]byte("<script>document.addEventListener('DOMContentLoaded',function(){var m=document.getElementById('login-msg');if(m){m.textContent='" + msg + "';m.style.display='block'}})</script>"))
	}
}

const adminLoginHTML = `<!DOCTYPE html>
<html lang="zh" data-theme="light">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>登录 — LLM Gateway</title>
<style>
:root{--bg:#f4f6fa;--surface:#fff;--border:#e2e6ed;--text:#1a1d26;--text-sec:#6a7180;--accent:#6c8aff;--accent-hover:#5a78f0;--radius:12px;--radius-sm:8px;--font:'Noto Sans SC',system-ui,-apple-system,sans-serif;--mono:'JetBrains Mono',Consolas,monospace}
[data-theme="dark"]{--bg:#0c0e14;--surface:#14161e;--border:#252835;--text:#e8eaf0;--text-sec:#8b90a5;--accent:#6c8aff;--accent-hover:#5a78f0}
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:var(--font);background:var(--bg);color:var(--text);font-size:14px;line-height:1.6;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
body::before{content:'';position:fixed;top:-50%;left:-50%;width:200%;height:200%;background:radial-gradient(ellipse at 30% 20%,rgba(108,138,255,.04) 0%,transparent 50%),radial-gradient(ellipse at 70% 80%,rgba(61,214,140,.03) 0%,transparent 50%);pointer-events:none;z-index:0}
.container{max-width:400px;width:100%;position:relative;z-index:1}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:36px 32px 32px}
.logo{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.logo-mark{width:36px;height:36px;background:linear-gradient(135deg,var(--accent),#8b6cff);border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:20px;color:#fff;flex-shrink:0}
.logo-text{font-size:20px;font-weight:700;letter-spacing:-.5px;background:linear-gradient(135deg,var(--text),var(--text-sec));-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.logo-sub{font-size:12px;color:var(--text-sec);margin-top:2px}
.subtitle{font-size:13px;color:var(--text-sec);margin-bottom:28px;margin-top:4px}
.field{margin-bottom:16px}
.field label{display:block;font-size:12px;font-weight:500;color:var(--text-sec);margin-bottom:6px;letter-spacing:.3px}
.field input{width:100%;padding:10px 14px;border:1px solid var(--border);border-radius:var(--radius-sm);font-size:14px;font-family:var(--mono);background:var(--surface);color:var(--text);transition:border-color .15s,box-shadow .15s}
.field input:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px rgba(108,138,255,.1)}
.msg{display:none;background:rgba(240,96,96,.1);color:#d64545;padding:10px 14px;border-radius:var(--radius-sm);margin-bottom:16px;font-size:13px;text-align:center;border:1px solid rgba(240,96,96,.2)}
[data-theme="dark"] .msg{color:#f06060}
.btn{width:100%;padding:10px;border:none;border-radius:var(--radius-sm);font-size:14px;font-weight:600;cursor:pointer;font-family:var(--font);background:var(--accent);color:#fff;transition:background .15s}
.btn:hover{background:var(--accent-hover)}
.theme-bar{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px}
.theme-toggle{background:transparent;border:1px solid var(--border);border-radius:var(--radius-sm);padding:6px 12px;cursor:pointer;font-size:13px;color:var(--text-sec);font-family:var(--font);transition:all .15s}
.theme-toggle:hover{border-color:var(--accent);color:var(--accent)}
@media(max-width:500px){.card{padding:24px 20px}}
</style>
</head>
<body>
<div class="container">
<div class="card">
<div class="theme-bar">
<div class="logo">
<div class="logo-mark">⌨</div>
<div>
<div class="logo-text">LLM Gateway</div>
<div class="logo-sub">管理面板</div>
</div>
</div>
<button class="theme-toggle" onclick="toggleTheme()">☀</button>
</div>
<div class="subtitle">请输入管理密码以继续</div>
<div class="msg" id="login-msg"></div>
<form method="post" action="/login">
<div class="field">
<label for="pwd">密码</label>
<input id="pwd" name="password" type="password" placeholder="输入管理密码" autocomplete="current-password" required>
</div>
<button class="btn" type="submit">登录</button>
</form>
</div>
</div>
<script>
(function(){var t=localStorage.getItem('theme');if(t==='dark'){document.documentElement.setAttribute('data-theme','dark')}})();
function toggleTheme(){var d=document.documentElement;var n=d.getAttribute('data-theme')==='dark'?'light':'dark';if(n==='dark')d.setAttribute('data-theme','dark');else d.removeAttribute('data-theme');localStorage.setItem('theme',n);document.querySelector('.theme-toggle').textContent=n==='dark'?'🌙':'☀'}
</script>
</body>
</html>`

const adminHTML = `<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>LLM Gateway 管理面板</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Ctext y='.9em' font-size='90'%3E%E2%8C%A8%3C/text%3E%3C/svg%3E">
<style>
:root {
  --bg: #f5f7fb;
  --bg-glow-a: rgba(91,124,250,.05);
  --bg-glow-b: rgba(22,163,74,.04);
  --surface: #ffffff;
  --surface-2: #f2f4f9;
  --surface-3: #e9edf5;
  --border: #e3e8f1;
  --border-light: #d3dae6;
  --text: #161a23;
  --text-sec: #5b6375;
  --text-ter: #929aab;
  --accent: #5b7cfa;
  --accent-dim: rgba(91,124,250,.10);
  --accent-hover: #4a6bef;
  --green: #16a34a;
  --green-dim: rgba(22,163,74,.10);
  --green-hover: #128a3f;
  --orange: #d97706;
  --orange-dim: rgba(217,119,6,.10);
  --orange-hover: #b96605;
  --red: #dc2626;
  --red-dim: rgba(220,38,38,.10);
  --radius: 16px;
  --radius-sm: 10px;
  --radius-xs: 8px;
  --font: 'Noto Sans SC', system-ui, -apple-system, 'Segoe UI', sans-serif;
  --mono: 'JetBrains Mono', Consolas, 'Courier New', monospace;
  --shadow-sm: 0 1px 2px rgba(16,24,40,.05);
  --shadow: 0 1px 2px rgba(16,24,40,.04), 0 14px 36px -20px rgba(16,24,40,.28);
  --header-bg: rgba(245,247,251,.86);
  --stats-total-bg: #eef1f8;
}
[data-theme="dark"] {
  --bg: #0b0d13;
  --bg-glow-a: rgba(91,124,250,.07);
  --bg-glow-b: rgba(61,214,140,.04);
  --surface: #13161e;
  --surface-2: #191d27;
  --surface-3: #202533;
  --border: #232838;
  --border-light: #2f3547;
  --text: #e9ecf3;
  --text-sec: #8b92a6;
  --text-ter: #5d647a;
  --accent: #7b95ff;
  --accent-dim: rgba(123,149,255,.14);
  --accent-hover: #6a86f5;
  --green: #3dd68c;
  --green-dim: rgba(61,214,140,.13);
  --green-hover: #31c07c;
  --orange: #f0a050;
  --orange-dim: rgba(240,160,80,.13);
  --orange-hover: #e08f3f;
  --red: #f06868;
  --red-dim: rgba(240,104,104,.13);
  --shadow-sm: 0 1px 2px rgba(0,0,0,.35);
  --shadow: 0 1px 2px rgba(0,0,0,.35), 0 18px 40px -22px rgba(0,0,0,.75);
  --header-bg: rgba(11,13,19,.82);
  --stats-total-bg: var(--surface-2);
}
*{margin:0;padding:0;box-sizing:border-box}
html{scroll-behavior:smooth}
body{font-family:var(--font);background:var(--bg);color:var(--text);font-size:14px;line-height:1.6;min-height:100vh;-webkit-font-smoothing:antialiased}
body::before{content:'';position:fixed;inset:0;background:radial-gradient(900px 500px at 12% -10%,var(--bg-glow-a),transparent 60%),radial-gradient(800px 500px at 95% 105%,var(--bg-glow-b),transparent 60%);pointer-events:none;z-index:0}
.container{max-width:1080px;margin:0 auto;padding:0 24px 110px;position:relative;z-index:1}

/* ---------- 顶栏 ---------- */
.site-header{position:sticky;top:0;z-index:60;display:flex;align-items:center;justify-content:space-between;gap:16px;padding:14px 0;margin-bottom:8px;background:var(--header-bg);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);border-bottom:1px solid var(--border)}
.logo{display:flex;align-items:center;gap:11px;min-width:0}
.logo-mark{width:38px;height:38px;border-radius:11px;background:linear-gradient(135deg,var(--accent),#8b6cff);display:flex;align-items:center;justify-content:center;font-size:19px;color:#fff;flex-shrink:0;box-shadow:0 6px 18px -8px rgba(91,124,250,.8)}
.logo-text{font-size:19px;font-weight:700;letter-spacing:-.02em;line-height:1.2}
.logo-sub{font-size:11.5px;color:var(--text-ter);line-height:1.3;margin-top:1px}
.header-actions{display:flex;align-items:center;gap:8px;flex-shrink:0}
.icon-btn{height:34px;min-width:34px;padding:0 11px;border-radius:var(--radius-xs);border:1px solid var(--border);background:var(--surface);color:var(--text-sec);font-size:16px;line-height:1;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;transition:border-color .15s,color .15s,background .15s}
.icon-btn:hover{border-color:var(--border-light);color:var(--text);background:var(--surface-2)}

/* ---------- 分区导航 ---------- */
.section-nav{position:sticky;top:67px;z-index:50;display:flex;gap:6px;flex-wrap:wrap;padding:10px 0 12px;margin-bottom:4px;background:linear-gradient(var(--header-bg) 70%,transparent)}
.section-nav a{font-size:12px;font-weight:500;color:var(--text-sec);text-decoration:none;padding:5px 11px;border-radius:999px;border:1px solid var(--border);background:var(--surface);transition:all .15s}
.section-nav a:hover{color:var(--accent);border-color:var(--accent);background:var(--accent-dim)}

/* ---------- 卡片与分区标题 ---------- */
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:20px 22px;box-shadow:var(--shadow-sm);scroll-margin-top:120px;transition:box-shadow .2s,border-color .2s}
.card:hover{box-shadow:var(--shadow)}
.card + .card,.card + section.card{margin-top:16px}
.section-head{display:flex;align-items:flex-start;gap:12px;margin-bottom:16px;flex-wrap:wrap}
.section-icon{width:36px;height:36px;border-radius:11px;display:grid;place-items:center;font-size:16px;flex:none;background:var(--accent-dim);color:var(--accent)}
.section-icon.green{background:var(--green-dim);color:var(--green)}
.section-title{font-size:15px;font-weight:650;letter-spacing:-.01em;line-height:1.35}
.section-sub{font-size:12px;color:var(--text-ter);margin-top:2px}
.section-head .spacer{flex:1 1 24px;min-width:8px}
.section-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-left:auto}
.card h2{font-size:13px;font-weight:600;margin-bottom:14px;letter-spacing:.02em;display:flex;align-items:center;gap:8px;color:var(--text-sec)}
.card h2 .dot{width:6px;height:6px;border-radius:50%;flex-shrink:0}
.panel-header{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-bottom:16px}
.panel-header h2{margin-bottom:0}
.panel-header .btns{display:flex;align-items:center;gap:8px;flex-wrap:wrap}

/* ---------- 表格 ---------- */
.table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--surface)}
.tbl{width:100%;border-collapse:separate;border-spacing:0;font-size:12.5px;min-width:560px}
.tbl thead th{position:sticky;top:0;background:var(--surface-2);text-align:left;font-weight:600;color:var(--text-ter);padding:9px 12px;border-bottom:1px solid var(--border);font-size:10.5px;letter-spacing:.06em;text-transform:uppercase;white-space:nowrap}
.tbl td{padding:8px 12px;border-bottom:1px solid var(--border);vertical-align:middle}
.tbl tbody tr:last-child td{border-bottom:none}
.tbl tbody tr:hover td{background:var(--surface-2)}
.tbl input,.tbl textarea,.tbl select{width:100%;padding:7px 10px;border:1px solid var(--border);border-radius:var(--radius-xs);font-size:12.5px;font-family:var(--mono);background:var(--surface);color:var(--text);transition:border-color .15s,box-shadow .15s}
.tbl textarea{min-height:72px;resize:vertical;line-height:1.45}
.tbl input:focus,.tbl textarea:focus,.tbl select:focus,.effort-row input:focus,.upstream-field input:focus,.upstream-field textarea:focus,.upstream-field select:focus,.form-group input:focus,.form-group textarea:focus,.form-group select:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-dim)}
.tbl th:last-child,.tbl td:last-child{width:64px;text-align:center;white-space:nowrap}
.tbl .btn{padding:4px 10px;font-size:11px}
#clientKeysTable th:last-child,#clientKeysTable td:last-child{width:auto;text-align:right;white-space:nowrap}
#clientKeysTable td:first-child{width:28%}
#clientKeysTable td .btn{margin-left:4px}
.empty-hint{color:var(--text-ter);font-size:12.5px;padding:22px 16px;text-align:center;background:var(--surface)}
.tbl .empty-hint{background:transparent;border:none}
#statsTable th:last-child,#dailyTable th:last-child{width:auto;text-align:left}
#statsTable td:last-child,#dailyTable td:last-child{width:auto;text-align:left;white-space:nowrap}
#statsTable td:first-child,#dailyTable td:first-child{font-weight:600;color:var(--text)}
#statsTable td:not(:first-child),#dailyTable td:not(:first-child){font-family:var(--mono);color:var(--text-sec);white-space:nowrap}
#statsTable tbody tr:last-child td,#dailyTable tbody tr:last-child td{font-weight:600;color:var(--text);background:var(--stats-total-bg);border-top:1px solid var(--border-light)}

/* ---------- 表单 ---------- */
.form-group{margin-bottom:14px}
.form-group:last-child{margin-bottom:0}
.form-group label{display:block;font-size:11.5px;font-weight:500;color:var(--text-ter);margin-bottom:5px;letter-spacing:.03em}
.form-group input,.form-group textarea,.form-group select{width:100%;padding:9px 12px;border:1px solid var(--border);border-radius:var(--radius-xs);font-size:13px;font-family:var(--mono);background:var(--surface-2);color:var(--text);transition:border-color .15s,box-shadow .15s}
.form-group .hint{font-size:11px;color:var(--text-ter);margin-top:4px;line-height:1.45}

/* ---------- 按钮 ---------- */
.btn{height:34px;padding:0 15px;border-radius:var(--radius-xs);font-size:12.5px;font-weight:600;cursor:pointer;border:1px solid transparent;transition:background .15s,color .15s,border-color .15s,transform .05s;font-family:var(--font);white-space:nowrap;display:inline-flex;align-items:center;justify-content:center;gap:6px}
.btn:active{transform:translateY(1px)}
.btn:disabled{opacity:.55;cursor:not-allowed}
.btn-lg{height:38px;padding:0 20px;font-size:13.5px}
.btn-primary{background:var(--accent);color:#fff}
.btn-primary:hover{background:var(--accent-hover)}
.btn-default{background:var(--surface);color:var(--text-sec);border-color:var(--border)}
.btn-default:hover{background:var(--surface-2);color:var(--text);border-color:var(--border-light)}
.btn-success{background:var(--green-dim);color:var(--green);border-color:transparent}
.btn-success:hover{background:var(--green);color:#fff}
.btn-warning{background:var(--orange-dim);color:var(--orange);border-color:transparent}
.btn-warning:hover{background:var(--orange);color:#fff}
.btn-danger{background:var(--red-dim);color:var(--red);border-color:transparent}
.btn-danger:hover{background:var(--red);color:#fff}
.btn-secondary{background:var(--surface);color:var(--text-sec);border-color:var(--border)}
.btn-secondary:hover{background:var(--accent-dim);color:var(--accent);border-color:var(--accent)}
.actions{display:flex;gap:8px;margin-top:14px;flex-wrap:wrap}

/* ---------- 上游卡片 ---------- */
.upstream-list{display:flex;flex-direction:column;gap:12px}
.upstream-item{border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--surface);overflow:hidden;transition:border-color .15s,box-shadow .15s}
.upstream-item:hover{border-color:var(--border-light)}
.upstream-item[open]{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-dim)}
.upstream-item summary{display:flex;align-items:center;gap:10px;padding:13px 15px;cursor:pointer;list-style:none;user-select:none;background:var(--surface-2)}
.upstream-item[open] summary{background:var(--surface)}
.upstream-item summary::-webkit-details-marker{display:none}
.upstream-item summary::before{content:'›';font-size:19px;line-height:1;color:var(--text-ter);transition:transform .18s;flex-shrink:0}
.upstream-item[open] summary::before{transform:rotate(90deg)}
.upstream-item[open] summary{border-bottom:1px solid var(--border)}
.upstream-summary-name{font-size:13.5px;font-weight:650;color:var(--text);min-width:90px;max-width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.upstream-type-badge{padding:2px 8px;border-radius:999px;font-size:10px;font-weight:600;line-height:1.6;white-space:nowrap;background:var(--accent-dim);color:var(--accent)}
.upstream-summary-url{min-width:0;flex:1;color:var(--text-ter);font-family:var(--mono);font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.upstream-summary-meta{color:var(--text-sec);background:var(--surface-3);border-radius:999px;padding:2px 9px;font-size:10.5px;white-space:nowrap}
.upstream-body{padding:16px 15px 15px}
.upstream-form-grid{display:grid;grid-template-columns:1fr 1fr;gap:13px}
.upstream-field{min-width:0}
.upstream-field.full{grid-column:1/-1}
.upstream-field label{display:block;font-size:10.5px;font-weight:600;color:var(--text-ter);margin-bottom:5px;letter-spacing:.05em;text-transform:uppercase}
.upstream-field input,.upstream-field textarea,.upstream-field select{width:100%;padding:8px 11px;border:1px solid var(--border);border-radius:var(--radius-xs);font-size:12.5px;font-family:var(--mono);background:var(--surface);color:var(--text);transition:border-color .15s,box-shadow .15s}
.upstream-field textarea{min-height:92px;resize:vertical;line-height:1.45}
.upstream-field .field-hint{margin-top:4px;color:var(--text-ter);font-size:10.5px;line-height:1.45}
.upstream-item-actions{display:flex;justify-content:flex-end;gap:8px;margin-top:14px;padding-top:13px;border-top:1px solid var(--border)}
.custom-models-row{display:flex;gap:8px}
.custom-models-row input{flex:1;min-width:0}
.custom-models-row .btn{flex:0 0 auto;align-self:flex-end;height:36px}
.upstream-empty{padding:26px;text-align:center;color:var(--text-ter);font-size:12.5px;border:1px dashed var(--border-light);border-radius:var(--radius-sm);background:var(--surface-2)}

/* ---------- 高级设置 ---------- */
.advanced-settings{margin-top:16px;border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--surface-2);overflow:hidden;transition:border-color .15s}
.advanced-settings:hover{border-color:var(--border-light)}
.advanced-settings summary{display:flex;align-items:center;gap:9px;padding:12px 15px;cursor:pointer;list-style:none;color:var(--text-sec);font-size:12.5px;font-weight:600;user-select:none}
.advanced-settings summary::-webkit-details-marker{display:none}
.advanced-settings summary::before{content:'›';font-size:18px;line-height:1;color:var(--text-ter);transition:transform .18s}
.advanced-settings[open] summary::before{transform:rotate(90deg)}
.advanced-settings[open] summary{border-bottom:1px solid var(--border)}
.advanced-summary-count{margin-left:auto;color:var(--text-ter);font-size:11px;font-weight:400}
.advanced-content{padding:14px 15px}
.advanced-hint{font-size:11px;color:var(--text-ter);margin-bottom:11px;line-height:1.5}

/* ---------- 推理力度 ---------- */
.effort-label-row,.effort-row{display:grid;grid-template-columns:minmax(110px,1fr) 26px minmax(110px,1fr) auto;gap:8px;align-items:center}
.effort-label-row{padding:0 1px 6px;color:var(--text-ter);font-size:10.5px;letter-spacing:.05em;text-transform:uppercase}
.effort-row{margin-bottom:8px}
.effort-row input{width:100%;padding:7px 10px;border:1px solid var(--border);border-radius:var(--radius-xs);font-size:12.5px;font-family:var(--mono);background:var(--surface);color:var(--text);transition:border-color .15s,box-shadow .15s}
.effort-arrow{text-align:center;color:var(--text-ter);font-family:var(--mono)}
.effort-row .btn{padding:4px 10px;font-size:11px}
.effort-empty{padding:16px 8px;color:var(--text-ter);font-size:12px;text-align:center;border:1px dashed var(--border-light);border-radius:var(--radius-xs)}
.effort-actions{margin-top:10px}
.think-row{display:flex;align-items:center;gap:10px;padding:9px 12px;background:var(--surface-2);border:1px solid var(--border);border-radius:var(--radius-xs);margin-bottom:12px;transition:border-color .15s}
.think-row:hover{border-color:var(--border-light)}
.think-row input[type="checkbox"]{width:16px;height:16px;accent-color:var(--accent);cursor:pointer}
.think-row label{font-size:13px;font-weight:500;cursor:pointer;margin:0;color:var(--text)}
.think-row .hint{font-size:11px;color:var(--text-ter);margin:0 0 0 auto;white-space:nowrap}

/* ---------- 批量测试 ---------- */
.batch-model-panel label{display:flex;align-items:center;gap:6px;margin:0;font-size:13px;font-weight:400;color:var(--text);letter-spacing:0;text-transform:none;cursor:pointer;min-width:0}
.batch-model-panel label input[type="checkbox"]{flex:none;width:16px;height:16px;margin:0;accent-color:var(--accent);cursor:pointer}
.batch-model-panel label span{min-width:0;overflow-wrap:break-word;font-family:var(--mono);font-size:12px;color:var(--text);text-transform:none}
.batch-model-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:4px 16px}

/* ---------- 统计 ---------- */
#statsContent{font-size:12.5px}
#statsContent h3{font-size:12px!important;font-weight:600!important;color:var(--text-sec)!important;letter-spacing:.04em;text-transform:uppercase;margin:14px 0 8px!important}
#statsContent hr{border:none;border-top:1px solid var(--border);margin:18px 0!important}
#statsContent table{width:100%;border-collapse:separate;border-spacing:0;margin-bottom:4px}
#statsContent table th{background:var(--surface-2)}
#statsContent table{border:1px solid var(--border);border-radius:var(--radius-sm);overflow:hidden}
#statsContent>div:first-child{border-radius:var(--radius-sm)}
.stats-header{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:12px}
.stats-header .btns{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.inline-status{font-size:11px;color:var(--text-ter);margin-left:4px}
#statsContent{overflow-x:auto}
.live-section-heading{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:0 0 8px}
.live-section-heading h3{font-size:13px;font-weight:650;margin:0}
.live-count,.live-connection{display:inline-flex;align-items:center;gap:6px;padding:2px 8px;border-radius:999px;background:var(--surface-2);color:var(--text-sec);font-size:11.5px;white-space:nowrap}
.live-connection::before{content:'';width:6px;height:6px;border-radius:50%;background:currentColor}
.live-connection[data-state="connected"]{background:var(--green-dim);color:var(--green)}
.live-connection[data-state="offline"]{background:var(--orange-dim);color:var(--orange)}
.live-requests{margin-bottom:18px}
.live-requests .tbl{min-width:0;table-layout:fixed}
.live-requests .tbl thead th{height:36px;padding-top:0;padding-bottom:0;vertical-align:middle}
.live-requests .tbl tbody tr{height:53px}
.live-requests .tbl td{padding:6px 12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.live-requests .tbl th:nth-child(1){width:24%}
.live-requests .tbl th:nth-child(2){width:16%}
.live-requests .tbl th:nth-child(3){width:22%}
.live-requests .tbl th:nth-child(4){width:16%}
.live-requests .tbl th:nth-child(5){width:12%}
.live-requests .tbl th:nth-child(6){width:10%}
.live-requests .tbl .live-mono{font-family:var(--mono);font-size:11.5px}
.live-requests .tbl .live-secondary{display:block;color:var(--text-sec);font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.live-requests .tbl .live-waiting{color:var(--orange);white-space:nowrap}
.live-requests .tbl .live-active{color:var(--green)}
.live-toggle{display:inline-flex;align-items:center;gap:6px;border:none;background:none;padding:0;margin:0;font-family:var(--font);font-size:13px;font-weight:650;color:var(--text);cursor:pointer}
.live-toggle:hover{color:var(--accent)}
.live-toggle-arrow{display:inline-block;font-size:11px;line-height:1;color:var(--text-ter);transition:transform .15s}
.live-toggle[aria-expanded="true"] .live-toggle-arrow{transform:rotate(90deg)}
.live-requests[hidden]{display:none}
.live-requests{box-sizing:content-box;height:301px;overflow-y:auto;overflow-x:auto;scrollbar-gutter:stable;overscroll-behavior:contain;overflow-anchor:none}
.live-requests .empty-hint{height:100%;display:flex;align-items:center;justify-content:center}

/* ---------- 底部操作栏 ---------- */
.action-bar{position:sticky;bottom:14px;z-index:55;display:flex;align-items:center;gap:12px;margin-top:20px;padding:11px 14px;border:1px solid var(--border);border-radius:14px;background:var(--header-bg);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);box-shadow:var(--shadow)}
.action-status{flex:1;min-width:0;font-size:12px;color:var(--text-ter);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.action-status.dirty{color:var(--orange);font-weight:600}
.action-status.dirty::before{content:'';display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--orange);margin-right:7px;vertical-align:1px}

/* ---------- Toast ---------- */
#toast{position:fixed;top:18px;left:18px;max-width:min(480px,calc(100% - 36px));overflow-wrap:anywhere;padding:12px 18px;border-radius:12px;font-size:13px;font-weight:600;color:#fff;opacity:0;transition:opacity .22s,transform .22s;z-index:999;transform:translateY(-10px);pointer-events:none;box-shadow:0 12px 30px -12px rgba(0,0,0,.5)}
#toast.success{background:rgba(22,163,74,.94)}
#toast.error{background:rgba(220,38,38,.94)}
#toast.show{opacity:1;transform:translateY(0)}

/* ---------- 页内确认弹窗 ---------- */
.confirm-dialog{margin:auto;width:min(400px,calc(100% - 32px));padding:22px;border:1px solid var(--border-light);border-radius:var(--radius);background:var(--surface);color:var(--text);box-shadow:var(--shadow)}
.confirm-dialog::backdrop{background:rgba(11,13,19,.55)}
.confirm-dialog h2{font-size:16px;margin-bottom:7px}
.confirm-dialog p{color:var(--text-sec);overflow-wrap:anywhere}
.confirm-actions{display:flex;justify-content:flex-end;flex-wrap:wrap;gap:8px;margin-top:18px}

/* ---------- 响应式 ---------- */
@media(max-width:820px){
  .container{padding:0 14px 120px}
  .logo-text{font-size:17px}
  .section-nav{top:63px}
  .upstream-form-grid{grid-template-columns:1fr}
  .upstream-field.full{grid-column:auto}
  .upstream-summary-url{display:none}
  .upstream-summary-meta{margin-left:auto}
  .action-bar{position:fixed;left:12px;right:12px;bottom:12px;margin-top:0}
  .effort-label-row,.effort-row{grid-template-columns:minmax(80px,1fr) 20px minmax(80px,1fr) auto}
}
@media(max-width:520px){
  .section-head{gap:10px}
  .section-actions{width:100%;margin-left:0}
  .section-actions .btn{flex:1}
  .tbl{min-width:520px}
}

</style>
</head>
<body>
<div class="container">
<header class="site-header">
<div class="logo">
<div class="logo-mark">⌨</div>
<div>
<div class="logo-text">LLM Gateway</div>
<div class="logo-sub">多上游 · 多协议代理网关</div>
</div>
</div>
<div class="header-actions">
<button class="theme-toggle icon-btn" onclick="toggleTheme()" title="切换主题">☀</button>
<form id="logoutForm" method="post" action="/logout" style="margin:0"><button class="icon-btn" type="submit" title="退出登录" style="font-size:12px;font-weight:600">退出</button></form>
</div>
</header>

<nav class="section-nav" aria-label="分区导航">
<a href="#sec-stats">统计</a>
<a href="#sec-upstreams">上游配置</a>
<a href="#sec-aliases">模型映射</a>
<a href="#sec-keys">API 密钥</a>
<a href="#sec-proxies">代理出口</a>
</nav>

<section class="card" id="sec-stats">
<div class="section-head">
<div class="section-icon green">▦</div>
<div>
<div class="section-title">Token 统计</div>
<div class="section-sub">正在处理的请求、今日明细与最近 7 天统计</div>
</div>
<div class="spacer"></div>
<div class="section-actions">
<span id="eventsStatus" class="live-connection" role="status">连接中…</span>
<button class="btn btn-default" onclick="reloadConfig()">刷新配置</button>
<button class="btn btn-danger" onclick="resetStats(this)">清空统计</button>
</div>
</div>
<div class="live-section-heading">
<button type="button" class="live-toggle" id="activeRequestsToggle" aria-expanded="true" aria-controls="activeRequestsContent" onclick="toggleActiveRequests()"><span class="live-toggle-arrow" aria-hidden="true">▸</span><span>正在处理的请求</span></button><span id="activeRequestCount" class="live-count">—</span>
</div>
<div id="activeRequestsContent" class="table-wrap live-requests" tabindex="0" role="region" aria-label="正在处理的请求"><div class="empty-hint">正在订阅请求…</div></div>
<div id="statsContent"><div class="empty-hint">加载中...</div></div>
</section>

<section class="card" id="sec-upstreams">
<div class="section-head">
<div class="section-icon green">⇄</div>
<div>
<div class="section-title">多上游配置</div>
<div class="section-sub">按名称管理上游，支持多 Key、Key 使用模式与自定义模型</div>
</div>
<div class="spacer"></div>
<div class="section-actions">
<button class="btn btn-default" onclick="addUpstreamRow()">添加上游</button>
</div>
</div>
<div class="upstream-list" id="upstreamList"></div>
</section>

<section class="card" id="sec-aliases">
<div class="section-head">
<div class="section-icon">◇</div>
<div>
<div class="section-title">模型映射</div>
<div class="section-sub">客户端请求名 → 上游 → 实际模型 → 代理出口</div>
</div>
<div class="spacer"></div>
<div class="section-actions">
<button class="btn btn-default" onclick="addAliasRow()">添加别名</button>
</div>
</div>
<div class="table-wrap">
<table class="tbl" id="aliasTable">
<thead><tr><th style="width:22%">别名（客户端请求名）</th><th>上游</th><th>模型</th><th>代理出口</th><th></th></tr></thead>
<tbody></tbody>
</table>
</div>
<details class="advanced-settings" id="reasoningEffortDetails">
<summary><span>高级设置 · 推理力度映射</span><span class="advanced-summary-count" id="effortSummary">未配置 · 原值透传</span></summary>
<div class="advanced-content">
<div class="advanced-hint">将客户端传入的 reasoning_effort 映射为上游支持的值；未配置的值保持原样。</div>
<div class="effort-label-row"><span>请求值</span><span></span><span>上游值</span><span></span></div>
<div id="effortList"></div>
<div class="effort-actions"><button class="btn btn-primary" onclick="addEffortRow()">添加映射</button></div>
</div>
</details>
</section>

<section class="card" id="sec-keys">
<div class="section-head">
<div class="section-icon">⚿</div>
<div>
<div class="section-title">客户端 API 密钥</div>
<div class="section-sub">设置后 /v1/* 请求必须携带密钥（Authorization: Bearer 或 x-api-key）；留空则保持开放访问</div>
</div>
<div class="spacer"></div>
<div class="section-actions">
<button class="btn btn-default" onclick="addClientKeyRow()">生成密钥</button>
<button class="btn btn-default" onclick="addCustomClientKeyRow()">添加自定义密钥</button>
</div>
</div>
<div class="table-wrap">
<table class="tbl" id="clientKeysTable">
<thead><tr><th>名称</th><th>密钥</th><th></th></tr></thead>
<tbody></tbody>
</table>
</div>
</section>

<section class="card" id="sec-proxies">
<div class="section-head">
<div class="section-icon">⇢</div>
<div>
<div class="section-title">SOCKS5 代理出口</div>
<div class="section-sub">同一地址可配置多个用户名以区分出口，供模型映射引用</div>
</div>
<div class="spacer"></div>
<div class="section-actions">
<button class="btn btn-default" onclick="addSocks5Row()">添加代理</button>
</div>
</div>
<div class="table-wrap">
<table class="tbl" id="socks5Table">
<thead><tr><th style="width:24%">名称</th><th style="width:30%">地址</th><th style="width:18%">用户名</th><th style="width:18%">密码</th><th></th></tr></thead>
<tbody></tbody>
</table>
</div>
</section>

<div class="action-bar">
<span class="action-status" id="dirtyHint">修改配置后点击保存才会生效</span>
<button class="btn btn-primary btn-lg" onclick="saveConfig()">保存全部</button>
</div>
</div>
<div id="toast" role="status" aria-atomic="true"></div>
<dialog class="confirm-dialog" id="confirmDialog" aria-labelledby="confirmTitle" aria-describedby="confirmDescription">
<form method="dialog">
<h2 id="confirmTitle"></h2>
<p id="confirmDescription"></p>
<div class="confirm-actions">
<button class="btn btn-default" value="cancel" autofocus>取消</button>
<button class="btn btn-danger" value="confirm" id="confirmAction"></button>
</div>
</form>
</dialog>

<script>
let aliasData={},effortData={},modelListByUpstream={},upstreamData={},socks5Data=[],clientKeysData=[];
// 未保存修改提示：配置区有输入时点亮底部状态，保存/加载后清除；离开页面前提醒。
let configDirty=false;
function markConfigDirty(){if(configDirty)return;configDirty=true;const el=document.getElementById('dirtyHint');if(el){el.textContent='有未保存的修改，点击右侧按钮保存';el.classList.add('dirty')}}
function clearConfigDirty(){configDirty=false;const el=document.getElementById('dirtyHint');if(el){el.textContent='所有修改已保存';el.classList.remove('dirty')}}
document.addEventListener('input',e=>{if(e.target.closest&&e.target.closest('#sec-upstreams,#sec-aliases,#sec-keys,#sec-proxies'))markConfigDirty()});
document.addEventListener('change',e=>{if(e.target.closest&&e.target.closest('#sec-upstreams,#sec-aliases,#sec-keys,#sec-proxies'))markConfigDirty()});
window.addEventListener('beforeunload',e=>{if(configDirty){e.preventDefault();e.returnValue=''}});
document.getElementById('logoutForm').addEventListener('submit',async event=>{
  if(!configDirty)return;
  event.preventDefault();
  const form=event.currentTarget;
  if(!await askConfirmation('退出登录？','退出后，未保存的配置修改会丢失。','放弃修改并退出'))return;
  configDirty=false;
  form.submit();
});
function toggleTheme(){const d=document.documentElement;const cur=d.getAttribute('data-theme');const next=cur==='dark'?null:'dark';if(next)d.setAttribute('data-theme',next);else d.removeAttribute('data-theme');localStorage.setItem('theme',next||'light');document.querySelector('.theme-toggle').textContent=next==='dark'?'🌙':'☀'}
(function(){const t=localStorage.getItem('theme');if(t==='dark'){document.documentElement.setAttribute('data-theme','dark');document.addEventListener('DOMContentLoaded',()=>{const b=document.querySelector('.theme-toggle');if(b)b.textContent='🌙'})}})();
let lastAdminRequest=Date.now();
let adminSessionProbe=null;
function checkAdminSession(){
  if(!document.body.hasAttribute('data-session'))return Promise.resolve('valid');
  if(!adminSessionProbe){
    const ctrl=new AbortController();
    const timeout=setTimeout(()=>ctrl.abort(),5000);
    adminSessionProbe=fetch('/api/session',{cache:'no-store',redirect:'error',signal:ctrl.signal}).then(response=>{
      if(response.status===204)return 'valid';
      if(response.status===401&&response.headers.get('X-LLM2API-Session')==='invalid')return 'invalid';
      return 'unknown';
    }).catch(()=> 'unknown').finally(()=>{
      clearTimeout(timeout);
      adminSessionProbe=null;
    });
  }
  return adminSessionProbe;
}
async function adminFetch(url,options,onExpired){
  lastAdminRequest=Date.now();
  const response=await fetch(url,options);
  if(response.redirected){
    if(new URL(response.url).pathname==='/login'){
      if(await checkAdminSession()==='invalid'){
        onExpired?.();
        window.location.assign('/login');
        throw new Error('登录已过期，请重新登录');
      }
      throw new Error('管理请求未通过登录校验，请重试');
    }
    throw new Error('管理接口返回了非预期的重定向');
  }
  return response;
}
// 仅在实际操作时续期，合并连续输入，空闲标签页不会定时发请求。
if(document.body.hasAttribute('data-session')){
  const recordActivity=event=>{
    if(!event.isTrusted||document.hidden||Date.now()-lastAdminRequest<60000)return;
    adminFetch('/api/session',{method:'POST'}).catch(()=>{});
  };
  for(const name of ['pointerdown','keydown','input','wheel','touchmove']){
    document.addEventListener(name,recordActivity,{passive:true,capture:true});
  }
}
async function reloadConfig(){
  try{
    const r=await adminFetch('/api/reload',{method:'POST'});
    const d=await r.json().catch(()=>null);
    if(!r.ok||d?.status!=='ok')throw new Error(d?.error||'HTTP '+r.status);
    showToast('配置已重载，模型 '+d.models+' 个','success');
    loadConfig();
  }catch(e){showToast('配置重载失败: '+e.message,'error')}
}
function apiTypeSelectHtml(selected){const v=selected||'openai';return '<select data-field="api_type" onchange="onUpstreamTypeChange(this)"><option value="openai"'+(v==='openai'?' selected':'')+'>OpenAI</option><option value="anthropic"'+(v==='anthropic'?' selected':'')+'>Anthropic</option><option value="openai-responses"'+(v==='openai-responses'?' selected':'')+'>Responses</option></select>'}
function upstreamTypeLabel(value){if(value==='anthropic')return 'Anthropic';if(value==='openai-responses')return 'Responses';return 'OpenAI'}
function nonEmptyLineCount(value){return String(value||'').split(/\r?\n/).map(s=>s.trim()).filter(Boolean).length}
function customModelCount(value){return String(value||'').split(',').map(s=>s.trim()).filter(Boolean).length}
function keyModeHtml(value){const roundRobin=value==='round_robin';return '<select data-field="key_mode"><option value=""'+(!roundRobin?' selected':'')+'>故障后切换（默认）</option><option value="round_robin"'+(roundRobin?' selected':'')+'>顺序循环</option></select>'} function responsesReasoningFormatHtml(value){const legacy=['reasoning_effort','legacy','legacy_reasoning_effort'].includes(value);return '<select data-field="responses_reasoning_format"><option value=""'+(!legacy?' selected':'')+'>标准 reasoning.effort</option><option value="legacy_reasoning_effort"'+(legacy?' selected':'')+'>兼容 reasoning_effort</option></select>'}
function upstreamCardHtml(name,up,expanded){up=up||{};const apiType=up.api_type||'openai';const baseURL=up.base_url||'';const apiKey=up.api_key||'';const customModels=(up.custom_models||[]).join(',');const keyCount=nonEmptyLineCount(apiKey);const modelCount=(up.custom_models||[]).length;let h='<details class="upstream-item" data-original-name="'+esc(name||'')+'"'+(expanded?' open':'')+'>';h+='<summary><span class="upstream-summary-name">'+esc(name||'未命名上游')+'</span><span class="upstream-type-badge">'+upstreamTypeLabel(apiType)+'</span><span class="upstream-summary-url">'+esc(baseURL||'尚未配置 Base URL')+'</span><span class="upstream-summary-meta">'+keyCount+' Key · '+modelCount+' 模型</span></summary>';h+='<div class="upstream-body"><div class="upstream-form-grid">';h+='<div class="upstream-field"><label>名称</label><input value="'+esc(name||'')+'" data-field="name" placeholder="例如: main" oninput="updateUpstreamCardSummary(this)" onchange="syncUpstreamOptions()"></div>';h+='<div class="upstream-field"><label>接口类型</label>'+apiTypeSelectHtml(apiType)+'</div>';h+='<div class="upstream-field full"><label>Base URL</label><input value="'+esc(baseURL)+'" data-field="base_url" placeholder="https://example.com/v1" oninput="updateUpstreamCardSummary(this)" onchange="syncUpstreamOptions()"></div>';h+='<div class="upstream-field full"><label>API Key（每行一个）</label><textarea data-field="api_key" placeholder="每行填写一个 API Key" oninput="updateUpstreamCardSummary(this)">'+esc(apiKey)+'</textarea><div class="field-hint">支持填写多个 Key，默认固定使用当前 Key，失败时自动切换到下一把。</div><div class="field-hint"><button type="button" class="btn btn-secondary" onclick="dedupeUpstreamKeys(this)">删除重复 Key</button> <span class="key-dedupe-result" role="status"></span></div></div>';h+='<div class="upstream-field full"><label>Key 使用模式</label>'+keyModeHtml(up.key_mode||'')+'<div class="field-hint">故障后切换（默认）：固定使用当前 Key，只有它失败（401/402/429/5xx）才切到下一把；顺序循环：每个请求依次使用下一把 Key。</div></div>';h+='<div class="upstream-field full"><label>自定义模型</label><div class="custom-models-row"><input value="'+esc(customModels)+'" data-field="custom_models" placeholder="model-a, model-b" oninput="updateUpstreamCardSummary(this)" onchange="syncUpstreamOptions()"><button type="button" class="btn btn-secondary" onclick="fetchUpstreamModels(this)">获取模型列表</button></div><div class="field-hint">多个模型使用英文逗号分隔；点"获取模型列表"从上游 /models 实时拉取并填入；填入后启动/刷新不再自动拉取。</div>'+modelTestHtml(up.custom_models)+'</div>';h+='<div class="upstream-field full responses-format-field"'+(apiType==='openai-responses'?'':' style="display:none"')+'><label>Responses 推理参数格式</label>'+responsesReasoningFormatHtml(up.responses_reasoning_format||'')+'</div>';h+='<div class="upstream-field full auto-cache-field"'+(apiType==='anthropic'?'':' style="display:none"')+'><label style="display:flex;align-items:center;justify-content:flex-start;gap:8px;margin:0;cursor:pointer;font-size:13px;font-weight:400;color:var(--text);text-transform:none;letter-spacing:0"><input type="checkbox" data-field="disable_anthropic_auto_cache" style="flex:none;width:16px;height:16px;margin:0;accent-color:var(--accent);cursor:pointer"'+(up.disable_anthropic_auto_cache?' checked':'')+'><span>关闭 Anthropic 自动 Prompt Caching</span></label><div class="field-hint">默认启用：网关自动注入 cache_control 断点（tools 末尾 + system 末尾 + 对话末尾），大幅降低多轮对话输入费用与延迟。勾选后不注入，由客户端自行管理缓存断点。</div></div>';h+='</div><div class="upstream-item-actions"><button class="btn btn-danger" onclick="delUpstream(this)">删除此上游</button></div></div></details>';return h}
function modelTestHtml(models){return '<div class="field-hint">使用当前未保存配置（含 SOCKS5 代理表）测试，每次请求最长 60 秒、限制 256 输出 Token（取决于上游支持），可能产生费用；不验证图片/工具能力。“测试模型”用第一个 Key 检查文本回复；“验证全部 Key”用所选模型为每个 Key 各发一次请求（同时 3 个），完成后可按错误类型勾选删除 Key（可撤销，需保存后生效）；两者都走下方所选出口。“测试全部出口”用第一个 Key 依次经直连和每个代理请求所选模型，比较可用性与速度。</div><div class="custom-models-row" style="margin-top:8px;flex-wrap:wrap"><select data-field="test_proxy" aria-label="测试出口" style="flex:1 1 240px;min-width:0" onfocus="refreshTestProxies(this)">'+testProxyOptionsHtml('')+'</select><button type="button" class="btn btn-secondary" onclick="testUpstreamExits(this)">测试全部出口</button></div><div class="proxy-test-result field-hint" style="max-height:320px;overflow:auto;overflow-wrap:anywhere"></div><div class="field-hint">OpenAI 输出限制参数：<select data-field="test_token_parameter" aria-label="OpenAI 输出限制参数"><option value="max_tokens">max_tokens（通用兼容）</option><option value="max_completion_tokens">max_completion_tokens（新版 OpenAI / 推理模型）</option></select>仅 OpenAI 类型生效；若上游提示参数不支持，可切换后重试。</div><div class="custom-models-row" style="margin-top:8px;flex-wrap:wrap"><select data-field="model_test" aria-label="选择待测模型" style="flex:1 1 240px;min-width:0" onfocus="refreshTestModels(this)">'+testModelOptionsHtml(models)+'</select><button type="button" class="btn btn-secondary" onclick="testUpstreamModel(this)">测试模型</button><button type="button" class="btn btn-secondary" onclick="checkUpstreamKeys(this)">验证全部 Key</button><button type="button" class="btn btn-secondary" onclick="batchTestModels(this)">批量测试模型</button></div><div class="model-test-result field-hint" role="status" aria-live="polite" style="white-space:pre-wrap;overflow-wrap:anywhere"></div><div class="key-check-result field-hint" style="max-height:320px;overflow:auto;overflow-wrap:anywhere"></div><div class="batch-model-result field-hint" style="max-height:400px;overflow:auto;overflow-wrap:anywhere"></div>'}
// Natural, case-insensitive order so "model-2" sorts before "model-10".
const modelNameCollator=new Intl.Collator(undefined,{numeric:true,sensitivity:'base'});
// Keeps the first occurrence of each key; blank lines and order are preserved. Form-only, with undo.
function dedupeKeyLines(raw){const seen=new Set();let removed=0;const lines=String(raw||'').split(/\r\n|\r|\n/).filter(line=>{const k=line.trim();if(!k)return true;if(seen.has(k)){removed++;return false}seen.add(k);return true});return {value:lines.join('\n'),removed}}
function dedupeUpstreamKeys(btn){const card=btn.closest('.upstream-item');const input=card&&card.querySelector('[data-field="api_key"]');const note=card&&card.querySelector('.key-dedupe-result');if(!input||!note)return;const before=input.value;const r=dedupeKeyLines(before);note.textContent='';if(!r.removed){note.textContent='没有重复的 Key';return}input.value=r.value;updateUpstreamCardSummary(input);const after=input.value;note.append('已删除 '+r.removed+' 个重复 Key（保留首次出现），点击底部“保存全部”后生效。');const undo=document.createElement('button');undo.type='button';undo.className='btn btn-secondary';undo.style.marginLeft='8px';undo.textContent='撤销';undo.onclick=()=>{if(input.value!==after){note.textContent='Key 已被修改，无法撤销。';return}input.value=before;updateUpstreamCardSummary(input);note.textContent='已撤销，恢复 '+r.removed+' 个重复 Key。'};note.append(undo)}
// Test exits come from the current (possibly unsaved) SOCKS5 table; the option value is the proxy addr, '' means direct.
// Same as Go socks5ProxyRef: proxies sharing an address are told apart by username.
function proxyRef(p){return p.username?p.username+'@'+p.addr:p.addr}
function proxyLabel(p){return p?(p.name?p.name+' ('+proxyRef(p)+')':proxyRef(p)):'直连'}
function currentSocks5List(){const seen=new Set();return (readSocks5Table()||socks5Data).filter(p=>p&&p.addr&&!seen.has(proxyRef(p))&&seen.add(proxyRef(p)))}
function testProxyOptionsHtml(selected){let h='<option value="">直连</option>';for(const p of currentSocks5List())h+='<option value="'+esc(proxyRef(p))+'"'+(proxyRef(p)===selected?' selected':'')+'>'+esc(proxyLabel(p))+'</option>';return h}
function refreshTestProxies(sel){const v=sel.value;sel.innerHTML=testProxyOptionsHtml(v);sel.value=[...sel.options].some(o=>o.value===v)?v:''}
// Returns null for direct, the proxy object for a listed exit, or undefined when the chosen exit was removed from the table.
function selectedTestProxy(card){const sel=card.querySelector('[data-field="test_proxy"]');const ref=sel?sel.value:'';if(!ref)return null;return currentSocks5List().find(p=>proxyRef(p)===ref)}
async function testUpstreamExits(btn){if(btn._abort){btn._abort.abort();return}const card=btn.closest('.upstream-item');const value=field=>(card.querySelector('[data-field="'+field+'"]')||{}).value||'';const box=card.querySelector('.proxy-test-result');const model=value('model_test').trim(),baseURL=value('base_url').trim();box.textContent='';const summary=document.createElement('div');summary.setAttribute('role','status');box.append(summary);if(!baseURL||!model){summary.textContent='请先填写 Base URL 并选择待测模型';return}const exits=[null,...currentSocks5List()];const body={base_url:baseURL,api_key:value('api_key'),api_type:value('api_type'),model:model,token_limit_parameter:value('test_token_parameter')};const controller=new AbortController();btn._abort=controller;btn.textContent='停止测试';const results=exits.map(p=>({p,state:'pending'}));const rows=results.map(()=>{const row=document.createElement('div');box.append(row);return row});const render=(i)=>{const r=results[i],row=rows[i];row.textContent='';const label=document.createElement('span');const map={pending:['…','测试中',''],ok:['✓','可用','var(--green)'],blocked:['!','上游拒绝','var(--orange)'],proxy:['✗','代理不可用','var(--red)'],fail:['?','失败',''],stopped:['–','已停止','']};const s=map[r.state];label.textContent=s[0]+' '+s[1];if(s[2])label.style.color=s[2];row.append(proxyLabel(r.p)+' · ',label,r.msg?' · '+r.msg:'')};results.forEach((_,i)=>render(i));let done=0;const update=final=>{const ok=results.filter(r=>r.state==='ok').sort((a,b)=>a.ms-b.ms);summary.textContent=(final?(controller.signal.aborted?'测试已停止':'测试完成'):'测试中 '+done+'/'+exits.length)+' · '+model+'：可用 '+ok.length+'/'+exits.length+(ok.length?' · 最快 '+proxyLabel(ok[0].p)+' '+ok[0].ms+' ms':'')};update(false);let next=0;const worker=async()=>{while(next<results.length){const i=next++,r=results[i];if(controller.signal.aborted){r.state='stopped'}else{const req=new AbortController(),stop=()=>req.abort();controller.signal.addEventListener('abort',stop);const timer=setTimeout(stop,65000);try{const resp=await adminFetch('/api/upstream/test',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(Object.assign({},body,{proxy:r.p})),signal:req.signal},()=>controller.abort());if(!resp.ok)throw new Error((await resp.text()).trim());const d=await resp.json();r.ms=d.latency_ms;if(d.success){r.state='ok';r.msg=d.latency_ms+' ms'+(d.ttfb_ms!=null?'（首字节 '+d.ttfb_ms+' ms）':'')}else if(d.proxy_error){r.state='proxy';r.msg=d.error}else if(d.status_code){r.state='blocked';r.msg=d.latency_ms+' ms · '+d.error}else{r.state='fail';r.msg=d.error}}catch(e){if(e.name==='AbortError'&&controller.signal.aborted)r.state='stopped';else{r.state='fail';r.msg=e.name==='AbortError'?'请求超时':e.message}}finally{clearTimeout(timer);controller.signal.removeEventListener('abort',stop)}}done++;render(i);update(false)}};try{await Promise.all(Array.from({length:results.length},worker))}finally{btn._abort=null;btn.textContent='测试全部出口';update(true);const ok=results.map((r,i)=>[r,i]).filter(([r])=>r.state==='ok').sort((a,b)=>a[0].ms-b[0].ms);if(ok.length){const sel=card.querySelector('[data-field="test_proxy"]');const pick=document.createElement('button');pick.type='button';pick.className='btn btn-secondary';pick.style.marginLeft='8px';pick.textContent='选用最快出口';pick.onclick=()=>{if(!sel)return;refreshTestProxies(sel);const ref=ok[0][0].p?proxyRef(ok[0][0].p):'';if(![...sel.options].some(o=>o.value===ref)){pick.textContent='该出口已不在代理表中';return}sel.value=ref;pick.textContent='已选用 '+proxyLabel(ok[0][0].p)};summary.append(pick)}}}
function testModelOptionsHtml(models){const list=Array.from(new Set((Array.isArray(models)?models:String(models||'').split(',')).map(s=>String(s).trim()).filter(Boolean))).sort(modelNameCollator.compare);return list.length?list.map(m=>'<option value="'+esc(m)+'">'+esc(m)+'</option>').join(''):'<option value="">（请先填写自定义模型）</option>'}
function refreshTestModels(sel){const card=sel.closest('.upstream-item');const input=card&&card.querySelector('[data-field="custom_models"]');const value=sel.value;sel.innerHTML=testModelOptionsHtml(input?input.value:'');if([...sel.options].some(o=>o.value===value))sel.value=value}
async function testUpstreamModel(btn){const card=btn.closest('.upstream-item');const value=field=>(card.querySelector('[data-field="'+field+'"]')||{}).value||'';const model=value('model_test').trim();const result=card.querySelector('.model-test-result');if(!model||!value('base_url').trim()){result.textContent='请先填写 Base URL 并选择待测模型';return}const exit=selectedTestProxy(card);if(exit===undefined){result.textContent='所选代理出口已不在代理表中，请重新选择';return}const body={base_url:value('base_url').trim(),api_key:value('api_key'),api_type:value('api_type'),model:model,token_limit_parameter:value('test_token_parameter'),proxy:exit};btn.disabled=true;btn.textContent='测试中…';result.textContent='正在测试 '+model+'（'+proxyLabel(exit)+'，使用点击时的配置）…';const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),65000);try{const r=await adminFetch('/api/upstream/test',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),signal:controller.signal});if(!r.ok)throw new Error(await r.text());const d=await r.json();result.textContent=(d.success?'✓ 测试通过':'✗ 测试失败')+' · '+model+' · '+proxyLabel(exit)+' · '+d.latency_ms+' ms'+(d.status_code?' · HTTP '+d.status_code:'')+'\n'+(d.success?d.reply:d.error)}catch(e){result.textContent='✗ '+model+'：'+(e.name==='AbortError'?'测试超时':e.message)}finally{clearTimeout(timer);btn.disabled=false;btn.textContent='测试模型'}}
const KEY_STATUS={pending:['…','验证中',''],valid:['✓','有效','var(--green)'],invalid:['✗','无效或无权限','var(--red)'],limited:['!','限流或余额不足','var(--orange)'],unknown:['?','无法确定',''],stopped:['–','已停止','']};
function maskKey(k){return k.length>12?k.slice(0,6)+'…'+k.slice(-4):k.slice(0,2)+'…'}
function parseKeyLines(raw){const seen=new Set(),items=[];let dup=0;String(raw||'').split(/\r\n|\r|\n/).forEach((line,i)=>{const k=line.trim();if(!k)return;if(seen.has(k)){dup++;return}seen.add(k);items.push({key:k,line:i+1})});return {items,dup}}
function setKeyRow(row,item,status,msg){const s=KEY_STATUS[status];row.textContent='';const label=document.createElement('span');label.textContent=s[0]+' '+s[1];if(s[2])label.style.color=s[2];row.append('第 '+item.line+' 行 '+maskKey(item.key)+' · ',label,msg?' · '+msg:'')}
async function checkUpstreamKeys(btn){if(btn._abort){btn._abort.abort();return}const card=btn.closest('.upstream-item');const value=field=>(card.querySelector('[data-field="'+field+'"]')||{}).value||'';const box=card.querySelector('.key-check-result');const model=value('model_test').trim(),baseURL=value('base_url').trim(),apiType=value('api_type'),tokenParam=value('test_token_parameter');const {items,dup}=parseKeyLines(value('api_key'));box.textContent='';const summary=document.createElement('div');summary.setAttribute('role','status');box.append(summary);if(!baseURL||!model){summary.textContent='请先填写 Base URL 并选择待测模型';return}if(!items.length){summary.textContent='请先填写 API Key';return}const exit=selectedTestProxy(card);if(exit===undefined){summary.textContent='所选代理出口已不在代理表中，请重新选择';return}const controller=new AbortController();btn._abort=controller;btn.textContent='停止验证';const counts={valid:0,invalid:0,limited:0,unknown:0,stopped:0};const failed={};let done=0;const update=final=>{summary.textContent=(final?(controller.signal.aborted?'验证已停止':'验证完成'):'验证中 '+done+'/'+items.length)+' · '+model+' · '+proxyLabel(exit)+'：有效 '+counts.valid+' · 无效 '+counts.invalid+' · 受限 '+counts.limited+' · 无法确定 '+counts.unknown+(counts.stopped?' · 已停止 '+counts.stopped:'')+(dup?' · 跳过重复 '+dup:'')};const rows=items.map(item=>{const row=document.createElement('div');setKeyRow(row,item,'pending','');box.append(row);return row});update(false);let next=0;const worker=async()=>{while(next<items.length){const i=next++,item=items[i];let status='unknown',msg='',group='';if(controller.signal.aborted){status='stopped'}else{const req=new AbortController(),stop=()=>req.abort();controller.signal.addEventListener('abort',stop);const timer=setTimeout(stop,65000);try{const r=await adminFetch('/api/upstream/test',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({base_url:baseURL,api_key:item.key,api_type:apiType,model:model,token_limit_parameter:tokenParam,proxy:exit}),signal:req.signal},()=>controller.abort());if(!r.ok)throw new Error((await r.text()).trim());const d=await r.json();status=['valid','invalid','limited'].includes(d.key_status)?d.key_status:'unknown';msg=d.latency_ms+' ms'+(status==='valid'&&d.status_code?' · HTTP '+d.status_code:'')+(status!=='valid'&&d.error?' · '+d.error:'');if(status!=='valid')group=keyErrorGroup(d.status_code,d.error_code)}catch(e){if(e.name==='AbortError'&&controller.signal.aborted)status='stopped';else{msg=e.name==='AbortError'?'请求超时':e.message;group=e.name==='AbortError'?'请求超时':'请求失败'}}finally{clearTimeout(timer);controller.signal.removeEventListener('abort',stop)}}counts[status]++;if(group)(failed[group]=failed[group]||[]).push(item.key);done++;setKeyRow(rows[i],item,status,msg);update(false)}};try{await Promise.all(Array.from({length:Math.min(3,items.length)},worker))}finally{btn._abort=null;btn.textContent='验证全部 Key';update(true);renderKeyCleanup(card,failed,box)}}
function keyErrorGroup(status,code){return (status?'HTTP '+status:'无 HTTP 响应')+(code?' · '+code:'')}
function removeKeyLines(raw,keys){const drop=new Set(keys);return String(raw||'').split(/\r\n|\r|\n/).filter(line=>!drop.has(line.trim())).join('\n')}
// Lists failed keys grouped by HTTP status + upstream error code; nothing is removed until the user selects groups. Changes the form only (save to apply), with undo.
function renderKeyCleanup(card,failed,box){const input=card.querySelector('[data-field="api_key"]');const groups=Object.keys(failed).sort();if(!input||!groups.length)return;const panel=document.createElement('div');panel.style.cssText='margin:6px 0;padding:8px;border:1px solid var(--border);border-radius:8px';const title=document.createElement('div');title.textContent='按错误类型删除 Key（勾选后删除，只改表单，点击底部“保存全部”后生效）：';panel.append(title);const boxes=groups.map(g=>{const label=document.createElement('label');label.style.cssText='display:block;margin:4px 0;cursor:pointer';const cb=document.createElement('input');cb.type='checkbox';cb.value=g;label.append(cb,' '+g+'（'+failed[g].length+' 个）');panel.append(label);return cb});const actions=document.createElement('div');actions.style.marginTop='6px';const del=document.createElement('button');del.type='button';del.className='btn btn-danger';del.textContent='删除选中的 Key';const note=document.createElement('span');note.style.marginLeft='8px';del.onclick=()=>{const picked=boxes.filter(b=>b.checked&&!b.disabled);if(!picked.length){note.textContent='请先勾选要删除的错误类型';return}const keys=picked.flatMap(b=>failed[b.value]);const before=input.value;const after=removeKeyLines(before,keys);input.value=after;updateUpstreamCardSummary(input);picked.forEach(b=>{b.disabled=true});note.textContent='已从表单删除 '+keys.length+' 个 Key（'+picked.map(b=>b.value).join('、')+'）。';const undo=document.createElement('button');undo.type='button';undo.className='btn btn-secondary';undo.style.marginLeft='8px';undo.textContent='撤销';undo.onclick=()=>{if(input.value!==after){note.textContent='Key 已被修改，无法撤销。';undo.remove();return}input.value=before;updateUpstreamCardSummary(input);picked.forEach(b=>{b.disabled=false});note.textContent='已撤销，恢复 '+keys.length+' 个 Key。';undo.remove()};note.append(undo)};actions.append(del,note);panel.append(actions);box.insertBefore(panel,box.children[1]||null)}
async function batchTestModels(btn){const card=btn.closest('.upstream-item');const value=field=>(card.querySelector('[data-field="'+field+'"]')||{}).value||'';const box=card.querySelector('.batch-model-result');if(box.querySelector('.batch-model-panel')){const sb=box.querySelector('.batch-model-panel button');if(sb&&sb._abort)sb._abort.abort();box.textContent='';btn.textContent='批量测试模型';return}btn.textContent='收起批量测试';const baseURL=value('base_url').trim();const apiKey=value('api_key');const apiType=value('api_type');const tokenParam=value('test_token_parameter');const modelsRaw=value('custom_models');const models=Array.from(new Set(String(modelsRaw||'').split(',').map(s=>s.trim()).filter(Boolean))).sort(modelNameCollator.compare);box.textContent='';const failHint=t=>{box.textContent=t;btn.textContent='批量测试模型'};if(!baseURL){failHint('请先填写 Base URL');return}if(!models.length){failHint('请先填写自定义模型');return}const exit=selectedTestProxy(card);if(exit===undefined){failHint('所选代理出口已不在代理表中，请重新选择');return}const panel=document.createElement('div');panel.className='batch-model-panel';panel.style.cssText='margin-top:8px;padding:12px;border:1px solid var(--border);border-radius:8px;background:var(--surface-2)';const header=document.createElement('div');header.style.cssText='font-size:13px;margin-bottom:10px;color:var(--text)';header.innerHTML='<b>选择要测试的模型</b> <span style="color:var(--text-ter)">（使用第一个 Key，走所选出口）</span>';panel.append(header);const selAll=document.createElement('label');selAll.style.cssText='margin-bottom:8px;padding-bottom:8px;border-bottom:1px solid var(--border);font-weight:600';const selAllCb=document.createElement('input');selAllCb.type='checkbox';selAllCb.checked=true;selAllCb.onchange=()=>cbs.forEach(c=>c.checked=selAllCb.checked);const selAllTxt=document.createElement('span');selAllTxt.textContent='全选 / 取消全选（共 '+models.length+' 个）';selAllTxt.style.fontFamily='var(--font)';selAll.append(selAllCb,selAllTxt);panel.append(selAll);const grid=document.createElement('div');grid.className='batch-model-grid';const cbs=models.map(m=>{const label=document.createElement('label');label.title=m;const cb=document.createElement('input');cb.type='checkbox';cb.value=m;cb.checked=true;const txt=document.createElement('span');txt.textContent=m;label.append(cb,txt);grid.append(label);return cb});panel.append(grid);const actions=document.createElement('div');actions.style.cssText='margin-top:12px;padding-top:10px;border-top:1px solid var(--border);display:flex;gap:8px;align-items:center;flex-wrap:wrap';const startBtn=document.createElement('button');startBtn.type='button';startBtn.className='btn btn-secondary';startBtn.textContent='开始测试';const statusSpan=document.createElement('span');actions.append(startBtn,statusSpan);panel.append(actions);const resultBox=document.createElement('div');resultBox.style.cssText='margin-top:8px';panel.append(resultBox);box.append(panel);startBtn.onclick=async()=>{const selected=cbs.filter(c=>c.checked).map(c=>c.value);if(!selected.length){statusSpan.textContent='请至少选择一个模型';return}if(startBtn._abort){startBtn._abort.abort();return}const controller=new AbortController();startBtn._abort=controller;startBtn.textContent='停止测试';cbs.forEach(c=>c.disabled=true);resultBox.innerHTML='';const summary=document.createElement('div');summary.setAttribute('role','status');summary.style.fontWeight='600';resultBox.append(summary);const results=selected.map(m=>({model:m,state:'pending',ms:0,ttfb:0,msg:''}));const rows=results.map(r=>{const row=document.createElement('div');row.style.cssText='padding:3px 0;font-size:13px;overflow-wrap:anywhere';resultBox.append(row);return row});const renderRow=(i)=>{const r=results[i],row=rows[i];const map={pending:['…','测试中',''],ok:['✓','可用','var(--green)'],fail:['✗','不可用','var(--red)'],limited:['!','受限','var(--orange)'],stopped:['–','已停止','']};const s=map[r.state]||map.fail;row.innerHTML='<span style="color:'+s[2]+'">'+s[0]+' '+s[1]+'</span> · '+esc(r.model)+(r.ms?' · '+r.ms+' ms':'')+(r.ttfb?' (首字节 '+r.ttfb+' ms)':'')+(r.msg?' · '+esc(r.msg):'')};results.forEach((_,i)=>renderRow(i));let done=0;const updateSummary=(final)=>{const ok=results.filter(r=>r.state==='ok').length;summary.textContent=(final?(controller.signal.aborted?'测试已停止':'测试完成'):'测试中 '+done+'/'+selected.length)+' · '+proxyLabel(exit)+'：可用 '+ok+' / '+selected.length};updateSummary(false);let next=0;const worker=async()=>{while(next<results.length){const i=next++,r=results[i];if(controller.signal.aborted){r.state='stopped'}else{renderRow(i);const req=new AbortController(),stop=()=>req.abort();controller.signal.addEventListener('abort',stop);const timer=setTimeout(stop,65000);try{const resp=await adminFetch('/api/upstream/test',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({base_url:baseURL,api_key:apiKey,api_type:apiType,model:r.model,token_limit_parameter:tokenParam,proxy:exit}),signal:req.signal},()=>controller.abort());if(!resp.ok)throw new Error((await resp.text()).trim());const d=await resp.json();r.ms=d.latency_ms||0;r.ttfb=d.ttfb_ms||0;if(d.success){r.state='ok'}else if(d.key_status==='limited'){r.state='limited';r.msg=d.error||''}else{r.state='fail';r.msg=d.error||''}}catch(e){if(e.name==='AbortError'&&controller.signal.aborted)r.state='stopped';else{r.state='fail';r.msg=e.name==='AbortError'?'请求超时':e.message}}finally{clearTimeout(timer);controller.signal.removeEventListener('abort',stop)}}done++;renderRow(i);updateSummary(false)}};try{await Promise.all(Array.from({length:selected.length},worker))}finally{startBtn._abort=null;startBtn.textContent='重新测试';cbs.forEach(c=>c.disabled=false);updateSummary(true);const sorted=results.filter(r=>r.state==='ok').sort((a,b)=>a.ms-b.ms);if(sorted.length){const sortDiv=document.createElement('div');sortDiv.style.cssText='margin-top:8px;padding:8px 10px;background:var(--surface);border:1px solid var(--border);border-radius:6px;font-size:13px;line-height:1.7';sortDiv.innerHTML='<b>可用模型（按延迟排序）：</b><br>'+sorted.map((r,i)=>(i+1)+'. '+esc(r.model)+' — '+r.ms+' ms'+(r.ttfb?' (首字节 '+r.ttfb+' ms)':'')).join('<br>');resultBox.append(sortDiv)}}}}
function buildModelListByUpstreamFromCustomModels(){const grouped={};Object.keys(upstreamData).forEach(name=>{const arr=(upstreamData[name]&&Array.isArray(upstreamData[name].custom_models))?upstreamData[name].custom_models:(typeof (upstreamData[name]||{}).custom_models==='string'?(upstreamData[name].custom_models.split(',').map(s=>s.trim()).filter(Boolean)):[]);grouped[name]=Array.from(new Set(arr)).sort()});return grouped}
function normalizeAliasData(){const next={};Object.keys(aliasData||{}).forEach(k=>{const raw=aliasData[k];if(typeof raw==='object'&&raw){next[k]={target_model:raw.target_model||'',upstream:raw.upstream||'',socks5_proxy:raw.socks5_proxy||''}}else{next[k]={target_model:typeof raw==='string'?raw:'',upstream:'',socks5_proxy:''}}});aliasData=next}
function normalizeUpstreamData(cfg){upstreamData=cfg.upstreams||{}}
async function loadConfig(){const sy=window.scrollY;try{const r=await adminFetch('/api/config');const cfg=await r.json();aliasData=cfg.model_alias||{};normalizeAliasData();effortData=cfg.reasoning_effort_map||{};socks5Data=cfg.socks5_proxies||[];clientKeysData=cfg.client_keys||[];normalizeUpstreamData(cfg);modelListByUpstream=buildModelListByUpstreamFromCustomModels()
renderUpstreamTable();renderAliasTable();renderEffortTable();renderClientKeysTable();renderSocks5Table();clearConfigDirty();setTimeout(()=>window.scrollTo(0,sy),0)}catch(e){showToast('失败: '+e.message,'error')}}
function renderUpstreamTable(){const list=document.getElementById('upstreamList');const names=Object.keys(upstreamData).sort();list.innerHTML=names.length?names.map(name=>upstreamCardHtml(name,upstreamData[name],false)).join(''):'<div class="upstream-empty">暂无上游配置，请先添加一个上游。</div>';}
function addUpstreamRow(){collectUpstreams();const list=document.getElementById('upstreamList');const empty=list.querySelector('.upstream-empty');if(empty)empty.remove();list.insertAdjacentHTML('beforeend',upstreamCardHtml('',{api_type:'openai'},true));const cards=list.querySelectorAll('.upstream-item');const input=cards.length?cards[cards.length-1].querySelector('[data-field="name"]'):null;if(input)input.focus()}
function delUpstream(btn){collectAliases();const card=btn.closest('.upstream-item');if(card)card.remove();collectUpstreams();modelListByUpstream=buildModelListByUpstreamFromCustomModels();const list=document.getElementById('upstreamList');if(!list.querySelector('.upstream-item'))list.innerHTML='<div class="upstream-empty">暂无上游配置，请先添加一个上游。</div>';renderAliasTable()}
function collectUpstreams(){const r={};document.querySelectorAll('#upstreamList .upstream-item').forEach(card=>{const name=(card.querySelector('[data-field="name"]')||{}).value?.trim()||'';const baseURL=(card.querySelector('[data-field="base_url"]')||{}).value?.trim()||'';if(!name||!baseURL)return;const apiKey=(card.querySelector('[data-field="api_key"]')||{}).value?.trim()||'';const apiType=(card.querySelector('[data-field="api_type"]')||{}).value||'openai';const customRaw=(card.querySelector('[data-field="custom_models"]')||{}).value?.trim()||'';const reasoningFormat=(card.querySelector('[data-field="responses_reasoning_format"]')||{}).value||'';const up={base_url:baseURL,api_type:apiType};if(apiKey)up.api_key=apiKey;if(customRaw)up.custom_models=customRaw.split(',').map(s=>s.trim()).filter(Boolean);if(apiType==='openai-responses'&&reasoningFormat)up.responses_reasoning_format=reasoningFormat;const keyMode=(card.querySelector('[data-field="key_mode"]')||{}).value||'';if(keyMode==='round_robin')up.key_mode=keyMode;const acCb=card.querySelector('[data-field="disable_anthropic_auto_cache"]');if(acCb&&acCb.checked)up.disable_anthropic_auto_cache=true;r[name]=up;card.dataset.originalName=name});upstreamData=r;return r}
function updateUpstreamCardSummary(el){const card=el.closest('.upstream-item');if(!card)return;const name=(card.querySelector('[data-field="name"]')||{}).value?.trim()||'';const baseURL=(card.querySelector('[data-field="base_url"]')||{}).value?.trim()||'';const apiType=(card.querySelector('[data-field="api_type"]')||{}).value||'openai';const apiKey=(card.querySelector('[data-field="api_key"]')||{}).value||'';const customRaw=(card.querySelector('[data-field="custom_models"]')||{}).value||'';card.querySelector('.upstream-summary-name').textContent=name||'未命名上游';card.querySelector('.upstream-summary-url').textContent=baseURL||'尚未配置 Base URL';card.querySelector('.upstream-type-badge').textContent=upstreamTypeLabel(apiType);card.querySelector('.upstream-summary-meta').textContent=nonEmptyLineCount(apiKey)+' Key · '+customModelCount(customRaw)+' 模型';const testSel=card.querySelector('[data-field="model_test"]');if(testSel&&el.dataset.field==='custom_models')refreshTestModels(testSel)}
function onUpstreamTypeChange(sel){const card=sel.closest('.upstream-item');const field=card?card.querySelector('.responses-format-field'):null;if(field)field.style.display=sel.value==='openai-responses'?'':'none';const acf=card?card.querySelector('.auto-cache-field'):null;if(acf)acf.style.display=sel.value==='anthropic'?'':'none';updateUpstreamCardSummary(sel)}
function syncUpstreamOptions(){const blanks=[...document.querySelectorAll('#aliasTable tbody tr')].filter(tr=>{const k=tr.querySelector('[data-field="key"]');return k&&!k.value.trim()}).length;collectAliases();collectUpstreams();modelListByUpstream=buildModelListByUpstreamFromCustomModels();renderAliasTable();for(let i=0;i<blanks;i++)addAliasRow()}
async function fetchUpstreamModels(btn){
  const card=btn.closest('.upstream-item');
  if(!card)return;
  const name=card.querySelector('[data-field="name"]').value.trim();
  const urlInput=card.querySelector('[data-field="base_url"]');
  const baseURL=urlInput.value.trim();
  if(!baseURL){
    showToast('请先填写 Base URL','error');
    urlInput.focus();
    return;
  }
  const apiKey=card.querySelector('[data-field="api_key"]').value;
  const apiType=card.querySelector('[data-field="api_type"]').value;
  const input=card.querySelector('[data-field="custom_models"]');
  const body={base_url:baseURL,api_type:apiType};
  if(apiKey)body.api_key=apiKey;
  const orig=btn.textContent;
  btn.disabled=true;
  btn.textContent='获取中…';
  const ctrl=new AbortController();
  const timer=setTimeout(()=>ctrl.abort(),12000);
  try{
    const response=await adminFetch('/api/upstream/models?name='+encodeURIComponent(name),{
      method:'POST',signal:ctrl.signal,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)
    });
    if(!response.ok)throw new Error((await response.text()).trim()||('HTTP '+response.status));
    const data=await response.json();
    const models=Array.isArray(data.models)?data.models:[];
    if(!models.length){
      showToast('上游未返回任何模型','error');
      return;
    }
    input.value=models.join(', ');
    markConfigDirty();
    updateUpstreamCardSummary(input);
    syncUpstreamOptions();
    showToast('已填充 '+models.length+' 个模型','success');
  }catch(e){
    const reason=e.name==='AbortError'?'请求超时（12 秒）':e.message;
    showToast('获取模型列表失败：'+reason,'error');
  }finally{
    clearTimeout(timer);
    btn.disabled=false;
    btn.textContent=orig;
  }
}

function modelsForUpstream(name){const resolved=(name||'').trim();return modelListByUpstream[resolved]||[]}
function upstreamSelectHtml(selected){const names=Object.keys(upstreamData).sort();if(names.length===0)return '<select data-field="upstream" class="m-select" disabled><option value="">（未配置上游）</option></select>';let h='<select data-field="upstream" class="m-select" onchange="onAliasUpstreamChange(this)"><option value="">-- 选择上游 --</option>';for(const name of names){h+='<option value="'+esc(name)+'"'+(selected===name?' selected':'')+'>'+esc(name)+'</option>'}h+='</select>';return h}
function modelSelectHtml(selected,upstreamName){if(!upstreamName)return '<select data-field="val" class="m-select" disabled><option value="">-- 选择模型 --</option></select>';const models=modelsForUpstream(upstreamName);if(models.length===0)return '<select data-field="val" class="m-select" disabled><option value="">（未配置模型）</option></select>';let h='<select data-field="val" class="m-select" onchange="onAliasModelChange(this)"><option value="">-- 选择模型 --</option>';let found=!selected;for(const m of models){if(selected===m)found=true;h+='<option value="'+esc(m)+'"'+(selected===m?' selected':'')+'>'+esc(m)+'</option>'}if(selected&&!found)h+='<option value="'+esc(selected)+'" selected>'+esc(selected)+' (自定义)</option>';h+='</select>';return h}
// Alias proxy dropdowns use proxyRef as the value. A legacy addr-only or name reference is mapped to its
// proxy (same lookup order as Go findSocks5Proxy) so it is not shown as invalid.
function socks5ProxyOptionsHtml(field,selected){const list=socks5Data.filter(p=>p&&p.addr&&String(p.addr).trim());const ref=String(selected||'').trim();const match=ref&&(list.find(p=>proxyRef(p)===ref)||list.find(p=>p.addr===ref)||list.find(p=>p.name&&p.name===ref));const cur=match?proxyRef(match):ref;let h='<select data-field="'+field+'" class="m-select"><option value="">直连</option>';for(const p of list){const r=proxyRef(p);h+='<option value="'+esc(r)+'"'+(cur===r?' selected':'')+'>'+esc(proxyLabel(p))+'</option>'}if(ref&&!match)h+='<option value="'+esc(ref)+'" selected>'+esc(ref)+' (已失效)</option>';h+='</select>';return h}
function socks5SelectHtml(selected){return socks5ProxyOptionsHtml('socks5_proxy',selected)}
function renderAliasTable(){const tb=document.querySelector('#aliasTable tbody');const ks=Object.keys(aliasData);if(!ks.length){tb.innerHTML='<tr><td colspan="5" class="empty-hint">暂无别名配置</td></tr>';return}const sortedUpstreams=Object.keys(upstreamData).sort();const aliasUp=sortedUpstreams[0]||'';tb.innerHTML=ks.map(k=>{const entry=aliasData[k]||{target_model:'',upstream:'',socks5_proxy:''};const upName=entry.upstream||aliasUp;return '<tr><td><input value="'+esc(k)+'" data-field="key"></td><td>'+upstreamSelectHtml(upName)+'</td><td>'+modelSelectHtml(entry.target_model||'',upName)+'</td><td>'+socks5SelectHtml(entry.socks5_proxy||'')+'</td><td><button class="btn btn-danger" onclick="delAlias(this)">删除</button></td></tr>'}).join('')}
function onAliasUpstreamChange(sel){const row=sel.closest('tr');const curVal=(row.querySelector('[data-field="val"]')||{}).value?.trim()||'';const vSel=row.querySelector('[data-field="val"]');if(vSel){const newSel=document.createElement('span');newSel.innerHTML=modelSelectHtml(curVal,sel.value);const replaced=vSel.closest('span');if(replaced){replaced.replaceWith(newSel.firstChild)}else{vSel.outerHTML=newSel.innerHTML}}const after=row.querySelector('[data-field="val"]');if(after)onAliasModelChange(after)}
// 先选上游和模型、还没填别名时，用模型名自动填充别名（不覆盖用户已填的内容）。
function onAliasModelChange(sel){const row=sel.closest('tr');if(!row)return;const key=row.querySelector('[data-field="key"]');if(!key)return;const model=(sel.value||'').trim();if(!model)return;if(!key.value.trim()){key.value=model;key.dispatchEvent(new Event('input',{bubbles:true}))}}
function addAliasRow(){collectUpstreams();collectSocks5();const tb=document.querySelector('#aliasTable tbody');if(tb.querySelector('.empty-hint'))tb.innerHTML='';const sortedUpstreams=Object.keys(upstreamData).sort();const defaultUp=(sortedUpstreams.length&&sortedUpstreams[0])||'';tb.insertAdjacentHTML('beforeend','<tr><td><input value="" placeholder="例如: gpt-5.5" data-field="key"></td><td>'+upstreamSelectHtml(defaultUp)+'</td><td>'+modelSelectHtml('', defaultUp)+'</td><td>'+socks5SelectHtml('')+'</td><td><button class="btn btn-danger" onclick="delAlias(this)">删除</button></td></tr>')}
function delAlias(btn){const row=btn.closest('tr');const tb=row.parentElement;row.remove();if(!tb||!tb.querySelector('tr')){if(tb)tb.innerHTML='<tr><td colspan="5" class="empty-hint">暂无别名配置</td></tr>';aliasData={}}else{collectAliases()}}
function collectAliases(){const r={};const rows=document.querySelectorAll('#aliasTable tbody tr');for(let i=0;i<rows.length;i++){const tr=rows[i];const k=tr.querySelector('[data-field="key"]');if(!k||!k.value.trim())continue;const u=tr.querySelector('[data-field="upstream"]'),v=tr.querySelector('[data-field="val"]'),p=tr.querySelector('[data-field="socks5_proxy"]');const aliasKey=k.value.trim();const targetModel=v?v.value.trim():'';const upstreamName=u?u.value.trim():'';const socks5Proxy=p?p.value.trim():'';if(targetModel||upstreamName||socks5Proxy)r[aliasKey]={target_model:targetModel,upstream:upstreamName,socks5_proxy:socks5Proxy}}aliasData=r;return r}






function effortRowHtml(key,val){return '<div class="effort-row"><input value="'+esc(key||'')+'" data-field="key" placeholder="例如: low"><span class="effort-arrow">→</span><input value="'+esc(val||'')+'" data-field="val" placeholder="例如: high"><button class="btn btn-danger" onclick="delEffort(this)">删除</button></div>'}
function updateEffortSummary(){const el=document.getElementById('effortSummary');if(!el)return;const count=Object.keys(effortData||{}).length;el.textContent=count?count+' 条映射':'未配置 · 原值透传'}
function renderEffortTable(){const list=document.getElementById('effortList');const ks=Object.keys(effortData);list.innerHTML=ks.length?ks.map(k=>effortRowHtml(k,effortData[k])).join(''):'<div class="effort-empty">未配置，reasoning_effort 将按原值透传</div>';updateEffortSummary()}
function addEffortRow(){collectEfforts();const details=document.getElementById('reasoningEffortDetails');details.open=true;const list=document.getElementById('effortList');const empty=list.querySelector('.effort-empty');if(empty)empty.remove();list.insertAdjacentHTML('beforeend',effortRowHtml('',''));const rows=list.querySelectorAll('.effort-row');const input=rows.length?rows[rows.length-1].querySelector('[data-field="key"]'):null;if(input)input.focus()}
function delEffort(btn){const row=btn.closest('.effort-row');if(row)row.remove();collectEfforts();renderEffortTable()}
function collectEfforts(){const r={};document.querySelectorAll('#effortList .effort-row').forEach(row=>{const k=row.querySelector('[data-field="key"]'),v=row.querySelector('[data-field="val"]');if(k&&k.value.trim())r[k.value.trim()]=v?v.value.trim():''});effortData=r;updateEffortSummary();return r}
function genClientKey(){const b=new Uint8Array(24);crypto.getRandomValues(b);let s='sk-';for(const x of b)s+=x.toString(16).padStart(2,'0');return s}
function clientKeyRowHtml(name,key){return '<tr><td><input value="'+esc(name||'')+'" data-field="name" placeholder="例如: 我的电脑 / 同事 A"></td><td><input value="'+esc(key||'')+'" data-field="key" placeholder="点击“生成密钥”或填写自定义密钥"></td><td><button class="btn btn-secondary" onclick="copyClientKey(this)">复制</button><button class="btn btn-secondary" onclick="regenClientKey(this)">重新生成</button><button class="btn btn-danger" onclick="delClientKey(this)">删除</button></td></tr>'}
function renderClientKeysTable(){const tb=document.querySelector('#clientKeysTable tbody');if(!tb)return;if(!clientKeysData.length){tb.innerHTML='<tr><td colspan="3" class="empty-hint">未配置密钥（当前开放访问）</td></tr>';return}tb.innerHTML=clientKeysData.map(k=>clientKeyRowHtml(k.name,k.key)).join('')}
function readClientKeyRows(){return [...document.querySelectorAll('#clientKeysTable tbody tr')].filter(tr=>tr.querySelector('[data-field="key"]')).map(tr=>({name:((tr.querySelector('[data-field="name"]')||{}).value||'').trim(),key:((tr.querySelector('[data-field="key"]')||{}).value||'').trim()}))}
function collectClientKeys(){const tb=document.querySelector('#clientKeysTable tbody');if(!tb)return clientKeysData;const hasRows=!!tb.querySelector('[data-field="key"]');if(!hasRows&&!tb.querySelector('.empty-hint'))return clientKeysData;clientKeysData=readClientKeyRows().filter(k=>k.name||k.key);return clientKeysData}
function addClientKeyRow(){collectClientKeys();const tb=document.querySelector('#clientKeysTable tbody');if(tb.querySelector('.empty-hint'))tb.innerHTML='';clientKeysData.push({name:'',key:genClientKey()});renderClientKeysTable();const rows=tb.querySelectorAll('tr');const input=rows.length?rows[rows.length-1].querySelector('[data-field="name"]'):null;if(input)input.focus();markConfigDirty()}
function addCustomClientKeyRow(){collectClientKeys();const tb=document.querySelector('#clientKeysTable tbody');if(tb.querySelector('.empty-hint'))tb.innerHTML='';clientKeysData.push({name:'',key:''});renderClientKeysTable();const rows=tb.querySelectorAll('tr');const input=rows.length?rows[rows.length-1].querySelector('[data-field="name"]'):null;if(input)input.focus();markConfigDirty()}
function regenClientKey(btn){const tr=btn.closest('tr');const k=tr&&tr.querySelector('[data-field="key"]');if(!k)return;k.value=genClientKey();k.dispatchEvent(new Event('input',{bubbles:true}))}
function copyClientKey(btn){const tr=btn.closest('tr');const k=tr&&tr.querySelector('[data-field="key"]');if(!k)return;const v=k.value.trim();if(!v){showToast('密钥为空','error');return}const done=()=>showToast('已复制密钥','success');const fallback=()=>{k.select();try{document.execCommand('copy');done()}catch(e){showToast('复制失败，请手动选择复制','error')}};if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(v).then(done).catch(fallback)}else{fallback()}}
function delClientKey(btn){const row=btn.closest('tr');if(row)row.remove();const tb=document.querySelector('#clientKeysTable tbody');if(tb&&!tb.querySelector('tr'))tb.innerHTML='<tr><td colspan="3" class="empty-hint">未配置密钥（当前开放访问）</td></tr>';collectClientKeys();renderClientKeysTable();markConfigDirty()}
function renderSocks5Table(){const tb=document.querySelector('#socks5Table tbody');if(!socks5Data.length){tb.innerHTML='<tr><td colspan="5" class="empty-hint">暂无代理配置</td></tr>';return}tb.innerHTML=socks5Data.map((p,i)=>'<tr><td><input value="'+esc(p.name||'')+'" data-field="name" onchange="syncSocks5AliasOptions()"></td><td><input value="'+esc(p.addr)+'" data-field="addr" placeholder="例如: 127.0.0.1:1080" onchange="syncSocks5AliasOptions()"></td><td><input value="'+esc(p.username||'')+'" data-field="username" onchange="syncSocks5AliasOptions()"></td><td><input value="'+esc(p.password||'')+'" data-field="password" type="password"></td><td><button class="btn btn-danger" onclick="delSocks5('+i+')">删除</button></td></tr>').join('')}
// Row edits work on the table snapshot including blank rows, so a just-added empty row survives and
// deleting the last row really empties the list.
function readSocks5Rows(){return [...document.querySelectorAll('#socks5Table tbody tr')].filter(tr=>tr.querySelector('[data-field="addr"]')).map(tr=>{const f=n=>(tr.querySelector('[data-field="'+n+'"]')||{}).value?.trim()||'';return {addr:f('addr'),name:f('name'),username:f('username'),password:f('password')}})}
function addSocks5Row(){const rows=document.querySelector('#socks5Table tbody [data-field="addr"]')?readSocks5Rows():socks5Data.slice();rows.push({addr:'',name:''});socks5Data=rows;renderSocks5Table();socks5Data=rows.filter(p=>p.addr)}
function delSocks5(i){collectAliases();const rows=document.querySelector('#socks5Table tbody [data-field="addr"]')?readSocks5Rows():socks5Data.slice();rows.splice(i,1);socks5Data=rows;renderSocks5Table();socks5Data=rows.filter(p=>p.addr);renderAliasTable()}
// Reads the SOCKS5 table without side effects. Returns null when the table has no editable rows yet
// (not rendered, or showing the "暂无代理配置" placeholder) so callers keep socks5Data as loaded.
function readSocks5Table(){const rows=[...document.querySelectorAll('#socks5Table tbody tr')].filter(tr=>tr.querySelector('[data-field="addr"]'));if(!rows.length)return null;const r=[];rows.forEach(tr=>{const a=tr.querySelector('[data-field="addr"]');if(a.value.trim())r.push({addr:a.value.trim(),name:(tr.querySelector('[data-field="name"]')||{}).value?.trim()||'',username:(tr.querySelector('[data-field="username"]')||{}).value?.trim()||'',password:(tr.querySelector('[data-field="password"]')||{}).value?.trim()||''})});return r}
// Syncs socks5Data from the table. With no editable rows the table is either not rendered yet or
// genuinely empty; both mean "use socks5Data", which renderSocks5Table keeps in step with the table.
function collectSocks5(){const r=readSocks5Table();if(r)socks5Data=r;else if(document.querySelector('#socks5Table tbody .empty-hint'))socks5Data=[];return socks5Data}
function syncSocks5AliasOptions(){collectAliases();collectSocks5();renderAliasTable()}
async function saveConfig(){const aliasRows=[...document.querySelectorAll('#aliasTable tbody tr')];if(aliasRows.some(tr=>{const k=tr.querySelector('[data-field="key"]');return k&&!k.value.trim()})){showToast('存在别名（请求名）为空的行，请填写后再保存','error');return}const dupCheck={};for(const tr of aliasRows){const k=tr.querySelector('[data-field="key"]');const key=k?k.value.trim():'';if(key){if(dupCheck[key]){showToast('存在重复的别名「'+key+'」，请修改后再保存','error');return}dupCheck[key]=true}}const ckRows=readClientKeyRows();const ckSeen={},ckNames={};for(let i=0;i<ckRows.length;i++){const {name,key}=ckRows[i];if(!name&&!key)continue;if(!name){showToast('API 密钥第 '+(i+1)+' 行未填写名称','error');return}if(!key){showToast('API 密钥第 '+(i+1)+' 行未填写密钥','error');return}if(ckSeen[key]){showToast('API 密钥第 '+(i+1)+' 行与第 '+ckSeen[key]+' 行的密钥重复','error');return}ckSeen[key]=i+1;if(ckNames[name]){showToast('API 密钥第 '+(i+1)+' 行与第 '+ckNames[name]+' 行的名称重复','error');return}ckNames[name]=i+1}const proxyRows=[...document.querySelectorAll('#socks5Table tbody tr')].filter(tr=>tr.querySelector('[data-field="addr"]'));const proxySeen={};for(let i=0;i<proxyRows.length;i++){const f=n=>((proxyRows[i].querySelector('[data-field="'+n+'"]')||{}).value||'').trim();const addr=f('addr');if(!addr){if(f('name')||f('username')||f('password')){showToast('SOCKS5 代理第 '+(i+1)+' 行未填写地址，请填写或删除该行','error');return}continue}const ref=proxyRef({addr,username:f('username')});if(proxySeen[ref]){showToast('SOCKS5 代理第 '+(i+1)+' 行与第 '+proxySeen[ref]+' 行的地址和用户名都相同（'+ref+'），同一地址的多个代理需要使用不同的用户名','error');return}proxySeen[ref]=i+1}collectAliases();collectUpstreams();collectEfforts();collectSocks5();collectClientKeys();const cfg={model_alias:aliasData,reasoning_effort_map:effortData,socks5_proxies:socks5Data,upstreams:upstreamData,client_keys:clientKeysData};try{const r=await adminFetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(cfg)});if(!r.ok)throw new Error(await r.text());showToast('配置已保存','success');loadConfig()}catch(e){showToast('配置保存失败: '+e.message,'error')}}
function esc(s){const d=document.createElement('div');d.textContent=s;return d.innerHTML.replace(/"/g,'&quot;').replace(/'/g,'&#39;')}
function showToast(msg,t){const e=document.getElementById('toast');e.textContent=msg;e.className=t+' show';clearTimeout(e._tid);e._tid=setTimeout(()=>e.classList.remove('show'),2500)}
async function askConfirmation(title,description,action){
  const dialog=document.getElementById('confirmDialog');
  if(dialog.open)return false;
  document.getElementById('confirmTitle').textContent=title;
  document.getElementById('confirmDescription').textContent=description;
  document.getElementById('confirmAction').textContent=action;
  dialog.returnValue='';
  dialog.showModal();
  await new Promise(resolve=>dialog.addEventListener('close',resolve,{once:true}));
  return dialog.returnValue==='confirm';
}
async function resetStats(btn){
  if(btn.disabled||!await askConfirmation('清空 Token 统计？','这会删除所有 Token 统计记录，且无法撤销。','确认清空'))return;
  const label=btn.textContent;
  btn.disabled=true;
  btn.textContent='清空中…';
  try{
    const response=await adminFetch('/api/stats',{method:'DELETE'});
    if(!response.ok)throw new Error((await response.text()).trim()||('HTTP '+response.status));
    showToast('Token 统计已清空','success');
  }catch(e){
    showToast('清空统计失败：'+e.message,'error');
  }finally{
    btn.textContent=label;
    btn.disabled=false;
  }
}
let lastStatsHtml='';
function renderStats(d){const today=d.today||null,yesterday=d.yesterday||null,yDate=d.yesterday_date||'',recent=Array.isArray(d.recent)?d.recent.slice(0,7):[];const cols='<th>模型</th><th>请求数</th><th>输入 Token</th><th>输出 Token</th><th>总计 Token</th>';function row(k,m){return '<tr><td>'+esc(k)+'</td><td>'+fmt(m.request_count)+'</td><td>'+fmt(m.prompt_tokens)+'</td><td>'+fmt(m.completion_tokens)+'</td><td>'+fmt(m.total_tokens)+'</td></tr>'}function sumRow(label,models){let r=0,p=0,c=0,t=0;for(const k in models){const m=models[k];if(!m)continue;r+=m.request_count;p+=m.prompt_tokens;c+=m.completion_tokens;t+=m.total_tokens}return '<tr style="font-weight:600"><td>'+label+'</td><td>'+fmt(r)+'</td><td>'+fmt(p)+'</td><td>'+fmt(c)+'</td><td>'+fmt(t)+'</td></tr>'}function detailSection(date,day){const dm=(day&&day.models)||{},ks=Object.keys(dm);let s='<div class="stats-header"><div><span class="inline-status" style="font-size:12px">'+esc(date||'')+' · 请求 '+fmt(day?day.total_requests:0)+' 次</span></div></div>';if(!ks.length){s+='<div class="empty-hint">暂无数据</div>';return s}s+='<table class="tbl"><thead><tr>'+cols+'</tr></thead><tbody>';for(const k of ks)if(dm[k])s+=row(k,dm[k]);s+=sumRow('合计',dm)+'</tbody></table>';return s}let h='';h+='<div style="margin-bottom:16px;padding:10px 14px;background:var(--accent);color:#fff;border-radius:8px;font-size:13px">📊 今日统计 ('+esc((today&&today.date)||'')+')：请求 '+fmt(today?today.total_requests:0)+' 次</div>';h+='<h3 style="font-size:14px;font-weight:600;margin:0 0 8px">今日详细统计</h3>'+detailSection((today&&today.date)||'',today);h+='<hr style="border:none;border-top:1px solid var(--border);margin:20px 0">';h+='<h3 style="font-size:14px;font-weight:600;margin:0 0 8px">昨日详细统计</h3>'+detailSection(yDate||(yesterday&&yesterday.date)||'',yesterday);h+='<hr style="border:none;border-top:1px solid var(--border);margin:20px 0">';h+='<h3 style="font-size:14px;font-weight:600;margin:0 0 8px">最近 7 天统计</h3>';if(recent.length){h+='<table class="tbl"><thead><tr><th>日期</th><th>请求数</th><th>输入 Token</th><th>输出 Token</th><th>总计 Token</th></tr></thead><tbody>';for(const day of recent){let rq=0,p=0,c=0,t=0;for(const k in day.models||{}){const m=day.models[k];if(!m)continue;rq+=m.request_count;p+=m.prompt_tokens;c+=m.completion_tokens;t+=m.total_tokens}h+='<tr><td>'+esc(day.date)+'</td><td>'+fmt(rq)+'</td><td>'+fmt(p)+'</td><td>'+fmt(c)+'</td><td>'+fmt(t)+'</td></tr>'}h+='</tbody></table>'}else{h+='<div class="empty-hint">暂无最近 7 天数据</div>'}if(lastStatsHtml!==h){lastStatsHtml=h;document.getElementById('statsContent').innerHTML=h}}
function fmt(n){return n.toString().replace(/\B(?=(\d{3})+(?!\d))/g,',')}

const requestStates={
  preparing:'准备请求',awaiting_upstream:'等待上游',receiving:'接收响应',
  streaming:'流式输出',rate_limited:'限流冷却',retry_wait:'等待重试'
};
let dashboardEvents=null;
let dashboardRetry=0;
let dashboardRecovering=false;
let dashboardClock=0;
let liveRequestRows=new Map();
let liveRequestsTable=null;
let lastRequestsSnapshot=null;
let activeRequestsCollapsed=false;
function setEventsStatus(state,label){
  const badge=document.getElementById('eventsStatus');
  badge.dataset.state=state;badge.textContent=label;
}
function formatElapsed(ms){
  const seconds=Math.floor(Math.max(0,ms)/1000);
  if(seconds<60)return seconds+' 秒';
  if(seconds<3600)return Math.floor(seconds/60)+' 分 '+seconds%60+' 秒';
  return Math.floor(seconds/3600)+' 时 '+Math.floor(seconds%3600/60)+' 分';
}
function updateRequestTimes(){
  const now=Date.now()+dashboardClock;
  for(const rec of liveRequestRows.values()){
    rec.elapsed.textContent=formatElapsed(now-rec.entry.started_at);
    if(rec.entry.retry_at){
      rec.retry.textContent=rec.entry.retry_at>now?' · '+Math.ceil((rec.entry.retry_at-now)/1000)+' 秒':' · 等待重试';
    }
  }
}
function setActiveRequestsCollapsed(collapsed,persist){
  activeRequestsCollapsed=collapsed;
  if(persist){try{localStorage.setItem('activeRequestsCollapsed',collapsed?'1':'0')}catch(e){}}
  const root=document.getElementById('activeRequestsContent');
  const btn=document.getElementById('activeRequestsToggle');
  if(root)root.hidden=collapsed;
  if(btn)btn.setAttribute('aria-expanded',collapsed?'false':'true');
  if(!collapsed&&lastRequestsSnapshot)renderActiveRequests(lastRequestsSnapshot,false);
}
function toggleActiveRequests(){setActiveRequestsCollapsed(!activeRequestsCollapsed,true)}
function createActiveRequestRow(entry){
  const row=document.createElement('tr');
  row.dataset.requestId=String(entry.id);
  const modelCell=row.insertCell();modelCell.className='live-mono';
  const modelMain=document.createElement('span');modelCell.appendChild(modelMain);
  const modelSub=document.createElement('span');modelSub.className='live-secondary';modelCell.appendChild(modelSub);
  const sourceCell=row.insertCell();sourceCell.className='live-mono';
  const sourceMain=document.createElement('span');sourceCell.appendChild(sourceMain);
  const sourceSub=document.createElement('span');sourceSub.className='live-secondary';sourceCell.appendChild(sourceSub);
  const endpointCell=row.insertCell();endpointCell.className='live-mono';
  const endpointMain=document.createElement('span');endpointCell.appendChild(endpointMain);
  const endpointSub=document.createElement('span');endpointSub.className='live-secondary';endpointCell.appendChild(endpointSub);
  const upstreamCell=row.insertCell();
  const statusCell=row.insertCell();
  const statusMain=document.createElement('span');statusCell.appendChild(statusMain);
  const retry=document.createElement('span');statusCell.appendChild(retry);
  const elapsedCell=row.insertCell();
  return {row,modelMain,modelSub,sourceMain,sourceSub,endpointMain,endpointSub,upstreamCell,statusCell,statusMain,retry,elapsed:elapsedCell,entry};
}
function applyActiveRequestRow(rec,entry){
  rec.modelMain.textContent=entry.alias||entry.model||'';
  const hasActual=Boolean(entry.model&&entry.model!==entry.alias);
  rec.modelSub.textContent=hasActual?entry.model:'';
  rec.modelSub.style.display=hasActual?'':'none';
  rec.sourceMain.textContent=entry.ip||'-';
  rec.sourceSub.textContent=entry.client_name||'';
  rec.sourceSub.style.display=entry.client_name?'':'none';
  rec.endpointMain.textContent=entry.endpoint||'';
  rec.endpointSub.textContent=entry.stream?'SSE':'';
  rec.endpointSub.style.display=entry.stream?'':'none';
  rec.upstreamCell.textContent=entry.upstream||'—';
  rec.statusCell.className=entry.retry_at?'live-waiting':entry.state==='streaming'?'live-active':'';
  rec.statusMain.textContent=Object.hasOwn(requestStates,entry.state)?requestStates[entry.state]:'处理中';
  rec.retry.textContent='';
}
function renderActiveRequests(snapshot,fresh=true){
  const rows=Array.isArray(snapshot.requests)?snapshot.requests:[];
  lastRequestsSnapshot=snapshot;
  if(fresh)dashboardClock=snapshot.now-Date.now();
  document.getElementById('activeRequestCount').textContent=fmt(rows.length)+' 个';
  if(activeRequestsCollapsed)return;
  const root=document.getElementById('activeRequestsContent');
  if(!rows.length){
    liveRequestRows=new Map();liveRequestsTable=null;
    root.innerHTML='<div class="empty-hint">当前没有正在处理的请求</div>';
    return;
  }
  let table=liveRequestsTable;
  if(!table||!root.contains(table)){
    root.innerHTML='<table id="liveRequestTable" class="tbl"><thead><tr><th scope="col">模型</th><th scope="col">来源</th><th scope="col">接口</th><th scope="col">上游</th><th scope="col">状态</th><th scope="col">耗时</th></tr></thead><tbody></tbody></table>';
    table=root.querySelector('#liveRequestTable');
    liveRequestsTable=table;
    liveRequestRows=new Map();
  }
  const tbody=table.tBodies[0];
  const seen=new Set();
  const desired=[];
  for(const entry of rows){
    seen.add(entry.id);
    let rec=liveRequestRows.get(entry.id);
    if(!rec){
      rec=createActiveRequestRow(entry);
      liveRequestRows.set(entry.id,rec);
    }
    rec.entry=entry;
    applyActiveRequestRow(rec,entry);
    desired.push(rec.row);
  }
  for(const [id,rec] of liveRequestRows){
    if(!seen.has(id)){rec.row.remove();liveRequestRows.delete(id)}
  }
  desired.forEach((row,idx)=>{
    const cur=tbody.children[idx];
    if(cur!==row)tbody.insertBefore(row,cur||null);
  });
  updateRequestTimes();
}
function scheduleDashboardReconnect(delay=2000){
  if(document.hidden||dashboardEvents||dashboardRetry)return;
  dashboardRetry=setTimeout(()=>{
    dashboardRetry=0;
    recoverDashboardEvents();
  },delay);
}
async function recoverDashboardEvents(){
  if(document.hidden||dashboardEvents||dashboardRecovering)return;
  dashboardRecovering=true;
  try{
    const status=await checkAdminSession();
    if(document.hidden||dashboardEvents)return;
    if(status==='invalid'){
      window.location.assign('/login');
      return;
    }
    if(status==='valid'){
      connectDashboardEvents();
      return;
    }
    setEventsStatus('offline','实时连接中断，正在重试…');
    scheduleDashboardReconnect();
  }finally{
    dashboardRecovering=false;
  }
}
function connectDashboardEvents(){
  if(dashboardEvents)return;
  setEventsStatus('connecting','连接中…');
  const events=new EventSource('/api/events');
  dashboardEvents=events;
  events.addEventListener('open',()=>setEventsStatus('connected','实时连接'));
  events.addEventListener('requests',event=>renderActiveRequests(JSON.parse(event.data)));
  events.addEventListener('stats',event=>renderStats(JSON.parse(event.data)));
  events.addEventListener('session-ended',()=>{
    if(dashboardEvents!==events)return;
    events.close();
    dashboardEvents=null;
    setEventsStatus('offline','实时连接已关闭，正在检查登录状态…');
    scheduleDashboardReconnect(0);
  });
  events.addEventListener('error',()=>{
    if(dashboardEvents!==events)return;
    if(events.readyState===EventSource.CLOSED){
      events.close();dashboardEvents=null;
      setEventsStatus('offline','实时连接中断，正在重试…');
      scheduleDashboardReconnect();
      return;
    }
    setEventsStatus('offline','连接中断，正在重连…');
  });
}
window.addEventListener('load',()=>{
  let collapsed=false;
  try{collapsed=localStorage.getItem('activeRequestsCollapsed')==='1'}catch(e){}
  if(collapsed)setActiveRequestsCollapsed(true,false);
  loadConfig();connectDashboardEvents();
  setInterval(updateRequestTimes,1000); // 本地更新耗时和倒计时，无网络请求
});
window.addEventListener('pagehide',()=>{
  clearTimeout(dashboardRetry);dashboardRetry=0;
  if(dashboardEvents){dashboardEvents.close();dashboardEvents=null}
});
window.addEventListener('pageshow',event=>{if(event.persisted)recoverDashboardEvents()});
document.addEventListener('visibilitychange',()=>{
  if(!document.hidden&&!dashboardEvents){
    clearTimeout(dashboardRetry);dashboardRetry=0;
    recoverDashboardEvents();
  }
});
</script>
</body>
</html>`

// ======================== Main ========================

func main() {
	flag.StringVar(&port, "port", "8000", "服务端口")
	flag.StringVar(&configPath, "config", "config.json", "配置文件路径")
	flag.StringVar(&adminPassword, "password", "", "管理面板密码（留空则不启用登录验证）")
	flag.BoolVar(&debugMode, "debug", false, "启用调试日志")
	flag.Parse()

	cfg, err := loadOrCreateConfig(configPath)
	if err != nil {
		log.Fatalf("加载配置 %s 失败: %v", configPath, err)
	}
	applyConfig(cfg)

	loadTokenStats()
	log.Printf("配置已从 %s 加载", configPath)
	log.Printf("LLM Gateway")
	log.Printf("===================")
	log.Printf("端口:     %s", port)
	log.Printf("上游:     %d 个", getConfiguredUpstreamCount())
	log.Printf("模型：  %d 个自定义模型", countConfiguredModels())
	log.Printf("别名：  %d", len(modelAlias))
	configMu.RLock()
	keyCount := len(clientKeys)
	configMu.RUnlock()
	if keyCount > 0 {
		log.Printf("客户端密钥: %d 个（已启用校验）", keyCount)
	} else {
		log.Printf("客户端密钥: 未配置（/v1/* 开放访问）")
	}

	if adminPassword != "" {
		log.Printf("管理面板: http://localhost:%s/ （密码认证已启用）", port)
	} else {
		log.Printf("管理面板: http://localhost:%s/ （无密码）", port)
	}
	log.Printf("===================")
	startStatsSaver()
	http.HandleFunc("/v1/chat/completions", requireClientKey(chatCompletionsHandler))
	http.HandleFunc("/v1/images/generations", requireClientKey(imagesGenerationsHandler))
	http.HandleFunc("/v1/images/edits", requireClientKey(imagesEditsHandler))
	http.HandleFunc("/v1/responses", requireClientKey(responsesHandler))
	http.HandleFunc("/v1/messages", requireClientKey(anthropicMessagesHandler))
	http.HandleFunc("/v1/models", requireClientKey(listModelsHandler))
	http.HandleFunc("/login", loginHandler)
	http.HandleFunc("/logout", logoutHandler)
	http.HandleFunc("/api/session", adminSessionHandler)
	http.HandleFunc("/api/config", requireAuth(adminConfigHandler))
	http.HandleFunc("/api/stats", requireAuth(adminStatsHandler))
	http.HandleFunc("/api/events", adminEventsHandler)
	http.HandleFunc("/api/reload", requireAuth(reloadHandler))
	http.HandleFunc("/api/upstream/test", requireAuth(upstreamModelTestHandler))
	http.HandleFunc("/api/upstream/models", requireAuth(upstreamModelsHandler))
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		upstreams := upstreamReachability()
		allReachable := true
		for _, ok := range upstreams {
			if !ok {
				allReachable = false
				break
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"status":                  "ok",
			"all_upstreams_reachable": allReachable,
			"upstreams":               upstreams,
		})
	})
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			requireAuth(adminPageHandler)(w, r)
			return
		}
		http.NotFound(w, r)
	})
	addr := ":" + port
	log.Printf("服务器启动在 %s", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatal(err)
	}
}
