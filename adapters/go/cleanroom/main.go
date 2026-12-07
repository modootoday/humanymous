// Thin Go net/http + humanymous-native-abi-export cgo clean-room consumer.
// Zero duplicated scoring or policy logic; delegates all verdicts to Rust authority/runtime.
package main

/*
#include <stdint.h>
#include <stdlib.h>
#include <dlfcn.h>

static void* hmn_open(const char* p) { return dlopen(p, RTLD_NOW); }
static void* hmn_sym(void* h, const char* s) { return dlsym(h, s); }
static void  hmn_close(void* h) { dlclose(h); }

typedef struct { uint32_t major, minor, struct_size, reserved; } HmnVersion;
typedef struct {
    HmnVersion version;
    uint32_t operation, flags;
    uint64_t context, buffer, offset, length;
    uint8_t data[32];
} HmnCommand;
typedef struct { uint32_t status, reserved; uint64_t value; } HmnReply;
typedef struct { HmnReply reply; uint8_t data[32]; } HmnResponse;
typedef HmnResponse (*abi_fn_t)(HmnCommand);

static HmnResponse hmn_call(void* fn, HmnCommand cmd) {
    return ((abi_fn_t)fn)(cmd);
}
*/
import "C"

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

func makeCmd(op uint32, ctx, buf uint64) C.HmnCommand {
	var c C.HmnCommand
	c.version.major = 1
	c.version.minor = 0
	c.version.struct_size = 16
	c.operation = C.uint32_t(op)
	c.context = C.uint64_t(ctx)
	c.buffer = C.uint64_t(buf)
	return c
}

func runEnvelope(fn unsafe.Pointer, ctx uint64, payload string) C.HmnResponse {
	raw := []byte(payload)
	alloc := makeCmd(3, ctx, 0)
	alloc.length = C.uint64_t(len(raw))
	rAlloc := C.hmn_call(fn, alloc)
	if rAlloc.reply.status != 0 {
		return rAlloc
	}
	buf := uint64(rAlloc.reply.value)
	defer C.hmn_call(fn, makeCmd(4, ctx, buf))
	for off := 0; off < len(raw); {
		chunk := min(len(raw)-off, 32)
		w := makeCmd(6, ctx, buf)
		w.offset = C.uint64_t(off)
		w.length = C.uint64_t(chunk)
		for i := range chunk {
			w.data[i] = C.uint8_t(raw[off+i])
		}
		rw := C.hmn_call(fn, w)
		if rw.reply.status != 0 {
			return rw
		}
		off += chunk
	}
	return C.hmn_call(fn, makeCmd(8, ctx, buf))
}

func checkCgoAbi(soPath string) {
	cPath := C.CString(soPath)
	defer C.free(unsafe.Pointer(cPath))
	lib := C.hmn_open(cPath)
	if lib == nil {
		fmt.Fprintln(os.Stderr, "failed to load native abi library")
		os.Exit(3)
	}
	defer C.hmn_close(lib)
	cSym := C.CString("humanymous_native_abi_v1")
	defer C.free(unsafe.Pointer(cSym))
	fn := C.hmn_sym(lib, cSym)
	if fn == nil {
		fmt.Fprintln(os.Stderr, "missing symbol humanymous_native_abi_v1")
		os.Exit(4)
	}
	rOpen := C.hmn_call(fn, makeCmd(1, 0, 0))
	if rOpen.reply.status != 0 || rOpen.reply.value == 0 {
		fmt.Fprintf(os.Stderr, "open failed: %d\n", rOpen.reply.status)
		os.Exit(5)
	}
	ctx := uint64(rOpen.reply.value)
	rOk := runEnvelope(fn, ctx, "v=1\nsurface=desktop\napp_id=cleanroom.go.http\nnonce=nonce_go_http_0001\nattest_kind=none\naccessibility_active=0\nsensor_samples=8\n")
	if rOk.reply.status != 0 || ((uint64(rOk.reply.value)>>8)&0xff) != 2 {
		fmt.Fprintf(os.Stderr, "valid desktop failed: status=%d\n", rOk.reply.status)
		os.Exit(6)
	}
	rBad := runEnvelope(fn, ctx, "v=1\nsurface=desktop\napp_id=cleanroom.go.http\nnonce=nonce_go_bad_0001\nattest_kind=electron_dual\n")
	if rBad.reply.status != 2 || rBad.reply.value != 0 {
		fmt.Fprintf(os.Stderr, "negative envelope failed: status=%d\n", rBad.reply.status)
		os.Exit(7)
	}
	rClose := C.hmn_call(fn, makeCmd(2, ctx, 0))
	rStale := C.hmn_call(fn, makeCmd(3, ctx, 0))
	if rClose.reply.status != 0 || rStale.reply.status != 3 {
		fmt.Fprintf(os.Stderr, "close/use-after-close failed: close=%d stale=%d\n", rClose.reply.status, rStale.reply.status)
		os.Exit(8)
	}
}

func serveOrigin(soPath string) {
	checkCgoAbi(soPath)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen failed: %v\n", err)
		os.Exit(1)
	}
	var contacts atomic.Uint64
	mux := http.NewServeMux()
	mux.HandleFunc("/effect", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		contacts.Add(1)
		w.Header().Set("X-Origin-Effect", "one")
		w.Header().Add("Set-Cookie", "a=1; Path=/")
		w.Header().Add("Set-Cookie", "b=2; Path=/")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/_contacts", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, "{\"origin_contacts\":%d}\n", contacts.Load())
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	fmt.Printf("{\"kind\":\"go-origin-ready\",\"listen\":%q,\"go_version\":%q}\n", ln.Addr().String(), runtime.Version())
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		<-sig
		_ = srv.Close()
	}()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "serve failed: %v\n", err)
		os.Exit(1)
	}
}

func serveAuthorityMiddleware(udsPath, credential, soPath string) {
	checkCgoAbi(soPath)
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", udsPath)
			},
		},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen failed: %v\n", err)
		os.Exit(1)
	}
	var contacts atomic.Uint64
	mux := http.NewServeMux()
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "authority unavailable", http.StatusServiceUnavailable)
			return
		}
		sum := sha256.Sum256(body)
		deadline := time.Now().UnixMilli() + 2000
		reqID := fmt.Sprintf("01234567-89ab-4cde-8fab-%012x", time.Now().UnixNano()&0xffffffffffff)
		var hdrs [][2]string
		for k, vals := range r.Header {
			lk := strings.ToLower(k)
			if strings.HasPrefix(lk, "x-humanymous-") || strings.HasPrefix(lk, "x-forwarded-") {
				continue
			}
			for _, v := range vals {
				hdrs = append(hdrs, [2]string{k, v})
			}
		}
		hdrs = append(hdrs, [2]string{"Host", r.Host})
		envelope := map[string]any{
			"protocol":     "humanymous.adapter/0.1",
			"id":           reqID,
			"tenant":       "t",
			"origin":       "o",
			"revision":     "r",
			"deadline":     deadline,
			"method":       r.Method,
			"target":       r.URL.RequestURI(),
			"authority":    r.Host,
			"peer":         nil,
			"headers":      hdrs,
			"headerMode":   "fetch-normalized",
			"body":         map[string]any{"layer": "transfer-decoded-content-encoded", "complete": true, "length": len(body), "sha256": hex.EncodeToString(sum[:]), "base64": base64.StdEncoding.EncodeToString(body)},
			"capabilities": map[string]any{"rawTls": false, "originalH2": false, "rawHeaderOrder": false, "completeBody": true},
			"stream":       nil,
			"capture":      nil,
			"connectionId": nil,
			"adapter":      map[string]any{"id": "humanymous.node", "version": "0.1.0-experimental.1", "installation": "i"},
		}
		payload, _ := json.Marshal(envelope)
		authReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://unix/adapter/v0.1/decision", bytes.NewReader(payload))
		if err != nil {
			http.Error(w, "authority unavailable", http.StatusServiceUnavailable)
			return
		}
		authReq.Header.Set("Authorization", "Bearer "+credential)
		authReq.Header.Set("Content-Type", "application/json")
		res, err := client.Do(authReq)
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"authority_unavailable"}`))
			return
		}
		defer res.Body.Close()
		rawResp, err := io.ReadAll(io.LimitReader(res.Body, 65536))
		if err != nil || res.StatusCode != http.StatusOK {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"authority_unavailable"}`))
			return
		}
		var decision struct {
			Protocol string `json:"protocol"`
			ID       string `json:"id"`
			Tenant   string `json:"tenant"`
			Origin   string `json:"origin"`
			Revision string `json:"revision"`
			Expires  int64  `json:"expires"`
			Verdict  string `json:"verdict"`
		}
		if err := json.Unmarshal(rawResp, &decision); err != nil ||
			decision.Protocol != "humanymous.adapter/0.1" ||
			decision.ID != reqID ||
			decision.Tenant != "t" ||
			decision.Origin != "o" ||
			decision.Revision != "r" ||
			decision.Expires <= time.Now().UnixMilli() ||
			decision.Expires > deadline {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"authority_unavailable"}`))
			return
		}
		switch decision.Verdict {
		case "ALLOW":
			contacts.Add(1)
			w.Header().Set("X-Origin-Effect", "one")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		case "DENY":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"verdict":"DENY"}`))
		case "CHALLENGE":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"verdict":"CHALLENGE"}`))
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"authority_unavailable"}`))
		}
	})
	mux.HandleFunc("/_contacts", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, "{\"origin_contacts\":%d}\n", contacts.Load())
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	fmt.Printf("{\"kind\":\"go-middleware-ready\",\"listen\":%q,\"go_version\":%q}\n", ln.Addr().String(), runtime.Version())
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		<-sig
		_ = srv.Close()
	}()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "serve failed: %v\n", err)
		os.Exit(1)
	}
}

func hmacSha256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func computeRitToken(sessionKey []byte, method, target string, deadline uint64, headers [][2]string, cookieID string, body []byte, counter, bucket uint64) string {
	var b strings.Builder
	b.WriteString("humanymous.runtime/0.1\n")
	for _, v := range []string{"install", "tenant", "origin", "r1", "owned.test", method, target, strconv.FormatUint(deadline, 10)} {
		b.WriteString(strconv.Itoa(len(v)))
		b.WriteByte(':')
		b.WriteString(v)
		b.WriteByte('\n')
	}
	lowered := make(map[string]string)
	for _, h := range headers {
		if strings.EqualFold(h[0], "x-humanymous-token") {
			continue
		}
		b.WriteString(strconv.Itoa(len(h[0])))
		b.WriteByte(':')
		b.WriteString(h[0])
		b.WriteByte('\n')
		b.WriteString(strconv.Itoa(len(h[1])))
		b.WriteByte(':')
		b.WriteString(h[1])
		b.WriteByte('\n')
		lowered[strings.ToLower(h[0])] = h[1]
	}
	b.WriteByte('\n')
	for _, name := range []string{"user-agent", "sec-ch-ua", "sec-ch-ua-platform", "sec-ch-ua-mobile", "accept-language", "accept"} {
		b.WriteString(name)
		b.WriteByte(':')
		fields := strings.Fields(lowered[name])
		b.WriteString(strings.Join(fields, " "))
		b.WriteByte('\n')
	}
	sum := sha256.Sum256(body)
	b.WriteString("cookie:")
	b.WriteString(cookieID)
	b.WriteString("\nbody:")
	b.WriteString(hex.EncodeToString(sum[:]))

	var cBuf [8]byte
	binary.BigEndian.PutUint64(cBuf[:], counter-1)
	seed := hmacSha256(sessionKey, append([]byte("rit-seed"), cBuf[:]...))

	var msg bytes.Buffer
	msg.WriteString(b.String())
	binary.BigEndian.PutUint64(cBuf[:], counter)
	msg.Write(cBuf[:])
	var bBuf [8]byte
	binary.BigEndian.PutUint64(bBuf[:], bucket)
	msg.Write(bBuf[:])
	return base64.RawURLEncoding.EncodeToString(hmacSha256(seed, msg.Bytes()))
}

func doSignedGateRequest(_ *http.Client, gateAddr, method, target, sessionID string, key []byte, counter uint64, ua string, body []byte) (int, []byte) {
	nowMs := uint64(time.Now().UnixMilli())
	deadline := nowMs + 4000
	bucket := nowMs / 10000
	headers := [][2]string{
		{"Host", "owned.test"},
		{"Content-Length", strconv.Itoa(len(body))},
		{"Content-Type", "application/json"},
		{"sec-ch-ua", "Chromium"},
		{"User-Agent", ua},
		{"Accept", "*/*"},
		{"Sec-Fetch-Site", "same-origin"},
		{"Accept-Encoding", "gzip, br, zstd"},
		{"Connection", "close"},
		{"Authorization", "Bearer " + sessionID},
		{"x-humanymous-counter", strconv.FormatUint(counter, 10)},
		{"x-humanymous-bucket", strconv.FormatUint(bucket, 10)},
		{"x-humanymous-deadline", strconv.FormatUint(deadline, 10)},
	}
	tok := computeRitToken(key, method, target, deadline, headers, sessionID, body, counter, bucket)
	headers = append(headers, [2]string{"x-humanymous-token", tok})

	var wire bytes.Buffer
	fmt.Fprintf(&wire, "%s %s HTTP/1.1\r\n", method, target)
	for _, h := range headers {
		fmt.Fprintf(&wire, "%s: %s\r\n", h[0], h[1])
	}
	wire.WriteString("\r\n")
	wire.Write(body)

	conn, err := net.DialTimeout("tcp", gateAddr, 5*time.Second)
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(wire.Bytes()); err != nil {
		panic(err)
	}
	req, err := http.NewRequest(method, "http://"+gateAddr+target, nil)
	if err != nil {
		panic(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		panic(err)
	}
	defer res.Body.Close()
	respBody, _ := io.ReadAll(res.Body)
	return res.StatusCode, respBody
}

func verifyGate(gateAddr, originAddr string) {
	client := &http.Client{Timeout: 5 * time.Second}
	issueSession := func(ua string) (string, []byte) {
		req, _ := http.NewRequest(http.MethodPost, "http://"+gateAddr+"/_humanymous/session", nil)
		req.Host = "owned.test"
		req.Header.Set("User-Agent", ua)
		req.Header.Set("sec-ch-ua", "Chromium")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Accept-Encoding", "gzip, br, zstd")
		res, err := client.Do(req)
		if err != nil || res.StatusCode != 200 {
			panic(fmt.Sprintf("session failed: %v", err))
		}
		defer res.Body.Close()
		var issued struct {
			Session string `json:"session"`
			Key     string `json:"key"`
		}
		if err := json.NewDecoder(res.Body).Decode(&issued); err != nil {
			panic(err)
		}
		key, err := base64.RawURLEncoding.DecodeString(issued.Key)
		if err != nil {
			panic(err)
		}
		return issued.Session, key
	}
	readContacts := func() uint64 {
		res, err := client.Get("http://" + originAddr + "/_contacts")
		if err != nil {
			panic(err)
		}
		defer res.Body.Close()
		var c struct {
			OriginContacts uint64 `json:"origin_contacts"`
		}
		_ = json.NewDecoder(res.Body).Decode(&c)
		return c.OriginContacts
	}

	chromeUA := "Mozilla/5.0 Chrome/126.0 Safari/537.36"
	binaryPayload := []byte{0, 255, 13, 10, 42}

	// 1. CHALLENGE (session without collector report).
	s1, k1 := issueSession(chromeUA)
	stChal, bodyChal := doSignedGateRequest(client, gateAddr, http.MethodPost, "/effect", s1, k1, 1, chromeUA, binaryPayload)
	if stChal != 403 || !strings.Contains(string(bodyChal), `"CHALLENGE"`) || readContacts() != 0 {
		panic(fmt.Sprintf("expected CHALLENGE 403 with 0 contacts, got status=%d body=%s contacts=%d", stChal, string(bodyChal), readContacts()))
	}

	// 2. ALLOW (Chrome collector report + binary body echoed by Go net/http origin).
	reportAllow, _ := json.Marshal(map[string]any{
		"sessionId": s1,
		"userAgent": chromeUA,
		"uaClientHints": map[string]any{
			"platform": "Linux",
			"brands":   []map[string]any{{"brand": "Chromium", "version": "126"}},
		},
		"signals":     []map[string]any{{"id": "l1.navigator.webdriver", "verdict": "OK", "value": false, "confidence": 1, "collected": "wasm"}},
		"environment": map[string]any{"probed": true},
	})
	stCol, _ := doSignedGateRequest(client, gateAddr, http.MethodPost, "/_humanymous/collect", s1, k1, 2, chromeUA, reportAllow)
	if stCol != 200 {
		panic(fmt.Sprintf("collect allow failed: %d", stCol))
	}
	stAllow, bodyAllow := doSignedGateRequest(client, gateAddr, http.MethodPost, "/effect", s1, k1, 3, chromeUA, binaryPayload)
	if stAllow != 200 || !bytes.Equal(bodyAllow, binaryPayload) || readContacts() != 1 {
		panic(fmt.Sprintf("expected ALLOW 200 binary echo with 1 contact, got status=%d len=%d contacts=%d", stAllow, len(bodyAllow), readContacts()))
	}

	// 3. DENY (bot webdriver signals).
	botUA := "Mozilla/5.0 HeadlessChrome/126.0 Safari/537.36"
	s2, k2 := issueSession(botUA)
	reportDeny, _ := json.Marshal(map[string]any{
		"sessionId": s2,
		"userAgent": botUA,
		"uaClientHints": map[string]any{
			"platform": "Linux",
			"brands":   []map[string]any{{"brand": "HeadlessChrome", "version": "126"}},
		},
		"signals": []map[string]any{
			{"id": "l1.navigator.webdriver", "verdict": "BOT", "value": true, "confidence": 0.95, "collected": "js"},
			{"id": "l1.cdp.proxy_leak", "verdict": "BOT", "value": true, "confidence": 0.95, "collected": "wasm"},
		},
		"environment": map[string]any{"probed": true},
	})
	stColBot, _ := doSignedGateRequest(client, gateAddr, http.MethodPost, "/_humanymous/collect", s2, k2, 1, botUA, reportDeny)
	if stColBot != 200 {
		panic(fmt.Sprintf("collect bot failed: %d", stColBot))
	}
	stDeny, bodyDeny := doSignedGateRequest(client, gateAddr, http.MethodPost, "/effect", s2, k2, 2, botUA, binaryPayload)
	if stDeny != 403 || !strings.Contains(string(bodyDeny), `"DENY"`) || readContacts() != 1 {
		panic(fmt.Sprintf("expected DENY 403 with 1 contact, got status=%d body=%s contacts=%d", stDeny, string(bodyDeny), readContacts()))
	}

	// 4. Replay / missing RIT fails closed.
	stReplay, _ := doSignedGateRequest(client, gateAddr, http.MethodPost, "/effect", s1, k1, 3, chromeUA, binaryPayload)
	if stReplay != 403 || readContacts() != 1 {
		panic(fmt.Sprintf("expected replay 403 with 1 contact, got status=%d contacts=%d", stReplay, readContacts()))
	}
	fmt.Printf("{\"schema\":\"humanymous.go-gate-verify/1\",\"go_version\":%q,\"allow\":%d,\"challenge\":%d,\"deny\":%d,\"fail_closed_replay\":%d,\"origin_contacts\":%d,\"status\":\"passed\"}\n",
		runtime.Version(), stAllow, stChal, stDeny, stReplay, readContacts())
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: cleanroom-go <cgo-abi|serve-origin|serve-authority-middleware|verify-gate> ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "cgo-abi":
		checkCgoAbi(os.Args[2])
		fmt.Printf("{\"schema\":\"humanymous.go-cgo-abi/1\",\"go_version\":%q,\"status\":\"passed\"}\n", runtime.Version())
	case "serve-origin":
		serveOrigin(os.Args[2])
	case "serve-authority-middleware":
		serveAuthorityMiddleware(os.Args[2], os.Args[3], os.Args[4])
	case "verify-gate":
		verifyGate(os.Args[2], os.Args[3])
	default:
		os.Exit(2)
	}
}
