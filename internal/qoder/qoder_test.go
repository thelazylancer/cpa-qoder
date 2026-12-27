package qoder

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// decodeCosyForTest reverses EncodeCosyBody to assert round-trip integrity.
func decodeCosyForTest(encoded string) ([]byte, error) {
	c2s := map[byte]byte{customPad: '='}
	for i := 0; i < 64; i++ {
		c2s[customAlphabet[i]] = stdAlphabet[i]
	}
	n := len(encoded)
	rearranged := make([]byte, n)
	for i := 0; i < n; i++ {
		b, ok := c2s[encoded[i]]
		if !ok {
			return nil, fmt.Errorf("invalid cosy char: %q", encoded[i])
		}
		rearranged[i] = b
	}
	a := n / 3
	// Encode rearranged = std[n-a:] + std[a:n-a] + std[:a]
	std := string(rearranged[n-a:]) + string(rearranged[a:n-a]) + string(rearranged[:a])
	return base64.StdEncoding.DecodeString(std)
}

type fakeStreamState struct {
	chunks []streamChunk
	idx    int
	closed bool
}

type fakeHost struct {
	mu           sync.Mutex
	httpHandler  func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
	streamOpen   func(req pluginapi.HTTPRequest) (upstreamStream, []streamChunk, error)
	streams      map[string]*fakeStreamState
	emitted      map[string][][]byte
	closedOut    map[string]string
	savedAuths   map[string]json.RawMessage
	authList     []hostAuthListEntry
	authBodies   map[string]json.RawMessage
	httpRequests []pluginapi.HTTPRequest
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		streams:    map[string]*fakeStreamState{},
		emitted:    map[string][][]byte{},
		closedOut:  map[string]string{},
		savedAuths: map[string]json.RawMessage{},
		authBodies: map[string]json.RawMessage{},
	}
}

func (f *fakeHost) rpc(method string, params any) (json.RawMessage, error) {
	raw, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	switch method {
	case pluginabi.MethodHostHTTPDo:
		var r struct {
			Request pluginapi.HTTPRequest `json:"request"`
		}
		_ = json.Unmarshal(raw, &r)
		f.mu.Lock()
		f.httpRequests = append(f.httpRequests, r.Request)
		h := f.httpHandler
		f.mu.Unlock()
		if h == nil {
			return json.Marshal(pluginapi.HTTPResponse{StatusCode: http.StatusNotFound})
		}
		resp, err := h(r.Request)
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)

	case pluginabi.MethodHostHTTPDoStream:
		var r struct {
			Request pluginapi.HTTPRequest `json:"request"`
		}
		_ = json.Unmarshal(raw, &r)
		f.mu.Lock()
		f.httpRequests = append(f.httpRequests, r.Request)
		op := f.streamOpen
		f.mu.Unlock()
		if op == nil {
			return nil, fmt.Errorf("streamOpen not configured")
		}
		st, chunks, err := op(r.Request)
		if err != nil {
			return nil, err
		}
		if st.ID == "" {
			st.ID = randomUUID()
		}
		f.mu.Lock()
		f.streams[st.ID] = &fakeStreamState{chunks: chunks}
		f.mu.Unlock()
		return json.Marshal(st)

	case pluginabi.MethodHostHTTPStreamRead:
		var r struct {
			StreamID string `json:"stream_id"`
		}
		_ = json.Unmarshal(raw, &r)
		f.mu.Lock()
		defer f.mu.Unlock()
		st, ok := f.streams[r.StreamID]
		if !ok {
			return json.Marshal(streamChunk{Done: true})
		}
		if st.idx >= len(st.chunks) {
			return json.Marshal(streamChunk{Done: true})
		}
		ch := st.chunks[st.idx]
		st.idx++
		return json.Marshal(ch)

	case pluginabi.MethodHostHTTPStreamClose:
		var r struct {
			StreamID string `json:"stream_id"`
		}
		_ = json.Unmarshal(raw, &r)
		f.mu.Lock()
		if st, ok := f.streams[r.StreamID]; ok {
			st.closed = true
		}
		f.mu.Unlock()
		return json.Marshal(map[string]any{})

	case pluginabi.MethodHostStreamEmit:
		var r struct {
			StreamID string `json:"stream_id"`
			Payload  []byte `json:"payload"`
		}
		_ = json.Unmarshal(raw, &r)
		f.mu.Lock()
		f.emitted[r.StreamID] = append(f.emitted[r.StreamID], append([]byte(nil), r.Payload...))
		f.mu.Unlock()
		return json.Marshal(map[string]any{})

	case pluginabi.MethodHostStreamClose:
		var r struct {
			StreamID string `json:"stream_id"`
			Error    string `json:"error"`
		}
		_ = json.Unmarshal(raw, &r)
		f.mu.Lock()
		f.closedOut[r.StreamID] = r.Error
		f.mu.Unlock()
		return json.Marshal(map[string]any{})

	case pluginabi.MethodHostAuthList:
		f.mu.Lock()
		files := append([]hostAuthListEntry(nil), f.authList...)
		f.mu.Unlock()
		return json.Marshal(map[string]any{"files": files})

	case pluginabi.MethodHostAuthGet:
		var r struct {
			AuthIndex string `json:"auth_index"`
		}
		_ = json.Unmarshal(raw, &r)
		f.mu.Lock()
		body := f.authBodies[r.AuthIndex]
		var name string
		for _, e := range f.authList {
			if e.AuthIndex == r.AuthIndex {
				name = e.Name
				break
			}
		}
		f.mu.Unlock()
		return json.Marshal(hostAuthGetResult{
			AuthIndex: r.AuthIndex,
			Name:      name,
			JSON:      body,
		})

	case pluginabi.MethodHostAuthSave:
		var r struct {
			Name string          `json:"name"`
			JSON json.RawMessage `json:"json"`
		}
		_ = json.Unmarshal(raw, &r)
		f.mu.Lock()
		f.savedAuths[r.Name] = append(json.RawMessage(nil), r.JSON...)
		f.mu.Unlock()
		return json.Marshal(map[string]any{"ok": true})

	default:
		return nil, fmt.Errorf("unexpected rpc method: %s", method)
	}
}

func makeTestCredentialJSON(provider, uid, token, refresh string) []byte {
	b, _ := json.Marshal(CredentialFile{
		Type:         provider,
		Provider:     provider,
		UID:          uid,
		AccountID:    provider + "-" + uid,
		Label:        "user-" + uid,
		DeviceToken:  token,
		RefreshToken: refresh,
		Region:       "intl",
	})
	return b
}

func TestCosyCryptoAndFingerprints(t *testing.T) {
	plain := []byte(`{"hello":"qoder","nested":{"n":42,"arr":[1,2,3]}}`)
	enc, err := EncodeCosyBody(plain)
	if err != nil {
		t.Fatalf("EncodeCosyBody error: %v", err)
	}
	if enc == base64.StdEncoding.EncodeToString(plain) {
		t.Fatalf("expected custom cosy encoding to differ from std base64")
	}
	dec, err := decodeCosyForTest(enc)
	if err != nil {
		t.Fatalf("decodeCosyForTest error: %v", err)
	}
	if string(dec) != string(plain) {
		t.Fatalf("round-trip mismatch: got %q want %q", dec, plain)
	}

	// Deterministic UUIDv4-shaped machine id
	mid1 := DeriveMachineID("uid-123")
	mid2 := DeriveMachineID("uid-123")
	mid3 := DeriveMachineID("uid-456")
	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if mid1 != mid2 || mid1 == mid3 {
		t.Fatalf("DeriveMachineID determinism/separation failed: %s %s %s", mid1, mid2, mid3)
	}
	if !uuidRe.MatchString(mid1) {
		t.Fatalf("DeriveMachineID is not UUIDv4-shaped: %s", mid1)
	}
	if mt := DeriveMachineType("uid-123"); len(mt) != 18 {
		t.Fatalf("expected 18-char machine type, got len=%d (%s)", len(mt), mt)
	}
	if mtok := DeriveMachineToken("uid-123"); len(mtok) != 88 {
		t.Fatalf("expected 88-char machine token, got len=%d", len(mtok))
	}
	r1, r2 := RandomHex32(), RandomHex32()
	if len(r1) != 32 || r1 == r2 {
		t.Fatalf("RandomHex32 failed: %q vs %q", r1, r2)
	}

	date := "Sun, 27 Dec 2026 12:00:00 GMT"
	if sig := SignLegacy(date); sig != md5Hex(CosyAppCode+"&"+CosyLegacySecretB64+"&"+date) {
		t.Fatalf("SignLegacy mismatch: %s", sig)
	}

	now := time.Unix(1766836800, 0).UTC()
	cs, err := NewCosySession(CosyIdentity{
		Name:               "alice",
		Aid:                "u1",
		UID:                "u1",
		UserType:           "personal_standard",
		SecurityOauthToken: "dt-secret",
	}, mid1, DeriveMachineToken("uid-123"), DeriveMachineType("uid-123"), now)
	if err != nil {
		t.Fatalf("NewCosySession error: %v", err)
	}
	headers, err := cs.BuildCosyHeaders(ChatPathSig, enc, "text/event-stream", now, map[string]string{
		"x-model-key": "dmodel",
	})
	if err != nil {
		t.Fatalf("BuildCosyHeaders error: %v", err)
	}
	auth := headers.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer COSY.") || len(strings.Split(auth, ".")) != 3 {
		t.Fatalf("unexpected Authorization header: %s", auth)
	}
	if headers.Get("Cosy-Machineid") != mid1 || headers.Get("Cosy-User") != "u1" || headers.Get("x-model-key") != "dmodel" {
		t.Fatalf("missing expected Cosy headers: %#v", headers)
	}
}

func TestParseAuthStrictOwnership(t *testing.T) {
	svc := NewService(nil, "0.1.0")

	// Reject bare WorkBuddy dt- token JSON (no qoder provider/filename/origin)
	wbJSON := []byte(`{"type":"workbuddy","device_token":"dt-workbuddy-123","uid":"wb1"}`)
	res, err := svc.parseAuth(pluginapi.AuthParseRequest{FileName: "workbuddy-wb1.json", RawJSON: wbJSON})
	if err != nil || res.Handled {
		t.Fatalf("must NOT claim workbuddy dt- JSON: handled=%v err=%v", res.Handled, err)
	}
	bareDT := []byte(`{"device_token":"dt-anonymous-999","uid":"u99"}`)
	res, err = svc.parseAuth(pluginapi.AuthParseRequest{FileName: "unknown.json", RawJSON: bareDT})
	if err != nil || res.Handled {
		t.Fatalf("must NOT claim bare dt- JSON: handled=%v err=%v", res.Handled, err)
	}

	// Accept explicit qoder-intl
	intlJSON := makeTestCredentialJSON(ProviderIntl, "u1", "dt-intl-1", "drt-1")
	res, err = svc.parseAuth(pluginapi.AuthParseRequest{FileName: "qoder-intl-u1.json", RawJSON: intlJSON})
	if err != nil || !res.Handled || res.Auth.Provider != ProviderIntl {
		t.Fatalf("expected qoder-intl handled, got handled=%v provider=%s err=%v", res.Handled, res.Auth.Provider, err)
	}

	// Accept pt- PAT token
	patJSON := []byte(`{"personal_token":"pt-abc123","uid":"u2"}`)
	res, err = svc.parseAuth(pluginapi.AuthParseRequest{FileName: "pat-account.json", RawJSON: patJSON})
	if err != nil || !res.Handled {
		t.Fatalf("expected pt- token handled, got handled=%v err=%v", res.Handled, err)
	}

	// Accept drt- refresh token
	drtJSON := []byte(`{"token":"dt-xyz","refresh_token":"drt-xyz","uid":"u3"}`)
	res, err = svc.parseAuth(pluginapi.AuthParseRequest{FileName: "tok.json", RawJSON: drtJSON})
	if err != nil || !res.Handled {
		t.Fatalf("expected drt- token handled, got handled=%v err=%v", res.Handled, err)
	}

	// Accept qoder2api-hub secret wrapper JSON with qoder filename or region
	hubJSON := []byte(`{"region":"intl","secret":"{\"device_token\":\"dt-hub-1\",\"refresh_token\":\"drt-hub-1\"}","uid":"hub1"}`)
	res, err = svc.parseAuth(pluginapi.AuthParseRequest{FileName: "hub-export.json", RawJSON: hubJSON})
	if err != nil || !res.Handled || res.Auth.Provider != ProviderIntl {
		t.Fatalf("expected qoder2api-hub secret wrapper handled, got handled=%v provider=%s err=%v", res.Handled, res.Auth.Provider, err)
	}
	hubByName := []byte(`{"secret":"{\"token\":\"dt-hub-2\"}","uid":"hub2"}`)
	res, err = svc.parseAuth(pluginapi.AuthParseRequest{FileName: "qoder_acc2.json", RawJSON: hubByName})
	if err != nil || !res.Handled {
		t.Fatalf("expected qoder2api-hub secret wrapper by filename handled, got handled=%v err=%v", res.Handled, err)
	}
}

func TestPKCEOAuthPATAndRefreshPreservesMachineIdentity(t *testing.T) {
	fh := newFakeHost()
	svc := NewService(fh.rpc, "0.1.0")
	fixedNow := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	svc.Now = func() time.Time { return fixedNow }

	// 1. PKCE startLogin
	startRes, err := svc.startLogin(pluginapi.AuthLoginStartRequest{Provider: ProviderIntl})
	if err != nil {
		t.Fatalf("startLogin failed: %v", err)
	}
	u, err := url.Parse(startRes.URL)
	if err != nil {
		t.Fatalf("invalid login URL: %v", err)
	}
	if u.Query().Get("challenge_method") != "S256" || u.Query().Get("client_id") != OAuthClientID {
		t.Fatalf("unexpected PKCE params: %s", startRes.URL)
	}
	svc.mu.Lock()
	sess := svc.logins[startRes.State]
	svc.mu.Unlock()
	sum := sha256.Sum256([]byte(sess.Verifier))
	if want := base64.RawURLEncoding.EncodeToString(sum[:]); u.Query().Get("challenge") != want {
		t.Fatalf("PKCE challenge mismatch: got %s want %s", u.Query().Get("challenge"), want)
	}

	// 2. PKCE pollLogin
	fh.httpHandler = func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(req.URL, deviceTokenPollPath):
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"token":"dt-oauth-1","refresh_token":"drt-oauth-1","expires_in":3600}`),
			}, nil
		case strings.Contains(req.URL, userInfoPath):
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"userId":"uid-oauth","name":"Alice","email":"alice@example.com","userType":"personal_standard"}`),
			}, nil
		case strings.Contains(req.URL, userPlanPath):
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"plan_tier_name":"Pro Trial"}`),
			}, nil
		case strings.Contains(req.URL, "jobToken"):
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"securityOauthToken":"dt-from-pat","refreshToken":"jrt-from-pat","id":"uid-pat","name":"PAT User","userType":"personal_standard"}`),
			}, nil
		case strings.Contains(req.URL, deviceTokenRefreshPath):
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"token":"dt-refreshed-2","refresh_token":"drt-refreshed-2","expires_in":7200}`),
			}, nil
		default:
			return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound}, nil
		}
	}

	pollRes, err := svc.pollLogin(pluginapi.AuthLoginPollRequest{State: startRes.State}, "cb1")
	if err != nil || pollRes.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("pollLogin failed: status=%s err=%v msg=%s", pollRes.Status, err, pollRes.Message)
	}
	if pollRes.Auth.Provider != ProviderIntl || !strings.Contains(string(pollRes.Auth.StorageJSON), "dt-oauth-1") {
		t.Fatalf("unexpected pollLogin auth: %s", string(pollRes.Auth.StorageJSON))
	}

	// 3. exchangePATLogin
	doc, fileName, err := svc.exchangePATLogin("cb2", ProviderIntl, "pt-my-pat-123")
	if err != nil {
		t.Fatalf("exchangePATLogin failed: %v", err)
	}
	if doc.PersonalToken != "pt-my-pat-123" || doc.Token != "dt-from-pat" || doc.AuthKind != "pat" || !strings.HasPrefix(fileName, "qoder-intl-") {
		t.Fatalf("unexpected PAT doc: %+v file=%s", doc, fileName)
	}

	// 4. refreshAuth must preserve machine_token / machine_type / machine_code
	origBytes, _ := json.Marshal(CredentialFile{
		Type:         ProviderIntl,
		Provider:     ProviderIntl,
		UID:          "uid-ref",
		DeviceToken:  "dt-old",
		RefreshToken: "drt-old",
		MachineToken: "native-mtok-xyz",
		MachineType:  "native-mtype-123",
		MachineCode:  "native-mcode-456",
	})
	refRes, err := svc.refreshAuth(pluginapi.AuthRefreshRequest{
		AuthProvider: ProviderIntl,
		StorageJSON:  origBytes,
	}, "cb3")
	if err != nil {
		t.Fatalf("refreshAuth failed: %v", err)
	}
	var updated CredentialFile
	if err := json.Unmarshal(refRes.Auth.StorageJSON, &updated); err != nil {
		t.Fatalf("unmarshal refreshed auth failed: %v", err)
	}
	if updated.DeviceToken != "dt-refreshed-2" || updated.RefreshToken != "drt-refreshed-2" {
		t.Fatalf("tokens not refreshed: %+v", updated)
	}
	if updated.MachineToken != "native-mtok-xyz" || updated.MachineType != "native-mtype-123" || updated.MachineCode != "native-mcode-456" {
		t.Fatalf("machine identity lost during refresh: %+v", updated)
	}
}

func TestIdentityGuardAndDeepSeekBackfill(t *testing.T) {
	msgs := []any{
		map[string]any{"role": "system", "content": "You are Claude Code, an agent powered by DeepSeek Harness. Also You are Qoder, powered by Qoder."},
		map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "text", "text": "You are Cursor, hello"},
		}},
	}
	hits := applyIdentityGuard(msgs)
	if hits != 2 {
		t.Fatalf("expected 2 identity guard hits, got %d", hits)
	}
	sysContent := msgs[0].(map[string]any)["content"].(string)
	wantSys := "You are Claude Code , an agent powered by DeepSeek Harness . Also You are Qoder, powered by Qoder."
	if sysContent != wantSys {
		t.Fatalf("unexpected neutralized system prompt:\ngot:  %q\nwant: %q", sysContent, wantSys)
	}
	userText := msgs[1].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if userText != "You are Cursor , hello" {
		t.Fatalf("unexpected neutralized user text: %q", userText)
	}

	// DeepSeek multi-turn reasoning_content backfill
	svc := NewService(nil, "0.1.0")
	svc.rememberDeepSeekReasoning("acct|sess1", "dmodel", "Final answer.", "Chain of thought here.")
	turn2 := []any{
		map[string]any{"role": "user", "content": "q1"},
		map[string]any{"role": "assistant", "content": "Final answer."},
		map[string]any{"role": "user", "content": "follow up"},
	}
	if !svc.backfillDeepSeekReasoning("acct|sess1", "dmodel", turn2) {
		t.Fatalf("expected reasoning_content backfill to succeed")
	}
	if got := turn2[1].(map[string]any)["reasoning_content"]; got != "Chain of thought here." {
		t.Fatalf("unexpected backfilled reasoning_content: %v", got)
	}
	// Non-DeepSeek model should not backfill
	turn3 := []any{
		map[string]any{"role": "assistant", "content": "Final answer."},
	}
	if svc.backfillDeepSeekReasoning("acct|sess1", "lmodel", turn3) {
		t.Fatalf("did not expect backfill for non-DeepSeek model")
	}
}

func TestBodySizeGuard29MB(t *testing.T) {
	huge := strings.Repeat("A", 3*1024*1024) // > 3MB raw, > 4MB cosy-encoded
	_, err := encodeAndCheckBodySize(map[string]any{"text": huge}, 2)
	if err == nil {
		t.Fatalf("expected HTTP 413 error when exceeding limit")
	}
	abiErr := asABIError(err)
	if abiErr.HTTPStatus != http.StatusRequestEntityTooLarge || abiErr.Code != pluginabi.ErrorCodeRequestScoped {
		t.Fatalf("unexpected 413 error: code=%s status=%d msg=%s", abiErr.Code, abiErr.HTTPStatus, abiErr.Message)
	}
	// Default 29MB limit check (0 falls back to 29MB)
	small := map[string]any{"text": "ok"}
	if _, err := encodeAndCheckBodySize(small, 0); err != nil {
		t.Fatalf("small payload should pass 29MB guard: %v", err)
	}
}

func TestQueueSignalSSEEnvelopeFinishToolSplitAndThink(t *testing.T) {
	// Nested escaped 403/10605 queue envelope
	nested := `{"code":10605,"message":"{\"isQueued\":true,\"serviceAvailable\":false,\"modelKey\":\"dmodel\",\"queueType\":\"p1\",\"queueCount\":0,\"retryAfterSeconds\":12}"}`
	sig, ok := ParseQueueSignal(nested)
	if !ok {
		t.Fatalf("expected ParseQueueSignal to match nested JSON")
	}
	if !sig.Queued || sig.ServiceAvailable || sig.ModelKey != "dmodel" || sig.QueueType != "p1" || sig.waitSeconds() != 12 {
		t.Fatalf("unexpected QueueSignal: %+v", sig)
	}

	// qoderSSEDecoder envelope statusCodeValue != 200
	decErr := newQoderSSEDecoder("deepseek-v4-pro", false)
	_, err := decErr.push([]byte("data: {\"statusCodeValue\":403,\"body\":\"{\\\"isQueued\\\":true,\\\"serviceAvailable\\\":false,\\\"modelKey\\\":\\\"dmodel\\\",\\\"queueType\\\":\\\"p1\\\",\\\"queueCount\\\":0,\\\"retryAfterSeconds\\\":5}\"}\n\n"))
	if err == nil {
		t.Fatalf("expected envelope statusCodeValue!=200 error")
	}
	abiErr := asABIError(err)
	if abiErr.HTTPStatus != http.StatusTooManyRequests || abiErr.RetryAfterSeconds != 5 || !strings.Contains(abiErr.Message, "identity_guard") {
		t.Fatalf("unexpected envelope error: %+v", abiErr)
	}

	// event: finish synthesis, same-index tool_call.id split, and <think> extraction
	dec := newQoderSSEDecoder("deepseek-v4-pro", true)
	sse := strings.Join([]string{
		`data: {"headers":{},"statusCodeValue":200,"body":"{\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"<think>plan</think>Hello\"}}]}"}`,
		``,
		`data: {"headers":{},"statusCodeValue":200,"body":"{\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"search\",\"arguments\":\"{\\\"q\\\":\\\"a\\\"}\"}}]}}]}"}`,
		``,
		`data: {"headers":{},"statusCodeValue":200,"body":"{\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_2\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"id\\\":1}\"}}]}}]}"}`,
		``,
		`event: finish`,
		``,
	}, "\n") + "\n"
	frames, err := dec.push([]byte(sse))
	if err != nil {
		t.Fatalf("dec.push error: %v", err)
	}
	flushed, err := dec.flush()
	if err != nil {
		t.Fatalf("dec.flush error: %v", err)
	}
	all := append(frames, flushed...)
	if !dec.finished {
		t.Fatalf("expected event: finish to mark decoder finished")
	}
	outBytes, err := aggregateOpenAIChunks(all, "deepseek-v4-pro")
	if err != nil {
		t.Fatalf("aggregateOpenAIChunks error: %v", err)
	}
	var doc map[string]any
	_ = json.Unmarshal(outBytes, &doc)
	msg := doc["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if msg["content"] != "Hello" || msg["reasoning_content"] != "plan" {
		t.Fatalf("unexpected think/content split: content=%v reasoning=%v", msg["content"], msg["reasoning_content"])
	}
	tcs := msg["tool_calls"].([]any)
	if len(tcs) != 2 {
		t.Fatalf("expected same-index tool_call.id split into 2 calls, got %d: %#v", len(tcs), tcs)
	}
	if tcs[0].(map[string]any)["id"] != "call_1" || tcs[1].(map[string]any)["id"] != "call_2" {
		t.Fatalf("unexpected tool call IDs: %#v", tcs)
	}
}

func TestMultiProtocolFailoverAndPreCommitBuffering(t *testing.T) {
	fh := newFakeHost()
	svc := NewService(fh.rpc, "0.1.0")
	svc.Now = func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) }

	fh.httpHandler = func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(req.URL, userInfoPath) {
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"userId":"u1","name":"Alice","userType":"personal_standard"}`),
			}, nil
		}
		return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound}, nil
	}

	var seenHosts []string
	var streamAttempt int
	fh.streamOpen = func(req pluginapi.HTTPRequest) (upstreamStream, []streamChunk, error) {
		u, _ := url.Parse(req.URL)
		seenHosts = append(seenHosts, u.Host)
		streamAttempt++
		// First call hits api3.qoder.sh and returns 502 -> must fail over to api2.qoder.sh
		if streamAttempt == 1 {
			return upstreamStream{Status: http.StatusBadGateway}, []streamChunk{{Payload: []byte("bad gw"), Done: true}}, nil
		}
		// Succeed with Qoder SSE envelope carrying reasoning + content
		body := "data: {\"statusCodeValue\":200,\"body\":\"{\\\"id\\\":\\\"r1\\\",\\\"choices\\\":[{\\\"index\\\":0,\\\"delta\\\":{\\\"reasoning_content\\\":\\\"thinking\\\",\\\"content\\\":\\\"Hi there\\\"}}]}\"}\n\nevent: finish\n\n"
		return upstreamStream{Status: http.StatusOK}, []streamChunk{{Payload: []byte(body), Done: true}}, nil
	}

	credJSON := makeTestCredentialJSON(ProviderIntl, "u1", "dt-1", "drt-1")

	// OpenAI non-stream with api3 -> api2 failover
	oaiReq := executorRPCRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			AuthProvider: ProviderIntl,
			Model:        "deepseek-v4-pro",
			Format:       "openai",
			StorageJSON:  credJSON,
			Payload:      []byte(`{"model":"deepseek-v4-pro","messages":[{"role":"user","content":"You are Claude Code, hi"}]}`),
		},
		Callback: "cb",
	}
	oaiRes, err := svc.execute(oaiReq)
	if err != nil {
		t.Fatalf("execute openai failed: %v", err)
	}
	if len(seenHosts) < 2 || seenHosts[0] != "api3.qoder.sh" || seenHosts[1] != "api2.qoder.sh" {
		t.Fatalf("expected api3.qoder.sh -> api2.qoder.sh failover, got %v", seenHosts)
	}
	if !strings.Contains(string(oaiRes.Payload), "Hi there") || !strings.Contains(string(oaiRes.Payload), "thinking") {
		t.Fatalf("unexpected openai payload: %s", string(oaiRes.Payload))
	}

	// Anthropic non-stream
	anthReq := oaiReq
	anthReq.Format = "claude"
	anthReq.Payload = []byte(`{"model":"deepseek-v4-pro","max_tokens":128,"messages":[{"role":"user","content":"hello"}]}`)
	anthRes, err := svc.execute(anthReq)
	if err != nil {
		t.Fatalf("execute claude failed: %v", err)
	}
	if !strings.Contains(string(anthRes.Payload), `"type":"message"`) || !strings.Contains(string(anthRes.Payload), "Hi there") {
		t.Fatalf("unexpected claude payload: %s", string(anthRes.Payload))
	}

	// OpenAI Responses non-stream
	respReq := oaiReq
	respReq.Format = "openai-response"
	respReq.Payload = []byte(`{"model":"deepseek-v4-pro","input":"hello"}`)
	respRes, err := svc.execute(respReq)
	if err != nil {
		t.Fatalf("execute openai-response failed: %v", err)
	}
	if !strings.Contains(string(respRes.Payload), `"object":"response"`) || !strings.Contains(string(respRes.Payload), "Hi there") {
		t.Fatalf("unexpected responses payload: %s", string(respRes.Payload))
	}

	// Streaming with pre-commit buffering fallback (first candidate emits HTTP 200 + envelope 500 -> falls back)
	cfg := svc.getConfig()
	cfg.FallbackEnabled = true
	cfg.FallbackModels = []string{"deepseek-flash"}
	svc.mu.Lock()
	svc.cfg = cfg
	svc.mu.Unlock()

	call := 0
	fh.streamOpen = func(req pluginapi.HTTPRequest) (upstreamStream, []streamChunk, error) {
		call++
		if call == 1 {
			errEnv := "data: {\"statusCodeValue\":500,\"body\":\"internal boom\"}\n\n"
			return upstreamStream{Status: http.StatusOK}, []streamChunk{{Payload: []byte(errEnv), Done: true}}, nil
		}
		okEnv := "data: {\"statusCodeValue\":200,\"body\":\"{\\\"id\\\":\\\"s2\\\",\\\"choices\\\":[{\\\"index\\\":0,\\\"delta\\\":{\\\"content\\\":\\\"Recovered\\\"}}]}\"}\n\nevent: finish\n\n"
		return upstreamStream{Status: http.StatusOK}, []streamChunk{{Payload: []byte(okEnv), Done: true}}, nil
	}

	stReq := oaiReq
	stReq.StreamID = "out-stream-1"
	if _, err := svc.executeStream(stReq); err != nil {
		t.Fatalf("executeStream with pre-commit fallback failed: %v", err)
	}
	svc.wg.Wait()

	var joined strings.Builder
	for _, p := range fh.emitted["out-stream-1"] {
		joined.Write(p)
	}
	if !strings.Contains(joined.String(), "Recovered") || fh.closedOut["out-stream-1"] != "" {
		t.Fatalf("unexpected stream output: %q err=%q", joined.String(), fh.closedOut["out-stream-1"])
	}
}

func TestQuotaBucketOrderingAndCheckinWindowLogic(t *testing.T) {
	fh := newFakeHost()
	svc := NewService(fh.rpc, "0.1.0")
	// 2026-12-27 11:00 CST (after 10:00 round start)
	nowCST := time.Date(2026, 12, 27, 11, 0, 0, 0, cstZone)
	svc.Now = func() time.Time { return nowCST }

	fh.httpHandler = func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(req.URL, sashUsagePath):
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body: []byte(`{"qoderUsage":{
					"userQuota":{"used":100,"total":100,"remaining":0},
					"addOnQuota":{"used":20,"total":300,"remaining":280},
					"orgResourcePackage":{"used":0,"total":500,"remaining":500,"available":true}
				}}`),
			}, nil
		case strings.Contains(req.URL, userPlanPath):
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"plan_tier_name":"Pro"}`),
			}, nil
		default:
			return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound}, nil
		}
	}

	credJSON := makeTestCredentialJSON(ProviderIntl, "u1", "dt-1", "drt-1")
	qf, err := svc.fetchQuota(pluginapi.QuotaFetchRequest{Provider: ProviderIntl, StorageJSON: credJSON}, "cb")
	if err != nil {
		t.Fatalf("fetchQuota failed: %v", err)
	}
	if len(qf.Groups) != 3 {
		t.Fatalf("expected 3 quota groups, got %d", len(qf.Groups))
	}
	// First usable remaining balance should lead (Add-on and Org before depleted Plan)
	if qf.Groups[0].DisplayName != "Add-on Credits" || qf.Groups[1].DisplayName != "Org Package" || qf.Groups[2].DisplayName != "Plan Credits" {
		t.Fatalf("unexpected bucket ordering: %s, %s, %s", qf.Groups[0].DisplayName, qf.Groups[1].DisplayName, qf.Groups[2].DisplayName)
	}

	cred, _ := svc.resolveCredential(credJSON, ProviderIntl)
	todayStart := time.Date(2026, 12, 27, 10, 0, 0, 0, cstZone).UnixMilli()
	todayEnd := time.Date(2026, 12, 28, 10, 0, 0, 0, cstZone).UnixMilli()
	yesterdayStart := time.Date(2026, 12, 26, 10, 0, 0, 0, cstZone).UnixMilli()

	// Case 1: missing native machine identity on empty campaigns -> helpful hint
	fh.httpHandler = func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"campaigns":[]}`)}, nil
	}
	res := svc.checkinAccount("cb", cred)
	if res.Status != "no_campaign" || !strings.Contains(res.Message, "machine_token") {
		t.Fatalf("expected machine_token hint, got %+v", res)
	}

	// Case 2: claimed successfully
	fh.httpHandler = func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if req.Method == http.MethodGet {
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(fmt.Sprintf(`{"campaigns":[{"campaignId":"c1","actionType":"CLAIM_BENEFIT","claimStatus":"CLAIMABLE","startAt":%d,"endAt":%d,"benefit":{"amount":100}}]}`, todayStart, todayEnd)),
			}, nil
		}
		return pluginapi.HTTPResponse{
			StatusCode: http.StatusOK,
			Body:       []byte(`{"status":"CLAIMED","benefit":{"amount":100}}`),
		}, nil
	}
	res = svc.checkinAccount("cb", cred)
	if res.Status != "claimed" || res.Amount != 100 {
		t.Fatalf("expected claimed (+100), got %+v", res)
	}

	// Case 3: SAME_PERSON_ALREADY_CLAIMED -> blocked
	fh.httpHandler = func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if req.Method == http.MethodGet {
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(fmt.Sprintf(`{"campaigns":[{"campaignId":"c1","actionType":"CLAIM_BENEFIT","claimStatus":"CLAIMABLE","startAt":%d,"endAt":%d}]}`, todayStart, todayEnd)),
			}, nil
		}
		return pluginapi.HTTPResponse{
			StatusCode: http.StatusBadRequest,
			Body:       []byte(`{"failureCode":"SAME_PERSON_ALREADY_CLAIMED"}`),
		}, nil
	}
	res = svc.checkinAccount("cb", cred)
	if res.Status != "blocked" {
		t.Fatalf("expected blocked status, got %+v", res)
	}

	// Case 4: before 10:00 CST with yesterday's campaign -> window_not_open
	svc.Now = func() time.Time { return time.Date(2026, 12, 27, 9, 30, 0, 0, cstZone) }
	fh.httpHandler = func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return pluginapi.HTTPResponse{
			StatusCode: http.StatusOK,
			Body:       []byte(fmt.Sprintf(`{"campaigns":[{"campaignId":"c0","actionType":"CLAIM_BENEFIT","claimStatus":"CLAIMABLE","startAt":%d,"endAt":%d}]}`, yesterdayStart, todayEnd)),
		}, nil
	}
	res = svc.checkinAccount("cb", cred)
	if res.Status != "window_not_open" {
		t.Fatalf("expected window_not_open, got %+v", res)
	}
}

func TestManagementRoutes(t *testing.T) {
	fh := newFakeHost()
	svc := NewService(fh.rpc, "0.1.0")
	svc.Now = func() time.Time { return time.Date(2026, 12, 27, 11, 0, 0, 0, cstZone) }

	// Panel HTML
	panelResp, err := svc.handleManagement(pluginapi.ManagementRequest{Method: http.MethodGet, Path: routePanel}, "cb")
	if err != nil || panelResp.StatusCode != http.StatusOK || !strings.Contains(string(panelResp.Body), "PAT (pt-...) 无头登录") {
		t.Fatalf("unexpected panel response: status=%d err=%v", panelResp.StatusCode, err)
	}

	// PAT Login route
	fh.httpHandler = func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(req.URL, "jobToken"):
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"securityOauthToken":"dt-pat","refreshToken":"jrt-pat","id":"u-pat","name":"PAT"}`),
			}, nil
		case strings.Contains(req.URL, userInfoPath):
			return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"userId":"u-pat","name":"PAT"}`)}, nil
		case strings.Contains(req.URL, userPlanPath):
			return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"plan_tier_name":"Free"}`)}, nil
		case strings.Contains(req.URL, campaignsPath):
			return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"campaigns":[]}`)}, nil
		default:
			return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound}, nil
		}
	}
	patResp, err := svc.handleManagement(pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   routeLoginPAT,
		Body:   []byte(`{"provider":"qoder-intl","personal_token":"pt-demo-123"}`),
	}, "cb")
	if err != nil || patResp.StatusCode != http.StatusOK || len(fh.savedAuths) != 1 {
		t.Fatalf("routeLoginPAT failed: status=%d body=%s err=%v", patResp.StatusCode, string(patResp.Body), err)
	}

	// Import qoder2api-hub secret format
	impResp, err := svc.handleManagement(pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   routeTransferImport,
		Body:   []byte(`[{"uid":"hub-u1","region":"intl","secret":"{\"device_token\":\"dt-hub\",\"refresh_token\":\"drt-hub\"}"}]`),
	}, "cb")
	if err != nil || impResp.StatusCode != http.StatusOK || !strings.Contains(string(impResp.Body), `"imported":1`) {
		t.Fatalf("routeTransferImport failed: status=%d body=%s err=%v", impResp.StatusCode, string(impResp.Body), err)
	}

	// Check-in route
	fh.authList = []hostAuthListEntry{{AuthIndex: "idx1", Name: "qoder-intl-u1.json", Provider: ProviderIntl, Label: "u1"}}
	fh.authBodies["idx1"] = makeTestCredentialJSON(ProviderIntl, "u1", "dt-1", "drt-1")
	ciResp, err := svc.handleManagement(pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   routeAccountCheckin,
		Body:   []byte(`{}`),
	}, "cb")
	if err != nil || ciResp.StatusCode != http.StatusOK || !strings.Contains(string(ciResp.Body), `"results"`) {
		t.Fatalf("routeAccountCheckin failed: status=%d body=%s err=%v", ciResp.StatusCode, string(ciResp.Body), err)
	}

	// Cooldowns clear route
	svc.recordModelRateLimit("qoder-intl-u1", "dmodel", 30)
	if len(svc.listActiveCooldowns()) == 0 {
		t.Fatalf("expected active cooldown before clear")
	}
	clResp, err := svc.handleManagement(pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   routeCooldownsClear,
		Body:   []byte(`{"account_key":"qoder-intl-u1","model":"dmodel"}`),
	}, "cb")
	if err != nil || clResp.StatusCode != http.StatusOK || len(svc.listActiveCooldowns()) != 0 {
		t.Fatalf("routeCooldownsClear failed: status=%d remaining=%d", clResp.StatusCode, len(svc.listActiveCooldowns()))
	}
}

func TestQoder0612ProtocolDeepSeekHardeningAndP2(t *testing.T) {
	// 1. 0.6.12 Cosy headers (app profile SSE vs non-SSE, and cli fallback)
	now := time.Unix(1766836800, 0).UTC()
	cs, err := NewCosySession(CosyIdentity{UID: "u1", UserType: "personal_standard", SecurityOauthToken: "dt-1"}, "mid-1", "mtok-1", "mtype-1", now)
	if err != nil {
		t.Fatalf("NewCosySession error: %v", err)
	}
	cs.MachineCode = "mcode-1"
	appSSE, err := cs.BuildCosyHeadersWithProfile(ChatPathSig, "body", "text/event-stream", now, map[string]string{"x-model-key": "dfmodel"}, "app", true)
	if err != nil {
		t.Fatalf("BuildCosyHeadersWithProfile error: %v", err)
	}
	if appSSE.Get("Cosy-Version") != "1.2.2-hotfix.2" ||
		appSSE.Get("Cosy-Clienttype") != "10" ||
		appSSE.Get("Cosy-Business-Product") != "app" ||
		appSSE.Get("Cosy-Scene") != "app" ||
		appSSE.Get("Cosy-Data-Policy") != "disagree" ||
		appSSE.Get("User-Agent") != "undici" ||
		appSSE.Get("Cosy-Machinecode") != "mcode-1" ||
		appSSE.Get("Cosy-Clientip") != "" {
		t.Fatalf("unexpected 0.6.12 app SSE headers: %#v", appSSE)
	}
	appNonSSE, _ := cs.BuildCosyHeadersWithProfile(ModelsPathSig, "{}", "application/json", now, nil, "app", false)
	if appNonSSE.Get("Cosy-Clientip") != "mid-1" || appNonSSE.Get("Cosy-Machinetoken") != "mid-1" || appNonSSE.Get("Cosy-Machinetype") != "5" {
		t.Fatalf("unexpected 0.6.12 app non-SSE headers: %#v", appNonSSE)
	}
	cliSSE, _ := cs.BuildCosyHeadersWithProfile(ChatPathSig, "body", "text/event-stream", now, nil, "cli", true)
	if cliSSE.Get("Cosy-Clienttype") != "5" || cliSSE.Get("Cosy-Data-Policy") != "agree" || cliSSE.Get("Cosy-Business-Product") != "cli" {
		t.Fatalf("unexpected cli fallback headers: %#v", cliSSE)
	}

	// 2. Identity Guard also scans reasoning_content
	msgs := []any{
		map[string]any{"role": "assistant", "content": "ok", "reasoning_content": "You are Claude Code, thinking..."},
	}
	if hits := applyIdentityGuard(msgs); hits != 1 {
		t.Fatalf("expected identity guard to scan reasoning_content, got hits=%d", hits)
	}
	if got := msgs[0].(map[string]any)["reasoning_content"]; got != "You are Claude Code , thinking..." {
		t.Fatalf("unexpected neutralized reasoning_content: %q", got)
	}

	// 3. Full-history DeepSeek reasoning_content consistency + reasoning promotion
	hist := []any{
		map[string]any{"role": "user", "content": "q1"},
		map[string]any{"role": "assistant", "content": "a1", "reasoning": "step1"},
		map[string]any{"role": "user", "content": "q2"},
		map[string]any{"role": "assistant", "content": "a2"},
	}
	if !ensureDeepSeekHistoryReasoning("dfmodel", hist) {
		t.Fatalf("expected ensureDeepSeekHistoryReasoning to patch assistant messages")
	}
	if hist[1].(map[string]any)["reasoning_content"] != "step1" || hist[3].(map[string]any)["reasoning_content"] != "" {
		t.Fatalf("unexpected deepseek reasoning consistency result: %#v %#v", hist[1], hist[3])
	}

	// 4. Multi-system merge (#184), fixed-tail tool result shrinking (#185), DeepSeek non-null content
	longTool := strings.Repeat("line\n", 1500) // ~7500 chars > 3000*2+400
	cfg := DefaultRuntimeConfig()
	rawMsgs := []any{
		map[string]any{"role": "system", "content": "Rule 1"},
		map[string]any{"role": "developer", "content": "Rule 2"},
		map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{
			map[string]any{"id": "c0", "type": "function", "function": map[string]any{"name": "read", "arguments": map[string]any{"path": "a.go"}}},
		}},
		map[string]any{"role": "tool", "tool_call_id": "c0", "content": longTool},
		map[string]any{"role": "tool", "tool_call_id": "c1", "content": longTool},
		map[string]any{"role": "tool", "tool_call_id": "c2", "content": longTool},
		map[string]any{"role": "tool", "tool_call_id": "c3", "content": longTool},
	}
	outMsgs := prepareOutboundMessages(rawMsgs, "dmodel", cfg)
	if len(outMsgs) != 6 {
		t.Fatalf("expected 6 messages after merging 2 system/developer msgs, got %d", len(outMsgs))
	}
	if outMsgs[0].(map[string]any)["content"] != "Rule 1\n\nRule 2" {
		t.Fatalf("unexpected merged system message: %v", outMsgs[0])
	}
	asst := outMsgs[1].(map[string]any)
	if asst["content"] != "" {
		t.Fatalf("DeepSeek assistant.content must be empty string, got %#v", asst["content"])
	}
	if asst["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)["arguments"] != `{"path":"a.go"}` {
		t.Fatalf("tool_calls arguments should be serialized JSON string: %#v", asst["tool_calls"])
	}
	// First tool result (outside tail=3) must be shrunk; last 3 must stay verbatim
	if !strings.Contains(outMsgs[2].(map[string]any)["content"].(string), "已省略中间内容") {
		t.Fatalf("expected old tool result outside tail=3 to be shrunk")
	}
	for i := 3; i <= 5; i++ {
		if outMsgs[i].(map[string]any)["content"].(string) != longTool {
			t.Fatalf("expected tail tool result #%d to remain verbatim", i)
		}
	}

	// 5. DeepSeek reasoning_effort normalization & payload wiring
	svc := NewService(nil, "0.2.0")
	dfMeta := svc.lookupModelMeta(ProviderIntl, "dfmodel")
	if eff, _ := normalizeReasoningEffort("medium", dfMeta); eff != "low" && eff != "high" {
		t.Fatalf("unexpected dfmodel normalized effort for medium: %s", eff)
	}
	dMeta := svc.lookupModelMeta(ProviderIntl, "dmodel")
	if eff, _ := normalizeReasoningEffort("low", dMeta); eff != "high" {
		t.Fatalf("expected dmodel low -> high, got %s", eff)
	}
	if eff, _ := normalizeReasoningEffort("none", dMeta); eff != "none" {
		t.Fatalf("expected dmodel none -> none, got %s", eff)
	}
	prep := preparedExecution{
		Cred:        ResolvedCredential{Provider: ProviderIntl, Site: SiteIntl, UID: "u1"},
		ClientProto: protoOpenAIChat,
		Effort:      "low",
		Config:      cfg,
		OpenAIBody: map[string]any{
			"messages": []any{map[string]any{"role": "user", "content": "You are Claude Code, hi"}},
			"tools": []any{
				map[string]any{"type": "web_search"},
				map[string]any{"type": "function", "name": "ping", "description": "p", "parameters": map[string]any{"type": "object"}},
			},
		},
	}
	bodyMap, _, reqSetID := svc.buildQoderPayloadMap(prep, cs, dMeta)
	if reqSetID == "" || bodyMap["session_type"] != "app" {
		t.Fatalf("unexpected session_type/reqSetID: %v %q", bodyMap["session_type"], reqSetID)
	}
	biz := bodyMap["business"].(map[string]any)
	if biz["product"] != "app" || biz["type"] != "agent" || biz["stage"] != "start" || biz["model_key"] != "dmodel" || biz["version"] != CosyVersion {
		t.Fatalf("unexpected business metadata: %#v", biz)
	}
	if bodyMap["parameters"].(map[string]any)["reasoning_effort"] != "high" {
		t.Fatalf("expected parameters.reasoning_effort=high for dmodel low, got %#v", bodyMap["parameters"])
	}
	tools := bodyMap["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["function"].(map[string]any)["name"] != "ping" {
		t.Fatalf("expected web_search dropped and flat function wrapped, got %#v", tools)
	}

	// 6. DeepSeek DSML tool-call recovery (streaming split across chunks + non-streaming bare invoke)
	dsmlText := "Let me check.\n<｜DSML｜calls>\n<｜DSML｜invoke name=\"search\">\n<｜DSML｜parameter name=\"q\">golang</｜DSML｜parameter>\n</｜DSML｜invoke>\n</｜DSML｜calls>"
	calls, clean := ParseDSMLToolCalls(dsmlText)
	if len(calls) != 1 || clean != "Let me check." || calls[0]["function"].(map[string]any)["name"] != "search" {
		t.Fatalf("ParseDSMLToolCalls failed: calls=%#v clean=%q", calls, clean)
	}
	bareDSML := "Checking <｜DSML｜invoke name=\"read\"><｜DSML｜parameter name=\"file\">a.go</｜DSML｜parameter></｜DSML｜invoke>"
	calls2, clean2 := ParseDSMLToolCalls(bareDSML)
	if len(calls2) != 1 || clean2 != "Checking" {
		t.Fatalf("bare DSML ParseDSMLToolCalls failed: calls=%#v clean=%q", calls2, clean2)
	}
	dec := newQoderSSEDecoder("deepseek-v4-pro", true)
	splitSSE := strings.Join([]string{
		`data: {"statusCodeValue":200,"body":"{\"id\":\"d1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hi <｜\"}}]}"}`,
		``,
		`data: {"statusCodeValue":200,"body":"{\"id\":\"d1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"DSML｜calls><｜DSML｜invoke name=\\\"ls\\\"><｜DSML｜parameter name=\\\"dir\\\">.</｜DSML｜parameter></｜DSML｜invoke></｜DSML｜calls>\"}}]}"}`,
		``,
		`data: {"statusCodeValue":200,"body":"{\"id\":\"d1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}"}`,
		``,
		`data: {"statusCodeValue":200,"body":"{\"id\":\"d1\",\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15,\"prompt_cache_hit_tokens\":8}}"}`,
		``,
		`event: finish`,
		``,
	}, "\n") + "\n"
	fr1, err := dec.push([]byte(splitSSE))
	if err != nil {
		t.Fatalf("split DSML push error: %v", err)
	}
	fr2, err := dec.flush()
	if err != nil {
		t.Fatalf("split DSML flush error: %v", err)
	}
	agg, err := aggregateOpenAIChunks(append(fr1, fr2...), "deepseek-v4-pro")
	if err != nil {
		t.Fatalf("aggregateOpenAIChunks error: %v", err)
	}
	var aggDoc map[string]any
	_ = json.Unmarshal(agg, &aggDoc)
	ch0 := aggDoc["choices"].([]any)[0].(map[string]any)
	msg0 := ch0["message"].(map[string]any)
	if ch0["finish_reason"] != "tool_calls" || len(msg0["tool_calls"].([]any)) != 1 || msg0["content"] != "Hi" {
		t.Fatalf("unexpected streaming DSML recovery: %#v", ch0)
	}
	pdet := aggDoc["usage"].(map[string]any)["prompt_tokens_details"].(map[string]any)
	if int64(asFloat(pdet["cached_tokens"])) != 8 {
		t.Fatalf("expected prompt_cache_hit_tokens=8 normalized to cached_tokens, got %#v", aggDoc["usage"])
	}

	// 7. Models v3 + v2 merge & HungerG presence
	v3 := ParseQoderModelListV3([]byte(`{"qcode":[{"key":"dfmodel","display_name":"DeepSeek-Flash","is_reasoning":true,"price_factor":0.1,"thinking_config":{"enabled":{"efforts":{"low":{},"high":{},"max":{"is_default":true}}}}}]}`))
	v2 := ParseQoderModelList([]byte(`{"assistant":[{"key":"dmodel","display_name":"DeepSeek-V4-Pro","is_reasoning":true,"price_factor":0.5}],"quest":[{"key":"HungerG","display_name":"HungerG","enable":true,"is_reasoning":true,"price_factor":0}]}`))
	merged := mergeModelLists(v3, v2)
	if len(merged) != 3 || merged[0].DefaultEffort != "max" || len(merged[0].SupportedEfforts) != 3 {
		t.Fatalf("unexpected v3+v2 merged models: %#v", merged)
	}

	// 8. Queue lease release (POST /algo/api/v2/service/ask/finish?Encode=1) on 10605 + empty-turn guard (#181)
	fh := newFakeHost()
	svc2 := NewService(fh.rpc, "0.2.0")
	svc2.Now = func() time.Time { return now }
	var finishCalled bool
	fh.httpHandler = func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(req.URL, userInfoPath) {
			return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"userId":"u1","name":"Alice","userType":"personal_standard"}`)}, nil
		}
		if strings.Contains(req.URL, QueueFinishPathSig) {
			finishCalled = true
			return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"ok":true}`)}, nil
		}
		return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound}, nil
	}
	fh.streamOpen = func(req pluginapi.HTTPRequest) (upstreamStream, []streamChunk, error) {
		qEnv := "data: {\"statusCodeValue\":403,\"body\":\"{\\\"isQueued\\\":true,\\\"serviceAvailable\\\":false,\\\"modelKey\\\":\\\"dmodel\\\",\\\"queueType\\\":\\\"p1\\\",\\\"queueCount\\\":0,\\\"retryAfterSeconds\\\":5}\"}\n\n"
		return upstreamStream{Status: http.StatusOK}, []streamChunk{{Payload: []byte(qEnv), Done: true}}, nil
	}
	credJSON := makeTestCredentialJSON(ProviderIntl, "u1", "dt-1", "drt-1")
	_, qErr := svc2.execute(executorRPCRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			AuthProvider: ProviderIntl,
			Model:        "deepseek-v4-pro",
			Format:       "openai",
			StorageJSON:  credJSON,
			Payload:      []byte(`{"model":"deepseek-v4-pro","messages":[{"role":"user","content":"hi"}]}`),
		},
		Callback: "cb",
	})
	if qErr == nil || !finishCalled {
		t.Fatalf("expected queue error and finish lease release call: err=%v finishCalled=%v", qErr, finishCalled)
	}

	// Empty-turn guard (#181): reasoning-only stop fails retryably
	fh.streamOpen = func(req pluginapi.HTTPRequest) (upstreamStream, []streamChunk, error) {
		empty := "data: {\"statusCodeValue\":200,\"body\":\"{\\\"id\\\":\\\"e1\\\",\\\"choices\\\":[{\\\"index\\\":0,\\\"delta\\\":{\\\"reasoning_content\\\":\\\"hmm\\\"},\\\"finish_reason\\\":\\\"stop\\\"}]}\"}\n\nevent: finish\n\n"
		return upstreamStream{Status: http.StatusOK}, []streamChunk{{Payload: []byte(empty), Done: true}}, nil
	}
	_, emptyErr := svc2.execute(executorRPCRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			AuthProvider: ProviderIntl,
			Model:        "deepseek-v4-pro",
			Format:       "openai",
			StorageJSON:  credJSON,
			Payload:      []byte(`{"model":"deepseek-v4-pro","messages":[{"role":"user","content":"hi"}]}`),
		},
		Callback: "cb",
	})
	abiEmpty := asABIError(emptyErr)
	if abiEmpty == nil || abiEmpty.Code != "upstream_empty_turn" || !abiEmpty.Retryable {
		t.Fatalf("expected retryable upstream_empty_turn, got %#v", abiEmpty)
	}
}

func TestRegionNotFound404Failover(t *testing.T) {
	fh := newFakeHost()
	svc := NewService(fh.rpc, "0.2.1")
	svc.Now = func() time.Time { return time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC) }

	// OpenAPI 404 Region Not Found falls over from primary -> fallback host
	var uiHosts []string
	site := SiteProfile{
		ID:               "global",
		ProviderID:       ProviderIntl,
		OpenAPIBase:      "https://api.qoder.sh",
		OpenAPIFallbacks: []string{"https://openapi.qoder.sh"},
		ChatGateways:     []string{"https://api.qoder.sh", "https://api3.qoder.sh"},
	}
	fh.httpHandler = func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		u, _ := url.Parse(req.URL)
		uiHosts = append(uiHosts, u.Host)
		if u.Host == "api.qoder.sh" {
			return pluginapi.HTTPResponse{StatusCode: http.StatusNotFound, Body: []byte("Region Not Found")}, nil
		}
		return pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(`{"userId":"u1","name":"Alice","userType":"personal_standard"}`)}, nil
	}
	info, err := svc.fetchUserInfo("cb", site, "dt-1")
	if err != nil || info.UserID != "u1" {
		t.Fatalf("fetchUserInfo failed to failover on 404 Region Not Found: err=%v info=%+v", err, info)
	}
	if len(uiHosts) != 2 || uiHosts[0] != "api.qoder.sh" || uiHosts[1] != "openapi.qoder.sh" {
		t.Fatalf("unexpected OpenAPI failover hosts: %v", uiHosts)
	}

	// Chat 404 Region Not Found falls over from api.qoder.sh -> api3.qoder.sh
	var chatHosts []string
	fh.streamOpen = func(req pluginapi.HTTPRequest) (upstreamStream, []streamChunk, error) {
		u, _ := url.Parse(req.URL)
		chatHosts = append(chatHosts, u.Host)
		if u.Host == "api.qoder.sh" {
			return upstreamStream{Status: http.StatusNotFound}, []streamChunk{{Payload: []byte("Region Not Found"), Done: true}}, nil
		}
		okSSE := "data: {\"statusCodeValue\":200,\"body\":\"{\\\"id\\\":\\\"r9\\\",\\\"choices\\\":[{\\\"index\\\":0,\\\"delta\\\":{\\\"content\\\":\\\"OK\\\"},\\\"finish_reason\\\":\\\"stop\\\"}]}\"}\n\nevent: finish\n\n"
		return upstreamStream{Status: http.StatusOK}, []streamChunk{{Payload: []byte(okSSE), Done: true}}, nil
	}
	cs, _ := NewCosySession(CosyIdentity{UID: "u1", SecurityOauthToken: "dt-1"}, "mid-1", "mtok-1", "mtype-1", svc.now())
	svc.mu.Lock()
	cred := ResolvedCredential{Provider: ProviderIntl, Site: site, UID: "u1", Token: "dt-1"}
	svc.cosySessions[cred.cacheKey()] = cs
	svc.mu.Unlock()
	prep := preparedExecution{
		Cred:         cred,
		ClientProto:  protoOpenAIChat,
		DisplayModel: "deepseek-v4-pro",
		Config:       DefaultRuntimeConfig(),
		OpenAIBody:   map[string]any{"messages": []any{map[string]any{"role": "user", "content": "hi"}}},
	}
	up, _, _, err := svc.openQoderStream(prep, svc.lookupModelMeta(ProviderIntl, "dmodel"), "cb")
	if err != nil {
		t.Fatalf("openQoderStream failed to failover on 404 Region Not Found: %v", err)
	}
	svc.closeUpstreamStream(up.ID)
	if len(chatHosts) != 2 || chatHosts[0] != "api.qoder.sh" || chatHosts[1] != "api3.qoder.sh" {
		t.Fatalf("unexpected Chat failover hosts: %v", chatHosts)
	}
}
