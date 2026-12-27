package qoder

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	maxStreamErrBytes = 64 * 1024
	maxSSELineBytes   = 4 * 1024 * 1024
	maxQueueWaitCap   = 90 * time.Second
)

type executorRPCRequest struct {
	pluginapi.ExecutorRequest
	Callback string `json:"host_callback_id"`
	StreamID string `json:"stream_id"`
}

type upstreamStream struct {
	Status  int         `json:"status_code"`
	Headers http.Header `json:"headers"`
	ID      string      `json:"stream_id"`
}

type streamChunk struct {
	Payload []byte `json:"payload"`
	Done    bool   `json:"done"`
	Error   string `json:"error"`
}

// QueueSignal captures Qoder's nested escaped 403/10605 queue / soft-refusal envelope.
type QueueSignal struct {
	Queued            bool
	ServiceAvailable  bool
	ModelKey          string
	QueueType         string
	QueueCount        int
	RetryAfterSeconds int
	WaitTimeSeconds   int
}

func (q QueueSignal) waitSeconds() int {
	if q.RetryAfterSeconds > 0 {
		return min(q.RetryAfterSeconds, int(maxQueueWaitCap.Seconds()))
	}
	if q.WaitTimeSeconds > 0 {
		return min(q.WaitTimeSeconds, int(maxQueueWaitCap.Seconds()))
	}
	return 15
}

const quotedPat = `(?:\\?")?`

var (
	reQueueInt    = regexp.MustCompile(quotedPat + `(?:retryAfterSeconds|waitTime)` + quotedPat + `\s*:\s*\\?"?\s*(\d+)`)
	reQueueStr    = regexp.MustCompile(quotedPat + `(?:modelKey|queueType)` + quotedPat + `\s*:\s*\\?"?\s*([A-Za-z0-9_.\-]+)`)
	reQueueQueued = regexp.MustCompile(quotedPat + `isQueued` + quotedPat + `\s*:\s*(true|false)`)
	reQueueAvail  = regexp.MustCompile(quotedPat + `serviceAvailable` + quotedPat + `\s*:\s*(true|false)`)
	reQueueCount  = regexp.MustCompile(quotedPat + `queueCount` + quotedPat + `\s*:\s*\\?"?\s*(\d+)`)
	reQueueType   = regexp.MustCompile(quotedPat + `queueType` + quotedPat + `\s*:\s*\\?"?\s*([A-Za-z0-9_.\-]+)`)
)

// ParseQueueSignal detects Qoder's nested escaped RESOURCE_LIMIT / queue JSON signal.
func ParseQueueSignal(detail string) (QueueSignal, bool) {
	trimmed := strings.TrimSpace(detail)
	if trimmed == "" {
		return QueueSignal{}, false
	}
	if !strings.Contains(trimmed, "isQueued") && !strings.Contains(trimmed, "serviceAvailable") && !strings.Contains(trimmed, "queueType") {
		return QueueSignal{}, false
	}
	sig := QueueSignal{ServiceAvailable: true}
	seenBool := false

	segment := trimmed
	for depth := 0; depth < 6 && segment != ""; depth++ {
		var parsed map[string]any
		if json.Unmarshal([]byte(segment), &parsed) != nil {
			break
		}
		if q, ok := parsed["isQueued"].(bool); ok {
			sig.Queued = q
			seenBool = true
		}
		if a, ok := parsed["serviceAvailable"].(bool); ok {
			sig.ServiceAvailable = a
			seenBool = true
		}
		if mk := asString(parsed["modelKey"]); mk != "" {
			sig.ModelKey = mk
		}
		if qt := asString(parsed["queueType"]); qt != "" {
			sig.QueueType = qt
		}
		if qc, ok := coerceNonNegInt64(parsed["queueCount"]); ok && sig.QueueCount == 0 {
			sig.QueueCount = int(qc)
		}
		if ra, ok := coerceNonNegInt64(parsed["retryAfterSeconds"]); ok && ra > 0 && sig.RetryAfterSeconds == 0 {
			sig.RetryAfterSeconds = int(ra)
		}
		if wt, ok := coerceNonNegInt64(parsed["waitTime"]); ok && wt > 0 && sig.WaitTimeSeconds == 0 {
			sig.WaitTimeSeconds = int(wt)
		}
		next := ""
		for _, k := range []string{"message", "msg", "detail", "error"} {
			switch v := parsed[k].(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					next = strings.TrimSpace(v)
				}
			case map[string]any:
				if b, err := json.Marshal(v); err == nil {
					next = string(b)
				}
			}
			if next != "" {
				break
			}
		}
		segment = next
	}

	if sig.RetryAfterSeconds == 0 {
		if m := reQueueInt.FindStringSubmatch(trimmed); len(m) == 2 {
			sig.RetryAfterSeconds, _ = strconv.Atoi(m[1])
		}
	}
	if sig.ModelKey == "" {
		if m := reQueueStr.FindStringSubmatch(trimmed); len(m) == 2 {
			sig.ModelKey = m[1]
		}
	}
	if sig.QueueType == "" {
		if m := reQueueType.FindStringSubmatch(trimmed); len(m) == 2 {
			sig.QueueType = m[1]
		}
	}
	if sig.QueueCount == 0 {
		if m := reQueueCount.FindStringSubmatch(trimmed); len(m) == 2 {
			sig.QueueCount, _ = strconv.Atoi(m[1])
		}
	}
	if m := reQueueQueued.FindStringSubmatch(trimmed); len(m) == 2 && !sig.Queued {
		sig.Queued = m[1] == "true"
		seenBool = true
	}
	if m := reQueueAvail.FindStringSubmatch(trimmed); len(m) == 2 && sig.ServiceAvailable {
		sig.ServiceAvailable = m[1] == "true"
		seenBool = true
	}
	if !seenBool {
		return QueueSignal{}, false
	}
	if sig.ServiceAvailable && !sig.Queued {
		return QueueSignal{}, false
	}
	return sig, true
}

func isAuthStatus(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

func isQuotaOrRateLimit(status int, body []byte) bool {
	if status == http.StatusPaymentRequired || status == http.StatusTooManyRequests {
		return true
	}
	if status == http.StatusForbidden || status == http.StatusBadRequest {
		low := strings.ToLower(string(body))
		return strings.Contains(low, "quota") ||
			strings.Contains(low, "credit") ||
			strings.Contains(low, "balance") ||
			strings.Contains(low, "insufficient") ||
			strings.Contains(low, "exceeded")
	}
	return false
}

func isQuotaExhausted(status int, body []byte) bool {
	if status == http.StatusPaymentRequired {
		return true
	}
	low := strings.ToLower(string(body))
	return strings.Contains(low, "insufficient") ||
		strings.Contains(low, "credit") ||
		strings.Contains(low, "balance") ||
		strings.Contains(low, "quota exceeded")
}

func (s *Service) openUpstreamStream(callbackID, target string, headers http.Header, body []byte) (upstreamStream, error) {
	var out upstreamStream
	if s.RPC == nil {
		return out, fault("transport_error", "cpa-qoder: host stream callback unavailable", http.StatusServiceUnavailable)
	}
	raw, err := s.RPC(pluginabi.MethodHostHTTPDoStream, map[string]any{
		"host_callback_id": callbackID,
		"request": pluginapi.HTTPRequest{
			Method:  http.MethodPost,
			URL:     target,
			Headers: headers,
			Body:    body,
		},
	})
	if err != nil {
		return out, classifyTransportError(err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fault("upstream_error", "cpa-qoder: invalid host stream open response", http.StatusBadGateway)
	}
	return out, nil
}

func (s *Service) readUpstreamStream(id string) (streamChunk, error) {
	var chunk streamChunk
	raw, err := s.RPC(pluginabi.MethodHostHTTPStreamRead, map[string]string{"stream_id": id})
	if err != nil {
		return chunk, err
	}
	if err := json.Unmarshal(raw, &chunk); err != nil {
		return chunk, err
	}
	return chunk, nil
}

func (s *Service) closeUpstreamStream(id string) {
	if s.RPC == nil || id == "" {
		return
	}
	_, _ = s.RPC(pluginabi.MethodHostHTTPStreamClose, map[string]string{"stream_id": id})
}

func (s *Service) releaseUpstreamStream(id string) {
	s.closeUpstreamStream(id)
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

func (s *Service) readStreamErrorBody(id string) []byte {
	var buf []byte
	for len(buf) < maxStreamErrBytes {
		chunk, err := s.readUpstreamStream(id)
		if err != nil {
			break
		}
		if len(chunk.Payload) > 0 {
			remain := maxStreamErrBytes - len(buf)
			if len(chunk.Payload) > remain {
				buf = append(buf, chunk.Payload[:remain]...)
				break
			}
			buf = append(buf, chunk.Payload...)
		}
		if chunk.Error != "" || chunk.Done {
			break
		}
	}
	return buf
}

func (s *Service) emitStreamChunk(streamID string, payload []byte) error {
	if s.RPC == nil {
		return fault("transport_error", "cpa-qoder: host stream callback unavailable", http.StatusServiceUnavailable)
	}
	_, err := s.RPC(pluginabi.MethodHostStreamEmit, map[string]any{
		"stream_id": streamID,
		"payload":   payload,
	})
	return err
}

type preparedExecution struct {
	Cred         ResolvedCredential
	ClientProto  wireProtocol
	DisplayModel string
	Candidates   []string
	Effort       string
	OpenAIBody   map[string]any
	SessionSeed  string
	Config       RuntimeConfig
}

func (s *Service) prepareExecution(req executorRPCRequest) (preparedExecution, error) {
	clientProto, err := parseWireProtocol(req.Format, req.SourceFormat)
	if err != nil {
		return preparedExecution{}, err
	}
	cfg := s.getConfig()
	displayModel, primaryModel, suffixEffort := parseModelAndEffort(req.Model, cfg.ModelPrefix, cfg.ModelAliases)
	if displayModel == "" || strings.ContainsAny(displayModel, "\r\n\t ") {
		return preparedExecution{}, fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: invalid model name", http.StatusBadRequest)
	}
	payload := req.Payload
	if len(payload) == 0 {
		payload = req.OriginalRequest
	}
	if len(payload) == 0 {
		return preparedExecution{}, fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: empty request payload", http.StatusBadRequest)
	}
	var body map[string]any
	if err := json.Unmarshal(payload, &body); err != nil || body == nil {
		return preparedExecution{}, fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: payload must be a JSON object", http.StatusBadRequest)
	}
	cred, err := s.resolveCredential(req.StorageJSON, req.AuthProvider)
	if err != nil {
		return preparedExecution{}, err
	}

	effort := suffixEffort
	if effort == "" {
		effort = extractEffortFromBody(body, clientProto)
	}
	if effort == "" {
		if def, ok := cfg.ModelEfforts[primaryModel]; ok {
			effort = def
		} else if def, ok := cfg.ModelEfforts[displayModel]; ok {
			effort = def
		}
	}

	var openAIBody map[string]any
	switch clientProto {
	case protoOpenAIChat:
		openAIBody = body
	case protoAnthropic:
		openAIBody = anthropicRequestToOpenAI(body)
	case protoOpenAIResponses:
		openAIBody = responsesRequestToOpenAI(body)
	}
	normalizeOpenAIChatToolImages(openAIBody)

	candidates := []string{primaryModel}
	if cfg.effectiveFallbackEnabled(cred.accountKey()) {
		for _, fb := range cfg.FallbackModels {
			if fb != "" && !strings.EqualFold(fb, primaryModel) {
				candidates = append(candidates, fb)
			}
		}
	}

	seed := extractConversationSeedForProtocol(body, clientProto)
	return preparedExecution{
		Cred:         cred,
		ClientProto:  clientProto,
		DisplayModel: displayModel,
		Candidates:   candidates,
		Effort:       effort,
		OpenAIBody:   openAIBody,
		SessionSeed:  seed,
		Config:       cfg,
	}, nil
}

const toolResultOmitMarker = "\n[[qoder-proxy: 已省略中间内容；如需完整内容，请重新调用对应工具或读取原始内容]]\n"

func isCompleteJSONText(s string) bool {
	t := strings.TrimSpace(s)
	if len(t) < 2 || (t[0] != '{' && t[0] != '[') {
		return false
	}
	return json.Valid([]byte(t))
}

func shrinkToolResultText(text string, keep int) string {
	if keep <= 0 {
		return text
	}
	const margin = 400
	runes := []rune(text)
	if len(runes) <= keep*2+margin {
		return text
	}
	if isCompleteJSONText(text) && len(runes) <= keep*4 {
		return text
	}
	head := string(runes[:keep])
	if nl := strings.LastIndex(head, "\n"); nl > len(head)/2 {
		head = head[:nl]
	}
	tail := string(runes[len(runes)-keep:])
	if nl := strings.Index(tail, "\n"); nl >= 0 && nl < len(tail)/2 {
		tail = tail[nl+1:]
	}
	return head + toolResultOmitMarker + tail
}

// prepareOutboundMessages applies qoder2api-hub P0/P1/P2 message hardening:
//   - merges all system/developer messages in order (#184)
//   - shrinks old tool results outside the fixed tail window (#185, prefix-cache safe)
//   - enforces non-null string content for DeepSeek (dmodel/dfmodel) and stringified tool arguments
func prepareOutboundMessages(msgs []any, modelKey string, cfg RuntimeConfig) []any {
	if len(msgs) == 0 {
		return msgs
	}
	isDS := isDeepSeekModelKey(modelKey)

	// Identify fixed-tail tool result indices to protect verbatim
	protectedTool := map[int]bool{}
	if cfg.ToolResultKeepChars > 0 && cfg.ToolResultProtectTail > 0 {
		var toolIdxs []int
		for i, item := range msgs {
			if m, ok := item.(map[string]any); ok && strings.EqualFold(asString(m["role"]), "tool") {
				toolIdxs = append(toolIdxs, i)
			}
		}
		start := len(toolIdxs) - cfg.ToolResultProtectTail
		if start < 0 {
			start = 0
		}
		for _, idx := range toolIdxs[start:] {
			protectedTool[idx] = true
		}
	}

	var sysParts []string
	var firstSysIdx = -1
	out := make([]any, 0, len(msgs))
	for i, item := range msgs {
		m, ok := item.(map[string]any)
		if !ok || m == nil {
			out = append(out, item)
			continue
		}
		role := strings.ToLower(strings.TrimSpace(asString(m["role"])))
		if cfg.MergeSystemMessages && (role == "system" || role == "developer") {
			txt := strings.TrimSpace(extractPlainText(m["content"]))
			if txt != "" {
				sysParts = append(sysParts, txt)
			}
			if firstSysIdx < 0 {
				firstSysIdx = len(out)
			}
			continue
		}
		if role == "tool" {
			if cfg.ToolResultKeepChars > 0 && !protectedTool[i] {
				if s, ok := m["content"].(string); ok {
					m["content"] = shrinkToolResultText(s, cfg.ToolResultKeepChars)
				}
			}
			if m["content"] == nil {
				m["content"] = ""
			}
		}
		if role == "assistant" {
			if isDS && m["content"] == nil {
				m["content"] = ""
			}
			if tcs, ok := m["tool_calls"].([]any); ok {
				for _, rtc := range tcs {
					tc, _ := rtc.(map[string]any)
					if tc == nil {
						continue
					}
					fn, _ := tc["function"].(map[string]any)
					if fn == nil {
						continue
					}
					switch args := fn["arguments"].(type) {
					case string:
					case nil:
						fn["arguments"] = ""
					default:
						if b, err := json.Marshal(args); err == nil {
							fn["arguments"] = string(b)
						}
					}
				}
			}
		}
		out = append(out, m)
	}
	if len(sysParts) > 0 {
		merged := map[string]any{"role": "system", "content": strings.Join(sysParts, "\n\n")}
		out = append([]any{merged}, out...)
	}
	return out
}

func normalizeOutboundTools(raw any) []any {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return nil
	}
	norm := make([]any, 0, len(list))
	for _, it := range list {
		t, ok := it.(map[string]any)
		if !ok || t == nil {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(asString(t["type"])))
		if kind != "" && kind != "function" {
			// Drop unsupported non-function tool types (e.g. namespace, web_search) to prevent 400.
			continue
		}
		if _, hasFn := t["function"]; !hasFn && asString(t["name"]) != "" {
			fn := map[string]any{
				"name":        asString(t["name"]),
				"description": asString(t["description"]),
			}
			if params, ok := t["parameters"]; ok && params != nil {
				fn["parameters"] = params
			} else {
				fn["parameters"] = map[string]any{}
			}
			if strict, ok := t["strict"]; ok {
				fn["strict"] = strict
			}
			norm = append(norm, map[string]any{"type": "function", "function": fn})
			continue
		}
		norm = append(norm, t)
	}
	return norm
}

func (s *Service) buildQoderPayloadMap(prep preparedExecution, cs *CosySession, meta ModelMeta) (map[string]any, string, string) {
	cloned := deepCopyValue(prep.OpenAIBody).(map[string]any)
	sanitizeToolSchemas(cloned, meta.UpstreamKey)
	s.applyKnownToolRefFixes(cloned, refModelKey(prep.Cred.Provider, meta.UpstreamKey))

	msgs, _ := cloned["messages"].([]any)
	msgs = prepareOutboundMessages(msgs, meta.UpstreamKey, prep.Config)
	sessionKey := prep.Cred.accountKey() + "|" + firstNonEmpty(prep.SessionSeed, "default")
	if prep.Config.DeepSeekReasoningBackfill && len(msgs) > 0 {
		s.backfillDeepSeekReasoning(sessionKey, meta.UpstreamKey, msgs)
	}
	if prep.Config.IdentityGuard && len(msgs) > 0 {
		applyIdentityGuard(msgs)
	}

	prompt := ""
	for i := len(msgs) - 1; i >= 0; i-- {
		if m, ok := msgs[i].(map[string]any); ok && asString(m["role"]) == "user" {
			prompt = extractPlainText(m["content"])
			if prompt != "" {
				break
			}
		}
	}
	bizName := prompt
	if len(bizName) > 30 {
		bizName = bizName[:30]
	}

	maxTokens := int64(32768)
	if meta.MaxOutputTokens > 0 {
		maxTokens = meta.MaxOutputTokens
	}
	if v, ok := coerceNonNegInt64(cloned["max_completion_tokens"]); ok && v > 0 {
		maxTokens = v
	} else if v, ok := coerceNonNegInt64(cloned["max_tokens"]); ok && v > 0 {
		maxTokens = v
	}

	params := map[string]any{
		"max_tokens": maxTokens,
	}
	isReasoning := meta.Reasoning
	if prep.Effort != "" {
		normEffort, _ := normalizeReasoningEffort(prep.Effort, meta)
		if normEffort == "none" {
			isReasoning = false
			params["reasoning_effort"] = "none"
		} else if normEffort != "" {
			isReasoning = true
			params["reasoning_effort"] = normEffort
		}
	}

	ctxLen := meta.ContextLength
	if ctxLen <= 0 {
		ctxLen = 180000
	}

	isCLI := strings.EqualFold(prep.Config.CosyProfile, "cli")
	sessionType := "app"
	bizProduct := "app"
	if isCLI {
		sessionType = "qodercli"
		bizProduct = "cli"
	}

	modelConfig := map[string]any{
		"key":              meta.UpstreamKey,
		"display_name":     firstNonEmpty(meta.DisplayName, meta.ID),
		"model":            "",
		"format":           "openai",
		"is_vl":            meta.Vision,
		"is_reasoning":     isReasoning,
		"api_key":          "",
		"url":              "",
		"source":           "system",
		"max_input_tokens": ctxLen,
	}
	modelConfigCopy := deepCopyValue(modelConfig).(map[string]any)

	nid := randomUUID()
	reqSetID := randomUUID()
	body := map[string]any{
		"request_id":       nid,
		"request_set_id":   reqSetID,
		"chat_record_id":   nid,
		"session_id":       randomUUID(),
		"stream":           true,
		"chat_task":        "FREE_INPUT",
		"is_reply":         true,
		"is_retry":         false,
		"code_language":    "",
		"source":           1,
		"version":          "3",
		"chat_prompt":      "",
		"image_urls":       nil,
		"aliyun_user_type": firstNonEmpty(cs.Identity.UserType, "personal_standard"),
		"session_type":     sessionType,
		"agent_id":         "agent_common",
		"task_id":          "common",
		"parameters":       params,
		"business": map[string]any{
			"id":        randomUUID(),
			"begin_at":  s.now().UnixMilli(),
			"name":      bizName,
			"product":   bizProduct,
			"type":      "agent",
			"stage":     "start",
			"model_key": meta.UpstreamKey,
			"version":   CosyVersion,
		},
		"model_config": modelConfig,
		"chat_context": map[string]any{
			"chatPrompt": "",
			"features":   []any{},
			"imageUrls":  nil,
			"text":       map[string]any{"type": "text", "text": prompt},
			"extra": map[string]any{
				"context":         []any{},
				"modelConfig":     modelConfigCopy,
				"originalContent": map[string]any{"type": "text", "text": prompt},
			},
		},
		"messages": msgs,
	}
	if tools := normalizeOutboundTools(cloned["tools"]); len(tools) > 0 {
		body["tools"] = tools
	}
	return body, sessionKey, reqSetID
}

func encodeAndCheckBodySize(bodyMap map[string]any, maxBodyMB int) ([]byte, error) {
	plain, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: failed to encode request JSON", http.StatusBadRequest)
	}
	encoded, err := EncodeCosyBody(plain)
	if err != nil {
		return nil, fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: failed to cosy-encode request body", http.StatusBadRequest)
	}
	if maxBodyMB <= 0 {
		maxBodyMB = 29
	}
	limit := maxBodyMB * 1024 * 1024
	if len(encoded) > limit {
		return nil, fault(
			pluginabi.ErrorCodeRequestScoped,
			fmt.Sprintf("cpa-qoder: encoded payload %.1fMB exceeds %dMB limit (Alibaba SLB 30MB RST guard); shorten context instead of rotating accounts", float64(len(encoded))/(1024*1024), maxBodyMB),
			http.StatusRequestEntityTooLarge,
		)
	}
	return []byte(encoded), nil
}

func (s *Service) classifyQoderError(status int, body []byte, identityGuardOn bool) *pluginabi.Error {
	if sig, queued := ParseQueueSignal(string(body)); queued {
		hint := ""
		if sig.QueueType == "p1" && sig.QueueCount == 0 && !identityGuardOn {
			hint = " (hint: enable identity_guard to neutralize third-party agent attribution sentences)"
		}
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           fmt.Sprintf("cpa-qoder: upstream queued model=%s type=%s%s", sig.ModelKey, sig.QueueType, hint),
			HTTPStatus:        http.StatusTooManyRequests,
			Retryable:         true,
			RetryAfterSeconds: sig.waitSeconds(),
		}
	}
	if isQuotaOrRateLimit(status, body) {
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeTransientRateLimit,
			Message:    fmt.Sprintf("cpa-qoder: upstream quota or rate limit (HTTP %d): %s", status, truncateMsg(string(body), 200)),
			HTTPStatus: http.StatusTooManyRequests,
			Retryable:  true,
		}
	}
	if isAuthStatus(status) {
		return fault("invalid_auth", fmt.Sprintf("cpa-qoder: upstream authentication rejected (HTTP %d)", status), status)
	}
	if isModelUnavailableError(status, body) {
		return fault(pluginabi.ErrorCodeRequestScoped, fmt.Sprintf("cpa-qoder: model unavailable (HTTP %d)", status), status)
	}
	if status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge || status == http.StatusUnprocessableEntity {
		return fault(pluginabi.ErrorCodeRequestScoped, fmt.Sprintf("cpa-qoder: upstream rejected request (HTTP %d): %s", status, truncateMsg(string(body), 200)), status)
	}
	return &pluginabi.Error{
		Code:       "upstream_error",
		Message:    fmt.Sprintf("cpa-qoder: upstream error (HTTP %d): %s", status, truncateMsg(string(body), 200)),
		HTTPStatus: status,
		Retryable:  status >= 500 || status == 418,
	}
}

func (s *Service) recordUpstreamOutcome(cred ResolvedCredential, model string, status int, body []byte) {
	acctKey := cred.accountKey()
	if isQuotaExhausted(status, body) {
		s.invalidateQuotaCache(acctKey)
	}
	if _, queued := ParseQueueSignal(string(body)); queued {
		return
	}
	if isQuotaOrRateLimit(status, body) {
		s.recordModelRateLimit(acctKey, model, 0)
		return
	}
	if isModelUnavailableError(status, body) {
		s.recordModelUnavailable(acctKey, model)
	}
}

// releaseQueueLease sends a best-effort POST /algo/api/v2/service/ask/finish?Encode=1
// to free a stuck upstream queue lease after a 10605/RESOURCE_LIMIT response (desktop 0.6.12).
func (s *Service) releaseQueueLease(callbackID string, cred ResolvedCredential, cs *CosySession, modelKey, requestSetID string, beganMS int64, cosyProfile string) {
	if s.RPC == nil || cs == nil || strings.TrimSpace(requestSetID) == "" || len(cred.Site.ChatGateways) == 0 {
		return
	}
	now := s.now()
	elapsed := now.UnixMilli() - beganMS
	if elapsed < 0 {
		elapsed = 0
	}
	inner, err := json.Marshal(map[string]any{
		"model_key":      modelKey,
		"request_set_id": requestSetID,
		"user_id":        cs.Identity.UID,
		"time_consumed":  elapsed,
	})
	if err != nil {
		return
	}
	outer, err := json.Marshal(map[string]any{
		"payload":       string(inner),
		"encodeVersion": "1",
	})
	if err != nil {
		return
	}
	encoded, err := EncodeCosyBody(outer)
	if err != nil {
		return
	}
	h, err := cs.BuildCosyHeadersWithProfile(QueueFinishPathSig, encoded, "application/json", now, nil, cosyProfile, false)
	if err != nil {
		return
	}
	target := strings.TrimRight(cred.Site.ChatGateways[0], "/") + QueueFinishPath
	_, _ = s.doHTTP(callbackID, http.MethodPost, target, h, []byte(encoded))
}

// ---------- Qoder SSE Envelope Decoder ----------

type qoderSSEDecoder struct {
	pending      []byte
	currentEvent string
	dataLines    []string
	norm         *openAIStreamNormalizer
	dsml         *dsmlStreamFilter
	identityOn   bool
	finished     bool

	// Empty-turn detection (issue #181)
	hasVisibleText bool
	hasToolCalls   bool

	// Optional queue-lease release metadata (0.6.12)
	onQueue func()

	// Accumulated for DeepSeek multi-turn reasoning backfill
	textBuf      strings.Builder
	reasoningBuf strings.Builder
}

func newQoderSSEDecoder(displayModel string, identityOn bool) *qoderSSEDecoder {
	return &qoderSSEDecoder{
		norm:       newOpenAIStreamNormalizer(displayModel),
		dsml:       newDSMLStreamFilter(displayModel),
		identityOn: identityOn,
	}
}

func (d *qoderSSEDecoder) push(chunk []byte) ([][]byte, error) {
	if len(chunk) == 0 {
		return nil, nil
	}
	d.pending = append(d.pending, chunk...)
	if len(d.pending) > maxSSELineBytes {
		return nil, fault("upstream_error", "cpa-qoder: SSE line exceeded safety limit", http.StatusBadGateway)
	}
	var out [][]byte
	for {
		idx := bytes.IndexByte(d.pending, '\n')
		if idx < 0 {
			break
		}
		line := d.pending[:idx]
		d.pending = d.pending[idx+1:]
		frames, err := d.handleLine(line)
		if err != nil {
			return nil, err
		}
		out = append(out, frames...)
	}
	return out, nil
}

func (d *qoderSSEDecoder) flush() ([][]byte, error) {
	var out [][]byte
	if len(d.pending) > 0 {
		frames, err := d.handleLine(d.pending)
		d.pending = nil
		if err != nil {
			return nil, err
		}
		out = append(out, frames...)
	}
	if len(d.dataLines) > 0 {
		data := strings.Join(d.dataLines, "\n")
		ev := d.currentEvent
		d.dataLines = nil
		d.currentEvent = ""
		frames, err := d.unwrapEvent(ev, data)
		if err != nil {
			return nil, err
		}
		out = append(out, frames...)
	}
	if !d.finished {
		d.finished = true
		doneFrames, err := d.norm.processData("[DONE]")
		if err == nil {
			out = append(out, doneFrames...)
		}
	}
	out = d.dsml.process(out)
	out = append(out, d.dsml.flush()...)
	for _, f := range out {
		if string(f) != "[DONE]" {
			d.captureReasoning(f)
		}
	}
	return out, nil
}

func (d *qoderSSEDecoder) handleLine(line []byte) ([][]byte, error) {
	trimmed := bytes.TrimRight(line, "\r")
	if len(bytes.TrimSpace(trimmed)) == 0 {
		if len(d.dataLines) == 0 {
			ev := d.currentEvent
			d.currentEvent = ""
			if strings.EqualFold(ev, "finish") && !d.finished {
				d.finished = true
				frames, err := d.norm.processData("[DONE]")
				if err != nil {
					return nil, err
				}
				return d.finalizeAndCapture(frames), nil
			}
			return nil, nil
		}
		data := strings.Join(d.dataLines, "\n")
		ev := d.currentEvent
		d.dataLines = nil
		d.currentEvent = ""
		return d.unwrapEvent(ev, data)
	}
	if bytes.HasPrefix(trimmed, []byte(":")) {
		return nil, nil
	}
	if bytes.HasPrefix(trimmed, []byte("event:")) {
		d.currentEvent = strings.TrimSpace(string(bytes.TrimPrefix(trimmed, []byte("event:"))))
		return nil, nil
	}
	if bytes.HasPrefix(trimmed, []byte("data:")) {
		val := strings.TrimPrefix(string(bytes.TrimPrefix(trimmed, []byte("data:"))), " ")
		d.dataLines = append(d.dataLines, val)
	}
	return nil, nil
}

func (d *qoderSSEDecoder) finalizeAndCapture(frames [][]byte) [][]byte {
	out := d.dsml.process(frames)
	for _, f := range out {
		if string(f) != "[DONE]" {
			d.captureReasoning(f)
		}
	}
	return out
}

func (d *qoderSSEDecoder) captureReasoning(chunkJSON []byte) {
	var m map[string]any
	if json.Unmarshal(chunkJSON, &m) != nil {
		return
	}
	choices, _ := m["choices"].([]any)
	if len(choices) == 0 {
		return
	}
	ch, _ := choices[0].(map[string]any)
	delta, _ := ch["delta"].(map[string]any)
	if delta == nil {
		return
	}
	if c := asString(delta["content"]); c != "" {
		d.textBuf.WriteString(c)
		if strings.TrimSpace(c) != "" {
			d.hasVisibleText = true
		}
	}
	if r := asString(delta["reasoning_content"]); r != "" {
		d.reasoningBuf.WriteString(r)
	}
	if tcs, ok := delta["tool_calls"].([]any); ok && len(tcs) > 0 {
		d.hasToolCalls = true
	}
}

func (d *qoderSSEDecoder) unwrapEvent(eventName, data string) ([][]byte, error) {
	trimmed := strings.TrimSpace(data)
	if trimmed == "" {
		if strings.EqualFold(eventName, "finish") && !d.finished {
			d.finished = true
			frames, err := d.norm.processData("[DONE]")
			if err != nil {
				return nil, err
			}
			return d.finalizeAndCapture(frames), nil
		}
		return nil, nil
	}
	if trimmed == "[DONE]" {
		d.finished = true
		frames, err := d.norm.processData("[DONE]")
		if err != nil {
			return nil, err
		}
		return d.finalizeAndCapture(frames), nil
	}

	// Unwrap Qoder outer envelope: {"headers":...,"body":"<inner>","statusCodeValue":200}
	var wrapper map[string]any
	if json.Unmarshal([]byte(trimmed), &wrapper) == nil && wrapper != nil {
		if rawStatus, hasStatus := wrapper["statusCodeValue"]; hasStatus {
			status := int(asFloat(rawStatus))
			if sStr, ok := rawStatus.(string); ok {
				if parsed, err := strconv.Atoi(sStr); err == nil {
					status = parsed
				}
			}
			if status != 0 && status != http.StatusOK {
				detail := asString(wrapper["body"])
				if detail == "" {
					detail = trimmed
				}
				if _, queued := ParseQueueSignal(detail); queued && d.onQueue != nil {
					d.onQueue()
				}
				return nil, classifyEnvelopeStatus(status, detail, d.identityOn)
			}
		}
		if inner, hasBody := wrapper["body"].(string); hasBody && inner != "" {
			var innerObj map[string]any
			if json.Unmarshal([]byte(inner), &innerObj) == nil && innerObj != nil {
				if code := asString(innerObj["code"]); code != "" && code != "0" && code != "200" {
					if _, queued := ParseQueueSignal(inner); queued && d.onQueue != nil {
						d.onQueue()
					}
					return nil, classifyEnvelopeStatus(http.StatusBadGateway, inner, d.identityOn)
				}
			}
			frames, err := d.norm.processData(inner)
			if err != nil {
				return nil, err
			}
			return d.finalizeAndCapture(frames), nil
		}
	}

	frames, err := d.norm.processData(trimmed)
	if err != nil {
		return nil, err
	}
	return d.finalizeAndCapture(frames), nil
}

func classifyEnvelopeStatus(status int, detail string, identityOn bool) *pluginabi.Error {
	if sig, queued := ParseQueueSignal(detail); queued {
		hint := ""
		if sig.QueueType == "p1" && sig.QueueCount == 0 && !identityOn {
			hint = " (hint: enable identity_guard)"
		}
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           fmt.Sprintf("cpa-qoder: upstream queued model=%s type=%s%s", sig.ModelKey, sig.QueueType, hint),
			HTTPStatus:        http.StatusTooManyRequests,
			Retryable:         true,
			RetryAfterSeconds: sig.waitSeconds(),
		}
	}
	if status == 418 || status >= 500 {
		return &pluginabi.Error{
			Code:       "upstream_error",
			Message:    fmt.Sprintf("cpa-qoder: envelope error HTTP %d: %s", status, truncateMsg(detail, 240)),
			HTTPStatus: http.StatusBadGateway,
			Retryable:  true,
		}
	}
	if status == http.StatusTooManyRequests || status == http.StatusPaymentRequired {
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeTransientRateLimit,
			Message:    fmt.Sprintf("cpa-qoder: envelope limit HTTP %d: %s", status, truncateMsg(detail, 240)),
			HTTPStatus: http.StatusTooManyRequests,
			Retryable:  true,
		}
	}
	return fault("upstream_error", fmt.Sprintf("cpa-qoder: envelope HTTP %d: %s", status, truncateMsg(detail, 240)), status)
}

func encodeDownstreamFrames(clientProto wireProtocol, oaiChunks [][]byte, oaiToAnth *openAISSEToAnthropicTranslator, oaiToResp *openAISSEToResponsesTranslator) [][]byte {
	var out [][]byte
	for _, ch := range oaiChunks {
		isDone := string(ch) == "[DONE]"
		switch clientProto {
		case protoAnthropic:
			out = append(out, oaiToAnth.pushData(ch)...)
		case protoOpenAIResponses:
			out = append(out, oaiToResp.pushData(ch)...)
		default:
			if isDone {
				out = append(out, []byte("data: [DONE]\n\n"))
			} else {
				var buf bytes.Buffer
				buf.WriteString("data: ")
				buf.Write(ch)
				buf.WriteString("\n\n")
				out = append(out, buf.Bytes())
			}
		}
	}
	return out
}

func aggregateOpenAIChunks(oaiChunks [][]byte, displayModel string) ([]byte, error) {
	var textBuf, thinkBuf strings.Builder
	var usage map[string]any
	finish := "stop"
	id := "chatcmpl-" + randomUUID()[:12]
	toolMap := map[int]map[string]any{}
	var toolOrder []int

	for _, raw := range oaiChunks {
		if string(raw) == "[DONE]" {
			continue
		}
		var ch map[string]any
		if json.Unmarshal(raw, &ch) != nil {
			continue
		}
		if s := asString(ch["id"]); s != "" {
			id = s
		}
		if u, ok := ch["usage"].(map[string]any); ok && u != nil {
			usage = u
		}
		choices, _ := ch["choices"].([]any)
		if len(choices) == 0 {
			continue
		}
		c0, _ := choices[0].(map[string]any)
		if fr := asString(c0["finish_reason"]); fr != "" {
			finish = fr
		}
		delta, _ := c0["delta"].(map[string]any)
		if delta == nil {
			continue
		}
		textBuf.WriteString(asString(delta["content"]))
		thinkBuf.WriteString(asString(delta["reasoning_content"]))
		if tcs, ok := delta["tool_calls"].([]any); ok {
			for _, rawTC := range tcs {
				tc, _ := rawTC.(map[string]any)
				if tc == nil {
					continue
				}
				idx := int(asFloat(tc["index"]))
				entry, exists := toolMap[idx]
				if !exists {
					entry = map[string]any{
						"id":       asString(tc["id"]),
						"type":     "function",
						"function": map[string]any{"name": "", "arguments": ""},
					}
					toolMap[idx] = entry
					toolOrder = append(toolOrder, idx)
				}
				if s := asString(tc["id"]); s != "" {
					entry["id"] = s
				}
				if fn, ok := tc["function"].(map[string]any); ok {
					efn := entry["function"].(map[string]any)
					if n := asString(fn["name"]); n != "" {
						efn["name"] = n
					}
					if a := asString(fn["arguments"]); a != "" {
						efn["arguments"] = asString(efn["arguments"]) + a
					}
				}
			}
		}
	}

	// Non-streaming DeepSeek DSML tool-call recovery fallback (issue #51)
	if len(toolOrder) == 0 && strings.Contains(textBuf.String(), "DSML") {
		if dsmlCalls, clean := ParseDSMLToolCalls(textBuf.String()); len(dsmlCalls) > 0 {
			for i, c := range dsmlCalls {
				toolMap[i] = c
				toolOrder = append(toolOrder, i)
			}
			textBuf.Reset()
			textBuf.WriteString(clean)
			if finish == "stop" {
				finish = "tool_calls"
			}
		}
	}

	msg := map[string]any{"role": "assistant", "content": textBuf.String()}
	if thinkBuf.Len() > 0 {
		msg["reasoning_content"] = thinkBuf.String()
	}
	if len(toolOrder) > 0 {
		tcs := make([]map[string]any, 0, len(toolOrder))
		for _, idx := range toolOrder {
			tcs = append(tcs, toolMap[idx])
		}
		msg["tool_calls"] = tcs
		if textBuf.Len() == 0 {
			// Use empty string (never null) for DeepSeek/Kimi multi-turn compatibility.
			msg["content"] = ""
		}
		if finish == "stop" {
			finish = "tool_calls"
		}
	}
	if usage == nil {
		usage = map[string]any{"prompt_tokens": int64(0), "completion_tokens": int64(0), "total_tokens": int64(0)}
	}
	doc := map[string]any{
		"id":      id,
		"object":  "chat.completion",
		"created": time.Now().Unix(),
		"model":   displayModel,
		"choices": []map[string]any{{"index": 0, "message": msg, "finish_reason": finish}},
		"usage":   usage,
	}
	return json.Marshal(doc)
}

func (s *Service) openQoderStream(prep preparedExecution, meta ModelMeta, callbackID string) (up upstreamStream, dec *qoderSSEDecoder, sessionKey string, err error) {
	refKey := refModelKey(prep.Cred.Provider, meta.UpstreamKey)
	authRetried := false
	mended := 0

	for {
		cs, csErr := s.ensureCosySession(callbackID, prep.Cred)
		if csErr != nil {
			return upstreamStream{}, nil, "", csErr
		}
		bodyMap, sKey, reqSetID := s.buildQoderPayloadMap(prep, cs, meta)
		beganMS := s.now().UnixMilli()
		encoded, encErr := encodeAndCheckBodySize(bodyMap, prep.Config.MaxBodyMB)
		if encErr != nil {
			return upstreamStream{}, nil, "", encErr
		}
		extra := map[string]string{
			"x-model-key":    meta.UpstreamKey,
			"x-model-source": "system",
		}
		headers, hErr := cs.BuildCosyHeadersWithProfile(ChatPathSig, string(encoded), "text/event-stream", s.now(), extra, prep.Config.CosyProfile, true)
		if hErr != nil {
			return upstreamStream{}, nil, "", hErr
		}

		// Multi-host failover (International: api3 -> api2 -> api.qoder.sh -> api1)
		var lastHostErr error
		var retrySameModel bool
		for _, base := range prep.Cred.Site.ChatGateways {
			target := strings.TrimRight(base, "/") + ChatPathWithQuery
			cand, oErr := s.openUpstreamStream(callbackID, target, headers, encoded)
			if oErr != nil {
				lastHostErr = oErr
				continue
			}
			if cand.Status < 200 || cand.Status >= 300 {
				errBody := s.readStreamErrorBody(cand.ID)
				s.closeUpstreamStream(cand.ID)
				if _, queued := ParseQueueSignal(string(errBody)); queued && prep.Config.QueueProtocol {
					s.releaseQueueLease(callbackID, prep.Cred, cs, meta.UpstreamKey, reqSetID, beganMS, prep.Config.CosyProfile)
				}
				if isRegionOrHostNotFound(cand.Status, errBody) {
					lastHostErr = s.classifyQoderError(cand.Status, errBody, prep.Config.IdentityGuard)
					continue
				}
				if isAuthStatus(cand.Status) && !isQuotaOrRateLimit(cand.Status, errBody) && !authRetried {
					if _, queued := ParseQueueSignal(string(errBody)); !queued {
						authRetried = true
						s.invalidateCosySession(prep.Cred)
						retrySameModel = true
						break
					}
				}
				if !isAuthStatus(cand.Status) && mended < 2 && s.mendToolRefs(errBody, prep.OpenAIBody, refKey) {
					mended++
					retrySameModel = true
					break
				}
				s.recordUpstreamOutcome(prep.Cred, meta.UpstreamKey, cand.Status, errBody)
				abiErr := s.classifyQoderError(cand.Status, errBody, prep.Config.IdentityGuard)
				lastHostErr = abiErr
				if cand.Status >= 500 || cand.Status == 418 {
					continue
				}
				return upstreamStream{}, nil, sKey, abiErr
			}
			dec := newQoderSSEDecoder(prep.DisplayModel, prep.Config.IdentityGuard)
			if prep.Config.QueueProtocol {
				csCopy := cs
				dec.onQueue = func() {
					s.releaseQueueLease(callbackID, prep.Cred, csCopy, meta.UpstreamKey, reqSetID, beganMS, prep.Config.CosyProfile)
				}
			}
			return cand, dec, sKey, nil
		}
		if retrySameModel {
			continue
		}
		return upstreamStream{}, nil, sKey, lastHostErr
	}
}

func (s *Service) execute(req executorRPCRequest) (pluginapi.ExecutorResponse, error) {
	prep, err := s.prepareExecution(req)
	if err != nil {
		return pluginapi.ExecutorResponse{}, err
	}
	acctKey := prep.Cred.accountKey()
	candidates, minRetrySec, allCooling := s.filterCoolingCandidates(acctKey, prep.Candidates)
	if allCooling {
		s.recordEvent(prep.Cred, prep.DisplayModel, prep.Candidates[0], false, "all_models_cooling (source=gateway)")
		return pluginapi.ExecutorResponse{}, &pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           fmt.Sprintf("cpa-qoder: all candidate models cooling for %s (source=gateway)", prep.Cred.Label),
			HTTPStatus:        http.StatusTooManyRequests,
			Retryable:         true,
			RetryAfterSeconds: minRetrySec,
		}
	}

	var lastErr error
	for idx, cand := range candidates {
		meta := s.lookupModelMeta(prep.Cred.Provider, cand)
		up, dec, sKey, oErr := s.openQoderStream(prep, meta, req.Callback)
		if oErr != nil {
			abiErr := asABIError(oErr)
			lastErr = abiErr
			if idx+1 < len(candidates) && abiErr.Retryable {
				continue
			}
			s.recordEvent(prep.Cred, prep.DisplayModel, meta.UpstreamKey, false, abiErr.Message)
			return pluginapi.ExecutorResponse{}, abiErr
		}

		var allOAI [][]byte
		var streamErr error
		for {
			chunk, rErr := s.readUpstreamStream(up.ID)
			if rErr != nil {
				streamErr = classifyTransportError(rErr)
				break
			}
			if len(chunk.Payload) > 0 {
				frames, pErr := dec.push(chunk.Payload)
				if pErr != nil {
					streamErr = pErr
					break
				}
				allOAI = append(allOAI, frames...)
			}
			if chunk.Error != "" {
				streamErr = fault("upstream_error", "cpa-qoder: "+chunk.Error, http.StatusBadGateway)
				break
			}
			if chunk.Done {
				frames, fErr := dec.flush()
				if fErr != nil {
					streamErr = fErr
				} else {
					allOAI = append(allOAI, frames...)
				}
				break
			}
		}
		s.closeUpstreamStream(up.ID)

		if streamErr == nil && !dec.hasVisibleText && !dec.hasToolCalls {
			// Empty-turn guard (issue #181): reasoning-only or content-free stop fails retryably.
			streamErr = &pluginabi.Error{
				Code:       "upstream_empty_turn",
				Message:    "cpa-qoder: upstream completed turn with no visible content or tool calls",
				HTTPStatus: http.StatusBadGateway,
				Retryable:  true,
			}
		}

		if streamErr != nil {
			abiErr := asABIError(streamErr)
			lastErr = abiErr
			if idx+1 < len(candidates) && abiErr.Retryable {
				continue
			}
			s.recordEvent(prep.Cred, prep.DisplayModel, meta.UpstreamKey, false, abiErr.Message)
			return pluginapi.ExecutorResponse{}, abiErr
		}

		if prep.Config.DeepSeekReasoningBackfill {
			s.rememberDeepSeekReasoning(sKey, meta.UpstreamKey, dec.textBuf.String(), dec.reasoningBuf.String())
		}
		oaiBytes, err := aggregateOpenAIChunks(allOAI, prep.DisplayModel)
		if err != nil {
			return pluginapi.ExecutorResponse{}, fault("upstream_error", "cpa-qoder: failed to aggregate response", http.StatusBadGateway)
		}

		var outPayload []byte
		switch prep.ClientProto {
		case protoAnthropic:
			outPayload, err = openAIJSONToAnthropic(oaiBytes, prep.DisplayModel)
		case protoOpenAIResponses:
			outPayload, err = openAIJSONToResponses(oaiBytes, prep.DisplayModel)
		default:
			outPayload = oaiBytes
		}
		if err != nil {
			return pluginapi.ExecutorResponse{}, fault("upstream_error", "cpa-qoder: protocol conversion failed", http.StatusBadGateway)
		}

		s.clearModelCooldown(acctKey, meta.UpstreamKey)
		s.recordEvent(prep.Cred, prep.DisplayModel, meta.UpstreamKey, true, "ok")
		return pluginapi.ExecutorResponse{
			Payload: outPayload,
			Headers: http.Header{"Content-Type": {"application/json"}},
		}, nil
	}
	return pluginapi.ExecutorResponse{}, lastErr
}

func (s *Service) executeStream(req executorRPCRequest) (map[string]any, error) {
	streamID := strings.TrimSpace(req.StreamID)
	if streamID == "" {
		return nil, fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: output stream_id is required", http.StatusBadRequest)
	}
	prep, err := s.prepareExecution(req)
	if err != nil {
		return nil, err
	}
	acctKey := prep.Cred.accountKey()
	candidates, minRetrySec, allCooling := s.filterCoolingCandidates(acctKey, prep.Candidates)
	if allCooling {
		s.recordEvent(prep.Cred, prep.DisplayModel, prep.Candidates[0], false, "all_models_cooling (source=gateway)")
		return nil, &pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           fmt.Sprintf("cpa-qoder: all candidate models cooling for %s (source=gateway)", prep.Cred.Label),
			HTTPStatus:        http.StatusTooManyRequests,
			Retryable:         true,
			RetryAfterSeconds: minRetrySec,
		}
	}

	var (
		up             upstreamStream
		selectedMeta   ModelMeta
		activeDec      *qoderSSEDecoder
		activeAnth     *openAISSEToAnthropicTranslator
		activeResp     *openAISSEToResponsesTranslator
		activeSessKey  string
		bufferedFrames [][]byte
		upstreamDone   bool
		lastErr        error
		opened         bool
	)

	for idx, cand := range candidates {
		meta := s.lookupModelMeta(prep.Cred.Provider, cand)
		candUp, dec, sKey, oErr := s.openQoderStream(prep, meta, req.Callback)
		if oErr != nil {
			abiErr := asABIError(oErr)
			lastErr = abiErr
			if idx+1 < len(candidates) && abiErr.Retryable {
				continue
			}
			s.recordEvent(prep.Cred, prep.DisplayModel, meta.UpstreamKey, false, abiErr.Message)
			return nil, abiErr
		}

		var anth *openAISSEToAnthropicTranslator
		var resp *openAISSEToResponsesTranslator
		if prep.ClientProto == protoAnthropic {
			anth = newOpenAISSEToAnthropicTranslator(prep.DisplayModel)
		} else if prep.ClientProto == protoOpenAIResponses {
			resp = newOpenAISSEToResponsesTranslator(prep.DisplayModel)
		}

		// Pre-commit buffering: hold SSE headers until first valid downstream frame arrives
		// so envelope 418/5xx/10605/empty-stream triggers seamless fallback or account failover.
		var preFrames [][]byte
		var preErr error
		eof := false
		for len(preFrames) == 0 {
			chunk, rErr := s.readUpstreamStream(candUp.ID)
			if rErr != nil {
				preErr = classifyTransportError(rErr)
				break
			}
			if len(chunk.Payload) > 0 {
				oai, pErr := dec.push(chunk.Payload)
				if pErr != nil {
					preErr = pErr
					break
				}
				preFrames = append(preFrames, encodeDownstreamFrames(prep.ClientProto, oai, anth, resp)...)
			}
			if chunk.Error != "" {
				preErr = fault("upstream_error", "cpa-qoder: "+chunk.Error, http.StatusBadGateway)
				break
			}
			if chunk.Done {
				oai, fErr := dec.flush()
				if fErr != nil {
					preErr = fErr
					break
				}
				preFrames = append(preFrames, encodeDownstreamFrames(prep.ClientProto, oai, anth, resp)...)
				if prep.ClientProto == protoAnthropic && anth != nil {
					preFrames = append(preFrames, anth.finalize()...)
				} else if prep.ClientProto == protoOpenAIResponses && resp != nil {
					preFrames = append(preFrames, resp.finalize()...)
				}
				eof = true
				break
			}
		}

		if preErr != nil {
			s.closeUpstreamStream(candUp.ID)
			abiErr := asABIError(preErr)
			lastErr = abiErr
			if idx+1 < len(candidates) && abiErr.Retryable {
				continue
			}
			s.recordEvent(prep.Cred, prep.DisplayModel, meta.UpstreamKey, false, abiErr.Message)
			return nil, abiErr
		}
		if (len(preFrames) == 0 || (!dec.hasVisibleText && !dec.hasToolCalls)) && eof {
			s.closeUpstreamStream(candUp.ID)
			code := "upstream_empty_stream"
			msg := "cpa-qoder: upstream closed stream without emitting output"
			if len(preFrames) > 0 {
				code = "upstream_empty_turn"
				msg = "cpa-qoder: upstream completed turn with no visible content or tool calls"
			}
			emptyErr := &pluginabi.Error{
				Code:       code,
				Message:    msg,
				HTTPStatus: http.StatusBadGateway,
				Retryable:  true,
			}
			lastErr = emptyErr
			if idx+1 < len(candidates) {
				continue
			}
			s.recordEvent(prep.Cred, prep.DisplayModel, meta.UpstreamKey, false, emptyErr.Message)
			return nil, emptyErr
		}

		up = candUp
		selectedMeta = meta
		activeDec = dec
		activeAnth = anth
		activeResp = resp
		activeSessKey = sKey
		bufferedFrames = preFrames
		upstreamDone = eof
		opened = true
		break
	}
	if !opened {
		return nil, lastErr
	}

	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		s.closeUpstreamStream(up.ID)
		return nil, fault("upstream_error", "cpa-qoder: plugin is shutting down", http.StatusServiceUnavailable)
	}
	s.streams[up.ID] = true
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		streamErr := s.pumpQoderSSE(up.ID, streamID, prep.ClientProto, activeDec, activeAnth, activeResp, bufferedFrames, upstreamDone)
		if streamErr == nil && !activeDec.hasVisibleText && !activeDec.hasToolCalls {
			// Empty-turn guard (issue #181): reasoning-only or content-free stop fails retryably.
			streamErr = &pluginabi.Error{
				Code:       "upstream_empty_turn",
				Message:    "cpa-qoder: upstream completed turn with no visible content or tool calls",
				HTTPStatus: http.StatusBadGateway,
				Retryable:  true,
			}
		}
		if streamErr == nil {
			if prep.Config.DeepSeekReasoningBackfill {
				s.rememberDeepSeekReasoning(activeSessKey, selectedMeta.UpstreamKey, activeDec.textBuf.String(), activeDec.reasoningBuf.String())
			}
			s.clearModelCooldown(acctKey, selectedMeta.UpstreamKey)
			s.recordEvent(prep.Cred, prep.DisplayModel, selectedMeta.UpstreamKey, true, "ok")
		} else {
			s.recordEvent(prep.Cred, prep.DisplayModel, selectedMeta.UpstreamKey, false, streamErr.Error())
		}
		closeReq := map[string]any{"stream_id": streamID}
		if streamErr != nil {
			closeReq["error"] = streamErr.Error()
			closeReq["error_detail"] = asABIError(streamErr)
		}
		_, _ = s.RPC(pluginabi.MethodHostStreamClose, closeReq)
	}()

	return map[string]any{
		"headers": http.Header{
			"Content-Type":  {"text/event-stream"},
			"Cache-Control": {"no-cache"},
			"Connection":    {"keep-alive"},
		},
	}, nil
}

func (s *Service) pumpQoderSSE(
	upstreamID, downstreamID string,
	clientProto wireProtocol,
	dec *qoderSSEDecoder,
	anth *openAISSEToAnthropicTranslator,
	resp *openAISSEToResponsesTranslator,
	initial [][]byte,
	done bool,
) error {
	defer s.releaseUpstreamStream(upstreamID)
	for _, f := range initial {
		if err := s.emitStreamChunk(downstreamID, f); err != nil {
			return err
		}
	}
	if done {
		return nil
	}
	for {
		chunk, err := s.readUpstreamStream(upstreamID)
		if err != nil {
			return classifyTransportError(err)
		}
		if len(chunk.Payload) > 0 {
			oai, pErr := dec.push(chunk.Payload)
			if pErr != nil {
				return pErr
			}
			for _, f := range encodeDownstreamFrames(clientProto, oai, anth, resp) {
				if err := s.emitStreamChunk(downstreamID, f); err != nil {
					return err
				}
			}
		}
		if chunk.Error != "" {
			return fault("upstream_error", "cpa-qoder: "+chunk.Error, http.StatusBadGateway)
		}
		if chunk.Done {
			oai, fErr := dec.flush()
			if fErr != nil {
				return fErr
			}
			frames := encodeDownstreamFrames(clientProto, oai, anth, resp)
			if clientProto == protoAnthropic && anth != nil {
				frames = append(frames, anth.finalize()...)
			} else if clientProto == protoOpenAIResponses && resp != nil {
				frames = append(frames, resp.finalize()...)
			}
			for _, f := range frames {
				if err := s.emitStreamChunk(downstreamID, f); err != nil {
					return err
				}
			}
			return nil
		}
	}
}
