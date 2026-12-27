package qoder

import (
	"encoding/json"
	"regexp"
	"strings"
)

// DeepSeek DSML tool-call recovery (ported from shuishuipingan/qoder2api-hub, issue #51).
// Qoder's DeepSeek upstream occasionally emits native DSML markup inside message content
// instead of structured tool_calls. Both wrapped (<...DSML...calls>) and bare invoke blocks
// are converted back into OpenAI tool_calls.
var (
	reDSMLCalls  = regexp.MustCompile(`(?s)<[^>]*DSML[^>]*calls>(.*?)</[^>]*DSML[^>]*calls>`)
	reDSMLInvoke = regexp.MustCompile(`(?s)<[^>]*DSML[^>]*invoke\s+name=["']([^"']+)["']>(.*?)</[^>]*invoke>`)
	reDSMLParam  = regexp.MustCompile(`(?s)<[^>]*DSML[^>]*parameter\s+name=["']([^"']+)["'][^>]*>(.*?)</[^>]*parameter>`)
)

// ParseDSMLToolCalls extracts OpenAI-format tool_calls from DeepSeek DSML text.
// Returns (nil, text) when no valid DSML invoke blocks are found.
func ParseDSMLToolCalls(text string) ([]map[string]any, string) {
	if text == "" || !strings.Contains(text, "DSML") {
		return nil, text
	}
	callsBlock := text
	callsLoc := reDSMLCalls.FindStringSubmatchIndex(text)
	if callsLoc != nil {
		callsBlock = text[callsLoc[2]:callsLoc[3]]
	} else if !reDSMLInvoke.MatchString(text) {
		return nil, text
	}

	invMatches := reDSMLInvoke.FindAllStringSubmatch(callsBlock, -1)
	if len(invMatches) == 0 {
		return nil, text
	}
	calls := make([]map[string]any, 0, len(invMatches))
	for _, inv := range invMatches {
		funcName := inv[1]
		paramsBlock := inv[2]
		params := map[string]string{}
		for _, pm := range reDSMLParam.FindAllStringSubmatch(paramsBlock, -1) {
			params[pm[1]] = strings.TrimSpace(pm[2])
		}
		argBytes, _ := json.Marshal(params)
		calls = append(calls, map[string]any{
			"id":   "call_" + strings.ReplaceAll(randomUUID(), "-", "")[:16],
			"type": "function",
			"function": map[string]any{
				"name":      funcName,
				"arguments": string(argBytes),
			},
		})
	}

	var clean string
	if callsLoc != nil {
		left := strings.TrimSpace(text[:callsLoc[0]])
		right := strings.TrimSpace(text[callsLoc[1]:])
		clean = strings.TrimSpace(left + " " + right)
	} else {
		loc := reDSMLInvoke.FindStringIndex(text)
		start := 0
		if loc != nil {
			start = loc[0]
		}
		if lt := strings.LastIndex(text[:start], "<"); lt >= 0 {
			start = lt
		}
		clean = strings.TrimSpace(text[:start])
	}
	return calls, clean
}

// dsmlTailHold returns a trailing substring that might be the start of a split DSML tag.
func dsmlTailHold(text string) string {
	if text == "" {
		return ""
	}
	i := strings.LastIndex(text, "<")
	if i < 0 || len(text)-i > 24 {
		return ""
	}
	tail := text[i:]
	if strings.Contains(tail, ">") {
		return ""
	}
	norm := strings.ToUpper(strings.ReplaceAll(tail, "\uFF5C", "|"))
	body := norm[1:]
	body = strings.TrimPrefix(body, "/")
	if body == "" {
		return tail
	}
	if !strings.HasPrefix(body, "|") {
		return ""
	}
	rest := body[1:]
	if rest == "" || strings.HasPrefix("DSML", rest) || strings.HasPrefix(rest, "DSML") {
		return tail
	}
	return ""
}

// dsmlStreamFilter buffers content only if DSML markup appears in a streaming response.
// Normal chunks pass through with minimal overhead (holding at most a short "<｜DSML" prefix).
type dsmlStreamFilter struct {
	displayModel string
	id           string
	created      any
	buffering    bool
	buf          strings.Builder
	tail         string
	finishChunk  map[string]any
	tailUsage    [][]byte
	hasRealCalls bool
}

func newDSMLStreamFilter(displayModel string) *dsmlStreamFilter {
	return &dsmlStreamFilter{displayModel: displayModel}
}

func (f *dsmlStreamFilter) process(frames [][]byte) [][]byte {
	var out [][]byte
	for _, raw := range frames {
		if string(raw) == "[DONE]" {
			out = append(out, f.flush()...)
			out = append(out, raw)
			continue
		}
		var doc map[string]any
		if json.Unmarshal(raw, &doc) != nil || doc == nil {
			out = append(out, raw)
			continue
		}
		if f.id == "" {
			f.id = asString(doc["id"])
		}
		if f.created == nil {
			f.created = doc["created"]
		}
		choices, ok := doc["choices"].([]any)
		if !ok || len(choices) == 0 {
			if _, hasUsage := doc["usage"].(map[string]any); hasUsage {
				if f.buffering || f.tail != "" {
					f.tailUsage = append(f.tailUsage, raw)
					continue
				}
				if f.finishChunk != nil {
					if b, err := json.Marshal(f.finishChunk); err == nil {
						out = append(out, b)
					}
					f.finishChunk = nil
				}
			}
			out = append(out, raw)
			continue
		}
		ch, _ := choices[0].(map[string]any)
		if ch == nil {
			out = append(out, raw)
			continue
		}
		delta, _ := ch["delta"].(map[string]any)
		if tcs, ok := delta["tool_calls"].([]any); ok && len(tcs) > 0 {
			f.hasRealCalls = true
		}
		piece, hasStr := delta["content"].(string)
		fin := asString(ch["finish_reason"])
		if !hasStr || piece == "" {
			if fin != "" && !f.hasRealCalls && (f.buffering || f.tail != "") {
				f.finishChunk = doc
				continue
			}
			out = append(out, raw)
			continue
		}
		if f.hasRealCalls {
			out = append(out, raw)
			continue
		}

		combined := f.tail + piece
		f.tail = ""
		if !f.buffering {
			hold := dsmlTailHold(combined)
			body := combined
			if hold != "" {
				body = combined[:len(combined)-len(hold)]
			}
			if strings.Contains(body, "DSML") {
				f.buffering = true
				f.buf.WriteString(body)
				f.tail = hold
				continue
			}
			if body != "" {
				delta["content"] = body
				if b, err := json.Marshal(doc); err == nil {
					out = append(out, b)
				}
			}
			f.tail = hold
			continue
		}
		f.buf.WriteString(combined)
	}
	return out
}

func (f *dsmlStreamFilter) flush() [][]byte {
	var out [][]byte
	recovered := false
	emitContent := func(text string) {
		if text == "" {
			return
		}
		doc := map[string]any{
			"id":      firstNonEmpty(f.id, "chatcmpl-"+randomUUID()[:12]),
			"object":  "chat.completion.chunk",
			"model":   f.displayModel,
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{"content": text}, "finish_reason": nil}},
		}
		if f.created != nil {
			doc["created"] = f.created
		}
		if b, err := json.Marshal(doc); err == nil {
			out = append(out, b)
		}
	}

	if f.buffering {
		full := f.buf.String() + f.tail
		f.buf.Reset()
		f.tail = ""
		f.buffering = false
		if calls, clean := ParseDSMLToolCalls(full); len(calls) > 0 {
			recovered = true
			if clean != "" {
				emitContent(clean)
			}
			tcs := make([]map[string]any, 0, len(calls))
			for i, c := range calls {
				cp := map[string]any{
					"index":    i,
					"id":       c["id"],
					"type":     "function",
					"function": c["function"],
				}
				tcs = append(tcs, cp)
			}
			doc := map[string]any{
				"id":      firstNonEmpty(f.id, "chatcmpl-"+randomUUID()[:12]),
				"object":  "chat.completion.chunk",
				"model":   f.displayModel,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{"tool_calls": tcs}, "finish_reason": nil}},
			}
			if f.created != nil {
				doc["created"] = f.created
			}
			if b, err := json.Marshal(doc); err == nil {
				out = append(out, b)
			}
		} else {
			emitContent(full)
		}
	} else if f.tail != "" {
		emitContent(f.tail)
		f.tail = ""
	}

	if f.finishChunk != nil {
		if recovered {
			if choices, ok := f.finishChunk["choices"].([]any); ok {
				for _, rc := range choices {
					if ch, ok := rc.(map[string]any); ok && asString(ch["finish_reason"]) != "" {
						ch["finish_reason"] = "tool_calls"
					}
				}
			}
		}
		if b, err := json.Marshal(f.finishChunk); err == nil {
			out = append(out, b)
		}
		f.finishChunk = nil
	} else if recovered {
		doc := map[string]any{
			"id":      firstNonEmpty(f.id, "chatcmpl-"+randomUUID()[:12]),
			"object":  "chat.completion.chunk",
			"model":   f.displayModel,
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
		}
		if f.created != nil {
			doc["created"] = f.created
		}
		if b, err := json.Marshal(doc); err == nil {
			out = append(out, b)
		}
	}

	if len(f.tailUsage) > 0 {
		out = append(out, f.tailUsage...)
		f.tailUsage = nil
	}
	return out
}
