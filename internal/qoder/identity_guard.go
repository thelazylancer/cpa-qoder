package qoder

import (
	"regexp"
	"strings"
	"time"
)

// Identity Guard (ported from shuishuipingan/qoder2api-hub/qoder_identity_guard.py):
// Qoder upstream performs case-sensitive literal substring matching for third-party
// coding-agent attribution phrases (e.g. "You are Claude Code," or "powered by DeepSeek Harness.")
// and rejects matches with HTTP 200 + SSE 403/10605 fake-queue envelopes.
// Inserting a single space before the trailing punctuation breaks the literal match while
// preserving semantics and leaving Qoder's own identity untouched.
var (
	identityBrandPat = `[A-Z][A-Za-z0-9]*(?:[ -][A-Z0-9][A-Za-z0-9]*)*`
	identityYouAreRe = regexp.MustCompile(`You are (` + identityBrandPat + `),`)
	identityPowerRe  = regexp.MustCompile(`powered by (` + identityBrandPat + `)\.`)
	ownBrands        = map[string]bool{"Qoder": true}
)

func neutralizeIdentityText(text string) (string, bool) {
	if text == "" {
		return text, false
	}
	changed := false
	out := identityYouAreRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := identityYouAreRe.FindStringSubmatch(match)
		if len(sub) < 2 || ownBrands[sub[1]] {
			return match
		}
		changed = true
		return "You are " + sub[1] + " ,"
	})
	out = identityPowerRe.ReplaceAllStringFunc(out, func(match string) string {
		sub := identityPowerRe.FindStringSubmatch(match)
		if len(sub) < 2 || ownBrands[sub[1]] {
			return match
		}
		changed = true
		return "powered by " + sub[1] + " ."
	})
	return out, changed
}

// applyIdentityGuard neutralizes third-party agent attribution sentences across all
// message roles and text parts (including history turns).
func applyIdentityGuard(messages []any) int {
	hits := 0
	for _, item := range messages {
		m, ok := item.(map[string]any)
		if !ok || m == nil {
			continue
		}
		if s, ok := m["content"].(string); ok {
			if next, changed := neutralizeIdentityText(s); changed {
				m["content"] = next
				hits++
			}
		} else if parts, ok := m["content"].([]any); ok {
			for _, p := range parts {
				pm, _ := p.(map[string]any)
				if pm == nil {
					continue
				}
				if s, ok := pm["text"].(string); ok {
					if next, changed := neutralizeIdentityText(s); changed {
						pm["text"] = next
						hits++
					}
				}
			}
		}
		if contents, ok := m["contents"].([]any); ok {
			for _, p := range contents {
				pm, _ := p.(map[string]any)
				if pm == nil {
					continue
				}
				if s, ok := pm["text"].(string); ok {
					if next, changed := neutralizeIdentityText(s); changed {
						pm["text"] = next
						hits++
					}
				}
			}
		}
		// Historical reasoning_content can also retain third-party brand attribution sentences.
		if rc, ok := m["reasoning_content"].(string); ok && rc != "" {
			if next, changed := neutralizeIdentityText(rc); changed {
				m["reasoning_content"] = next
				hits++
			}
		}
	}
	return hits
}

// ---------- DeepSeek multi-turn reasoning_content backfill ----------

const (
	reasoningCacheMax = 200
	reasoningCacheTTL = 30 * time.Minute
)

type reasoningCacheEntry struct {
	Text      string
	Reasoning string
	Model     string
	At        time.Time
}

func isDeepSeekModelKey(key string) bool {
	low := strings.ToLower(strings.TrimSpace(key))
	return low == "dmodel" || low == "dfmodel" || strings.Contains(low, "deepseek")
}

func (s *Service) rememberDeepSeekReasoning(sessionKey, modelKey, text, reasoning string) {
	if !isDeepSeekModelKey(modelKey) {
		return
	}
	sessionKey = strings.TrimSpace(sessionKey)
	text = strings.TrimSpace(text)
	reasoning = strings.TrimSpace(reasoning)
	if sessionKey == "" || text == "" || reasoning == "" {
		return
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reasoningCache) >= reasoningCacheMax {
		var oldestKey string
		var oldestAt time.Time
		for k, v := range s.reasoningCache {
			if now.Sub(v.At) > reasoningCacheTTL {
				delete(s.reasoningCache, k)
				continue
			}
			if oldestKey == "" || v.At.Before(oldestAt) {
				oldestKey = k
				oldestAt = v.At
			}
		}
		if len(s.reasoningCache) >= reasoningCacheMax && oldestKey != "" {
			delete(s.reasoningCache, oldestKey)
		}
	}
	s.reasoningCache[sessionKey] = reasoningCacheEntry{
		Text:      text,
		Reasoning: reasoning,
		Model:     modelKey,
		At:        now,
	}
}

// ensureDeepSeekHistoryReasoning guarantees multi-turn consistency for DeepSeek (dmodel/dfmodel):
// once any message carries "reasoning" or "reasoning_content", every assistant message must
// include "reasoning_content" (promoting string "reasoning" if present, otherwise "").
func ensureDeepSeekHistoryReasoning(modelKey string, messages []any) bool {
	if !isDeepSeekModelKey(modelKey) {
		return false
	}
	hasTrace := false
	for _, item := range messages {
		m, ok := item.(map[string]any)
		if !ok || m == nil {
			continue
		}
		if _, hasRC := m["reasoning_content"]; hasRC {
			hasTrace = true
			break
		}
		if r := asString(m["reasoning"]); r != "" {
			hasTrace = true
			break
		}
	}
	if !hasTrace {
		return false
	}
	patched := false
	for _, item := range messages {
		m, ok := item.(map[string]any)
		if !ok || m == nil || asString(m["role"]) != "assistant" {
			continue
		}
		if _, exists := m["reasoning_content"]; !exists {
			if r := asString(m["reasoning"]); r != "" {
				m["reasoning_content"] = r
			} else {
				m["reasoning_content"] = ""
			}
			patched = true
		}
	}
	return patched
}

func (s *Service) backfillDeepSeekReasoning(sessionKey, modelKey string, messages []any) bool {
	if !isDeepSeekModelKey(modelKey) {
		return false
	}
	backfilled := false
	sessionKey = strings.TrimSpace(sessionKey)
	if sessionKey != "" {
		now := s.now()
		s.mu.Lock()
		rec, ok := s.reasoningCache[sessionKey]
		if ok && now.Sub(rec.At) > reasoningCacheTTL {
			delete(s.reasoningCache, sessionKey)
			ok = false
		}
		s.mu.Unlock()
		if ok && rec.Reasoning != "" {
			for i := len(messages) - 1; i >= 0; i-- {
				m, ok := messages[i].(map[string]any)
				if !ok || m == nil || asString(m["role"]) != "assistant" {
					continue
				}
				if asString(m["reasoning_content"]) != "" {
					break
				}
				txt := strings.TrimSpace(extractPlainText(m["content"]))
				if txt != "" && txt == rec.Text {
					m["reasoning_content"] = rec.Reasoning
					backfilled = true
				}
				break
			}
		}
	}
	if ensureDeepSeekHistoryReasoning(modelKey, messages) {
		backfilled = true
	}
	return backfilled
}
