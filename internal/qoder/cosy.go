package qoder

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	CosyVersion         = "1.2.2-hotfix.2"
	CosyUserAgent       = "undici"
	CosyAppCode         = "cosy"
	CosyLegacySecretB64 = "d2FyLCB3YXIgbmV2ZXIgY2hhbmdlcw=="
	cosySessionTTL      = 30 * time.Minute

	customAlphabet = "_doRTgHZBKcGVjlvpC,@aFSx#DPuNJme&i*MzLOEn)sUrthbf%Y^w.(kIQyXqWA!"
	stdAlphabet    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	customPad      = '$'

	serverPubKeyPEM = `-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDA8iMH5c02LilrsERw9t6Pv5Nc
4k6Pz1EaDicBMpdpxKduSZu5OANqUq8er4GM95omAGIOPOh+Nx0spthYA2BqGz+l
6HRkPJ7S236FZz73In/KVuLnwI8JJ2CbuJap8kvheCCZpmAWpb/cPx/3Vr/J6I17
XcW+ML9FoCI6AOvOzwIDAQAB
-----END PUBLIC KEY-----`
)

var cosyS2C [128]int

func init() {
	for i := range cosyS2C {
		cosyS2C[i] = -1
	}
	for i := 0; i < 64; i++ {
		cosyS2C[stdAlphabet[i]] = int(customAlphabet[i])
	}
	cosyS2C['='] = customPad
}

// EncodeCosyBody encodes JSON plaintext into Qoder's Encode=1 wire format:
// standard base64 -> 1/3 rearrangement -> custom alphabet substitution.
func EncodeCosyBody(plaintext []byte) (string, error) {
	std := base64.StdEncoding.EncodeToString(plaintext)
	n := len(std)
	a := n / 3
	rearranged := std[n-a:] + std[a:n-a] + std[:a]
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		c := int(rearranged[i])
		if c >= 128 || cosyS2C[c] < 0 {
			return "", fmt.Errorf("cpa-qoder: char out of cosy alphabet: %d", c)
		}
		out[i] = byte(cosyS2C[c])
	}
	return string(out), nil
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// SignLegacy signs /algo/api/v3/user/jobToken requests.
func SignLegacy(date string) string {
	return md5Hex(CosyAppCode + "&" + CosyLegacySecretB64 + "&" + date)
}

func currentHTTPDate(now time.Time) string {
	return now.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
}

// FingerprintSeed selects a deterministic seed per account (uid preferred; token fallback).
func FingerprintSeed(uid, credential string) string {
	if strings.TrimSpace(uid) != "" {
		return strings.TrimSpace(uid)
	}
	return "cred:" + strings.TrimSpace(credential)
}

// DeriveMachineID produces a deterministic hyphenated UUIDv4-shaped machine ID
// aligned with the official Qoder desktop client (anti-clustering revision from qoder2api-hub).
func DeriveMachineID(seed string) string {
	sum := sha256.Sum256([]byte("machine:" + seed))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// DeriveMachineType produces a deterministic 18-char hex machine type.
func DeriveMachineType(seed string) string {
	sum := sha256.Sum256([]byte("machinetype:" + seed))
	return hex.EncodeToString(sum[:])[:18]
}

// DeriveMachineToken produces a deterministic 88-char base64url machine token.
func DeriveMachineToken(seed string) string {
	primary := sha512.Sum512([]byte("machinetoken:" + seed))
	secondary := sha512.Sum512([]byte("machinetoken2:" + seed))
	raw := make([]byte, 66)
	copy(raw, primary[:])
	raw[64] = secondary[0]
	raw[65] = secondary[1]
	return base64.RawURLEncoding.EncodeToString(raw)[:88]
}

// RandomHex32 returns a pure random 32-char lowercase hex string (never embeds account uid).
func RandomHex32() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// CosyIdentity holds the account identity payload encrypted inside the Cosy envelope.
type CosyIdentity struct {
	Name               string
	Aid                string
	UID                string
	YxUID              string
	OrganizationID     string
	OrganizationName   string
	UserType           string
	SecurityOauthToken string
	RefreshToken       string
}

// CosySession caches RSA+AES encrypted Cosy credentials for an account.
type CosySession struct {
	TempKey      []byte
	CosyKey      string
	Info         string
	Identity     CosyIdentity
	MachineID    string
	MachineToken string
	MachineType  string
	MachineCode  string
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

type cosyFlight struct {
	done chan struct{}
	sess *CosySession
	err  error
}

func NewCosySession(id CosyIdentity, machineID, machineToken, machineType string, now time.Time) (*CosySession, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	tempKey := []byte(hex.EncodeToString(raw)[:16])

	cosyKeyBytes, err := cosyRSAEncrypt(tempKey)
	if err != nil {
		return nil, err
	}
	payloadMap := map[string]string{
		"name":                 id.Name,
		"aid":                  id.Aid,
		"uid":                  id.UID,
		"yx_uid":               id.YxUID,
		"organization_id":      id.OrganizationID,
		"organization_name":    id.OrganizationName,
		"user_type":            firstNonEmpty(id.UserType, "personal_standard"),
		"security_oauth_token": id.SecurityOauthToken,
		"refresh_token":        id.RefreshToken,
	}
	plainBytes, err := json.Marshal(payloadMap)
	if err != nil {
		return nil, err
	}
	encPayload, err := cosyAESEncrypt(plainBytes, tempKey)
	if err != nil {
		return nil, err
	}
	return &CosySession{
		TempKey:      tempKey,
		CosyKey:      base64.StdEncoding.EncodeToString(cosyKeyBytes),
		Info:         base64.StdEncoding.EncodeToString(encPayload),
		Identity:     id,
		MachineID:    machineID,
		MachineToken: machineToken,
		MachineType:  machineType,
		CreatedAt:    now,
		ExpiresAt:    now.Add(cosySessionTTL),
	}, nil
}

func cosyRSAEncrypt(plaintext []byte) ([]byte, error) {
	block, _ := pem.Decode([]byte(strings.ReplaceAll(serverPubKeyPEM, "\r", "")))
	if block == nil {
		return nil, fmt.Errorf("cpa-qoder: failed to decode RSA public key PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("cpa-qoder: public key is not RSA")
	}
	return rsa.EncryptPKCS1v15(rand.Reader, rsaPub, plaintext)
}

func cosyAESEncrypt(plain, key []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	bs := blk.BlockSize()
	pad := bs - len(plain)%bs
	padded := make([]byte, len(plain)+pad)
	copy(padded, plain)
	for i := len(plain); i < len(padded); i++ {
		padded[i] = byte(pad)
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, key[:bs]).CryptBlocks(out, padded)
	return out, nil
}

// BuildCosyHeaders constructs signed Cosy HTTP headers aligned with Qoder desktop 0.6.12.
// Default "app" profile: ClientType=10, Business-Product=app, Scene=app, Data-Policy=disagree, UA=undici.
// Legacy "cli" profile: ClientType=5, Business-Product=cli, Scene=assistant, Data-Policy=agree.
func (cs *CosySession) BuildCosyHeaders(pathSig, encodedBody, accept string, now time.Time, extra map[string]string) (http.Header, error) {
	return cs.BuildCosyHeadersWithProfile(pathSig, encodedBody, accept, now, extra, "app", strings.Contains(strings.ToLower(accept), "event-stream"))
}

// BuildCosyHeadersWithProfile builds profile- and SSE-aware Cosy headers matching qoder2api-hub 937aedb.
func (cs *CosySession) BuildCosyHeadersWithProfile(pathSig, encodedBody, accept string, now time.Time, extra map[string]string, profile string, sse bool) (http.Header, error) {
	payload := map[string]string{
		"cosyVersion": CosyVersion,
		"ideVersion":  "",
		"info":        cs.Info,
		"requestId":   randomUUID(),
		"version":     "v1",
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	payloadB64 := base64.StdEncoding.EncodeToString(raw)
	date := fmt.Sprintf("%d", now.Unix())
	sig := md5Hex(payloadB64 + "\n" + cs.CosyKey + "\n" + date + "\n" + encodedBody + "\n" + pathSig)

	isCLI := strings.EqualFold(profile, "cli") || strings.EqualFold(profile, "legacy")
	h := make(http.Header)
	h.Set("Authorization", "Bearer COSY."+payloadB64+"."+sig)
	h.Set("Content-Type", "application/json")
	h.Set("Accept", firstNonEmpty(accept, "application/json"))
	h.Set("Accept-Encoding", "identity")
	h.Set("Cosy-Date", date)
	h.Set("Cosy-User", cs.Identity.UID)
	h.Set("Cosy-Key", cs.CosyKey)
	h.Set("Cosy-Version", CosyVersion)
	h.Set("Cosy-Machineid", cs.MachineID)
	h.Set("Login-Version", "v2")
	h.Set("User-Agent", CosyUserAgent)
	h.Set("Cosy-Business-Type", "agent")
	h.Set("X-Request-Id", RandomHex32())

	if isCLI {
		h.Set("Cosy-Data-Policy", "agree")
		h.Set("Cosy-Business-Product", "cli")
		h.Set("Cosy-Scene", "assistant")
		h.Set("Cosy-Clienttype", "5")
		h.Set("Cosy-Machinetoken", cs.MachineToken)
		h.Set("Cosy-Machinetype", cs.MachineType)
		h.Set("Cosy-Clientip", "169.254.198.161")
		if sse {
			h.Set("Cache-Control", "no-cache")
		}
	} else {
		h.Set("Cosy-Data-Policy", "disagree")
		h.Set("Cosy-Business-Product", "app")
		h.Set("Cosy-Scene", "app")
		h.Set("Cosy-Clienttype", "10")
		if sse {
			h.Set("Cache-Control", "no-cache")
			h.Set("Cosy-Machinetoken", cs.MachineToken)
			h.Set("Cosy-Machinetype", cs.MachineType)
			if cs.MachineCode != "" {
				h.Set("Cosy-Machinecode", cs.MachineCode)
			}
		} else {
			h.Set("Cosy-Clientip", cs.MachineID)
			h.Set("Cosy-Machinetoken", cs.MachineID)
			h.Set("Cosy-Machinetype", "5")
		}
	}
	for k, v := range extra {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			h.Set(k, v)
		}
	}
	return h, nil
}

func (s *Service) ensureCosySession(callbackID string, cred ResolvedCredential) (*CosySession, error) {
	key := cred.cacheKey()
	for {
		now := s.now()
		s.mu.Lock()
		if cur, ok := s.cosySessions[key]; ok && cur != nil && now.Before(cur.ExpiresAt) {
			cp := *cur
			s.mu.Unlock()
			return &cp, nil
		}
		if fl, ok := s.cosyFlights[key]; ok {
			s.mu.Unlock()
			<-fl.done
			if fl.err != nil {
				return nil, fl.err
			}
			cp := *fl.sess
			return &cp, nil
		}
		fl := &cosyFlight{done: make(chan struct{})}
		s.cosyFlights[key] = fl
		s.mu.Unlock()

		sess, err := s.createCosySession(callbackID, cred, now)

		s.mu.Lock()
		if err == nil && sess != nil {
			s.cosySessions[key] = sess
		}
		if s.cosyFlights[key] == fl {
			delete(s.cosyFlights, key)
		}
		fl.sess = sess
		fl.err = err
		close(fl.done)
		s.mu.Unlock()

		if err != nil {
			return nil, err
		}
		cp := *sess
		return &cp, nil
	}
}

func (s *Service) createCosySession(callbackID string, cred ResolvedCredential, now time.Time) (*CosySession, error) {
	var id CosyIdentity
	if strings.HasPrefix(cred.Token, "dt-") {
		info, err := s.fetchUserInfo(callbackID, cred.Site, cred.Token)
		if err != nil {
			return nil, err
		}
		uid := firstNonEmpty(info.UserID, cred.UID)
		id = CosyIdentity{
			Name:               firstNonEmpty(info.Name, cred.Label),
			Aid:                uid,
			UID:                uid,
			OrganizationID:     firstNonEmpty(info.OrgID, cred.OrganizationID),
			OrganizationName:   info.OrgName,
			UserType:           firstNonEmpty(info.UserType, "personal_standard"),
			SecurityOauthToken: cred.Token,
			RefreshToken:       cred.RefreshToken,
		}
	} else {
		// PAT (pt-) or refresh token (drt-): exchange via Cosy jobToken endpoint.
		seed := FingerprintSeed(cred.UID, cred.Token)
		jt, err := s.exchangeJobToken(callbackID, cred.Site, cred.Token, DeriveMachineID(seed), DeriveMachineToken(seed), DeriveMachineType(seed), now)
		if err != nil {
			return nil, err
		}
		oauthTok := asString(jt["securityOauthToken"])
		if oauthTok == "" {
			return nil, fault("invalid_auth", "cpa-qoder: jobToken response missing securityOauthToken", http.StatusUnauthorized)
		}
		uid := firstNonEmpty(asString(jt["id"]), cred.UID)
		id = CosyIdentity{
			Name:               firstNonEmpty(asString(jt["name"]), cred.Label),
			Aid:                uid,
			UID:                uid,
			UserType:           firstNonEmpty(asString(jt["userType"]), "personal_standard"),
			SecurityOauthToken: oauthTok,
			RefreshToken:       firstNonEmpty(asString(jt["refreshToken"]), cred.RefreshToken),
		}
	}

	seed := FingerprintSeed(id.UID, cred.Token)
	cfg := s.getConfig()
	mid := firstNonEmpty(cred.MachineID, DeriveMachineID(seed))
	ident := cfg.resolveCampaignIdentity(cred)
	mtok := DeriveMachineToken(seed)
	mtype := DeriveMachineType(seed)
	mcode := ""
	if ident.Native() {
		mtok = ident.Token
		mtype = ident.Type
		mcode = ident.Code
	}
	sess, err := NewCosySession(id, mid, mtok, mtype, now)
	if err == nil && sess != nil {
		sess.MachineCode = mcode
	}
	return sess, err
}

func (s *Service) invalidateCosySession(cred ResolvedCredential) {
	key := cred.cacheKey()
	s.mu.Lock()
	delete(s.cosySessions, key)
	s.mu.Unlock()
}

func (s *Service) exchangeJobToken(callbackID string, site SiteProfile, token, machineID, machineToken, machineType string, now time.Time) (map[string]any, error) {
	date := currentHTTPDate(now)
	sig := SignLegacy(date)

	var personalToken, refreshToken string
	if strings.HasPrefix(token, "drt-") || strings.HasPrefix(token, "jrt-") {
		refreshToken = token
	} else {
		personalToken = token
	}
	innerBytes, _ := json.Marshal(map[string]any{
		"personalToken":      personalToken,
		"securityOauthToken": "",
		"refreshToken":       refreshToken,
		"needRefresh":        refreshToken != "",
		"authInfo":           map[string]any{},
	})
	outerBytes, _ := json.Marshal(map[string]any{
		"payload":       string(innerBytes),
		"encodeVersion": "1",
	})
	encoded, err := EncodeCosyBody(outerBytes)
	if err != nil {
		return nil, err
	}
	h := make(http.Header)
	h.Set("Cosy-Machinetoken", machineToken)
	h.Set("Cosy-Machinetype", machineType)
	h.Set("Cosy-Machineid", machineID)
	h.Set("Login-Version", "v2")
	h.Set("Appcode", CosyAppCode)
	h.Set("Accept", "application/json")
	h.Set("Accept-Encoding", "identity")
	h.Set("Cosy-Version", CosyVersion)
	h.Set("Cosy-Clienttype", "10")
	h.Set("Date", date)
	h.Set("Signature", sig)
	h.Set("Content-Type", "application/json")
	h.Set("User-Agent", CosyUserAgent)

	resp, err := s.doHTTP(callbackID, http.MethodPost, site.JobTokenURL, h, []byte(encoded))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fault("invalid_auth", fmt.Sprintf("cpa-qoder: jobToken returned HTTP %d: %s", resp.StatusCode, truncateMsg(string(resp.Body), 200)), resp.StatusCode)
	}
	var out map[string]any
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fault("upstream_error", "cpa-qoder: invalid jobToken JSON", http.StatusBadGateway)
	}
	return out, nil
}
