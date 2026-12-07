package cpa

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	qoderCustomAlphabet = "_doRTgHZBKcGVjlvpC,@aFSx#DPuNJme&i*MzLOEn)sUrthbf%Y^w.(kIQyXqWA!"
	qoderStdAlphabet    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

	qoderOpenAPICosyVersion = "1.0.1"
	qoderClientType         = "5"
	qoderSashClientType     = "10"
	qoderDataPolicy         = "disagree"
	qoderLoginVersion       = "v2"
	qoderMachineTypeMagic   = "5"

	qoderCLIReleasesURL = "https://repo.qoder.com/repos/QoderAI/changelog-CLI/releases?per_page=5&page=1"
)

const qoderRSAPublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDA8iMH5c02LilrsERw9t6Pv5Nc
4k6Pz1EaDicBMpdpxKduSZu5OANqUq8er4GM95omAGIOPOh+Nx0spthYA2BqGz+l
6HRkPJ7S236FZz73In/KVuLnwI8JJ2CbuJap8kvheCCZpmAWpb/cPx/3Vr/J6I17
XcW+ML9FoCI6AOvOzwIDAQAB
-----END PUBLIC KEY-----`

var (
	encodeTable [256]byte
	decodeTable [256]byte

	rsaPubOnce sync.Once
	rsaPubKey  *rsa.PublicKey
	rsaPubErr  error

	cosyVerMu        sync.Mutex
	cachedCosyVer    string
	cosyVerCheckedAt time.Time
	cosyVerRefreshing bool
)

func init() {
	for i := 0; i < 256; i++ {
		encodeTable[i] = byte(i)
		decodeTable[i] = byte(i)
	}
	for i := 0; i < len(qoderStdAlphabet); i++ {
		encodeTable[qoderStdAlphabet[i]] = qoderCustomAlphabet[i]
		decodeTable[qoderCustomAlphabet[i]] = qoderStdAlphabet[i]
	}
	encodeTable['='] = '$'
	decodeTable['$'] = '='
}

// QoderEncodeBody encodes plaintext using Qoder's custom Base64 alphabet and 3-block reorder.
func QoderEncodeBody(plaintext []byte) []byte {
	if len(plaintext) == 0 {
		return []byte{}
	}
	std := base64.StdEncoding.EncodeToString(plaintext)
	n := len(std)
	a := n / 3
	out := make([]byte, n)
	dst := 0
	for i := n - a; i < n; i++ {
		out[dst] = encodeTable[std[i]]
		dst++
	}
	for i := a; i < n - a; i++ {
		out[dst] = encodeTable[std[i]]
		dst++
	}
	for i := 0; i < a; i++ {
		out[dst] = encodeTable[std[i]]
		dst++
	}
	return out
}

// QoderDecodeBody reverses QoderEncodeBody.
func QoderDecodeBody(encoded []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(encoded)
	n := len(trimmed)
	if n == 0 {
		return []byte{}, nil
	}
	a := n / 3
	std := make([]byte, n)
	for i := 0; i < a; i++ {
		std[n-a+i] = decodeTable[trimmed[i]]
	}
	for i := a; i < n - a; i++ {
		std[i] = decodeTable[trimmed[i]]
	}
	for i := n - a; i < n; i++ {
		std[i-(n-a)] = decodeTable[trimmed[i]]
	}
	return base64.StdEncoding.DecodeString(string(std))
}

func getQoderRSAPublicKey() (*rsa.PublicKey, error) {
	rsaPubOnce.Do(func() {
		block, _ := pem.Decode([]byte(qoderRSAPublicKeyPEM))
		if block == nil {
			rsaPubErr = errors.New("failed to decode Qoder RSA PEM")
			return
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			rsaPubErr = err
			return
		}
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			rsaPubErr = errors.New("parsed key is not RSA public key")
			return
		}
		rsaPubKey = rk
	})
	return rsaPubKey, rsaPubErr
}

func rsaEncryptBase64(data []byte) (string, error) {
	pub, err := getQoderRSAPublicKey()
	if err != nil {
		return "", err
	}
	enc, err := rsa.EncryptPKCS1v15(rand.Reader, pub, data)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(enc), nil
}

func aesEncryptCBCBase64(plaintext []byte, key16 []byte) (string, error) {
	if len(key16) != 16 {
		return "", fmt.Errorf("invalid AES-128 key length: %d", len(key16))
	}
	block, err := aes.NewCipher(key16)
	if err != nil {
		return "", err
	}
	padLen := aes.BlockSize - (len(plaintext) % aes.BlockSize)
	padded := make([]byte, len(plaintext)+padLen)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	ciphertext := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, key16)
	mode.CryptBlocks(ciphertext, padded)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func computeSigPath(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	sigPath := u.Path
	if strings.HasPrefix(sigPath, "/algo") {
		sigPath = sigPath[len("/algo"):]
	}
	return sigPath, nil
}

func cosyMachineOS() string {
	if runtime.GOOS == "windows" {
		if runtime.GOARCH == "arm64" {
			return "aarch64_windows"
		}
		return "x86_64_windows"
	}
	if runtime.GOARCH == "arm64" {
		return "aarch64_linux"
	}
	return "x86_64_linux"
}

func sashMachineOS() string {
	arch := "x86_64"
	if runtime.GOARCH == "arm64" {
		arch = "aarch64"
	}
	sys := "linux"
	switch runtime.GOOS {
	case "windows":
		sys = "win32"
	case "darwin":
		sys = "darwin"
	}
	return arch + "_" + sys
}

type CosyCredentials struct {
	UserID    string
	AuthToken string
	Name      string
	Email     string
	MachineID string
}

type cosyUserInfo struct {
	UID                string `json:"uid"`
	SecurityOAuthToken string `json:"security_oauth_token"`
	Name               string `json:"name"`
	AID                string `json:"aid"`
	Email              string `json:"email"`
}

type cosyPayload struct {
	Version     string `json:"version"`
	RequestID   string `json:"requestId"`
	Info        string `json:"info"`
	CosyVersion string `json:"cosyVersion"`
	IDEVersion  string `json:"ideVersion"`
}

// BuildCosyHeaders constructs the RSA+AES+MD5 COSY authorization and metadata headers required by Qoder's gateway.
func BuildCosyHeaders(body []byte, requestURL string, creds CosyCredentials, baseCosyVer string) (map[string]string, error) {
	if strings.TrimSpace(creds.UserID) == "" {
		return nil, errors.New("cosy: user id is empty")
	}
	if strings.TrimSpace(creds.AuthToken) == "" {
		return nil, errors.New("cosy: auth token is empty")
	}
	aesKey := strings.ReplaceAll(newUUID(), "-", "")[:16]
	uInfo := cosyUserInfo{
		UID:                creds.UserID,
		SecurityOAuthToken: creds.AuthToken,
		Name:               creds.Name,
		AID:                "",
		Email:              creds.Email,
	}
	uBytes, err := json.Marshal(uInfo)
	if err != nil {
		return nil, err
	}
	infoB64, err := aesEncryptCBCBase64(uBytes, []byte(aesKey))
	if err != nil {
		return nil, err
	}
	cosyKey, err := rsaEncryptBase64([]byte(aesKey))
	if err != nil {
		return nil, err
	}

	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	cosyVer := CurrentCosyVersion(baseCosyVer)
	cp := cosyPayload{
		Version:     "v1",
		RequestID:   newUUID(),
		Info:        infoB64,
		CosyVersion: cosyVer,
		IDEVersion:  "",
	}
	cpBytes, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	payloadB64 := base64.StdEncoding.EncodeToString(cpBytes)
	sigPath, err := computeSigPath(requestURL)
	if err != nil {
		return nil, err
	}

	h := md5.New()
	_, _ = io.WriteString(h, payloadB64)
	_, _ = io.WriteString(h, "\n")
	_, _ = io.WriteString(h, cosyKey)
	_, _ = io.WriteString(h, "\n")
	_, _ = io.WriteString(h, timestamp)
	_, _ = io.WriteString(h, "\n")
	if len(body) > 0 {
		_, _ = h.Write(body)
	}
	_, _ = io.WriteString(h, "\n")
	_, _ = io.WriteString(h, sigPath)
	sig := hex.EncodeToString(h.Sum(nil))

	bodySum := md5.Sum(body)
	bodyHash := hex.EncodeToString(bodySum[:])
	machineID := strings.TrimSpace(creds.MachineID)
	if machineID == "" {
		machineID = newUUID()
	}

	return map[string]string{
		"Authorization":          fmt.Sprintf("Bearer COSY.%s.%s", payloadB64, sig),
		"Cosy-Key":               cosyKey,
		"Cosy-User":              creds.UserID,
		"Cosy-Date":              timestamp,
		"Cosy-Version":           cosyVer,
		"Cosy-Machineid":         machineID,
		"Cosy-Machinetoken":      machineID,
		"Cosy-Machinetype":       qoderMachineTypeMagic,
		"Cosy-Machineos":         cosyMachineOS(),
		"Cosy-Clienttype":        qoderClientType,
		"Cosy-Clientip":          "127.0.0.1",
		"Cosy-Bodyhash":          bodyHash,
		"Cosy-Bodylength":        strconv.Itoa(len(body)),
		"Cosy-Sigpath":           sigPath,
		"Cosy-Data-Policy":       qoderDataPolicy,
		"Cosy-Organization-Id":   "",
		"Cosy-Organization-Tags": "",
		"Login-Version":          qoderLoginVersion,
		"X-Request-Id":           newUUID(),
	}, nil
}

// CurrentCosyVersion returns the freshest CLI semver (not older than fallback) and triggers a background 24h check.
func CurrentCosyVersion(fallback string) string {
	base := strings.TrimSpace(fallback)
	if !isPlainSemver(base) {
		base = DefaultCosyVersion
	}
	cosyVerMu.Lock()
	cur := cachedCosyVer
	needRefresh := !cosyVerRefreshing && (cosyVerCheckedAt.IsZero() || time.Since(cosyVerCheckedAt) > 24*time.Hour)
	if needRefresh {
		cosyVerRefreshing = true
		go refreshCosyVersionAsync()
	}
	cosyVerMu.Unlock()

	if isPlainSemver(cur) && compareSemver(cur, base) >= 0 {
		return cur
	}
	return base
}

func refreshCosyVersionAsync() {
	defer func() {
		cosyVerMu.Lock()
		cosyVerRefreshing = false
		cosyVerCheckedAt = time.Now()
		cosyVerMu.Unlock()
	}()
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, qoderCLIReleasesURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	var releases []struct {
		TagName    string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if json.Unmarshal(body, &releases) != nil {
		return
	}
	for _, r := range releases {
		tag := strings.TrimPrefix(strings.TrimSpace(r.TagName), "v")
		if !r.Draft && !r.Prerelease && isPlainSemver(tag) {
			cosyVerMu.Lock()
			if !isPlainSemver(cachedCosyVer) || compareSemver(tag, cachedCosyVer) > 0 {
				cachedCosyVer = tag
			}
			cosyVerMu.Unlock()
			return
		}
	}
}

func isPlainSemver(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func compareSemver(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	for i := 0; i < 3 && i < len(pa) && i < len(pb); i++ {
		na, _ := strconv.Atoi(pa[i])
		nb, _ := strconv.Atoi(pb[i])
		if na != nb {
			return na - nb
		}
	}
	return 0
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func newPKCE() (verifier, challenge string) {
	var b [32]byte
	_, _ = rand.Read(b[:])
	verifier = base64.RawURLEncoding.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return
}

func shortHash(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:6])
}

func stableHash(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			_, _ = h.Write([]byte(":"))
		}
		_, _ = h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
