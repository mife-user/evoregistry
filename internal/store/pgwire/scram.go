package pgwire

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	maxSCRAMIterations  = 200000
	minSCRAMSaltBytes   = 8
	minSCRAMServerNonce = 8
	maxSCRAMNonceLen    = 512
	maxSCRAMSaltB64Len  = 512
)

type scramState int

const (
	scramStateInit scramState = iota
	scramStateExpectServerFirst
	scramStateExpectServerFinal
	scramStateDone
	scramStateFailed
)

// scramClient 实现 RFC 5802 / RFC 7677 SCRAM-SHA-256 客户端状态机。
type scramClient struct {
	state           scramState
	password        string
	clientNonce     string
	clientFirstBare string
	saltedPassword  []byte
	authMessage     string
}

func newSCRAMClient(password string) (*scramClient, error) {
	var raw [18]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, fmt.Errorf("generate scram nonce: %w", err)
	}
	nonce := base64.RawStdEncoding.EncodeToString(raw[:])
	return &scramClient{
		state:           scramStateInit,
		password:        password,
		clientNonce:     nonce,
		clientFirstBare: "n=,r=" + nonce,
	}, nil
}

func (s *scramClient) clientFirstMessage() string {
	if s.state == scramStateInit {
		s.state = scramStateExpectServerFirst
	}
	return "n,," + s.clientFirstBare
}

func isValidSCRAMNonce(nonce string) bool {
	if nonce == "" {
		return false
	}
	for i := 0; i < len(nonce); i++ {
		ch := nonce[i]
		if ch < 0x21 || ch > 0x7e || ch == ',' {
			return false
		}
	}
	return true
}

func (s *scramClient) processServerFirst(serverFirst string) (string, error) {
	if s.state != scramStateExpectServerFirst {
		return "", fmt.Errorf("scram: unexpected server-first message in state %d", s.state)
	}
	if serverFirst == "" {
		return "", errors.New("scram: empty server-first message")
	}

	var serverNonce, saltB64, iterStr string
	var seenR, seenS, seenI bool

	for _, part := range strings.Split(serverFirst, ",") {
		if len(part) < 2 || part[1] != '=' {
			return "", errors.New("scram: malformed attribute in server-first message")
		}
		key := part[0]
		val := part[2:]
		switch key {
		case 'm':
			return "", errors.New("scram: unsupported mandatory extension (m=) in server-first message")
		case 'r':
			if seenR {
				return "", errors.New("scram: duplicate nonce (r=) attribute")
			}
			seenR = true
			serverNonce = val
		case 's':
			if seenS {
				return "", errors.New("scram: duplicate salt (s=) attribute")
			}
			seenS = true
			saltB64 = val
		case 'i':
			if seenI {
				return "", errors.New("scram: duplicate iteration count (i=) attribute")
			}
			seenI = true
			iterStr = val
		default:
			if key < 'a' || key > 'z' {
				return "", fmt.Errorf("scram: invalid attribute key %q", key)
			}
		}
	}

	if !seenR || len(serverNonce) > maxSCRAMNonceLen || !isValidSCRAMNonce(serverNonce) || !strings.HasPrefix(serverNonce, s.clientNonce) || len(serverNonce)-len(s.clientNonce) < minSCRAMServerNonce {
		return "", errors.New("scram: invalid server nonce")
	}
	if !seenI {
		return "", errors.New("scram: missing iteration count")
	}
	iter, err := strconv.Atoi(iterStr)
	if err != nil || strconv.Itoa(iter) != iterStr || iter < 1 || iter > maxSCRAMIterations {
		return "", fmt.Errorf("scram: iteration count %q out of range (1..%d)", iterStr, maxSCRAMIterations)
	}
	if !seenS || saltB64 == "" || len(saltB64) > maxSCRAMSaltB64Len || strings.ContainsAny(saltB64, "\r\n") {
		return "", errors.New("scram: empty or invalid server salt")
	}
	salt, err := base64.StdEncoding.Strict().DecodeString(saltB64)
	if err != nil || len(salt) < minSCRAMSaltBytes {
		return "", errors.New("scram: invalid or too-short server salt")
	}

	s.saltedPassword = pbkdf2SHA256([]byte(s.password), salt, iter, sha256.Size)
	s.password = ""
	clientKey := hmacSHA256(s.saltedPassword, []byte("Client Key"))
	defer clear(clientKey)
	storedKey := sha256.Sum256(clientKey)

	channelBinding := base64.StdEncoding.EncodeToString([]byte("n,,"))
	clientFinalNoProof := "c=" + channelBinding + ",r=" + serverNonce
	s.authMessage = s.clientFirstBare + "," + serverFirst + "," + clientFinalNoProof

	clientSig := hmacSHA256(storedKey[:], []byte(s.authMessage))
	proof := make([]byte, len(clientKey))
	for i := range clientKey {
		proof[i] = clientKey[i] ^ clientSig[i]
	}

	s.state = scramStateExpectServerFinal
	return clientFinalNoProof + ",p=" + base64.StdEncoding.EncodeToString(proof), nil
}

func (s *scramClient) verifyServerFinal(serverFinal string) error {
	if s.state != scramStateExpectServerFinal {
		return fmt.Errorf("scram: unexpected server-final message in state %d", s.state)
	}
	// 无论成功或失败均立即进入终态并擦除敏感派生密钥
	succeeded := false
	defer func() {
		clear(s.saltedPassword)
		s.saltedPassword = nil
		s.password = ""
		if succeeded {
			s.state = scramStateDone
		} else {
			s.state = scramStateFailed
		}
	}()

	if len(s.saltedPassword) != sha256.Size || s.authMessage == "" {
		return errors.New("scram: missing handshake state for server-final verification")
	}
	if serverFinal == "" {
		return errors.New("scram: empty server-final message")
	}

	var serverSigB64 string
	var seenV bool
	for _, part := range strings.Split(serverFinal, ",") {
		if len(part) < 2 || part[1] != '=' {
			return errors.New("scram: malformed attribute in server-final message")
		}
		switch part[0] {
		case 'm':
			return errors.New("scram: unsupported mandatory extension (m=) in server-final message")
		case 'e':
			return fmt.Errorf("scram: server rejected authentication: %s", sanitizeSCRAMErr(part[2:]))
		case 'v':
			if seenV {
				return errors.New("scram: duplicate server signature (v=) attribute")
			}
			seenV = true
			serverSigB64 = part[2:]
		default:
			if part[0] < 'a' || part[0] > 'z' {
				return fmt.Errorf("scram: invalid attribute key %q", part[0])
			}
		}
	}
	if !seenV || serverSigB64 == "" || strings.ContainsAny(serverSigB64, "\r\n") {
		return errors.New("scram: missing or invalid server signature")
	}
	gotSig, err := base64.StdEncoding.Strict().DecodeString(serverSigB64)
	if err != nil {
		return errors.New("scram: invalid server signature encoding")
	}
	serverKey := hmacSHA256(s.saltedPassword, []byte("Server Key"))
	defer clear(serverKey)
	expectedSig := hmacSHA256(serverKey, []byte(s.authMessage))
	if !hmac.Equal(gotSig, expectedSig) {
		return errors.New("scram: server signature mismatch")
	}
	succeeded = true
	return nil
}

func sanitizeSCRAMErr(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	mac := hmac.New(sha256.New, password)
	numBlocks := (keyLen + sha256.Size - 1) / sha256.Size
	dk := make([]byte, 0, numBlocks*sha256.Size)
	var blockBuf [4]byte
	u := make([]byte, sha256.Size)
	t := make([]byte, sha256.Size)
	for block := 1; block <= numBlocks; block++ {
		blockBuf[0] = byte(block >> 24)
		blockBuf[1] = byte(block >> 16)
		blockBuf[2] = byte(block >> 8)
		blockBuf[3] = byte(block)

		mac.Reset()
		mac.Write(salt)
		mac.Write(blockBuf[:])
		u = mac.Sum(u[:0])
		copy(t, u)

		for i := 2; i <= iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}
