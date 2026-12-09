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

const maxSCRAMIterations = 1000000

// scramClient 实现 RFC 5802 / RFC 7677 SCRAM-SHA-256 客户端状态机。
type scramClient struct {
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
		password:        password,
		clientNonce:     nonce,
		clientFirstBare: "n=,r=" + nonce,
	}, nil
}

func (s *scramClient) clientFirstMessage() string {
	return "n,," + s.clientFirstBare
}

func (s *scramClient) processServerFirst(serverFirst string) (string, error) {
	var serverNonce string
	var saltB64 string
	var iter int

	for _, part := range strings.Split(serverFirst, ",") {
		if len(part) < 2 || part[1] != '=' {
			continue
		}
		switch part[0] {
		case 'r':
			serverNonce = part[2:]
		case 's':
			saltB64 = part[2:]
		case 'i':
			n, err := strconv.Atoi(part[2:])
			if err != nil {
				return "", errors.New("scram: invalid iteration count")
			}
			iter = n
		}
	}

	if serverNonce == "" || !strings.HasPrefix(serverNonce, s.clientNonce) || len(serverNonce) <= len(s.clientNonce) {
		return "", errors.New("scram: invalid server nonce")
	}
	if iter < 1 || iter > maxSCRAMIterations {
		return "", fmt.Errorf("scram: iteration count %d out of range", iter)
	}
	if saltB64 == "" {
		return "", errors.New("scram: empty server salt")
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return "", errors.New("scram: invalid server salt")
	}

	s.saltedPassword = pbkdf2SHA256([]byte(s.password), salt, iter, sha256.Size)
	clientKey := hmacSHA256(s.saltedPassword, []byte("Client Key"))
	storedKey := sha256.Sum256(clientKey)

	channelBinding := base64.StdEncoding.EncodeToString([]byte("n,,"))
	clientFinalNoProof := "c=" + channelBinding + ",r=" + serverNonce
	s.authMessage = s.clientFirstBare + "," + serverFirst + "," + clientFinalNoProof

	clientSig := hmacSHA256(storedKey[:], []byte(s.authMessage))
	proof := make([]byte, len(clientKey))
	for i := range clientKey {
		proof[i] = clientKey[i] ^ clientSig[i]
	}

	return clientFinalNoProof + ",p=" + base64.StdEncoding.EncodeToString(proof), nil
}

func (s *scramClient) verifyServerFinal(serverFinal string) error {
	var serverSigB64 string
	for _, part := range strings.Split(serverFinal, ",") {
		if strings.HasPrefix(part, "e=") {
			return fmt.Errorf("scram: server rejected authentication: %s", part[2:])
		}
		if strings.HasPrefix(part, "v=") {
			serverSigB64 = part[2:]
		}
	}
	if serverSigB64 == "" {
		return errors.New("scram: missing server signature")
	}
	gotSig, err := base64.StdEncoding.DecodeString(serverSigB64)
	if err != nil {
		return errors.New("scram: invalid server signature encoding")
	}
	serverKey := hmacSHA256(s.saltedPassword, []byte("Server Key"))
	expectedSig := hmacSHA256(serverKey, []byte(s.authMessage))
	if !hmac.Equal(gotSig, expectedSig) {
		return errors.New("scram: server signature mismatch")
	}
	return nil
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := func(data []byte) []byte {
		return hmacSHA256(password, data)
	}
	numBlocks := (keyLen + sha256.Size - 1) / sha256.Size
	var dk []byte
	for block := 1; block <= numBlocks; block++ {
		buf := make([]byte, len(salt)+4)
		copy(buf, salt)
		buf[len(salt)] = byte(block >> 24)
		buf[len(salt)+1] = byte(block >> 16)
		buf[len(salt)+2] = byte(block >> 8)
		buf[len(salt)+3] = byte(block)

		u := prf(buf)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 2; i <= iter; i++ {
			u = prf(u)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}
