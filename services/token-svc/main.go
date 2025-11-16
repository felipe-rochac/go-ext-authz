package main

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"math/big"
	"net/http"
	"os"

	"crypto/rand"
	"crypto/rsa"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type signer struct {
	mu         sync.RWMutex
	active     *rsa.PrivateKey
	activeKID  string
	next       *rsa.PrivateKey
	nextKID    string
	rotEvery   time.Duration
	lastRotate time.Time
}

func newSigner(rotHours int) *signer {
	s := &signer{rotEvery: time.Duration(rotHours) * time.Hour}
	s.rotateNow() // create active
	return s
}

func (s *signer) rotateNow() {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := uuid.NewString()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil { // first time
		s.active, s.activeKID = key, kid
	} else {
		s.next, s.nextKID = key, kid
	}
	s.lastRotate = time.Now()
}

func (s *signer) maybePromote() {
	if s.rotEvery <= 0 {
		return
	}
	if time.Since(s.lastRotate) >= s.rotEvery {
		s.mu.Lock()
		s.active, s.activeKID = s.next, s.nextKID
		s.next, s.nextKID = nil, ""
		s.mu.Unlock()
		s.rotateNow() // prepare next
	}
}

func (s *signer) issue(sub, aud string, ttl time.Duration) (string, error) {
	s.mu.RLock()
	key, kid := s.active, s.activeKID
	s.mu.RUnlock()
	if key == nil {
		return "", os.ErrInvalid
	}
	now := time.Now()
	claims := jwt.RegisteredClaims{
		Subject:   sub,
		Audience:  jwt.ClaimStrings{aud},
		ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		IssuedAt:  jwt.NewNumericDate(now),
		ID:        uuid.NewString(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = kid
	return tok.SignedString(key)
}

// Minimal JWKS JSON
func toJWK(pub *rsa.PublicKey, kid string) map[string]any {
	e := big.NewInt(int64(pub.E)).Bytes()
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n":   base64url(pub.N.Bytes()),
		"e":   base64url(e),
	}
}

func base64url(b []byte) string {
	// minimal base64url (no padding)
	return base64.RawURLEncoding.EncodeToString(b)
}

func main() {
	port := env("PORT", "8000")
	rotHrs := envInt("ROTATE_HOURS", 0)
	sig := newSigner(rotHrs)

	http.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		sig.maybePromote()
		sig.mu.RLock()
		defer sig.mu.RUnlock()
		keys := []map[string]any{}
		if sig.active != nil {
			keys = append(keys, toJWK(&sig.active.PublicKey, sig.activeKID))
		}
		if sig.next != nil {
			keys = append(keys, toJWK(&sig.next.PublicKey, sig.nextKID))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})

	type reqBody struct {
		Sub, Aud string
		TTL      int
	}
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		var in reqBody
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Sub == "" {
			in.Sub = "demo-user"
		}
		if in.Aud == "" {
			in.Aud = "demo-aud"
		}
		if in.TTL == 0 {
			in.TTL = 3600
		}
		tok, err := sig.issue(in.Sub, in.Aud, time.Duration(in.TTL)*time.Second)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"token": tok})
	})

	log.Printf("token-svc on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if d, err := time.ParseDuration(v + "h"); err == nil {
			return int(d.Hours())
		}
	}
	return def
}
