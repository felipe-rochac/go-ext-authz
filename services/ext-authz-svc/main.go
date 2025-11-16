package main

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dgraph-io/ristretto"
	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	auth "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
)

type verifier struct {
	jwksURL string
	http    *http.Client
	cache   atomic.Value     // map[kid]*rsa.PublicKey
	denySet *ristretto.Cache // revoked jti cache
}

func newVerifier(jwks string) *verifier {
	c, _ := ristretto.NewCache(&ristretto.Config{NumCounters: 1e5, MaxCost: 1e5, BufferItems: 64})
	v := &verifier{jwksURL: jwks, http: &http.Client{Timeout: 500 * time.Millisecond}, denySet: c}
	v.cache.Store(map[string]*rsa.PublicKey{})
	return v
}

func (v *verifier) refresh() error {
	resp, err := v.http.Get(v.jwksURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	type jwk struct{ Kty, Alg, Kid, Use, N, E string }
	var set struct{ Keys []jwk }
	if err := json.Unmarshal(body, &set); err != nil {
		return err
	}
	m := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		pub, err := jwkToRSAPub(k.N, k.E)
		if err == nil {
			m[k.Kid] = pub
		}
	}
	v.cache.Store(m)
	return nil
}
func jwkToRSAPub(nB64, eB64 string) (*rsa.PublicKey, error) {

	N, err := base64.RawURLEncoding.DecodeString(nB64)
	if err != nil {
		return nil, err
	}
	E, err := base64.RawURLEncoding.DecodeString(eB64)
	if err != nil {
		return nil, err
	}
	var e int
	for _, b := range E {
		e = e<<8 + int(b)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(N), E: e}, nil
}

func (v *verifier) validate(tok, expectedAud string) (*jwt.RegisteredClaims, error) {
	m := v.cache.Load().(map[string]*rsa.PublicKey)
	parsed, err := jwt.ParseWithClaims(tok, &jwt.RegisteredClaims{}, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if pub := m[kid]; pub != nil {
			return pub, nil
		}
		// attempt one refresh on miss
		_ = v.refresh()
		m2 := v.cache.Load().(map[string]*rsa.PublicKey)
		if pub := m2[kid]; pub != nil {
			return pub, nil
		}
		return nil, errors.New("kid not found")
	}, jwt.WithLeeway(30*time.Second))
	if err != nil || !parsed.Valid {
		return nil, err
	}
	rc := parsed.Claims.(*jwt.RegisteredClaims)
	if expectedAud != "" && !slices.Contains(rc.Audience, expectedAud) {
		return nil, errors.New("aud")
	}
	if _, found := v.denySet.Get(rc.ID); found {
		return nil, errors.New("revoked")
	}
	return rc, nil
}

type server struct {
	ver *verifier
	aud string
	auth.UnimplementedAuthorizationServer
}

func hdr(k, v string) *core.HeaderValueOption {
	return &core.HeaderValueOption{Header: &core.HeaderValue{Key: k, Value: v}}
}

func (s *server) Check(ctx context.Context, req *auth.CheckRequest) (*auth.CheckResponse, error) {
	hdrs := req.GetAttributes().GetRequest().GetHttp().GetHeaders()
	authz := hdrs["authorization"]
	tok := strings.TrimPrefix(authz, "Bearer ")
	claims, err := s.ver.validate(tok, s.aud)
	if err != nil {
		st := &statuspb.Status{Code: int32(16), Message: "unauthorized"}
		den := &auth.DeniedHttpResponse{Status: &typev3.HttpStatus{Code: typev3.StatusCode_Unauthorized}}
		return &auth.CheckResponse{Status: st, HttpResponse: &auth.CheckResponse_DeniedResponse{DeniedResponse: den}}, nil
	}
	ok := &auth.OkHttpResponse{Headers: []*core.HeaderValueOption{
		hdr("x-actor", claims.Subject),
		hdr("x-aud", strings.Join(claims.Audience, ",")),
	}}
	return &auth.CheckResponse{Status: &statuspb.Status{}, HttpResponse: &auth.CheckResponse_OkResponse{OkResponse: ok}}, nil
}

func loadTLS(certFile, keyFile, caFile string) (credentials.TransportCredentials, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, RootCAs: pool}
	return credentials.NewTLS(cfg), nil
}

func main() {
	jwks := getenv("JWKS_URL", "http://token-svc:8000/.well-known/jwks.json")
	aud := getenv("EXPECTED_AUD", "demo-aud")
	port := getenv("PORT", "50051")
	cert := getenv("TLS_CERT", "/etc/tls/edge.pem")
	key := getenv("TLS_KEY", "/etc/tls/edge.key")
	ca := getenv("TLS_CA", "/etc/tls/ca.pem")

	v := newVerifier(jwks)
	_ = v.refresh()

	creds, err := loadTLS(cert, key, ca)
	if err != nil {
		log.Fatal(err)
	}
	lis, err := net.Listen("tcp", ":"+port)
	if err != nil {
		log.Fatal(err)
	}
	grpcSrv := grpc.NewServer(grpc.Creds(creds))
	auth.RegisterAuthorizationServer(grpcSrv, &server{ver: v, aud: aud})
	log.Printf("ext-authz listening on :%s (mTLS)", port)
	log.Fatal(grpcSrv.Serve(lis))
}

func getenv(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
