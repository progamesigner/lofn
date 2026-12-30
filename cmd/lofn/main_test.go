package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/progamesigner/lofn/internal/testpg"
	"github.com/progamesigner/lofn/internal/token"
)

func TestEnrollAndToken(t *testing.T) {
	const service = "https://hub.example.org/mcp"
	var public jose.JSONWebKey
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			var in struct {
				Code string
				Key  jose.JSONWebKey
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Code != "enrollment" || !token.Public(in.Key) {
				t.Error("expected public key and code")
				w.WriteHeader(400)
				return
			}
			public = in.Key
			io.WriteString(w, `{"tenant":"ten_example","client_id":"ins_example"}`)
		case "/oauth/token":
			j, err := token.Parse(r.PostFormValue("client_assertion"))
			var c token.Claims
			if err != nil || j.Claims(public.Key, &c) != nil || c.Audience != server.URL || c.Tenant != "ten_example" || c.Subject != "ins_example" || r.PostFormValue("resource") != service {
				t.Error("bad machine assertion")
				w.WriteHeader(400)
				return
			}
			io.WriteString(w, `{"access_token":"example"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	t.Setenv("LOFN_ISSUER", server.URL)
	in, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if _, err = io.WriteString(out, "enrollment\n"); err != nil {
		t.Fatal(err)
	}
	out.Close()
	stdin, transport := os.Stdin, http.DefaultTransport
	defer func() { os.Stdin, http.DefaultTransport = stdin, transport }()
	os.Stdin, http.DefaultTransport = in, server.Client().Transport
	path := filepath.Join(t.TempDir(), "lofn", "machine.json")
	t.Setenv("LOFN_MACHINE_FILE", path)
	if err = run([]string{"enroll"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatal("machine key file permissions")
	}
	if err = run([]string{"token", service}); err != nil {
		t.Fatal(err)
	}
}

func TestServeDrainsRequests(t *testing.T) {
	if os.Getenv("LOFN_TEST_SERVE") == "1" {
		if err := run([]string{"serve"}); err != nil {
			t.Fatal(err)
		}
		return
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: k, KeyID: "test"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range []os.Signal{syscall.SIGTERM, os.Interrupt} {
		t.Run(sig.String(), func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestServeDrainsRequests$")
			cmd.Env = append(os.Environ(), "LOFN_TEST_SERVE=1", "LOFN_DATABASE_URL="+testpg.URL(t), "LOFN_CONFIG="+`{"issuer":"https://auth.example.org"}`, "LOFN_SIGNING_KEYS="+string(keys))
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			deadline := time.Now().Add(15 * time.Second)
			const addr = "127.0.0.1:7841"
			var conn net.Conn
			for {
				conn, err = net.Dial("tcp", addr)
				if err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			defer conn.Close()
			conn.SetDeadline(deadline)
			// 100 Continue confirms the handler is reading the body when the signal arrives.
			_, err = io.WriteString(conn, "POST /oauth/register HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n")
			if err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, nil)
			if err != nil || resp.StatusCode != 100 {
				t.Fatalf("expected continue: %v", err)
			}
			if err = cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			for {
				probe, e := net.Dial("tcp", addr)
				if e != nil {
					break
				}
				probe.Close()
				if time.Now().After(deadline) {
					t.Fatal("listener still open")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if _, err = io.WriteString(conn, "{}"); err != nil {
				t.Fatal(err)
			}
			resp, err = http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatalf("request interrupted: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != 400 {
				t.Fatal(resp.Status)
			}
			if err = cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
