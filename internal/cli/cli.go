package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/progamesigner/lofn/internal/oauth"
	"github.com/progamesigner/lofn/internal/store"
	"github.com/progamesigner/lofn/internal/token"
)

func Run(args []string, version string) error {
	usage := errors.New("usage: lofn serve | invite [--recover USER_ID] | enroll | token SERVICE | version")
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "--help":
		_, err := fmt.Println(usage)
		return err
	case "version":
		fmt.Println(version)
		return nil
	case "token", "enroll":
		path := os.Getenv("LOFN_MACHINE_FILE")
		if path == "" {
			dir, err := os.UserConfigDir()
			if err != nil {
				return err
			}
			path = filepath.Join(dir, "lofn", "machine.json")
		}
		if args[0] == "token" {
			if len(args) != 2 {
				return usage
			}
			return access(path, args[1])
		}
		if len(args) != 1 {
			return usage
		}
		return enroll(path)
	case "serve", "invite":
	default:
		return usage
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ctx := context.Background()
	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	if args[0] == "invite" {
		recovery := ""
		if len(args) == 3 && args[1] == "--recover" && args[2] != "" {
			recovery = args[2]
		} else if len(args) != 1 {
			return usage
		}
		tx, err := store.Begin(ctx, db)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		code, err := store.Invite(tx, "", "", recovery)
		if err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		fmt.Println(cfg.Issuer + "/invite?code=" + code)
		return nil
	}
	if len(args) != 1 {
		return usage
	}
	settings, keys, err := cfg.oauth()
	if err != nil {
		return err
	}
	s, err := oauth.New(db, settings, keys)
	if err != nil {
		return err
	}
	m := http.NewServeMux()
	s.Routes(m)
	srv := http.Server{Addr: ":7841", Handler: m, ReadHeaderTimeout: 10 * time.Second}
	shutdown, stop := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe() }()
	select {
	case err := <-done:
		return err
	case <-shutdown.Done():
		deadline, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return srv.Shutdown(deadline)
	}
}

type machine struct {
	Issuer string          `json:"issuer"`
	Key    jose.JSONWebKey `json:"key"`
	Tenant string          `json:"tenant"`
	ID     string          `json:"client_id"`
}

type statusError int

func (s statusError) Error() string { return fmt.Sprintf("%d %s", int(s), http.StatusText(int(s))) }

func post(endpoint, contentType string, body io.Reader, out any) error {
	client := http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Post(endpoint, contentType, body)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return statusError(res.StatusCode)
	}
	return json.NewDecoder(res.Body).Decode(out)
}
func enroll(path string) error {
	issuer := os.Getenv("LOFN_ISSUER")
	if !strings.HasPrefix(issuer, "https://") {
		return errors.New("set LOFN_ISSUER to Lofn's HTTPS origin")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return errors.New("already enrolled")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Fprint(os.Stderr, "Enrollment code: ")
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return err
		}
		return io.EOF
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	key := jose.JSONWebKey{Key: k, Algorithm: "ES256"}
	data, err := json.Marshal(map[string]any{"code": strings.TrimSpace(scanner.Text()), "key": key.Public()})
	if err != nil {
		return err
	}
	var m machine
	if err = post(issuer+"/v1/enroll", "application/json", bytes.NewReader(data), &m); err != nil {
		if err == statusError(400) {
			return fmt.Errorf("%w: the enrollment code may have expired or been used; create a new one in Lofn", err)
		}
		return err
	}
	m.Issuer, m.Key = issuer, key
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	return errors.Join(json.NewEncoder(f).Encode(m), f.Close())
}
func access(path, resource string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var m machine
	if err = json.Unmarshal(data, &m); err != nil {
		return err
	}
	assertion, err := token.Sign(m.Key, token.Claims{Issuer: m.ID, Subject: m.ID, Tenant: m.Tenant, Audience: m.Issuer})
	if err != nil {
		return err
	}
	f := url.Values{"grant_type": {"client_credentials"}, "resource": {resource}, "client_id": {m.ID}, "client_assertion_type": {token.AssertionType}, "client_assertion": {assertion}}
	var result struct {
		Access string `json:"access_token"`
	}
	if err = post(m.Issuer+"/oauth/token", "application/x-www-form-urlencoded", strings.NewReader(f.Encode()), &result); err != nil {
		if err == statusError(401) {
			return fmt.Errorf("%w: in Lofn, check that this machine is not revoked and that %s is selected for it", err, resource)
		}
		return err
	}
	fmt.Println(result.Access)
	return nil
}
