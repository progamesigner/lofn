package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"regexp"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/progamesigner/lofn/internal/oauth"
	"go.yaml.in/yaml/v3"
)

type config struct {
	Version     string
	DatabaseURL string `yaml:"database_url"`
	SigningKeys string `yaml:"signing_keys"`
	Issuer      string
	Apps        map[string]oauth.Client
	Services    map[string]struct {
		Scopes []string
		Key    string
	}
}

var variable = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func expand(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && n.Tag == "!!str" {
		var err error
		n.Value = variable.ReplaceAllStringFunc(n.Value, func(match string) string {
			value, ok := os.LookupEnv(match[2 : len(match)-1])
			if !ok {
				err = fmt.Errorf("unset variable %s", match)
			}
			return value
		})
		return err
	}
	for _, child := range n.Content {
		if err := expand(child); err != nil {
			return err
		}
	}
	return nil
}

func loadConfig() (config, error) {
	var cfg config
	path := os.Getenv("LOFN_CONFIG_FILE")
	if path == "" {
		path = "lofn.yaml"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	var head struct{ Version string }
	if err := doc.Decode(&head); err != nil {
		return cfg, fmt.Errorf("decode %s: %w", path, err)
	}
	if head.Version != "1" {
		return cfg, fmt.Errorf("%s: unsupported config version %s; expected 1", path, cmp.Or(head.Version, "(none)"))
	}
	if err := expand(&doc); err != nil {
		return cfg, err
	}
	data, err = yaml.Marshal(&doc)
	if err != nil {
		return cfg, fmt.Errorf("encode %s: %w", path, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("decode %s: %w", path, err)
	}
	return cfg, nil
}

func (c config) oauth() (oauth.Config, jose.JSONWebKeySet, error) {
	cfg := oauth.Config{Issuer: c.Issuer, Apps: c.Apps, Services: map[string]oauth.Service{}}
	var keys jose.JSONWebKeySet
	if err := json.Unmarshal([]byte(c.SigningKeys), &keys); err != nil {
		return cfg, keys, fmt.Errorf("signing_keys: %w", err)
	}
	for id, service := range c.Services {
		s := oauth.Service{Scopes: service.Scopes}
		if err := json.Unmarshal([]byte(service.Key), &s.Key); err != nil {
			return cfg, keys, fmt.Errorf("service %s public key: %w", id, err)
		}
		cfg.Services[id] = s
	}
	return cfg, keys, nil
}
