package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// DefaultOllamaURL is where Ollama listens out of the box.
const DefaultOllamaURL = "http://127.0.0.1:11434"

const maxResponseBytes = 4 << 20 // 4 MiB

// OllamaConfig says which server and model to use.
type OllamaConfig struct {
	BaseURL     string // empty means DefaultOllamaURL
	Model       string // required, as shown by `ollama list`
	AllowRemote bool   // permit a server that is not on this machine
}

// Ollama is a Provider backed by an Ollama server.
type Ollama struct {
	baseURL string
	model   string
	client  *http.Client
}

var _ Provider = (*Ollama)(nil)

// NewOllama checks the configuration. Prompts contain data from this
// machine, so a server on another host is refused unless AllowRemote is set.
func NewOllama(cfg OllamaConfig) (*Ollama, error) {
	if cfg.Model == "" {
		return nil, errors.New("llm: a model name is required")
	}
	raw := strings.TrimRight(cfg.BaseURL, "/")
	if raw == "" {
		raw = DefaultOllamaURL
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("llm: bad URL %q: %w", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("llm: URL %q must be http or https and name a host", raw)
	}
	if !cfg.AllowRemote && !isLoopback(u.Hostname()) {
		return nil, fmt.Errorf("llm: %s is not a local address; prompts contain data from this machine, so remote servers must be allowed explicitly", u.Host)
	}
	return &Ollama{
		baseURL: raw,
		model:   cfg.Model,
		client: &http.Client{
			// A redirect could send the prompt somewhere we did not check.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type ollamaRequest struct {
	Model    string         `json:"model"`
	Messages []Message      `json:"messages"`
	Stream   bool           `json:"stream"`
	Format   string         `json:"format,omitempty"`
	Options  map[string]any `json:"options,omitempty"`
}

type ollamaResponse struct {
	Message Message `json:"message"`
	Error   string  `json:"error"`
}

// Chat implements Provider. The caller's context sets the time limit.
func (o *Ollama) Chat(ctx context.Context, req Request) (string, error) {
	body := ollamaRequest{
		Model:    o.model,
		Messages: req.Messages,
		Stream:   false,
		Options:  map[string]any{"temperature": 0.2}, // steady answers, not creative ones
	}
	if req.JSON {
		body.Format = "json"
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("ollama: encode request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, o.baseURL+"/api/chat", bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("ollama: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := o.client.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("ollama: %w (is it running at %s?)", err, o.baseURL)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("ollama: %s: %s", resp.Status, strings.TrimSpace(string(snippet)))
	}

	var out ollamaResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&out); err != nil {
		return "", fmt.Errorf("ollama: decode response: %w", err)
	}
	if out.Error != "" {
		return "", fmt.Errorf("ollama: %s", out.Error)
	}
	if strings.TrimSpace(out.Message.Content) == "" {
		return "", errors.New("ollama: the model returned an empty reply")
	}
	return out.Message.Content, nil
}
