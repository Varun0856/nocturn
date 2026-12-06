package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func chatServer(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func client(t *testing.T, url string) *Ollama {
	t.Helper()
	o, err := NewOllama(OllamaConfig{BaseURL: url, Model: "m1"})
	if err != nil {
		t.Fatalf("NewOllama: %v", err)
	}
	return o
}

func req(jsonMode bool) Request {
	return Request{
		Messages: []Message{{Role: "system", Content: "be brief"}, {Role: "user", Content: "hi"}},
		JSON:     jsonMode,
	}
}

func TestChatSendsExpectedRequest(t *testing.T) {
	var got map[string]any
	url := chatServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/chat" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		got = nil
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.Write([]byte(`{"message":{"role":"assistant","content":"hello"},"done":true}`))
	})
	o := client(t, url)

	reply, err := o.Chat(context.Background(), req(true))
	if err != nil || reply != "hello" {
		t.Fatalf("Chat = %q, %v", reply, err)
	}
	if got["model"] != "m1" || got["stream"] != false || got["format"] != "json" {
		t.Errorf("request body = %v", got)
	}
	if msgs, _ := got["messages"].([]any); len(msgs) != 2 {
		t.Errorf("messages = %v", got["messages"])
	}

	if _, err := o.Chat(context.Background(), req(false)); err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if _, has := got["format"]; has {
		t.Errorf("format should be absent when JSON mode is off: %v", got)
	}
}

func TestChatErrors(t *testing.T) {
	tests := map[string]struct {
		handler http.HandlerFunc
		want    string
	}{
		"http error": {func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"error":"model 'x' not found"}`, http.StatusNotFound)
		}, "not found"},
		"error field": {func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"error":"out of memory"}`))
		}, "out of memory"},
		"empty reply": {func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"message":{"role":"assistant","content":"  "}}`))
		}, "empty reply"},
		"not json": {func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`<html>`))
		}, "decode"},
		"redirect is not followed": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://example.com/", http.StatusFound)
		}, "302"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			o := client(t, chatServer(t, tt.handler))
			_, err := o.Chat(context.Background(), req(false))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestChatServerDown(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()

	_, err := client(t, url).Chat(context.Background(), req(false))
	if err == nil || !strings.Contains(err.Error(), "is it running") {
		t.Fatalf("err = %v", err)
	}
}

func TestChatHonoursContext(t *testing.T) {
	started := make(chan struct{})

	url := chatServer(t, func(w http.ResponseWriter, r *http.Request) {
		close(started)

		// Simulate a server that takes too long to respond.
		time.Sleep(500 * time.Millisecond)

		w.Write([]byte(`{"message":{"role":"assistant","content":"hello"}}`))
	})

	ctx, cancel := context.WithTimeout(
		context.Background(),
		50*time.Millisecond,
	)
	defer cancel()

	done := make(chan error, 1)

	go func() {
		_, err := client(t, url).Chat(ctx, req(false))
		done <- err
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("server did not receive request")
	}

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an error when context expires")
		}
	case <-time.After(time.Second):
		t.Fatal("Chat did not return after context cancellation")
	}
}

func TestNewOllamaValidation(t *testing.T) {
	tests := []struct {
		name    string
		cfg     OllamaConfig
		wantErr bool
	}{
		{"default url", OllamaConfig{Model: "m"}, false},
		{"ipv4 loopback", OllamaConfig{BaseURL: "http://127.0.0.1:11434", Model: "m"}, false},
		{"localhost", OllamaConfig{BaseURL: "http://localhost:11434/", Model: "m"}, false},
		{"ipv6 loopback", OllamaConfig{BaseURL: "http://[::1]:11434", Model: "m"}, false},
		{"remote host", OllamaConfig{BaseURL: "http://example.com:11434", Model: "m"}, true},
		{"lan address", OllamaConfig{BaseURL: "http://192.168.1.5:11434", Model: "m"}, true},
		{"remote allowed", OllamaConfig{BaseURL: "http://example.com:11434", Model: "m", AllowRemote: true}, false},
		{"missing model", OllamaConfig{}, true},
		{"bad scheme", OllamaConfig{BaseURL: "ftp://127.0.0.1", Model: "m"}, true},
		{"not a url", OllamaConfig{BaseURL: "not a url", Model: "m"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewOllama(tt.cfg)
			if (err != nil) != tt.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
