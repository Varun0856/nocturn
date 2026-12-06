// Package llm talks to language models. nocturn is local-first, so the only
// provider today is Ollama running on the same machine.
package llm

import "context"

// Message is one turn of a conversation.
type Message struct {
	Role    string `json:"role"` // "system", "user" or "assistant"
	Content string `json:"content"`
}

// Request is a chat request.
type Request struct {
	Messages []Message
	JSON     bool // ask the model to reply with a JSON object
}

// Provider sends a chat request and returns the model's reply text.
type Provider interface {
	Chat(ctx context.Context, req Request) (string, error)
}
