package config

import (
	"fmt"
	"os"
	"strconv"
)

// Environment variables for the language model.
const (
	EnvLLMURL         = "NOCTURN_LLM_URL"
	EnvLLMModel       = "NOCTURN_LLM_MODEL"
	EnvLLMAllowRemote = "NOCTURN_LLM_ALLOW_REMOTE"

	// DefaultLLMURL is where Ollama listens out of the box.
	DefaultLLMURL = "http://127.0.0.1:11434"
)

// LLM says which model server to use.
type LLM struct {
	URL         string
	Model       string
	AllowRemote bool // only true if the person asked for it
}

// LoadLLM reads the settings from the environment. The model has no default
// because which models are installed differs on every machine.
func LoadLLM() (LLM, error) {
	cfg := LLM{URL: DefaultLLMURL, Model: os.Getenv(EnvLLMModel)}
	if u := os.Getenv(EnvLLMURL); u != "" {
		cfg.URL = u
	}
	if cfg.Model == "" {
		return LLM{}, fmt.Errorf("config: set %s to the model to use (run `ollama list` to see what is installed)", EnvLLMModel)
	}
	if v := os.Getenv(EnvLLMAllowRemote); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return LLM{}, fmt.Errorf("config: %s must be true or false, got %q", EnvLLMAllowRemote, v)
		}
		cfg.AllowRemote = b
	}
	return cfg, nil
}
