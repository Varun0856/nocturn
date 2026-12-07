package config

import (
	"fmt"
	"strconv"
)

// Environment variables for the language model. They override the [llm]
// section of the config file.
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

// LoadLLM reads the settings from the environment alone. Commands use
// File.ResolveLLM, which also reads the config file.
func LoadLLM() (LLM, error) { return DefaultFile().ResolveLLM() }

func parseBool(v string) (bool, error) {
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("not a boolean: %q", v)
	}
	return b, nil
}
