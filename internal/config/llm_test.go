package config

import (
	"strings"
	"testing"
)

func setLLMEnv(t *testing.T, url, model, allow string) {
	t.Helper()
	t.Setenv(EnvLLMURL, url)
	t.Setenv(EnvLLMModel, model)
	t.Setenv(EnvLLMAllowRemote, allow)
}

func TestLoadLLM(t *testing.T) {
	t.Run("model is required", func(t *testing.T) {
		setLLMEnv(t, "", "", "")
		_, err := LoadLLM()
		if err == nil || !strings.Contains(err.Error(), EnvLLMModel) {
			t.Fatalf("err = %v, want it to mention %s", err, EnvLLMModel)
		}
	})

	t.Run("defaults", func(t *testing.T) {
		setLLMEnv(t, "", "llama3.2", "")
		got, err := LoadLLM()
		if err != nil {
			t.Fatal(err)
		}
		want := LLM{URL: DefaultLLMURL, Model: "llama3.2"}
		if got != want {
			t.Errorf("got %+v, want %+v", got, want)
		}
	})

	t.Run("overrides", func(t *testing.T) {
		setLLMEnv(t, "http://10.0.0.5:11434", "qwen", "true")
		got, err := LoadLLM()
		if err != nil {
			t.Fatal(err)
		}
		want := LLM{URL: "http://10.0.0.5:11434", Model: "qwen", AllowRemote: true}
		if got != want {
			t.Errorf("got %+v, want %+v", got, want)
		}
	})

	t.Run("bad boolean", func(t *testing.T) {
		setLLMEnv(t, "", "llama3.2", "maybe")
		if _, err := LoadLLM(); err == nil {
			t.Fatal("expected an error for a non-boolean value")
		}
	})
}
