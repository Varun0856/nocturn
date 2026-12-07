package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func isolate(t *testing.T) {
	t.Helper()
	configOverride = ""
	t.Cleanup(func() { configOverride = "" })
	t.Setenv("NOCTURN_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("NOCTURN_LLM_MODEL", "")
	t.Setenv("NOCTURN_LLM_URL", "")
	t.Setenv("NOCTURN_LLM_ALLOW_REMOTE", "")
}

func TestNoSettingsFileMeansDefaults(t *testing.T) {
	isolate(t)
	st, err := loadSettings()
	if err != nil || st.found {
		t.Fatalf("loadSettings = %+v, %v", st, err)
	}
	cfg := st.detector()
	if cfg.MemWarn != 80 || cfg.DiskCrit != 95 || cfg.LoadWarn != 1.5 || cfg.CPUs != runtime.NumCPU() {
		t.Errorf("detector config = %+v", cfg)
	}
	if st.refresh() != 5*time.Second {
		t.Errorf("refresh = %v", st.refresh())
	}
	if st.llmConfigured() {
		t.Error("no model has been named")
	}
}

func TestSettingsFileFeedsTheDetector(t *testing.T) {
	isolate(t)
	path := filepath.Join(t.TempDir(), "config.toml")
	doc := `
[dashboard]
refresh = "10s"
[thresholds]
memory_warn = 70.0
cpus = 8
[ignore]
containers = ["buildkit*"]
units = ["*.mount"]
`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NOCTURN_CONFIG", path)

	st, err := loadSettings()
	if err != nil || !st.found {
		t.Fatalf("loadSettings = %+v, %v", st, err)
	}
	cfg := st.detector()
	if cfg.MemWarn != 70 || cfg.CPUs != 8 || cfg.DiskWarn != 85 {
		t.Errorf("thresholds = %+v", cfg)
	}
	if len(cfg.IgnoreContainers) != 1 || cfg.IgnoreContainers[0] != "buildkit*" || len(cfg.IgnoreUnits) != 1 {
		t.Errorf("ignore lists = %+v / %+v", cfg.IgnoreContainers, cfg.IgnoreUnits)
	}
	if st.refresh() != 10*time.Second {
		t.Errorf("refresh = %v", st.refresh())
	}
}

func TestAnExplicitMissingFileIsAnError(t *testing.T) {
	isolate(t)
	missing := filepath.Join(t.TempDir(), "nope.toml")

	t.Setenv("NOCTURN_CONFIG", missing)
	if _, err := loadSettings(); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("env: err = %v", err)
	}

	t.Setenv("NOCTURN_CONFIG", "")
	configOverride = missing
	if _, err := loadSettings(); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("flag: err = %v", err)
	}
}

func TestInvalidSettingsFileIsAnError(t *testing.T) {
	isolate(t)
	t.Setenv("NOCTURN_CONFIG", writeConfig(t, "[thresholds]\nmemory_warn = 99.0\nmemory_crit = 50.0\n"))
	if _, err := loadSettings(); err == nil || !strings.Contains(err.Error(), "memory_warn") {
		t.Fatalf("err = %v", err)
	}
}

func TestLLMConfiguredByFileOrEnvironment(t *testing.T) {
	isolate(t)
	t.Setenv("NOCTURN_CONFIG", writeConfig(t, "[llm]\nmodel = \"from-file\"\n"))
	st, err := loadSettings()
	if err != nil || !st.llmConfigured() {
		t.Fatalf("file model not noticed: %+v, %v", st, err)
	}
	if cfg, err := st.llm(); err != nil || cfg.Model != "from-file" {
		t.Errorf("llm = %+v, %v", cfg, err)
	}

	t.Setenv("NOCTURN_LLM_MODEL", "from-env")
	if cfg, err := st.llm(); err != nil || cfg.Model != "from-env" {
		t.Errorf("the environment should win: %+v, %v", cfg, err)
	}

	isolate(t)
	t.Setenv("NOCTURN_LLM_MODEL", "only-env")
	st, _ = loadSettings()
	if !st.llmConfigured() {
		t.Error("an environment model should count")
	}
}
