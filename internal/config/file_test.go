package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseEmptyKeepsDefaults(t *testing.T) {
	f, err := Parse(nil)
	if err != nil || !f.Equal(DefaultFile()) {
		t.Fatalf("Parse(nil) = %+v, %v", f, err)
	}
}

func TestParseOverridesOnlyWhatIsSet(t *testing.T) {
	f, err := Parse([]byte(`
[thresholds]
memory_warn = 70.5
cpus = 8

[ignore]
containers = ["buildkit*", "tmp-?"]

[llm]
model = "llama3.2"
allow_remote = true
`))
	if err != nil {
		t.Fatal(err)
	}
	want := DefaultFile()
	want.Thresholds.MemoryWarn = 70.5
	want.Thresholds.CPUs = 8
	want.Ignore.Containers = []string{"buildkit*", "tmp-?"}
	want.LLM = LLMFile{Model: "llama3.2", AllowRemote: true}
	if !f.Equal(want) {
		t.Errorf("got  %+v\nwant %+v", f, want)
	}
}

// TOML makes a difference between 85 and 85.0. People will write both.
func TestIntegerThresholdsAreAccepted(t *testing.T) {
	f, err := Parse([]byte("[thresholds]\nmemory_warn = 75\ndisk_crit = 99\nload_warn = 2\n"))
	if err != nil {
		t.Fatalf("whole numbers must work as thresholds: %v", err)
	}
	if f.Thresholds.MemoryWarn != 75 || f.Thresholds.DiskCrit != 99 || f.Thresholds.LoadWarn != 2 {
		t.Errorf("thresholds = %+v", f.Thresholds)
	}
}

func TestParseRejectsUnknownSettings(t *testing.T) {
	_, err := Parse([]byte("[thresholdz]\nmemory_warn = 70\n"))
	if err == nil || !strings.Contains(err.Error(), "unknown setting") || !strings.Contains(err.Error(), "thresholdz") {
		t.Fatalf("err = %v, want it to name the unknown setting", err)
	}

	_, err = Parse([]byte("[thresholds]\nmemory_warning = 70\n"))
	if err == nil || !strings.Contains(err.Error(), "memory_warning") {
		t.Fatalf("err = %v, want it to name the misspelt key", err)
	}
}

func TestParseReportsSyntaxAndTypeErrors(t *testing.T) {
	for name, doc := range map[string]string{
		"syntax":     "[dashboard\nrefresh = \"5s\"",
		"wrong type": "[dashboard]\nrefresh = 5\n",
		"bad number": "[thresholds]\nmemory_warn = \"high\"\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want string // text the error must contain
	}{
		{"fast refresh", "[dashboard]\nrefresh = \"100ms\"", "dashboard.refresh"},
		{"bad refresh", "[dashboard]\nrefresh = \"soon\"", "dashboard.refresh"},
		{"warn above crit", "[thresholds]\nmemory_warn = 95.0\nmemory_crit = 90.0", "memory_warn"},
		{"warn equals crit", "[thresholds]\ndisk_warn = 90.0\ndisk_crit = 90.0", "disk_warn"},
		{"over 100 percent", "[thresholds]\ndisk_crit = 120.0", "at most 100"},
		{"negative", "[thresholds]\nload_warn = -1.0", "must not be negative"},
		{"negative cpus", "[thresholds]\ncpus = -2", "thresholds.cpus"},
		{"bad container pattern", "[ignore]\ncontainers = [\"[oops\"]", "ignore.containers"},
		{"bad unit pattern", "[ignore]\nunits = [\"[oops\"]", "ignore.units"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.doc))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestValidateListsEveryProblem(t *testing.T) {
	_, err := Parse([]byte("[dashboard]\nrefresh = \"soon\"\n[thresholds]\nmemory_warn = 95.0\nmemory_crit = 90.0\n"))
	if err == nil || !strings.Contains(err.Error(), "dashboard.refresh") || !strings.Contains(err.Error(), "memory_warn") {
		t.Fatalf("err = %v, want both problems", err)
	}
}

func TestZeroThresholdsAreAllowed(t *testing.T) {
	if _, err := Parse([]byte("[thresholds]\nmemory_warn = 0.0\nmemory_crit = 90.0\n")); err != nil {
		t.Fatalf("0 turns a level off and must be valid: %v", err)
	}
}

// The template is the documentation people see first, so it must never
// drift from what the program really does.
func TestTemplateMatchesTheDefaults(t *testing.T) {
	f, err := Parse([]byte(Template))
	if err != nil {
		t.Fatalf("the template does not parse: %v", err)
	}
	if !f.Equal(DefaultFile()) {
		t.Errorf("template settings differ from the defaults:\n got  %+v\n want %+v", f, DefaultFile())
	}
}

func TestMarshalRoundTrips(t *testing.T) {
	in := DefaultFile()
	in.Ignore.Units = []string{"*.mount"}
	in.LLM.Model = "llama3.2"
	data, err := Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Parse(data)
	if err != nil || !out.Equal(in) {
		t.Fatalf("round trip failed: %+v, %v\n%s", out, err, data)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()

	f, found, err := Load(filepath.Join(dir, "missing.toml"))
	if err != nil || found || !f.Equal(DefaultFile()) {
		t.Fatalf("missing file: %+v, %v, %v", f, found, err)
	}

	good := filepath.Join(dir, "good.toml")
	if err := os.WriteFile(good, []byte("[thresholds]\ncpus = 4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, found, err = Load(good)
	if err != nil || !found || f.Thresholds.CPUs != 4 {
		t.Fatalf("good file: %+v, %v, %v", f, found, err)
	}

	bad := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(bad, []byte("nope = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = Load(bad)
	if err == nil || !strings.Contains(err.Error(), bad) {
		t.Fatalf("err = %v, want it to name the file", err)
	}
}

func TestPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	t.Run("explicit", func(t *testing.T) {
		t.Setenv(EnvConfig, "/somewhere/else.toml")
		t.Setenv("XDG_CONFIG_HOME", "/xdg")
		p, explicit, err := Path()
		if err != nil || p != "/somewhere/else.toml" || !explicit {
			t.Fatalf("Path() = %q, %v, %v", p, explicit, err)
		}
	})
	t.Run("xdg", func(t *testing.T) {
		t.Setenv(EnvConfig, "")
		t.Setenv("XDG_CONFIG_HOME", "/xdg")
		p, explicit, err := Path()
		if err != nil || p != filepath.Join("/xdg", "nocturn", "config.toml") || explicit {
			t.Fatalf("Path() = %q, %v, %v", p, explicit, err)
		}
	})
	t.Run("relative xdg is rejected", func(t *testing.T) {
		t.Setenv(EnvConfig, "")
		t.Setenv("XDG_CONFIG_HOME", "relative")
		if _, _, err := Path(); err == nil {
			t.Fatal("expected an error")
		}
	})
	t.Run("home", func(t *testing.T) {
		t.Setenv(EnvConfig, "")
		t.Setenv("XDG_CONFIG_HOME", "")
		p, _, err := Path()
		want := filepath.Join(home, ".config", "nocturn", "config.toml")
		if err != nil || p != want {
			t.Fatalf("Path() = %q, %v; want %q", p, err, want)
		}
	})
}

func TestRefreshInterval(t *testing.T) {
	f := DefaultFile()
	if f.RefreshInterval() != 5*time.Second {
		t.Errorf("default = %v", f.RefreshInterval())
	}
	f.Dashboard.Refresh = "30s"
	if f.RefreshInterval() != 30*time.Second {
		t.Errorf("30s = %v", f.RefreshInterval())
	}
	f.Dashboard.Refresh = "garbage"
	if f.RefreshInterval() != 5*time.Second {
		t.Errorf("garbage should fall back to 5s, got %v", f.RefreshInterval())
	}
}

func TestResolveLLMCombinesFileAndEnvironment(t *testing.T) {
	file := DefaultFile()
	file.LLM = LLMFile{Model: "from-file", URL: "http://127.0.0.1:9999", AllowRemote: false}

	t.Run("file only", func(t *testing.T) {
		setLLMEnv(t, "", "", "")
		got, err := file.ResolveLLM()
		want := LLM{URL: "http://127.0.0.1:9999", Model: "from-file"}
		if err != nil || got != want {
			t.Fatalf("got %+v, %v; want %+v", got, err, want)
		}
	})
	t.Run("environment wins", func(t *testing.T) {
		setLLMEnv(t, "http://10.0.0.5:11434", "from-env", "true")
		got, err := file.ResolveLLM()
		want := LLM{URL: "http://10.0.0.5:11434", Model: "from-env", AllowRemote: true}
		if err != nil || got != want {
			t.Fatalf("got %+v, %v; want %+v", got, err, want)
		}
	})
	t.Run("default url", func(t *testing.T) {
		setLLMEnv(t, "", "", "")
		bare := DefaultFile()
		bare.LLM.Model = "m"
		got, err := bare.ResolveLLM()
		if err != nil || got.URL != DefaultLLMURL {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("no model anywhere", func(t *testing.T) {
		setLLMEnv(t, "", "", "")
		_, err := DefaultFile().ResolveLLM()
		if err == nil || !strings.Contains(err.Error(), EnvLLMModel) || !strings.Contains(err.Error(), "[llm]") {
			t.Fatalf("err = %v, want it to explain both ways to set a model", err)
		}
	})
	t.Run("bad boolean", func(t *testing.T) {
		setLLMEnv(t, "", "m", "maybe")
		if _, err := DefaultFile().ResolveLLM(); err == nil {
			t.Fatal("expected an error")
		}
	})
}
