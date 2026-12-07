package main

import (
	"runtime"
	"strings"
	"testing"
)

func TestVersionIsOneLineByDefault(t *testing.T) {
	out, err := runWith(t, "", "version")
	if err != nil || out != "nocturn dev\n" {
		t.Fatalf("out = %q, err = %v", out, err)
	}
}

func TestVersionLong(t *testing.T) {
	out, err := runWith(t, "", "version", "--long")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"nocturn dev", "commit:", "built:", "go:", runtime.Version(), runtime.GOOS + "/" + runtime.GOARCH} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q:\n%s", want, out)
		}
	}
}

func TestVersionHelpAndMistakes(t *testing.T) {
	out, err := runWith(t, "", "version", "--help")
	if err != nil || !strings.Contains(out, "--long") {
		t.Errorf("help: %q, %v", out, err)
	}
	if _, err := runWith(t, "", "version", "extra"); err == nil || !strings.Contains(err.Error(), "nocturn help") {
		t.Errorf("err = %v", err)
	}
	if _, err := runWith(t, "", "version", "--bogus"); err == nil {
		t.Error("an unknown flag should be an error")
	}
}
