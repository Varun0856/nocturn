package main

import (
	"strings"
	"testing"
)

func TestDemoHelp(t *testing.T) {
	out, err := runWith(t, "", "demo", "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Usage: nocturn demo", "nginx", "apache2", "nothing real"} {
		if !strings.Contains(strings.ToLower(out), strings.ToLower(want)) {
			t.Errorf("help is missing %q:\n%s", want, out)
		}
	}
}

func TestDemoTakesNoArguments(t *testing.T) {
	if _, err := runWith(t, "", "demo", "extra"); err == nil || !strings.Contains(err.Error(), "nocturn help") {
		t.Fatalf("err = %v", err)
	}
}

func TestDemoIsListedInHelp(t *testing.T) {
	out, err := runWith(t, "", "help")
	if err != nil || !strings.Contains(out, "demo") {
		t.Fatalf("out = %q, err = %v", out, err)
	}
}
