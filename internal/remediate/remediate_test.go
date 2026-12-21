package remediate

import (
	"strings"
	"testing"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/safety"
)

func snap() collector.Snapshot {
	return collector.Snapshot{
		Containers: []collector.Container{{ID: "abc123def456", Name: "api"}, {ID: "999", Name: "postgres"}},
		Units: []collector.Unit{
			{Name: "nginx.service"}, {Name: "ssh.service"}, {Name: "docker.service"}, {Name: "systemd-journald.service"},
		},
	}
}

func TestCommands(t *testing.T) {
	tests := map[Action]string{
		{RestartContainer, "api"}:         "docker restart api",
		{StartContainer, "api"}:           "docker start api",
		{StopContainer, "api"}:            "docker stop api",
		{RestartService, "nginx.service"}: "systemctl restart nginx.service",
		{StartService, "nginx.service"}:   "systemctl start nginx.service",
		{StopService, "nginx.service"}:    "systemctl stop nginx.service",
	}
	for a, want := range tests {
		if got, err := a.Command(); err != nil || got != want {
			t.Errorf("%v = %q, %v; want %q", a, got, err, want)
		}
	}
	for _, bad := range []Action{{RestartContainer, "a b"}, {RestartContainer, "-f"}, {RestartContainer, ""}, {RestartContainer, "x;y"}, {"explode", "api"}} {
		if _, err := bad.Command(); err == nil {
			t.Errorf("%v should be refused", bad)
		}
	}
}

func TestPlansAreClassifiedByOurOwnRules(t *testing.T) {
	p, err := NewPlan("api is down", []string{"E1"}, Action{StopContainer, "api"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Level != safety.Write || p.Command != "docker stop api" {
		t.Errorf("plan = %+v", p)
	}
	if !strings.Contains(p.Rollback, "docker start api") || !strings.Contains(p.Impact, "stays stopped") {
		t.Errorf("impact/rollback = %q / %q", p.Impact, p.Rollback)
	}
	if r, _ := NewPlan("x", nil, Action{RestartService, "nginx.service"}); !strings.Contains(r.Rollback, "nothing to undo") {
		t.Errorf("restart rollback = %q", r.Rollback)
	}
}

func TestValidate(t *testing.T) {
	ok := func(a Action) Plan {
		p, err := NewPlan("x", nil, a)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	for _, a := range []Action{
		{RestartContainer, "api"}, {StartContainer, "abc123def456"}, {RestartService, "nginx.service"},
		{StartService, "ssh.service"}, // starting a protected service is fine
	} {
		if err := Validate(ok(a), snap()); err != nil {
			t.Errorf("%v: %v", a, err)
		}
	}

	refused := map[Action]string{
		{RestartContainer, "ghost"}:               "no container",
		{RestartService, "ghost.service"}:         "no service",
		{StopService, "ssh.service"}:              "protected",
		{RestartService, "docker.service"}:        "protected",
		{StopService, "systemd-journald.service"}: "protected",
	}
	for a, want := range refused {
		if err := Validate(ok(a), snap()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: err = %v, want %q", a, err, want)
		}
	}
}

func TestATamperedPlanIsCaught(t *testing.T) {
	p, _ := NewPlan("x", nil, Action{RestartContainer, "api"})
	p.Command = "docker restart api; rm -rf /"
	if err := Validate(p, snap()); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("err = %v", err)
	}
}
