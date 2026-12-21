// Package remediate describes fixes as typed actions instead of free text. An
// action names what to do and to which thing; the command is built here, by
// code, and checked against a policy before anyone is asked to approve it.
package remediate

import (
	"errors"
	"fmt"
	"path"
	"regexp"

	"github.com/Varun0856/nocturn/internal/collector"
	"github.com/Varun0856/nocturn/internal/safety"
)

// Kind is the type of fix.
type Kind string

const (
	RestartContainer Kind = "restart_container"
	StartContainer   Kind = "start_container"
	StopContainer    Kind = "stop_container"
	RestartService   Kind = "restart_service"
	StartService     Kind = "start_service"
	StopService      Kind = "stop_service"
)

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:-]*$`)

// Action is one fix: a kind and what it applies to.
type Action struct {
	Kind   Kind
	Target string
}

func (a Action) parts() (tool, verb string, container, ok bool) {
	switch a.Kind {
	case RestartContainer:
		return "docker", "restart", true, true
	case StartContainer:
		return "docker", "start", true, true
	case StopContainer:
		return "docker", "stop", true, true
	case RestartService:
		return "systemctl", "restart", false, true
	case StartService:
		return "systemctl", "start", false, true
	case StopService:
		return "systemctl", "stop", false, true
	}
	return "", "", false, false
}

// Command builds the command line for the action.
func (a Action) Command() (string, error) {
	tool, verb, _, ok := a.parts()
	if !ok {
		return "", fmt.Errorf("remediate: unknown action %q", a.Kind)
	}
	if !validName.MatchString(a.Target) {
		return "", fmt.Errorf("remediate: %q is not a name nocturn will put in a command", a.Target)
	}
	return tool + " " + verb + " " + a.Target, nil
}

func (a Action) impact() string {
	switch a.Kind {
	case RestartContainer, RestartService:
		return a.Target + " stops and starts again; connections to it are dropped for a moment"
	case StartContainer, StartService:
		return a.Target + " starts"
	default:
		return a.Target + " stops and stays stopped until it is started again; anything that depends on it loses it"
	}
}

func (a Action) rollback() string {
	switch a.Kind {
	case RestartContainer, RestartService:
		return "nothing to undo; if it does not come back, read its logs"
	case StartContainer:
		return "stop it again with: docker stop " + a.Target
	case StartService:
		return "stop it again with: systemctl stop " + a.Target
	case StopContainer:
		return "start it again with: docker start " + a.Target
	default:
		return "start it again with: systemctl start " + a.Target
	}
}

// Plan is a fix with the reasoning behind it.
type Plan struct {
	Problem  string
	Evidence []string // ids of the evidence that supports it
	Action   Action
	Command  string
	Level    safety.Level // what nocturn's own classifier says, never a claim made by anyone else
	Impact   string
	Rollback string
}

// NewPlan builds a plan. The risk level comes from the safety classifier.
func NewPlan(problem string, evidence []string, a Action) (Plan, error) {
	cmd, err := a.Command()
	if err != nil {
		return Plan{}, err
	}
	return Plan{
		Problem: problem, Evidence: evidence, Action: a, Command: cmd,
		Level: safety.Classify(cmd).Level, Impact: a.impact(), Rollback: a.rollback(),
	}, nil
}

// Targets that must never be stopped or restarted by an automatic suggestion:
// doing so could cut off the person's access or take the machine's other
// services down with it. Starting them is allowed.
var protected = []string{
	"ssh.service", "sshd.service", "ssh@*.service",
	"systemd-*", "dbus*.service", "NetworkManager*.service", "network*.service",
	"docker.service", "containerd.service", "getty@*.service",
}

// Validate is the policy check. It rebuilds the command from the action, so a
// plan whose text was altered is caught, and checks that the target exists on
// this machine and is not protected.
func Validate(p Plan, snap collector.Snapshot) error {
	cmd, err := p.Action.Command()
	if err != nil {
		return err
	}
	if cmd != p.Command {
		return fmt.Errorf("remediate: the plan's command %q does not match its action (%q)", p.Command, cmd)
	}
	if safety.HasShellSyntax(cmd) {
		return errors.New("remediate: the command contains shell syntax")
	}
	if safety.Classify(cmd).Level == safety.Unknown {
		return fmt.Errorf("remediate: %q is not a command nocturn recognises", cmd)
	}

	_, verb, isContainer, _ := p.Action.parts()
	target := p.Action.Target
	if isContainer {
		for _, c := range snap.Containers {
			if c.Name == target || c.ID == target {
				return nil
			}
		}
		return fmt.Errorf("remediate: there is no container named %q on this machine", target)
	}

	found := false
	for _, u := range snap.Units {
		if u.Name == target {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("remediate: there is no service named %q on this machine", target)
	}
	if verb != "start" {
		for _, pattern := range protected {
			if ok, _ := path.Match(pattern, target); ok {
				return fmt.Errorf("remediate: %s is protected: stopping or restarting it could cut off access or take other services down", target)
			}
		}
	}
	return nil
}
