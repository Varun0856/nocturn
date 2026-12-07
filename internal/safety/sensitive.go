package safety

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Files that hold secrets. A command that reads one is never "just read":
// it needs a person's approval.
//
// This looks at the paths a command names. It cannot see through symlinks,
// or a recursive search such as `grep -r x /home` that reaches a secret on
// its own. Treat it as a guard against the obvious, not a sandbox.
var (
	// the directory itself, or anything under it
	sensitiveUnder = []string{"/root", "/run/secrets", "/var/run/secrets"}

	// plain prefixes, so backups such as /etc/shadow- are covered too
	sensitivePrefix = []string{
		"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ssh/ssh_host_",
		// raw devices and endless sources: raw disk contents, or output that never ends
		"/dev/mem", "/dev/kmem", "/dev/port", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/full",
		"/dev/sd", "/dev/hd", "/dev/vd", "/dev/xvd", "/dev/nvme", "/dev/mmcblk", "/dev/loop",
		"/dev/dm-", "/dev/mapper/", "/dev/disk/",
	}
	// a directory with this name anywhere in the path
	sensitiveDirs = map[string]bool{".ssh": true, ".aws": true, ".gnupg": true, ".kube": true, ".azure": true}

	// exact file names, wherever they are
	sensitiveNames = map[string]bool{
		"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
		".netrc": true, ".pgpass": true, ".git-credentials": true, ".npmrc": true, ".pypirc": true,
		".env": true, "kubeconfig": true,
	}

	sensitiveSuffixes = []string{".pem", ".key", ".p12", ".pfx", ".kdbx", ".jks", ".keystore", ".tfstate", ".tfstate.backup"}

	procSecret = regexp.MustCompile(`^/proc/[^/]+/(environ|mem)$`)
)

// sensitiveArg returns the first argument that names a sensitive path.
func sensitiveArg(args []string) (string, bool) {
	for _, a := range args {
		for _, c := range pathCandidates(a) {
			if isSensitivePath(c) {
				return c, true
			}
		}
	}
	return "", false
}

// pathCandidates pulls out what could be a path from one argument, including
// the value of --flag=value and the glued form -f/path.
func pathCandidates(arg string) []string {
	switch {
	case strings.HasPrefix(arg, "--"):
		if _, v, ok := strings.Cut(arg, "="); ok && v != "" {
			return []string{v}
		}
		return nil
	case strings.HasPrefix(arg, "-"):
		if len(arg) > 2 {
			return []string{arg[2:]}
		}
		return nil
	}
	return []string{arg}
}

func isSensitivePath(arg string) bool {
	p := strings.ToLower(filepath.Clean(arg)) // resolves things like /etc/../etc/shadow
	if p == "." {
		return false
	}

	for _, u := range sensitiveUnder {
		if p == u || strings.HasPrefix(p, u+"/") {
			return true
		}
	}
	for _, pre := range sensitivePrefix {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	if p == "/proc/kcore" || procSecret.MatchString(p) || strings.Contains(p, "/.config/gcloud") {
		return true
	}

	parts := strings.Split(p, "/")
	for _, part := range parts {
		if sensitiveDirs[part] {
			return true
		}
	}
	base := parts[len(parts)-1]
	if sensitiveNames[base] || strings.HasPrefix(base, ".env.") {
		return true
	}
	for _, s := range sensitiveSuffixes {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	return false
}

// searchesRecursively reports whether grep arguments ask it to walk
// directories. A recursive search can reach files that hold secrets without
// ever naming one, so it needs approval.
func searchesRecursively(args []string) bool {
	for i, a := range args {
		switch {
		case a == "--":
			return false // everything after this is a file name
		case a == "--recursive" || a == "--dereference-recursive" || a == "--directories=recurse":
			return true
		case a == "--directories" || a == "-d":
			if i+1 < len(args) && args[i+1] == "recurse" {
				return true
			}
		case strings.HasPrefix(a, "--"):
			// some other long option
		case strings.HasPrefix(a, "-") && len(a) > 1:
			if strings.ContainsAny(a[1:], "rR") { // -r, -R, -rn, -nri, -drecurse
				return true
			}
		}
	}
	return false
}
