package safety

import "testing"

func TestSensitiveFilesNeedApproval(t *testing.T) {
	tests := []struct {
		command string
		want    Level
	}{
		// sensitive
		{"cat /etc/shadow", Unknown},
		{"cat /etc/shadow-", Unknown},
		{"cat /etc/../etc/shadow", Unknown},
		{"head --file=/etc/shadow", Unknown},
		{"grep -f/etc/shadow x", Unknown},
		{"cat /home/deploy/.ssh/id_rsa", Unknown},
		{"cat /home/deploy/.ssh/config", Unknown},
		{"cat id_rsa", Unknown},
		{"cat /home/deploy/.aws/credentials", Unknown},
		{"cat /home/deploy/.kube/config", Unknown},
		{"cat /home/deploy/.config/gcloud/credentials.db", Unknown},
		{"cat /app/.env", Unknown},
		{"cat .env", Unknown},
		{"cat /app/.env.production", Unknown},
		{"cat server.pem", Unknown},
		{"cat /app/terraform.tfstate", Unknown},
		{"cat /proc/1/environ", Unknown},
		{"cat /proc/self/mem", Unknown},
		{"cat /run/secrets/db_password", Unknown},
		{"ls /var/run/secrets/kubernetes.io", Unknown},
		{"ls /root", Unknown},
		{"cat /etc/ssh/ssh_host_rsa_key", Unknown},
		{"sudo cat /etc/shadow", Unknown},

		// ordinary reads stay read
		{"cat /etc/hostname", Read},
		{"cat /etc/passwd", Read},
		{"cat /etc/ssh/sshd_config", Read},
		{"cat /proc/cpuinfo", Read},
		{"tail -n 50 /var/log/syslog", Read},
		{"grep credentials /var/log/app.log", Read},
		{"grep error app.log", Read},
		{"ls -la /home/deploy", Read},
		{"ls /rooter", Read},
		{"cat id_rsa.pub", Read},
		{"cat /app/environment", Read},
		{"cat prices.json", Read},
		{"df -h /", Read},

		// sudo still raises plain reads to write
		{"sudo cat /etc/hostname", Write},
	}
	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			got := Classify(tt.command)
			if got.Level != tt.want {
				t.Errorf("Classify(%q) = %s (%s), want %s", tt.command, got.Level, got.Reason, tt.want)
			}
		})
	}
}

func TestSensitiveReasonNamesThePath(t *testing.T) {
	got := Classify("cat /etc/shadow")
	if got.Reason == "" || got.Level != Unknown {
		t.Fatalf("result = %+v", got)
	}
	if want := "/etc/shadow"; !contains(got.Reason, want) {
		t.Errorf("reason %q should mention %q", got.Reason, want)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
