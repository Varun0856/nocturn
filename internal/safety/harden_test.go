package safety

import "testing"

func TestRecursiveGrepNeedsApproval(t *testing.T) {
	tests := []struct {
		command string
		want    Level
	}{
		{"grep -r password /home", Unknown},
		{"grep -rn error /var/log", Unknown},
		{"grep -R x .", Unknown},
		{"grep -nri x .", Unknown},
		{"grep --recursive x .", Unknown},
		{"grep --dereference-recursive x .", Unknown},
		{"grep -d recurse x .", Unknown},
		{"grep -drecurse x .", Unknown},
		{"grep --directories=recurse x .", Unknown},
		{"grep error -r /etc", Unknown},
		{"sudo grep -r x /etc", Unknown},

		{"grep error /var/log/syslog", Read},
		{"grep -n error app.log", Read},
		{"grep -i -c error app.log", Read},
		{"grep -d skip x file", Read},
		{"grep --color=never x file", Read},
		{"grep -- -r file", Read}, // after -- it is a file name, not an option
	}
	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			if got := Classify(tt.command); got.Level != tt.want {
				t.Errorf("Classify(%q) = %s (%s), want %s", tt.command, got.Level, got.Reason, tt.want)
			}
		})
	}
}

func TestRawDevicesNeedApproval(t *testing.T) {
	tests := []struct {
		command string
		want    Level
	}{
		{"cat /dev/zero", Unknown},
		{"head -c 100 /dev/urandom", Unknown},
		{"cat /dev/random", Unknown},
		{"cat /dev/sda", Unknown},
		{"cat /dev/nvme0n1", Unknown},
		{"cat /dev/mem", Unknown},
		{"df /dev/sda1", Unknown},
		{"head /dev/mapper/vg-root", Unknown},

		{"cat /dev/null", Read},
		{"ls /dev/shm", Read},
		{"df -h", Read},
		{"ls /dev", Read},
	}
	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			if got := Classify(tt.command); got.Level != tt.want {
				t.Errorf("Classify(%q) = %s (%s), want %s", tt.command, got.Level, got.Reason, tt.want)
			}
		})
	}
}

func TestTheKernelLogCommandIsReadOnly(t *testing.T) {
	const cmd = "journalctl -k -b -n 1000 --no-pager -o short-iso"
	if got := Classify(cmd); got.Level != Read {
		t.Errorf("Classify(%q) = %s (%s); the kernel collector needs it to be read-only", cmd, got.Level, got.Reason)
	}
}
