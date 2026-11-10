package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Container is one Docker container as shown in the dashboard.
type Container struct {
	ID     string // short, 12 characters
	Name   string
	Image  string
	State  string // running, exited, restarting, ...
	Status string // human text such as "Up 3 hours"
}

// DockerCollector lists containers by talking to the Docker daemon's HTTP API
// over its unix socket. That means no `docker` command is run, the answer
// arrives as JSON instead of text we would have to parse, and the request is
// a read-only GET.
type DockerCollector struct {
	socket  string
	client  *http.Client
	baseURL string
}

// NewDockerCollector talks to the daemon at socketPath, normally
// /var/run/docker.sock.
func NewDockerCollector(socketPath string) *DockerCollector {
	transport := &http.Transport{
		// Ignore the host in the URL and always dial the unix socket.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &DockerCollector{
		socket:  socketPath,
		client:  &http.Client{Transport: transport, Timeout: 5 * time.Second},
		baseURL: "http://docker", // placeholder host, required by the URL format
	}
}

// Collect returns all containers, running or not.
func (d *DockerCollector) Collect(ctx context.Context) ([]Container, error) {
	if _, err := os.Stat(d.socket); errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("docker: %w", ErrUnavailable)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.baseURL+"/containers/json?all=1", nil)
	if err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker: %w (is the daemon running, and are you in the docker group?)", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker: unexpected response %s", resp.Status)
	}

	var raw []struct {
		ID     string   `json:"Id"`
		Names  []string `json:"Names"`
		Image  string   `json:"Image"`
		State  string   `json:"State"`
		Status string   `json:"Status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("docker: decode response: %w", err)
	}

	containers := make([]Container, 0, len(raw))
	for _, r := range raw {
		c := Container{ID: r.ID, Image: r.Image, State: r.State, Status: r.Status}
		if len(c.ID) > 12 {
			c.ID = c.ID[:12]
		}
		if len(r.Names) > 0 {
			c.Name = strings.TrimPrefix(r.Names[0], "/")
		}
		containers = append(containers, c)
	}
	return containers, nil
}
