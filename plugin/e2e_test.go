//go:build e2e

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/runtime"
	plugin "github.com/hashicorp/go-plugin"
)

// crowdsecImage is the one people get when they install.
func crowdsecImage(t *testing.T) string {
	t.Helper()
	compose, err := os.ReadFile("../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	image := regexp.MustCompile(`image: (crowdsecurity/crowdsec:\S+)`).FindSubmatch(compose)
	if image == nil {
		t.Fatal("docker-compose.yml has no CrowdSec image")
	}
	return string(image[1])
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", args...)
	var problems strings.Builder
	cmd.Stderr = &problems // also has the progress when it has to download the image
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s%s", strings.Join(args, " "), err, out, &problems)
	}
	return strings.TrimSpace(string(out))
}

// Starts the real plugin the way Silo does, and points it at a real CrowdSec.
func TestAgainstCrowdSec(t *testing.T) {
	network := docker(t, "network", "create", fmt.Sprintf("silo-e2e-%d", os.Getpid()))
	t.Cleanup(func() { docker(t, "network", "rm", network) })
	id := docker(t, "run", "-d", "-v", "/etc/crowdsec", "-v", "/var/lib/crowdsec/data", "-p", "127.0.0.1::8080",
		"--network", network, "--network-alias", "crowdsec", "-e", "DISABLE_ONLINE_API=true",
		"-e", "BOUNCER_KEY_plugin="+testKey, crowdsecImage(t))
	t.Cleanup(func() { docker(t, "rm", "-fv", id) })
	cscli := func(args ...string) { docker(t, append([]string{"exec", id, "cscli"}, args...)...) }
	url := "http://" + docker(t, "port", id, "8080/tcp")

	binary := filepath.Join(t.TempDir(), "plugin")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	client := plugin.NewClient(&plugin.ClientConfig{
		HandshakeConfig:  runtime.HandshakeConfig(),
		Plugins:          runtime.DefaultPluginSet(runtime.CapabilityServers{}),
		Cmd:              exec.Command(binary),
		AllowedProtocols: []plugin.Protocol{plugin.ProtocolGRPC},
	})
	defer client.Kill()
	conn, err := client.Client()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := conn.Dispense(runtime.PluginSetName)
	if err != nil {
		t.Fatal(err)
	}
	host := raw.(*runtime.Client)

	check := func(key string) *pluginv1.TestConfigurationResponse {
		resp, err := pluginv1.NewConfigurationChecksClient(host.Conn()).TestConfiguration(t.Context(),
			&pluginv1.TestConfigurationRequest{Config: config(t, url+"#"+key), EditedKey: configKey, BeforeSave: true})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for deadline := time.Now().Add(time.Minute); !check(testKey).GetOk(); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("CrowdSec didn't accept the key: %s", check(testKey).GetMessage())
		}
	}
	if resp := check("wrong"); resp.GetOk() || !strings.Contains(resp.GetMessage(), "rejected the connection code") {
		t.Errorf("wrong key: %v", resp)
	}

	if _, err := host.Runtime().Configure(t.Context(), &pluginv1.ConfigureRequest{Config: config(t, url+"#"+testKey)}); err != nil {
		t.Fatal(err)
	}
	show := func() string {
		resp, err := pluginv1.NewHttpRoutesClient(host.Conn()).Handle(t.Context(), &pluginv1.HandleHTTPRequest{
			Method: "GET", Path: "/status", Headers: map[string]string{"X-Silo-User-Id": "1", "X-Silo-User-Role": "admin"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(resp.GetBody())
	}
	mustContain(t, show(), "Nobody is banned right now")

	cscli("decisions", "add", "--ip", "203.0.113.10", "--reason", "local/silo-bf", "--duration", "90m30s")
	cscli("decisions", "add", "--range", "2001:db8::/64", "--reason", "testing")
	mustContain(t, show(), "Banned now: 2", "<td>203.0.113.10</td><td>Password guessing", "<td>1 h 30 min</td>",
		"<td>2001:db8::/64</td><td>testing")

	// The commands that the page gives for unbanning.
	cscli("decisions", "delete", "--ip", "203.0.113.10")
	cscli("decisions", "delete", "--range", "2001:db8::/64")
	mustContain(t, show(), "Nobody is banned right now")

	// The same with the helper, with as few rights as in docker-compose.yml.
	image := docker(t, "build", "-q", "--build-arg", "CROWDSEC="+crowdsecImage(t), "../helper")
	helper := docker(t, "run", "-d", "--volumes-from", id, "--network", network, "-p", "127.0.0.1::8080", "--init",
		"--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
		"-e", "PLUGIN_KEY="+helperKey, image)
	t.Cleanup(func() { docker(t, "rm", "-f", helper) })
	url = "http://" + docker(t, "port", helper, "8080/tcp")
	for deadline := time.Now().Add(time.Minute); !check(helperKey).GetOk(); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("the helper didn't accept the key: %s", check(helperKey).GetMessage())
		}
	}
	if resp := check(helperPrefix + "wrong"); resp.GetOk() || !strings.Contains(resp.GetMessage(), "rejected the connection code") {
		t.Errorf("wrong key: %v", resp)
	}
	if _, err := host.Runtime().Configure(t.Context(), &pluginv1.ConfigureRequest{Config: config(t, url+"#"+helperKey)}); err != nil {
		t.Fatal(err)
	}
	mustContain(t, show(), "Nobody is banned right now", "hasn&#39;t read anything", "Blocking is off on this machine",
		"plugin (172.")
	cscli("decisions", "add", "--ip", "203.0.113.10", "--reason", "local/silo-bf", "--duration", "90m30s")
	mustContain(t, show(), "Banned now: 1", "<td>203.0.113.10</td><td>Password guessing", "<td>1 h 30 min</td>",
		"<td>less than a minute ago</td><td>203.0.113.10</td><td>Password guessing</td><td>1</td>")

	docker(t, "stop", id)
	mustContain(t, show(), "CrowdSec isn&#39;t answering")
	docker(t, "start", id)
	for deadline := time.Now().Add(time.Minute); !strings.Contains(show(), "Banned now: 1"); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("the helper didn't recover:\n%s", show())
		}
	}
	docker(t, "stop", helper)
	mustContain(t, show(), "Can&#39;t connect to")
}
