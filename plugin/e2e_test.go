//go:build e2e

package main

import (
	"fmt"
	"net/http"
	"net/url"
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

// siloLog is how Docker returns Silo's log: 8 bytes before each line. The last bytes are the
// length, so they can be anything, even a line break.
const siloLog = "\x01\x00\x00\x00\x00\x00\x00\xf3" + `time=2026-01-02T03:04:05.000Z level=WARN msg="something else" request_id=aaaaaaaaaaaaaaaaaaaaaaa1 client_ip=198.51.100.1` + "\n" +
	"\x01\x00\x00\x00\x00\x00\x01\x0a" + `time=2026-01-02T03:04:05.000Z level=INFO msg="apiv2 request" component=apiv2 request_id=aaaaaaaaaaaaaaaaaaaaaaa1 api_major=2 operation_id=none method=GET path_pattern="" status=200 status_class=2xx error_code=none auth_class=anonymous duration_ms=292 body_bytes=1758 client_ip=203.0.113.60 client_name="x client_ip=198.51.100.2"` + "\n" +
	"\x01\x00\x00\x00\x00\x00\x00\x0a" + `time=2026-01-02T03:04:05.000Z level=INFO msg="apiv2 request" component=apiv2 request_id=aaaaaaaaaaaaaaaaaaaaaaa2 api_major=2 operation_id=none method=GET path_pattern="" status=200 client_ip=2001:db8:60::7` + "\n" +
	"\x01\x00\x00\x00\x00\x00\x00\xff" + `{"time":"2026-01-02T03:04:05Z","level":"INFO","msg":"apiv2 request","request_id":"aaaaaaaaaaaaaaaaaaaaaaa3","client_ip":"192.168.1.20","client_name":"x"}` + "\n" +
	`time=2026-01-02T03:04:05.000Z level=INFO msg="apiv2 request" component=apiv2 request_id=aaaaaaaaaaaaaaaaaaaaaaa4 client_ip=203.0.113.61` + "\r\n" +
	`time=2026-01-02T03:04:05.000Z level=INFO msg="apiv2 request" component=apiv2 request_id=bbbbbbbbbbbbbbbbbbbbbbbb client_ip=203.0.113.62 client_name="request_id=aaaaaaaaaaaaaaaaaaaaaaa"` + "\n"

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
	here, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	// Answers like Docker does when CrowdSec's container asks for Silo's log.
	logs := t.TempDir()
	if err := os.MkdirAll(filepath.Join(logs, "containers/silo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(logs, 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(logs, "containers/silo/logs")
	if err := os.WriteFile(log, []byte(siloLog), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logs, "_ping"), []byte("OK"), 0o644); err != nil {
		t.Fatal(err)
	}
	const containers = `[{"Id":"5a", "Names":["/web"], "Labels":{"secret":"x"}, "Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8000,"Type":"tcp"},{"PrivatePort":81,"Type":"tcp"}]}]`
	if err := os.WriteFile(filepath.Join(logs, "containers/json"), []byte(containers), 0o644); err != nil {
		t.Fatal(err)
	}
	proxy := docker(t, "run", "-d", "--init", "-v", logs+":/www:ro", "--network", network, "--network-alias", "socket-proxy",
		"busybox:1", "httpd", "-f", "-p", "2375", "-h", "/www")
	t.Cleanup(func() { docker(t, "rm", "-f", proxy) })
	certs := t.TempDir()
	if err := os.Chmod(certs, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=api.crowdsec.net",
		"-addext", "subjectAltName=DNS:api.crowdsec.net", "-keyout", certs+"/key.pem", "-out", certs+"/cert.pem").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	central := docker(t, "run", "-d", "--init", "-v", certs+":/cert:ro", "-v", here+"/test/central.py:/central.py:ro",
		"--network", network, "python:3-alpine", "python", "/central.py")
	t.Cleanup(func() { docker(t, "rm", "-f", central) })
	// Without its address, the name would lead to the real one whenever this doesn't run.
	centralIP := docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", central)
	id := docker(t, "run", "-d", "--add-host", "api.crowdsec.net:"+centralIP, "-v", certs+"/cert.pem:/etc/ssl/certs/central.pem:ro", "-e", "SILO_CONTAINER=silo", "-v", "/etc/crowdsec", "-v", "/var/lib/crowdsec/data", "-v", "/settings",
		"-v", here+"/crowdsec/start.sh:/silo/start.sh:ro", "-v", here+"/crowdsec/problems.sh:/silo/problems.sh:ro", "-v", here+"/crowdsec/scenarios:/silo/scenarios:ro", "--entrypoint", "sh", "-p", "127.0.0.1::8080",
		"--network", network, "--network-alias", "crowdsec", "-e", "DISABLE_ONLINE_API=true",
		"-e", "BOUNCER_KEY_plugin="+testKey, crowdsecImage(t), "/silo/start.sh")
	t.Cleanup(func() { docker(t, "rm", "-fv", id) })
	cscli := func(args ...string) { docker(t, append([]string{"exec", id, "cscli"}, args...)...) }
	address := "http://" + docker(t, "port", id, "8080/tcp")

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
			&pluginv1.TestConfigurationRequest{Config: config(t, address+"#"+key), EditedKey: configKey, BeforeSave: true})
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

	if _, err := host.Runtime().Configure(t.Context(), &pluginv1.ConfigureRequest{Config: config(t, address+"#"+testKey)}); err != nil {
		t.Fatal(err)
	}
	ask := func(method, path, body string, header ...string) *pluginv1.HandleHTTPResponse {
		headers := map[string]string{"X-Silo-User-Id": "1", "X-Silo-User-Role": "admin"}
		if len(header) == 2 {
			headers[header[0]] = header[1]
		}
		resp, err := pluginv1.NewHttpRoutesClient(host.Conn()).Handle(t.Context(), &pluginv1.HandleHTTPRequest{
			Method: method, Path: path, Body: []byte(body), Headers: headers,
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	show := func() string { return string(ask("GET", "/status", "").GetBody()) }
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
	parsers := t.TempDir()
	if err := os.Chmod(parsers, 0o755); err != nil { // the helper isn't allowed to read others' folders
		t.Fatal(err)
	}
	allowlist := filepath.Join(parsers, "silo-allowlist.yaml")
	const inFile = "whitelist:\n  ip:\n    - \"192.0.2.1\" # example\n    - \"198.51.100.7\"\n  cidr: []\n"
	if err := os.WriteFile(allowlist, []byte(inFile), 0o644); err != nil {
		t.Fatal(err)
	}
	image := docker(t, "build", "-q", "../helper")
	helper := docker(t, "run", "-d", "--volumes-from", id, "--network", network, "-p", "127.0.0.1::8080", "--init",
		"--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
		"-v", parsers+":/parsers:ro", "-e", "PLUGIN_KEY="+helperKey, "-e", "PLUGIN_CHANGES=yes", image)
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := exec.Command("docker", "logs", "-t", helper).CombinedOutput()
			t.Logf("the helper's log:\n%s", logs)
		}
		docker(t, "rm", "-f", helper)
	})
	address = "http://" + docker(t, "port", helper, "8080/tcp")
	for deadline := time.Now().Add(time.Minute); !check(helperKey).GetOk(); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatalf("the helper didn't accept the key: %s", check(helperKey).GetMessage())
		}
	}
	if resp := check(helperPrefix + "wrong"); resp.GetOk() || !strings.Contains(resp.GetMessage(), "rejected the connection code") {
		t.Errorf("wrong key: %v", resp)
	}
	if _, err := host.Runtime().Configure(t.Context(), &pluginv1.ConfigureRequest{Config: config(t, address+"#"+helperKey)}); err != nil {
		t.Fatal(err)
	}
	mustContain(t, show(), "Nobody is banned right now", "Blocking is off on this machine",
		"plugin (172.")
	cscli("decisions", "add", "--ip", "203.0.113.10", "--reason", "local/silo-bf", "--duration", "90m30s")
	mustContain(t, show(), "Banned now: 1", "<td>203.0.113.10</td><td>Password guessing", "<td>1 h 30 min</td>",
		"<td>less than a minute ago</td><td>203.0.113.10</td><td>Password guessing</td><td>1</td>")

	// Every change on the page, the way a browser asks for it.
	change := func(action, address string) string {
		form := url.Values{"token": {tokenOn(t, show())}, "action": {action}, "address": {address}, "seconds": {"14400"}}
		resp := ask("POST", "/change", form.Encode())
		if resp.GetStatusCode() == http.StatusSeeOther {
			return show()
		}
		return string(resp.GetBody())
	}
	// A proxy whose address could get banned, and one that isn't used any more.
	// It needs a public address, so it gets one from the range for benchmarks, on its own network.
	outside := fmt.Sprintf("198.%d.%d.", 18+os.Getpid()/256%2, os.Getpid()%256)
	proxyAddress := outside + "20"
	docker(t, "network", "create", "--internal", "--subnet", outside+"0/24", network+"-proxy")
	t.Cleanup(func() { docker(t, "network", "rm", "-f", network+"-proxy") })
	docker(t, "network", "connect", "--alias", "crowdsec", network+"-proxy", id)
	t.Cleanup(func() { docker(t, "network", "disconnect", "-f", network+"-proxy", id) })
	asProxy := func(key string) string {
		return docker(t, "run", "--rm", "--network", network+"-proxy", "--ip", proxyAddress, "busybox:1", "sh", "-c",
			"wget -S -q -O /dev/null --header 'X-Api-Key: "+key+"' http://crowdsec:8080/v1/decisions 2>&1 | grep -m 1 HTTP/")
	}
	remove := func(name string) string {
		form := url.Values{"token": {tokenOn(t, show())}, "action": {"unproxy"}, "name": {name}}
		if resp := ask("POST", "/change", form.Encode()); resp.GetStatusCode() != http.StatusSeeOther {
			return string(resp.GetBody())
		}
		return show()
	}
	cscli("bouncers", "add", "web", "-k", "e2e-web-key")
	mustContain(t, show(), "web has never connected", "<button>Remove web<")
	if got := asProxy("e2e-web-key"); !strings.Contains(got, " 200 ") {
		t.Fatalf("a proxy got %q", got)
	}
	mustContain(t, show(), "The address of your proxy, "+proxyAddress+", could get banned", "<button>Never ban "+proxyAddress+"<")
	mustContain(t, remove("web"), "web is asking for bans, so it wasn&#39;t removed")
	if page := change("allow", proxyAddress); strings.Contains(page, "The address of your proxy") || !strings.Contains(page, "Remove "+proxyAddress) {
		t.Errorf("the proxy can still get banned:\n%s", page)
	}
	cscli("bouncers", "add", "unused", "-k", "e2e-unused-key")
	if page := remove("unused"); strings.Contains(page, "unused has never") || !strings.Contains(page, "Blocking is on at web") {
		t.Errorf("the wrong one was removed, or none:\n%s", page)
	}
	if got := asProxy("e2e-unused-key"); !strings.Contains(got, " 403 ") {
		t.Errorf("a removed proxy got %q", got)
	}
	mustContain(t, remove("unused"), "isn&#39;t on CrowdSec&#39;s list")
	cscli("bouncers", "delete", "web")

	mustContain(t, show(), "198.51.100.7 <span class=\"note\">(from silo-allowlist.yaml)")
	mustContain(t, change("unban", "203.0.113.10"), "Nobody is banned right now")
	mustContain(t, change("ban", "203.0.113.20"), "Banned now: 1", "<td>203.0.113.20</td><td>Added in Silo</td>")
	if page := show(); !strings.Contains(page, "<td>4 h 0 min</td>") && !strings.Contains(page, "<td>3 h 59 min</td>") {
		t.Errorf("the ban doesn't last 4 hours:\n%s", page)
	}
	mustContain(t, change("ban", "2001:db8:7::5"), "Banned now: 2", "<td>2001:db8:7::/64</td>")
	mustContain(t, change("ban", "198.51.100.7"), "on the never-ban list", "Banned now: 2")
	mustContain(t, change("allow", "203.0.113.0/24"), "Remove 203.0.113.0/24", "Banned now: 1") // lifts the ban
	mustContain(t, change("allow", "2001:db8:7::9"), "Remove 2001:db8:7::/64", "Nobody is banned right now")
	mustContain(t, change("ban", "203.0.113.20"), "on the never-ban list, as 203.0.113.0/24")
	if page := change("unallow", "203.0.113.0/24"); strings.Contains(page, "203.0.113.0/24") {
		t.Errorf("still on the never-ban list:\n%s", page)
	}
	mustContain(t, change("ban", "203.0.113.20"), "Banned now: 1")
	mustContain(t, change("ban", "2001:db8:8::5"), "Banned now: 2")
	mustContain(t, change("unban", "2001:db8:8::/64"), "Banned now: 1")
	mustContain(t, show(), "10 wrong passwords in quick succession from one address lead to a ban of 4 hours")
	form := url.Values{"token": {tokenOn(t, show())}, "action": {"limits"}, "attempts": {"5"}, "seconds": {"604800"}}
	if resp := ask("POST", "/change", form.Encode()); resp.GetStatusCode() != http.StatusSeeOther {
		t.Errorf("limits: %s", resp.GetBody())
	}
	mustContain(t, show(), "5 wrong passwords in quick succession from one address lead to a ban of 7 days", "Banned now: 1")
	form.Set("token", tokenOn(t, show()))
	form.Set("slow", "4")
	mustContain(t, string(ask("POST", "/change", form.Encode()).GetBody()), "Choose at most 4 for that", "after more than 20 wrong")
	form.Set("slow", "30")
	if resp := ask("POST", "/change", form.Encode()); resp.GetStatusCode() != http.StatusSeeOther {
		t.Errorf("slow guessing: %s", resp.GetBody())
	}
	mustContain(t, show(), "5 wrong passwords in quick succession", "after more than 30 wrong passwords")
	if got := docker(t, "exec", id, "grep", "-c", "^capacity: 30$", "/etc/crowdsec/scenarios/silo-slow-bf.yaml"); got != "2" {
		t.Errorf("%s of the 2 rules for slow guessing have the new limit", got)
	}
	form = url.Values{"token": {tokenOn(t, show())}, "action": {"limits"}, "attempts": {"5"}, "seconds": {"14400"},
		"can_lengthen": {"yes"}, "longer": {"yes"}}
	if resp := ask("POST", "/change", form.Encode()); resp.GetStatusCode() != http.StatusSeeOther {
		t.Errorf("longer bans: %s", resp.GetBody())
	}
	mustContain(t, show(), "the first ban lasts 4 hours, the second 1 day, and every one after that 7 days", " checked>")
	// The next change has to work even while CrowdSec reloads.
	docker(t, "exec", id, "kill", "-HUP", "1")
	time.Sleep(700 * time.Millisecond)
	for range 8 {
		if page := change("unban", "203.0.113.41"); strings.Contains(page, `role="alert"`) {
			t.Errorf("while CrowdSec reloads:\n%s", page)
		}
	}
	cscli("decisions", "add", "--ip", "203.0.113.40", "--reason", "local/silo-bf")
	if page := change("unban", "203.0.113.40"); strings.Contains(page, "Unbanned in Silo") || !strings.Contains(page, "Banned now: 1") {
		t.Errorf("after unbanning:\n%s", page)
	}
	if all := docker(t, "exec", id, "cscli", "alerts", "list", "--ip", "203.0.113.40"); !strings.Contains(all, "Unbanned in Silo") {
		t.Errorf("CrowdSec doesn't know that someone was unbanned:\n%s", all)
	}
	find := func(request string) string {
		form := url.Values{"token": {tokenOn(t, show())}, "action": {"find"}, "request": {request}}
		return string(ask("POST", "/change", form.Encode()).GetBody())
	}
	mustContain(t, find("aaaaaaaaaaaaaaaaaaaaaaa1"), "sees you at 203.0.113.60.", "<button>Never ban 203.0.113.60<")
	mustContain(t, change("allow", "203.0.113.60"), "Remove 203.0.113.60")
	mustContain(t, find("aaaaaaaaaaaaaaaaaaaaaaa1"), "sees you at 203.0.113.60. That's already never banned.")
	mustContain(t, find("aaaaaaaaaaaaaaaaaaaaaaa2"), "sees you at 2001:db8:60::/64.")
	mustContain(t, find("aaaaaaaaaaaaaaaaaaaaaaa3"), "sees you at 192.168.1.20. That's a private address")
	mustContain(t, find("aaaaaaaaaaaaaaaaaaaaaaa4"), "sees you at 203.0.113.61.")
	mustContain(t, find("aaaaaaaaaaaaaaaaaaaaaaa5"), "Silo&#39;s log doesn&#39;t say")
	mustContain(t, find(""), "can&#39;t be looked up")
	link := func(action, link string) string {
		form := url.Values{"token": {tokenOn(t, show())}, "action": {action}, "url": {link}}
		if resp := ask("POST", "/change", form.Encode()); resp.GetStatusCode() != http.StatusSeeOther {
			return string(resp.GetBody())
		}
		return show()
	}
	const list = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/8.txt" // a short one
	added := link("list", list)
	for range 4 { // a download can fail for reasons of its own
		if !strings.Contains(added, "HTTP status") && !strings.Contains(added, "can&#39;t be reached") && !strings.Contains(added, "took too long") {
			break
		}
		time.Sleep(15 * time.Second)
		added = link("list", list)
	}
	mustContain(t, added, "<td>"+list+"</td>", "<td>less than a minute ago</td>", "these lists don't block anyone")
	mustContain(t, link("list", list), "already here")
	mustContain(t, link("list", "https://github.com/stamparm/ipsum"), "Raw", "<td>"+list+"</td>")
	first := docker(t, "exec", helper, "sh", "-c", "grep -m 1 '^[0-9.]*$' /settings/blocklist")
	mustContain(t, change("lookup", first), first+" is on your blocklist <code>"+list)
	mustContain(t, change("allow", first), "Remove "+first)
	if got := docker(t, "exec", helper, "sh", "-c", "grep -cxF "+first+" /settings/blocklist || true"); got != "0" {
		t.Errorf("%s is never banned, but still on the blocklist", first)
	}
	mustContain(t, change("lookup", first), "never banned, because "+first)
	mustContain(t, change("lookup", "203.0.113.20"), "203.0.113.20 is banned for another", "Added in Silo")
	mustContain(t, change("ban", "2001:db8:9::5"), "<td>2001:db8:9::/64</td>")
	mustContain(t, change("lookup", "2001:db8:9::77"), "2001:db8:9::/64 is banned for another")
	mustContain(t, change("unban", "2001:db8:9::/64"), "Banned now: 1")
	if page := link("unlist", list); strings.Contains(page, "<td>"+list) {
		t.Errorf("still there:\n%s", page)
	}
	docker(t, "exec", helper, "sh", "-c", "! ls /settings/list-* /settings/blocklist 2>/dev/null")
	own := fmt.Sprintf("--x\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n%s\r\n--x\r\nContent-Disposition: form-data; name=\"action\"\r\n\r\nupload\r\n"+
		"--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"own.txt\"\r\nContent-Type: text/plain\r\n\r\n%s\r\n--x--\r\n",
		tokenOn(t, show()), strings.Repeat("203.0.113.77 # x\n", 200_000))
	if resp := ask("POST", "/change", own, "Content-Type", "multipart/form-data; boundary=x"); resp.GetStatusCode() != http.StatusSeeOther {
		t.Errorf("uploading a list: %s", resp.GetBody())
	}
	mustContain(t, show(), "<td>own.txt (uploaded)</td>")
	mustContain(t, change("lookup", "203.0.113.77"), "203.0.113.77 is on your blocklist <code>own.txt (uploaded)</code>")
	if page := link("unlist", "file:own.txt"); strings.Contains(page, "own.txt") {
		t.Errorf("still there:\n%s", page)
	}
	mustContain(t, show(), "Open ports", "Not known yet")
	docker(t, "exec", id, "sh", "-c", "echo 'port tcp 0.0.0.0 8000 /system.slice/docker.service' > /settings/ports")
	mustContain(t, show(), "<td><span class=\"port\">8000/tcp</span></td><td>web <span class=\"note\">(container)</span></td>")
	if kept := docker(t, "exec", id, "cat", "/settings/containers"); strings.Contains(kept, "secret") || strings.Contains(kept, "81") {
		t.Errorf("keeps more than the page needs: %s", kept)
	}
	mustContain(t, change("block", ""), "isn&#39;t running, so nothing was changed")

	// Sharing, with a stand-in for CrowdSec's central service.
	until := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(time.Minute); !done(); time.Sleep(time.Second) {
			if time.Now().After(deadline) {
				t.Fatalf("%s:\n%s", what, docker(t, "logs", "--tail", "30", id))
			}
		}
	}
	// Docker's stand-in doesn't know Silo's container, and this CrowdSec doesn't have the parsers.
	until("no problems found", func() bool { return strings.Contains(show(), "should watch the container silo,") })
	mustContain(t, show(), "In a test with made-up lines, CrowdSec didn&#39;t count wrong passwords", "This page checks again every minute")

	community := func() bool {
		return strings.Contains(docker(t, "exec", id, "cscli", "decisions", "list", "--origin", "CAPI", "-o", "json"), "198.51.100.77")
	}
	asked := func() string { return docker(t, "logs", central) }
	mustContain(t, show(), "Sharing is off.", "<button>Turn on sharing<")
	if got := asked(); got != "" {
		t.Errorf("asked the central service while sharing is off: %s", got)
	}
	docker(t, "pause", central)
	mustContain(t, change("share", ""), "sharing is still off", "Sharing is off.")
	docker(t, "unpause", central)
	mustContain(t, change("share", ""), "Sharing is on.", "Banned now: 1", "<button>Turn off sharing<")
	until("no community blocklist", community)
	mustContain(t, asked(), "POST /v3/watchers\n", "GET /v3/decisions/stream")
	restart := func() {
		t.Helper()
		docker(t, "restart", id)
		until("not back", func() bool { return strings.Contains(show(), "Banned now: 1") })
	}
	restart()
	mustContain(t, show(), "Sharing is on.") // though the container was made with it off, like in .env
	if got := strings.Count(asked()+"\n", "POST /v3/watchers\n"); got != 1 {
		t.Errorf("registered %d times", got)
	}
	mustContain(t, change("unshare", ""), "Sharing is off.", "Banned now: 1")
	until("the community blocklist is still there", func() bool { return !community() })
	before := asked()
	restart()
	mustContain(t, show(), "Sharing is off.")
	if got := asked(); got != before {
		t.Errorf("asked the central service after sharing was turned off: %s", strings.TrimPrefix(got, before))
	}
	mustContain(t, change("share", ""), "Sharing is on.")
	docker(t, "exec", id, "sh", "-c", "echo on > /settings/from-env") // as if .env was changed after that
	restart()
	mustContain(t, show(), "Sharing is off.")
	until("the community blocklist came back", func() bool { return !community() })
	if err := os.Chmod(allowlist, 0o600); err != nil {
		t.Fatal(err)
	}
	mustContain(t, change("ban", "203.0.113.30"), "can&#39;t read", "Banned now: 1")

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
