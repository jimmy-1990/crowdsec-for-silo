// This plugin adds an admin page to Silo that shows what CrowdSec detects and whether it
// works. If that's turned on in setup.sh, the page can also change who is banned.
package main

import (
	"context"
	_ "embed"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/httproute"
	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/runtime"
)

const configKey = "crowdsec"

// version is set at build time, and has to match the one in manifest.json.
var version string

//go:embed manifest.json
var manifestJSON []byte

type server struct {
	pluginv1.UnimplementedHttpRoutesServer
	pluginv1.UnimplementedConfigurationChecksServer
	code atomic.Pointer[string]
}

func readCode(entries []*pluginv1.ConfigEntry) string {
	for _, entry := range entries {
		if entry.GetKey() == configKey {
			return strings.TrimSpace(entry.GetValue().GetFields()["code"].GetStringValue())
		}
	}
	return ""
}

func (s *server) configure(_ context.Context, entries []*pluginv1.ConfigEntry) error {
	code := readCode(entries)
	s.code.Store(&code)
	return nil
}

func (s *server) Handle(ctx context.Context, req *pluginv1.HandleHTTPRequest) (*pluginv1.HandleHTTPResponse, error) {
	// Silo already limits this page to admins. This is in case that ever breaks.
	viewer, ok := httproute.ViewerOf(req)
	if !ok || !viewer.Admin {
		return respond(http.StatusForbidden, "text/plain; charset=utf-8", []byte("Admins only.\n")), nil
	}
	switch req.GetMethod() + " " + req.GetPath() {
	case "GET /status":
		return s.show(ctx, viewer.UserID, page{Done: done[req.GetQuery().GetFields()["done"].GetStringValue()]})
	case "POST /change":
		return s.change(ctx, viewer.UserID, req)
	}
	return respond(http.StatusNotFound, "text/plain; charset=utf-8", []byte("Not found.\n")), nil
}

// show fills in the rest of the page.
func (s *server) show(ctx context.Context, user int, p page) (*pluginv1.HandleHTTPResponse, error) {
	if code := s.code.Load(); code != nil && *code != "" {
		p.Configured = true
		o, err := look(ctx, *code)
		if err != nil {
			p.Problem = err.Error()
		}
		p.overview = o
		if o.CanChange {
			from, err := parseCode(*code)
			if err != nil {
				return nil, err
			}
			p.Token = from.token(user, time.Now())
		}
	}
	body, err := p.render()
	if err != nil {
		return nil, err
	}
	return respond(http.StatusOK, "text/html; charset=utf-8", body), nil
}

func look(ctx context.Context, code string) (overview, error) {
	s, err := parseCode(code)
	if err != nil {
		return overview{}, err
	}
	return s.overview(ctx)
}

func respond(status int32, contentType string, body []byte) *pluginv1.HandleHTTPResponse {
	return &pluginv1.HandleHTTPResponse{
		StatusCode: status,
		Headers:    map[string]string{"Content-Type": contentType, "Cache-Control": "no-store"},
		Body:       body,
	}
}

// TestConfiguration tries the settings before Silo saves them.
func (s *server) TestConfiguration(ctx context.Context, req *pluginv1.TestConfigurationRequest) (*pluginv1.TestConfigurationResponse, error) {
	code := readCode(req.GetConfig())
	if code == "" && req.GetBeforeSave() {
		return &pluginv1.TestConfigurationResponse{Ok: true}, nil // The admin is removing the settings.
	}
	if _, err := look(ctx, code); err != nil {
		resp := &pluginv1.TestConfigurationResponse{Message: err.Error() + "."}
		if errors.Is(err, errBadCode) {
			resp.FieldErrors = map[string]string{"code": err.Error()}
		}
		return resp, nil
	}
	return &pluginv1.TestConfigurationResponse{Ok: true}, nil
}

func main() {
	s := &server{}
	runtime.ServeManifestWithOptions(manifestJSON, version, runtime.CapabilityServers{HttpRoutes: s},
		runtime.WithConfigure(s.configure), runtime.WithConfigurationChecks(s))
}
