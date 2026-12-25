// This plugin adds an admin page to Silo that shows CrowdSec's
// current bans. It only reads.
package main

import (
	"context"
	_ "embed"
	"net/http"
	"strings"
	"sync/atomic"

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
	settings atomic.Pointer[settings]
}

func readSettings(entries []*pluginv1.ConfigEntry) settings {
	for _, entry := range entries {
		if entry.GetKey() == configKey {
			fields := entry.GetValue().GetFields()
			return settings{
				URL:    strings.TrimSpace(fields["url"].GetStringValue()),
				APIKey: strings.TrimSpace(fields["api_key"].GetStringValue()),
			}
		}
	}
	return settings{}
}

func (s *server) configure(_ context.Context, entries []*pluginv1.ConfigEntry) error {
	saved := readSettings(entries)
	s.settings.Store(&saved)
	return nil
}

func (s *server) Handle(ctx context.Context, req *pluginv1.HandleHTTPRequest) (*pluginv1.HandleHTTPResponse, error) {
	// Silo already limits this page to admins. This is in case that ever breaks.
	if viewer, ok := httproute.ViewerOf(req); !ok || !viewer.Admin {
		return respond(http.StatusForbidden, "text/plain; charset=utf-8", []byte("Admins only.\n")), nil
	}
	if req.GetMethod() != http.MethodGet || req.GetPath() != "/status" {
		return respond(http.StatusNotFound, "text/plain; charset=utf-8", []byte("Not found.\n")), nil
	}
	var p page
	if saved := s.settings.Load(); saved != nil && saved.URL != "" && saved.APIKey != "" {
		p.Configured = true
		bans, err := saved.bans(ctx)
		if err != nil {
			p.Problem = err.Error()
		}
		p.Bans = bans
	}
	body, err := p.render()
	if err != nil {
		return nil, err
	}
	return respond(http.StatusOK, "text/html; charset=utf-8", body), nil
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
	entered := readSettings(req.GetConfig())
	if entered == (settings{}) && req.GetBeforeSave() {
		return &pluginv1.TestConfigurationResponse{Ok: true}, nil // The admin is removing the settings.
	}
	// Older Silo versions show only the message, not the errors at each field.
	wrong := map[string]string{}
	var message []string
	if _, err := parseURL(entered.URL); err != nil {
		wrong["url"] = err.Error()
		message = append(message, err.Error()+".")
	}
	if entered.APIKey == "" {
		wrong["api_key"] = "Enter the API key"
		message = append(message, "Enter the API key. After changing the address, Silo needs it again.")
	}
	if len(wrong) > 0 {
		return &pluginv1.TestConfigurationResponse{Message: strings.Join(message, " "), FieldErrors: wrong}, nil
	}
	if _, err := entered.bans(ctx); err != nil {
		return &pluginv1.TestConfigurationResponse{Message: err.Error() + "."}, nil
	}
	return &pluginv1.TestConfigurationResponse{Ok: true}, nil
}

func main() {
	s := &server{}
	runtime.ServeManifestWithOptions(manifestJSON, version, runtime.CapabilityServers{HttpRoutes: s},
		runtime.WithConfigure(s.configure), runtime.WithConfigurationChecks(s))
}
