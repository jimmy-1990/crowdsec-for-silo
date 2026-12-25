package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func TestCatalog(t *testing.T) {
	manifest, err := os.ReadFile("../manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	out, err := catalog(manifest, "aaa  plugin-linux-amd64\nbbb  plugin-linux-arm64\n", "https://example.com/v1")
	if err != nil {
		t.Fatal(err)
	}

	// Read it the way Silo does.
	var got struct{ Plugins []release }
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Plugins) != 1 {
		t.Fatalf("got %d plugins, want 1", len(got.Plugins))
	}
	r := got.Plugins[0]
	want := &pluginv1.PluginManifest{}
	if err := protojson.Unmarshal(manifest, want); err != nil {
		t.Fatal(err)
	}
	want.Checksum = ""
	if !proto.Equal(r.Manifest, want) {
		t.Errorf("the manifest changed on the way:\n got %v\nwant %v", r.Manifest, want)
	}
	if b := r.Binaries["linux/arm64"]; b != (binary{"https://example.com/v1/plugin-linux-arm64", "bbb"}) {
		t.Errorf("linux/arm64 is %+v", b)
	}
	for _, p := range want.GetSupportedPlatforms() {
		if _, ok := r.Binaries[p.GetOs()+"/"+p.GetArch()]; !ok {
			t.Errorf("no file for %s/%s", p.GetOs(), p.GetArch())
		}
	}
}

func TestCatalogRefusesOtherFiles(t *testing.T) {
	if _, err := catalog([]byte("{}"), "aaa  something-else", ""); err == nil || !strings.Contains(err.Error(), "something-else") {
		t.Errorf("got %v", err)
	}
}
