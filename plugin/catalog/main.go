// Command catalog prints the catalog file that people add to Silo as a plugin repository.
// Silo installs and updates the plugin from it.
//
//	catalog <manifest.json> <checksums.txt> <address of the release's files>
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

type binary struct {
	URL      string `json:"url"`
	Checksum string `json:"checksum"`
}

type release struct {
	Manifest     *pluginv1.PluginManifest `json:"manifest"`
	RepoURL      string                   `json:"repo_url"`
	ChecksumsURL string                   `json:"checksums_url"`
	Binaries     map[string]binary        `json:"binaries"`
}

func main() {
	if len(os.Args) != 4 {
		fail(fmt.Errorf("usage: catalog <manifest.json> <checksums.txt> <address>"))
	}
	manifest, err := os.ReadFile(os.Args[1])
	fail(err)
	checksums, err := os.ReadFile(os.Args[2])
	fail(err)
	out, err := catalog(manifest, string(checksums), os.Args[3])
	fail(err)
	fmt.Println(string(out))
}

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func catalog(manifestJSON []byte, checksums, address string) ([]byte, error) {
	manifest := &pluginv1.PluginManifest{}
	if err := protojson.Unmarshal(manifestJSON, manifest); err != nil {
		return nil, err
	}
	manifest.Checksum = "" // each file has its own, below
	r := release{
		Manifest:     manifest,
		RepoURL:      manifest.GetPresentation().GetHomepageUrl(),
		ChecksumsURL: address + "/checksums.txt",
		Binaries:     map[string]binary{},
	}
	for _, line := range strings.Split(strings.TrimSpace(checksums), "\n") {
		sum, name, ok := strings.Cut(line, "  ")
		platform, isPlugin := strings.CutPrefix(name, "plugin-")
		if !ok || !isPlugin {
			return nil, fmt.Errorf("unexpected line in the checksums: %q", line)
		}
		r.Binaries[strings.Replace(platform, "-", "/", 1)] = binary{address + "/" + name, sum}
	}
	// Silo reads the catalog with encoding/json, not protojson: it wants enums as numbers.
	return json.MarshalIndent(map[string][]release{"plugins": {r}}, "", "  ")
}
