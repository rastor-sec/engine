package ci

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

// repoRoot resolves the repository root from the package directory.
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func readYAML(t *testing.T, path string, into any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := yaml.Unmarshal(data, into); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}

func TestCIWorkflow(t *testing.T) {
	var workflow struct {
		On   map[string]any `yaml:"on"`
		Jobs map[string]any `yaml:"jobs"`
	}
	readYAML(t, filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"), &workflow)
	for _, job := range []string{"test", "docker"} {
		if _, ok := workflow.Jobs[job]; !ok {
			t.Errorf("CI workflow is missing the %q job", job)
		}
	}
}

func TestReleaseWorkflow(t *testing.T) {
	var workflow struct {
		On struct {
			Push struct {
				Tags []string `yaml:"tags"`
			} `yaml:"push"`
		} `yaml:"on"`
		Jobs map[string]any `yaml:"jobs"`
	}
	readYAML(t, filepath.Join(repoRoot(t), ".github", "workflows", "release.yml"), &workflow)
	if len(workflow.On.Push.Tags) == 0 {
		t.Error("release workflow must trigger on version tags")
	}
	if _, ok := workflow.Jobs["goreleaser"]; !ok {
		t.Error("release workflow is missing the goreleaser job")
	}
}

func TestGoReleaserConfig(t *testing.T) {
	var config struct {
		Version int `yaml:"version"`
		Builds  []struct {
			Main string `yaml:"main"`
			Goos []string `yaml:"goos"`
		} `yaml:"builds"`
	}
	readYAML(t, filepath.Join(repoRoot(t), ".goreleaser.yml"), &config)
	if config.Version != 2 {
		t.Errorf("goreleaser config version = %d, want 2", config.Version)
	}
	if len(config.Builds) == 0 || config.Builds[0].Main != "./cmd/appsec-engine" {
		t.Fatalf("unexpected builds: %+v", config.Builds)
	}
	if len(config.Builds[0].Goos) == 0 {
		t.Error("builds must target at least one OS")
	}
}

func TestDockerfileTargetsStaticBinary(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	for _, want := range []string{"CGO_ENABLED=0", "ENTRYPOINT", "nonroot"} {
		if !contains(content, want) {
			t.Errorf("Dockerfile is missing %q", want)
		}
	}
}

func contains(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0)
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
