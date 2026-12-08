package ci

import (
	"os"
	"path/filepath"
	"strings"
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
	if _, ok := workflow.Jobs["docker"]; !ok {
		t.Error("release workflow is missing the docker image job")
	}
}

func TestGoReleaserConfig(t *testing.T) {
	var config struct {
		Version int `yaml:"version"`
		Builds  []struct {
			Main string   `yaml:"main"`
			Goos []string `yaml:"goos"`
		} `yaml:"builds"`
		Archives []struct {
			Files []string `yaml:"files"`
		} `yaml:"archives"`
	}
	readYAML(t, filepath.Join(repoRoot(t), ".goreleaser.yml"), &config)
	if config.Version != 2 {
		t.Errorf("goreleaser config version = %d, want 2", config.Version)
	}
	if len(config.Builds) == 0 || config.Builds[0].Main != "./cmd/rastor" {
		t.Fatalf("unexpected builds: %+v", config.Builds)
	}
	if len(config.Builds[0].Goos) == 0 {
		t.Error("builds must target at least one OS")
	}
	if len(config.Archives) == 0 {
		t.Fatal("release archives are not configured")
	}
	found := false
	for _, file := range config.Archives[0].Files {
		if file == "TRADEMARK.md" {
			found = true
		}
	}
	if !found {
		t.Error("release archives must include TRADEMARK.md")
	}
}

func TestLicenseAndBrandDocs(t *testing.T) {
	root := repoRoot(t)
	for _, name := range []string{"LICENSE", "TRADEMARK.md", "docs/OPEN-CORE.md", "docs/SAAS.md"} {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			t.Errorf("missing %s: %v", name, err)
		}
	}
	license, err := os.ReadFile(filepath.Join(root, "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(license), "MIT License") {
		t.Error("LICENSE must remain the MIT license")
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

func TestActionManifest(t *testing.T) {
	var action struct {
		Name   string         `yaml:"name"`
		Inputs map[string]any `yaml:"inputs"`
		Runs   struct {
			Using string           `yaml:"using"`
			Steps []map[string]any `yaml:"steps"`
		} `yaml:"runs"`
	}
	readYAML(t, filepath.Join(repoRoot(t), "action.yml"), &action)
	if action.Runs.Using != "composite" {
		t.Fatalf("action must be composite, got %q", action.Runs.Using)
	}
	if len(action.Runs.Steps) < 3 {
		t.Fatalf("composite action needs install, scan and upload steps: %d", len(action.Runs.Steps))
	}
	install := action.Runs.Steps[0]
	installRun, _ := install["run"].(string)
	if !strings.Contains(installRun, "Authorization: Bearer") {
		t.Error("the install step must authenticate the latest-release lookup")
	}
	installEnv, _ := install["env"].(map[string]any)
	if installEnv["GH_TOKEN"] == nil {
		t.Error("the install step must pass GH_TOKEN to avoid GitHub API rate limits")
	}
	for _, input := range []string{"path", "policy", "baseline", "sarif-file", "upload-sarif"} {
		if _, ok := action.Inputs[input]; !ok {
			t.Errorf("action is missing the %q input", input)
		}
	}
	if len(action.Runs.Steps) > 0 {
		last := action.Runs.Steps[len(action.Runs.Steps)-1]
		if _, ok := last["uses"]; !ok {
			t.Error("last step must upload SARIF with a uses action")
		}
		if condition, _ := last["if"].(string); !strings.Contains(condition, "always()") {
			t.Error("SARIF upload must run even when the gate fails (if: always())")
		}
	}
}

func TestSelfScanWorkflow(t *testing.T) {
	var workflow struct {
		Jobs map[string]struct {
			Steps []map[string]any `yaml:"steps"`
		} `yaml:"jobs"`
	}
	readYAML(t, filepath.Join(repoRoot(t), ".github", "workflows", "appsec-self-scan.yml"), &workflow)
	job, ok := workflow.Jobs["scan"]
	if !ok {
		t.Fatal("self-scan workflow is missing the scan job")
	}
	found := false
	for _, step := range job.Steps {
		if step["uses"] == "./" {
			found = true
		}
	}
	if !found {
		t.Error("self-scan workflow must use the local action")
	}
}

func TestPolicyFile(t *testing.T) {
	var policy struct {
		Version int      `yaml:"version"`
		FailOn  []string `yaml:"fail_on"`
	}
	readYAML(t, filepath.Join(repoRoot(t), ".rastor.yml"), &policy)
	if policy.Version != 1 || len(policy.FailOn) == 0 {
		t.Fatalf("policy: %+v", policy)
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
