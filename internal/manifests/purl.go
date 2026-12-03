package manifests

import (
	"strings"

	"github.com/rastor-sec/engine/internal/model"
)

// PURL builds the package URL for a dependency.
//
// The format follows the package-url specification: pkg:<type>/<namespace>/<name>@<version>.
// npm scoped packages encode their scope as %40 (e.g. pkg:npm/%40angular/core@17.0.0).
func PURL(eco model.Ecosystem, name, version string) string {
	base := "pkg:" + purlType(eco) + "/" + purlName(eco, name)
	if version != "" {
		base += "@" + version
	}
	return base
}

func purlType(eco model.Ecosystem) string {
	switch eco {
	case model.EcosystemNPM:
		return "npm"
	case model.EcosystemGo:
		return "golang"
	case model.EcosystemPyPI:
		return "pypi"
	}
	return strings.ToLower(string(eco))
}

func purlName(eco model.Ecosystem, name string) string {
	switch eco {
	case model.EcosystemNPM:
		// Scoped npm packages: "@scope/name" -> "%40scope/name".
		return strings.ReplaceAll(name, "@", "%40")
	case model.EcosystemPyPI:
		// PyPI names are case-insensitive and normalized with dashes.
		return strings.ToLower(name)
	}
	return name
}
