package server

import (
	"fmt"

	debversion "github.com/knqyf263/go-deb-version"
	rpmversion "github.com/knqyf263/go-rpm-version"
)

var linuxPackageTypes = map[string]string{
	"debian": "deb",
	"fedora": "rpm",
}

// isLinuxVersionAffected reports whether installed is older than fixed,
// using each distro's own version-ordering rules (not semver).
func isLinuxVersionAffected(distroID, installed, fixed string) (bool, error) {
	switch linuxPackageTypes[distroID] {
	case "deb":
		iv, err := debversion.NewVersion(installed)
		if err != nil {
			return false, fmt.Errorf("parse installed version %q: %w", installed, err)
		}
		fv, err := debversion.NewVersion(fixed)
		if err != nil {
			return false, fmt.Errorf("parse fixed version %q: %w", fixed, err)
		}
		return iv.LessThan(fv), nil
	case "rpm":
		return rpmversion.NewVersion(installed).LessThan(rpmversion.NewVersion(fixed)), nil
	default:
		return false, fmt.Errorf("no version comparator for distro %q", distroID)
	}
}
