package server

import (
	"regexp"
	"strconv"
)

var versionSegmentPattern = regexp.MustCompile(`\d+`)

func versionSegments(v string) []int {
	matches := versionSegmentPattern.FindAllString(v, -1)
	segments := make([]int, len(matches))
	for i, m := range matches {
		n, _ := strconv.Atoi(m)
		segments[i] = n
	}
	return segments
}

// compareVersions returns -1 if a < b, 1 if a > b, 0 if equal
func compareVersions(a, b string) int {
	segA := versionSegments(a)
	segB := versionSegments(b)

	n := len(segA)
	if len(segB) > n {
		n = len(segB)
	}

	for i := 0; i < n; i++ {
		var x, y int
		if i < len(segA) {
			x = segA[i]
		}
		if i < len(segB) {
			y = segB[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func isVersionAffected(installed, exactVersion, startIncluding, startExcluding, endIncluding, endExcluding string) bool {
	if exactVersion != "" {
		return compareVersions(installed, exactVersion) == 0
	}
	if startIncluding != "" && compareVersions(installed, startIncluding) < 0 {
		return false
	}
	if startExcluding != "" && compareVersions(installed, startExcluding) <= 0 {
		return false
	}
	if endIncluding != "" && compareVersions(installed, endIncluding) > 0 {
		return false
	}
	if endExcluding != "" && compareVersions(installed, endExcluding) >= 0 {
		return false
	}
	return true
}
