package protocol

const (
	DiscoverPort = 9876
)

const (
	Discover = "DISCOVER"
	Welcome  = "WELCOME"
	AppInfo  = "APPINFO"
)

type App struct {
	Name    string
	Version string
	// Source is the dpkg source package name (Debian/Ubuntu only - their
	// security trackers are keyed by source package, not the installed
	// binary package name, which can differ). Empty on other platforms.
	Source string
}
