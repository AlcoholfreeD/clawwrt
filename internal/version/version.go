package version

import "fmt"

var (
	Version   = "0.1.0"
	BuildTime = "unknown"
	GitCommit = "unknown"
)

func PrintVersion() {
	fmt.Printf("ClawWRT version: %s\n", Version)
	fmt.Printf("Git commit:      %s\n", GitCommit)
	fmt.Printf("Build time:      %s\n", BuildTime)
}
