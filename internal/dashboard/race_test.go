//go:build race

package dashboard

// The race detector makes measurements useless.
func init() { raceDetector = true }
