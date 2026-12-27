//go:build race

package history

// The race detector makes measurements useless.
func init() { raceDetector = true }
