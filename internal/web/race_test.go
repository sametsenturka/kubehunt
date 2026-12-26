//go:build race

package web

// The race detector makes measurements useless.
func init() { raceDetector = true }
