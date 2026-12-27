//go:build race

package store

// The race detector makes measurements useless.
func init() { raceDetector = true }
