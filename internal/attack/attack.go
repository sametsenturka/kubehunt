// Package attack holds the part of MITRE ATT&CK that is about containers, and
// writes layers for the ATT&CK Navigator. It has only the IDs and names of the
// techniques. LICENSE.txt is the license of that data.
package attack

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// The matrix comes from the STIX data that MITRE publishes at
// https://github.com/mitre-attack/attack-stix-data.
//
//go:embed matrix.json
var matrixFile []byte

// License is what MITRE asks to keep with its data.
//
//go:embed LICENSE.txt
var License string

// MatrixURL is the official page of the matrix.
const MatrixURL = "https://attack.mitre.org/matrices/enterprise/containers/"

// Tactic is one column of the matrix.
type Tactic struct {
	ID    string `json:"id"`
	Short string `json:"short"`
	Name  string `json:"name"`
}

// Technique is a technique or a sub-technique.
type Technique struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Tactics are the short names of the columns that show the technique.
	Tactics []string `json:"tactics"`
}

// Parent is the ID of the technique that a sub-technique belongs to.
func (technique Technique) Parent() string {
	parent, _, found := strings.Cut(technique.ID, ".")
	if !found {
		return ""
	}
	return parent
}

// URL is the official page of the technique.
func (technique Technique) URL() string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(technique.ID, ".", "/") + "/"
}

// Matrix has the techniques for containers in the order of their IDs, so a
// sub-technique follows its technique.
type Matrix struct {
	Version    string      `json:"version"`
	Tactics    []Tactic    `json:"tactics"`
	Techniques []Technique `json:"techniques"`
}

// Containers is the matrix that is part of the program.
var Containers = load()

func load() Matrix {
	var matrix Matrix
	if err := json.Unmarshal(matrixFile, &matrix); err != nil {
		panic(fmt.Sprintf("read the ATT&CK matrix: %v", err)) // The file is part of the program.
	}
	return matrix
}

// Major is the version the way MITRE names it, such as 20.
func (matrix Matrix) Major() string {
	major, _, _ := strings.Cut(matrix.Version, ".")
	return major
}

// Technique finds a technique by its ID.
func (matrix Matrix) Technique(id string) (Technique, bool) {
	index, found := slices.BinarySearchFunc(matrix.Techniques, id, func(item Technique, id string) int { return strings.Compare(item.ID, id) })
	if !found {
		return Technique{}, false
	}
	return matrix.Techniques[index], true
}
