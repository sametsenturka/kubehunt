package ownership

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	// LargestTable and MostRows limit an ownership table.
	LargestTable = 10 << 20
	MostRows     = 50_000

	longestCell  = 253
	mostProblems = 100
)

// Columns are the columns of an ownership table.
var Columns = []string{"cluster", "namespace", "kind", "name", "team", "environment", "criticality"}

// Kinds are the kinds of objects that a row can name.
var Kinds = []string{"Cluster", "Namespace", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod", "Service", "Ingress", "ServiceAccount", "User", "Group", "Role", "ClusterRole", "Image", "Node"}

// Row says who owns the objects that it matches. An empty column matches
// everything.
type Row struct {
	Line                                                           int
	Cluster, Namespace, Kind, Name, Team, Environment, Criticality string
}

// Problem is what is wrong with one line of a file.
type Problem struct {
	Line int    `json:"line"`
	Text string `json:"text"`
}

// InvalidError lists the problems of a file. Total counts them all.
type InvalidError struct {
	Problems []Problem
	Total    int
}

func (invalid *InvalidError) Error() string {
	first := invalid.Problems[0]
	return fmt.Sprintf("line %d: %s", first.Line, first.Text)
}

func (invalid *InvalidError) add(line int, format string, values ...any) {
	invalid.Total++
	if len(invalid.Problems) < mostProblems {
		invalid.Problems = append(invalid.Problems, Problem{line, fmt.Sprintf(format, values...)})
	}
}

// key is cluster, namespace, kind, and name.
type key [4]string

// specific orders the combinations of filled columns: more of them first, and
// then the name before the namespace, the kind, and the cluster.
var specific = func() [][4]bool {
	numbers := make([]uint, 16)
	for index := range numbers {
		numbers[index] = uint(index)
	}
	slices.SortFunc(numbers, func(left, right uint) int {
		return cmp.Or(bits.OnesCount(right)-bits.OnesCount(left), cmp.Compare(right, left))
	})
	result := make([][4]bool, len(numbers))
	for index, number := range numbers {
		result[index] = [4]bool{number&1 != 0, number&4 != 0, number&2 != 0, number&8 != 0}
	}
	return result
}()

// Table is a list of owners. A nil table matches nothing.
type Table struct {
	Rows []Row
	keys map[key]int
	// used are the combinations of columns that a row fills.
	used [][4]bool
}

func (row Row) key() key { return key{row.Cluster, row.Namespace, row.Kind, row.Name} }

// matching calls a function for each row that fits an object, the most specific
// one first, until it returns false.
func (table *Table) matching(cluster string, resource domain.ResourceReference, visit func(row int) bool) {
	if table == nil {
		return
	}
	full := key{cluster, namespaceOf(resource), resource.Kind, resource.Name}
	for _, columns := range table.used {
		var wanted key
		for index, filled := range columns {
			if filled {
				wanted[index] = full[index]
			}
		}
		if row, found := table.keys[wanted]; found && wanted.fills(columns) && !visit(row) {
			return
		}
	}
}

func (key key) fills(columns [4]bool) bool {
	for index, filled := range columns {
		if filled && key[index] == "" {
			return false
		}
	}
	return true
}

// value reads a column from the most specific row that fills it.
func (table *Table) value(cluster string, resource domain.ResourceReference, column func(Row) string) string {
	result := ""
	table.matching(cluster, resource, func(row int) bool {
		result = column(table.Rows[row])
		return result == ""
	})
	return result
}

// Unused returns the rows that fit none of the objects.
func (table *Table) Unused(objects func(yield func(cluster string, resource domain.ResourceReference) bool)) []Row {
	fits := make([]bool, len(table.Rows))
	for cluster, resource := range objects {
		table.matching(cluster, resource, func(row int) bool {
			fits[row] = true
			return true
		})
	}
	var result []Row
	for index, row := range table.Rows {
		if !fits[index] {
			result = append(result, row)
		}
	}
	return result
}

// Parse reads a CSV file with a header line. It accepts commas and, as some
// spreadsheets write them, semicolons. The error is an *InvalidError if lines
// are wrong, and then the file must not be used at all.
func Parse(content []byte) (*Table, error) {
	if len(content) > LargestTable {
		return nil, fmt.Errorf("the file is larger than %d MB", LargestTable>>20)
	}
	content = bytes.TrimPrefix(content, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(content) {
		return nil, errors.New("the file is not UTF-8 text")
	}
	reader := csv.NewReader(bytes.NewReader(content))
	reader.FieldsPerRecord, reader.ReuseRecord = -1, true
	if header, _, _ := bytes.Cut(content, []byte("\n")); bytes.Count(header, []byte(";")) > bytes.Count(header, []byte(",")) {
		reader.Comma = ';'
	}
	header, err := reader.Read()
	if err != nil {
		return nil, errors.New("the file has no header line")
	}
	positions := make([]int, len(header))
	names := map[string]bool{}
	for index, name := range header {
		name = strings.ToLower(strings.TrimSpace(name))
		if positions[index] = slices.Index(Columns, name); positions[index] < 0 {
			return nil, &InvalidError{Problems: []Problem{{1, fmt.Sprintf("The column %q is unknown. Use %s.", name, strings.Join(Columns, ", "))}}, Total: 1}
		}
		if names[name] {
			return nil, &InvalidError{Problems: []Problem{{1, fmt.Sprintf("The column %q is there twice.", name)}}, Total: 1}
		}
		names[name] = true
	}
	table, invalid := &Table{keys: map[key]int{}}, &InvalidError{}
	used := map[[4]bool]bool{}
	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var wrong *csv.ParseError
			if errors.As(err, &wrong) {
				// The rest of the file cannot be read reliably.
				invalid.add(wrong.StartLine, "The quotation marks do not fit together.")
				break
			}
			return nil, err
		}
		line, _ := reader.FieldPos(0)
		if len(table.Rows) == MostRows {
			invalid.add(line, "The file has more than %d rows.", MostRows)
			break
		}
		row, problem := parseRow(record, positions)
		row.Line = line
		if before, twice := table.keys[row.key()]; problem == "" && twice {
			problem = fmt.Sprintf("Line %d already describes the same assets.", table.Rows[before].Line)
		}
		if problem != "" {
			invalid.add(line, "%s", problem)
			continue
		}
		table.keys[row.key()] = len(table.Rows)
		table.Rows = append(table.Rows, row)
		used[[4]bool{row.Cluster != "", row.Namespace != "", row.Kind != "", row.Name != ""}] = true
	}
	if invalid.Total > 0 {
		return nil, invalid
	}
	if len(table.Rows) == 0 {
		return nil, errors.New("the file has no rows")
	}
	for _, columns := range specific {
		if used[columns] {
			table.used = append(table.used, columns)
		}
	}
	return table, nil
}

func parseRow(record []string, positions []int) (row Row, problem string) {
	if len(record) != len(positions) {
		return row, fmt.Sprintf("The line has %d columns, and the header has %d.", len(record), len(positions))
	}
	var cells [7]string
	for index, text := range record {
		text = strings.TrimSpace(text)
		if len(text) > longestCell {
			return row, fmt.Sprintf("The %s is longer than %d characters.", Columns[positions[index]], longestCell)
		}
		if strings.ContainsFunc(text, unicode.IsControl) {
			return row, fmt.Sprintf("The %s contains a character that cannot be shown.", Columns[positions[index]])
		}
		cells[positions[index]] = strings.Clone(text)
	}
	row = Row{Cluster: cells[0], Namespace: cells[1], Kind: cells[2], Name: cells[3], Team: cells[4], Environment: cells[5], Criticality: strings.ToLower(cells[6])}
	if row.Kind != "" {
		index := slices.IndexFunc(Kinds, func(kind string) bool { return strings.EqualFold(kind, row.Kind) })
		if index < 0 {
			return row, fmt.Sprintf("The kind %q is unknown. Use one such as Deployment, Namespace, or Image.", row.Kind)
		}
		row.Kind = Kinds[index]
	}
	switch {
	case row.Team == "" && row.Environment == "" && row.Criticality == "":
		return row, "The line has no team, no environment, and no criticality."
	case len(row.Team) > longestTeam:
		return row, fmt.Sprintf("The team is longer than %d characters.", longestTeam)
	case row.Criticality != "" && !slices.Contains(Criticalities, row.Criticality):
		return row, fmt.Sprintf("The criticality %q is not critical, high, medium, or low.", row.Criticality)
	}
	return row, ""
}

// Tables remembers the last table, because reading it takes longer than using it.
type Tables struct {
	mutex sync.Mutex
	id    int64
	table *Table
}

// Settings prepares what the store knows about ownership. The function loads a
// table by its ID.
func (tables *Tables) Settings(known store.Ownership, load func(id int64) (store.OwnershipTable, error)) (Settings, error) {
	settings := Settings{Cluster: known.Cluster, Labels: known.Labels, Manual: known.Manual}
	if known.Table == 0 {
		return settings, nil
	}
	tables.mutex.Lock()
	defer tables.mutex.Unlock()
	if tables.id != known.Table {
		item, err := load(known.Table)
		if err != nil {
			return settings, err
		}
		table, err := Parse(item.Content)
		if err != nil {
			return settings, fmt.Errorf("read the ownership table: %w", err)
		}
		tables.id, tables.table = known.Table, table
	}
	settings.Table = tables.table
	return settings, nil
}

// Load returns the settings for a cluster inside a transaction.
func Load(tx *store.Tx, cluster string) (Settings, error) {
	known, err := tx.Ownership(cluster)
	if err != nil {
		return Settings{}, err
	}
	return new(Tables).Settings(known, tx.OwnershipTable)
}
