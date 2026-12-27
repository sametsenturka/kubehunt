package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/version"
)

// SeverityNone marks something without a known vulnerability, and
// SeverityNotAssessed something that nobody could check completely.
const (
	SeverityNone        = "none"
	SeverityNotAssessed = "not_assessed"
)

var worstNames = append(slices.Clone(severityNames), string(domain.SeverityUnknown), SeverityNotAssessed, SeverityNone)

// ClusterImage is an image that workloads of a cluster use.
type ClusterImage struct {
	ID        int64  `json:"id"`
	ClusterID string `json:"cluster_id"`
	Cluster   string `json:"cluster"`
	Reference string `json:"reference"`
	// Referenced is the digest that the nodes name, and Digest the one of the
	// manifest that KubeHunt read.
	Referenced  string         `json:"referenced_digest,omitempty"`
	Digest      string         `json:"digest,omitempty"`
	System      string         `json:"system"`
	Packages    int            `json:"packages"`
	Severity    string         `json:"severity"`
	Rank        int            `json:"-"`
	Risk        int            `json:"risk"`
	Counts      map[string]int `json:"vulnerabilities_by_severity"`
	Total       int            `json:"vulnerabilities"`
	Exploited   bool           `json:"known_exploited"`
	Error       string         `json:"error,omitempty"`
	NotAssessed []string       `json:"not_assessed"`
	ScannedAt   time.Time      `json:"scanned_at"`
	// Uses counts the workloads that the person may see.
	Uses int `json:"workloads"`
}

// ImageUse is one workload with the image.
type ImageUse struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Team      string `json:"team"`
}

// ImagePackage says what a scan knows about one component.
type ImagePackage struct {
	Severity        domain.Severity
	Vulnerabilities int
	Exploited       bool
}

// ScannedImage is what a scan saves about an image.
type ScannedImage struct {
	ClusterImage
	Contents *domain.ImageInventory
	// Packages has an entry for each affected component, by its position.
	Affected map[int]ImagePackage
	UsedBy   []ImageUse
}

// SaveImages replaces the images of a cluster. Partial is set if the scan could
// not read all workloads, so that a missing one proves nothing.
func (tx *Tx) SaveImages(cluster string, scope []string, partial bool, images []ScannedImage) error {
	if !partial {
		conditions := conditions{}
		conditions.add("image_id IN (SELECT id FROM cluster_images WHERE cluster_id = ?)", cluster)
		conditions.in("namespace", scope)
		where, arguments := conditions.where()
		if err := tx.exec(`DELETE FROM image_uses`+where, arguments...); err != nil {
			return err
		}
	}
	written := map[string]bool{}
	for _, image := range images {
		if image.Contents != nil && !written[image.Contents.Digest] {
			written[image.Contents.Digest] = true
			if err := tx.saveContents(image); err != nil {
				return err
			}
		}
		var digest any
		if image.Contents != nil {
			digest = image.Contents.Digest
		}
		var id int64
		if err := tx.one(`INSERT INTO cluster_images (cluster_id, reference, referenced, digest, system, packages, severity, severity_rank, risk, counts, vulnerabilities, exploited, error, not_assessed, scanned_at)
 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
 ON CONFLICT (cluster_id, reference, referenced) DO UPDATE SET digest = excluded.digest, system = excluded.system, packages = excluded.packages, severity = excluded.severity, severity_rank = excluded.severity_rank, risk = excluded.risk,
 counts = excluded.counts, vulnerabilities = excluded.vulnerabilities, exploited = excluded.exploited, error = excluded.error, not_assessed = excluded.not_assessed, scanned_at = excluded.scanned_at RETURNING id`,
			[]any{cluster, image.Reference, image.Referenced, digest, image.System, image.ClusterImage.Packages, image.Severity, image.Rank, image.Risk, encode(image.Counts), image.Total, image.Exploited, image.Error, list(image.NotAssessed), millis(tx.Now)}, &id); err != nil {
			return err
		}
		for _, use := range image.UsedBy {
			if err := tx.exec(`INSERT INTO image_uses (image_id, namespace, kind, name, team) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET team = excluded.team`, id, use.Namespace, use.Kind, use.Name, use.Team); err != nil {
				return err
			}
		}
	}
	return errors.Join(
		tx.exec(`DELETE FROM cluster_images WHERE cluster_id = ? AND id NOT IN (SELECT image_id FROM image_uses)`, cluster),
		tx.exec(`DELETE FROM image_contents WHERE digest NOT IN (SELECT digest FROM cluster_images WHERE digest IS NOT NULL)`),
	)
}

// saveContents writes the packages only once for each digest, because the same
// digest always has the same content.
func (tx *Tx) saveContents(image ScannedImage) error {
	contents := image.Contents
	var tool string
	err := tx.one(`SELECT tool FROM image_contents WHERE digest = ?`, []any{contents.Digest}, &tool)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if tool != version.Version {
		if err := errors.Join(
			tx.exec(`DELETE FROM image_packages WHERE digest = ?`, contents.Digest),
			tx.exec(`INSERT INTO image_contents (digest, system, release, layers, not_assessed, tool, read_at) VALUES (?, ?, ?, ?, ?, ?, ?)
 ON CONFLICT (digest) DO UPDATE SET system = excluded.system, release = excluded.release, layers = excluded.layers, not_assessed = excluded.not_assessed, tool = excluded.tool, read_at = excluded.read_at`,
				contents.Digest, contents.System, contents.Release, encode(contents.Layers), list(contents.NotAssessed), version.Version, millis(tx.Now)),
		); err != nil {
			return err
		}
		for _, item := range contents.Components {
			if err := tx.exec(`INSERT INTO image_packages (digest, ecosystem, name, version, source, source_version, purl, path) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				contents.Digest, item.Ecosystem, item.Name, item.Version, item.Source, item.SourceVersion, item.PURL, item.Path); err != nil {
				return err
			}
		}
	}
	if err := tx.exec(`UPDATE image_packages SET severity = ?, severity_rank = -1, vulnerabilities = 0, exploited = 0 WHERE digest = ? AND severity <> ?`, SeverityNone, contents.Digest, SeverityNone); err != nil {
		return err
	}
	for _, ecosystem := range contents.Unmatched {
		if err := tx.exec(`UPDATE image_packages SET severity = ?, severity_rank = 0 WHERE digest = ? AND ecosystem = ?`, SeverityNotAssessed, contents.Digest, ecosystem); err != nil {
			return err
		}
	}
	for position, known := range image.Affected {
		item := contents.Components[position]
		if err := tx.exec(`UPDATE image_packages SET severity = ?, severity_rank = ?, vulnerabilities = ?, exploited = ? WHERE digest = ? AND purl = ? AND path = ?`,
			string(known.Severity), known.Severity.Rank(), known.Vulnerabilities, known.Exploited, contents.Digest, item.PURL, item.Path); err != nil {
			return err
		}
	}
	return nil
}

const usedIn = `EXISTS (SELECT 1 FROM image_uses u WHERE u.image_id = i.id AND %s)`

// ImageSchema lists the fields of images.
var ImageSchema = &query.Schema{
	Name: "images",
	Text: []string{"i.reference", "i.digest", "i.referenced"},
	Fields: []query.Field{
		{Name: "severity", Label: "Highest risk", Help: "The worst known vulnerability. It is none without one, and not_assessed if there is none but KubeHunt could not check everything.", Type: query.Severity, Column: "i.severity", RankColumn: "i.severity_rank", SortColumn: "(i.severity_rank * 1000 + i.risk)", Facet: true, Sort: true, Values: worstNames},
		{Name: "system", Label: "System", Help: "The distribution in the image, such as debian 12.", Column: "i.system", Facet: true, Sort: true},
		{Name: "exploited", Alias: "kev", Label: "Known exploited", Help: "Whether a vulnerability is in the KEV catalog.", Type: query.Bool, Column: "i.exploited", Facet: true, Values: []string{"yes", "no"}},
		{Name: "cluster", Label: "Cluster", Help: "The name of the cluster.", Column: "c.name", Facet: true, Sort: true},
		{Name: "image", Label: "Image", Help: "The reference of the image.", Column: "i.reference", Sort: true},
		{Name: "namespace", Label: "Namespace", Help: "A namespace with a workload that uses the image.", Column: "u.namespace", Within: usedIn},
		{Name: "workload", Label: "Workload", Help: "The name of a workload that uses the image.", Column: "u.name", Within: usedIn},
		{Name: "team", Label: "Team", Help: "The owner of a workload that uses the image.", Column: "u.team", Within: usedIn},
		{Name: "packages", Label: "Packages", Help: "How many packages are in the image.", Type: query.Number, Column: "i.packages", Sort: true},
		{Name: "vulnerabilities", Label: "Vulnerabilities", Help: "How many known vulnerabilities the image has.", Type: query.Number, Column: "i.vulnerabilities", Sort: true},
		{Name: "risk", Label: "Risk", Help: "The highest priority of a vulnerability, from 0 to 100.", Type: query.Number, Column: "i.risk", Sort: true},
	},
}

// PackageSchema lists the fields of packages.
var PackageSchema = &query.Schema{
	Name: "packages",
	Text: []string{"p.name", "p.source", "p.purl"},
	Fields: []query.Field{
		{Name: "severity", Label: "Highest risk", Help: "The worst known vulnerability of the package, none, or not_assessed without advisory data.", Type: query.Severity, Column: "p.severity", RankColumn: "p.severity_rank", SortColumn: "MAX(p.severity_rank)", Facet: true, Sort: true, Values: worstNames},
		{Name: "type", Label: "Type", Help: "Where the package comes from, such as Debian or npm.", Column: "p.ecosystem", Facet: true, Sort: true},
		{Name: "exploited", Alias: "kev", Label: "Known exploited", Help: "Whether a vulnerability is in the KEV catalog.", Type: query.Bool, Column: "p.exploited", Facet: true, Values: []string{"yes", "no"}},
		{Name: "system", Label: "System", Help: "The distribution in the image, such as debian 12.", Column: "i.system", Facet: true},
		{Name: "cluster", Label: "Cluster", Help: "The name of the cluster.", Column: "c.name", Facet: true},
		{Name: "package", Label: "Package", Help: "The name of the package.", Column: "p.name", Sort: true},
		{Name: "source", Label: "Source package", Help: "The source package, if it has another name.", Column: "p.source"},
		{Name: "version", Label: "Version", Help: "The installed version. Use * for a part, such as 1.1.*", Column: "p.version"},
		{Name: "purl", Label: "Package URL", Help: "The package URL.", Column: "p.purl"},
		{Name: "path", Label: "Path", Help: "The file with the package list.", Column: "p.path"},
		{Name: "image", Label: "Image", Help: "The reference of an image with the package.", Column: "i.reference"},
		{Name: "namespace", Label: "Namespace", Help: "A namespace with a workload that uses the image.", Column: "u.namespace", Within: usedIn},
		{Name: "team", Label: "Team", Help: "The owner of a workload that uses the image.", Column: "u.team", Within: usedIn},
		// These sort the groups of the list. Aggregates cannot be conditions.
		{Name: "images", Label: "Images", Type: query.Number, Column: "0", SortColumn: "COUNT(DISTINCT i.id)", Sort: true, Hidden: true},
		{Name: "versions", Label: "Versions", Type: query.Number, Column: "0", SortColumn: "COUNT(DISTINCT p.version)", Sort: true, Hidden: true},
	},
}

// ImageQuery selects images, or the packages in them.
type ImageQuery struct {
	Query   query.Query
	Access  Access
	Cluster string
	Now     time.Time
}

func visibleUse(access Access) (string, []any) {
	var inner conditions
	inner.add("u.image_id = i.id")
	inner.access(access, "u.namespace", "u.team")
	where, arguments := inner.where()
	return `(SELECT COUNT(*) FROM image_uses u` + where + `)`, arguments
}

func (selection ImageQuery) conditions() conditions {
	var conditions conditions
	if selection.Cluster != "" {
		conditions.add("i.cluster_id = ?", selection.Cluster)
	}
	if !selection.Access.All {
		uses, arguments := visibleUse(selection.Access)
		conditions.add(uses+" > 0", arguments...)
	}
	if !selection.Query.Empty() {
		expression, arguments := selection.Query.SQL(selection.Now)
		conditions.add(expression, arguments...)
	}
	return conditions
}

const (
	imageTables   = ` FROM cluster_images i JOIN clusters c ON c.id = i.cluster_id`
	packageTables = imageTables + ` JOIN image_packages p ON p.digest = i.digest`
	imageColumns  = `i.id, i.cluster_id, c.name, i.reference, i.referenced, COALESCE(i.digest, ''), i.system, i.packages, i.severity, i.severity_rank, i.risk, i.counts, i.vulnerabilities, i.exploited, i.error, i.not_assessed, i.scanned_at`
)

func (item *ClusterImage) targets() []any {
	return []any{&item.ID, &item.ClusterID, &item.Cluster, &item.Reference, &item.Referenced, &item.Digest, &item.System, &item.Packages, &item.Severity, &item.Rank, &item.Risk, document{&item.Counts}, &item.Total, &item.Exploited, &item.Error, document{&item.NotAssessed}, instant{&item.ScannedAt}, &item.Uses}
}

// order returns the sort expression of a field, which is never a text from outside.
func order(schema *query.Schema, page Page, fallback string) string {
	column, direction := fallback, " DESC"
	if field := schema.Field(page.Sort); field != nil && field.Sort {
		column = field.Column
		if field.SortColumn != "" {
			column = field.SortColumn
		}
	}
	if page.Ascending {
		direction = " ASC"
	}
	return ` ORDER BY ` + column + direction
}

// Images returns one page.
func (store *Store) Images(ctx context.Context, selection ImageQuery, page Page) ([]ClusterImage, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	uses, arguments := visibleUse(selection.Access)
	conditions := selection.conditions()
	where, more := conditions.where()
	arguments = append(append(arguments, more...), limit(page.Limit), page.Offset)
	return store.images(ctx, `SELECT `+imageColumns+`, `+uses+imageTables+where+order(ImageSchema, page, "i.id")+`, i.id LIMIT ? OFFSET ?`, arguments...)
}

func (store *Store) images(ctx context.Context, statement string, arguments ...any) ([]ClusterImage, error) {
	items := []ClusterImage{}
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item ClusterImage
		err := rows.Scan(item.targets()...)
		items = append(items, item)
		return err
	}, statement, arguments...)
}

// Image returns one image that the person may see.
func (store *Store) Image(ctx context.Context, id int64, access Access) (ClusterImage, error) {
	uses, arguments := visibleUse(access)
	conditions := ImageQuery{Access: access}.conditions()
	conditions.add("i.id = ?", id)
	where, more := conditions.where()
	var item ClusterImage
	return item, store.one(ctx, `SELECT `+imageColumns+`, `+uses+imageTables+where, append(arguments, more...), item.targets()...)
}

// ImageUses lists the workloads with an image that the person may see.
func (store *Store) ImageUses(ctx context.Context, id int64, access Access) ([]ImageUse, error) {
	var conditions conditions
	conditions.add("u.image_id = ?", id)
	conditions.access(access, "u.namespace", "u.team")
	where, arguments := conditions.where()
	items := []ImageUse{}
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item ImageUse
		err := rows.Scan(&item.Namespace, &item.Kind, &item.Name, &item.Team)
		items = append(items, item)
		return err
	}, `SELECT u.namespace, u.kind, u.name, u.team FROM image_uses u`+where+` ORDER BY 1, 2, 3`, arguments...)
}

// ImageContents returns what an image is made of.
func (store *Store) ImageContents(ctx context.Context, digest string) (*domain.ImageInventory, error) {
	result := &domain.ImageInventory{Digest: digest}
	if err := store.one(ctx, `SELECT system, release, layers, not_assessed FROM image_contents WHERE digest = ?`, []any{digest}, &result.System, &result.Release, document{&result.Layers}, document{&result.NotAssessed}); err != nil {
		return nil, err
	}
	return result, store.query(ctx, func(rows *sql.Rows) error {
		var item domain.Component
		err := rows.Scan(&item.Ecosystem, &item.Name, &item.Version, &item.Source, &item.SourceVersion, &item.PURL, &item.Path)
		result.Components = append(result.Components, item)
		return err
	}, `SELECT ecosystem, name, version, source, source_version, purl, path FROM image_packages WHERE digest = ? ORDER BY id`, digest)
}

func (store *Store) CountImages(ctx context.Context, selection ImageQuery) (int, error) {
	conditions := selection.conditions()
	where, arguments := conditions.where()
	var count int
	return count, store.one(ctx, `SELECT COUNT(*)`+imageTables+where, arguments, &count)
}

// ImageFacet counts the values of a field among the images that match.
func (store *Store) ImageFacet(ctx context.Context, selection ImageQuery, name string) ([]Count, error) {
	return store.imageFacet(ctx, selection, ImageSchema, name, "COUNT(*)", imageTables)
}

// PackageFacet counts the packages for each value, and each package once.
func (store *Store) PackageFacet(ctx context.Context, selection ImageQuery, name string) ([]Count, error) {
	return store.imageFacet(ctx, selection, PackageSchema, name, onePackage, packageTables)
}

const onePackage = `COUNT(DISTINCT p.ecosystem || char(31) || p.name)`

func (store *Store) imageFacet(ctx context.Context, selection ImageQuery, schema *query.Schema, name, total, tables string) ([]Count, error) {
	field := schema.Field(name)
	if field == nil || !field.Facet {
		return nil, fmt.Errorf("the field %q has no facet: %w", name, ErrNotFound)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conditions := selection.conditions()
	where, arguments := conditions.where()
	counts, err := store.counts(ctx, `SELECT `+facetColumn(field)+`, `+total+` AS total`+tables+where+` GROUP BY 1 ORDER BY total DESC, 1 LIMIT ?`, append(arguments, facetValues)...)
	if len(field.Values) > 0 {
		slices.SortStableFunc(counts, func(left, right Count) int {
			return slices.Index(field.Values, left.Value) - slices.Index(field.Values, right.Value)
		})
	}
	return counts, err
}

// Package is one package in all of its versions.
type Package struct {
	Ecosystem string `json:"type"`
	Name      string `json:"name"`
	Versions  int    `json:"versions"`
	// Affected counts the versions with a known vulnerability.
	Affected  int    `json:"affected_versions"`
	Images    int    `json:"images"`
	Severity  string `json:"severity"`
	Exploited bool   `json:"known_exploited"`
	// Version is empty if there are several.
	Version string `json:"version,omitempty"`
}

// Packages returns one page of packages, each with its versions together.
func (store *Store) Packages(ctx context.Context, selection ImageQuery, page Page) ([]Package, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conditions := selection.conditions()
	where, arguments := conditions.where()
	items := []Package{}
	// With one MAX in the statement, SQLite takes the severity from its row.
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item Package
		var rank int
		err := rows.Scan(&item.Ecosystem, &item.Name, &item.Versions, &item.Images, &item.Affected, &item.Exploited, &item.Version, &item.Severity, &rank)
		if item.Versions > 1 {
			item.Version = ""
		}
		items = append(items, item)
		return err
	}, `SELECT p.ecosystem, p.name, COUNT(DISTINCT p.version), COUNT(DISTINCT i.id), COUNT(DISTINCT CASE WHEN p.vulnerabilities > 0 THEN p.version END), SUM(p.exploited) > 0, p.version, p.severity, MAX(p.severity_rank)`+packageTables+where+
		` GROUP BY p.ecosystem, p.name`+order(PackageSchema, page, "MAX(p.severity_rank)")+`, COUNT(DISTINCT i.id) DESC, p.name, p.ecosystem LIMIT ? OFFSET ?`, append(arguments, limit(page.Limit), page.Offset)...)
}

// PackageVersion is a version of a package with everything that the charts and
// the filters count.
type PackageVersion struct {
	Ecosystem, Name, Version, Severity, System, Cluster string

	Exploited bool
}

// PackageVersions reads them in one go, because to count each filter by itself
// is slow with many images.
func (store *Store) PackageVersions(ctx context.Context, selection ImageQuery) ([]PackageVersion, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conditions := selection.conditions()
	where, arguments := conditions.where()
	var items []PackageVersion
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item PackageVersion
		err := rows.Scan(&item.Ecosystem, &item.Name, &item.Version, &item.Severity, &item.System, &item.Cluster, &item.Exploited)
		items = append(items, item)
		return err
	}, `SELECT DISTINCT p.ecosystem, p.name, p.version, p.severity, i.system, c.name, p.exploited`+packageTables+where, arguments...)
}

// PackagePlace is one version of a package in one image.
type PackagePlace struct {
	Version         string `json:"version"`
	Severity        string `json:"severity"`
	Vulnerabilities int    `json:"vulnerabilities"`
	Path            string `json:"path"`
	PURL            string `json:"purl"`
	ImageID         int64  `json:"image_id"`
	Image           string `json:"image"`
	Cluster         string `json:"cluster"`
	Uses            int    `json:"workloads"`
}

// PackagePlaces lists the images with a package.
func (store *Store) PackagePlaces(ctx context.Context, selection ImageQuery, ecosystem, name string, most int) ([]PackagePlace, error) {
	uses, arguments := visibleUse(selection.Access)
	conditions := selection.conditions()
	conditions.add("p.ecosystem = ? AND p.name = ?", ecosystem, name)
	where, more := conditions.where()
	items := []PackagePlace{}
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item PackagePlace
		err := rows.Scan(&item.Version, &item.Severity, &item.Vulnerabilities, &item.Path, &item.PURL, &item.ImageID, &item.Image, &item.Cluster, &item.Uses)
		items = append(items, item)
		return err
	}, `SELECT p.version, p.severity, p.vulnerabilities, p.path, p.purl, i.id, i.reference, c.name, `+uses+packageTables+where+` ORDER BY p.severity_rank DESC, p.version, i.reference, p.path, i.id LIMIT ?`, append(append(arguments, more...), most)...)
}
