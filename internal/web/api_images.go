package web

import (
	"net/http"
	"strconv"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// imageRoutes are the addresses for images and what they are made of.
var imageRoutes = []route{
	{http.MethodGet, "images", auth.View, "", (*visit).apiImages},
	{http.MethodGet, "images/{id}", auth.View, "", (*visit).apiImage},
	{http.MethodGet, "images/{id}/sbom", auth.View, "", (*visit).handleImageSBOM},
	{http.MethodGet, "packages", auth.View, "", (*visit).apiPackages},
	{http.MethodGet, "packages/places", auth.View, "", (*visit).apiPackagePlaces},
}

// contentsPage reads the parameters that both lists have. One more row than the
// page holds shows if there is a next one.
func (visit *visit) contentsPage(schema *query.Schema) (store.ImageQuery, store.Page, error) {
	var none store.ImageQuery
	if err := visit.known("q", "sort", "order", "limit", "cursor"); err != nil {
		return none, store.Page{}, err
	}
	values := visit.r.URL.Query()
	size, err := visit.pageSize()
	if err != nil {
		return none, store.Page{}, err
	}
	offset, err := visit.numberCursor()
	if err != nil {
		return none, store.Page{}, err
	}
	selected, err := query.Parse(schema, values.Get("q"))
	if err != nil {
		return none, store.Page{}, err
	}
	page := store.Page{Sort: values.Get("sort"), Ascending: values.Get("order") == "asc", Limit: size + 1, Offset: int(offset)}
	if page.Sort == "" {
		page.Sort = "severity"
	} else if field := schema.Field(page.Sort); field == nil || !field.Sort {
		return none, store.Page{}, refuse(http.StatusBadRequest, "The list cannot be sorted by %q.", page.Sort)
	}
	return visit.contentsQuery(selected), page, nil
}

// contentsAnswer cuts the extra row off and names the next page.
func contentsAnswer[T any](items []T, page store.Page) list {
	answer := list{Data: items}
	if len(items) == page.Limit {
		answer.Data, answer.Next = items[:page.Limit-1], strconv.Itoa(page.Offset+page.Limit-1)
	}
	return answer
}

func (visit *visit) apiImages() error {
	selected, page, err := visit.contentsPage(store.ImageSchema)
	if err != nil {
		return err
	}
	items, err := visit.database.Images(visit.ctx(), selected, page)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, contentsAnswer(items, page))
}

func (visit *visit) apiPackages() error {
	selected, page, err := visit.contentsPage(store.PackageSchema)
	if err != nil {
		return err
	}
	items, err := visit.database.Packages(visit.ctx(), selected, page)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, contentsAnswer(items, page))
}

type sentImage struct {
	store.ClusterImage
	UsedBy []store.ImageUse   `json:"used_by"`
	Layers []sentLayer        `json:"layers"`
	Parts  []domain.Component `json:"components"`
}

type sentLayer struct {
	domain.ImageLayer
	Unknown bool `json:"unknown"`
}

func (visit *visit) apiImage() error {
	if err := visit.known(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	item, err := visit.database.Image(visit.ctx(), id, visit.access())
	if err != nil {
		return err
	}
	answer := sentImage{ClusterImage: item, Layers: []sentLayer{}, Parts: []domain.Component{}}
	if answer.UsedBy, err = visit.database.ImageUses(visit.ctx(), id, visit.access()); err != nil {
		return err
	}
	if item.Digest != "" {
		contents, err := visit.database.ImageContents(visit.ctx(), item.Digest)
		if err != nil {
			return err
		}
		answer.Parts = append(answer.Parts, contents.Components...)
		for _, layer := range contents.Layers {
			answer.Layers = append(answer.Layers, sentLayer{layer, layer.Unknown()})
		}
	}
	return visit.json(http.StatusOK, answer)
}

func (visit *visit) apiPackagePlaces() error {
	if err := visit.known("type", "name"); err != nil {
		return err
	}
	values := visit.r.URL.Query()
	if values.Get("type") == "" || values.Get("name") == "" {
		return refuse(http.StatusBadRequest, "Name the type and the name of a package.")
	}
	places, err := visit.database.PackagePlaces(visit.ctx(), visit.contentsQuery(query.Query{}), values.Get("type"), values.Get("name"), maximumPage)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: places})
}
