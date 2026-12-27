package web

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

func TestImagesAndPackages(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 3, &shop{name: "production", seed: 1}, &shop{name: "staging", seed: 2})
	admin := people["admin"]
	admin.enter(t)
	everything := store.ImageQuery{Access: store.Access{All: true}, Now: console.now()}
	images, err := console.database.Images(t.Context(), everything, store.Page{Sort: "severity", Limit: 1000})
	if err != nil || len(images) < 20 {
		t.Fatalf("%d images, %v", len(images), err)
	}
	var read, broken store.ClusterImage
	for _, item := range images {
		switch {
		case item.Error != "":
			broken = item
		case read.ID == 0:
			read = item
		}
	}
	if broken.Severity != store.SeverityNotAssessed || broken.Digest != "" {
		t.Errorf("an image that nobody could read is %q", broken.Severity)
	}
	if images[0].Rank < images[len(images)-1].Rank || read.Total == 0 || read.Uses == 0 {
		t.Errorf("the riskiest image is not first: %+v", read)
	}

	page := "/images/" + strconv.FormatInt(read.ID, 10)
	for path, want := range map[string]string{
		"/images": read.Reference, "/images?q=severity:not_assessed": "Not read", "/images?q=system:alpine*&sort=packages": "alpine 3.22", "/images?q=exploited:yes": "Known exploited",
		"/images?q=image:nothing": "No image matches", "/images?q=color:red": "color", "/images/suggest?field=severity": store.SeverityNotAssessed, "/images/suggest?field=system": "debian 12",
		page: "Bill of materials", "/images/" + strconv.FormatInt(broken.ID, 10): "could not read this image",
		"/packages": "openssl", "/packages?q=package:openssl+version:1.0.*": "openssl", "/packages?q=package:nothing": "No package matches", "/packages?sort=images&dir=up&page=2": "module-",
		"/packages/suggest?field=type": "npm", "/packages/package?type=Debian&name=openssl": "By version", "/vulnerabilities?cluster=production": "could not be assessed completely",
	} {
		if answer := admin.get(path); answer.Code != http.StatusOK || !strings.Contains(answer.Body.String(), want) {
			t.Errorf("%s = %d without %q", path, answer.Code, want)
		}
	}
	for path, want := range map[string]int{"/images/99999": 404, "/images/x": 404, "/images/suggest?field=pets": 404, "/packages/package?type=Debian&name=nothing": 404, page + "/sbom?format=word": 400, page + "/sbom?vulnerabilities=maybe": 400, "/images/" + strconv.FormatInt(broken.ID, 10) + "/sbom": 409} {
		if answer := admin.get(path); answer.Code != want {
			t.Errorf("%s = %d, want %d", path, answer.Code, want)
		}
	}

	for format, kind := range map[string]string{"cyclonedx": "application/vnd.cyclonedx+json", "spdx": "application/spdx+json"} {
		plain, full := admin.get(page+"/sbom?format="+format), admin.get(page+"/sbom?vulnerabilities=yes&format="+format)
		if plain.Header().Get("Content-Type") != kind || !json.Valid(plain.Body.Bytes()) || !strings.Contains(plain.Body.String(), read.Digest) {
			t.Errorf("%s is a broken document", format)
		}
		if strings.Contains(plain.Body.String(), "CVE-2026") || !strings.Contains(full.Body.String(), "CVE-2026") {
			t.Errorf("%s lists vulnerabilities at the wrong time", format)
		}
	}
}

// A person sees the images of the own namespaces, and no other workload of them.
func TestImagesStayInScope(t *testing.T) {
	console, _ := newAccounts(t, everyone)
	console.history(t, 3, &shop{name: "production", seed: 1})
	grant := store.Access{Grants: []store.Grant{{Namespaces: []string{"payments"}}}}
	mine := store.ImageQuery{Access: grant, Now: console.now()}
	all, err := console.database.Images(t.Context(), store.ImageQuery{Access: store.Access{All: true}}, store.Page{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	own, err := console.database.Images(t.Context(), mine, store.Page{Limit: 1000})
	if err != nil || len(own) == 0 || len(own) >= len(all) {
		t.Fatalf("%d of %d images, %v", len(own), len(all), err)
	}
	visible := map[int64]bool{}
	for _, item := range own {
		visible[item.ID] = true
		uses, err := console.database.ImageUses(t.Context(), item.ID, grant)
		if err != nil || len(uses) != item.Uses {
			t.Errorf("%d uses, want %d, %v", len(uses), item.Uses, err)
		}
		for _, use := range uses {
			if use.Namespace != "payments" {
				t.Errorf("%s is visible", use.Namespace)
			}
		}
	}
	for _, item := range all {
		if _, err := console.database.Image(t.Context(), item.ID, grant); (err == nil) != visible[item.ID] {
			t.Errorf("image %d: %v", item.ID, err)
		}
	}
	places, err := console.database.PackagePlaces(t.Context(), mine, "Debian", "openssl", 1000)
	if err != nil || len(places) == 0 {
		t.Fatalf("%d places, %v", len(places), err)
	}
	for _, item := range places {
		if !visible[item.ImageID] {
			t.Errorf("a package shows image %s", item.Image)
		}
	}
	// A negated condition must not open other namespaces.
	parsed, err := query.Parse(store.ImageSchema, "-namespace:payments")
	if err != nil {
		t.Fatal(err)
	}
	mine.Query = parsed
	if count, err := console.database.CountImages(t.Context(), mine); err != nil || count != 0 {
		t.Errorf("%d images outside of the namespace, %v", count, err)
	}
}
