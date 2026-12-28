// Package catalog lists the rules that come with KubeHunt.
package catalog

import (
	"slices"

	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/eks"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k01"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k02"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k03"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k04"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k05"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k06"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k07"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k08"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k09"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/k10"
)

// Rules returns every built-in rule in the order of its number.
func Rules() []rules.Rule {
	return slices.Concat(k01.Rules(), k02.Rules(), k03.Rules(), k04.Rules(), k05.Rules(), k06.Rules(), k07.Rules(), k08.Rules(), k09.Rules(), k10.Rules(), eks.Rules())
}
