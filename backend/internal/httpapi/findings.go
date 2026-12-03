package httpapi

import (
	"net/http"
	"strings"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/radar/internal/store"
)

// findings answers GET /api/v1/findings?product=&level=&q=&resolved=1: the open findings (resolved ones too with
// resolved=1), by level rank, then newest first.
func (a *api) findings(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	lvl := qs.Get("level")
	if lvl != "" && store.LevelRank(lvl) == 0 {
		httpx.WriteError(w, http.StatusBadRequest, "level must be now, soon or watch")
		return
	}
	rd, ok := a.reader(w, r)
	if !ok {
		return
	}
	fs, err := a.d.Store.Findings(r.Context(), store.FindingQuery{ProductID: qs.Get("product"),
		IncludeResolved: qs.Get("resolved") == "1"})
	if err != nil {
		failed(w, r, err)
		return
	}
	q := strings.ToLower(strings.TrimSpace(qs.Get("q")))
	var keep []store.Finding
	for _, f := range fs {
		if lvl != "" && f.Level != lvl {
			continue
		}
		if q != "" {
			hit, err := rd.matches(f, q)
			if err != nil {
				failed(w, r, err)
				return
			}
			if !hit {
				continue
			}
		}
		keep = append(keep, f)
	}
	rows, err := rd.findingRows(keep)
	if err != nil {
		failed(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, FindingList{Findings: rows})
}
