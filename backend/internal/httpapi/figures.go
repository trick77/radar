package httpapi

import (
	"context"
	"slices"
	"time"

	"github.com/trick77/radar/internal/store"
)

// figureDays is how many UTC days the overview's figures go back, today included.
const figureDays = 30

// Figures are the overview's key figures the rest of its answer does not hold. Display only.
type Figures struct {
	Hosts HostFigures `json:"hosts"`
	// Open is how many findings were open on each of the last figureDays days, oldest first: the daily snapshot, today
	// what is open now. nil is a day without a snapshot. A snapshot goes with its product, so do its findings here.
	Open []*int `json:"open"`
	// Closed is how many findings closed on each of those days. One handed over to a successor did not close.
	Closed []int `json:"closed"`
	// ClosedMedianHours is how long the closed ones had been open in the median, nil when none closed.
	ClosedMedianHours *int `json:"closedMedianHours"`
}

// HostFigures are the enrolled hosts at a glance.
type HostFigures struct {
	Total int `json:"total"`
	// Reporting are those in state ok, as on the hosts page.
	Reporting int `json:"reporting"`
	// Containers are the ones last seen on the hosts, without those of dropped hosts.
	Containers int `json:"containers"`
}

// figures computes the key figures; open is how many findings are open now, exposure is the overview's.
func (a *api) figures(ctx context.Context, now time.Time, open int, exposure map[string][]ExposureRow) (Figures, error) {
	hosts, err := a.hostFigures(ctx, now)
	if err != nil {
		return Figures{}, err
	}
	today := now.UTC().Truncate(24 * time.Hour)
	first := today.AddDate(0, 0, 1-figureDays)
	snaps, err := a.d.Store.Snapshots(ctx, "", first.Format(time.DateOnly))
	if err != nil {
		return Figures{}, err
	}
	out := Figures{Hosts: hosts, Open: openPerDay(snaps, first, open), Closed: make([]int, figureDays)}
	var took []time.Duration
	for _, rows := range exposure {
		for _, r := range rows {
			if r.To == nil {
				continue
			}
			from, err := time.Parse(time.RFC3339, r.From)
			if err != nil {
				return Figures{}, err
			}
			to, err := time.Parse(time.RFC3339, *r.To)
			if err != nil {
				return Figures{}, err
			}
			if i := dayIndex(first, to); i >= 0 && i < figureDays {
				out.Closed[i]++
				took = append(took, to.Sub(from))
			}
		}
	}
	if len(took) > 0 {
		slices.Sort(took)
		mid := len(took) / 2
		median := took[mid]
		if len(took)%2 == 0 {
			median = (took[mid-1] + took[mid]) / 2
		}
		h := int(median.Hours())
		out.ClosedMedianHours = &h
	}
	return out, nil
}

func (a *api) hostFigures(ctx context.Context, now time.Time) (HostFigures, error) {
	hosts, err := a.d.Store.Hosts(ctx)
	if err != nil {
		return HostFigures{}, err
	}
	images, err := a.d.Store.HostImages(ctx, 0)
	if err != nil {
		return HostFigures{}, err
	}
	out := HostFigures{Total: len(hosts)}
	dropped := map[int64]bool{}
	for _, h := range hosts {
		switch hostState(h.LastSeen, now, a.dropAfter()) {
		case hostOK:
			out.Reporting++
		case hostDropped:
			dropped[h.ID] = true
		}
	}
	for _, im := range images {
		if !dropped[im.HostID] {
			out.Containers++
		}
	}
	return out, nil
}

// dayIndex is t's day counted from the day first, which is a midnight in UTC; negative before it.
func dayIndex(first, t time.Time) int {
	return int(t.UTC().Truncate(24*time.Hour).Sub(first) / (24 * time.Hour))
}

// openPerDay sums the snapshots per day from first on; the last day is open.
func openPerDay(snaps []store.Snapshot, first time.Time, open int) []*int {
	out := make([]*int, figureDays)
	for _, sn := range snaps {
		day, err := time.Parse(time.DateOnly, sn.Day)
		if err != nil {
			continue
		}
		i := dayIndex(first, day)
		if i < 0 || i >= figureDays {
			continue
		}
		if out[i] == nil {
			out[i] = new(int)
		}
		*out[i] += sn.Now + sn.Soon + sn.Watch
	}
	out[figureDays-1] = &open
	return out
}
