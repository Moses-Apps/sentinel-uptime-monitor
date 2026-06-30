package status

import (
	"testing"
	"time"
)

func TestAggregate(t *testing.T) {
	now := time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name string
		open []OpenOutage
		want Light
	}{
		{"no outages is green", nil, Green},
		{"empty slice is green", []OpenOutage{}, Green},
		{
			"a fresh outage is yellow",
			[]OpenOutage{{StartedAt: now.Add(-1 * time.Minute)}},
			Yellow,
		},
		{
			"just under threshold is yellow",
			[]OpenOutage{{StartedAt: now.Add(-RedThreshold + time.Second)}},
			Yellow,
		},
		{
			"exactly at threshold is red",
			[]OpenOutage{{StartedAt: now.Add(-RedThreshold)}},
			Red,
		},
		{
			"long outage is red",
			[]OpenOutage{{StartedAt: now.Add(-30 * time.Minute)}},
			Red,
		},
		{
			"one old among fresh is red",
			[]OpenOutage{
				{StartedAt: now.Add(-10 * time.Second)},
				{StartedAt: now.Add(-6 * time.Minute)},
				{StartedAt: now.Add(-30 * time.Second)},
			},
			Red,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Aggregate(tc.open, now); got != tc.want {
				t.Fatalf("Aggregate = %q, want %q", got, tc.want)
			}
		})
	}
}
