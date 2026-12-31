//go:build unix

package main

import (
	"strings"
	"testing"
	"time"
)

// Each part of tshare calls a computer something else; it is one line all the
// same, and two that share a name stay two.
func TestComputersAreOneList(t *testing.T) {
	was := computerSources
	defer func() { computerSources = was }()
	now := time.Now()
	part := func(does string) computerPart { return computerPart{Does: does} }
	computerSources = []func() []computerRow{
		func() []computerRow { // copies: by its name on the tailnet
			return []computerRow{{Names: []string{"studio"}, Seen: now, Here: true, Part: part("copies")}}
		},
		func() []computerRow { // Syncthing: by its ID
			return []computerRow{{ID: "ME", Names: []string{"desk"}, Self: true, Part: part("syncs")},
				{ID: "S1", Names: []string{"Studio.local"}, Part: part("syncs")},
				{ID: "L1", Names: []string{"MacBook Pro"}, Part: part("syncs")}, {ID: "L2", Names: []string{"MacBook-Pro"}, Part: part("syncs")}}
		},
		func() []computerRow { // iPhone apps: by its hostname, and its ID
			return []computerRow{{ID: "L2", Names: []string{"MacBook-Pro"}, Seen: now.Add(-time.Hour), Part: part("signs")}, {Names: []string{"x"}, Self: true, Part: part("signs")}}
		},
	}
	var got []string
	for _, c := range computers() {
		var does []string
		for _, p := range c.Parts {
			does = append(does, p.Does)
		}
		got = append(got, c.id+" "+c.when()+": "+strings.Join(does, "+"))
	}
	want := "ME this one: syncs+signs | L1 not heard of yet: syncs | L2 last seen 1h0m ago: syncs+signs | S1 in touch: syncs+copies"
	if s := strings.Join(got, " | "); s != want {
		t.Errorf("got  %s\nwant %s", s, want)
	}
}
