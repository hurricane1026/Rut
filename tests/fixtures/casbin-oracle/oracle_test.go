package main

import (
	"github.com/casbin/casbin/v2"
	"testing"
)

func TestPinnedDomainModel(t *testing.T) {
	const base = "../../../examples/casbin/"
	cases := []struct {
		sub, dom, obj, act string
		v1, v2             bool
	}{
		{"alice", "tenant-a", "report", "read", true, false},
		{"carol", "tenant-a", "report", "read", false, false},
		{"unknown", "tenant-a", "report", "read", false, false},
		{"alice", "tenant-b", "report", "read", false, false},
		{"bob", "tenant-b", "report", "read", true, true},
		{"dave", "tenant-a", "report", "write", true, true},
		{"alice", "tenant-a", "report", "write", false, false},
		{"alice", "tenant-a", "other", "read", false, false},
	}
	for _, v := range []int{1, 2} {
		file := "policy-v1.csv"
		if v == 2 {
			file = "policy-v2.csv"
		}
		e, err := casbin.NewEnforcer(base+"model.conf", base+file)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cases {
			actual, err := e.Enforce(c.sub, c.dom, c.obj, c.act)
			if err != nil {
				t.Fatal(err)
			}
			expected := c.v1
			if v == 2 {
				expected = c.v2
			}
			if actual != expected {
				t.Fatalf("v%d: %+v: got %v", v, c, actual)
			}
		}
	}
}
