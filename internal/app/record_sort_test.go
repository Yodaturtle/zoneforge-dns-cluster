package app

import "testing"

func TestManagedRecordViewsSortByNameThenType(t *testing.T) {
	sets := []managedRecordView{
		{Relative: "www", Type: "AAAA"},
		{Relative: "mail", Type: "MX"},
		{Relative: "@", Type: "SOA"},
		{Relative: "www", Type: "A"},
		{Relative: "@", Type: "NS"},
		{Relative: "Api", Type: "CNAME"},
	}

	sortManagedRecordViews(sets)

	want := []struct{ name, typ string }{
		{"@", "NS"},
		{"@", "SOA"},
		{"Api", "CNAME"},
		{"mail", "MX"},
		{"www", "A"},
		{"www", "AAAA"},
	}
	for i := range want {
		if sets[i].Relative != want[i].name || sets[i].Type != want[i].typ {
			t.Fatalf("position %d = %s/%s, want %s/%s", i, sets[i].Relative, sets[i].Type, want[i].name, want[i].typ)
		}
	}
}
