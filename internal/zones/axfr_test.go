package zones

import (
	"reflect"
	"testing"
)

func TestAxfrACLAddsMasks(t *testing.T) {
	got := axfrACL([]string{"198.51.100.7", "2001:db8::1"})
	want := []string{"198.51.100.7/32", "2001:db8::1/128"}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("axfrACL = %v, want %v", got, want)
	}
}

func TestAxfrACLKeepsExistingNetworks(t *testing.T) {
	got := axfrACL([]string{"198.51.100.0/24"})

	if len(got) != 1 || got[0] != "198.51.100.0/24" {
		t.Errorf("axfrACL = %v, a network should stay unchanged", got)
	}
}

func TestAxfrACLSkipsNames(t *testing.T) {
	// The ACL compares addresses. A name in it would have no effect and fake
	// a permission that does not exist.
	got := axfrACL([]string{"ns2.example.org", "198.51.100.7"})

	if len(got) != 1 || got[0] != "198.51.100.7/32" {
		t.Errorf("axfrACL = %v, a name does not belong in the list", got)
	}
}

func TestAxfrACLSkipsEmpty(t *testing.T) {
	if got := axfrACL([]string{"", "   "}); len(got) != 0 {
		t.Errorf("axfrACL = %v, want empty", got)
	}
}
