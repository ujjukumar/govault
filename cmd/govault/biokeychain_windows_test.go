//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestHelloNameIsStableAndAccountScoped(t *testing.T) {
	name := helloName("acct-1")
	if name != helloName("acct-1") {
		t.Fatal("helloName is not stable")
	}
	if name == helloName("acct-2") {
		t.Fatal("two accounts share a key name")
	}
	if !strings.HasPrefix(name, helloKeyPrefix) || len(name) != len(helloKeyPrefix)+32 {
		t.Fatalf("helloName = %q, want prefix %q and 32 hex digits", name, helloKeyPrefix)
	}
	for _, r := range name[len(helloKeyPrefix):] {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			t.Fatalf("helloName = %q has non-hex %q after the prefix", name, r)
		}
	}
}

func TestHelloStatusMapsCNGErrors(t *testing.T) {
	cancelled := uint32(nteUserCancelled)
	if err := helloStatus("decrypt", int32(cancelled)); err != errUserCanceled {
		t.Fatalf("cancel = %v, want errUserCanceled", err)
	}
	missing := uint32(nteNotFound)
	if err := helloStatus("open", int32(missing)); err != errItemNotFound {
		t.Fatalf("missing key = %v, want errItemNotFound", err)
	}
	if !helloMissing(int32(missing)) {
		t.Fatal("helloMissing(nteNotFound) = false")
	}
	if helloMissing(0) {
		t.Fatal("helloMissing(0) = true")
	}
}
