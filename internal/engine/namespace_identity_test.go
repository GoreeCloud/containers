package engine

import (
	"encoding/json"
	"testing"
)

func TestNetworkNamespaceIdentity(t *testing.T) {
	n, e := parseNetNamespace("net:[4026531992]")
	if e != nil || n != 4026531992 {
		t.Fatal(n, e)
	}
	for _, s := range []string{"user:[123]", "net:[0]", "net:[1]suffix", "net:[18446744073709551616]", "net:[01]"} {
		if _, e := parseNetNamespace(s); e == nil {
			t.Fatal("invalid identity admitted")
		}
	}
	n2, e := observedNetNamespace("/proc/self/ns/net")
	if e != nil || n2.inode == 0 {
		t.Fatal(e)
	}
	raw, e := json.Marshal(BoundNetworkObservation{Namespace: n2})
	if e != nil || string(raw) != "{\"interfaceCount\":0,\"loopbackOnly\":false}" {
		t.Fatal("private evidence exposed", e)
	}
}
