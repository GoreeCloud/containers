package engine

import (
	"strings"
	"testing"
)

func TestParseBoundNetwork(t *testing.T) {
	header := "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
	row := func(name string) string { return name + ":" + strings.Repeat(" 0", 16) + "\n" }
	r, e := parseNetDevices(header + row("lo"))
	if e != nil || !r.LoopbackOnly || r.InterfaceCount != 1 {
		t.Fatal(r, e)
	}
	r, e = parseNetDevices(header + row("lo") + row("veth0"))
	if e != nil || r.LoopbackOnly || r.InterfaceCount != 2 {
		t.Fatal(r, e)
	}
	for _, bad := range []string{header + row("lo") + row("lo"), header + row("eth0"), header + "lo: 1\n", header + row("lo/evil"), header + row("lo") + strings.Repeat(row("bad"), 260)} {
		if _, e := parseNetDevices(bad); e == nil {
			t.Fatal("unsafe interface data accepted")
		}
	}
}
