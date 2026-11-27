package effectiveip

import (
	"net/netip"
	"strconv"
	"testing"
)

func TestAllocatorAssignsEveryNodeFromEffectivePool(t *testing.T) {
	pool := netip.MustParsePrefix("100.127.0.0/29")
	a := NewAllocator(pool, nil)
	nodes := []Node{
		{ProfileID: "work", NodeID: "node-a", CanonicalIP: netip.MustParseAddr("100.64.0.1")},
		{ProfileID: "home", NodeID: "node-b", CanonicalIP: netip.MustParseAddr("100.64.0.1")},
		{ProfileID: "lab", NodeID: "node-c", CanonicalIP: netip.MustParseAddr("100.64.0.2")},
	}
	plan, err := a.Assign(nodes)
	if err != nil {
		t.Fatal(err)
	}
	gotA := plan.MustEffective(NodeKey{ProfileID: "work", NodeID: "node-a", CanonicalIP: nodes[0].CanonicalIP})
	gotB := plan.MustEffective(NodeKey{ProfileID: "home", NodeID: "node-b", CanonicalIP: nodes[1].CanonicalIP})
	gotC := plan.MustEffective(NodeKey{ProfileID: "lab", NodeID: "node-c", CanonicalIP: nodes[2].CanonicalIP})
	if gotA == gotB {
		t.Fatalf("conflicting canonical IPs received same effective IP: %v", gotA)
	}
	for _, got := range []netip.Addr{gotA, gotB, gotC} {
		if !pool.Contains(got) {
			t.Fatalf("effective IP %v is outside pool %v", got, pool)
		}
	}
	if gotA == gotC || gotB == gotC {
		t.Fatalf("effective IPs are not unique: %v %v %v", gotA, gotB, gotC)
	}
}

func TestAllocatorPreservesExistingLeases(t *testing.T) {
	canonical := netip.MustParseAddr("100.64.0.1")
	effective := netip.MustParseAddr("100.127.0.1")
	key := NodeKey{ProfileID: "work", NodeID: "node-a", CanonicalIP: canonical}
	a := NewAllocator(netip.MustParsePrefix("100.127.0.0/30"), []Lease{{NodeKey: key, EffectiveIP: effective}})
	plan, err := a.Assign([]Node{{ProfileID: key.ProfileID, NodeID: key.NodeID, CanonicalIP: canonical}})
	if err != nil {
		t.Fatal(err)
	}
	if got := plan.MustEffective(key); got != effective {
		t.Fatalf("effective IP changed across restart: got %v want %v", got, effective)
	}
}

func TestAllocatorDoesNotReuseSyntheticLeaseOutsidePool(t *testing.T) {
	canonical := netip.MustParseAddr("100.64.0.1")
	key := NodeKey{ProfileID: "work", NodeID: "node-a", CanonicalIP: canonical}
	allocator := NewAllocator(netip.MustParsePrefix("10.250.0.0/24"), []Lease{{
		NodeKey:     key,
		EffectiveIP: netip.MustParseAddr("100.127.0.1"),
	}})
	plan, err := allocator.Assign([]Node{{
		ProfileID: "work", NodeID: "node-a", CanonicalIP: canonical,
	}, {
		ProfileID: "home", NodeID: "node-b", CanonicalIP: canonical,
	}})
	if err != nil {
		t.Fatal(err)
	}
	pool := netip.MustParsePrefix("10.250.0.0/24")
	for _, lease := range plan.Leases {
		if !pool.Contains(lease.EffectiveIP) {
			t.Fatalf("effective IP %v is outside configured pool %v", lease.EffectiveIP, pool)
		}
	}
}

func TestAllocatorReportsPoolExhaustion(t *testing.T) {
	a := NewAllocator(netip.MustParsePrefix("100.127.0.0/32"), nil)
	_, err := a.Assign([]Node{
		{ProfileID: "a", NodeID: "n1", CanonicalIP: netip.MustParseAddr("100.64.0.1")},
		{ProfileID: "b", NodeID: "n2", CanonicalIP: netip.MustParseAddr("100.64.0.1")},
		{ProfileID: "c", NodeID: "n3", CanonicalIP: netip.MustParseAddr("100.64.0.1")},
	})
	if err == nil {
		t.Fatal("expected pool exhaustion error")
	}
}

func TestAllocatorDoesNotAssignReservedNATAddress(t *testing.T) {
	pool := netip.MustParsePrefix("10.250.0.0/30")
	natIP := netip.MustParseAddr("10.250.0.0")
	a := NewAllocator(pool, nil, natIP)
	plan, err := a.Assign([]Node{{ProfileID: "work", NodeID: "peer", CanonicalIP: netip.MustParseAddr("100.64.0.42")}})
	if err != nil {
		t.Fatal(err)
	}
	if got := plan.Leases[0].EffectiveIP; got == natIP || !pool.Contains(got) {
		t.Fatalf("peer effective IP = %v, want non-NAT address in %v", got, pool)
	}
}

func TestAllocatorRejectsSyntheticAddressFamilyMismatch(t *testing.T) {
	canonical := netip.MustParseAddr("fd7a:115c:a1e0::1")
	a := NewAllocator(netip.MustParsePrefix("100.127.0.0/24"), nil)
	_, err := a.Assign([]Node{
		{ProfileID: "a", NodeID: "n1", CanonicalIP: canonical},
		{ProfileID: "b", NodeID: "n2", CanonicalIP: canonical},
	})
	if err == nil {
		t.Fatal("expected address family mismatch error")
	}
}

func TestAllocatorWidensPoolWithoutRenumbering(t *testing.T) {
	oldPool := netip.MustParsePrefix("100.127.0.0/29")
	pool := netip.MustParsePrefix("100.127.0.0/28")
	reserved := []netip.Addr{netip.MustParseAddr("100.127.0.1"), netip.MustParseAddr("100.127.0.5")}
	nodes := make([]Node, 10)
	for i := range nodes {
		nodes[i] = Node{ProfileID: "work", NodeID: strconv.Itoa(i), CanonicalIP: netip.MustParseAddr("100.64.0.1")}
	}
	old, err := NewAllocator(oldPool, nil, reserved...).Assign(nodes[:6])
	if err != nil {
		t.Fatal(err)
	}
	plan, err := NewAllocator(pool, old.Leases, reserved...).Assign(nodes)
	if err != nil {
		t.Fatal(err)
	}
	for _, lease := range old.Leases {
		if got := plan.MustEffective(lease.NodeKey); got != lease.EffectiveIP {
			t.Fatalf("saved lease %v changed to %v", lease, got)
		}
	}
	for i, want := range []string{"100.127.0.8", "100.127.0.9", "100.127.0.10", "100.127.0.11"} {
		if got := plan.MustEffective(NodeKey(nodes[6+i])); got != netip.MustParseAddr(want) {
			t.Fatalf("new node %d got %v, want %v", 6+i, got, want)
		}
	}
}

func TestAllocatorFillsGapsAcrossAssignments(t *testing.T) {
	for _, prefix := range []string{"100.127.0.0/29", "fd6d:6e65:7400::/125"} {
		t.Run(prefix, func(t *testing.T) {
			pool := netip.MustParsePrefix(prefix)
			var ips []netip.Addr
			for ip := pool.Addr(); pool.Contains(ip); ip = ip.Next() {
				ips = append(ips, ip)
			}
			// An inactive saved lease and reservations leave gaps below and above it.
			saved := NodeKey{ProfileID: "home", NodeID: "saved", CanonicalIP: ips[0]}
			a := NewAllocator(pool, []Lease{{NodeKey: saved, EffectiveIP: ips[2]}}, ips[1], ips[5])
			for i, offset := range []int{0, 3, 4, 6, 7} {
				node := Node{ProfileID: "work", NodeID: strconv.Itoa(i), CanonicalIP: ips[0]}
				for range 2 { // Repeated assignment must not consume another address.
					plan, err := a.Assign([]Node{node})
					if err != nil {
						t.Fatal(err)
					}
					if got := plan.MustEffective(NodeKey(node)); got != ips[offset] {
						t.Fatalf("node %d got %v, want lowest free %v", i, got, ips[offset])
					}
				}
			}
			for range 2 {
				if _, err := a.Assign([]Node{{ProfileID: "work", NodeID: "overflow", CanonicalIP: ips[0]}}); err == nil {
					t.Fatal("exhausted pool accepted a new node")
				}
			}
			plan, err := a.Assign([]Node{Node(saved)})
			if err != nil || plan.MustEffective(saved) != ips[2] {
				t.Fatalf("saved lease unavailable after exhaustion: plan %v, error %v", plan, err)
			}
		})
	}
}

func TestAllocatorLastAddressDoesNotWrap(t *testing.T) {
	pool := netip.MustParsePrefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")
	a := NewAllocator(pool, nil)
	node := Node{ProfileID: "work", NodeID: "last", CanonicalIP: pool.Addr()}
	plan, err := a.Assign([]Node{node})
	if err != nil || plan.MustEffective(NodeKey(node)) != pool.Addr() {
		t.Fatalf("last address allocation: plan %v, error %v", plan, err)
	}
	if _, err := a.Assign([]Node{{ProfileID: "home", NodeID: "overflow", CanonicalIP: pool.Addr()}}); err == nil {
		t.Fatal("allocator wrapped after the final IPv6 address")
	}
}
