package config

import "testing"

func TestTheKBCacheDefaultsToTheFleetStateFolder(t *testing.T) {
	t.Setenv("QUALYS_KB_CACHE", "")
	t.Setenv("FLEET_HOME", "/srv/fleet")
	if got := defaultKBCache(); got != "/srv/fleet/state/qualys_kb_cache.json" {
		t.Fatalf("with FLEET_HOME: %q", got)
	}
	t.Setenv("FLEET_HOME", "")
	if got := defaultKBCache(); got != "./qualys_kb_cache.json" {
		t.Fatalf("without FLEET_HOME: %q", got)
	}
}
