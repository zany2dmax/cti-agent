package supplier

import "os"

// The tests read mail from a sender domain listed in
// FLEET_UNAUTHENTICATED_SENDERS and so write audit events. They must not write
// to the real trail or print every event.
func init() {
	_ = os.Setenv("AUDIT_DIR", "off")
	// AUDIT_DIR=off is refused inside a systemd unit (INVOCATION_ID set); a test
	// run from a unit or a CI service must still not write to the real trail.
	_ = os.Unsetenv("INVOCATION_ID")
}
