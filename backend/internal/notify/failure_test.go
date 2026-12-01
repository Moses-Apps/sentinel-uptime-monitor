package notify

import (
	"strings"
	"testing"
)

// A failed delivery must be visible to the caller of OnTransition (which
// surfaces it in the in-app feed), not only buried in notification_deliveries.
func TestFailureSummary(t *testing.T) {
	if err := failureSummary([]DeliveryResult{{Name: "a", Status: "delivered"}, {Name: "b", Status: "deduped"}, {Name: "c", Status: "skipped"}}); err != nil {
		t.Fatalf("no failure expected: %v", err)
	}
	err := failureSummary([]DeliveryResult{{Name: "Pager hook", Channel: "webhook", Status: "failed", Detail: "target address not allowed"}, {Name: "ok", Status: "delivered"}})
	if err == nil || !strings.Contains(err.Error(), "Pager hook") || !strings.Contains(err.Error(), "target address not allowed") {
		t.Fatalf("err = %v", err)
	}
}
