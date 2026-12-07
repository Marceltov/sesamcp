package mail

import "testing"

func TestQuotedPrintableEscapesWhatIsNotPrintableASCII(t *testing.T) {
	if got := qp("Grüße =\n"); got != "Gr=C3=BC=C3=9Fe ==0A" {
		t.Fatalf("%q", got)
	}
}
