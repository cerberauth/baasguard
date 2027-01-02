package cmd

import "testing"

func TestScanIsMarkedAsGivingAVerdict(t *testing.T) {
	root := NewRootCmd("test", "none", "today")

	for _, command := range root.Commands() {
		if got, want := command.Annotations["argvio.verdict"] == "1", command.Name() == "scan"; got != want {
			t.Errorf("%s: marked = %v, want %v", command.Name(), got, want)
		}
	}
}
