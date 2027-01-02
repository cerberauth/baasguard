package cmd

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestScanFailsWhenNoBackendAnswers(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	answering := httptest.NewServer(http.NotFoundHandler())
	defer answering.Close()

	for name, c := range map[string]struct {
		host        string
		unreachable bool
	}{
		"unreachable": {closed.URL, true},
		"answering":   {answering.URL, false},
	} {
		t.Run(name, func(t *testing.T) {
			command := newScanCommand()
			args := []string{"--project-id", "demo-project", "--database-url", c.host, "--severity-threshold", "10", "--quiet"}
			for _, flag := range []string{"--firestore-host", "--auth-host", "--securetoken-host", "--storage-host", "--remoteconfig-host", "--functions-host"} {
				args = append(args, flag, c.host)
			}
			command.SetArgs(args)
			command.SetOut(io.Discard)
			command.SetErr(io.Discard)

			err := command.Execute()

			if errors.Is(err, errUnreachable) != c.unreachable {
				t.Errorf("err = %v, want unreachable %v", err, c.unreachable)
			}
		})
	}
}
