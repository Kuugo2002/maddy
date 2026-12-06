package pop3

import (
	"bytes"
	"strings"
	"testing"
)

func TestWriteMessage(t *testing.T) {
	// The first body line's CR and LF fall in separate reader fragments.
	longLine := "." + strings.Repeat("x", 4094)
	raw := "Subject: test\n\n" + longLine + "\r\n.\nlast"
	header := "Subject: test\r\n\r\n"

	for _, test := range []struct {
		name      string
		bodyLines int64
		canonical string
		stuffed   string
	}{
		{"header only", 0, header, header},
		{"one body line", 1, header + longLine + "\r\n", header + "." + longLine + "\r\n"},
		{"whole message", -1, header + longLine + "\r\n.\r\nlast\r\n", header + "." + longLine + "\r\n..\r\nlast\r\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var wire bytes.Buffer
			size, err := writeMessage(&wire, strings.NewReader(raw), test.bodyLines, true)
			if err != nil {
				t.Fatal(err)
			}
			if size != int64(len(test.canonical)) {
				t.Fatalf("got size %d, want %d", size, len(test.canonical))
			}
			if wire.String() != test.stuffed {
				t.Fatal("unexpected message on the wire")
			}

			wire.Reset()
			if _, err := writeMessage(&wire, strings.NewReader(raw), test.bodyLines, false); err != nil {
				t.Fatal(err)
			}
			if wire.String() != test.canonical {
				t.Fatal("unexpected message before dot-stuffing")
			}
		})
	}
}
