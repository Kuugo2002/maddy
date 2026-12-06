//go:build integration && cgo && !nosqlite3

package tests_test

import (
	"crypto/tls"
	"fmt"
	"io"
	"testing"

	"github.com/foxcpp/maddy/tests"
	"github.com/stretchr/testify/require"
)

func TestPOP3Endpoint(tt *testing.T) {
	tt.Parallel()
	t := tests.NewT(tt)
	t.AllowFDSharing()
	t.DNS(nil)
	t.Port("imap")
	t.Port("pop3")
	t.Port("pop3s")
	t.Config(`
		hostname maddy.test
		tls self_signed

		storage.imapsql test_store {
			driver sqlite3
			dsn imapsql.db
		}
		auth.pass_table test_auth {
			table static {
				entry "user" "bcrypt:$2a$10$E.AuCH3oYbaRrETXfXwc0.4jRAQBbanpZiCfudsJz9bHzLr/qj6ti"
			}
		}
		imap {env:TEST_ENDPOINT_imap} {
			tls off
			auth &test_auth
			storage &test_store
		}
		pop3 {env:TEST_ENDPOINT_pop3} {env:TEST_TLS_ENDPOINT_pop3s} {
			auth &test_auth
			auth_map email_localpart
			storage &test_store
			storage_map email_localpart
		}
	`)
	t.Run(1)
	defer t.Close()

	imap := t.Conn("imap")
	defer imap.MustClose()
	imap.ExpectPattern(`\* OK *`)
	imap.Writeln(". LOGIN user 123")
	imap.ExpectPattern(". OK *")

	first := "Subject: first\r\n\r\n.dot\r\nlast"
	second := "Subject: second\r\n\r\nsecond\r\n"
	imap.Writeln(fmt.Sprintf(". APPEND INBOX {%d}", len(first)))
	imap.ExpectPattern("+ *")
	imap.Write(first + "\r\n")
	imap.ExpectPattern(". OK *")
	imap.Writeln(fmt.Sprintf(". APPEND INBOX (\\Deleted) {%d}", len(second)))
	imap.ExpectPattern("+ *")
	imap.Write(second + "\r\n")
	imap.ExpectPattern(". OK *")
	imap.Writeln(". CREATE Archive")
	imap.ExpectPattern(". OK *")
	imap.Writeln(". SELECT INBOX")
	for i := 0; i < 7; i++ {
		imap.ExpectPattern(`\* *`)
	}
	imap.ExpectPattern(". OK *")
	imap.Writeln(". COPY 1 Archive")
	imap.ExpectPattern(". OK *")
	imap.Writeln(". UNSELECT")
	imap.ExpectPattern(". OK *")

	pop := t.Conn("pop3")
	defer pop.MustClose()
	pop.ExpectPattern("+OK *")
	pop.Writeln("CAPA")
	pop.ExpectPattern("+OK *")
	pop.Expect("TOP")
	pop.Expect("UIDL")
	pop.Expect("STLS")
	pop.Expect(".")
	pop.Writeln("USER user@maddy.test")
	pop.Expect("-ERR TLS required")
	pop.Writeln("STLS")
	pop.ExpectPattern("+OK *")
	pop.TLS()
	pop.Writeln("CAPA")
	pop.ExpectPattern("+OK *")
	pop.Expect("TOP")
	pop.Expect("UIDL")
	pop.Expect("USER")
	pop.Expect(".")
	pop.Writeln("USER user@maddy.test")
	pop.ExpectPattern("+OK *")
	pop.Writeln("PASS wrong")
	pop.Expect("-ERR authentication failed")
	pop.Writeln("PASS 123")
	pop.Expect("-ERR send USER first")
	pop.Writeln("USER user@maddy.test")
	pop.ExpectPattern("+OK *")
	pop.Writeln("PASS 123")
	pop.ExpectPattern("+OK *")

	secure := t.Conn("pop3s")
	defer secure.MustClose()
	secure.TLS()
	secure.ExpectPattern("+OK *")
	secure.Writeln("USER user@other.test")
	secure.ExpectPattern("+OK *")
	secure.Writeln("PASS 123")
	secure.Expect("-ERR maildrop unavailable")

	firstSize := len(first) + len("\r\n")
	pop.Writeln("STAT")
	pop.Expect(fmt.Sprintf("+OK 2 %d", firstSize+len(second)))
	pop.Writeln("LIST")
	pop.ExpectPattern("+OK *")
	pop.Expect(fmt.Sprintf("1 %d", firstSize))
	pop.Expect(fmt.Sprintf("2 %d", len(second)))
	pop.Expect(".")
	pop.Writeln("UIDL")
	pop.ExpectPattern("+OK *")
	pop.ExpectPattern("1 *")
	secondUID := pop.ExpectPattern("2 *")[2:]
	pop.Expect(".")
	pop.Writeln("TOP 1 0")
	pop.ExpectPattern("+OK *")
	pop.Expect("Subject: first")
	pop.Expect("")
	pop.Expect(".")
	pop.Writeln("TOP 1 1")
	pop.ExpectPattern("+OK *")
	pop.Expect("Subject: first")
	pop.Expect("")
	pop.Expect("..dot")
	pop.Expect(".")
	pop.Writeln("RETR 1")
	pop.ExpectPattern("+OK *")
	pop.Expect("Subject: first")
	pop.Expect("")
	pop.Expect("..dot")
	pop.Expect("last")
	pop.Expect(".")

	pop.Writeln("DELE 1")
	pop.ExpectPattern("+OK *")
	pop.Writeln("RETR 1")
	pop.Expect("-ERR no such message")
	pop.Writeln("STAT")
	pop.Expect(fmt.Sprintf("+OK 1 %d", len(second)))
	pop.Writeln("RSET")
	pop.Expect("+OK")
	pop.Writeln("LIST 1")
	pop.Expect(fmt.Sprintf("+OK 1 %d", firstSize))
	pop.Writeln("DELE 1")
	pop.ExpectPattern("+OK *")
	require.NoError(tt, pop.Conn.(*tls.Conn).CloseWrite())
	pop.AllowIOErr(true)
	_, err := pop.Readln()
	require.ErrorIs(tt, err, io.EOF)

	secure.Writeln("USER user@other.test")
	secure.ExpectPattern("+OK *")
	secure.Writeln("PASS 123")
	secure.ExpectPattern("+OK *")
	secure.Writeln("STAT")
	secure.Expect(fmt.Sprintf("+OK 2 %d", firstSize+len(second)))
	secure.Writeln("DELE 1")
	secure.ExpectPattern("+OK *")
	secure.Writeln("QUIT invalid")
	secure.Expect("-ERR unexpected argument")
	secure.Writeln("QUIT")
	secure.ExpectPattern("+OK *")
	secure.AllowIOErr(true)
	_, err = secure.Readln()
	require.ErrorIs(tt, err, io.EOF)

	imap.Writeln(". STATUS Trash (MESSAGES)")
	imap.Expect(`* STATUS "Trash" (MESSAGES 1)`)
	imap.ExpectPattern(". OK *")
	imap.Writeln(". SELECT Archive")
	for i := 0; i < 7; i++ {
		imap.ExpectPattern(`\* *`)
	}
	imap.ExpectPattern(". OK *")
	imap.Writeln(". FETCH 1 BODY.PEEK[]")
	imap.ExpectPattern(`\* 1 FETCH (BODY\[\] {*}`)
	imap.Expect("Subject: first")
	imap.Expect("")
	imap.Expect(".dot")
	imap.Expect("last)")
	imap.ExpectPattern(". OK *")

	remaining := t.Conn("pop3s")
	defer remaining.MustClose()
	remaining.TLS()
	remaining.ExpectPattern("+OK *")
	remaining.Writeln("USER user@maddy.test")
	remaining.ExpectPattern("+OK *")
	remaining.Writeln("PASS 123")
	remaining.ExpectPattern("+OK *")
	remaining.Writeln("UIDL 1")
	remaining.Expect("+OK 1 " + secondUID)
	remaining.Writeln("DELE 1")
	remaining.ExpectPattern("+OK *")
	remaining.Writeln("LIST")
	remaining.ExpectPattern("+OK *")
	remaining.Expect(".")
	remaining.Writeln("QUIT")
	remaining.ExpectPattern("+OK *")
}
