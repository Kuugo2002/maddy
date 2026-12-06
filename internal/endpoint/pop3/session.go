package pop3

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/backend"
)

const (
	maxCommandLength = 255
	idleTimeout      = 10 * time.Minute
	writeTimeout     = time.Minute
)

type session struct {
	endpoint *Endpoint
	conn     net.Conn
	reader   *bufio.Reader
	writer   *textproto.Writer
	secure   bool
	username string

	user     backend.User
	key      *maildropKey
	mailbox  backend.MoveMailbox
	validity uint32
	messages []message
}

func (e *Endpoint) serve(conn net.Conn, implicitTLS bool) {
	s := &session{endpoint: e, conn: conn}
	defer func() {
		if s.secure {
			_ = s.conn.Close()
		}
	}()
	defer s.closeMaildrop()
	if implicitTLS && s.startTLS() != nil {
		return
	}
	s.resetBuffers()
	if s.conn.SetWriteDeadline(time.Now().Add(writeTimeout)) != nil ||
		s.writer.PrintfLine("+OK Maddy POP3 ready") != nil {
		return
	}
	for {
		if s.conn.SetReadDeadline(time.Now().Add(idleTimeout)) != nil {
			return
		}
		raw, err := s.reader.ReadSlice('\n')
		if err != nil {
			return
		}
		if s.conn.SetWriteDeadline(time.Now().Add(writeTimeout)) != nil {
			return
		}
		if len(raw) > maxCommandLength || !bytes.HasSuffix(raw, []byte("\r\n")) {
			_ = s.writer.PrintfLine("-ERR invalid command line")
			return
		}
		line := raw[:len(raw)-2]
		if bytes.IndexFunc(line, func(r rune) bool { return r < ' ' || r == 0x7f }) >= 0 {
			_ = s.writer.PrintfLine("-ERR invalid command line")
			return
		}
		command, arg, hasArg := strings.Cut(string(line), " ")
		stop, err := s.command(strings.ToUpper(command), arg, hasArg)
		if stop || err != nil {
			return
		}
	}
}

func (s *session) resetBuffers() {
	s.reader = bufio.NewReaderSize(s.conn, 512)
	s.writer = textproto.NewWriter(bufio.NewWriter(s.conn))
}

func (s *session) startTLS() error {
	conn := tls.Server(s.conn, s.endpoint.tlsConfig)
	if err := conn.SetDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	if err := conn.Handshake(); err != nil {
		return err
	}
	s.conn, s.secure = conn, true
	s.username = ""
	return nil
}

func (s *session) command(command, arg string, hasArg bool) (stop bool, err error) {
	if command != "PASS" {
		s.username = ""
	}
	switch command {
	case "CAPA", "QUIT", "STLS", "STAT", "NOOP", "RSET":
		if hasArg {
			return false, s.writer.PrintfLine("-ERR unexpected argument")
		}
	case "USER", "PASS", "RETR", "DELE", "TOP":
		if arg == "" {
			s.username = ""
			return false, s.writer.PrintfLine("-ERR missing argument")
		}
	case "LIST", "UIDL":
		if hasArg && arg == "" {
			return false, s.writer.PrintfLine("-ERR missing argument")
		}
	}

	switch command {
	case "CAPA":
		return false, s.capabilities()
	case "QUIT":
		if err := s.commitDeletes(); err != nil {
			s.endpoint.log.Error("failed to remove POP3 messages", err)
			return true, s.writer.PrintfLine("-ERR could not remove messages")
		}
		return true, s.writer.PrintfLine("+OK goodbye")
	case "STLS":
		if s.mailbox != nil || s.secure || s.endpoint.tlsConfig == nil {
			return false, s.writer.PrintfLine("-ERR STLS unavailable")
		}
		if s.reader.Buffered() != 0 {
			return true, s.writer.PrintfLine("-ERR STLS must be sent on its own")
		}
		if err := s.writer.PrintfLine("+OK begin TLS negotiation"); err != nil {
			return true, err
		}
		if err := s.startTLS(); err != nil {
			return true, err
		}
		s.resetBuffers()
		return false, nil
	}

	if s.mailbox == nil {
		return false, s.authorize(command, arg)
	}
	return false, s.transaction(command, arg)
}

func (s *session) capabilities() error {
	if err := s.writer.PrintfLine("+OK capability list follows"); err != nil {
		return err
	}
	caps := s.writer.DotWriter()
	if _, err := io.WriteString(caps, "TOP\r\nUIDL\r\n"); err != nil {
		return err
	}
	if s.secure || s.endpoint.insecureAuth {
		if _, err := io.WriteString(caps, "USER\r\n"); err != nil {
			return err
		}
	}
	if s.mailbox == nil && !s.secure && s.endpoint.tlsConfig != nil {
		if _, err := io.WriteString(caps, "STLS\r\n"); err != nil {
			return err
		}
	}
	return caps.Close()
}

func (s *session) authorize(command, arg string) error {
	if command != "USER" && command != "PASS" {
		return s.writer.PrintfLine("-ERR command unavailable before login")
	}
	if !s.secure && !s.endpoint.insecureAuth {
		return s.writer.PrintfLine("-ERR TLS required")
	}

	if command == "USER" {
		if strings.Contains(arg, " ") {
			return s.writer.PrintfLine("-ERR invalid username")
		}
		s.username = arg
		return s.writer.PrintfLine("+OK send password")
	}

	name := s.username
	s.username = ""
	if name == "" {
		return s.writer.PrintfLine("-ERR send USER first")
	}
	if err := s.endpoint.auth.AuthPlain(name, arg); err != nil {
		s.endpoint.log.Error("authentication failed", err, "username", name, "src_ip", s.conn.RemoteAddr())
		return s.writer.PrintfLine("-ERR authentication failed")
	}
	if err := s.openMaildrop(name); err != nil {
		s.endpoint.log.Error("failed to open POP3 maildrop", err, "username", name)
		return s.writer.PrintfLine("-ERR maildrop unavailable")
	}
	return s.writer.PrintfLine("+OK maildrop ready")
}

func (s *session) openMaildrop(name string) (err error) {
	defer func() {
		if err != nil {
			s.closeMaildrop()
		}
	}()
	name, err = s.endpoint.storageNorm(name)
	if err != nil {
		return err
	}
	if s.endpoint.storageMap != nil {
		var ok bool
		name, ok, err = s.endpoint.storageMap.Lookup(context.Background(), name)
		if err != nil {
			return err
		}
		if !ok {
			return backend.ErrInvalidCredentials
		}
	}
	s.user, err = s.endpoint.store.GetOrCreateIMAPAcct(name)
	if err != nil {
		return err
	}
	key := maildropKey{s.endpoint.store, s.user.Username()}
	if _, locked := activeMaildrops.LoadOrStore(key, struct{}{}); locked {
		return errors.New("maildrop is already in use")
	}
	s.key = &key

	status, mailbox, err := s.user.GetMailbox("INBOX", true, discardUpdates{})
	if err != nil {
		return err
	}
	var ok bool
	s.mailbox, ok = mailbox.(backend.MoveMailbox)
	if !ok {
		_ = mailbox.Close()
		return errors.New("storage does not support moving messages by UID")
	}
	s.validity = status.UidValidity
	s.messages, err = s.snapshot()
	return err
}

func (s *session) closeMaildrop() {
	s.messages = nil
	if s.key != nil {
		defer activeMaildrops.Delete(*s.key)
		s.key = nil
	}
	if s.user != nil {
		defer func() {
			if err := s.user.Logout(); err != nil {
				s.endpoint.log.Error("failed to close POP3 storage account", err)
			}
			s.user = nil
		}()
	}
	if s.mailbox != nil {
		if err := s.mailbox.Close(); err != nil {
			s.endpoint.log.Error("failed to close POP3 mailbox", err)
		}
		s.mailbox = nil
	}
}

func (s *session) transaction(command, arg string) error {
	switch command {
	case "STAT", "LIST", "UIDL":
		return s.list(command, arg)
	case "NOOP":
		return s.writer.PrintfLine("+OK")
	case "RSET":
		for i := range s.messages {
			s.messages[i].deleted = false
		}
		return s.writer.PrintfLine("+OK")
	case "RETR", "TOP", "DELE":
		num, lines, extra := strings.Cut(arg, " ")
		bodyLines := int64(-1)
		if command == "TOP" {
			n, err := strconv.ParseUint(lines, 10, 63)
			if err != nil {
				return s.writer.PrintfLine("-ERR invalid line count")
			}
			bodyLines = int64(n)
		} else if extra {
			return s.writer.PrintfLine("-ERR unexpected argument")
		}

		msg, _ := s.message(num)
		if msg == nil {
			return s.writer.PrintfLine("-ERR no such message")
		}
		if command == "DELE" {
			msg.deleted = true
			return s.writer.PrintfLine("+OK message marked for deletion")
		}
		return s.retrieve(msg, bodyLines)
	default:
		return s.writer.PrintfLine("-ERR command unavailable after login")
	}
}

func (s *session) message(arg string) (*message, int) {
	n, err := strconv.ParseUint(arg, 10, 32)
	if err != nil || n == 0 || n > uint64(len(s.messages)) || s.messages[n-1].deleted {
		return nil, 0
	}
	return &s.messages[n-1], int(n)
}

func (s *session) list(command, arg string) error {
	if arg != "" {
		msg, number := s.message(arg)
		if msg == nil {
			return s.writer.PrintfLine("-ERR no such message")
		}
		if command == "LIST" {
			if err := s.measure(s.messages[number-1 : number]); err != nil {
				return s.maildropError(err)
			}
			return s.writer.PrintfLine("+OK %d %d", number, msg.size)
		}
		return s.writer.PrintfLine("+OK %d %d-%d", number, s.validity, msg.uid)
	}
	if command != "UIDL" {
		if err := s.measure(s.messages); err != nil {
			return s.maildropError(err)
		}
	}
	if command == "STAT" {
		var count int
		var size int64
		for _, msg := range s.messages {
			if !msg.deleted {
				count++
				size += msg.size
			}
		}
		return s.writer.PrintfLine("+OK %d %d", count, size)
	}
	if err := s.writer.PrintfLine("+OK scan listing follows"); err != nil {
		return err
	}
	list := s.writer.W
	for i, msg := range s.messages {
		if msg.deleted {
			continue
		}
		var err error
		if command == "UIDL" {
			_, err = fmt.Fprintf(list, "%d %d-%d\r\n", i+1, s.validity, msg.uid)
		} else {
			_, err = fmt.Fprintf(list, "%d %d\r\n", i+1, msg.size)
		}
		if err != nil {
			return err
		}
	}
	return s.writer.PrintfLine(".")
}

func (s *session) maildropError(err error) error {
	s.endpoint.log.Error("failed to read POP3 maildrop", err)
	return s.writer.PrintfLine("-ERR message data unavailable")
}

func (s *session) commitDeletes() error {
	var uids imap.SeqSet
	for _, msg := range s.messages {
		if msg.deleted {
			uids.AddNum(msg.uid)
		}
	}
	if len(uids.Set) == 0 {
		return nil
	}
	// An IMAP session may already have removed some of the marked UIDs.
	var present imap.SeqSet
	if err := s.fetch(&uids, []imap.FetchItem{imap.FetchUid}, func(msg *imap.Message) {
		present.AddNum(msg.Uid)
	}); err != nil || len(present.Set) == 0 {
		return err
	}

	trash, err := s.trashMailbox()
	if err != nil {
		return err
	}
	status, err := s.user.Status("INBOX", []imap.StatusItem{imap.StatusUidValidity})
	if err != nil {
		return err
	}
	if status.UidValidity != s.validity {
		return errors.New("INBOX changed during the POP3 session")
	}
	// MOVE removes the message from the POP3 maildrop while preserving IMAP
	// copies that reference the same stored body.
	return s.mailbox.MoveMessages(true, &present, trash)
}

func (s *session) trashMailbox() (string, error) {
	const defaultTrash = "Trash"

	mailboxes, err := s.user.ListMailboxes(false)
	if err != nil {
		return "", err
	}
	hasDefault := false
	for _, mailbox := range mailboxes {
		if !strings.EqualFold(mailbox.Name, "INBOX") && slices.Contains(mailbox.Attributes, imap.TrashAttr) {
			return mailbox.Name, nil
		}
		hasDefault = hasDefault || mailbox.Name == defaultTrash
	}
	if hasDefault {
		return defaultTrash, nil
	}
	if user, ok := s.user.(interface{ CreateMailboxSpecial(string, string) error }); ok {
		err = user.CreateMailboxSpecial(defaultTrash, imap.TrashAttr)
	} else {
		err = s.user.CreateMailbox(defaultTrash)
	}
	if err != nil && !errors.Is(err, backend.ErrMailboxAlreadyExists) {
		return "", err
	}
	return defaultTrash, nil
}
