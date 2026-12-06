package pop3

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"io"
	"slices"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/backend"
)

type discardUpdates struct{}

func (discardUpdates) SendUpdate(backend.Update) error { return nil }

type message struct {
	uid     uint32
	size    int64
	sized   bool
	deleted bool
}

func (s *session) snapshot() ([]message, error) {
	var uids imap.SeqSet
	uids.AddRange(1, 0) // 1:*
	var messages []message
	err := s.fetch(&uids, []imap.FetchItem{imap.FetchUid}, func(msg *imap.Message) {
		messages = append(messages, message{uid: msg.Uid})
	})
	slices.SortFunc(messages, func(a, b message) int {
		return cmp.Compare(a.uid, b.uid)
	})
	return messages, err
}

func (s *session) fetch(uids *imap.SeqSet, items []imap.FetchItem, consume func(*imap.Message)) error {
	messages := make(chan *imap.Message)
	done := make(chan error, 1)
	go func() {
		var err error
		defer func() {
			if recover() != nil {
				err = errors.New("panic fetching maildrop messages")
			}
			done <- err
		}()
		err = s.mailbox.ListMessages(true, uids, items, messages)
	}()
	for {
		select {
		case msg, ok := <-messages:
			if !ok {
				return <-done
			}
			consume(msg)
		case err := <-done:
			return err
		}
	}
}

func (s *session) fetchBodies(uids *imap.SeqSet, consume func(uint32, imap.Literal)) error {
	return s.fetch(uids, []imap.FetchItem{imap.FetchUid, "BODY.PEEK[]"}, func(msg *imap.Message) {
		// Exactly one section was requested. Backends can key it by the
		// original BODY.PEEK[] request or the BODY[] response name.
		for _, body := range msg.Body {
			if body != nil {
				consume(msg.Uid, body)
			}
		}
	})
}

func closeBody(body imap.Literal) {
	if closer, ok := body.(io.Closer); ok {
		_ = closer.Close()
	}
}

// Measure the message as transmitted, with CRLF line endings and before
// dot-stuffing. Stored mail can contain LF-only lines or a missing final CRLF.
func (s *session) measure(messages []message) error {
	var uids imap.SeqSet
	pending := make(map[uint32]*message)
	for i := range messages {
		msg := &messages[i]
		if !msg.sized && !msg.deleted {
			uids.AddNum(msg.uid)
			pending[msg.uid] = msg
		}
	}
	if len(pending) == 0 {
		return nil
	}
	var readErr error
	err := s.fetchBodies(&uids, func(uid uint32, body imap.Literal) {
		defer closeBody(body)
		if msg := pending[uid]; msg != nil && readErr == nil {
			msg.size, readErr = writeMessage(io.Discard, body, -1, false)
			if readErr == nil {
				msg.sized = true
				delete(pending, uid)
			}
		}
	})
	if err != nil {
		return err
	}
	if readErr != nil {
		return readErr
	}
	if len(pending) != 0 {
		return errors.New("message missing from maildrop")
	}
	return nil
}

func (s *session) retrieve(msg *message, bodyLines int64) error {
	var uids imap.SeqSet
	uids.AddNum(msg.uid)
	var body imap.Literal
	err := s.fetchBodies(&uids, func(_ uint32, literal imap.Literal) {
		body = literal
	})
	defer closeBody(body)
	if err != nil {
		return s.maildropError(err)
	}
	if body == nil {
		return s.writer.PrintfLine("-ERR message unavailable")
	}
	if err := s.writer.PrintfLine("+OK message follows"); err != nil {
		return err
	}
	size, err := writeMessage(s.writer.W, body, bodyLines, true)
	if err != nil {
		return err
	}
	if bodyLines < 0 {
		msg.size, msg.sized = size, true
	}
	return s.writer.PrintfLine(".")
}

// writeMessage copies bounded fragments so that long message lines do not
// require an equally large buffer. A negative bodyLines sends the whole body.
func writeMessage(w io.Writer, body io.Reader, bodyLines int64, stuffDots bool) (int64, error) {
	r := bufio.NewReader(body)
	var size int64
	var last byte
	inHeader, lineStart := true, true
	for inHeader || bodyLines != 0 {
		part, readErr := r.ReadSlice('\n')
		if len(part) == 0 {
			if readErr == io.EOF {
				if !lineStart {
					n, err := io.WriteString(w, "\r\n")
					return size + int64(n), err
				}
				return size, nil
			}
			return size, readErr
		}
		complete := readErr == nil
		blank := complete && lineStart && (bytes.Equal(part, []byte("\n")) || bytes.Equal(part, []byte("\r\n")))
		if lineStart && stuffDots && part[0] == '.' {
			if _, err := io.WriteString(w, "."); err != nil {
				return size, err
			}
		}
		if complete {
			part = part[:len(part)-1]
		}
		if len(part) > 0 {
			last = part[len(part)-1]
			n, err := w.Write(part)
			size += int64(n)
			if err != nil {
				return size, err
			}
		}
		lineStart = false
		if complete {
			ending := "\r\n"
			if last == '\r' {
				ending = "\n"
			}
			n, err := io.WriteString(w, ending)
			size += int64(n)
			if err != nil {
				return size, err
			}
			last, lineStart = 0, true
			if blank && inHeader {
				inHeader = false
			} else if !inHeader && bodyLines > 0 {
				bodyLines--
			}
		} else if readErr != bufio.ErrBufferFull && readErr != io.EOF {
			return size, readErr
		}
	}
	return size, nil
}
