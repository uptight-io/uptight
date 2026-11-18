package alert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/config"
)

type emailSender struct {
	ch config.Channel
	// rootCAs, when set, replaces the system roots for verifying the server
	// certificate. Only tests set it.
	rootCAs *x509.CertPool
}

// implicitTLS reports whether the connection is TLS from the first byte
// (SMTPS): tls when set, else whether smtp_port is 465.
func (s *emailSender) implicitTLS() bool {
	if s.ch.TLS != nil {
		return *s.ch.TLS
	}
	return s.ch.SMTPPort == 465
}

// port is smtp_port, else 465 with implicit TLS and 587 without.
func (s *emailSender) port() int {
	switch {
	case s.ch.SMTPPort != 0:
		return s.ch.SMTPPort
	case s.implicitTLS():
		return 465
	}
	return 587
}

func (s *emailSender) tlsConfig() *tls.Config {
	return &tls.Config{ServerName: s.ch.SMTPHost, MinVersion: tls.VersionTLS12, RootCAs: s.rootCAs}
}

func (s *emailSender) Send(ctx context.Context, n Notification) error {
	if err := s.send(ctx, n); err != nil {
		return fmt.Errorf("email %s: %w", s.ch.Name, err)
	}
	return nil
}

func (s *emailSender) send(ctx context.Context, n Notification) error {
	addr := net.JoinHostPort(s.ch.SMTPHost, strconv.Itoa(s.port()))
	implicit := s.implicitTLS()
	var conn net.Conn
	var err error
	if implicit {
		d := tls.Dialer{NetDialer: &net.Dialer{}, Config: s.tlsConfig()}
		conn, err = d.DialContext(ctx, "tcp", addr)
	} else {
		var d net.Dialer
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	// Bound the whole conversation by the context deadline, or a default.
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(30 * time.Second)
	}
	_ = conn.SetDeadline(deadline)
	c, err := smtp.NewClient(conn, s.ch.SMTPHost)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()

	if !implicit && (s.ch.StartTLS == nil || *s.ch.StartTLS) {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("server does not support STARTTLS")
		}
		if err := c.StartTLS(s.tlsConfig()); err != nil {
			return err
		}
	}
	if s.ch.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", s.ch.Username, s.ch.Password, s.ch.SMTPHost)); err != nil {
			return err
		}
	}
	if err := c.Mail(s.ch.From); err != nil {
		return err
	}
	for _, to := range s.ch.To {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	// The title carries agent-reported text (tag values, env): a CR or LF
	// in it must not end the Subject header.
	subject := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, Title(n))
	// A title with non-ASCII text (the arrow of WARNING → CRITICAL, a UTF-8
	// tag value) goes out as RFC 2047 encoded words, since a raw 8-bit header
	// is garbled or refused by servers without SMTPUTF8. An ASCII title is
	// left as it is.
	subject = mime.QEncoding.Encode("utf-8", subject)
	msg := "From: " + s.ch.From + "\r\n" +
		"To: " + strings.Join(s.ch.To, ", ") + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" + strings.ReplaceAll(Body(n), "\n", "\r\n") + "\r\n"
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The server accepted the message; a failed QUIT must not cause a resend.
	if err := c.Quit(); err != nil {
		slog.Debug("smtp quit failed after delivery", "channel", s.ch.Name, "error", err)
	}
	return nil
}
