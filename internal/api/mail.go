package api

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// sendMail delivers a plain-text message over the configured SMTP relay.
// When SMTP is not configured it reports an error so callers can decide to
// degrade gracefully; most callers simply ignore the result.
func (s *Server) sendMail(to, subject, body string) error {
	cfg := s.Cfg
	if !cfg.HasSMTP() {
		return fmt.Errorf("smtp is not configured")
	}
	from := cfg.SMTPFrom
	if from == "" {
		from = cfg.SMTPUser
	}
	if from == "" {
		return fmt.Errorf("smtp sender is not configured")
	}
	addr := net.JoinHostPort(cfg.SMTPHost, itoa(cfg.SMTPPort))
	domain := cfg.SMTPHost
	if at := strings.LastIndex(from, "@"); at >= 0 && at < len(from)-1 {
		domain = from[at+1:]
	}
	messageID := fmt.Sprintf("<%d.%s@%s>", time.Now().UnixNano(), newID(), domain)
	subject = strings.NewReplacer("\r", " ", "\n", " ").Replace(subject)
	timeout := 20 * time.Second
	msg := strings.Join([]string{
		"From: " + from,
		"To: " + to,
		"Subject: " + subject,
		"Message-ID: " + messageID,
		"Reply-To: " + from,
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"Date: " + time.Now().Format(time.RFC1123Z),
		"",
		body,
	}, "\r\n")

	var auth smtp.Auth
	if cfg.SMTPUser != "" {
		auth = smtp.PlainAuth("", cfg.SMTPUser, cfg.SMTPPassword, cfg.SMTPHost)
	}

	if cfg.SMTPTLS {
		dialer := &net.Dialer{Timeout: timeout}
		conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: cfg.SMTPHost})
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * timeout))
		c, err := smtp.NewClient(conn, cfg.SMTPHost)
		if err != nil {
			return err
		}
		defer c.Close()
		if auth != nil {
			if err := c.Auth(auth); err != nil {
				return err
			}
		}
		if err := c.Mail(from); err != nil {
			return err
		}
		if err := c.Rcpt(to); err != nil {
			return err
		}
		wc, err := c.Data()
		if err != nil {
			return err
		}
		if _, err := wc.Write([]byte(msg)); err != nil {
			return err
		}
		if err := wc.Close(); err != nil {
			return err
		}
		return c.Quit()
	}

	c, err := dialSMTP(addr, timeout)
	if err != nil {
		return err
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); ok && cfg.SMTPStartTLS {
		if err := c.StartTLS(&tls.Config{ServerName: cfg.SMTPHost}); err != nil {
			return err
		}
	}
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	wc, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write([]byte(msg)); err != nil {
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// dialSMTP opens a plain SMTP connection with a bounded TCP timeout.
func dialSMTP(addr string, timeout time.Duration) (*smtp.Client, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(2 * timeout))
	c, err := smtp.NewClient(conn, addrHost(addr))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return c, nil
}

func addrHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// sendInvitationEmail delivers the workspace invitation link to the invitee.
func (s *Server) sendInvitationEmail(to, invitationID, workspaceName, inviterName string) error {
	if workspaceName == "" {
		workspaceName = "a workspace"
	}
	if inviterName == "" {
		inviterName = "A teammate"
	}
	link := s.Cfg.ClientURL + "/invitation/accept/" + invitationID
	subject := fmt.Sprintf("%s invited you to join %s on Kaneo", inviterName, workspaceName)
	body := fmt.Sprintf("%s invited you to join %s on Kaneo.\n\nAccept the invitation:\n%s\n\nThis invitation expires in 7 days.", inviterName, workspaceName, link)
	return s.sendMail(to, subject, body)
}
