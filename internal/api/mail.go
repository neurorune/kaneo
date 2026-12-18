package api

import (
	"crypto/tls"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

// mailSender is the SMTP sender split into the parts needed for the message:
// a display name for the From header and a bare address for the envelope.
type mailSender struct {
	Name    string
	Address string
}

// Header renders the sender as an RFC 5322 From mailbox value.
func (s mailSender) Header() string {
	return formatMailbox(s.Name, s.Address)
}

var headerSanitizer = strings.NewReplacer("\r", " ", "\n", " ")

// sanitizeHeaderValue removes CR/LF so a configured value cannot inject
// extra message headers.
func sanitizeHeaderValue(v string) string {
	return headerSanitizer.Replace(v)
}

// parseMailSender parses SMTP_FROM into a display name and a bare envelope
// address. It accepts "user@domain", "Name <user@domain>", quoted display
// names and a value that is quoted as a whole, such as
// `"itsplan <user@domain>"`. When raw is empty the fallback (SMTP_USER) is
// used, and a bare address gets the default display name "Kaneo".
func parseMailSender(raw, fallback string) (mailSender, error) {
	raw = strings.TrimSpace(sanitizeHeaderValue(raw))
	if raw == "" {
		raw = strings.TrimSpace(sanitizeHeaderValue(fallback))
	}
	if raw == "" {
		return mailSender{}, fmt.Errorf("smtp sender is not configured")
	}

	// Strip one pair of quotes around the whole value, e.g. a literal
	// `"itsplan <hello@example.com>"`. A quoted display name followed by an
	// address ends in ">", so it is not affected.
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		raw = strings.TrimSpace(raw[1 : len(raw)-1])
	}

	name, addr := splitMailbox(raw)
	name = unquoteDisplay(name)
	// Normalize whitespace, which also drops any leftover CR/LF.
	name = strings.Join(strings.Fields(name), " ")
	// Envelope addresses cannot contain whitespace or header delimiters.
	addr = strings.Join(strings.Fields(addr), "")
	if strings.ContainsAny(addr, "<>") {
		return mailSender{}, fmt.Errorf("smtp sender %q is not a valid email address", raw)
	}
	at := strings.LastIndex(addr, "@")
	if at <= 0 || at == len(addr)-1 {
		return mailSender{}, fmt.Errorf("smtp sender %q is not a valid email address", raw)
	}
	if name == "" {
		name = "Kaneo"
	}
	return mailSender{Name: name, Address: addr}, nil
}

// splitMailbox separates an optional display name from an address.
func splitMailbox(v string) (name, addr string) {
	v = strings.TrimSpace(v)
	if lt := strings.LastIndex(v, "<"); lt >= 0 {
		if gt := strings.Index(v[lt:], ">"); gt >= 0 {
			gt += lt
			return strings.TrimSpace(v[:lt]), strings.TrimSpace(v[lt+1 : gt])
		}
	}
	return "", v
}

// unquoteDisplay removes RFC 5322 quoting and backslash escapes from a
// display name.
func unquoteDisplay(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return s
	}
	var b strings.Builder
	for i := 1; i < len(s)-1; i++ {
		if s[i] == '\\' && i+1 < len(s)-1 {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

const mailSpecials = `()<>@,;:\".[]`

// formatMailbox renders a display name and address as a valid header value.
// Non-ASCII names are RFC 2047 encoded and names containing specials are
// quoted; simple names such as "Kaneo" or "itsplan" stay plain.
func formatMailbox(name, addr string) string {
	name = sanitizeHeaderValue(name)
	if name == "" {
		return addr
	}
	if !isASCII(name) {
		return mime.QEncoding.Encode("utf-8", name) + " <" + addr + ">"
	}
	if strings.ContainsAny(name, mailSpecials) {
		quoted := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name)
		return `"` + quoted + `" <` + addr + `>`
	}
	return name + " <" + addr + ">"
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// sendMail delivers a plain-text message over the configured SMTP relay.
// When SMTP is not configured it reports an error so callers can decide to
// degrade gracefully; most callers simply ignore the result.
func (s *Server) sendMail(to, subject, body string) error {
	cfg := s.Cfg
	if !cfg.HasSMTP() {
		return fmt.Errorf("smtp is not configured")
	}
	sender, err := parseMailSender(cfg.SMTPFrom, cfg.SMTPUser)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(cfg.SMTPHost, itoa(cfg.SMTPPort))
	domain := cfg.SMTPHost
	if at := strings.LastIndex(sender.Address, "@"); at >= 0 && at < len(sender.Address)-1 {
		domain = sender.Address[at+1:]
	}
	messageID := fmt.Sprintf("<%d.%s@%s>", time.Now().UnixNano(), newID(), domain)
	subject = sanitizeHeaderValue(subject)
	timeout := 20 * time.Second
	msg := strings.Join([]string{
		"From: " + sender.Header(),
		"To: " + to,
		"Subject: " + subject,
		"Message-ID: " + messageID,
		"Reply-To: " + sender.Address,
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
		if err := c.Mail(sender.Address); err != nil {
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
	if err := c.Mail(sender.Address); err != nil {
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

// humanDuration renders a mail-friendly lifetime such as "5 minutes".
func humanDuration(d time.Duration) string {
	unit, n := "minute", int(d/time.Minute)
	if d >= 24*time.Hour {
		unit, n = "day", int(d/(24*time.Hour))
	} else if d >= time.Hour {
		unit, n = "hour", int(d/time.Hour)
	}
	if n == 1 {
		return fmt.Sprintf("%d %s", n, unit)
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// passwordResetEmail builds the reset message sent by the forgot-password and
// admin setup flows. The web app's reset page reads the token from the query.
func passwordResetEmail(instanceName, link string, validFor time.Duration) (subject, body string) {
	subject = "Reset your " + instanceName + " password"
	body = fmt.Sprintf(`We received a request to reset the password for your %s account.

Choose a new password:
%s

This link expires in %s and can only be used once.
If you did not request it, you can ignore this email.`, instanceName, link, humanDuration(validFor))
	return subject, body
}

// verificationEmail builds the address confirmation message.
func verificationEmail(instanceName, link string, validFor time.Duration) (subject, body string) {
	subject = "Verify your " + instanceName + " email"
	body = fmt.Sprintf(`Confirm your email address to finish setting up your %s account:

%s

This link expires in %s and can only be used once.
If you did not create an account, you can ignore this email.`, instanceName, link, humanDuration(validFor))
	return subject, body
}

// otpEmail builds the one-time sign-in code message.
func otpEmail(instanceName, code string, validFor time.Duration) (subject, body string) {
	subject = code + " is your " + instanceName + " sign-in code"
	body = fmt.Sprintf(`Your sign-in code is %s.

Enter it on the verification page to continue.
It expires in %s. If you did not try to sign in, you can ignore this email.`, code, humanDuration(validFor))
	return subject, body
}

// invitationEmail carries everything the invitation message renders.
type invitationEmail struct {
	To            string
	InvitationID  string
	WorkspaceName string
	InviterName   string
	InviterEmail  string
	Role          string
	ExpiresAt     time.Time
	InstanceName  string
}

// sendInvitationEmail delivers the workspace invitation link to the invitee.
func (s *Server) sendInvitationEmail(m invitationEmail) error {
	subject, body := invitationEmailContent(m, s.Cfg.ClientURL)
	return s.sendMail(m.To, subject, body)
}

// invitationEmailContent renders the invitation subject and body.
func invitationEmailContent(m invitationEmail, clientURL string) (subject, body string) {
	if m.WorkspaceName == "" {
		m.WorkspaceName = "a workspace"
	}
	if m.InviterName == "" {
		m.InviterName = "A teammate"
	}
	if m.InstanceName == "" {
		m.InstanceName = "Kaneo"
	}
	role := strings.TrimSpace(m.Role)
	if role == "" {
		role = "member"
	}
	role = strings.Join(strings.Split(role, ","), ", ")
	link := strings.TrimRight(clientURL, "/") + "/invitation/accept/" + m.InvitationID
	subject = fmt.Sprintf("%s invited you to join %s on %s", m.InviterName, m.WorkspaceName, m.InstanceName)
	inviter := m.InviterName
	if m.InviterEmail != "" {
		inviter = fmt.Sprintf("%s (%s)", m.InviterName, m.InviterEmail)
	}
	expiry := m.ExpiresAt
	if expiry.IsZero() {
		expiry = time.Now().Add(48 * time.Hour)
	}
	body = fmt.Sprintf(`%s invited you to join the workspace "%s" on %s as %s.

Accept the invitation:
%s

This invitation expires on %s.
If you were not expecting this invitation, you can ignore this email.`, inviter, m.WorkspaceName, m.InstanceName, role, link, expiry.UTC().Format("January 2, 2006 at 15:04 MST"))
	return subject, body
}

// sendPasswordResetEmail mails a single-use reset link to the account.
func (s *Server) sendPasswordResetEmail(to, instanceName, token string) error {
	link := strings.TrimRight(s.Cfg.ClientURL, "/") + "/auth/reset-password?token=" + url.QueryEscape(token)
	subject, body := passwordResetEmail(instanceName, link, passwordResetLifetime)
	return s.sendMail(to, subject, body)
}
