// Package mail is the code by email (signin/email.py): which addresses there are, which may sign in, the mail server's URL, the
// mail and its sending. The mail holds a code and never a link, so reading it finishes nothing.
package mail

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/marceltov/sesamcp/go/internal/urls"
)

const (
	TTL        = 600
	PerInbox   = 20 // higher than one sender's, so that no one sender can keep a person from their code
	PerSender  = 10
	sendTimout = 20 * time.Second

	schemeSMTP  = "smtp"
	schemeSMTPS = "smtps"
)

const local, domain = `[A-Za-z0-9!#$%&'*+/=?^_` + "`" + `{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_` + "`" + `{|}~-]+)*`, `[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+`

var address = regexp.MustCompile(`^` + local + `@` + domain + `$`)
var atDomain = regexp.MustCompile(`^@` + domain + `$`)

// Address is the one address text is, in lower case; "" for anything else. ASCII only: another script's letter can look
// like one of these.
func Address(text string) string {
	text = strings.Trim(text, " \t")
	if len(text) <= 254 && address.MatchString(text) {
		return strings.ToLower(text)
	}
	return ""
}

// AllowedEntry is an address, or `@domain` for everyone at it; "" for anything else.
func AllowedEntry(text string) string {
	text = strings.TrimSpace(text)
	if atDomain.MatchString(text) {
		return strings.ToLower(text)
	}
	return Address(text)
}

// Smtp is where mail goes.
type Smtp struct {
	Host     string
	Port     int
	TLS      string // "implicit", "starttls" or "off"
	User     *string
	Password string
}

// ParseSmtp reads smtp:// (STARTTLS) or smtps:// (TLS from the start). Its errors never repeat the URL: it holds a password.
func ParseSmtp(raw string) (Smtp, error) {
	invalid := errors.New("smtp is not a valid URL, e.g. smtps://user:password@mail.example.com")
	u, err := urls.Parse(raw)
	if err != nil {
		return Smtp{}, invalid
	}
	port, err := u.Port()
	if err != nil {
		return Smtp{}, invalid
	}
	if u.Query != "" {
		for _, part := range strings.FieldsFunc(u.Query, func(r rune) bool { return r == '&' || r == ';' }) {
			if !strings.Contains(part, "=") {
				return Smtp{}, invalid
			}
		}
	}
	if (u.Scheme != schemeSMTP && u.Scheme != schemeSMTPS) || u.Hostname() == "" || strings.Trim(u.Path, "/") != "" || u.Fragment != "" {
		return Smtp{}, errors.New("smtp is smtp://[user:password@]host[:port] or smtps://…")
	}
	off := u.Query == "tls=off" && u.Scheme == schemeSMTP
	if u.Query != "" && !off {
		return Smtp{}, errors.New("smtp takes no option but ?tls=off (on smtp://)")
	}
	user, password := u.User()
	hasUser, hasPassword := user != nil && *user != "", password != nil && *password != ""
	if off && hasUser {
		return Smtp{}, errors.New("smtp with ?tls=off would send the password unencrypted: leave out the user, or use TLS")
	}
	if hasUser != hasPassword {
		return Smtp{}, errors.New("smtp needs a user and a password, or neither")
	}
	s := Smtp{Host: u.Hostname(), Port: port, TLS: "starttls"}
	if port <= 0 {
		s.Port = 587
		if u.Scheme == schemeSMTPS {
			s.Port = 465
		}
	}
	if off {
		s.TLS = "off"
	} else if u.Scheme == schemeSMTPS {
		s.TLS = "implicit"
	}
	if hasUser {
		name := urls.Unquote(*user)
		s.User, s.Password = &name, urls.Unquote(*password)
	}
	return s, nil
}

// addrOf is the address part of "Name <address>", as parseaddr gives it.
func addrOf(text string) string {
	text = strings.TrimSpace(text)
	if i := strings.LastIndexByte(text, '<'); i >= 0 {
		if j := strings.IndexByte(text[i:], '>'); j > 0 {
			return strings.TrimSpace(text[i+1 : i+j])
		}
	}
	return text
}

// CheckFrom checks the sender.
func CheckFrom(text string) error {
	if strings.ContainsAny(text, "\r\n") || Address(addrOf(text)) == "" {
		return errors.New(`from is an address, e.g. "Pets <login@example.com>"`)
	}
	return nil
}

// NewCode is eight random digits.
func NewCode() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(100_000_000))
	return fmt.Sprintf("%08d", n.Int64())
}

// CodeHash is what is kept of a code.
func CodeHash(roundID, code string) string {
	sum := sha256.Sum256([]byte(roundID + "\n" + code))
	return hex.EncodeToString(sum[:])
}

var spaceOrDash = regexp.MustCompile(`[\s-]`)

// TypedCode is a code as typed, without spaces and dashes.
func TypedCode(text string) string { return spaceOrDash.ReplaceAllString(text, "") }

var notPlain = regexp.MustCompile(`[^A-Za-z0-9 -]`)

// plain is what a client calls itself, without anything a mail program would make a link of. Anyone can register a client.
func plain(name string) string {
	s := strings.Join(strings.Fields(notPlain.ReplaceAllString(name, "")), " ")
	if len(s) > 40 {
		s = s[:40]
	}
	return strings.TrimSpace(s)
}

// Compose is the mail with the code.
func Compose(service, client, code, sender, to string) []byte {
	service, client = strings.Join(strings.Fields(service), " "), plain(client)
	shown := code[:4] + " " + code[4:]
	asking := "An app"
	if client != "" {
		asking = `An app that calls itself "` + client + `"`
	}
	text := "Your code: " + shown + "\n\n" +
		asking + " wants access to your " + service + ". If you started this, type the code into the page you started it on. " +
		"It works there only, once, for at most ten minutes.\n\n" +
		"Never give this code to anyone. If you didn't start this, ignore this mail: without the code nobody gets in.\n"
	at := addrOf(sender)
	host := at[strings.LastIndexByte(at, '@')+1:]
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	var b bytes.Buffer
	header := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	header("Subject", encodeWord(shown+" is your sign-in code for "+service))
	header("From", sender)
	header("To", to)
	header("Date", time.Now().Format(time.RFC1123Z))
	header("Message-ID", "<"+hex.EncodeToString(id)+"@"+host+">")
	header("Auto-Submitted", "auto-generated")
	header("MIME-Version", "1.0")
	header("Content-Type", `text/plain; charset="utf-8"`)
	header("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(&b)
	_, _ = w.Write([]byte(strings.ReplaceAll(text, "\n", "\r\n")))
	_ = w.Close()
	return b.Bytes()
}

func encodeWord(s string) string {
	for _, r := range s {
		if r > 126 || r < 32 {
			return "=?utf-8?q?" + strings.NewReplacer("=", "=3D", "?", "=3F", "_", "=5F", " ", "_").Replace(qp(s)) + "?="
		}
	}
	return s
}

func qp(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c > 126 || c < 32 {
			fmt.Fprintf(&b, "=%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// Error is a sending error as it may be logged: its type, and the server's code, never its text (that can hold the address).
type Error struct {
	Kind string
	Code int
}

func (e *Error) Error() string {
	if e.Code > 0 {
		return fmt.Sprintf("%s (%d)", e.Kind, e.Code)
	}
	return e.Kind
}

func wrap(kind string, err error) error {
	if err == nil {
		return nil
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		return &Error{Kind: kind, Code: te.Code}
	}
	return &Error{Kind: kind}
}

// Send sends a mail, never unencrypted unless the URL said tls=off.
func Send(s Smtp, sender, to string, message []byte) error {
	c, err := open(s)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Mail(addrOf(sender)); err != nil {
		return wrap("sender refused", err)
	}
	if err := c.Rcpt(to); err != nil {
		return wrap("recipient refused", err)
	}
	w, err := c.Data()
	if err != nil {
		return wrap("DATA refused", err)
	}
	if _, err := w.Write(message); err != nil {
		return wrap("sending failed", err)
	}
	if err := w.Close(); err != nil {
		return wrap("message refused", err)
	}
	return c.Quit()
}

// open is a connection to the mail server, encrypted unless the URL said tls=off, and signed in if it names a user.
func open(s Smtp) (*smtp.Client, error) {
	addr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	config := &tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	dialer := &net.Dialer{Timeout: sendTimout}
	if s.TLS == "implicit" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, config)
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return nil, wrap("connection failed", err)
	}
	_ = conn.SetDeadline(time.Now().Add(4 * sendTimout))
	c, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		conn.Close()
		return nil, wrap("greeting refused", err)
	}
	if err := greet(c, s, config); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// greet says hello, starts TLS where the URL asks for it, and signs in.
func greet(c *smtp.Client, s Smtp, config *tls.Config) error {
	if err := c.Hello("localhost"); err != nil {
		return wrap("EHLO refused", err)
	}
	if s.TLS == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return &Error{Kind: "STARTTLS not offered"}
		}
		if err := c.StartTLS(config); err != nil {
			return wrap("STARTTLS failed", err)
		}
	}
	if s.User != nil {
		if err := c.Auth(smtp.PlainAuth("", *s.User, s.Password, s.Host)); err != nil {
			return wrap("login refused", err)
		}
	}
	return nil
}
