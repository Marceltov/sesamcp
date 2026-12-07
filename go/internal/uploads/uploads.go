// Package uploads lets a file reach a tool without passing through the model, as python/src/sesamcp/uploads.py does.
//
// create_upload gives out a URL that takes one PUT of the file's bytes (`curl -T`) and needs no other credential; another tool then
// takes the upload_id. What a tool call carries is written by the model byte by byte, and a shell doesn't hold the connection's access
// token, so neither base64 nor the app's own API does for a large file.
//
// An upload belongs to whoever made it: for anyone else its id does not exist, and its URL can only send that one file. The list is in
// memory and the files in a directory of their own, so this is for one process: a restart forgets what was waiting, and clears the
// directory.
package uploads

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Path is where an upload's file is PUT: Path + "/" + its token.
const Path = "/uploads"

const maxUploads = 1000

// CreateUpload is the description of the create_upload tool.
const CreateUpload = "Makes a short-lived URL to send one file to from a shell (curl -T), so its bytes never pass through the " +
	"conversation; then pass the upload_id to the tool that takes the file."

const crowded = "this upload made way for others' files: make a new one in a few minutes"

// Error is why an upload can't be made or used; its text is for the caller.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

type upload struct {
	id, token, owner, filename string
	expected                   int64 // -1: any size
	expires                    time.Time
	size                       int64
	state                      string // waiting, receiving, sent, used
	evicted                    bool   // it made way for someone else's file
	cancel                     func() // cuts its body short
}

// An upload's states, in order.
const (
	stateWaiting   = "waiting"
	stateReceiving = "receiving"
	stateSent      = "sent"
	stateUsed      = "used"
)

// New is a new upload's upload_id, upload_url, expires_at and max_bytes.
type New struct {
	ID        string `json:"upload_id"`
	URL       string `json:"upload_url"`
	ExpiresAt string `json:"expires_at"`
	MaxBytes  int64  `json:"max_bytes"`
}

// SentFile is a file that was sent: what its maker called it, and where it waits.
type SentFile struct {
	ID, Filename, Path string
	Size               int64
}

// Taken is files in use: Done(true) deletes them, Done(false) leaves them for another try.
type Taken struct {
	Files []SentFile
	u     *Uploads
	found []*upload
	once  sync.Once
}

// Done ends the use of the files.
func (t *Taken) Done(used bool) {
	t.once.Do(func() {
		t.u.mu.Lock()
		defer t.u.mu.Unlock()
		for _, x := range t.found {
			if used {
				t.u.drop(x)
			} else {
				x.state = stateSent
			}
		}
	})
}

// Uploads holds the uploads of one process.
type Uploads struct {
	dir, base     string
	MaxBytes      int64
	total, share  int64
	ttl           time.Duration
	perOwner      int
	Now           func() time.Time
	mu            sync.Mutex
	byID, byToken map[string]*upload
	order         []*upload // by age: the first of the largest is the oldest
	bytes         int64
}

// Open clears dir, which is for this alone, and holds the uploads there; base is the server's public address.
func Open(dir, base string, maxBytes int64) (*Uploads, error) {
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	total := 4 * maxBytes
	return &Uploads{dir: dir, base: strings.TrimRight(base, "/"), MaxBytes: maxBytes, total: total, share: max(maxBytes, total/2),
		ttl: 15 * time.Minute, perOwner: 20, Now: time.Now, byID: map[string]*upload{}, byToken: map[string]*upload{}}, nil
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func pyJSON(v any) string {
	b, _ := json.Marshal(v)
	return strings.ReplaceAll(strings.ReplaceAll(string(b), `","`, `", "`), `":"`, `": "`)
}

// Owner is whose an upload is: the person's, through this one client. All of one person's share that person's room; of names who
// that is where person is only one login.
func Owner(person, client, of string) string {
	if of == "" {
		of = person
	}
	return hash(of) + "." + hash(pyJSON([]string{person, client}))
}

var personRe = regexp.MustCompile(`^([0-9a-f]{64})\.`)

func personOf(owner string) string {
	if m := personRe.FindStringSubmatch(owner); m != nil {
		return m[1]
	}
	return owner
}

var control = regexp.MustCompile(`[\x00-\x1f\x7f]`)

// PlainName is a file's name without any directory or control character; empty when nothing is left.
func PlainName(name string) string {
	parts := regexp.MustCompile(`[/\\]`).Split(name, -1)
	plain := strings.TrimSpace(control.ReplaceAllString(parts[len(parts)-1], ""))
	if plain == "." || plain == ".." {
		return ""
	}
	return plain
}

func (u *Uploads) path(x *upload) string { return filepath.Join(u.dir, x.id) }

func (u *Uploads) drop(x *upload) {
	if u.byID[x.id] == x {
		delete(u.byID, x.id)
		delete(u.byToken, x.token)
		for i, o := range u.order {
			if o == x {
				u.order = append(u.order[:i], u.order[i+1:]...)
				break
			}
		}
	}
	u.bytes -= x.size
	x.size = 0
	_ = os.Remove(u.path(x))
}

func (u *Uploads) sweep() {
	now := u.Now()
	// One being received ends by itself when its time is up, and one in use when its user is done.
	all := slices.Clone(u.order)
	for _, x := range all {
		if !x.expires.After(now) && (x.state == stateWaiting || x.state == stateSent) {
			u.drop(x)
		}
	}
}

func (u *Uploads) taken(owner string) int64 {
	var sum int64
	for _, x := range u.order {
		if personOf(x.owner) == personOf(owner) {
			sum += x.size
		}
	}
	return sum
}

func token(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// Create makes an upload for owner; size < 0 is any size.
func (u *Uploads) Create(owner, filename string, size int64) (*New, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.sweep()
	filename = PlainName(filename)
	if n := len([]rune(filename)); n == 0 || n > 200 {
		return nil, &Error{"filename: the file's own name, 1 to 200 characters"}
	}
	if size == 0 || size < -1 {
		return nil, &Error{"size: the file's size in bytes"}
	}
	if size > u.MaxBytes {
		return nil, &Error{fmt.Sprintf("the file is over this server's limit of %d bytes", u.MaxBytes)}
	}
	mine := 0
	for _, x := range u.order {
		if personOf(x.owner) == personOf(owner) {
			mine++
		}
	}
	if mine >= u.perOwner {
		return nil, &Error{fmt.Sprintf("%d uploads are open already: use them, or wait until they expire", u.perOwner)}
	}
	if len(u.byID) >= maxUploads {
		return nil, &Error{"too many uploads are open: try again in a few minutes"}
	}
	secret := base64.RawURLEncoding.EncodeToString(token(32))
	x := &upload{id: hex.EncodeToString(token(16)), token: hash(secret), owner: owner, filename: filename, expected: size,
		expires: u.Now().Add(u.ttl), state: stateWaiting}
	u.byID[x.id], u.byToken[x.token] = x, x
	u.order = append(u.order, x)
	return &New{ID: x.id, URL: u.base + Path + "/" + secret, ExpiresAt: x.expires.UTC().Format("2006-01-02T15:04:05.000Z"),
		MaxBytes: u.MaxBytes}, nil
}

// Guidance is what to do with a new upload.
func Guidance(n *New) []string {
	return []string{
		fmt.Sprintf("Send the file from a shell: curl -sS --fail-with-body -T <path of the file> '%s'. Do it before %s; the file may have at "+
			"most %d bytes.", n.URL, n.ExpiresAt, n.MaxBytes),
		fmt.Sprintf("It answers 201. Then pass upload_id \"%s\" to the tool that takes the file. The URL is a secret until then and takes "+
			"one file.", n.ID),
	}
}

func answer(w http.ResponseWriter, status int, body any) {
	data, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func no(w http.ResponseWriter, status int, why string) {
	answer(w, status, map[string]string{"error": why})
}

// Receive is PUT /uploads/<token>: the upload's file, its raw bytes. A file that is refused may be sent again; a second one after one
// was taken may not.
func (u *Uploads) Receive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", "PUT")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte("Method Not Allowed"))
		return
	}
	x, rc := u.begin(w, r)
	if x == nil {
		return
	}
	status, why, err := u.write(r.Body, x)
	_ = rc.SetReadDeadline(time.Time{})
	u.finish(w, x, status, why, err)
}

// begin takes the upload of the request's token for receiving, or answers why it can't be (nil).
func (u *Uploads) begin(w http.ResponseWriter, r *http.Request) (*upload, *http.ResponseController) {
	secret := strings.TrimPrefix(r.URL.Path, Path+"/")
	u.mu.Lock()
	defer u.mu.Unlock()
	u.sweep()
	x := u.byToken[hash(secret)]
	if x == nil || !x.expires.After(u.Now()) {
		no(w, 404, "no such upload, or it has expired")
		return nil, nil
	}
	if x.state != stateWaiting {
		no(w, 409, "this upload has its file already")
		return nil, nil
	}
	if n, err := strconv.ParseInt(r.Header.Get("Content-Length"), 10, 64); err == nil && n > u.MaxBytes {
		no(w, 413, fmt.Sprintf("over this server's limit of %d bytes", u.MaxBytes))
		return nil, nil
	}
	x.state = stateReceiving
	// A body that never ends must not hold its place longer than the upload stands.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(x.expires)
	x.cancel = func() { _ = rc.SetReadDeadline(time.Now()) }
	return x, rc
}

// finish answers how the file arrived: taken, or refused and the upload waiting for it again.
func (u *Uploads) finish(w http.ResponseWriter, x *upload, status int, why string, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	x.cancel = nil
	switch {
	case x.evicted:
		_ = os.Remove(u.path(x))
		no(w, 503, crowded)
		return
	case err == nil && status == 0:
		x.state = stateSent
		answer(w, 201, struct {
			ID   string `json:"upload_id"`
			Size int64  `json:"size"`
		}{x.id, x.size})
		return
	}
	u.bytes -= x.size
	x.size, x.state = 0, stateWaiting
	_ = os.Remove(u.path(x))
	if !x.expires.After(u.Now()) {
		u.drop(x)
	}
	var disk *diskError
	switch {
	case errors.As(err, &disk):
		// this server's fault, not the sender's
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("Internal Server Error"))
	case err != nil:
		no(w, 400, "the file did not arrive whole")
	default:
		no(w, status, why)
	}
}

type diskError struct{ error }

// write puts the body into the upload's file; a status and its reason when it can't be taken.
func (u *Uploads) write(body io.Reader, x *upload) (int, string, error) {
	file, err := os.OpenFile(u.path(x), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, "", &diskError{err}
	}
	defer file.Close()
	buf := make([]byte, 64*1024)
	for {
		n, rerr := body.Read(buf)
		if n > 0 {
			if status, why := u.grow(x, n); status != 0 {
				return status, why, nil
			}
			if _, err := file.Write(buf[:n]); err != nil {
				return 0, "", &diskError{err}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return 0, "", rerr // the caller says crowded when it made way
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if x.evicted {
		return 503, crowded, nil
	}
	if x.size == 0 {
		return 400, "the file is empty", nil
	}
	if x.expected > 0 && x.size != x.expected {
		return 400, fmt.Sprintf("%d bytes arrived, but the upload was made for %d", x.size, x.expected), nil
	}
	return 0, "", nil
}

// grow counts n more bytes of x; a status and its reason when they are more than it may hold.
func (u *Uploads) grow(x *upload, n int) (int, string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if x.evicted {
		return 503, crowded
	}
	x.size += int64(n)
	u.bytes += int64(n)
	switch {
	case x.size > u.MaxBytes:
		return 413, fmt.Sprintf("over this server's limit of %d bytes", u.MaxBytes)
	case u.taken(x.owner) > u.share:
		return 503, "your files take up too much room: use them, or try again in a few minutes"
	case !u.roomFor(x):
		return 503, "too many files are waiting: try again in a few minutes"
	}
	return 0, ""
}

// roomFor says whether x fits. Who holds more makes way for who holds less: their oldest goes, unless it is in use.
func (u *Uploads) roomFor(x *upload) bool {
	for u.bytes > u.total {
		mine := u.taken(x.owner)
		var most *upload
		held := mine
		for _, o := range u.order {
			if o.size > 0 && (o.state == stateSent || o.state == stateReceiving) && u.taken(o.owner) > held {
				most, held = o, u.taken(o.owner)
			}
		}
		if most == nil {
			return false
		}
		most.evicted = true
		if most.cancel != nil {
			most.cancel()
		}
		u.drop(most)
	}
	return true
}

// Take is the owner's uploads, for use now: nobody else takes them until Done. An error leaves all of them as they were.
func (u *Uploads) Take(owner string, ids []string) (*Taken, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.sweep()
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			return nil, &Error{"the same upload_id is given twice"}
		}
		seen[id] = true
	}
	var found []*upload
	for _, id := range ids {
		x := u.byID[id]
		if x == nil || x.owner != owner || !x.expires.After(u.Now()) {
			return nil, &Error{fmt.Sprintf("no upload %s: it was used, has expired, or was never made", id)}
		}
		if x.state == stateWaiting || x.state == stateReceiving {
			return nil, &Error{fmt.Sprintf("upload %s has no file yet: send it to its upload_url first", id)}
		}
		if x.state == stateUsed {
			return nil, &Error{fmt.Sprintf("upload %s is in use", id)}
		}
		found = append(found, x)
	}
	t := &Taken{u: u, found: found}
	for _, x := range found {
		x.state = stateUsed
		t.Files = append(t.Files, SentFile{x.id, x.filename, u.path(x), x.size})
	}
	return t, nil
}
