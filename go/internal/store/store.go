// Package store keeps the sign-in's state: clients, sign-ins under way, codes and token pairs. One file per entry under
// SESAMCP_DATA/go/<collection>/, named by an HMAC of collection and key, so a name says nothing of the token it stands for;
// the content is sealed with AES-256-GCM. Both keys are derived from MCP_OAUTH_SECRET with HKDF: a changed secret turns every
// entry into a miss (clients sign in again) instead of an error. The Python service's store is not read (ADR 0011).
package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Store is the encrypted file tree.
type Store struct {
	dir  string
	aead cipher.AEAD
	name []byte
	now  func() time.Time
}

const salt = "sesamcp-go-store"

// Open makes the store under dir (created when missing).
func Open(dir, secret string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	seal, err := hkdf.Key(sha256.New, []byte(secret), []byte(salt), "seal", 32)
	if err != nil {
		return nil, err
	}
	name, err := hkdf.Key(sha256.New, []byte(secret), []byte(salt), "name", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(seal)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Store{dir: dir, aead: aead, name: name, now: time.Now}, nil
}

func (s *Store) path(collection, key string) (string, string) {
	m := hmac.New(sha256.New, s.name)
	m.Write([]byte(collection + "\x00" + key))
	file := hex.EncodeToString(m.Sum(nil))
	return filepath.Join(s.dir, collection, file), file
}

// Get reads an entry into v; false when there is none, it ended, or another secret sealed it.
func (s *Store) Get(collection, key string, v any) bool {
	p, file := s.path(collection, key)
	data, err := os.ReadFile(p)
	if err != nil || len(data) < 8+s.aead.NonceSize() {
		return false
	}
	until := int64(binary.BigEndian.Uint64(data[:8]))
	if until != 0 && until <= s.now().Unix() {
		_ = os.Remove(p)
		return false
	}
	nonce := data[8 : 8+s.aead.NonceSize()]
	plain, err := s.aead.Open(nil, nonce, data[8+s.aead.NonceSize():], aad(data[:8], collection, file))
	if err != nil {
		return false
	}
	return json.Unmarshal(plain, v) == nil
}

func aad(until []byte, collection, file string) []byte {
	return append(append([]byte{}, until...), []byte(collection+"\x00"+file)...)
}

// Put writes an entry; ttl 0 keeps it until it is deleted.
func (s *Store) Put(collection, key string, v any, ttl time.Duration) error {
	plain, err := json.Marshal(v)
	if err != nil {
		return err
	}
	p, file := s.path(collection, key)
	head := make([]byte, 8, 8+s.aead.NonceSize()+len(plain)+s.aead.Overhead())
	if ttl > 0 {
		binary.BigEndian.PutUint64(head, uint64(s.now().Add(ttl).Unix()))
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := s.aead.Seal(append(head, nonce...), nonce, plain, aad(head[:8], collection, file))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(sealed); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// Delete removes an entry; one that isn't there is no error.
func (s *Store) Delete(collection, key string) {
	p, _ := s.path(collection, key)
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return
	}
}

// Sweep removes every entry that ended, and leftovers of writes that were cut off.
func (s *Store) Sweep() {
	now := s.now().Unix()
	_ = filepath.WalkDir(s.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, e := d.Info(); e == nil && filepath.Base(p)[0] == '.' && time.Since(info.ModTime()) > time.Hour {
			_ = os.Remove(p)
			return nil
		}
		f, e := os.Open(p)
		if e != nil {
			return nil
		}
		head := make([]byte, 8)
		_, e = f.Read(head)
		f.Close()
		if e == nil {
			if until := int64(binary.BigEndian.Uint64(head)); until != 0 && until <= now {
				_ = os.Remove(p)
			}
		}
		return nil
	})
}

// Sweeping sweeps now and then until stop is closed.
func (s *Store) Sweeping(every time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.Sweep()
		case <-stop:
			return
		}
	}
}
