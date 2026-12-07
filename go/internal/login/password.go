package login

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"runtime/debug"
	"strings"

	"golang.org/x/crypto/argon2"
)

// -- argon2id, as argon2-cffi writes it -----------------------------------------------------------

const (
	argonTime, argonMemory, argonThreads, argonLength, argonSalt = 3, 64 * 1024, 4, 32, 16
)

// a check takes a moment and 64 MiB: few at a time.
var verifiers = make(chan struct{}, 2)

// HashPassword is an argon2id hash in the PHC format argon2-cffi writes.
func HashPassword(password string) string {
	salt := make([]byte, argonSalt)
	_, _ = rand.Read(salt)
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonLength)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemory, argonTime, argonThreads, enc.EncodeToString(salt),
		enc.EncodeToString(key))
}

// checked for an unknown user name, so it takes as long as a wrong password and doesn't reveal names. A fixed one: made at
// start, it would cost every instance 64 MiB of memory whether or not its config has users.
const dummyHash = "$argon2id$v=19$m=65536,t=3,p=4$KKGeYFoz6uk4zaY1LzL6GA$ocoA9IyxF3umC4QkNiTBeOdu0t3y0RHdm/u9IgM8ndE"

// VerifyPassword is whether password matches an argon2id hash.
func VerifyPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m == 0 || t == 0 || p == 0 || m > 4<<20 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[4])
	want, err2 := enc.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 || len(want) > 1024 {
		return false
	}
	verifiers <- struct{}{}
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	// The 64 MiB go back to the system now, not minutes later: an instance stays small between sign-ins.
	debug.FreeOSMemory()
	<-verifiers
	return subtle.ConstantTimeCompare(got, want) == 1
}
