package sandbox

import (
	"context"
	"crypto/hmac"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

// Password hashing. These functions are slow on purpose and run on the host,
// where neither the sandbox's memory cap nor its deadline reaches: bcrypt,
// scrypt and argon2id cannot be interrupted once they started. So their
// parameters are capped, the memory-hard ones run one at a time, and none
// starts when it could not finish before the hook's deadline. The same limits
// apply to verifying, where the parameters come from the app's database: a
// row that says cost 31 would otherwise keep a CPU busy for a day.
const (
	maxBcryptCost     = 15
	maxPBKDF2Iter     = 10_000_000
	maxDerivedKey     = 512
	maxArgon2Memory   = 256 * 1024 // KiB
	maxArgon2Time     = 16
	maxArgon2Threads  = 16
	maxScryptMemory   = 128 << 20 // 128 * N * r bytes
	maxScryptWork     = 4 << 20   // N * r * p
	bcryptMaxPassword = 72
)

// memoryHard admits one memory-hard hash at a time in the whole process, so
// eight busy sandboxes cannot take eight times maxArgon2Memory.
var memoryHard = make(chan struct{}, 1)

func (r *run) withMemory(what string, estimate time.Duration, fn func()) error {
	select {
	case memoryHard <- struct{}{}:
	case <-r.ctx.Done():
		return errors.New("deadline exceeded")
	}
	defer func() { <-memoryHard }()
	// Only now: waiting took time too.
	if err := r.affordable(what, estimate); err != nil {
		return err
	}
	fn()
	return nil
}

// The price of one unit of work, measured once per process and only when an
// adapter uses the function.
var (
	// bcryptUnit is the time for cost 0; every step doubles it.
	bcryptUnit = sync.OnceValue(func() time.Duration {
		return measure(func() { _, _ = bcrypt.GenerateFromPassword([]byte("x"), 6) }) >> 6
	})
	// argon2Unit is the time per MiB and iteration.
	argon2Unit = sync.OnceValue(func() time.Duration {
		return measure(func() { argon2.IDKey([]byte("x"), []byte("saltsalt"), 1, 4*1024, 1, 32) }) / 4
	})
	// scryptUnit is the time per 1024 units of N * r * p.
	scryptUnit = sync.OnceValue(func() time.Duration {
		return measure(func() { _, _ = scrypt.Key([]byte("x"), []byte("saltsalt"), 1024, 8, 1, 32) }) / 8
	})
)

// measure takes the best of three: a busy moment must not make a machine look
// slow for as long as the process lives.
func measure(fn func()) time.Duration {
	best := time.Hour
	for range 3 {
		start := time.Now()
		fn()
		best = min(best, time.Since(start))
	}
	return best
}

// affordable refuses work that would run past the deadline.
func (r *run) affordable(what string, estimate time.Duration) error {
	deadline, ok := r.ctx.Deadline()
	if left := time.Until(deadline); ok && estimate > left {
		return fmt.Errorf("%s takes about %s on this machine, and the hook has %s left: lower the cost or raise the service's timeout",
			what, estimate.Round(10*time.Millisecond), max(left, 0).Round(10*time.Millisecond))
	}
	return nil
}

func (r *run) passwordOp(op string, payload []byte) (any, error) {
	switch op {
	case "crypto.bcryptHash":
		var p struct {
			Password string      `json:"password"`
			Cost     json.Number `json:"cost"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		cost, err := intOr(p.Cost, "cost", 10, bcrypt.MinCost, maxBcryptCost)
		if err != nil {
			return nil, err
		}
		if len(p.Password) > bcryptMaxPassword {
			return nil, fmt.Errorf("bcrypt cannot hash passwords longer than %d bytes", bcryptMaxPassword)
		}
		if err := r.affordable(fmt.Sprintf("bcrypt with cost %d", cost), bcryptUnit()<<cost); err != nil {
			return nil, err
		}
		h, err := bcrypt.GenerateFromPassword([]byte(p.Password), cost)
		if err != nil {
			return nil, errors.New("bcrypt failed")
		}
		return r.secretText(string(h))

	case "crypto.bcryptVerify":
		p, err := decodeVerify(payload)
		if err != nil {
			return nil, err
		}
		cost, err := bcrypt.Cost([]byte(p.Hash))
		if err != nil {
			return false, nil
		}
		if cost > maxBcryptCost {
			return nil, fmt.Errorf("the hash has bcrypt cost %d; the limit is %d", cost, maxBcryptCost)
		}
		if err := r.affordable(fmt.Sprintf("bcrypt with cost %d", cost), bcryptUnit()<<cost); err != nil {
			return nil, err
		}
		return bcrypt.CompareHashAndPassword([]byte(p.Hash), []byte(p.Password)) == nil, nil

	case "crypto.argon2idHash":
		var p struct {
			Password string `json:"password"`
			Options  struct {
				Memory     json.Number `json:"memory"`
				Time       json.Number `json:"time"`
				Threads    json.Number `json:"threads"`
				KeyLength  json.Number `json:"keyLength"`
				SaltLength json.Number `json:"saltLength"`
			} `json:"options"`
		}
		if err := decode(payload, &p); err != nil {
			return nil, err
		}
		var a argon2Hash
		var saltLen int
		var err error
		for _, f := range []struct {
			into          *int
			n             json.Number
			what          string
			def, min, max int
		}{
			{&a.memory, p.Options.Memory, "memory", 64 * 1024, 8, maxArgon2Memory},
			{&a.time, p.Options.Time, "time", 3, 1, maxArgon2Time},
			{&a.threads, p.Options.Threads, "threads", 2, 1, maxArgon2Threads},
			{&a.keyLen, p.Options.KeyLength, "keyLength", 32, 16, 128},
			{&saltLen, p.Options.SaltLength, "saltLength", 16, 8, 64},
		} {
			if *f.into, err = intOr(f.n, f.what, f.def, f.min, f.max); err != nil {
				return nil, err
			}
		}
		if a.memory < 8*a.threads {
			return nil, errors.New("memory must be at least 8 KiB per thread")
		}
		if a.salt, err = randomBytes(saltLen); err != nil {
			return nil, err
		}
		key, err := r.argon2id(p.Password, a)
		if err != nil {
			return nil, err
		}
		return r.secretText(fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, a.memory, a.time, a.threads,
			base64.RawStdEncoding.EncodeToString(a.salt), base64.RawStdEncoding.EncodeToString(key)))

	case "crypto.argon2idVerify":
		p, err := decodeVerify(payload)
		if err != nil {
			return nil, err
		}
		a, want, ok := parseArgon2id(p.Hash)
		if !ok {
			return false, nil
		}
		if a.memory > maxArgon2Memory || a.time > maxArgon2Time || a.threads > maxArgon2Threads {
			return nil, fmt.Errorf("the hash has m=%d,t=%d,p=%d; the limits are m=%d,t=%d,p=%d", a.memory, a.time, a.threads, maxArgon2Memory, maxArgon2Time, maxArgon2Threads)
		}
		got, err := r.argon2id(p.Password, a)
		if err != nil {
			return nil, err
		}
		return subtle.ConstantTimeCompare(got, want) == 1, nil

	case "crypto.pbkdf2":
		var p struct {
			deriveArgs
			Hash       string      `json:"hash"`
			Iterations json.Number `json:"iterations"`
		}
		password, salt, err := decodeDerive(payload, &p, &p.deriveArgs)
		if err != nil {
			return nil, err
		}
		if p.Hash == "" {
			p.Hash = "sha256"
		}
		newHash, err := hashArg(p.Hash)
		if err != nil {
			return nil, err
		}
		iterations, err := intArg(p.Iterations, "iterations", 1, maxPBKDF2Iter)
		if err != nil {
			return nil, err
		}
		keyLen, err := intOr(p.KeyLength, "keyLength", 32, 1, maxDerivedKey)
		if err != nil {
			return nil, err
		}
		key, err := pbkdf2Key(r.ctx, newHash, password, salt, iterations, keyLen)
		if err != nil {
			return nil, err
		}
		return r.secretData(key, p.Encoding)

	case "crypto.scrypt":
		var p struct {
			deriveArgs
			N json.Number `json:"N"`
			R json.Number `json:"r"`
			P json.Number `json:"p"`
		}
		password, salt, err := decodeDerive(payload, &p, &p.deriveArgs)
		if err != nil {
			return nil, err
		}
		n, err := intOr(p.N, "N", 32768, 2, 1<<20)
		if err != nil {
			return nil, err
		}
		if n&(n-1) != 0 {
			return nil, errors.New("N must be a power of two")
		}
		blocks, err := intOr(p.R, "r", 8, 1, 64)
		if err != nil {
			return nil, err
		}
		parallel, err := intOr(p.P, "p", 1, 1, 64)
		if err != nil {
			return nil, err
		}
		keyLen, err := intOr(p.KeyLength, "keyLength", 32, 1, maxDerivedKey)
		if err != nil {
			return nil, err
		}
		if 128*n*blocks > maxScryptMemory {
			return nil, fmt.Errorf("scrypt with N=%d, r=%d needs %s; the limit is %s", n, blocks, fmtBytes(int64(128*n*blocks)), fmtBytes(maxScryptMemory))
		}
		work := n * blocks * parallel
		if work > maxScryptWork {
			return nil, fmt.Errorf("scrypt with N=%d, r=%d, p=%d is too expensive: N*r*p may be at most %d", n, blocks, parallel, maxScryptWork)
		}
		var key []byte
		what := fmt.Sprintf("scrypt with N=%d, r=%d, p=%d", n, blocks, parallel)
		if merr := r.withMemory(what, scryptUnit()*time.Duration(work)/1024, func() { key, err = scrypt.Key(password, salt, n, blocks, parallel, keyLen) }); merr != nil {
			return nil, merr
		}
		if err != nil {
			return nil, errors.New("scrypt failed")
		}
		return r.secretData(key, p.Encoding)
	}
	return nil, fmt.Errorf("unknown host operation %q", op)
}

type verifyArgs struct {
	Password string `json:"password"`
	Hash     string `json:"hash"`
}

func decodeVerify(payload []byte) (verifyArgs, error) {
	var p verifyArgs
	return p, decode(payload, &p)
}

type deriveArgs struct {
	Password  any         `json:"password"`
	Salt      any         `json:"salt"`
	KeyLength json.Number `json:"keyLength"`
	Encoding  string      `json:"encoding"`
}

func decodeDerive(payload []byte, into any, args *deriveArgs) (password, salt []byte, err error) {
	if err := decode(payload, into); err != nil {
		return nil, nil, err
	}
	if password, err = bytesArg(args.Password, "password"); err != nil {
		return nil, nil, err
	}
	salt, err = bytesArg(args.Salt, "salt")
	return password, salt, err
}

// pbkdf2Key is RFC 8018's PBKDF2 with a look at the deadline now and then, which
// crypto/pbkdf2 does not offer.
func pbkdf2Key(ctx context.Context, newHash func() hash.Hash, password, salt []byte, iterations, keyLen int) ([]byte, error) {
	mac := hmac.New(newHash, password)
	var out, u []byte
	for block := uint32(1); len(out) < keyLen; block++ {
		mac.Reset()
		mac.Write(salt)
		mac.Write(binary.BigEndian.AppendUint32(nil, block))
		u = mac.Sum(u[:0])
		start := len(out)
		out = append(out, u...)
		t := out[start:]
		for i := 1; i < iterations; i++ {
			if i%4096 == 0 && ctx.Err() != nil {
				return nil, errors.New("deadline exceeded")
			}
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			subtle.XORBytes(t, t, u)
		}
	}
	return out[:keyLen], nil
}

type argon2Hash struct {
	memory, time, threads, keyLen int
	salt                          []byte
}

func (r *run) argon2id(password string, a argon2Hash) (key []byte, err error) {
	what := fmt.Sprintf("argon2id with m=%d,t=%d,p=%d", a.memory, a.time, a.threads)
	estimate := argon2Unit() * time.Duration(a.memory*a.time) / 1024 / time.Duration(min(a.threads, runtime.GOMAXPROCS(0)))
	err = r.withMemory(what, estimate, func() {
		key = argon2.IDKey([]byte(password), a.salt, uint32(a.time), uint32(a.memory), uint8(a.threads), uint32(a.keyLen))
	})
	return key, err
}

// parseArgon2id reads a PHC string. ok is false when it is not an argon2id
// hash this version of the function can check.
func parseArgon2id(encoded string) (a argon2Hash, want []byte, ok bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return a, nil, false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return a, nil, false
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &a.memory, &a.time, &a.threads); err != nil {
		return a, nil, false
	}
	if a.memory < 8 || a.time < 1 || a.threads < 1 {
		return a, nil, false
	}
	var err error
	if a.salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil {
		return a, nil, false
	}
	if want, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil || len(want) == 0 || len(want) > maxDerivedKey {
		return a, nil, false
	}
	a.keyLen = len(want)
	return a, want, true
}
