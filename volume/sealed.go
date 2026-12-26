package volume

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"time"

	"filippo.io/age"
)

// An encrypted backup is an ordinary age file with the tar file inside, so
// that the age program can open it without us. Everything about the
// encryption is age's; see https://age-encryption.org/v1.
const (
	sealedStart = "age-encryption.org/v1\n"
	maxKeys     = 64 << 10
)

// Key opens encrypted backups; whoever has it can read them. Public is what
// is needed to make them.
type Key struct{ Private, Public []byte }

// NewKey makes a key as two small text files that age understands too.
func NewKey() (Key, error) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return Key{}, err
	}
	at := time.Now().UTC().Format(time.RFC3339)
	return Key{
		Private: fmt.Appendf(nil, "# Opens encrypted backups. Keep it secret, and keep a copy away from them.\n# created: %s\n# public key: %s\n%s\n", at, id.Recipient(), id),
		Public:  fmt.Appendf(nil, "# Makes encrypted backups. It cannot open them.\n# created: %s\n%s\n", at, id.Recipient()),
	}, nil
}

// readKeys never puts what it read into an error, because it may be secret.
func readKeys(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxKeys+1))
	if err == nil && len(b) > maxKeys {
		err = errors.New("it is too large to be a key")
	}
	return b, err
}

// ReadPublic reads one or more public keys, one on each line. Only the kind
// that NewKey makes is taken: older ones may one day be broken by quantum
// computers, and a backup may be kept that long.
func ReadPublic(r io.Reader) ([]age.Recipient, error) {
	b, err := readKeys(r)
	if err != nil {
		return nil, err
	}
	to, err := age.ParsePostQuantumRecipients(bytes.NewReader(b))
	if err == nil {
		return to, nil
	}
	for l := range bytes.Lines(b) {
		if bytes.HasPrefix(l, []byte("AGE-SECRET-KEY-")) {
			return nil, errors.New("this is the private key; name the file that ends in .pub")
		} else if bytes.HasPrefix(l, []byte("age1")) && !bytes.HasPrefix(l, []byte("age1pq1")) {
			return nil, errors.New("this is an older kind of key that quantum computers may break one day; make a new one with: gccontainers volume key FILE")
		}
	}
	return nil, fmt.Errorf("this is not a public key for backups: %w", err)
}

// ReadPrivate reads a private key file, and returns its text only if there is
// a usable key in it.
func ReadPrivate(r io.Reader) ([]byte, error) {
	b, err := readKeys(r)
	if err != nil {
		return nil, err
	}
	if _, err := age.ParseIdentities(bytes.NewReader(b)); err != nil {
		if bytes.Contains(b, []byte("\nage1")) || bytes.HasPrefix(b, []byte("age1")) {
			return nil, errors.New("this is the public key, which cannot open a backup; name the private one")
		}
		return nil, fmt.Errorf("this is not a private key for backups: %w", err)
	}
	return b, nil
}

// Seal encrypts everything written to it, for every key in to. The file is
// only whole after Close.
//
// The returned opener reads the finished file back. It uses a further key
// that is made here, exists only in memory and is never shown. Without it, a
// computer that holds just the public key could not check its own backup.
func Seal(w io.Writer, to []age.Recipient) (io.WriteCloser, func(io.Reader) (io.Reader, error), error) {
	if len(to) == 0 {
		return nil, nil, errors.New("there is no key to encrypt for")
	}
	proof, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, nil, err
	}
	out, err := age.Encrypt(w, append(to[:len(to):len(to)], proof.Recipient())...)
	return out, func(r io.Reader) (io.Reader, error) { return open(r, proof) }, err
}

// Open returns the tar file in a backup. private is the text of a key file,
// or nothing for a backup that is not encrypted. A mismatch is refused in
// both directions: somebody could have put another file in the place of an
// encrypted one.
func Open(r io.Reader, private []byte) (io.Reader, error) {
	if len(private) == 0 {
		return open(r)
	}
	keys, err := age.ParseIdentities(bytes.NewReader(private))
	if err != nil {
		return nil, err
	}
	return open(r, keys...)
}

func open(r io.Reader, keys ...age.Identity) (io.Reader, error) {
	in := bufio.NewReaderSize(r, 64<<10)
	start, _ := in.Peek(len(sealedStart)) // an error comes back on reading
	switch sealed := string(start) == sealedStart; {
	case sealed && len(keys) == 0:
		return nil, errors.New("this backup is encrypted; name its key with --key FILE")
	case !sealed && len(keys) > 0:
		return nil, errors.New("this backup is not encrypted, so it may not be the one you mean; to use it anyway, leave out --key")
	case !sealed:
		return in, nil
	}
	out, err := age.Decrypt(in, keys...)
	if other := (*age.NoIdentityMatchError)(nil); errors.As(err, &other) {
		return nil, errors.New("this key does not open the backup")
	} else if err != nil {
		return nil, damaged("%v", err)
	}
	return opened{out}, nil
}

// opened reports a failed decryption as damage.
type opened struct{ r io.Reader }

func (o opened) Read(p []byte) (int, error) {
	n, err := o.r.Read(p)
	if err != nil && err != io.EOF {
		err = damaged("%v", err)
	}
	return n, err
}
