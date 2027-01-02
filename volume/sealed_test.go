package volume

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func testKey(t *testing.T) (Key, []age.Recipient) {
	t.Helper()
	k, err := NewKey()
	must(t, err)
	to, err := ReadPublic(bytes.NewReader(k.Public))
	must(t, err)
	if _, err := ReadPrivate(bytes.NewReader(k.Private)); err != nil {
		t.Fatal(err)
	}
	return k, to
}

func sealedBackup(t *testing.T, s Store, to []age.Recipient) ([]byte, Summary) {
	t.Helper()
	var b bytes.Buffer
	w, reopen, err := Seal(&b, to)
	must(t, err)
	sum, err := s.Backup("data", w)
	must(t, err)
	must(t, w.Close())
	in, err := reopen(bytes.NewReader(b.Bytes()))
	must(t, err)
	if back, err := Check(in); err != nil || back.SHA256 != sum.SHA256 {
		t.Fatalf("the maker cannot check its own backup: %v %v", back, err)
	}
	return b.Bytes(), sum
}

func restore(s Store, name string, b, private []byte) error {
	in, err := Open(bytes.NewReader(b), private)
	if err == nil {
		_, err = s.Restore(name, in)
	}
	return err
}

func TestSealedBackupRestoresEverything(t *testing.T) {
	s := filled(t)
	k, to := testKey(t)
	second, more := testKey(t)
	b, _ := sealedBackup(t, s, append(to, more...))
	for _, secret := range []string{"hello", "0123456789", "a/b/file", headName, "ustar"} {
		if bytes.Contains(b, []byte(secret)) {
			t.Errorf("%q can be read in the encrypted file", secret)
		}
	}
	for name, key := range map[string]Key{"one": k, "two": second} {
		must(t, restore(s, name, b, key.Private))
		if want, got := tree(t, s.Data("data")), tree(t, s.Data(name)); want != got {
			t.Fatalf("restored something else:\n%s\n%s", want, got)
		}
	}
	// Each backup has keys of its own, even of the same files.
	if again, _ := sealedBackup(t, s, to); bytes.Equal(again[len(again)-100:], b[len(b)-100:]) {
		t.Fatal("two backups look the same")
	}
}

func TestSealedDamageAndWrongKeysChangeNothing(t *testing.T) {
	s := filled(t)
	k, to := testKey(t)
	other, _ := testKey(t)
	whole, _ := sealedBackup(t, s, to)
	refused := func(what string, body, private []byte, says string) {
		t.Helper()
		err := restore(s, "copy", body, private)
		if err == nil || !strings.Contains(err.Error(), says) {
			t.Fatalf("%s: %v", what, err)
		}
		if strings.Count(err.Error(), errDamaged.Error()) > 1 {
			t.Fatalf("%s: says it twice: %v", what, err)
		}
		if ents, _ := os.ReadDir(s.Dir); len(ents) != 1 {
			t.Fatalf("%s left something behind: %v", what, ents)
		}
	}
	refused("another key", whole, other.Private, "does not open")
	refused("no key", whole, nil, "is encrypted")
	for cut := len(sealedStart); cut < len(whole); cut += 1021 {
		refused("its end cut off", whole[:cut], k.Private, "damaged")
	}
	for cut := 1; cut < 60; cut++ { // the last bytes are the ones that count
		refused("its last bytes cut off", whole[:len(whole)-cut], k.Private, "damaged")
	}
	for i := len(sealedStart); i < len(whole); i += 509 {
		body := bytes.Clone(whole)
		body[i] ^= 0x20
		refused("one bit changed", body, k.Private, "")
	}
	refused("one byte more", append(bytes.Clone(whole), 0), k.Private, "damaged")
	refused("a second backup behind it", append(bytes.Clone(whole), whole...), k.Private, "damaged")

	// A file that somebody put in its place, without knowing any key.
	var plain bytes.Buffer
	_, err := s.Backup("data", &plain)
	must(t, err)
	refused("no encryption", plain.Bytes(), k.Private, "is not encrypted")
	must(t, restore(s, "copy", plain.Bytes(), nil))
}

// The end of the tar file may fall exactly on the end of one of age's pieces.
// What follows is then only noticed by reading on.
func TestTheVeryEndIsRead(t *testing.T) {
	s := Store{t.TempDir()}
	must(t, s.Create("v", os.Getuid(), os.Getgid()))
	size := func() int {
		var b bytes.Buffer
		_, err := s.Backup("v", &b)
		must(t, err)
		return b.Len()
	}
	const piece = 64 << 10
	file := filepath.Join(s.Data("v"), "x")
	must(t, os.WriteFile(file, []byte("x"), 0o600))
	n := 512 + piece - size()%piece
	must(t, os.WriteFile(file, bytes.Repeat([]byte("x"), n), 0o600))
	if size()%piece != 0 {
		t.Fatalf("this test needs a backup that fills its pieces, not %d bytes", size())
	}
	k, to := testKey(t)
	var b bytes.Buffer
	w, _, err := Seal(&b, to)
	must(t, err)
	_, err = s.Backup("v", w)
	must(t, err)
	must(t, w.Close())
	must(t, restore(s, "good", b.Bytes(), k.Private))
	if err := restore(s, "bad", append(b.Bytes(), 1), k.Private); !errors.Is(err, errDamaged) {
		t.Fatalf("something added after the end: %v", err)
	}
	if _, err := s.Read("bad"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a volume was made from it")
	}
	var plain bytes.Buffer
	_, err = s.Backup("v", &plain)
	must(t, err)
	if _, err := Check(io.MultiReader(&plain, strings.NewReader("x"))); !errors.Is(err, errDamaged) {
		t.Fatalf("something added after an ordinary backup: %v", err)
	}
}

func TestKeyFiles(t *testing.T) {
	k, _ := testKey(t)
	old, err := age.GenerateX25519Identity()
	must(t, err)
	secret := string(bytes.TrimSpace(k.Private[bytes.LastIndex(k.Private, []byte("AGE-SECRET-KEY-")):]))
	for what, c := range map[string]struct{ text, says string }{
		"the private key":    {string(k.Private), "private key"},
		"an older key":       {old.Recipient().String(), "older kind"},
		"an older secret":    {old.String(), "private key"},
		"nothing":            {"", "not a public key"},
		"something else":     {"hello", "not a public key"},
		"half a key":         {string(k.Public[:len(k.Public)-9]), "not a public key"},
		"a key with a typo":  {strings.Replace(string(k.Public), "age1pq1q", "age1pq1p", 1) + "x", "not a public key"},
		"a very large file":  {strings.Repeat("#\n", maxKeys), "too large"},
		"a program's plugin": {"age1yubikey1qwerty", "older kind"},
	} {
		_, err := ReadPublic(strings.NewReader(c.text))
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("public, %s: %v", what, err)
		} else if strings.Contains(err.Error(), secret[len(secret)-20:]) {
			t.Errorf("public, %s: the error shows the secret", what)
		}
	}
	for what, c := range map[string]struct{ text, says string }{
		"the public key":    {string(k.Public), "cannot open"},
		"nothing":           {"", "not a private key"},
		"half a key":        {string(k.Private[:len(k.Private)-9]), "not a private key"},
		"a plugin":          {"AGE-PLUGIN-YUBIKEY-1QWERTY", "not a private key"},
		"a very large file": {strings.Repeat("#\n", maxKeys), "too large"},
	} {
		_, err := ReadPrivate(strings.NewReader(c.text))
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("private, %s: %v", what, err)
		} else if strings.Contains(err.Error(), secret[20:40]) {
			t.Errorf("private, %s: the error shows the secret", what)
		}
	}
	if bytes.Contains(k.Public, []byte("SECRET")) {
		t.Error("the public file holds a secret")
	}
	if _, _, err := Seal(io.Discard, nil); err == nil {
		t.Error("encrypted for nobody")
	}
}

func FuzzOpen(f *testing.F) {
	k, err := NewKey()
	if err != nil {
		f.Fatal(err)
	}
	to, _ := ReadPublic(bytes.NewReader(k.Public))
	var b bytes.Buffer
	w, _, _ := Seal(&b, to)
	w.Write([]byte("not a backup"))
	w.Close()
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, in []byte) {
		if r, err := Open(bytes.NewReader(in), k.Private); err == nil {
			if _, err := Check(r); err == nil {
				t.Fatal("accepted something that is not a backup")
			}
		}
	})
}
