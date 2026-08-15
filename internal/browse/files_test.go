package browse

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveRefusesPathsOutsideRoots(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	if _, err := Resolve([]string{root}, outside); err == nil {
		t.Fatal("a path outside every root was accepted")
	}
	if _, err := Resolve([]string{root}, root+"/../"+filepath.Base(outside)); err == nil {
		t.Fatal("a traversal out of the root was accepted")
	}
	if _, err := Resolve([]string{root}, "etc/passwd"); err == nil {
		t.Fatal("a relative path was accepted")
	}
}

// A symlink is the interesting case: the path string looks like it is inside the
// root, and only following it first reveals that it is not.
//
// The roots are resolved up front because on macOS the temporary directory is
// itself reached through a symlink. Without this the comparison fails for that
// unrelated reason and the test passes even when the guard is gone.
func TestResolveFollowsSymlinksBeforeCheckingTheRoot(t *testing.T) {
	root := realPath(t, t.TempDir())
	outside := realPath(t, t.TempDir())

	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("value"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "innocent.txt")
	if err := os.Symlink(secret, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	// The unresolved path really does sit under the root, so only following the
	// link can tell the two apart.
	if !strings.HasPrefix(link, root+string(os.PathSeparator)) {
		t.Fatalf("test setup is wrong: %q is not under %q", link, root)
	}

	if _, err := Resolve([]string{root}, link); err == nil {
		t.Fatal("a symlink pointing out of the root was accepted")
	}
	if _, err := Read([]string{root}, link); err == nil {
		t.Fatal("a symlink pointing out of the root was readable")
	}
}

func realPath(t *testing.T, path string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func TestResolveAcceptsPathsInsideARoot(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}

	got, err := Resolve([]string{root}, nested)
	if err != nil {
		t.Fatalf("a path inside the root was refused: %v", err)
	}
	if !strings.HasSuffix(got, filepath.Join("a", "b")) {
		t.Fatalf("resolved to %q", got)
	}
}

func TestReadRefusesKeyMaterial(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"server.key", "cert.pem", "id_rsa", "shadow", ".htpasswd"} {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte("PRIVATE"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read([]string{root}, path); err == nil {
			t.Fatalf("%s was readable", name)
		}
	}
}

func TestReadRefusesBinaryFiles(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "app.bin")
	if err := os.WriteFile(path, []byte{0x7f, 'E', 'L', 'F', 0x00, 0x01}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read([]string{root}, path); err != ErrBinary {
		t.Fatalf("expected a binary refusal, got %v", err)
	}
}

func TestReadMasksSecretsInOrdinaryFiles(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "config.ini")
	body := strings.Join([]string{
		"host = localhost",
		"DB_PASSWORD = hunter2",
		"api_key: sk-live-abcdef",
		"XRPL_SEED=sEdSomethingSecret",
		"# comment",
	}, "\n")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	content, err := Read([]string{root}, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hunter2", "sk-live-abcdef", "sEdSomethingSecret"} {
		if strings.Contains(content.Content, secret) {
			t.Fatalf("%q survived redaction:\n%s", secret, content.Content)
		}
	}
	if !strings.Contains(content.Content, "host = localhost") {
		t.Fatal("a harmless setting was redacted")
	}
	if !content.Redacted {
		t.Fatal("the response did not report that it had been redacted")
	}
}

func TestReadMasksEveryValueInAnEnvFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ".env")
	if err := os.WriteFile(path, []byte("APP_ENV=production\nSTRIPE_LIVE=sk_live_51abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	content, err := Read([]string{root}, path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(content.Content, "sk_live_51abc") || strings.Contains(content.Content, "production") {
		t.Fatalf("an env value survived redaction:\n%s", content.Content)
	}
	if !strings.Contains(content.Content, "APP_ENV") {
		t.Fatal("env keys should still be visible")
	}
}

func TestListNeverOpensFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.key"), []byte("PRIVATE"), 0o600); err != nil {
		t.Fatal(err)
	}

	listing, err := List([]string{root}, root)
	if err != nil {
		t.Fatal(err)
	}
	if len(listing.Entries) != 1 {
		t.Fatalf("expected one entry, got %d", len(listing.Entries))
	}
	if listing.Entries[0].Readable {
		t.Fatal("key material was advertised as readable")
	}
}
