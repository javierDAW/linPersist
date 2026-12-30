package core

import (
	"bufio"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSkipDirEntry(t *testing.T) {
	for name, want := range map[string]bool{
		".hidden": true, "x~": true, "x.rpmsave": true, "x.dpkg-old": true,
		"x.bak":         false, // cronie, NetworkManager and the kubelet load it
		"x.bak.sh":      false,
		"x.dpkg-new.sh": false, // matches profile.d/*.sh: it IS sourced
		"x.rpmnew.conf": false,
		"backup":        false,
	} {
		if got := SkipDirEntry(name); got != want {
			t.Errorf("SkipDirEntry(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestLineScannerMatchesBufio(t *testing.T) {
	for _, in := range []string{"", "a", "a\n", "a\r\nb", "\n\n", "a\n\nb\n", "\r", "a\n\r\n"} {
		var want, got []string
		b := bufio.NewScanner(strings.NewReader(in))
		for b.Scan() {
			want = append(want, b.Text())
		}
		s := NewLineScanner([]byte(in))
		for s.Scan() {
			got = append(got, s.Text())
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %q, bufio gives %q", in, got, want)
		}
	}
}

func TestLineScannerSurvivesHugeLine(t *testing.T) {
	in := "#" + strings.Repeat("A", 3<<20) + "\n/tmp/evil.so\n"
	s := NewLineScanner([]byte(in))
	var last string
	for s.Scan() {
		last = s.Text()
	}
	if last != "/tmp/evil.so" {
		t.Fatalf("line after an overlong one was lost, last = %.40q", last)
	}
}

func TestStatLocus(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	dangling := filepath.Join(dir, "dangling")
	null := filepath.Join(dir, "masked")
	for l, to := range map[string]string{link: target, dangling: filepath.Join(dir, "no"), null: "/dev/null"} {
		if err := os.Symlink(to, l); err != nil {
			t.Fatal(err)
		}
	}
	if fi, err := StatLocus(link); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("symlink to regular file must resolve: %v %v", fi, err)
	}
	for _, p := range []string{dangling, null} {
		if fi, err := StatLocus(p); err != nil || fi.Mode().IsRegular() {
			t.Errorf("%s must stay non-regular: %v %v", p, fi, err)
		}
	}
	if _, err := StatLocus(filepath.Join(dir, "absent")); !os.IsNotExist(err) {
		t.Errorf("absent path: want ENOENT, got %v", err)
	}
}

func TestStatLocusRefusesUnprivilegedLinkToSecret(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown")
	}
	dir := t.TempDir()
	secret := filepath.Join(dir, "shadow")
	link := filepath.Join(dir, "bashrc")
	if err := os.WriteFile(secret, []byte("root:hash"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Lchown(link, 1000, 1000); err != nil {
		t.Fatal(err)
	}
	if fi, _ := StatLocus(link); fi.Mode().IsRegular() {
		t.Fatal("an unprivileged link to a root-only file must not be followed")
	}
}

func TestHomeDirs(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"home/alice", "home/bob", "var/lib/postgresql", "root", "etc"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	passwd := "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n" +
		"postgres:x:26:26::/var/lib/postgresql/:/bin/sh\nnobody:x:65534:65534::/nonexistent:/x\nweird:x:1:1::/:/x\n"
	if err := os.WriteFile(filepath.Join(root, "etc/passwd"), []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	got := HomeDirs(func(p string) string { return filepath.Join(root, p) })
	want := []string{"/home/alice", "/home/bob", "/var/lib/postgresql"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("HomeDirs = %v, want %v", got, want)
	}
}

// Reading a file must not overwrite its access time, which is evidence.
func TestReadKeepsAccessTime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFileCapped(p, 10); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	var rec Record
	FillFileMeta(&rec, info)
	if rec.ATime == nil || !rec.ATime.Equal(old) {
		t.Errorf("atime = %v, want %v", rec.ATime, old)
	}
}
