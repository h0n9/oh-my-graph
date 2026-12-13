// Package install_test runs install.sh against a fake curl.
package install_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeCurl serves the file in $RELEASE_DIR named like the URL's last element.
const fakeCurl = `#!/bin/sh
out="" code="" url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
    -w) code=1; shift ;;
    -*) ;;
    *) url="$1" ;;
  esac
  shift
done
file="$RELEASE_DIR/${url##*/}"
if [ -f "$file" ]; then
  cp "$file" "$out"
  if [ -n "$code" ]; then printf 200; fi
elif [ -n "$code" ]; then
  printf '%s' "${MISSING_STATUS:-404}"
else
  exit 22
fi
`

func TestInstallVerifiesChecksum(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("install.sh supports linux and darwin")
	}
	archive := fmt.Sprintf("oh-my-graph_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("#!/bin/sh\n")
	tw.WriteHeader(&tar.Header{Name: "oh-my-graph", Mode: 0o755, Size: int64(len(body))})
	tw.Write(body)
	tw.Close()
	gz.Close()
	good := fmt.Sprintf("%x  %s\n", sha256.Sum256(buf.Bytes()), archive)
	bad := strings.Repeat("0", 64) + "  " + archive + "\n"

	for name, tc := range map[string]struct {
		version, checksums, status string
		wantErr                    string
	}{
		"match":               {version: "v0.24.0", checksums: good},
		"mismatch":            {version: "v0.24.0", checksums: bad, wantErr: "checksum mismatch"},
		"mismatch on old tag": {version: "v0.22.0", checksums: bad, wantErr: "checksum mismatch"},
		"not listed":          {version: "v0.24.0", checksums: "abc  other.tar.gz\n", wantErr: "does not list"},
		"missing":             {version: "v0.24.0", wantErr: "refusing to install"},
		"missing on patch":    {version: "v0.23.1", wantErr: "refusing to install"},
		"missing on old tag":  {version: "v0.23.0"},
		"missing on old v0.9": {version: "v0.9.1"},
		"server error":        {version: "v0.23.0", status: "500", wantErr: "HTTP 500"},
	} {
		t.Run(name, func(t *testing.T) {
			release, bin, dest := t.TempDir(), t.TempDir(), t.TempDir()
			write := func(path string, data []byte) {
				if err := os.WriteFile(path, data, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			write(filepath.Join(release, archive), buf.Bytes())
			if tc.checksums != "" {
				write(filepath.Join(release, "checksums.txt"), []byte(tc.checksums))
			}
			write(filepath.Join(bin, "curl"), []byte(fakeCurl))

			cmd := exec.Command("sh", "install.sh")
			cmd.Env = append(os.Environ(),
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"RELEASE_DIR="+release, "MISSING_STATUS="+tc.status,
				"VERSION="+tc.version, "INSTALL_DIR="+dest)
			out, err := cmd.CombinedOutput()
			_, statErr := os.Stat(filepath.Join(dest, "oh-my-graph"))
			if tc.wantErr == "" {
				if err != nil || statErr != nil {
					t.Fatalf("install failed: %v %v\n%s", err, statErr, out)
				}
				return
			}
			if err == nil || statErr == nil || !strings.Contains(string(out), tc.wantErr) {
				t.Fatalf("want failure %q, got err=%v installed=%v\n%s", tc.wantErr, err, statErr == nil, out)
			}
		})
	}
}
