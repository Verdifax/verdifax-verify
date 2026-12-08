package main

// Case list of December 7, 2026, group e_cli: one test per NO TEST row under
// "Verifier CLI" in business-records/case-list/E-sdks-connector-cli.md. Each
// test checks the row's right answer on the command line as built from this
// working tree (caseVBinary, built once per run). Records are the genuine
// ones in testdata and the website's public demo downloads; nothing reaches
// the network except a local httptest server. SUSPECT rows already fixed in
// this batch are tested in caselist_v_test.go and are named here only in
// comments. Rows whose right answer the code does not give today are in
// caselist_e_cli_open_test.go, behind the caselist_open build tag.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
)

const (
	caseERun249  = "testdata/round18/run-249-production.json"
	caseERun3235 = "testdata/round59/run-3235-signoff-required.json"
	caseEMock    = "testdata/policy-gate/orchestrator-mock-allowed-run.json"
	caseEDemoDir = "../verdifax-website/public/demo/files-attested"
)

// caseEDemo unpacks one of the website's public demo downloads (genuine
// production jobs) into a temporary folder and returns the job folder. It
// skips when the website repository is not beside this one.
func caseEDemo(t *testing.T, name string) string {
	t.Helper()
	zr, err := zip.OpenReader(filepath.Join(caseEDemoDir, name+".zip"))
	if err != nil {
		t.Skipf("demo download %s not found beside this repository: %v", name, err)
	}
	defer zr.Close()
	dir := t.TempDir()
	for _, f := range zr.File {
		if strings.Contains(f.Name, "..") || f.FileInfo().IsDir() {
			continue
		}
		path := filepath.Join(dir, filepath.FromSlash(f.Name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, name)
}

func caseEExpect(t *testing.T, id string, got caseVResult, code int, inStderr, inStdout string) {
	t.Helper()
	if got.code != code || (inStderr != "" && !strings.Contains(got.stderr, inStderr)) || (inStdout != "" && !strings.Contains(got.stdout, inStdout)) {
		t.Errorf("%s: exit %d (want %d); stderr %q (want %q); stdout %.600q (want %q)", id, got.code, code, got.stderr, inStderr, got.stdout, inStdout)
	}
}

func caseENotRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("file permissions do not bind root")
	}
}

// ---- Invocation, help and version ----

func TestCaseE_CliInv_Invocation(t *testing.T) {
	// E-cli-inv-01: nothing given, nothing piped.
	caseEExpect(t, "E-cli-inv-01", caseVRun(t, []byte{}), 2,
		"no bundle provided (pass a file path, an https:// URL, or pipe to stdin; --help for usage)", "")

	// E-cli-inv-03: --help and -h print the usage on stderr and exit 0.
	for _, h := range []string{"--help", "-h"} {
		got := caseVRun(t, []byte{}, h)
		if got.code != 0 || !strings.Contains(got.stderr, "USAGE") || !strings.Contains(got.stderr, "EXIT") || got.stdout != "" {
			t.Errorf("E-cli-inv-03 %s: exit %d stdout %q stderr %.200q", h, got.code, got.stdout, got.stderr)
		}
	}

	// E-cli-inv-05: an unknown flag.
	got := caseVRun(t, []byte{}, "--nope", caseERun249)
	if got.code != 2 || !strings.HasPrefix(got.stderr, "flag provided but not defined: -nope\n") || !strings.Contains(got.stderr, "USAGE") || got.stdout != "" {
		t.Errorf("E-cli-inv-05: exit %d stdout %q stderr %.200q", got.code, got.stdout, got.stderr)
	}

	// E-cli-inv-07: --version with a record or any other mode prints the
	// version alone and exits 0; nothing else is checked.
	for _, args := range [][]string{
		{"--version", caseERun249},
		{"--version", "--job", "/nonexistent"},
		{"--version", "--signals", "/nonexistent"},
		{"--version", "--strict", "--policy", "/nonexistent", "/nonexistent.json"},
	} {
		got := caseVRun(t, []byte{}, args...)
		if got.code != 0 || got.stdout != "verdifax-verify version "+toolVersion()+"\n" {
			t.Errorf("E-cli-inv-07 %v: exit %d stdout %q stderr %q", args, got.code, got.stdout, got.stderr)
		}
	}

	// E-cli-inv-11: --keys with a record or other flags prints the keys and
	// exits 0; the record is not read.
	for _, args := range [][]string{{"--keys", caseERun249}, {"--keys", "--strict"}, {"--keys", "/nonexistent.json"}} {
		got := caseVRun(t, []byte{}, args...)
		if got.code != 0 || !strings.Contains(got.stdout, "Verdifax log-signing key 1") || strings.Contains(got.stdout, "VERDICT") {
			t.Errorf("E-cli-inv-11 %v: exit %d stdout %.200q stderr %q", args, got.code, got.stdout, got.stderr)
		}
	}

	// E-cli-inv-12: a flag after the record path is refused.
	caseEExpect(t, "E-cli-inv-12", caseVRun(t, nil, caseERun249, "--json"), 2,
		`unexpected argument "--json" after the record path; flags such as --policy go before the path`, "")
	caseEExpect(t, "E-cli-inv-12 second path", caseVRun(t, nil, caseERun249, caseERun249), 2, "unexpected argument", "")
}

// E-cli-inv-02: with no path and a terminal on stdin, the verifier waits for
// input until end of input and checks what was typed; no prompt is printed.
// The terminal is a pseudo-terminal opened by Python's pty module.
func TestCaseE_CliInv02_TerminalStdinIsReadToTheEnd(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is needed to open a pseudo-terminal")
	}
	script := `
import os, pty, subprocess, sys, time
m, s = pty.openpty()
p = subprocess.Popen([sys.argv[1]], stdin=s, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
os.close(s)
time.sleep(1.0)
waiting = p.poll() is None
os.write(m, b'{}\n')
time.sleep(0.2)
os.write(m, b'\x04')
out, err = p.communicate(timeout=30)
print("waiting=%s exit=%d isatty=1" % (waiting, p.returncode))
sys.stdout.write("STDOUT:" + out.decode() + "\nSTDERR:" + err.decode())
`
	out, runErr := exec.Command(py, "-I", "-c", script, caseVBinary(t)).CombinedOutput()
	if runErr != nil {
		t.Fatalf("pty run: %v\n%s", runErr, out)
	}
	text := string(out)
	t.Logf("%s", text)
	// It was still waiting a second after it started; after the typed text
	// and end of input it checked what was typed ({} is not a record, exit 2).
	if !strings.Contains(text, "waiting=True exit=2") || !strings.Contains(text, "missing kind or manifest_hash") || !strings.Contains(text, "STDOUT:\n") {
		t.Fatalf("E-cli-inv-02: the verifier must wait for terminal input to its end and check it, printing no prompt:\n%s", text)
	}
}

// E-cli-inv-13: one dash and --flag=value read exactly as --flag value.
func TestCaseE_CliInv13_OneDashAndEqualsFormsAreAccepted(t *testing.T) {
	two := caseVRun(t, nil, "--json", caseERun249)
	one := caseVRun(t, nil, "-json", caseERun249)
	if two.code != 0 || one.code != two.code || one.stdout != two.stdout {
		t.Errorf("E-cli-inv-13 -json: exit %d vs %d, same output %v", one.code, two.code, one.stdout == two.stdout)
	}
	spaced := caseVRun(t, nil, "--policy", "/nonexistent-policy.json", caseERun249)
	equals := caseVRun(t, nil, "--policy=/nonexistent-policy.json", caseERun249)
	single := caseVRun(t, nil, "-policy=/nonexistent-policy.json", caseERun249)
	for name, got := range map[string]caseVResult{"--policy=": equals, "-policy=": single} {
		if got.code != spaced.code || got.stderr != spaced.stderr || got.code != 2 {
			t.Errorf("E-cli-inv-13 %s: exit %d %q, want the --policy FILE answer exit %d %q", name, got.code, got.stderr, spaced.code, spaced.stderr)
		}
	}
}

// E-cli-inv-09 SUSPECT: fixed; caselist_v_test.go:TestCaseE_CliInv09_HeaderNamesTheBuildsVersion.
// E-cli-inv-14 SUSPECT: fixed; caselist_v_test.go:TestCaseE_CliInv14_AccountPolicyHelpReadsAsOneSentence.

// ---- Record input: files, stdin and URLs ----

func TestCaseE_CliFile_LocalInput(t *testing.T) {
	record, err := os.ReadFile(caseERun249)
	if err != nil {
		t.Fatal(err)
	}
	byPath := caseVRun(t, nil, caseERun249)
	if byPath.code != 0 {
		t.Fatalf("control: run 249 by path exits %d", byPath.code)
	}

	// E-cli-file-02: piped on stdin, same report and exit as the file.
	piped := caseVRun(t, record)
	if piped.code != byPath.code || piped.stdout != byPath.stdout {
		t.Errorf("E-cli-file-02: piped exit %d, same report %v", piped.code, piped.stdout == byPath.stdout)
	}

	// E-cli-file-03: "-" is a file named "-", not stdin.
	caseEExpect(t, "E-cli-file-03", caseVRun(t, record, "-"), 2, "read failed: open -: no such file or directory", "")

	// E-cli-file-04: a missing file.
	caseEExpect(t, "E-cli-file-04", caseVRun(t, nil, "/nonexistent/run.json"), 2, "read failed: open /nonexistent/run.json: no such file or directory", "")

	// E-cli-file-05: a file without read permission.
	caseENotRoot(t)
	locked := caseVWrite(t, "locked.json", record)
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	caseEExpect(t, "E-cli-file-05", caseVRun(t, nil, locked), 2, "read failed:", "")
	if got := caseVRun(t, nil, locked); !strings.Contains(got.stderr, "permission denied") {
		t.Errorf("E-cli-file-05: %q", got.stderr)
	}
	_ = os.Chmod(locked, 0o600)

	// E-cli-file-06: a directory.
	caseEExpect(t, "E-cli-file-06", caseVRun(t, nil, t.TempDir()), 2, "is a directory", "")

	// E-cli-file-08: plain text is not well-formed JSON: exit 1, named as
	// such, not as "ambiguous" (the answer E-cli-file-07's fix gives).
	text := caseVRun(t, nil, caseVWrite(t, "text.json", []byte("hello, this is not JSON\n")))
	if text.code != 1 || !strings.Contains(text.stdout, "the input is not well-formed JSON") || strings.Contains(text.stdout, "ambiguous") {
		t.Errorf("E-cli-file-08: exit %d %.300q", text.code, text.stdout)
	}

	// E-cli-file-09: a record cut off part way: the same answer.
	cut := caseVRun(t, nil, caseVWrite(t, "cut.json", record[:len(record)/2]))
	if cut.code != 1 || !strings.Contains(cut.stdout, "the input is not well-formed JSON") || strings.Contains(cut.stdout, "ambiguous") {
		t.Errorf("E-cli-file-09: exit %d %.300q", cut.code, cut.stdout)
	}

	// E-cli-file-10: a JSON list or a bare number.
	caseEExpect(t, "E-cli-file-10 list", caseVRun(t, nil, caseVWrite(t, "list.json", []byte("[]"))), 2, "invalid bundle JSON: json: cannot unmarshal array", "")
	caseEExpect(t, "E-cli-file-10 number", caseVRun(t, nil, caseVWrite(t, "num.json", []byte("42"))), 2, "invalid bundle JSON: json: cannot unmarshal number", "")

	// E-cli-file-11: an object that is not a record.
	for name, doc := range map[string]string{"empty": `{}`, "no manifest_hash": `{"kind":"verdifax.audit_bundle.v1"}`, "no kind": `{"manifest_hash":"` + strings.Repeat("a", 64) + `"}`} {
		caseEExpect(t, "E-cli-file-11 "+name, caseVRun(t, nil, caseVWrite(t, "obj.json", []byte(doc))), 2,
			"not a Verdifax audit bundle or receipt document (missing kind or manifest_hash)", "")
	}

	// E-cli-file-12: a byte-order mark.
	caseEExpect(t, "E-cli-file-12", caseVRun(t, nil, caseVWrite(t, "bom.json", append([]byte{0xEF, 0xBB, 0xBF}, record...))), 2,
		"the file starts with a byte-order mark", "save it as UTF-8 without one"[:0])

	// E-cli-file-17: a feed page or a history list given as the record is
	// refused, never verified.
	feed := caseVRun(t, nil, caseVWrite(t, "feed.json", []byte(`{"events":[],"next_after":0}`)))
	if feed.code == 0 || strings.Contains(feed.stdout, "VERIFIED") {
		t.Errorf("E-cli-file-17 feed page: exit %d %.300q", feed.code, feed.stdout)
	}
	history := caseVRun(t, nil, "testdata/round59/account-500-signoff-history.json")
	if history.code != 2 || !strings.Contains(history.stderr, "cannot unmarshal array") {
		t.Errorf("E-cli-file-17 history list: exit %d %q", history.code, history.stderr)
	}

	// E-cli-file-18: a very large local file or stdin is read whole, with no
	// size cap (over the 32 MiB URL cap here).
	big := append(bytes.Repeat([]byte(" "), 40<<20), record...)
	bigPath := caseVWrite(t, "big.json", big)
	for name, got := range map[string]caseVResult{"file": caseVRun(t, nil, bigPath), "stdin": caseVRun(t, big)} {
		if got.code != 0 || strings.Contains(got.stderr, "size limit") || !strings.Contains(got.stdout, "VERDICT: ✓ VERIFIED AND ANCHORED") {
			t.Errorf("E-cli-file-18 %s: exit %d stderr %q", name, got.code, got.stderr)
		}
	}
}

// E-cli-file-07 SUSPECT: fixed; caselist_v_test.go:TestCaseE_CliFile07_EmptyAndMalformedInputAreNamed.

// E-cli-file-14: a receipt document with a key the verifier does not model.
func TestCaseE_CliFile14_AmbiguousReceiptFails(t *testing.T) {
	raw, err := os.ReadFile("testdata/round59/run-3236-account-refusal-receipt.json")
	if err != nil {
		t.Fatal(err)
	}
	if got := caseVRun(t, nil, caseVWrite(t, "receipt.json", raw)); got.code != 0 {
		t.Fatalf("control: the genuine receipt exits %d\n%s", got.code, got.stdout)
	}
	changed := regexp.MustCompile(`"receipt_context":\s*\{`).ReplaceAll(raw, []byte(`"receipt_context":{"unmodeled_key":1,`))
	if bytes.Equal(changed, raw) {
		t.Fatal("receipt_context not found")
	}
	got := caseVRun(t, nil, caseVWrite(t, "receipt-x.json", changed))
	if got.code != 1 || !strings.Contains(got.stdout, "Receipt JSON:") || !strings.Contains(got.stdout, "FAILED") || !strings.Contains(got.stdout, "ambiguous") {
		t.Errorf("E-cli-file-14: exit %d\n%.800s", got.code, got.stdout)
	}
}

// E-cli-file-19, -20, -21, -22, E-cli-off-02, -03: a record given as a URL.
func TestCaseE_CliFile_URLInput(t *testing.T) {
	record, err := os.ReadFile(caseERun249)
	if err != nil {
		t.Fatal(err)
	}
	var gets int
	var accept, agent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/runs/249/bundle.json":
			gets++
			accept, agent = r.Header.Get("Accept"), r.Header.Get("User-Agent")
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_, _ = w.Write(record)
		case "/missing":
			http.NotFound(w, r)
		case "/broken":
			w.WriteHeader(http.StatusInternalServerError)
		case "/huge":
			chunk := bytes.Repeat([]byte(" "), 1<<20)
			for i := 0; i < 33; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
			_, _ = w.Write(record)
		}
	}))
	defer srv.Close()

	// E-cli-file-19 and E-cli-file-22 (the stand-in serves plain http://):
	// one GET, Accept application/json, the verifier's user agent, then
	// verified exactly as the file.
	url := srv.URL + "/runs/249/bundle.json"
	got := caseVRun(t, nil, url)
	byPath := caseVRun(t, nil, caseERun249)
	if got.code != 0 || got.stdout != byPath.stdout || gets != 1 || accept != "application/json" || agent != "verdifax-verify/"+toolVersion() {
		t.Errorf("E-cli-file-19/E-cli-file-22: exit %d, same report %v, GETs %d, Accept %q, User-Agent %q", got.code, got.stdout == byPath.stdout, gets, accept, agent)
	}
	// E-cli-file-22: an argument starting with http:// is never read as a
	// local path, even when such a path could exist.
	caseEExpect(t, "E-cli-file-22", caseVRun(t, nil, "http://127.0.0.1:1/run.json"), 2, "http fetch failed", "")

	// E-cli-file-20: a non-2xx answer.
	caseEExpect(t, "E-cli-file-20 404", caseVRun(t, nil, srv.URL+"/missing"), 2, "http fetch returned 404 Not Found (expected 2xx) for "+srv.URL+"/missing", "")
	caseEExpect(t, "E-cli-file-20 500", caseVRun(t, nil, srv.URL+"/broken"), 2, "http fetch returned 500 Internal Server Error (expected 2xx)", "")

	// E-cli-file-21: a body over 32 MiB.
	caseEExpect(t, "E-cli-file-21", caseVRun(t, nil, srv.URL+"/huge"), 2, "bundle exceeds 33554432 byte size limit", "")

	// E-cli-off-02: the host cannot be reached: exit 2, nothing verified.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + ln.Addr().String() + "/runs/249/bundle.json"
	ln.Close()
	down := caseVRun(t, nil, closed)
	if down.code != 2 || !strings.Contains(down.stderr, "http fetch failed") || strings.Contains(down.stdout, "VERIFIED") || down.stdout != "" {
		t.Errorf("E-cli-off-02: exit %d stdout %q stderr %q", down.code, down.stdout, down.stderr)
	}
}

// E-cli-off-03: a slow endpoint: the verifier gives up after 30 seconds.
func TestCaseE_CliOff03_SlowURLTimesOutAfter30Seconds(t *testing.T) {
	if testing.Short() {
		t.Skip("waits 30 seconds")
	}
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(60 * time.Second):
		}
	}))
	defer func() { close(release); srv.Close() }()
	start := time.Now()
	got := caseVRun(t, nil, srv.URL+"/slow.json")
	took := time.Since(start)
	t.Logf("exit %d after %s: %s", got.code, took, got.stderr)
	if got.code != 2 || !strings.Contains(got.stderr, "http fetch failed") || took < 29*time.Second || took > 45*time.Second {
		t.Errorf("E-cli-off-03: exit %d after %s, %q", got.code, took, got.stderr)
	}
}

// E-cli-off-01: with the network turned off (a macOS sandbox profile that
// denies every network operation), a record file and the same record on
// stdin get the same verdict as online; the URL fetch, the one network use,
// fails inside the same sandbox, which shows the sandbox is in force.
func TestCaseE_CliOff01_NoNetworkSameVerdict(t *testing.T) {
	sandbox, err := exec.LookPath("sandbox-exec")
	if err != nil || runtime.GOOS != "darwin" {
		t.Skip("needs macOS sandbox-exec to turn the network off for one process")
	}
	bin := caseVBinary(t)
	profile := "(version 1)(allow default)(deny network*)"
	online := caseVRun(t, nil, caseERun249)
	run := func(stdin []byte, args ...string) caseVResult {
		cmd := exec.Command(sandbox, append([]string{"-p", profile, bin}, args...)...)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		code := 0
		if runErr := cmd.Run(); runErr != nil {
			exitErr, ok := runErr.(*exec.ExitError)
			if !ok {
				t.Fatal(runErr)
			}
			code = exitErr.ExitCode()
		}
		return caseVResult{code: code, stdout: out.String(), stderr: errOut.String()}
	}
	record, _ := os.ReadFile(caseERun249)
	for name, got := range map[string]caseVResult{"file": run(nil, caseERun249), "stdin": run(record)} {
		if got.code != online.code || got.stdout != online.stdout {
			t.Errorf("E-cli-off-01 %s offline: exit %d (online %d), same report %v, stderr %q", name, got.code, online.code, got.stdout == online.stdout, got.stderr)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(record) }))
	defer srv.Close()
	if got := run(nil, srv.URL+"/run.json"); got.code != 2 || !strings.Contains(got.stderr, "http fetch failed") {
		t.Errorf("E-cli-off-01 control: the URL fetch inside the sandbox must fail: exit %d %q", got.code, got.stderr)
	}
}

// ---- Output and exit-policy flags ----

func TestCaseE_CliFlag_ExitPolicy(t *testing.T) {
	// E-cli-flag-09: --allow-partial does not save a record that is not
	// anchored, or one that FAILED.
	caseEExpect(t, "E-cli-flag-09 unanchored", caseVRun(t, nil, "--allow-partial", caseEMock), 1, "", "NOT ANCHORED")
	record, _ := os.ReadFile(caseERun249)
	var b map[string]any
	if err := json.Unmarshal(record, &b); err != nil {
		t.Fatal(err)
	}
	b["run_id"] = 250
	changed, _ := json.Marshal(b)
	caseEExpect(t, "E-cli-flag-09 failed", caseVRun(t, nil, "--allow-partial", caseVWrite(t, "changed.json", changed)), 1, "", "VERDICT: ✗ FAILED")

	// E-cli-flag-21: --strict-signoff on a record whose rule requires no
	// sign-off has no effect.
	plain := caseVRun(t, nil, caseERun249)
	strict := caseVRun(t, nil, "--strict-signoff", caseERun249)
	if strict.code != 0 || strict.stdout != plain.stdout {
		t.Errorf("E-cli-flag-21: exit %d, same report %v", strict.code, strict.stdout == plain.stdout)
	}
}

// E-cli-flag-11: --allow-partial with --job turns OPEN and
// COMPLETE_EXCEPT_DELETED from exit 3 into exit 0 (genuine demo jobs).
func TestCaseE_CliFlag11_AllowPartialWithJob(t *testing.T) {
	open := caseEDemo(t, "stopped-247")
	caseEExpect(t, "E-cli-flag-11 OPEN", caseVRun(t, nil, "--job", filepath.Join(open, "steps")), 3, "", "VERDICT: OPEN")
	caseEExpect(t, "E-cli-flag-11 OPEN allowed", caseVRun(t, nil, "--job", filepath.Join(open, "steps"), "--allow-partial"), 0, "", "VERDICT: OPEN")

	// COMPLETE_EXCEPT_DELETED takes the same branch (jobmap.go, the
	// "OPEN", "COMPLETE_EXCEPT_DELETED" case). The genuine deleted-step demo
	// job's verdict step also requires a sign-off that no file in its
	// download shows, so it reads SIGN-OFF NOT SHOWN (exit 4 comes before
	// 3), with the map's own reading COMPLETE_EXCEPT_DELETED; --allow-partial
	// does not change exit 4.
	deleted := caseEDemo(t, "claims-review-4f8b28f36caa-20261126T014506Z")
	for _, extra := range [][]string{nil, {"--allow-partial"}} {
		got := caseVRun(t, nil, append([]string{"--job", filepath.Join(deleted, "steps"), "--json"}, extra...)...)
		var rep struct {
			Verdict    string `json:"verdict"`
			MapVerdict string `json:"map_verdict"`
		}
		if err := json.Unmarshal([]byte(got.stdout), &rep); err != nil || got.code != 4 || rep.MapVerdict != "COMPLETE_EXCEPT_DELETED" || rep.Verdict != "SIGNOFF_NOT_SHOWN" {
			t.Errorf("E-cli-flag-11 deleted-step job %v: exit %d verdict %q map %q %v", extra, got.code, rep.Verdict, rep.MapVerdict, err)
		}
	}
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// E-cli-flag-17, E-cli-flag-18, E-cli-flag-19 SUSPECT: fixed; caselist_v_test.go:TestCaseE_CliFlag17_SummaryVerdictMatchesTheExitCode,
// TestCaseE_CliFlag18_SignOffNotShownIsNoCryptographicMismatch, TestCaseE_CliFlag19_SummaryHelpSaysItReplacesTheReport.

// ---- Companion file flags on a record or receipt ----

func TestCaseE_CliFlag_UnreadableCompanionFiles(t *testing.T) {
	missing := "/nonexistent/companion.json"
	receipt := "testdata/round59/run-3236-account-refusal-receipt.json"
	cases := []struct {
		id   string
		args []string
		want string
	}{
		// E-cli-flag-26: --policy, on a bundle and on a receipt.
		{"E-cli-flag-26 bundle", []string{"--policy", missing, caseERun249}, "read --policy: open " + missing},
		{"E-cli-flag-26 receipt", []string{"--policy", missing, receipt}, "read --policy: open " + missing},
		// E-cli-flag-29: the history and account policy files.
		{"E-cli-flag-29 policy-history", []string{"--policy-history", missing, caseERun249}, "read --policy-history: open " + missing},
		{"E-cli-flag-29 account-policy", []string{"--account-policy", missing, caseERun249}, "read --account-policy: open " + missing},
		{"E-cli-flag-29 account-policy-history", []string{"--account-policy-history", missing, caseERun249}, "read --account-policy-history: open " + missing},
		// E-cli-flag-34: --signoff and --signoff-history.
		{"E-cli-flag-34 signoff", []string{"--signoff", missing, caseERun3235}, "read --signoff: open " + missing},
		{"E-cli-flag-34 signoff-history", []string{"--signoff-history", missing, caseERun3235}, "read --signoff-history: open " + missing},
		// E-cli-flag-45: --signer-key and --request.
		{"E-cli-flag-45 signer-key", []string{"--signer-key", missing, caseERun249}, "read --signer-key: open " + missing},
		{"E-cli-flag-45 request", []string{"--request", missing, caseERun3235}, "read --request: open " + missing},
		// E-cli-flag-49: --copy-signoff.
		{"E-cli-flag-49", []string{"--copy-statement", missing, "--copy-token", "abc", "--copy-signoff", missing + "2", caseERun249}, "read --copy-signoff: open " + missing + "2"},
	}
	for _, c := range cases {
		got := caseVRun(t, nil, c.args...)
		if got.code != 2 || !strings.Contains(got.stderr, c.want) || strings.Contains(got.stdout, "VERDICT") {
			t.Errorf("%s: exit %d stderr %q stdout %.200q", c.id, got.code, got.stderr, got.stdout)
		}
	}
}

// E-cli-flag-31: --aivp-trace whose file cannot be read, on a genuine step
// that seals an AI review (claims-review demo job): exit 2, no verdict.
func TestCaseE_CliFlag31_UnreadableAivpTraceIsExit2(t *testing.T) {
	job := caseEDemo(t, "claims-review-15f40d85cc25-20261126T013251Z")
	step := filepath.Join(job, "steps", "claims.json")
	if got := caseVRun(t, nil, "--aivp-trace", filepath.Join(job, "traces", "claims.txt"), step); got.code != 0 {
		t.Fatalf("control: the step with its own trace exits %d\n%s", got.code, got.stdout)
	}
	got := caseVRun(t, nil, "--aivp-trace", "/nonexistent/trace.txt", step)
	if got.code != 2 || !strings.Contains(got.stderr, "read --aivp-trace: open /nonexistent/trace.txt") || strings.Contains(got.stdout, "VERDICT") {
		t.Errorf("E-cli-flag-31: exit %d stderr %q stdout %.200q", got.code, got.stderr, got.stdout)
	}
}

// E-cli-flag-35: --approver-key without --signoff fails the record, exit 1.
// E-cli-flag-37: an unreadable --approver-key is exit 2 only when the
// sign-offs verified; when they fail, the key file is never read, exit 1.
func TestCaseE_CliFlag_ApproverKey(t *testing.T) {
	caseEExpect(t, "E-cli-flag-35", caseVRun(t, nil, "--approver-key", "/nonexistent/key", caseERun3235), 1, "", "--approver-key given without --signoff")

	signoffs := "testdata/round59/run-3235-signoffs.json"
	history := "testdata/round59/account-500-signoff-history.json"
	good := caseVRun(t, nil, "--signoff-head-max-age", "876000h", "--signoff", signoffs, "--signoff-history", history, "--approver-key", "/nonexistent/key", caseERun3235)
	caseEExpect(t, "E-cli-flag-37 sign-offs verify", good, 2, "read --approver-key: open /nonexistent/key", "")

	raw, err := os.ReadFile(signoffs)
	if err != nil {
		t.Fatal(err)
	}
	broken := bytes.Replace(raw, []byte(`"decision":"approve"`), []byte(`"decision":"reject"`), 1)
	if bytes.Equal(broken, raw) {
		t.Fatal("no approve decision to change")
	}
	bad := caseVRun(t, nil, "--signoff", caseVWrite(t, "signoffs.json", broken), "--approver-key", "/nonexistent/key", caseERun3235)
	if bad.code != 1 || strings.Contains(bad.stderr, "read --approver-key") || !strings.Contains(bad.stdout, "VERDICT: ✗ FAILED") {
		t.Errorf("E-cli-flag-37 sign-offs fail: exit %d stderr %q\n%s", bad.code, bad.stderr, lastLines(bad.stdout, 4))
	}
}

// E-cli-flag-32, E-cli-flag-42, E-cli-flag-43 SUSPECT: fixed; caselist_v_test.go:TestCaseE_CliFlag32_AivpTracesOutsideAJobIsRefused,
// TestCaseE_CliFlag42_WrongSignerKeyFailsEveryField, TestCaseE_CliFlag43_WrongRequestFileFailsEveryField.

// ---- Feed and report flags ----

func TestCaseE_CliFlag_FeedFlags(t *testing.T) {
	job := caseEDemo(t, "stopped-247")
	feed := filepath.Join(job, "signals.json")
	dir := t.TempDir()
	notKey := filepath.Join(dir, "not-a-key")
	if err := os.WriteFile(notKey, []byte("not a key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	notHead := filepath.Join(dir, "not-a-head.json")
	if err := os.WriteFile(notHead, []byte(`{"x":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	period := []string{"--from", "2026-11-01T00:00:00Z", "--to", "2026-11-02T00:00:00Z"}
	cases := []struct {
		id   string
		args []string
		code int
		want string
	}{
		// E-cli-flag-51: --signals file missing.
		{"E-cli-flag-51", []string{"--signals", "/nonexistent/feed.json"}, 2, "read --signals: open /nonexistent/feed.json"},
		// E-cli-flag-53: --owner-request-key not a key, or unreadable.
		{"E-cli-flag-53 not a key", []string{"--signals", feed, "--owner-request-key", notKey}, 2, "--owner-request-key: " + notKey + " does not hold a base64 Ed25519 public key"},
		{"E-cli-flag-53 unreadable", []string{"--signals", feed, "--owner-request-key", "/nonexistent/key"}, 2, "--owner-request-key"},
		{"E-cli-flag-53 response times", []string{"--signals", feed, "--response-times", "--owner-request-key", notKey}, 2, "does not hold a base64 Ed25519 public key"},
		// E-cli-flag-55: --signals-policy not a policy, or unreadable.
		{"E-cli-flag-55 not a policy", []string{"--signals", feed, "--signals-policy", notKey}, 2, "--signals-policy: " + notKey + " is not a policy this verifier reads"},
		{"E-cli-flag-55 unreadable", []string{"--signals", feed, "--signals-policy", "/nonexistent/policy.json"}, 2, "--signals-policy:"},
		// E-cli-flag-59: --target 366 days accepted, one second more refused.
		{"E-cli-flag-59 8784h1s", append([]string{"--signals", feed, "--response-times", "--target", "8784h1s"}, period...), 2, "--target must be from 1 second to 366 days"},
		{"E-cli-flag-59 31622401", append([]string{"--signals", feed, "--response-times", "--target", "31622401"}, period...), 2, "--target must be from 1 second to 366 days"},
		// E-cli-flag-61: --from or --to malformed.
		{"E-cli-flag-61 from", []string{"--signals", feed, "--response-times", "--from", "yesterday", "--to", "2026-11-02T00:00:00Z"}, 2, "--from must be an RFC 3339 time such as 2026-11-01T00:00:00Z"},
		{"E-cli-flag-61 date only", []string{"--signals", feed, "--response-times", "--from", "2026-11-01", "--to", "2026-11-02T00:00:00Z"}, 2, "--from must be an RFC 3339 time"},
		{"E-cli-flag-61 to", []string{"--signals", feed, "--response-times", "--from", "2026-11-01T00:00:00Z", "--to", "tomorrow"}, 2, "--to must be an RFC 3339 time"},
		// E-cli-flag-66: --from equal to --to.
		{"E-cli-flag-66", []string{"--signals", feed, "--response-times", "--from", "2026-11-01T00:00:00Z", "--to", "2026-11-01T00:00:00Z"}, 1, "the period must end after it starts"},
		// E-cli-flag-69: --summary-head that is not a head statement.
		{"E-cli-flag-69", []string{"--signals", feed, "--summary", notHead, "--summary-head", notHead}, 2, "--summary-head is not a feed head statement"},
	}
	for _, c := range cases {
		got := caseVRun(t, nil, c.args...)
		if got.code != c.code || !strings.Contains(got.stderr+got.stdout, c.want) {
			t.Errorf("%s: exit %d (want %d), stderr %q, stdout %.300q, want %q", c.id, got.code, c.code, got.stderr, got.stdout, c.want)
		}
	}
	// E-cli-flag-59: exactly 366 days is accepted (the run goes on to read
	// and measure the feed).
	for _, v := range []string{"8784h", "31622400"} {
		got := caseVRun(t, nil, append([]string{"--signals", feed, "--response-times", "--target", v}, period...)...)
		if got.code == 2 || strings.Contains(got.stderr, "--target") {
			t.Errorf("E-cli-flag-59 %s refused: exit %d %q", v, got.code, got.stderr)
		}
	}
	if s, err := parseTargetFlag("8784h"); err != nil || *s != artifacts.MaxTargetSeconds {
		t.Errorf("E-cli-flag-59: 8784h is %v %v, want %d", s, err, artifacts.MaxTargetSeconds)
	}
}

// E-cli-flag-63: with only --from for a pack, only the start is compared;
// the pack's own end is used.
func TestCaseE_CliFlag63_OnlyFromForAPack(t *testing.T) {
	f := reportFeed(t)
	h := f.head()
	atCheck(t, time.Unix(h.Anchor.IntegratedTime, 0).Add(time.Minute))
	request := int64(120)
	from, to := feedStart, feedStart.Add(time.Hour)
	pack := encode(t, packOf(t, f, h, from, to, &request))
	c := checkResponseTimes(pack, nil, nil, nil, nil, from, time.Time{})
	if !c.OK {
		t.Fatalf("E-cli-flag-63: --from equal to the pack's start, no --to: %s", c.Reason)
	}
	if c := checkResponseTimes(pack, nil, nil, nil, nil, from.Add(time.Minute), time.Time{}); c.OK || !strings.Contains(c.Reason, "--from and --to give another period") {
		t.Errorf("E-cli-flag-63: a --from other than the pack's start must fail: %+v", c.Reason)
	}
	if c := checkResponseTimes(pack, nil, nil, nil, nil, from, to.Add(time.Minute)); c.OK {
		t.Errorf("E-cli-flag-63 control: a --to other than the pack's end fails")
	}
}

// E-cli-flag-67: --response-times and --summary on a feed whose event is
// committed only by a later entry: exit 3, 0 with --allow-partial.
func TestCaseE_CliFlag67_ReportsOnACommittedLaterFeedExit3(t *testing.T) {
	f := reportFeed(t)
	f.runSealed()
	h := f.head()
	logged := time.Unix(h.Anchor.IntegratedTime, 0)
	atCheck(t, logged.Add(time.Minute))
	events := withoutLogEntry(t, f.events, len(f.events)-2)
	page := pageWithHead(t, events, h)
	if c := checkSignalFeed(page, nil); !c.OK || c.CommittedLater != 1 {
		t.Fatalf("control: the feed holds one event committed by a later entry: ok=%v later=%d %s", c.OK, c.CommittedLater, c.Reason)
	}
	dir := t.TempDir()
	feedPath := filepath.Join(dir, "feed.json")
	if err := os.WriteFile(feedPath, page, 0o600); err != nil {
		t.Fatal(err)
	}
	summaryPath := filepath.Join(dir, "summary.json")
	f.events = events
	if err := os.WriteFile(summaryPath, summaryOf(t, f, h, feedStart, logged.Add(-time.Minute), logged.Add(time.Minute), nil), 0o600); err != nil {
		t.Fatal(err)
	}
	from, to := feedStart.Format(time.RFC3339), feedStart.Add(time.Hour).Format(time.RFC3339)
	for name, got := range map[string][2]int{
		"--response-times":                 {runResponseTimesMode(feedPath, "", "", "", "", from, to, true, false), 3},
		"--response-times --allow-partial": {runResponseTimesMode(feedPath, "", "", "", "", from, to, true, true), 0},
		"--summary":                        {runSummaryMode(summaryPath, "", feedPath, "", "", "", true, false), 3},
		"--summary --allow-partial":        {runSummaryMode(summaryPath, "", feedPath, "", "", "", true, true), 0},
	} {
		if got[0] != got[1] {
			t.Errorf("E-cli-flag-67 %s: exit %d, want %d", name, got[0], got[1])
		}
	}
}

// ---- Job mode ----

func TestCaseE_CliJob_JobMode(t *testing.T) {
	job := caseEDemo(t, "stopped-247")
	steps := filepath.Join(job, "steps")

	// E-cli-job-02: an OPEN job, exit 3 (also as JSON).
	caseEExpect(t, "E-cli-job-02", caseVRun(t, nil, "--job", steps), 3, "", "VERDICT: OPEN")
	asJSON := caseVRun(t, nil, "--job", steps, "--json")
	var rep struct {
		Verdict string `json:"verdict"`
	}
	if asJSON.code != 3 || json.Unmarshal([]byte(asJSON.stdout), &rep) != nil || rep.Verdict != "OPEN" {
		t.Errorf("E-cli-job-02 --json: exit %d verdict %q", asJSON.code, rep.Verdict)
	}

	// E-cli-job-05: no .json files, a missing folder, a file path.
	empty := t.TempDir()
	for name, path := range map[string]string{"empty folder": empty, "missing folder": filepath.Join(empty, "nope"), "a file": filepath.Join(job, "job.json")} {
		caseEExpect(t, "E-cli-job-05 "+name, caseVRun(t, nil, "--job", path), 2, "no .json records in "+path, "")
	}

	// E-cli-job-06: a .json file in the folder that cannot be read.
	caseENotRoot(t)
	locked := t.TempDir()
	intake, _ := os.ReadFile(filepath.Join(steps, "intake.json"))
	caseVWriteIn(t, locked, "intake.json", intake)
	caseVWriteIn(t, locked, "unreadable.json", intake)
	if err := os.Chmod(filepath.Join(locked, "unreadable.json"), 0o000); err != nil {
		t.Fatal(err)
	}
	caseEExpect(t, "E-cli-job-06", caseVRun(t, nil, "--job", locked), 2, "unreadable.json: permission denied", "")
	_ = os.Chmod(filepath.Join(locked, "unreadable.json"), 0o600)

	// E-cli-job-07: a .json file that is not a record: that record fails,
	// the job reads FAILED, exit 1.
	mixed := t.TempDir()
	caseVWriteIn(t, mixed, "intake.json", intake)
	caseVWriteIn(t, mixed, "notes.json", []byte(`{"note":"not a record"}`))
	caseEExpect(t, "E-cli-job-07", caseVRun(t, nil, "--job", mixed), 1, "", "VERDICT: ✗ FAILED")

	// E-cli-job-08: any flag outside the job's own list.
	for _, extra := range [][]string{{"--strict"}, {"--policy", "/x.json"}, {"--tamper-test"}, {"--signoff", "/x.json"}} {
		caseEExpect(t, "E-cli-job-08 "+extra[0], caseVRun(t, nil, append([]string{"--job", steps}, extra...)...), 2,
			"--job takes only --json, --allow-partial, --allow-unanchored, --self-hosted-receipt, --signer-key, --aivp-traces", "")
	}

	// E-cli-job-09: a record path as well.
	caseEExpect(t, "E-cli-job-09", caseVRun(t, nil, "--job", steps, filepath.Join(steps, "intake.json")), 2, "--job takes only --json", "")

	// E-cli-job-11: --signer-key unreadable.
	caseEExpect(t, "E-cli-job-11", caseVRun(t, nil, "--job", steps, "--signer-key", "/nonexistent/key"), 2, "read --signer-key: open /nonexistent/key", "")
}

// E-cli-job-13: --allow-unanchored counts unanchored bundles as passing
// steps, and --self-hosted-receipt counts a receipt under the self-hosted
// exemption.
func TestCaseE_CliJob13_UnanchoredAndSelfHostedStepsPass(t *testing.T) {
	final := caseVWithJob(t, &artifacts.JobLink{JobID: "job", StepID: "only", Final: true})
	dir := t.TempDir()
	caseVWriteIn(t, dir, "only.json", final)
	caseEExpect(t, "E-cli-job-13 without", caseVRun(t, nil, "--job", dir), 1, "", "VERDICT: ✗ FAILED")
	caseEExpect(t, "E-cli-job-13 --allow-unanchored", caseVRun(t, nil, "--job", dir, "--allow-unanchored"), 0, "", "COMPLETE")

	d := run242Stripped(t, "2026-10-17T12:00:00Z")
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if rec := recordFromReceipt("r.json", raw, jobOptions{allowUnanchored: true}); rec.Reason == "" {
		t.Error("E-cli-job-13 control: a receipt without anchor_required after the cutover fails without --self-hosted-receipt")
	}
	if rec := recordFromReceipt("r.json", raw, jobOptions{allowUnanchored: true, selfHosted: true}); rec.Reason != "" {
		t.Errorf("E-cli-job-13 --self-hosted-receipt: the exempt receipt must count as passing: %s", rec.Reason)
	}
}

// E-cli-job-15 SUSPECT: fixed; caselist_v_test.go:TestCaseE_CliJob15_SignOffRequiredStepInJobMode.

// ---- Tamper test ----

// E-cli-tamp-11: a record that cannot be decoded and re-encoded unchanged:
// exit 2, no result. The judge accepts only the original bytes, so the
// re-encoding is refused, as for a record whose re-encoding differs.
func TestCaseE_CliTamp11_RecordThatCannotBeReencoded(t *testing.T) {
	data := readTestRecord(t, caseERun249)
	onlyOriginal := func(b []byte) tamperVerdict { return tamperVerdict{accepted: bytes.Equal(b, data)} }
	for _, asJSON := range []bool{false, true} {
		var out bytes.Buffer
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		stderr := os.Stderr
		os.Stderr = w
		code := runTamperTestOutput(&out, data, onlyOriginal, false, asJSON)
		w.Close()
		os.Stderr = stderr
		errText, _ := io.ReadAll(r)
		all := out.String() + string(errText)
		if code != 2 || !strings.Contains(all, "tamper test: the record could not be decoded and re-encoded unchanged; no result") {
			t.Errorf("E-cli-tamp-11 json=%v: exit %d %q", asJSON, code, all)
		}
	}
}

// E-cli-tamp-10, E-cli-tamp-12 SUSPECT: fixed; caselist_v_test.go:TestCaseE_CliTamp10_TamperTestJSONWhenTheRecordFails,
// TestCaseE_CliTamp12_TamperTestRefusesFlagsItIgnores.

// ---- Standalone modes, conflicts ----

func TestCaseE_CliMode_StandaloneAndConflicts(t *testing.T) {
	feed := "testdata/round63/hosted-signals-2026-11-14.json"
	// E-cli-mode-06: --signals with a record path.
	caseEExpect(t, "E-cli-mode-06", caseVRun(t, nil, "--signals", feed, caseERun249), 2, "--signals checks a feed file and runs alone, with no record", "")
	// E-cli-mode-08: --signoff with no record and no history reads stdin.
	caseEExpect(t, "E-cli-mode-08 nothing piped", caseVRun(t, []byte{}, "--signoff", "testdata/round59/run-3235-signoffs.json"), 2, "no bundle provided", "")
	record, _ := os.ReadFile(caseERun3235)
	piped := caseVRun(t, record, "--signoff", "testdata/round59/run-3235-signoffs.json")
	byPath := caseVRun(t, nil, "--signoff", "testdata/round59/run-3235-signoffs.json", caseERun3235)
	if piped.code != byPath.code || piped.stdout != byPath.stdout {
		t.Errorf("E-cli-mode-08 piped record: exit %d, by path %d", piped.code, byPath.code)
	}

	// E-cli-conf-02: --feed-head-max-age given at its default without
	// --signals is still refused.
	caseEExpect(t, "E-cli-conf-02", caseVRun(t, nil, "--feed-head-max-age", "24h", caseERun249), 2, "--feed-head-max-age apply only with --signals", "")
	// E-cli-conf-03, -04, -05.
	caseEExpect(t, "E-cli-conf-03", caseVRun(t, nil, "--copy-anchor", "x", caseERun249), 2, "--copy-anchor applies only with --copy-statement", "")
	caseEExpect(t, "E-cli-conf-04", caseVRun(t, nil, "--copy-signoff", "x", caseERun249), 2, "--copy-signoff applies only with --copy-statement", "")
	caseEExpect(t, "E-cli-conf-05 statement alone", caseVRun(t, nil, "--copy-statement", "x", caseERun249), 2, "--copy-statement and --copy-token are given together", "")
	caseEExpect(t, "E-cli-conf-05 token alone", caseVRun(t, nil, "--copy-token", "x", caseERun249), 2, "--copy-statement and --copy-token are given together", "")
	// E-cli-conf-14: the flag misuse is reported before the record is read.
	got := caseVRun(t, nil, "--copy-anchor", "x", "/nonexistent/run.json")
	if got.code != 2 || !strings.Contains(got.stderr, "--copy-anchor applies only with --copy-statement") || strings.Contains(got.stderr, "read failed") {
		t.Errorf("E-cli-conf-14: exit %d %q", got.code, got.stderr)
	}
	// Kind-specific refusals come only after the record is read.
	got = caseVRun(t, nil, "--self-hosted-receipt", "/nonexistent/run.json")
	if got.code != 2 || !strings.Contains(got.stderr, "read failed") {
		t.Errorf("E-cli-conf-14 kind refusal after read: exit %d %q", got.code, got.stderr)
	}
}

// E-cli-mode-04, E-cli-mode-05, E-cli-mode-07 SUSPECT: fixed; caselist_v_test.go:TestCaseE_CliMode04_PipedRecordIsCheckedWithItsHistory,
// TestCaseE_CliMode05_HistoryModesRefuseOtherFlags, TestCaseE_CliMode07_SignalsRefusesFlagsItDoesNotTake.
// E-cli-exit-11 SUSPECT: fixed; caselist_v_test.go:TestCaseE_CliExit11_StrictSignOffNotShownStatesItsExitCode.
// E-cli-rec-01 SUSPECT: fixed; caselist_v_test.go:TestCaseE_CliRec01_MalformedJobBlockExitsOne.

// ---- Verdict words: the evidence summary states ----

// E-cli-tier-13: every state of the evidence summary has its own line.
func TestCaseE_CliTier13_EvidenceSummaryStates(t *testing.T) {
	data := readTestRecord(t, caseERun249)
	b, err := decodeBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	base := verify(b)
	cases := []struct {
		name   string
		mutate func(r *Report)
		field  func(s EvidenceSummary) string
		state  string
		line   string
	}{
		{"rekor failed", func(r *Report) { r.RekorAnchor.Performed, r.RekorAnchor.Match = true, false }, func(s EvidenceSummary) string { return s.RekorVerified }, "failed", "Rekor anchor:     FAILED"},
		{"rekor not verifiable", func(r *Report) { r.RekorAnchor.Performed, r.RekorAnchor.Unverifiable = false, true }, func(s EvidenceSummary) string { return s.RekorVerified }, "not_verifiable", "Rekor anchor:     NOT VERIFIABLE"},
		{"rekor not anchored", func(r *Report) { r.RekorAnchor.Performed, r.RekorAnchor.Unverifiable = false, false }, func(s EvidenceSummary) string { return s.RekorVerified }, "not_anchored", "Rekor anchor:     not anchored"},
		{"leaf foreign", func(r *Report) { r.LeafBinding.Performed, r.LeafBinding.Match = true, false }, func(s EvidenceSummary) string { return s.LeafBound }, "foreign", "Anchored leaf:    NOT this run's"},
		{"leaf not checked", func(r *Report) { r.LeafBinding.Performed = false }, func(s EvidenceSummary) string { return s.LeafBound }, "not_checked", "Anchored leaf:    not checked"},
		{"record anchor failed", func(r *Report) { r.BundleAnchor.Present, r.BundleAnchor.Match = true, false }, func(s EvidenceSummary) string { return s.RecordAnchor }, "failed", "Record anchor:    FAILED"},
		{"record anchor not public", func(r *Report) {
			r.BundleAnchor.Present, r.BundleAnchor.Match, r.BundleAnchor.Performed = true, true, false
		}, func(s EvidenceSummary) string { return s.RecordAnchor }, "not_public", "Record anchor:    present, not on a public log"},
		{"record anchor absent", func(r *Report) { r.BundleAnchor.Present = false }, func(s EvidenceSummary) string { return s.RecordAnchor }, "absent", "Record anchor:    absent"},
		{"requirement failed", func(r *Report) {
			r.CompleteRecordRequirement.Sealed, r.CompleteRecordRequirement.Satisfied = true, false
		}, func(s EvidenceSummary) string { return s.RecordAnchorRequirement }, "failed", "Anchor required:  FAILED"},
	}
	for _, c := range cases {
		r := *base
		c.mutate(&r)
		s := buildEvidenceSummary(b, &r, false)
		if got := c.field(s); got != c.state {
			t.Errorf("E-cli-tier-13 %s: state %q, want %q", c.name, got, c.state)
		}
		out := captureStdout(t, func() { printEvidenceSummary(s) })
		if !strings.Contains(out, c.line) {
			t.Errorf("E-cli-tier-13 %s: the summary must print %q:\n%s", c.name, c.line, out)
		}
	}
}

// ---- Offline: the air-gap ledger ----

// E-cli-off-06: a record whose ledger backend is the air gap reads as any
// non-rekor backend: no public-log anchor, SELF_CONSISTENT_NOT_ANCHORED,
// exit 1 unless --allow-unanchored.
func TestCaseE_CliOff06_AirgapBackendIsNotAnchored(t *testing.T) {
	airgap := caseVReseal(t, func(b *artifacts.AuditBundle) { b.RekorAnchor.Backend = "airgap" })
	b, err := decodeBundle(airgap)
	if err != nil || b.RekorAnchor.Backend != "airgap" {
		t.Fatalf("control: backend %q %v", b.RekorAnchor.Backend, err)
	}
	path := caseVWrite(t, "airgap.json", airgap)
	caseEExpect(t, "E-cli-off-06", caseVRun(t, nil, path), 1, "", "no public-log anchor (backend = airgap)")
	caseEExpect(t, "E-cli-off-06 allowed", caseVRun(t, nil, "--allow-unanchored", path), 0, "", "no public-log anchor (backend = airgap)")
	got := caseVRun(t, nil, "--json", path)
	var rep struct {
		Tier string `json:"verdict_tier"`
	}
	if json.Unmarshal([]byte(got.stdout), &rep) != nil || rep.Tier != "SELF_CONSISTENT_NOT_ANCHORED" {
		t.Errorf("E-cli-off-06 --json: tier %q", rep.Tier)
	}
}

// ---- Eras ----

// E-cli-era-03: run 238 with its second entry (the complete-record anchor)
// removed: ANCHORED, PARTIAL COVERAGE, exit 3, 0 with --allow-partial.
// E-int-28 (Bedrock page, run 238 half): "deleting it only lowers the
// verdict to partial coverage".
func TestCaseE_CliEra03_Run238WithoutItsSecondEntry(t *testing.T) {
	raw := readTestRecord(t, "testdata/round7/run-238-intact.json")
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["bundle_anchor"]; !ok {
		t.Fatal("run 238 carries no bundle_anchor")
	}
	if got := caseVRun(t, nil, "testdata/round7/run-238-intact.json"); got.code != 0 {
		t.Fatalf("control: intact run 238 exits %d", got.code)
	}
	delete(doc, "bundle_anchor")
	stripped, _ := json.Marshal(doc)
	path := caseVWrite(t, "run-238-no-second-entry.json", stripped)
	caseEExpect(t, "E-cli-era-03", caseVRun(t, nil, path), 3, "", "PARTIAL COVERAGE")
	caseEExpect(t, "E-cli-era-03 --allow-partial", caseVRun(t, nil, "--allow-partial", path), 0, "", "PARTIAL COVERAGE")
}

// E-cli-era-09: --request on a record whose request signature is version 1
// (no body_hash) fails with its own reason.
func TestCaseE_CliEra09_RequestNeedsAVersion2Signature(t *testing.T) {
	c := RequestSignatureCheck{Performed: true, Match: true}
	applyRequestFile(&c, []byte(`{"payload":"x"}`))
	if c.Match || c.Reason != "--request needs a version 2 signature; a version 1 signature does not cover the whole request" {
		t.Errorf("E-cli-era-09: %+v", c)
	}
}

// ---- Docker image copy ----

// E-cli-dock-01: NEEDS-PRODUCTION (the published API image). Nearest local
// check: the orchestrator's Dockerfile builds the newest released public
// verifier into /app/verdifax-verify. Once this version is tagged, that is
// this version. Before the tag exists the Dockerfile cannot name it (the
// verifier is tagged first, then the Dockerfile moves), so it must still
// name the newest tag.
func TestCaseE_CliDock01_DockerfilePinsThisVersion(t *testing.T) {
	raw, err := os.ReadFile("../verdifax-orchestrator/Dockerfile")
	if err != nil {
		t.Skipf("orchestrator not beside this repository: %v", err)
	}
	out, err := exec.Command("git", "tag", "--list", "v*").Output()
	if err != nil {
		t.Skipf("git tags not readable here: %v", err)
	}
	release := regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	tagged := false
	newest := ""
	newestParts := [3]int{-1, -1, -1}
	for _, tag := range strings.Fields(string(out)) {
		if !release.MatchString(tag) {
			continue
		}
		if tag == "v"+Version {
			tagged = true
		}
		var p [3]int
		for i, s := range strings.Split(tag[1:], ".") {
			for _, c := range s {
				p[i] = p[i]*10 + int(c-'0')
			}
		}
		if p[0] > newestParts[0] || (p[0] == newestParts[0] && (p[1] > newestParts[1] || (p[1] == newestParts[1] && p[2] > newestParts[2]))) {
			newestParts, newest = p, tag
		}
	}
	want := "v" + Version
	if !tagged {
		if newest == "" {
			t.Skip("no release tags in this clone")
		}
		want = newest
	}
	if !strings.Contains(string(raw), "ARG VERDIFAX_VERIFY_VERSION="+want+"\n") ||
		!strings.Contains(string(raw), "COPY --from=builder      /out/verdifax-verify /app/verdifax-verify") {
		t.Errorf("E-cli-dock-01: the Dockerfile must build verdifax-verify %s into /app/verdifax-verify (this version v%s, tagged %v)", want, Version, tagged)
	}
}

// E-cli-dock-02 (SUSPECT, docs fixed): the docs Docker page names every
// program the image copies into /app.
func TestCaseE_CliDock02_DockerPageNamesEveryBinary(t *testing.T) {
	dockerfile, err := os.ReadFile("../verdifax-orchestrator/Dockerfile")
	if err != nil {
		t.Skipf("orchestrator not beside this repository: %v", err)
	}
	page, err := os.ReadFile("../verdifax-docs/app/(docs)/quickstart/docker/page.mdx")
	if err != nil {
		t.Skipf("docs not beside this repository: %v", err)
	}
	var names []string
	for _, line := range strings.Split(string(dockerfile), "\n") {
		if !strings.HasPrefix(line, "COPY ") || !strings.Contains(line, "/app") {
			continue
		}
		fields := strings.Fields(line)
		for _, f := range fields[1 : len(fields)-1] {
			if strings.HasPrefix(f, "--") {
				continue
			}
			name := filepath.Base(f)
			if strings.HasSuffix(name, ".yml") || (strings.HasSuffix(name, ".sh") && name != "start.sh") {
				continue
			}
			names = append(names, name)
		}
		if last := filepath.Base(fields[len(fields)-1]); last != "app" && last != "" && !strings.HasSuffix(last, "/") {
			_ = last
		}
	}
	if len(names) < 8 {
		t.Fatalf("parsed only %v from the Dockerfile", names)
	}
	for _, name := range names {
		if !strings.Contains(string(page), "`"+name+"`") {
			t.Errorf("E-cli-dock-02: the Docker page does not name %s, which the image ships", name)
		}
	}
	if strings.Contains(string(page), "three binaries") {
		t.Error("E-cli-dock-02: the page still says three binaries")
	}
}
