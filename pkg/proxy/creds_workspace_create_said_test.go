package proxy

import (
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/net/proxy"
)

// What a failed creation SAYS — in the log, and to the app about the network.

// A refusal's words are the SERVICE's: they may quote what was sent to it, the
// session key included (the call API answered a stand with the key in its
// error_msg). The log is what a user exports and sends — so a failed creation
// is said there by its step, the kind of failure and the service's numeric
// code; and the error's own TEXT holds none of the service's words either —
// they are kept apart, for the screen of the user whose request it was.
func TestWorkspaceCreateRefusalTextStaysOutOfTheLog(t *testing.T) {
	const secret = "SECRET-QUOTED-BY-THE-SERVICE-kkkk"
	cases := []struct {
		name, key, answer, said string
	}{
		{"the call API refuses the login and quotes the session key", wsKeyLogin,
			`{"error_code":102,"error_msg":"PARAM_SESSION_KEY : session_key ` + secret + ` is not valid"}`,
			"step4 (auth.anonymLogin): okcdn error 102"},
		{"the call API refuses the creation", wsKeyCreate,
			`{"error_code":1114,"error_msg":"` + secret + `"}`,
			"create (vchat.startConversation): okcdn error 1114"},
		{"the WorkSpace API refuses the guest", wsKeyGuest,
			`{"status":{"code":40000,"reason":"` + secret + `"}}`,
			"step1 (auth/guest): status 40000"},
		{"an answer without what was asked for", wsKeyLogin,
			`{"uid":"1","` + secret + `":"x"}`,
			"step4 (auth.anonymLogin): no session_key in the answer"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeWorkspaceForCreate(t)
			logged := captureLog(t)
			f.answers[c.key] = c.answer

			_, err := CreateWorkspaceCall()
			if err == nil {
				t.Fatal("a refused creation gave a link")
			}
			if !strings.Contains(WorkspaceFailureDetail(err), secret) {
				t.Fatalf("the fixture does not do what it is for — the service's words are not behind the failure: %v", WorkspaceFailureDetail(err))
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("the service's words are in the error's own text — every writer of it would carry them: %v", err)
			}
			said := logged()
			if strings.Contains(said, secret) {
				t.Errorf("the service's text reached the log:\n%s", said)
			}
			if got := strings.Count(said, "workspace: no call link was obtained — "+c.said+"\n"); got != 1 {
				t.Errorf("the failure is not said once as %q; the log:\n%s", c.said, said)
			}
		})
	}
}

// dialFunc is a session-client dialer that answers every dial the same way.
type dialFunc func() (net.Conn, error)

func (d dialFunc) DialContext(context.Context, string, string) (net.Conn, error) { return d() }

// useDial routes the session client's every dial to dial.
func useDial(t *testing.T, dial dialFunc) {
	t.Helper()
	resetSessionClientForTest()
	vkSessionClientExtraOptions = func() []tls_client.HttpClientOption {
		return []tls_client.HttpClientOption{
			tls_client.WithTimeoutMilliseconds(700),
			tls_client.WithInsecureSkipVerify(),
			tls_client.WithProxyDialerFactory(func(string, time.Duration, *net.TCPAddr, fhttp.Header, tls_client.Logger) (proxy.ContextDialer, error) {
				return dial, nil
			}),
		}
	}
	t.Cleanup(func() {
		vkSessionClientExtraOptions = nil
		resetSessionClientForTest()
	})
}

// Whatever the TRANSPORT returned with no answer read is the network's own
// failure to the app — the kinds the retry rule lists and the ones it does
// not. That rule decides what is worth a second sending on a fresh connection;
// what the user is told is a wider matter: a network that is down, a name
// server that fails, a connection closed before a single byte of an answer
// all came back as "an error" with the library's text and no word of the
// connection.
func TestWorkspaceCreateTransportFailuresAreTheNetworks(t *testing.T) {
	// A listener that takes a connection, lets the request begin and ends its
	// own side without a byte.
	closer, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closer.Close() })
	go func() {
		for {
			c, err := closer.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.CopyN(io.Discard, c, 1) // the request begins …
				_ = c.(*net.TCPConn).CloseWrite() // … the answer's side ends with no byte sent …
				_, _ = io.Copy(io.Discard, c)     // … and what else is sent is read, so that the end is an EOF and no reset
				_ = c.Close()
			}()
		}
	}()
	cases := []struct {
		name string
		dial dialFunc
		kind string
	}{
		{"the network is down", func() (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETDOWN}
		}, "network is down"},
		{"the name server fails", func() (net.Conn, error) {
			return nil, &net.DNSError{Err: "server misbehaving", Name: "name.invalid", Server: "192.0.2.53:53", IsTemporary: true}
		}, "name lookup failed"},
		{"the connection closes before an answer", func() (net.Conn, error) {
			return net.Dial("tcp", closer.Addr().String())
		}, "connection closed before an answer"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			useDial(t, c.dial)
			logged := captureLog(t)

			_, err := CreateWorkspaceCall()
			if err == nil {
				t.Fatal("a creation with no network gave a link")
			}
			var te *transportError
			if !errors.As(err, &te) {
				t.Fatalf("the fixture does not do what it is for — the failure is not the transport's own: %T %v", err, err)
			}
			var network *WorkspaceNetworkError
			if !errors.As(err, &network) {
				t.Fatalf("the transport's own failure is not told as the network's: %v", err)
			}
			if network.Kind != c.kind {
				t.Errorf("the kind is %q, want %q (the failure: %v)", network.Kind, c.kind, err)
			}
			want := "workspace: no call link was obtained — step1 (auth/guest): network error (" + c.kind + ")\n"
			if said := logged(); strings.Count(said, want) != 1 {
				t.Errorf("the failure is not said once as %q; the log:\n%s", strings.TrimSpace(want), said)
			}
		})
	}
}

// The words for a person, by the transport's text — and none for a failure
// this list does not know: the app then says "a network error" and no more.
func TestWorkspaceNetworkKind(t *testing.T) {
	for text, want := range map[string]string{
		`Post "https://x.invalid/a": dial tcp: lookup x.invalid: no such host`:                                   "no such host",
		`Post "https://x.invalid/a": dial tcp: lookup x.invalid on 192.0.2.53:53: server misbehaving`:            "name lookup failed",
		`Post "https://x.invalid/a": dial tcp 192.0.2.1:443: connect: network is down`:                           "network is down",
		`Post "https://x.invalid/a": dial tcp 192.0.2.1:443: connect: network is unreachable`:                    "network is unreachable",
		`Post "https://x.invalid/a": dial tcp 192.0.2.1:443: connect: no route to host`:                          "no route to host",
		`Post "https://x.invalid/a": dial tcp 192.0.2.1:443: connect: connection refused`:                        "connection refused",
		`Post "https://x.invalid/a": read tcp 192.0.2.2:5->192.0.2.1:443: read: connection reset by peer`:        "connection reset",
		`Post "https://x.invalid/a": dial tcp 192.0.2.1:443: i/o timeout`:                                        "timed out",
		`Post "https://x.invalid/a": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`: "timed out",
		`Post "https://x.invalid/a": EOF`:                               "connection closed before an answer",
		`unexpected EOF`:                                                "connection closed before an answer",
		`Post "https://x.invalid/a": write: broken pipe`:                "connection lost",
		`Post "https://x.invalid/a": http2: client connection lost`:     "connection lost",
		`Post "https://x.invalid/a": something this list has never met`: "",
	} {
		if got := workspaceNetworkKind(&transportError{errors.New(text)}); got != want {
			t.Errorf("%q is named %q, want %q", text, got, want)
		}
	}
}

// A captcha is said in the log by the step that met it.
func TestWorkspaceCreateCaptchaIsSaidByItsStep(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	logged := captureLog(t)
	f.answers[wsKeyCreate] = fmt.Sprintf(`{"error_code":%d,"error_msg":"x"}`, okcdnCaptchaNeeded)

	_, err := CreateWorkspaceCall()
	if !errors.Is(err, ErrWorkspaceCaptcha) {
		t.Fatalf("the fixture does not do what it is for — no captcha came back: %v", err)
	}
	want := "workspace: no call link was obtained — create (vchat.startConversation): a captcha asked\n"
	if said := logged(); strings.Count(said, want) != 1 {
		t.Errorf("the captcha is not said once by its step; the log:\n%s", said)
	}
}

// The hang-up's failure is said the same way — by its step and kind. It is a
// request that CARRIES the session key, the likeliest of all to have it quoted
// back, and its line is written at every mint as well as at a creation.
func TestWorkspaceHangupFailureTextStaysOutOfTheLog(t *testing.T) {
	const secret = "SECRET-QUOTED-BY-THE-SERVICE-kkkk"
	const said = "workspace: the hang-up failed — the guest's departure was not confirmed: step6 (vchat.hangupConversation): "
	runs := []struct {
		name string
		make func(*testing.T) *fakeWorkspace
		run  func() error
	}{
		{"a creation", newFakeWorkspaceForCreate, func() error { _, err := CreateWorkspaceCall(); return err }},
		{"a mint", newFakeWorkspace, func() error { _, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", ""); return err }},
	}
	answers := []struct {
		name, answer, said string
		status             int
	}{
		{"refused, the session key quoted", `{"error_code":102,"error_msg":"PARAM_SESSION_KEY : ` + secret + `"}`, "okcdn error 102", 0},
		{"an HTTP error with fields of its own", `{"` + secret + `":"temporarily unavailable"}`, "HTTP 503", 503},
		{"not JSON", `<html>` + secret + `</html>`, "an answer that is not JSON (HTTP 200)", 0},
	}
	for _, r := range runs {
		for _, a := range answers {
			t.Run(r.name+", "+a.name, func(t *testing.T) {
				f := r.make(t)
				logged := captureLog(t)
				f.answers[wsKeyHangup] = a.answer
				if a.status != 0 {
					f.status[wsKeyHangup] = a.status
				}
				if err := r.run(); err != nil {
					t.Fatalf("a failed hang-up failed the whole: %v", err)
				}
				text := logged()
				if strings.Contains(text, secret) {
					t.Errorf("the service's text reached the log:\n%s", text)
				}
				if strings.Count(text, said+a.said+"\n") != 1 {
					t.Errorf("the failed hang-up is not said once as %q; the log:\n%s", a.said, text)
				}
			})
		}
	}
}

// THE CLASS, closed where the errors are made: whatever a service says in an
// answer of any step — a refusal's message, a reason, the names of its fields,
// a status it prints, a host it names — is in NO error's text and in NO line
// of the log, at a mint and at a creation. An error's text is written by
// callers this front has never heard of (the pool, the grower, the app's
// probe); they cannot write what the text does not hold. The service's words
// stay behind the failure for the one who asks for them by name.
func TestWorkspaceErrorTextHoldsNoneOfTheServicesWords(t *testing.T) {
	const secret = "secret-quoted-by-the-service-kkkk"
	mint := func() error { _, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", ""); return err }
	create := func() error { _, err := CreateWorkspaceCall(); return err }
	okcdnRefusal := `{"error_code":102,"error_msg":"PARAM_SESSION_KEY : ` + secret + `"}`
	okcdnFields := `{"` + secret + `":"x"}`
	cases := []struct {
		name, key, answer string
		run               func() error
		fails             bool // the run fails (a hang-up's failure fails nothing)
	}{
		{"the guest refused, a reason", wsKeyGuest, `{"status":{"code":40000,"reason":"` + secret + `"}}`, mint, true},
		{"the guest's answer without a status", wsKeyGuest, `{"` + secret + `":1}`, mint, true},
		{"the guest's answer without a token", wsKeyGuest, `{"status":{"code":20000},"results":{"` + secret + `":1}}`, mint, true},
		{"no session, a status printed", wsKeySession, `{"response":{"statusCode":"` + secret + `","data":{}}}`, mint, true},
		{"no session, fields named", wsKeySession, `{"response":{"statusCode":401,"` + secret + `":{}}}`, mint, true},
		{"the call token refused", wsKeyToken, `{"status":{"code":40000,"reason":"` + secret + `"}}`, mint, true},
		{"no call token", wsKeyToken, `{"status":{"code":20000},"results":{"` + secret + `":1}}`, mint, true},
		{"another call API server named", wsKeyToken, `{"status":{"code":20000},"results":{"token":"t","apiServer":"https://` + secret + `.example.net"}}`, mint, true},
		{"the login refused", wsKeyLogin, okcdnRefusal, mint, true},
		{"the login's answer without a key", wsKeyLogin, okcdnFields, mint, true},
		{"the join refused", wsKeyJoin, okcdnRefusal, mint, true},
		{"the join's answer without a credential", wsKeyJoin, okcdnFields, mint, true},
		{"the creation refused", wsKeyCreate, okcdnRefusal, create, true},
		{"the creation's answer without a link", wsKeyCreate, okcdnFields, create, true},
		{"the creation's link of another host", wsKeyCreate, createAnswer("https://" + secret + ".example.org/join/abc"), create, true},
		{"a mint's hang-up refused", wsKeyHangup, okcdnRefusal, mint, false},
		{"a creation's hang-up refused", wsKeyHangup, okcdnRefusal, create, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeWorkspaceForCreate(t)
			logged := captureLog(t)
			f.answers[c.key] = c.answer
			err := c.run()
			if (err != nil) != c.fails {
				t.Fatalf("the run failed: %v, want %v (%v)", err != nil, c.fails, err)
			}
			if said := strings.ToLower(logged()); strings.Contains(said, secret) {
				t.Errorf("the service's words reached the log:\n%s", logged())
			}
			if err == nil {
				return
			}
			if strings.Contains(strings.ToLower(err.Error()), secret) {
				t.Errorf("the service's words are in the error's own text: %v", err)
			}
			detail := WorkspaceFailureDetail(err)
			if !strings.Contains(strings.ToLower(detail), secret) || !strings.HasPrefix(detail, err.Error()) {
				t.Errorf("the fixture does not do what it is for, or the detail is not ours-then-theirs:\n text   %q\n detail %q", err.Error(), detail)
			}
		})
	}
}

// The path the finding came by: the POOL writes a failed fetch with the
// error's text — a join refused with the session key quoted reached the log
// whole. It still says what failed, in the front's words.
func TestThePoolsLineOfAFailedWorkspaceMintHoldsNoneOfTheServicesWords(t *testing.T) {
	const secret = "SECRET-QUOTED-BY-THE-SERVICE-kkkk"
	f := newFakeWorkspace(t)
	logged := captureLog(t)
	f.answers[wsKeyJoin] = `{"error_code":102,"error_msg":"PARAM_SESSION_KEY : ` + secret + `"}`
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cp := newCredPool(ctx, 2, time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
		c, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", "")
		if err != nil {
			return "", nil, err
		}
		return c.Address, c, nil
	})
	if _, _, _, err := cp.get(0, false); err == nil {
		t.Fatal("the fixture does not do what it is for — the pool's fetch did not fail")
	}
	said := logged()
	if strings.Contains(said, secret) {
		t.Errorf("the service's words reached the pool's log:\n%s", said)
	}
	if !strings.Contains(said, "credpool: conn 0 fetch into slot") || !strings.Contains(said, "workspace step5 (vchat.joinConversationByLink): okcdn error 102") {
		t.Errorf("the pool does not say what failed; the log:\n%s", said)
	}
}

// An answer that ARRIVED with a body that is not what its Content-Encoding
// says is the service's fault, not the network's: the app was telling the user
// to check the connection for "gzip: invalid header". The real decoders, the
// real client.
func TestWorkspaceAnswerThatCannotBeDecodedIsNotTheNetworks(t *testing.T) {
	for _, coding := range []string{"gzip", "br", "zstd"} {
		t.Run(coding, func(t *testing.T) {
			f := newFakeWorkspaceForCreate(t)
			logged := captureLog(t)
			f.coding[wsKeyGuest] = coding // the fake's JSON as it is, under this header

			_, err := CreateWorkspaceCall()
			if err == nil {
				t.Fatal("the fixture does not do what it is for — a body that is not what its header says was read")
			}
			var garbled *workspaceUndecodable
			if !errors.As(err, &garbled) || garbled.status != 200 {
				t.Fatalf("the failure is not told as an answer that could not be decoded: %T %v", err, err)
			}
			var te *transportError
			var network *WorkspaceNetworkError
			if errors.As(err, &te) || errors.As(err, &network) {
				t.Errorf("an answer that arrived is told as the network's failure: %v", err)
			}
			if !strings.Contains(err.Error(), "workspace step1 (auth/guest): the answer could not be decoded (HTTP 200): ") {
				t.Errorf("the failure does not say what it is: %v", err)
			}
			want := "workspace: no call link was obtained — step1 (auth/guest): an answer that could not be decoded (HTTP 200)\n"
			if said := logged(); strings.Count(said, want) != 1 {
				t.Errorf("the failure is not said once as %q; the log:\n%s", strings.TrimSpace(want), said)
			}
		})
	}
}

// At the creation itself such an answer leaves the outcome unknown like any
// answer that could not be read: the guest is taken out by the client's id.
func TestWorkspaceCreateHangsUpWhenTheAnswerCannotBeDecoded(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	f.coding[wsKeyCreate] = "gzip"
	if _, err := CreateWorkspaceCall(); err == nil {
		t.Fatal("a creation whose answer could not be decoded gave a link")
	}
	if keys := f.keys(); keys[len(keys)-1] != wsKeyHangup {
		t.Errorf("the guest was not taken out of a call that may exist (requests %v)", keys)
	}
}

// A decoder's refusal by ITS values and type; a failure to read the body is
// none — a body cut short, a reset — nor is a text that only speaks of one.
func TestIsBodyDecodeError(t *testing.T) {
	for _, err := range []error{
		gzip.ErrHeader, gzip.ErrChecksum, zlib.ErrHeader, zlib.ErrChecksum, zlib.ErrDictionary,
		flate.CorruptInputError(7), flate.InternalError("x"),
		zstd.ErrMagicMismatch, zstd.ErrCRCMismatch, zstd.ErrWindowSizeExceeded,
		fmt.Errorf("reading the body: %w", gzip.ErrChecksum),
		errors.New("brotli: PADDING_2"), fmt.Errorf("reading the body: %w", errors.New("brotli: excessive input")),
	} {
		if !isBodyDecodeError(err) {
			t.Errorf("%T %q is not told as a decoder's refusal", err, err)
		}
	}
	for _, err := range []error{
		nil, io.EOF, io.ErrUnexpectedEOF, syscall.ECONNRESET,
		&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET},
		errors.New("read tcp 192.0.2.2:5->192.0.2.1:443: read: connection reset by peer"),
		errors.New("a page that says gzip: invalid header"),
		errors.New("the upstream said brotli: PADDING_2"),
		zstd.ErrDecoderClosed, // the reader's misuse, not the body's
	} {
		if isBodyDecodeError(err) {
			t.Errorf("%v is told as a decoder's refusal", err)
		}
	}
}

// A hang-up whose ANSWERS were lost says no more than is known: both sendings
// were received — the first may have taken the guest out — and nothing
// confirmed it. Not "the guest stays in the call".
func TestWorkspaceHangupWhoseAnswersWereLostSaysNoMoreThanIsKnown(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	logged := captureLog(t)
	f.cut[wsKeyHangup] = 2
	if _, err := CreateWorkspaceCall(); err != nil {
		t.Fatalf("a failed hang-up failed the creation: %v", err)
	}
	received := 0
	for _, k := range f.keys() {
		if k == wsKeyHangup {
			received++
		}
	}
	if received != 2 {
		t.Fatalf("the fixture does not do what it is for — the service received %d hang-ups, want the sending and its repeat", received)
	}
	said := logged()
	if strings.Contains(said, "stays in the call") {
		t.Errorf("the log claims the guest stayed:\n%s", said)
	}
	if strings.Count(said, "workspace: the hang-up failed — the guest's departure was not confirmed: step6 (vchat.hangupConversation): network error") != 1 {
		t.Errorf("the lost hang-up is not said once as unconfirmed; the log:\n%s", said)
	}
}

// The log's words for a failure, case by case — and for a failure this front
// does not know the kind of: its text is KEPT OUT, whatever it is. The default
// is the guard; an error that reaches it may be anybody's.
func TestWorkspaceFailureForLog(t *testing.T) {
	const secret = "SECRET-IN-AN-ERROR-OF-NO-KNOWN-KIND"
	const step = "step9 (a.step)"
	for _, c := range []struct {
		err  error
		want string
	}{
		{errors.New(secret), "an unnamed step: another failure — its text is kept out of the log"},
		{workspaceStep(step, errors.New(secret)), step + ": another failure — its text is kept out of the log"},
		{fmt.Errorf("on its way: %w", workspaceStep(step, fmt.Errorf("deeper: %w", errors.New(secret)))), step + ": another failure — its text is kept out of the log"},
		{&workspaceRefusal{step: step, service: "okcdn error", code: 7, theirs: ": " + secret}, step + ": okcdn error 7"},
		{workspaceStep(step, &workspaceShort{ours: "no key in the answer", theirs: " (" + secret + ")"}), step + ": no key in the answer"},
		{workspaceStep(step, &workspaceNotJSON{status: 502, bytes: 9}), step + ": an answer that is not JSON (HTTP 502)"},
		{workspaceStep(step, &workspaceUndecodable{status: 200, err: gzip.ErrHeader}), step + ": an answer that could not be decoded (HTTP 200)"},
		{&workspaceCaptchaError{step: step}, step + ": a captcha asked"},
		{workspaceStep(step, &transportError{errors.New("dial tcp: lookup x.invalid: no such host " + secret)}), step + ": network error (no such host)"},
		{workspaceStep(step, &transportError{errors.New("something this list has never met " + secret)}), step + ": network error"},
	} {
		got := workspaceFailureForLog(c.err)
		if got != c.want || strings.Contains(got, secret) {
			t.Errorf("%v is said in the log as %q, want %q", c.err, got, c.want)
		}
	}
}
