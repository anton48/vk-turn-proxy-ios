package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	neturl "net/url"
	"os"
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
			tls_client.WithTimeoutMilliseconds(int(fakeClientTimeout / time.Millisecond)),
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

// The HTTP client's own sentence is not ours either. A service that sends a
// request ON (a redirect) and a transport that then fails leave a url.Error
// naming the URL the service chose — its query included. That sentence was
// the error's text, and the pool and the app's probe write an error's text.
// It is behind the failure now, with the service's words; the text says the
// kind.
func TestWorkspaceTransportFailureTextNamesNoURL(t *testing.T) {
	const marker = "MARKER-IN-A-URL-THE-SERVICE-CHOSE-mmmm"
	const there = "elsewhere.example.net/landing"
	f := newFakeWorkspace(t)
	logged := captureLog(t)
	onward := "https://" + there + "?session_key=" + marker
	f.onward[wsKeyJoin] = onward
	for _, key := range []string{there, there + "#vchat.joinConversationByLink"} {
		f.onward[key] = onward // … and on, and on: the client gives up, and its error names where it stood
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var fetched error
	cp := newCredPool(ctx, 2, time.Minute, "", func(bool, int) (string, *TURNCreds, error) {
		c, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", "")
		if err != nil {
			fetched = err
			return "", nil, err
		}
		return c.Address, c, nil
	})
	if _, _, _, err := cp.get(0, false); err == nil {
		t.Fatal("the fixture does not do what it is for — the mint did not fail")
	}
	var te *transportError
	if !errors.As(fetched, &te) || !strings.Contains(te.Error(), marker) {
		t.Fatalf("the fixture does not do what it is for — no transport failure that names the URL: %T %v", fetched, WorkspaceFailureDetail(fetched))
	}
	if strings.Contains(fetched.Error(), marker) || strings.Contains(fetched.Error(), "elsewhere.example.net") {
		t.Errorf("the error's own text names the URL: %v", fetched)
	}
	if !strings.HasPrefix(fetched.Error(), "workspace step5 (vchat.joinConversationByLink): network error") {
		t.Errorf("the error's text does not say its step and kind: %v", fetched)
	}
	if detail := WorkspaceFailureDetail(fetched); !strings.Contains(detail, marker) || !strings.HasPrefix(detail, fetched.Error()+": ") {
		t.Errorf("the whole reason is not behind the failure for the one who asks: %q", detail)
	}
	if said := logged(); strings.Contains(said, marker) {
		t.Errorf("the URL reached the log — the pool's line or the retry rule's:\n%s", said)
	}
}

// A packed body that ends too soon is said as what was SEEN, and is no reason
// for a second sending. The service sends every byte it declared, of a packed
// stream whose own end is missing: the decoder's word is "unexpected EOF", the
// very value a cut connection gives. Taken for the network's it sent a second
// startConversation under the same id and told the user to check the
// connection.
func TestWorkspacePackedBodyThatEndsTooSoonIsNotSentAgain(t *testing.T) {
	for _, coding := range []string{"gzip", "br", "zstd"} {
		for _, how := range []struct {
			name string
			set  func(*fakeWorkspace)
		}{
			{"every declared byte sent, the stream short", func(f *fakeWorkspace) { f.trim[wsKeyCreate] = 4 }},
			// 🚨 The price of not knowing where the end came from, and it is
			// paid here: a connection really cut in the middle of a packed
			// body is not sent again either.
			{"cut on its way", func(f *fakeWorkspace) { f.cut[wsKeyCreate] = 2 }},
		} {
			t.Run(coding+", "+how.name, func(t *testing.T) {
				f := newFakeWorkspaceForCreate(t)
				logged := captureLog(t)
				f.packed[wsKeyCreate] = coding
				how.set(f)

				_, err := CreateWorkspaceCall()
				if err == nil {
					t.Fatal("the fixture does not do what it is for — a packed body without its end was read")
				}
				var garbled *workspaceUndecodable
				var te *transportError
				var network *WorkspaceNetworkError
				if !errors.As(err, &garbled) || !garbled.short || errors.As(err, &te) || errors.As(err, &network) {
					t.Fatalf("a packed body that ended too soon is not told as that: %T %v", err, WorkspaceFailureDetail(err))
				}
				sent, hungUp := 0, 0
				for _, k := range f.keys() {
					switch k {
					case wsKeyCreate:
						sent++
					case wsKeyHangup:
						hungUp++
					}
				}
				if sent != 1 {
					t.Errorf("the creation was sent %d times, want once", sent)
				}
				if hungUp != 1 {
					t.Errorf("%d hang-ups, want one — the creation may have been taken", hungUp)
				}
				if !strings.Contains(err.Error(), "workspace create (vchat.startConversation): the answer's body ended too soon (HTTP 200): ") {
					t.Errorf("the failure does not say what was seen: %v", err)
				}
				if said := logged(); !strings.Contains(said, "create (vchat.startConversation): an answer whose body ended too soon (HTTP 200)\n") || strings.Contains(said, "network") {
					t.Errorf("the log does not say what was seen, or speaks of the network:\n%s", said)
				}
			})
		}
	}
}

// What workspaceBody makes of a failed read, case by case — the refused arms
// of the rule above among them: with no decoder over the body an early end IS
// the transport's, and under a decoder every other failure of the transport
// still is.
func TestWorkspaceBody(t *testing.T) {
	plain := []byte(`{"some":"json"}`)
	packed := packBody("gzip", plain)
	failing := func(head []byte, err error) io.ReadCloser {
		return io.NopCloser(io.MultiReader(bytes.NewReader(head), errReader{err}))
	}
	// As the library hands them over HTTP/2: the flag set on every answer,
	// the Content-Encoding header left where a decoder was put.
	under := func(body io.ReadCloser) *fhttp.Response {
		return &fhttp.Response{StatusCode: 200, ProtoMajor: 2, Uncompressed: true,
			Header: fhttp.Header{"Content-Encoding": {"gzip"}}, Body: fhttp.DecompressBodyByType(body, "gzip")}
	}
	bare := func(body io.ReadCloser) *fhttp.Response {
		return &fhttp.Response{StatusCode: 200, ProtoMajor: 2, Uncompressed: true, Header: fhttp.Header{}, Body: body}
	}
	// Over HTTP/1 — the call API, as it answers this client — the header is
	// gone and the flag set on EVERY answer of a request that offered gzip:
	// whether a decoder stands over the body is not known.
	h1 := func(offered bool, body io.ReadCloser) *fhttp.Response {
		return &fhttp.Response{StatusCode: 200, ProtoMajor: 1, Uncompressed: offered, Header: fhttp.Header{}, Body: body}
	}
	timeout := &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}
	for _, c := range []struct {
		name string
		resp *fhttp.Response
		want string // "ok", "transport", "short", "garbled"
	}{
		{"a packed body, whole", under(io.NopCloser(bytes.NewReader(packed))), "ok"},
		{"a bare body, whole", bare(io.NopCloser(bytes.NewReader(plain))), "ok"},
		{"a packed body whose stream is short", under(io.NopCloser(bytes.NewReader(packed[:len(packed)-4]))), "short"},
		{"a packed body cut by the transport", under(failing(packed[:len(packed)/2], io.ErrUnexpectedEOF)), "short"},
		{"a packed body, the connection reset under it", under(failing(packed[:len(packed)/2], syscall.ECONNRESET)), "transport"},
		{"a packed body, a timeout under it", under(failing(packed[:len(packed)/2], timeout)), "transport"},
		{"a body under a decoder that is no gzip", under(io.NopCloser(bytes.NewReader(plain))), "garbled"},
		{"a bare body cut by the transport", bare(failing(plain[:5], io.ErrUnexpectedEOF)), "transport"},
		{"a bare body, the connection reset", bare(failing(plain[:5], syscall.ECONNRESET)), "transport"},
		{"an answer in a coding the library does not decode, cut", &fhttp.Response{StatusCode: 200, ProtoMajor: 2, Uncompressed: true,
			Header: fhttp.Header{"Content-Encoding": {"identity"}}, Body: failing(plain[:5], io.ErrUnexpectedEOF)}, "transport"},
		{"HTTP/1, a packed body whose stream is short", h1(true, fhttp.DecompressBodyByType(io.NopCloser(bytes.NewReader(packed[:len(packed)-4])), "gzip")), "short"},
		// 🚨 The price over HTTP/1, wider than over HTTP/2: an answer that was
		// NOT packed and was cut is not told from one that was — and is not
		// sent again either.
		{"HTTP/1, a body that was not packed, cut — the request had offered gzip", h1(true, failing(plain[:5], io.ErrUnexpectedEOF)), "short"},
		{"HTTP/1, a body cut, the request had offered no coding", h1(false, failing(plain[:5], io.ErrUnexpectedEOF)), "transport"},
		{"HTTP/1, the connection reset under the body", h1(true, failing(plain[:5], syscall.ECONNRESET)), "transport"},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw, err := workspaceBody(c.resp)
			var garbled *workspaceUndecodable
			var te *transportError
			got := "ok"
			switch {
			case errors.As(err, &te):
				got = "transport"
			case errors.As(err, &garbled) && garbled.short:
				got = "short"
			case errors.As(err, &garbled):
				got = "garbled"
			case err != nil:
				got = "another error"
			}
			if got != c.want || (got == "ok" && !bytes.Equal(raw, plain)) {
				t.Errorf("read as %q (%v), want %q", got, err, c.want)
			}
		})
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// Answers that really are packed are read, in every coding this front's
// requests offer.
func TestWorkspacePackedAnswersAreRead(t *testing.T) {
	for _, coding := range []string{"gzip", "br", "zstd"} {
		t.Run(coding, func(t *testing.T) {
			f := newFakeWorkspaceForCreate(t)
			for _, k := range []string{wsKeyGuest, wsKeySession, wsKeyToken, wsKeyLogin, wsKeyCreate, wsKeyHangup, wsKeyJoin} {
				f.packed[k] = coding
			}
			if link, err := CreateWorkspaceCall(); err != nil || link == "" {
				t.Fatalf("a creation through packed answers: link of %d characters, %v", len(link), err)
			}
			if _, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", ""); err != nil {
				t.Fatalf("a mint through packed answers: %v", err)
			}
		})
	}
}

// The rule that decides a second sending still NAMES the failure it met, in
// its own log line, off the transport's text — which this front no longer
// shows on the outside of its errors.
func TestWorkspaceRetryRuleNamesTheKindOffTheTransportsOwnText(t *testing.T) {
	inner := errors.New(`Post "https://x.invalid/a": read tcp 192.0.2.2:5->192.0.2.1:443: read: connection reset by peer`)
	err := workspaceStep("step1 (auth/guest)", workspaceTransport(inner))
	if strings.Contains(err.Error(), "x.invalid") || err.Error() != "workspace step1 (auth/guest): network error (connection reset)" {
		t.Fatalf("the error's text: %q", err.Error())
	}
	if got := networkErrorKind(err); got != "connection reset by peer" {
		t.Errorf("the retry rule names the failure %q, want the kind of the transport's own text", got)
	}
	if !isNetworkClassError(err) {
		t.Error("the retry rule does not see the transport's failure under this front's words")
	}
}

// Every request of this front offers the codings the client library can read,
// and no other: a mint's six and a creation's six.
func TestWorkspaceRequestsOfferNoCodingTheLibraryCannotRead(t *testing.T) {
	f := newFakeWorkspaceForCreate(t)
	if _, err := GetVKCreds(wsLink, nil, "", "", 0, 0, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateWorkspaceCall(); err != nil {
		t.Fatal(err)
	}
	reqs := f.requests()
	if len(reqs) != 12 {
		t.Fatalf("%d requests, want a mint's six and a creation's six: %v", len(reqs), f.keys())
	}
	for _, r := range reqs {
		if r.accept != "gzip, br, zstd" {
			t.Errorf("%s offers %q", r.key, r.accept)
		}
	}
}

// WHY "deflate" is not offered: the client library cannot read a deflate
// answer over HTTP/2 — the request hangs until the client's timeout, on a
// correct body. This pins the library's defect, not a wish, and it pins THAT
// defect: the request must end in the client's own timeout after waiting it
// out. An answer read whole means a new version has mended it (the header may
// offer deflate again); anything else — another error, an answer that is not
// the one sent — is neither, and is said as itself.
func TestTheLibraryStillCannotReadDeflateOverHTTP2(t *testing.T) {
	f := newFakeWorkspace(t)
	want := f.answers[wsKeyGuest]
	ask := func(coding string) deflateAnswer {
		f.mu.Lock()
		f.packed[wsKeyGuest] = coding
		f.mu.Unlock()
		req, err := fhttp.NewRequest("POST", workspaceAPIBase+"rapi/auth/guest", bytes.NewReader([]byte("{}")))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		t0 := time.Now()
		resp, err := GetSessionClient().Do(req)
		if err != nil {
			return deflateAnswer{err: err, took: time.Since(t0)}
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		return deflateAnswer{proto: resp.ProtoMajor, raw: raw, err: err, took: time.Since(t0)}
	}
	// The control: the same answer in gzip is read, over HTTP/2. Its error
	// first and alone — there is no answer to look at behind one.
	control := ask("gzip")
	if control.err != nil {
		t.Fatalf("the fixture does not do what it is for — the control request failed: %v", control.err)
	}
	if control.proto != 2 || string(control.raw) != want {
		t.Fatalf("the fixture does not do what it is for — the control answer: %d bytes of %d over HTTP/%d", len(control.raw), len(want), control.proto)
	}
	got := ask("deflate")
	switch verdict := got.verdict(want, fakeClientTimeout); verdict {
	case deflateStillHangs:
	case deflateIsRead:
		t.Errorf("the library read a deflate answer over HTTP/2 (%d bytes, the answer sent) — workspaceAcceptEncoding may offer deflate again", len(got.raw))
	default:
		t.Errorf("a deflate answer over HTTP/2: %s — neither the defect this test pins nor its mending (after %v: %d bytes, %v)", verdict, got.took.Round(time.Millisecond), len(got.raw), got.err)
	}
}

// fakeClientTimeout is the session client's timeout under the tests' seams
// (fakeVK.options, useDial) — the one number both are built from.
const fakeClientTimeout = 700 * time.Millisecond

// deflateAnswer is what came of one request, and its reading for the test
// above: a rule of its own, so that every branch of it is run
// (TestDeflateVerdict) and not only the one the library takes today.
type deflateAnswer struct {
	proto int
	raw   []byte
	err   error
	took  time.Duration
}

const (
	deflateStillHangs = "the request hung until the client's timeout"
	deflateIsRead     = "the answer was read whole"
	deflateGarbled    = "an answer was read that is not the one sent"
	deflateOtherError = "the request failed with something other than the client's timeout"
	deflateTooSoon    = "the client's timeout was reported before it could have run out"
)

func (a deflateAnswer) verdict(want string, timeout time.Duration) string {
	switch {
	case a.err == nil && string(a.raw) == want:
		return deflateIsRead
	case a.err == nil:
		return deflateGarbled
	}
	// The client's OWN timeout, by what the error is and by its words — a
	// net.Error that says Timeout is said by a deadline of any kind.
	var ne net.Error
	if !errors.As(a.err, &ne) || !ne.Timeout() || !strings.Contains(a.err.Error(), "Client.Timeout") {
		return deflateOtherError
	}
	if a.took < timeout*9/10 {
		return deflateTooSoon
	}
	return deflateStillHangs
}

// Every branch of the reading: the one the library takes today is only the
// first.
func TestDeflateVerdict(t *testing.T) {
	const want = `{"the":"answer"}`
	const timeout = 700 * time.Millisecond
	clientTimeout := &neturl.Error{Op: "Post", URL: "https://x.invalid/a", Err: timeoutError("net/http: request canceled (Client.Timeout exceeded while awaiting headers)")}
	for _, c := range []struct {
		name string
		a    deflateAnswer
		want string
	}{
		{"the defect: the client's timeout, waited out", deflateAnswer{err: clientTimeout, took: 702 * time.Millisecond}, deflateStillHangs},
		{"mended: the answer sent, read", deflateAnswer{proto: 2, raw: []byte(want), took: 9 * time.Millisecond}, deflateIsRead},
		{"an answer that is not the one sent", deflateAnswer{proto: 2, raw: []byte(want[:5]), took: 9 * time.Millisecond}, deflateGarbled},
		{"an empty answer", deflateAnswer{proto: 2, took: 9 * time.Millisecond}, deflateGarbled},
		{"a reset", deflateAnswer{err: &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, took: 3 * time.Millisecond}, deflateOtherError},
		{"a body cut short", deflateAnswer{proto: 2, err: io.ErrUnexpectedEOF, took: 3 * time.Millisecond}, deflateOtherError},
		{"a decoder's refusal", deflateAnswer{proto: 2, err: flate.CorruptInputError(3), took: 3 * time.Millisecond}, deflateOtherError},
		{"a timeout of another kind — a deadline of the socket's", deflateAnswer{err: &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}, took: 702 * time.Millisecond}, deflateOtherError},
		{"words of the client's timeout in an error that is none", deflateAnswer{err: errors.New("a page that says Client.Timeout exceeded"), took: 702 * time.Millisecond}, deflateOtherError},
		{"the client's timeout, said at once", deflateAnswer{err: clientTimeout, took: 12 * time.Millisecond}, deflateTooSoon},
	} {
		if got := c.a.verdict(want, timeout); got != c.want {
			t.Errorf("%s: read as %q, want %q", c.name, got, c.want)
		}
	}
}

// timeoutError is an error that says it is a timeout, as the client's own does.
type timeoutError string

func (e timeoutError) Error() string   { return string(e) }
func (e timeoutError) Timeout() bool   { return true }
func (e timeoutError) Temporary() bool { return true }
