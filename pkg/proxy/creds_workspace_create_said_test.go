package proxy

import (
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
	"golang.org/x/net/proxy"
)

// What a failed creation SAYS — in the log, and to the app about the network.

// A refusal's text is the SERVICE's: it may quote what was sent to it, the
// session key included (the call API answered a stand with the key in its
// error_msg). The log is what a user exports and sends — so a failed creation
// is said there by its step, the kind of failure and the service's numeric
// code, never by the error's text. The error itself, which the app shows on
// the user's own screen, keeps its words.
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
			"step4 (auth.anonymLogin): another failure — its text is kept out of the log"},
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
			if !strings.Contains(err.Error(), secret) {
				t.Fatalf("the fixture does not do what it is for — the error does not carry the service's text: %v", err)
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
	const said = "workspace: the hang-up failed — the guest stays in the call: step6 (vchat.hangupConversation): "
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
