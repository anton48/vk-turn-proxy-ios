package proxy

// Creating a VK WorkSpace call as a guest (2026-12-06).
//
// A WorkSpace guest — no login — may CREATE a call: okcdn's
// vchat.startConversation, with a conversation id the client makes up and
// createJoinLink=true, answers with the new call's join code. The app's "Get
// WorkSpace call URL" control puts a link made of it into the call list, and
// from there on nothing is new: every mint joins that link through
// getVKCredsViaWorkspace like any other WorkSpace link.
//
//	1–4. workspaceGuestSession           a guest whose scope names no call — there is none yet
//	5.   okcdn vchat.startConversation   → id, join_link
//	6.   okcdn vchat.hangupConversation  → the creating guest leaves
//
// The guest is taken out whenever the call MAY exist: after an answer that
// names it, and after no readable answer at all — the request can have been
// taken with its answer lost, and the call's id is the client's own. Only a
// refusal by the service (an error object) of the request's FIRST sending
// means there is nothing to leave: a refusal of its repeat on a fresh
// connection says nothing of what the first sending did.
//
// The call outlives its creator's leave: a new guest joined one by its link
// a quarter of an hour after its creator had left (measured on a stand the day
// this was written).
//
// 🚫 Nothing here mints. The creation's answer carries TURN credentials too,
// and they are not used: a call made at every mint is the one thing this path
// is NOT for — one call a press of a button, then joins.
//
// 🚫 The link that is returned has been READ BACK by parseCallLink, the one
// reader every mint goes through. A join link that reader would not take as
// a WorkSpace link with that very code is refused here, in words: a link this
// function hands out is one the tunnel can use.

import (
	"errors"
	"fmt"
	"log"
	neturl "net/url"
	"strings"

	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/google/uuid"
)

// CreateWorkspaceCall creates a new VK WorkSpace call as a guest and returns
// its link (https://calls.myteam.mail.ru/join/<code>). No login and no cookie
// is involved; the cookie switch does not concern it. Nothing of a token, and
// nothing of the join code but its length, reaches the log or an error. A
// captcha asked on the way is ErrWorkspaceCaptcha (errors.Is); a failure of the
// network's own — no answer of the service was read — is a
// *WorkspaceNetworkError (errors.As).
//
// Every failed exit is SAID in the log, here and once. A creation that never
// reached its call used to return its error to the app and leave no line: a
// press with no network ended the log at the client's rotation, as if it were
// still under way. 🚫 Said by its step and kind (workspaceFailureForLog), never
// by its text — the text of a refusal is the service's and may quote the
// session key.
func CreateWorkspaceCall() (string, error) {
	link, err := createWorkspaceCall()
	if err == nil {
		return link, nil
	}
	var transport *transportError
	if errors.As(err, &transport) {
		err = &WorkspaceNetworkError{Kind: workspaceNetworkKind(transport), Err: err}
	}
	log.Printf("workspace: no call link was obtained — %s", workspaceFailureForLog(err))
	return "", err
}

// WorkspaceNetworkError is a creation that failed at the NETWORK's level: no
// name, no route, a network that is down, a reset, a timeout, a connection
// closed before an answer — whatever the transport itself returned with no
// answer of the service read. The app says such a failure in words of its
// own, with Kind in them when the failure has a name; Error is the failure's
// own text, unchanged.
//
// 🚫 Decided by the transport's MARK — by where the error was BORN, never by
// its words: a refusal of the service that only QUOTES "no such host" is not
// one. 🚫 And not by isNetworkClassError: that is the list of failures worth a
// second sending on a fresh connection, and it is narrower on purpose — a
// network that is down is the network's failure too, and a repeat would only
// double the wait.
type WorkspaceNetworkError struct {
	Kind string // a few words for a person ("no such host", "timed out"); "" when it has no name
	Err  error
}

func (e *WorkspaceNetworkError) Error() string { return e.Err.Error() }
func (e *WorkspaceNetworkError) Unwrap() error { return e.Err }

// workspaceNetworkKinds names a transport failure for a PERSON, by its text:
// what stands in the parentheses of "a network error (…)". First match wins —
// the longer needles first. 🚫 A NAME only: whether a failure is the network's
// at all is never read here (that is the transport's mark), so a text that
// only quotes one of these words changes nothing.
var workspaceNetworkKinds = []struct{ needle, words string }{
	{"no such host", "no such host"},
	{"server misbehaving", "name lookup failed"},
	{"network is down", "network is down"},
	{"network is unreachable", "network is unreachable"},
	{"no route to host", "no route to host"},
	{"connection refused", "connection refused"},
	{"can't assign requested address", "no usable local address"},
	{"connection reset", "connection reset"},
	{"i/o timeout", "timed out"},
	{"deadline exceeded", "timed out"},
	{"Client.Timeout exceeded", "timed out"},
	{"broken pipe", "connection lost"},
	{"use of closed network connection", "connection lost"},
	{"http2: client connection", "connection lost"},
	{"http2: server sent GOAWAY", "connection lost"},
	{"EOF", "connection closed before an answer"},
}

// workspaceNetworkKind is the words for err, "" when the list has none.
func workspaceNetworkKind(err error) string {
	s := err.Error()
	for _, k := range workspaceNetworkKinds {
		if strings.Contains(s, k.needle) {
			return k.words
		}
	}
	return ""
}

func createWorkspaceCall() (string, error) {
	const step = "create (vchat.startConversation)"
	name := generateName()
	log.Printf("workspace: creating a call — guest name: %s", name)

	// The scope's word after "calls/" is free at the service when a call is
	// created (a fixed word and a random one were both taken) — a random one
	// each time.
	g, err := workspaceGuestSession(name, "calls/"+strings.ReplaceAll(uuid.New().String(), "-", "")[:12])
	if err != nil {
		return "", err
	}

	// Step 5: the call. Its id is ours to choose; the answer repeats it.
	convID := uuid.New().String()
	form := neturl.Values{
		"method":          {"vchat.startConversation"},
		"format":          {"JSON"},
		"application_key": {workspaceOKAppKey},
		"session_key":     {g.sessionKey},
		"anonymToken":     {g.callToken},
		"conversationId":  {convID},
		"isVideo":         {"false"},
		"protocolVersion": {"6"},
		"createJoinLink":  {"true"},
	}
	resp, sendings, err := workspacePostCounted(workspaceOKEndpoint, "application/x-www-form-urlencoded", []byte(form.Encode()), g.ua)
	if err != nil {
		// No answer that can be read — and the request may have been TAKEN all
		// the same: the call made, the creating guest in it. The call's id is
		// ours, so the guest is taken out by it. A hang-up for a call that was
		// never made is answered like any other and harms nothing.
		log.Printf("workspace: the creation's answer did not arrive — the call may exist; hanging up the conversation it named")
		workspaceHangup(convID, g.sessionKey, g.ua)
		return "", workspaceStep(step, err)
	}
	if err := okcdnAnswerError(resp, step); err != nil {
		if sendings > 1 {
			// The refusal answers the REPEAT. The first sending went out and
			// its answer was lost — it may have made the call, and a repeat
			// under the same id is then refused for that very reason. So the
			// guest is taken out as after any lost answer; a refusal of the
			// FIRST sending is the service saying that no call was made.
			log.Printf("workspace: the creation was refused on its repeat — its first sending may have made the call; hanging up the conversation it named")
			workspaceHangup(convID, g.sessionKey, g.ua)
		}
		return "", err
	}

	// Step 6: the creating guest leaves — whatever becomes of the link below:
	// it is in the call either way. IN LINE, unlike a mint's: nobody waits for
	// a credential here, and the app that asked may not live to run a
	// goroutine left behind.
	callID, _ := extractStrFromResp(resp, "id")
	if callID == "" {
		callID = convID
	}
	workspaceHangup(callID, g.sessionKey, g.ua)

	raw, _ := extractStrFromResp(resp, "join_link")
	if raw == "" {
		return "", workspaceStep(step, &workspaceShort{ours: "no join link in the answer", theirs: fmt.Sprintf(" (its fields: %v)", workspaceFields(resp))})
	}
	link, code, err := workspaceLinkOf(raw)
	if err != nil {
		return "", workspaceStep(step, err)
	}
	log.Printf("workspace: call created — a join code of %d characters", len(code))
	return link, nil
}

// workspacePostCounted is workspacePost that also says how many times the
// request was SENT: the once-on-a-fresh-connection rule repeats a request
// whose first sending ended in the network's error — and that sending may
// have reached the service all the same. For a request that makes something,
// "sent twice" is a fact its caller must know.
func workspacePostCounted(url, contentType string, body []byte, ua string) (map[string]interface{}, int, error) {
	sendings := 0
	resp, err := sessionPost("workspace", func(c tls_client.HttpClient) (map[string]interface{}, error) {
		sendings++
		return workspaceAttempt(c, url, contentType, body, ua)
	})
	return resp, sendings, err
}

// workspaceLinkOf turns the creation answer's join link — a bare join code,
// or a whole link — into the call link the list holds, and returns the code
// with it. The code is whatever parseCallLink reads in the link: a bare code
// must come back WHOLE, and a whole link must be one of the WorkSpace calls
// host. An error says the length and the host, never the value.
func workspaceLinkOf(raw string) (link, code string, err error) {
	s := strings.TrimSpace(raw)
	bare := !strings.Contains(s, "://")
	candidate := s
	if bare {
		candidate = "https://" + workspaceCallsHost + "/join/" + s
	}
	kind, code := parseCallLink(candidate)
	if kind != callLinkWorkspace || code == "" || (bare && code != s) {
		return "", "", &workspaceShort{ours: "the answer's join link is not one this client reads as a WorkSpace call link",
			theirs: fmt.Sprintf(" (%d characters, host %q)", len(s), hostOf(candidate))}
	}
	return "https://" + workspaceCallsHost + "/join/" + code, code, nil
}
