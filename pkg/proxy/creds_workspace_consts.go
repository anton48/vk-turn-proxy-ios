package proxy

// The VK WorkSpace web client's fixed request values, exactly as that client
// sends them (taken 2026-12-06 from a request sequence that worked). They are
// the web client's own public constants, not secrets of ours. When a release
// of the client changes one, the mint fails in words and the value is re-read
// from the client — never guessed.
const (
	// workspaceWimDevKey is the `k` field of wim/aim/startSession.
	workspaceWimDevKey = "ic1zmlWFTdkiTnkL"
	// workspaceOKAppKey is the application_key the WorkSpace client names at
	// okcdn — NOT the VK Calls one our VK paths send.
	workspaceOKAppKey = "CIAPPDKGDIHBABABA"
	// workspaceAssertCaps and workspaceEvents are startSession's capability
	// and event lists.
	workspaceAssertCaps = "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000,0946135b4c7f11d18222444553540000,0946135E4C7F11D18222444553540000"
	workspaceEvents     = "myInfo,presence,buddylist,typing,hist,webrtcMsg"
)
