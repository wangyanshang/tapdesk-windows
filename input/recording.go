package input

import "sync"

// RecordedEvent captures dispatched input events for deterministic unit & E2E tests on all OSes.
type RecordedEvent struct {
	Kind     string // "move", "button", "wheel", "vk", "unicode"
	X, Y     int
	Button   uint8
	Down     bool
	Vertical bool
	Delta    int32
	VK       uint16
	Scan     uint16
	Extended bool
	Unicode  rune
}

// RecordingBackend records all input events in memory for tests.
type RecordingBackend struct {
	mu     sync.Mutex
	Events []RecordedEvent
}

func (r *RecordingBackend) MoveMouseAbsolute(x, y, _, _ int) {
	r.mu.Lock()
	r.Events = append(r.Events, RecordedEvent{Kind: "move", X: x, Y: y})
	r.mu.Unlock()
}

func (r *RecordingBackend) MouseButton(button uint8, down bool) {
	r.mu.Lock()
	r.Events = append(r.Events, RecordedEvent{Kind: "button", Button: button, Down: down})
	r.mu.Unlock()
}

func (r *RecordingBackend) MouseWheel(vertical bool, delta int32) {
	r.mu.Lock()
	r.Events = append(r.Events, RecordedEvent{Kind: "wheel", Vertical: vertical, Delta: delta})
	r.mu.Unlock()
}

func (r *RecordingBackend) KeyVK(vk, scan uint16, extended, down bool) {
	r.mu.Lock()
	r.Events = append(r.Events, RecordedEvent{Kind: "vk", VK: vk, Scan: scan, Extended: extended, Down: down})
	r.mu.Unlock()
}

func (r *RecordingBackend) KeyUnicode(ch rune, down bool) {
	r.mu.Lock()
	r.Events = append(r.Events, RecordedEvent{Kind: "unicode", Unicode: ch, Down: down})
	r.mu.Unlock()
}

func (r *RecordingBackend) Snapshot() []RecordedEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]RecordedEvent, len(r.Events))
	copy(out, r.Events)
	return out
}
