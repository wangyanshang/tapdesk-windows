package pairing

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// URIPayload holds zero-password QR pairing URI fields.
// Pinned Shared Wire Contract: always emits &pl=windows and NEVER embeds passwords/rfbSecret/codes.
type URIPayload struct {
	HostID        string
	Name          string
	LANHosts      []string
	TailscaleIP   string
	IPv6Hosts     []string
	RelayURL      string
	CompanionPort uint16
	RFBPort       uint16
	SharedKey     []byte
	Username      string
	Platform      string
}

var forbiddenURIParams = map[string]struct{}{
	"password": {}, "pwd": {}, "pass": {}, "passwd": {},
	"vnc_password": {}, "vncpassword": {}, "vncpass": {},
	"secret": {}, "rfbsecret": {}, "passcode": {}, "code": {}, "pin": {},
}

// BuildURI produces a V2/V3 zero-password pairing URI:
// mactap://pair?v=2&id=...&n=...&lan=...&ts=...&v6=...&rl=...&cp=5910&rp=5900&k=...&u=...&pl=windows
func (p URIPayload) BuildURI() (string, error) {
	if strings.TrimSpace(p.HostID) == "" {
		return "", errors.New("uri: missing hostId")
	}
	if len(p.SharedKey) != SharedKeyByteCount {
		return "", errors.New("uri: sharedKey must be 32 bytes")
	}
	if len(p.LANHosts) == 0 && strings.TrimSpace(p.TailscaleIP) == "" &&
		len(p.IPv6Hosts) == 0 && strings.TrimSpace(p.RelayURL) == "" {
		return "", errors.New("uri: at least one network endpoint is required")
	}
	if p.CompanionPort == 0 || p.RFBPort == 0 {
		return "", errors.New("uri: ports must be non-zero")
	}

	platform := strings.TrimSpace(p.Platform)
	if platform == "" {
		platform = PlatformWindows
	}

	parts := make([]string, 0, 12)
	add := func(k, v string) {
		parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
	}
	add("v", "2")
	add("id", strings.TrimSpace(p.HostID))
	add("n", strings.TrimSpace(p.Name))
	if len(p.LANHosts) > 0 {
		add("lan", strings.Join(p.LANHosts, ","))
	}
	if ts := strings.TrimSpace(p.TailscaleIP); ts != "" {
		add("ts", ts)
	}
	if len(p.IPv6Hosts) > 0 {
		add("v6", strings.Join(p.IPv6Hosts, ","))
	}
	if rl := strings.TrimSpace(p.RelayURL); rl != "" {
		add("rl", rl)
	}
	add("cp", strconv.Itoa(int(p.CompanionPort)))
	add("rp", strconv.Itoa(int(p.RFBPort)))
	add("k", base64.RawURLEncoding.EncodeToString(p.SharedKey))
	add("u", strings.TrimSpace(p.Username))
	add("pl", platform)

	return "mactap://pair?" + strings.Join(parts, "&"), nil
}

// ParseURI parses and validates a mactap://pair?v=2... URI (rejecting any forbidden secret params).
func ParseURI(raw string) (URIPayload, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return URIPayload{}, err
	}
	if strings.ToLower(u.Scheme) != "mactap" || strings.ToLower(u.Host) != "pair" {
		return URIPayload{}, errors.New("uri: invalid scheme or host")
	}
	q := u.Query()
	for k := range q {
		lk := strings.ToLower(k)
		if _, banned := forbiddenURIParams[lk]; banned ||
			strings.Contains(lk, "password") || strings.Contains(lk, "secret") {
			return URIPayload{}, errors.New("uri: forbidden sensitive parameter: " + k)
		}
	}
	if q.Get("v") != "2" {
		return URIPayload{}, errors.New("uri: unsupported version")
	}
	keyBytes, err := base64.RawURLEncoding.DecodeString(q.Get("k"))
	if err != nil || len(keyBytes) != SharedKeyByteCount {
		return URIPayload{}, errors.New("uri: invalid key")
	}
	cp, err := strconv.Atoi(q.Get("cp"))
	if err != nil || cp < 1 || cp > 65535 {
		return URIPayload{}, errors.New("uri: invalid companion port")
	}
	rp, err := strconv.Atoi(q.Get("rp"))
	if err != nil || rp < 1 || rp > 65535 {
		return URIPayload{}, errors.New("uri: invalid rfb port")
	}
	splitCSV := func(s string) []string {
		if strings.TrimSpace(s) == "" {
			return nil
		}
		var out []string
		for _, item := range strings.Split(s, ",") {
			if t := strings.TrimSpace(item); t != "" {
				out = append(out, t)
			}
		}
		return out
	}
	return URIPayload{
		HostID:        q.Get("id"),
		Name:          q.Get("n"),
		LANHosts:      splitCSV(q.Get("lan")),
		TailscaleIP:   q.Get("ts"),
		IPv6Hosts:     splitCSV(q.Get("v6")),
		RelayURL:      q.Get("rl"),
		CompanionPort: uint16(cp),
		RFBPort:       uint16(rp),
		SharedKey:     keyBytes,
		Username:      q.Get("u"),
		Platform:      q.Get("pl"),
	}, nil
}
