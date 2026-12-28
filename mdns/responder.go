package mdns

import (
	"bytes"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"mactap-windows/pairing"
)

const (
	PrimaryServiceType = "_mactap._tcp.local."
	LegacyServiceType  = "_keydeck._tcp.local."
	multicastAddrStr   = "224.0.0.251:5353"

	dnsTypeA    uint16 = 1
	dnsTypePTR  uint16 = 12
	dnsTypeTXT  uint16 = 16
	dnsTypeAAAA uint16 = 28
	dnsTypeSRV  uint16 = 33
	dnsTypeANY  uint16 = 255
	dnsClassIN  uint16 = 1
	dnsCacheFl  uint16 = 0x8001
)

// TXTRecord represents the zero-secret Bonjour/mDNS TXT schema with pinned pl=windows.
type TXTRecord struct {
	Version        int
	HostID         string
	Name           string
	CompanionPort  uint16
	RFBPort        uint16
	TailscaleIP    string
	LANIP          string
	LocalHost      string
	PairingEnabled bool
	Platform       string
}

// SanitizedLocalHost returns the sanitized "<hostname>.local" label (without trailing dot).
func SanitizedLocalHost(name string) string {
	host := sanitizeDNSLabel(name)
	if host == "" {
		host = "mactap-windows"
	}
	return host + ".local"
}

// ToMap returns the exact TXT key-value dictionary (strictly zero secrets).
func (t TXTRecord) ToMap() map[string]string {
	v := t.Version
	if v == 0 {
		v = pairing.ProtocolVersionV2
	}
	pl := strings.TrimSpace(t.Platform)
	if pl == "" {
		pl = pairing.PlatformWindows
	}
	pair := "0"
	if t.PairingEnabled {
		pair = "1"
	}
	lh := strings.TrimSuffix(strings.TrimSpace(t.LocalHost), ".")
	if lh == "" {
		lh = SanitizedLocalHost(t.Name)
	}
	m := map[string]string{
		"v":    strconv.Itoa(v),
		"id":   t.HostID,
		"name": t.Name,
		"cp":   strconv.Itoa(int(t.CompanionPort)),
		"rp":   strconv.Itoa(int(t.RFBPort)),
		"ts":   strings.TrimSpace(t.TailscaleIP),
		"pair": pair,
		"pl":   pl,
		"lh":   lh,
	}
	if lan := strings.TrimSpace(t.LANIP); lan != "" {
		m["lan"] = lan
	}
	return m
}

// EncodeTXT encodes TXT strings as RFC 6763 length-prefixed UTF-8 strings.
func (t TXTRecord) EncodeTXT() []byte {
	keys := []string{"v", "id", "name", "cp", "rp", "ts", "pair", "pl"}
	m := t.ToMap()
	if m["lan"] != "" {
		keys = append(keys, "lan")
	}
	if m["lh"] != "" {
		keys = append(keys, "lh")
	}
	var buf bytes.Buffer
	for _, k := range keys {
		entry := k + "=" + m[k]
		if len(entry) > 255 {
			entry = entry[:255]
		}
		buf.WriteByte(byte(len(entry)))
		buf.WriteString(entry)
	}
	return buf.Bytes()
}

// Responder is a clean-room pure-Go RFC 6762/6763 mDNS responder for _mactap._tcp.local.
type Responder struct {
	mu       sync.Mutex
	record   TXTRecord
	hostFQDN string
	ipv4s    []net.IP
	conn     *net.UDPConn
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

func NewResponder(rec TXTRecord, ipv4s []net.IP) *Responder {
	lh := SanitizedLocalHost(rec.Name)
	if strings.TrimSpace(rec.LocalHost) == "" {
		rec.LocalHost = lh
	}
	if strings.TrimSpace(rec.LANIP) == "" {
		for _, ip := range ipv4s {
			if ip4 := ip.To4(); ip4 != nil {
				rec.LANIP = ip4.String()
				break
			}
		}
	}
	return &Responder{
		record:   rec,
		hostFQDN: lh + ".",
		ipv4s:    ipv4s,
	}
}

func (r *Responder) Update(rec TXTRecord, ipv4s []net.IP) {
	if strings.TrimSpace(rec.LocalHost) == "" {
		rec.LocalHost = SanitizedLocalHost(rec.Name)
	}
	if strings.TrimSpace(rec.LANIP) == "" {
		for _, ip := range ipv4s {
			if ip4 := ip.To4(); ip4 != nil {
				rec.LANIP = ip4.String()
				break
			}
		}
	}
	r.mu.Lock()
	r.record = rec
	if len(ipv4s) > 0 {
		r.ipv4s = ipv4s
	}
	conn := r.conn
	r.mu.Unlock()
	if conn != nil {
		r.announce(conn, 120)
	}
}

func (r *Responder) Start() error {
	addr, err := net.ResolveUDPAddr("udp4", multicastAddrStr)
	if err != nil {
		return err
	}
	conn, err := net.ListenMulticastUDP("udp4", nil, addr)
	if err != nil {
		return err
	}
	_ = conn.SetReadBuffer(64 * 1024)

	r.mu.Lock()
	r.conn = conn
	r.stopCh = make(chan struct{})
	stopCh := r.stopCh
	r.mu.Unlock()

	// Initial unsolicited announcement burst
	r.announce(conn, 120)

	r.wg.Add(2)
	go func() {
		defer r.wg.Done()
		r.readLoop(conn)
	}()
	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(45 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				r.announce(conn, 120)
			}
		}
	}()
	return nil
}

func (r *Responder) Stop() {
	r.mu.Lock()
	conn := r.conn
	stopCh := r.stopCh
	r.conn = nil
	r.stopCh = nil
	r.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		// Send RFC 6762 goodbye packet (TTL=0)
		r.announce(conn, 0)
		_ = conn.Close()
	}
	r.wg.Wait()
}

func (r *Responder) readLoop(conn *net.UDPConn) {
	buf := make([]byte, 4096)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		flags := binary.BigEndian.Uint16(buf[2:4])
		if flags&0x8000 != 0 {
			continue // ignore responses
		}
		qdCount := int(binary.BigEndian.Uint16(buf[4:6]))
		off := 12
		shouldRespond := false
		for i := 0; i < qdCount && off < n; i++ {
			name, nextOff, ok := decodeDNSName(buf[:n], off)
			if !ok || nextOff+4 > n {
				break
			}
			off = nextOff + 4
			lname := strings.ToLower(name)
			if lname == PrimaryServiceType || lname == LegacyServiceType ||
				lname == "_services._dns-sd._udp.local." ||
				strings.HasSuffix(lname, "."+PrimaryServiceType) {
				shouldRespond = true
				break
			}
		}
		if shouldRespond {
			r.announce(conn, 120)
		}
	}
}

func (r *Responder) announce(conn *net.UDPConn, ttl uint32) {
	dst, err := net.ResolveUDPAddr("udp4", multicastAddrStr)
	if err != nil {
		return
	}
	pkt := r.BuildResponsePacket(ttl)
	_, _ = conn.WriteToUDP(pkt, dst)
}

// BuildResponsePacket builds an RFC 6762/6763 mDNS response advertising _mactap._tcp.local. (PTR+SRV+TXT+A).
func (r *Responder) BuildResponsePacket(ttl uint32) []byte {
	r.mu.Lock()
	rec := r.record
	hostFQDN := r.hostFQDN
	ipv4s := append([]net.IP(nil), r.ipv4s...)
	r.mu.Unlock()

	instLabel := sanitizeInstanceName(rec.Name)
	instFQDN := instLabel + "." + PrimaryServiceType
	txtRData := rec.EncodeTXT()

	var ans bytes.Buffer
	anCount := uint16(0)

	// 1. PTR _mactap._tcp.local. -> <instance>._mactap._tcp.local.
	writeRR(&ans, PrimaryServiceType, dnsTypePTR, dnsClassIN, ttl, encodeDNSName(instFQDN))
	anCount++

	// 2. SRV <instance>._mactap._tcp.local. -> port + hostFQDN
	var srv bytes.Buffer
	_ = binary.Write(&srv, binary.BigEndian, uint16(0)) // priority
	_ = binary.Write(&srv, binary.BigEndian, uint16(0)) // weight
	_ = binary.Write(&srv, binary.BigEndian, rec.CompanionPort)
	srv.Write(encodeDNSName(hostFQDN))
	writeRR(&ans, instFQDN, dnsTypeSRV, dnsCacheFl, ttl, srv.Bytes())
	anCount++

	// 3. TXT <instance>._mactap._tcp.local. -> key=value pairs (with pl=windows)
	writeRR(&ans, instFQDN, dnsTypeTXT, dnsCacheFl, ttl, txtRData)
	anCount++

	// 4. A <host>.local. -> IPv4 addresses
	for _, ip := range ipv4s {
		if ip4 := ip.To4(); ip4 != nil {
			writeRR(&ans, hostFQDN, dnsTypeA, dnsCacheFl, ttl, ip4)
			anCount++
		}
	}

	var pkt bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[2:4], 0x8400) // QR=1, AA=1
	binary.BigEndian.PutUint16(hdr[6:8], anCount)
	pkt.Write(hdr[:])
	pkt.Write(ans.Bytes())
	return pkt.Bytes()
}

func writeRR(w *bytes.Buffer, name string, rrType, rrClass uint16, ttl uint32, rdata []byte) {
	w.Write(encodeDNSName(name))
	var meta [10]byte
	binary.BigEndian.PutUint16(meta[0:2], rrType)
	binary.BigEndian.PutUint16(meta[2:4], rrClass)
	binary.BigEndian.PutUint32(meta[4:8], ttl)
	binary.BigEndian.PutUint16(meta[8:10], uint16(len(rdata)))
	w.Write(meta[:])
	w.Write(rdata)
}

func encodeDNSName(fqdn string) []byte {
	fqdn = strings.TrimSuffix(fqdn, ".")
	var buf bytes.Buffer
	if fqdn != "" {
		for _, label := range strings.Split(fqdn, ".") {
			if len(label) > 63 {
				label = label[:63]
			}
			buf.WriteByte(byte(len(label)))
			buf.WriteString(label)
		}
	}
	buf.WriteByte(0)
	return buf.Bytes()
}

func decodeDNSName(pkt []byte, off int) (string, int, bool) {
	var labels []string
	jumped := false
	origNext := off
	for steps := 0; steps < 64 && off < len(pkt); steps++ {
		l := int(pkt[off])
		if l == 0 {
			if !jumped {
				origNext = off + 1
			}
			return strings.Join(labels, ".") + ".", origNext, true
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(pkt) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(pkt[off:off+2]) & 0x3FFF)
			if !jumped {
				origNext = off + 2
				jumped = true
			}
			off = ptr
			continue
		}
		off++
		if off+l > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	return "", 0, false
}

func sanitizeInstanceName(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.ReplaceAll(s, ".", "-")
	if s == "" {
		return "TapDesk"
	}
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

func sanitizeDNSLabel(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else if r == ' ' || r == '_' {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > 48 {
		s = s[:48]
	}
	return s
}
