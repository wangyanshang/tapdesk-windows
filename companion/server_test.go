package companion

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeTinyPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	for y := 0; y < 4; y++ {
		for x := 0; x < 4; x++ {
			img.SetRGBA(x, y, color.RGBA{R: 10, G: 120, B: 240, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return buf.Bytes()
}

func sendControlReq(t *testing.T, addr string, key []byte, req CompanionRequest) CompanionResponse {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	raw, _ := json.Marshal(req)
	frame, err := EncodeFrame(raw, key)
	if err != nil {
		t.Fatalf("EncodeFrame: %v", err)
	}
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write: %v", err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read hdr: %v", err)
	}
	n, err := ParseFrameLength(hdr[:])
	if err != nil {
		t.Fatalf("ParseFrameLength: %v", err)
	}
	enc := make([]byte, n)
	if _, err := io.ReadFull(conn, enc); err != nil {
		t.Fatalf("read enc: %v", err)
	}
	pt, err := OpenPayload(enc, key)
	if err != nil {
		t.Fatalf("OpenPayload: %v", err)
	}
	var resp CompanionResponse
	if err := json.Unmarshal(pt, &resp); err != nil {
		t.Fatalf("unmarshal resp: %v", err)
	}
	return resp
}

func TestCompanionStatusClipboardAppsAndMTF1Security(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	dlDir := filepath.Join(t.TempDir(), "TapDesk")
	if defDir := DefaultDownloadsDir(); !strings.HasSuffix(defDir, filepath.Join("Downloads", "TapDesk")) {
		t.Fatalf("DefaultDownloadsDir() = %q, want suffix Downloads/TapDesk", defDir)
	}
	fileSvc := NewFileTransferService(dlDir)
	clipSvc := NewClipboardService(NewMemoryClipboardBackend(), "win-host-1")

	// 1. Test production server with Layer-3 loopback MTF1 BLOCK enabled (AllowLoopbackFileForTests=false)
	prodSrv, err := NewServer(ServerConfig{
		SharedKey:    key,
		Clipboard:    clipSvc,
		FileTransfer: fileSvc,
		AppSwitcher:  NewStubAppSwitcher(),
		StatusProvider: func() CompanionStatus {
			return CompanionStatus{
				Platform:             "windows",
				HostID:               "win-host-1",
				HostName:             "Surface-Win11",
				Model:                "Windows PC",
				MacOSVersion:         "Windows 11",
				Username:             "alex",
				ScreenSharingEnabled: true,
				VNCPort:              5900,
				RFBPort:              5900,
				CompanionPort:        5910,
				LANIP:                "192.168.1.99",
				Capabilities:         DefaultCapabilities,
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	prodPort, err := prodSrv.Start(0)
	if err != nil {
		t.Fatalf("Start prod: %v", err)
	}
	defer prodSrv.Close()
	prodAddr := fmt.Sprintf("127.0.0.1:%d", prodPort)

	// 1a. Verify status JSON contains pinned "platform":"windows", "rfbPort", "version":"1.1.3", screenSharingEnabled:true
	nowTS := time.Now().Unix()
	stResp := sendControlReq(t, prodAddr, key, CompanionRequest{V: 2, ID: "req-status-1", TS: nowTS, Op: "status"})
	if !stResp.OK || stResp.Status == nil {
		t.Fatalf("status failed: %+v", stResp)
	}
	if stResp.Status.Platform != "windows" || stResp.Status.RFBPort != 5900 || stResp.Status.Version != CompanionVersion || !stResp.Status.ScreenSharingEnabled {
		t.Fatalf("status contract mismatch: %+v", stResp.Status)
	}

	// Replay rejection check
	replayResp := sendControlReq(t, prodAddr, key, CompanionRequest{V: 2, ID: "req-status-1", TS: nowTS, Op: "status"})
	if replayResp.OK {
		t.Fatalf("expected duplicate request id to be rejected")
	}

	// 1b. Verify clipboard.v2 push -> meta -> pull + deduplication + loopback 64KiB cap
	hello := "Hello TapDesk 1.0.2!"
	pushResp := sendControlReq(t, prodAddr, key, CompanionRequest{
		V: 2, ID: "req-clip-push", TS: nowTS, Op: "clipboard.push", Text: &hello, OriginDeviceID: "iphone-1",
	})
	if !pushResp.OK || pushResp.ClipHash != ComputeClipHash("text", []byte(hello)) {
		t.Fatalf("clipboard.push failed: %+v", pushResp)
	}
	metaResp := sendControlReq(t, prodAddr, key, CompanionRequest{V: 2, ID: "req-clip-meta", TS: nowTS, Op: "clipboard.meta"})
	if !metaResp.OK || metaResp.ClipKind != "text" || metaResp.ClipHash != pushResp.ClipHash {
		t.Fatalf("clipboard.meta mismatch: %+v", metaResp)
	}
	pullResp := sendControlReq(t, prodAddr, key, CompanionRequest{V: 2, ID: "req-clip-pull", TS: nowTS, Op: "clipboard.pull"})
	if !pullResp.OK || pullResp.Text == nil || *pullResp.Text != hello {
		t.Fatalf("clipboard.pull mismatch: %+v", pullResp)
	}
	bigRelayText := strings.Repeat("A", MaxRelayClipboardText+10)
	bigResp := sendControlReq(t, prodAddr, key, CompanionRequest{
		V: 2, ID: "req-clip-big", TS: nowTS, Op: "clipboard.push", Text: &bigRelayText,
	})
	if bigResp.OK || bigResp.Error != "relay_text_limit_exceeded" {
		t.Fatalf("expected relay_text_limit_exceeded on loopback >64KiB, got %+v", bigResp)
	}

	// 1c. Verify apps.list / apps.activate & awake.set
	appsResp := sendControlReq(t, prodAddr, key, CompanionRequest{V: 2, ID: "req-apps-1", TS: nowTS, Op: "apps.list"})
	if !appsResp.OK || len(appsResp.Apps) < 2 {
		t.Fatalf("apps.list failed: %+v", appsResp)
	}
	actResp := sendControlReq(t, prodAddr, key, CompanionRequest{V: 2, ID: "req-apps-2", TS: nowTS, Op: "apps.activate", PID: 1002})
	if !actResp.OK || !actResp.Apps[1].IsActive {
		t.Fatalf("apps.activate failed: %+v", actResp)
	}
	awakeTrue := true
	awakeResp := sendControlReq(t, prodAddr, key, CompanionRequest{V: 2, ID: "req-awake-1", TS: nowTS, Op: "awake.set", Awake: &awakeTrue})
	if !awakeResp.OK {
		t.Fatalf("awake.set failed: %+v", awakeResp)
	}

	// 1d. Verify Layer 3 5G Relay Block: MTF1 over loopback MUST return reject "lan_only_required"
	rejCode := runMTF1OfferExpectReject(t, prodAddr, key, MTF1OfferPayload{
		TransferID: "tx-blocked-5g",
		Direction:  "phone_to_mac",
		Purpose:    "file",
		FileName:   "photo.jpg",
		TotalBytes: int64Ptr(12),
	})
	if rejCode != "lan_only_required" {
		t.Fatalf("expected lan_only_required on loopback MTF1, got %q", rejCode)
	}

	// 2. Test LAN MTF1 roundtrip + path-traversal rejection (AllowLoopbackFileForTests=true simulates LAN peer)
	lanSrv, err := NewServer(ServerConfig{
		SharedKey:                 key,
		Clipboard:                 clipSvc,
		FileTransfer:              fileSvc,
		AllowLoopbackFileForTests: true,
	})
	if err != nil {
		t.Fatalf("NewServer LAN: %v", err)
	}
	lanPort, err := lanSrv.Start(0)
	if err != nil {
		t.Fatalf("Start LAN: %v", err)
	}
	defer lanSrv.Close()
	lanAddr := fmt.Sprintf("127.0.0.1:%d", lanPort)

	// 2a. Path traversal rejection (../, ..\, C:\, NUL)
	for _, evil := range []string{"../evil.exe", `..\..\Windows\System32\cmd.exe`, `C:\evil.txt`, "foo/bar.txt", "bad\x00name.txt"} {
		code := runMTF1OfferExpectReject(t, lanAddr, key, MTF1OfferPayload{
			TransferID: "tx-evil",
			Direction:  "phone_to_mac",
			Purpose:    "file",
			FileName:   evil,
			TotalBytes: int64Ptr(16),
		})
		if code == "" {
			t.Fatalf("path traversal filename %q was NOT rejected!", evil)
		}
	}

	// 2b. Valid MTF1 LAN file upload roundtrip + SHA-256 verification
	payload := bytes.Repeat([]byte("MacTap-Windows-LAN-File-Drop-"), 200)
	savedName := runMTF1UploadFile(t, lanAddr, key, "tx-good-1", "report.pdf", payload)
	if savedName != "report.pdf" {
		t.Fatalf("expected savedName report.pdf, got %q", savedName)
	}
	gotBytes, err := os.ReadFile(filepath.Join(dlDir, savedName))
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("saved file content mismatch: err=%v len=%d", err, len(gotBytes))
	}

	// Duplicate upload renames cleanly to "report (2).pdf"
	savedName2 := runMTF1UploadFile(t, lanAddr, key, "tx-good-2", "report.pdf", payload)
	if savedName2 != "report (2).pdf" {
		t.Fatalf("expected duplicate rename 'report (2).pdf', got %q", savedName2)
	}

	// 2c. MTF1 LAN clipboard PNG image push roundtrip
	tinyPNG := makeTinyPNG(t)
	runMTF1UploadClipImage(t, lanAddr, key, "tx-img-1", tinyPNG)
	imgSnap, err := clipSvc.ReadImagePNG()
	if err != nil || !bytes.Equal(imgSnap.PNGData, tinyPNG) {
		t.Fatalf("clipboard image roundtrip mismatch: err=%v", err)
	}
}

func int64Ptr(v int64) *int64 { return &v }

func dialMTF1(t *testing.T, addr string, key []byte) (net.Conn, *MTF1StreamCipher) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial MTF1: %v", err)
	}
	hs, err := NewMTF1ClientHandshake(key)
	if err != nil {
		t.Fatalf("NewMTF1ClientHandshake: %v", err)
	}
	if _, err := conn.Write(hs.ClientHello); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	sHello := make([]byte, MTF1HandshakeLength)
	if _, err := io.ReadFull(conn, sHello); err != nil {
		t.Fatalf("read ServerHello: %v", err)
	}
	sc, err := hs.Complete(sHello)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	return conn, sc
}

func runMTF1OfferExpectReject(t *testing.T, addr string, key []byte, offer MTF1OfferPayload) string {
	t.Helper()
	conn, sc := dialMTF1(t, addr, key)
	defer conn.Close()
	if err := writeMTF1JSON(conn, sc, MTF1TypeOffer, offer); err != nil {
		t.Fatalf("write OFFER: %v", err)
	}
	ft, payload, err := readMTF1Frame(conn, sc)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if ft != MTF1TypeReject {
		return ""
	}
	var rej MTF1RejectPayload
	_ = json.Unmarshal(payload, &rej)
	return rej.Code
}

func runMTF1UploadFile(t *testing.T, addr string, key []byte, txID, name string, data []byte) string {
	t.Helper()
	conn, sc := dialMTF1(t, addr, key)
	defer conn.Close()
	sz := int64(len(data))
	if err := writeMTF1JSON(conn, sc, MTF1TypeOffer, MTF1OfferPayload{
		TransferID: txID, Direction: "phone_to_mac", Purpose: "file",
		FileName: name, MimeType: "application/pdf", TotalBytes: &sz,
	}); err != nil {
		t.Fatalf("write OFFER: %v", err)
	}
	ft, _, err := readMTF1Frame(conn, sc)
	if err != nil || ft != MTF1TypeAccept {
		t.Fatalf("expected ACCEPT, got ft=%d err=%v", ft, err)
	}
	chunkFrame, err := sc.SealFrame(MTF1TypeChunk, data)
	if err != nil {
		t.Fatalf("SealFrame chunk: %v", err)
	}
	if _, err := conn.Write(chunkFrame); err != nil {
		t.Fatalf("write chunk: %v", err)
	}
	if err := writeMTF1JSON(conn, sc, MTF1TypeFinish, MTF1FinishPayload{
		TransferID: txID, SHA256: LowerHexSHA256(data),
	}); err != nil {
		t.Fatalf("write FINISH: %v", err)
	}
	ft, payload, err := readMTF1Frame(conn, sc)
	if err != nil || ft != MTF1TypeComplete {
		t.Fatalf("expected COMPLETE, got ft=%d err=%v body=%s", ft, err, string(payload))
	}
	var comp MTF1CompletePayload
	_ = json.Unmarshal(payload, &comp)
	return comp.SavedName
}

func runMTF1UploadClipImage(t *testing.T, addr string, key []byte, txID string, pngData []byte) {
	t.Helper()
	conn, sc := dialMTF1(t, addr, key)
	defer conn.Close()
	sz := int64(len(pngData))
	if err := writeMTF1JSON(conn, sc, MTF1TypeOffer, MTF1OfferPayload{
		TransferID: txID, Direction: "phone_to_mac", Purpose: "clipboard_image",
		MimeType: "image/png", TotalBytes: &sz,
	}); err != nil {
		t.Fatalf("write image OFFER: %v", err)
	}
	ft, _, err := readMTF1Frame(conn, sc)
	if err != nil || ft != MTF1TypeAccept {
		t.Fatalf("expected image ACCEPT, got ft=%d err=%v", ft, err)
	}
	chunkFrame, _ := sc.SealFrame(MTF1TypeChunk, pngData)
	_, _ = conn.Write(chunkFrame)
	_ = writeMTF1JSON(conn, sc, MTF1TypeFinish, MTF1FinishPayload{
		TransferID: txID, SHA256: LowerHexSHA256(pngData),
	})
	ft, _, err = readMTF1Frame(conn, sc)
	if err != nil || ft != MTF1TypeComplete {
		t.Fatalf("expected image COMPLETE, got ft=%d err=%v", ft, err)
	}
	_ = binary.BigEndian
}
