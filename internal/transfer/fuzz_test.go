package transfer

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/secure"
)

type oneWay struct {
	io.Reader
	io.Writer
}

// FuzzReceive plays an authenticated but hostile sender: any sequence of messages, each given
// as type ‖ uint16 length ‖ payload. The receiver may refuse, but must not crash, hang, or
// touch anything outside the destination.
func FuzzReceive(f *testing.F) {
	rec := func(typ byte, p []byte) []byte {
		return append(binary.BigEndian.AppendUint16([]byte{typ}, uint16(len(p))), p...)
	}
	data := []byte("hello")
	file := fileOf("d/a", data)
	root := manifest.ContentRoot([]manifest.File{file})
	offer, _ := json.Marshal(offerMsg{"d", 1, hex.EncodeToString(root[:])})
	files, _ := json.Marshal([]fileMsg{{file.Path, file.Size, hex.EncodeToString(file.Root[:])}})
	good := rec(msgOffer, offer)
	good = append(good, rec(msgFiles, files)...)
	good = append(good, rec(msgLeaves, append(make([]byte, 8), file.Leaves[0][:]...))...)
	good = append(good, rec(msgChunk, append(make([]byte, 8), data...))...)
	good = append(good, rec(secure.TypeEnd, nil)...)
	f.Add(good)
	f.Add(rec(msgOffer, []byte(`{"name":"..","files":1}`)))

	f.Fuzz(func(t *testing.T, script []byte) {
		var wire bytes.Buffer
		s, _ := secure.New(oneWay{nil, &wire}, ke, 0, true)
		for len(script) >= 3 {
			n := min(int(binary.BigEndian.Uint16(script[1:])), len(script)-3)
			s.WriteMsg(script[0], script[3:3+n])
			script = script[3+n:]
		}
		r, _ := secure.New(oneWay{&wire, io.Discard}, ke, 0, false)
		top := t.TempDir()
		dest := filepath.Join(top, "dest")
		res, err := Receive(r, Options{Dest: dest, Confirm: yes})
		if ents, _ := os.ReadDir(top); len(ents) > 1 || (len(ents) == 1 && ents[0].Name() != "dest") {
			t.Fatalf("something was written next to dest: %v", ents)
		}
		if err == nil {
			for _, p := range res.Files {
				if _, err := os.Stat(p); err != nil {
					t.Fatalf("reported a file that is not there: %v", err)
				}
			}
		}
	})
}
