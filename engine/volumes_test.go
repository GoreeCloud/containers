package engine

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/GoreeCloud/containers/volume"
)

func TestKeyFrameMustBeCompleteAndBounded(t *testing.T) {
	key, err := volume.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	frame := append(binary.BigEndian.AppendUint32(nil, uint32(len(key.Private))), key.Private...)
	got, err := keyAhead(bytes.NewReader(frame))
	if err != nil || !bytes.Equal(got, key.Private) {
		t.Fatal("complete key frame was not read")
	}
	for name, data := range map[string][]byte{
		"empty":         nil,
		"short size":    frame[:3],
		"short key":     frame[:len(frame)-1],
		"trailing data": append(bytes.Clone(frame), 0),
		"oversized":     binary.BigEndian.AppendUint32(nil, maxKeyBytes+1),
		"zero":          binary.BigEndian.AppendUint32(nil, 0),
		"invalid key":   append(binary.BigEndian.AppendUint32(nil, 4), []byte("fake")...),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := keyAhead(bytes.NewReader(data))
			if err == nil || len(got) != 0 {
				t.Fatal("accepted an invalid key frame")
			}
		})
	}
}
