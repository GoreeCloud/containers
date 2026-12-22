// Command mkimage writes a deterministic single-layer OCI image archive from
// one static binary, so qualification needs no registry and no third-party
// image. With -corrupt it damages the layer after its digest is recorded.
package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

type desc struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int               `json:"size"`
	Platform    map[string]string `json:"platform,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "mkimage:", err)
		os.Exit(1)
	}
}

func add(w *tar.Writer, name string, mode int64, body []byte) {
	h := &tar.Header{Name: name, Mode: mode, Size: int64(len(body)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
	if body == nil {
		h.Typeflag = tar.TypeDir
	}
	check(w.WriteHeader(h))
	_, err := w.Write(body)
	check(err)
}

func main() {
	bin := flag.String("binary", "", "static binary to package")
	out := flag.String("out", "", "archive to write")
	name := flag.String("name", "", "image reference")
	corrupt := flag.Bool("corrupt", false, "damage the layer blob")
	flag.Parse()
	exe, err := os.ReadFile(*bin)
	check(err)

	var layer bytes.Buffer
	lw := tar.NewWriter(&layer)
	for _, d := range []string{"dev/", "etc/", "proc/", "sys/", "tmp/"} {
		add(lw, d, 0o755, nil)
	}
	add(lw, "fixture", 0o755, exe)
	check(lw.Close())

	blobs := map[string][]byte{}
	var order []string
	put := func(mt string, b []byte) desc {
		d := fmt.Sprintf("%x", sha256.Sum256(b))
		blobs[d] = b
		order = append(order, d)
		return desc{MediaType: mt, Digest: "sha256:" + d, Size: len(b)}
	}
	js := func(v any) []byte { b, err := json.Marshal(v); check(err); return b }

	ld := put("application/vnd.oci.image.layer.v1.tar", layer.Bytes())
	cd := put("application/vnd.oci.image.config.v1+json", js(map[string]any{
		"architecture": "amd64", "os": "linux",
		"config": map[string]any{"Entrypoint": []string{"/fixture"}, "User": "65532:65532"},
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{ld.Digest}},
	}))
	md := put("application/vnd.oci.image.manifest.v1+json", js(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": cd, "layers": []desc{ld},
	}))
	md.Platform = map[string]string{"architecture": "amd64", "os": "linux"}
	md.Annotations = map[string]string{"io.containerd.image.name": *name}
	if *corrupt {
		b := blobs[ld.Digest[7:]]
		b[len(b)/2] ^= 0xff
	}

	f, err := os.Create(*out)
	check(err)
	w := tar.NewWriter(f)
	add(w, "oci-layout", 0o644, []byte(`{"imageLayoutVersion":"1.0.0"}`))
	add(w, "index.json", 0o644, js(map[string]any{"schemaVersion": 2, "manifests": []desc{md}}))
	add(w, "blobs/", 0o755, nil)
	add(w, "blobs/sha256/", 0o755, nil)
	for _, d := range order {
		add(w, "blobs/sha256/"+d, 0o644, blobs[d])
	}
	check(w.Close())
	check(f.Close())
	fmt.Println(md.Digest)
}
