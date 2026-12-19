package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func digestOf(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeOCI serves manifests and blobs of library/app by digest.
type fakeOCI struct {
	objects map[string][]byte                                   // "/manifests/<d>" or "/blobs/<d>" → body
	special map[string]func(http.ResponseWriter, *http.Request) // same keys, served instead
	bearer  string                                              // != "": require this bearer token, realm below
	realm   string

	mu    sync.Mutex
	asked []string
}

func (f *fakeOCI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.bearer != "" && r.Header.Get("Authorization") != "Bearer "+f.bearer {
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+f.realm+`",service="fake"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	key, ok := strings.CutPrefix(r.URL.Path, "/v2/library/app")
	f.mu.Lock()
	f.asked = append(f.asked, key)
	f.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if h := f.special[key]; h != nil {
		h(w, r)
		return
	}
	body, ok := f.objects[key]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_, _ = w.Write(body)
}

func (f *fakeOCI) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.asked...)
}

// image is a multi-arch image as BuildKit pushes it: an index with amd64 and arm64 manifests, each with an
// attestation manifest holding an SPDX statement and a provenance statement.
type image struct {
	index            string // digest
	platform         map[string]string
	sbom             map[string][]byte
	sbomBlob, attest map[string]string // arch → digest
	single           string            // a single-manifest image: amd64's platform manifest
	indexNoAttest    string
	objects          map[string][]byte
	labels           map[string]map[string]string
}

func buildImage(t *testing.T) *image {
	t.Helper()
	img := &image{platform: map[string]string{}, sbom: map[string][]byte{}, sbomBlob: map[string]string{},
		attest: map[string]string{}, objects: map[string][]byte{}, labels: map[string]map[string]string{}}
	put := func(kind string, b []byte) string {
		d := digestOf(b)
		img.objects[kind+d] = b
		return d
	}
	var entries, plain []map[string]any
	for _, arch := range []string{"amd64", "arm64"} {
		img.labels[arch] = map[string]string{"org.opencontainers.image.version": "1.4.0", "arch": arch}
		cfg := put("/blobs/", mustJSON(t, map[string]any{"architecture": arch, "os": "linux",
			"config": map[string]any{"Labels": img.labels[arch]}}))
		layer := put("/blobs/", []byte("layer-"+arch))
		pm := put("/manifests/", mustJSON(t, map[string]any{
			"schemaVersion": 2, "mediaType": ociManifest,
			"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg},
			"layers": []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layer}},
		}))
		img.platform[arch] = pm
		img.sbom[arch] = []byte(`{"predicateType":"https://spdx.dev/Document","predicate":{"spdxVersion":"SPDX-2.3",` +
			`"packages":[],"arch":"` + arch + `"}}`)
		sb := put("/blobs/", img.sbom[arch])
		img.sbomBlob[arch] = sb
		prov := put("/blobs/", []byte(`{"predicateType":"https://slsa.dev/provenance/v0.2"}`+arch))
		emptyCfg := put("/blobs/", []byte("{}"))
		am := put("/manifests/", mustJSON(t, map[string]any{
			"schemaVersion": 2, "mediaType": ociManifest,
			"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": emptyCfg},
			"layers": []map[string]any{
				{"mediaType": inTotoType, "digest": prov, "size": 60,
					"annotations": map[string]string{annPredicate: "https://slsa.dev/provenance/v0.2"}},
				{"mediaType": inTotoType, "digest": sb, "size": len(img.sbom[arch]),
					"annotations": map[string]string{annPredicate: spdxPredicate}},
			},
		}))
		img.attest[arch] = am
		e := map[string]any{"mediaType": ociManifest, "digest": pm,
			"platform": map[string]string{"os": "linux", "architecture": arch}}
		entries = append(entries, e)
		plain = append(plain, e)
		entries = append(entries, map[string]any{"mediaType": ociManifest, "digest": am,
			"platform":    map[string]string{"os": "unknown", "architecture": "unknown"},
			"annotations": map[string]string{annRefType: refAttestation, annRefDigest: pm}})
	}
	img.index = put("/manifests/", mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": ociIndex,
		"manifests": entries}))
	img.indexNoAttest = put("/manifests/", mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": ociIndex,
		"manifests": plain}))
	img.single = img.platform["amd64"]
	return img
}

func inspect(t *testing.T, f *fakeOCI, digest, arch string) (Image, error) {
	t.Helper()
	srv := serve(t, f)
	return newPlainClient(nil, nil).Inspect(context.Background(), hostOf(srv)+"/library/app", digest, arch)
}

func TestInspectMultiArch(t *testing.T) {
	img := buildImage(t)
	for _, tc := range []struct{ arch, want string }{{"", "amd64"}, {"amd64", "amd64"}, {"arm64", "arm64"}} {
		got, err := inspect(t, &fakeOCI{objects: img.objects}, img.index, tc.arch)
		if err != nil {
			t.Fatalf("%q: %v", tc.arch, err)
		}
		if !maps.Equal(got.Labels, img.labels[tc.want]) {
			t.Errorf("%q: labels = %v, want %v", tc.arch, got.Labels, img.labels[tc.want])
		}
		if string(got.SBOM) != string(img.sbom[tc.want]) || got.SBOMErr != nil {
			t.Errorf("%q: sbom = %q, %v; want %s's", tc.arch, got.SBOM, got.SBOMErr, tc.want)
		}
	}
}

func TestInspectSingleManifest(t *testing.T) {
	img := buildImage(t)
	f := &fakeOCI{objects: img.objects}
	got, err := inspect(t, f, img.single, "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if got.Labels["arch"] != "amd64" || got.SBOM != nil || got.SBOMErr != nil {
		t.Errorf("Inspect = %+v; want amd64 labels, no SBOM", got)
	}
	if n := len(f.requests()); n != 2 {
		t.Errorf("requests = %v, want manifest + config", f.requests())
	}
}

func TestInspectIndexWithoutAttestation(t *testing.T) {
	img := buildImage(t)
	got, err := inspect(t, &fakeOCI{objects: img.objects}, img.indexNoAttest, "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if got.Labels["arch"] != "arm64" || got.SBOM != nil || got.SBOMErr != nil {
		t.Errorf("Inspect = %+v; want arm64 labels, no SBOM", got)
	}
}

func TestInspectNoPlatform(t *testing.T) {
	img := buildImage(t)
	if _, err := inspect(t, &fakeOCI{objects: img.objects}, img.index, "riscv64"); err == nil ||
		!strings.Contains(err.Error(), "linux/riscv64") {
		t.Errorf("err = %v, want no linux/riscv64 image", err)
	}
}

func TestInspectSBOMFailureKeepsLabels(t *testing.T) {
	img := buildImage(t)
	f := &fakeOCI{objects: img.objects, special: map[string]func(http.ResponseWriter, *http.Request){
		"/blobs/" + img.sbomBlob["amd64"]: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		},
	}}
	got, err := inspect(t, f, img.index, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if got.Labels["arch"] != "amd64" || got.SBOM != nil || got.SBOMErr == nil ||
		!strings.Contains(got.SBOMErr.Error(), "status 500") {
		t.Errorf("Inspect = %+v; want labels and a status 500 SBOMErr", got)
	}
}

func TestInspectMissingAttestationManifest(t *testing.T) {
	img := buildImage(t)
	objs := maps.Clone(img.objects)
	delete(objs, "/manifests/"+img.attest["amd64"])
	got, err := inspect(t, &fakeOCI{objects: objs}, img.index, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if got.SBOMErr == nil || !strings.Contains(got.SBOMErr.Error(), "not found") || got.Labels == nil {
		t.Errorf("Inspect = %+v; want labels and a not-found SBOMErr", got)
	}
}

func TestInspectDigestMismatch(t *testing.T) {
	img := buildImage(t)
	for name, key := range map[string]string{
		"index":    "/manifests/" + img.index,
		"platform": "/manifests/" + img.platform["amd64"],
	} {
		objs := maps.Clone(img.objects)
		objs[key] = append(append([]byte(nil), objs[key]...), ' ')
		if _, err := inspect(t, &fakeOCI{objects: objs}, img.index, "amd64"); !errors.Is(err, errDigestMismatch) {
			t.Errorf("%s: err = %v, want a digest mismatch", name, err)
		}
	}
	objs := maps.Clone(img.objects)
	objs["/blobs/"+img.sbomBlob["amd64"]] = []byte("tampered")
	got, err := inspect(t, &fakeOCI{objects: objs}, img.index, "amd64")
	if err != nil || !errors.Is(got.SBOMErr, errDigestMismatch) || got.SBOM != nil {
		t.Errorf("sbom: Inspect = %+v, %v; want a digest mismatch SBOMErr", got, err)
	}
}

func TestInspectMissingConfig(t *testing.T) {
	img := buildImage(t)
	var cfg string
	for k := range img.objects {
		if strings.HasPrefix(k, "/blobs/") && strings.Contains(string(img.objects[k]), `"architecture":"amd64"`) {
			cfg = k
		}
	}
	objs := maps.Clone(img.objects)
	delete(objs, cfg)
	if _, err := inspect(t, &fakeOCI{objects: objs}, img.index, "amd64"); err == nil ||
		!strings.Contains(err.Error(), "config") || !strings.Contains(err.Error(), "not found") {
		t.Errorf("err = %v, want config not found", err)
	}
}

// putAttestation replaces amd64's attestation manifest with one holding layers, re-pointing the index at it.
func putAttestation(t *testing.T, img *image, layers []map[string]any) (objects map[string][]byte, index string) {
	t.Helper()
	objs := maps.Clone(img.objects)
	am := mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": ociManifest, "layers": layers})
	amD := digestOf(am)
	objs["/manifests/"+amD] = am
	idx := mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": ociIndex, "manifests": []map[string]any{
		{"mediaType": ociManifest, "digest": img.platform["amd64"],
			"platform": map[string]string{"os": "linux", "architecture": "amd64"}},
		{"mediaType": ociManifest, "digest": amD,
			"annotations": map[string]string{annRefType: refAttestation, annRefDigest: img.platform["amd64"]}},
	}})
	index = digestOf(idx)
	objs["/manifests/"+index] = idx
	return objs, index
}

func TestInspectOversizedSBOM(t *testing.T) {
	img := buildImage(t)
	objs, index := putAttestation(t, img, []map[string]any{{"mediaType": inTotoType,
		"digest": img.sbomBlob["amd64"], "size": maxSBOM + 1,
		"annotations": map[string]string{annPredicate: spdxPredicate}}})
	f := &fakeOCI{objects: objs}
	got, err := inspect(t, f, index, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(got.SBOMErr, errTooLarge) || got.SBOM != nil {
		t.Errorf("Inspect = %+v; want SBOMErr too large", got)
	}
	for _, p := range f.requests() {
		if p == "/blobs/"+img.sbomBlob["amd64"] {
			t.Errorf("oversized SBOM blob was fetched")
		}
	}
}

func TestInspectAttestationWithoutSPDX(t *testing.T) {
	img := buildImage(t)
	objs, index := putAttestation(t, img, []map[string]any{{"mediaType": inTotoType,
		"digest": img.sbomBlob["amd64"], "annotations": map[string]string{annPredicate: "https://slsa.dev/provenance/v0.2"}}})
	got, err := inspect(t, &fakeOCI{objects: objs}, index, "amd64")
	if err != nil || got.SBOM != nil || got.SBOMErr != nil || got.Labels == nil {
		t.Errorf("Inspect = %+v, %v; want labels, no SBOM, no error", got, err)
	}
}

func TestInspectInvalidDigestFromRegistry(t *testing.T) {
	img := buildImage(t)
	objs, index := putAttestation(t, img, []map[string]any{{"mediaType": inTotoType,
		"digest": "sha256:../../../tags/list", "annotations": map[string]string{annPredicate: spdxPredicate}}})
	f := &fakeOCI{objects: objs}
	got, err := inspect(t, f, index, "amd64")
	if err != nil || got.SBOMErr == nil || !strings.Contains(got.SBOMErr.Error(), "invalid digest") {
		t.Errorf("Inspect = %+v, %v; want an invalid digest SBOMErr", got, err)
	}
	if n := len(f.requests()); n != 4 {
		t.Errorf("requests = %v, want index, platform, config, attestation only", f.requests())
	}
}

func TestInspectBadDigestArgument(t *testing.T) {
	f := &fakeOCI{}
	for _, d := range []string{"", "latest", "sha256:abc", "sha512:" + strings.Repeat("a", 128),
		"sha256:" + strings.Repeat("A", 64), "sha256:" + strings.Repeat("a", 64) + "/../x"} {
		if _, err := inspect(t, f, d, ""); err == nil {
			t.Errorf("Inspect(%q) succeeded", d)
		}
	}
	if r := f.requests(); len(r) != 0 {
		t.Errorf("requests = %v, want none", r)
	}
}

func TestInspectRedirectingBlob(t *testing.T) {
	img := buildImage(t)
	var mu sync.Mutex
	var cdnAuth []string
	cdn := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cdnAuth = append(cdnAuth, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = w.Write(img.objects["/blobs/"+strings.TrimPrefix(r.URL.Path, "/cdn/")])
	}))
	state := &tokenState{tok: secretBearer}
	tokSrv := serve(t, &fakeToken{state: state})
	redirect := func(w http.ResponseWriter, r *http.Request) {
		d := strings.TrimPrefix(r.URL.Path, "/v2/library/app/blobs/")
		http.Redirect(w, r, "http://"+named("blobs.example", cdn)+"/cdn/"+d, http.StatusTemporaryRedirect)
	}
	f := &fakeOCI{objects: img.objects, bearer: secretBearer, realm: tokSrv.URL + "/token",
		special: map[string]func(http.ResponseWriter, *http.Request){}}
	for k := range img.objects {
		if strings.HasPrefix(k, "/blobs/") {
			f.special[k] = redirect
		}
	}
	got, err := inspect(t, f, img.index, "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if got.Labels["arch"] != "arm64" || string(got.SBOM) != string(img.sbom["arm64"]) || got.SBOMErr != nil {
		t.Errorf("Inspect = %+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(cdnAuth) != 2 {
		t.Errorf("cdn asked %d times, want config + sbom", len(cdnAuth))
	}
	for _, a := range cdnAuth {
		if a != "" {
			t.Errorf("redirect target got Authorization %q", a)
		}
	}
}

func TestInspectRedirectToInternalRefused(t *testing.T) {
	img := buildImage(t)
	f := &fakeOCI{objects: img.objects, special: map[string]func(http.ResponseWriter, *http.Request){}}
	for k := range img.objects {
		if strings.HasPrefix(k, "/blobs/") {
			f.special[k] = func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusTemporaryRedirect)
			}
		}
	}
	if _, err := inspect(t, f, img.index, "amd64"); !errors.Is(err, errRefusedAddress) {
		t.Errorf("err = %v, want the redirect refused", err)
	}
}
