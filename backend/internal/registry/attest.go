package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
)

const (
	// maxConfig caps an image config blob.
	maxConfig = 4 << 20
	// maxSBOM caps the in-toto statement holding the SPDX document (a Debian image with Go binaries: a few MiB).
	maxSBOM = 64 << 20

	annRefType     = "vnd.docker.reference.type"
	annRefDigest   = "vnd.docker.reference.digest"
	annPredicate   = "in-toto.io/predicate-type"
	refAttestation = "attestation-manifest"
	inTotoType     = "application/vnd.in-toto+json"
	spdxPredicate  = "https://spdx.dev/Document"

	ociIndex      = "application/vnd.oci.image.index.v1+json"
	dockerList    = "application/vnd.docker.distribution.manifest.list.v2+json"
	ociManifest   = "application/vnd.oci.image.manifest.v1+json"
	dockerImageV2 = "application/vnd.docker.distribution.manifest.v2+json"
)

// digestPattern is the only digest form put into a URL: the reported one and every one a registry's JSON names.
var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Image is what Inspect reads for one reported digest.
type Image struct {
	Labels  map[string]string // the image config's labels; nil if none
	SBOM    []byte            // the in-toto statement holding the SPDX document; nil = the image carries none
	SBOMErr error             // the SBOM could not be read (the labels may still be good)
}

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations"`
	Platform    *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"platform"`
}

// manifest is an image index / manifest list or an image manifest; which one, isIndex tells.
type manifest struct {
	MediaType string       `json:"mediaType"`
	Manifests []descriptor `json:"manifests"`
	Config    *descriptor  `json:"config"`
	Layers    []descriptor `json:"layers"`
}

func (m *manifest) isIndex() bool {
	return m.MediaType == ociIndex || m.MediaType == dockerList || m.MediaType == "" && len(m.Manifests) > 0
}

func (m *manifest) isImage() bool {
	switch m.MediaType {
	case ociManifest, dockerImageV2:
		return m.Config != nil
	case "":
		return m.Config != nil && len(m.Manifests) == 0
	}
	return false
}

// Inspect reads the image config's labels and the SPDX SBOM BuildKit attached as an attestation for the image
// digest (sha256:<64 hex>, the index's for a multi-arch image) in repository. arch "" is amd64; the os is linux. A
// failure reading the index, platform manifest or config is the error; one in the attestation is Image.SBOMErr.
func (c *Client) Inspect(ctx context.Context, repository, digest, arch string) (Image, error) {
	r, err := parseRepository(repository)
	if err != nil {
		return Image{}, err
	}
	if !digestPattern.MatchString(digest) {
		return Image{}, fmt.Errorf("registry %s: %s: digest %q is not sha256:<64 hex>", r.host, r.path, digest)
	}
	if err := c.checkLiteral(r); err != nil {
		return Image{}, err
	}
	if arch == "" {
		arch = "amd64"
	}

	top, err := c.manifest(ctx, r, digest)
	if err != nil {
		return Image{}, err
	}
	img, attest := top, ""
	switch {
	case top.isIndex():
		platform, err := pickPlatform(r, top, arch)
		if err != nil {
			return Image{}, err
		}
		attest = attestationFor(top, platform)
		if img, err = c.manifest(ctx, r, platform); err != nil {
			return Image{}, err
		}
		if !img.isImage() {
			return Image{}, fmt.Errorf("registry %s: %s: manifest %s is not an image manifest", r.host, r.path, platform)
		}
	case top.isImage():
	default:
		return Image{}, fmt.Errorf("registry %s: %s: manifest %s is neither index nor image manifest", r.host, r.path,
			digest)
	}

	labels, err := c.labels(ctx, r, img.Config)
	if err != nil {
		return Image{}, err
	}
	out := Image{Labels: labels}
	if attest != "" {
		out.SBOM, out.SBOMErr = c.sbom(ctx, r, attest)
	}
	return out, nil
}

// pickPlatform is the digest of index's linux/arch image manifest; attestation entries are passed over.
func pickPlatform(r repo, index manifest, arch string) (string, error) {
	for _, d := range index.Manifests {
		if d.Annotations[annRefType] != "" || d.Platform == nil {
			continue
		}
		if d.Platform.OS == "linux" && d.Platform.Architecture == arch {
			if !digestPattern.MatchString(d.Digest) {
				return "", fmt.Errorf("registry %s: %s: index names an invalid digest", r.host, r.path)
			}
			return d.Digest, nil
		}
	}
	return "", fmt.Errorf("registry %s: %s: index has no linux/%s image", r.host, r.path, arch)
}

// attestationFor is the digest of index's attestation manifest for the platform manifest, "" when there is none.
func attestationFor(index manifest, platform string) string {
	for _, d := range index.Manifests {
		if d.Annotations[annRefType] == refAttestation && d.Annotations[annRefDigest] == platform {
			return d.Digest
		}
	}
	return ""
}

// labels reads the config blob's labels.
func (c *Client) labels(ctx context.Context, r repo, config *descriptor) (map[string]string, error) {
	if config == nil {
		return nil, fmt.Errorf("registry %s: %s: image manifest has no config", r.host, r.path)
	}
	data, err := c.blob(ctx, r, "config", config.Digest, maxConfig)
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"config"`
	}
	if err := readJSON(bytes.NewReader(data), maxConfig, &cfg); err != nil {
		return nil, fmt.Errorf("registry %s: %s: config %s: %w", r.host, r.path, config.Digest, err)
	}
	if len(cfg.Config.Labels) == 0 {
		return nil, nil
	}
	return cfg.Config.Labels, nil
}

// sbom reads the SPDX in-toto statement the attestation manifest attest holds; nil, nil when it holds none.
func (c *Client) sbom(ctx context.Context, r repo, attest string) ([]byte, error) {
	m, err := c.manifest(ctx, r, attest)
	if err != nil {
		return nil, err
	}
	for _, l := range m.Layers {
		if l.MediaType != inTotoType || l.Annotations[annPredicate] != spdxPredicate {
			continue
		}
		if l.Size > maxSBOM {
			return nil, fmt.Errorf("registry %s: %s: sbom %s: declared size %d over %d: %w", r.host, r.path,
				l.Digest, l.Size, maxSBOM, errTooLarge)
		}
		return c.blob(ctx, r, "sbom", l.Digest, maxSBOM)
	}
	return nil, nil
}

// manifest fetches and decodes the manifest with digest.
func (c *Client) manifest(ctx context.Context, r repo, digest string) (manifest, error) {
	var m manifest
	data, err := c.fetch(ctx, r, "manifest", "/manifests/", digest, manifestAccept, maxBody)
	if err != nil {
		return m, err
	}
	if err := readJSON(bytes.NewReader(data), maxBody, &m); err != nil {
		return m, fmt.Errorf("registry %s: %s: manifest %s: %w", r.host, r.path, digest, err)
	}
	return m, nil
}

func (c *Client) blob(ctx context.Context, r repo, what, digest string, limit int64) ([]byte, error) {
	return c.fetch(ctx, r, what, "/blobs/", digest, "", limit)
}

// fetch GETs /v2/<path><kind><digest>, at most limit bytes, and checks the body against the digest. what names the
// object in errors.
func (c *Client) fetch(ctx context.Context, r repo, what, kind, digest, accept string, limit int64) ([]byte, error) {
	if !digestPattern.MatchString(digest) {
		return nil, fmt.Errorf("registry %s: %s: %s: invalid digest", r.host, r.path, what)
	}
	resp, err := c.do(ctx, r, http.MethodGet, c.url(r, "/v2/"+r.path+kind+digest), accept)
	if err != nil {
		return nil, err
	}
	defer discard(resp)
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, fmt.Errorf("registry %s: %s: %s %s not found", r.host, r.path, what, digest)
	default:
		return nil, fmt.Errorf("%w (%s %s)", statusErr(r, resp.StatusCode), what, digest)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("registry %s: %s: %s %s: %w", r.host, r.path, what, digest, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("registry %s: %s: %s %s: %w", r.host, r.path, what, digest, errTooLarge)
	}
	sum := sha256.Sum256(data)
	if "sha256:"+hex.EncodeToString(sum[:]) != digest {
		return nil, fmt.Errorf("registry %s: %s: %s %s: %w", r.host, r.path, what, digest, errDigestMismatch)
	}
	return data, nil
}

var errDigestMismatch = errors.New("content does not match its digest")
