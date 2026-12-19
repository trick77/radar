// Package watch reads the operator's watchlist: the products Radar tracks, how each one is looked up and the
// versions in use.
package watch

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/trick77/radar/internal/registry"
)

// Kind names how a product's vulnerabilities and releases are looked up.
type Kind string

// The kinds a product can have.
const (
	KindPyPI      Kind = "pypi"       // needs Package
	KindMavenBoot Kind = "maven-boot" // Spring Boot; Components optional
	KindJDK       Kind = "jdk"        // needs Major; Distribution defaults to "temurin"
	KindPHP       Kind = "php"
	KindPackagist Kind = "packagist" // needs Package ("vendor/name")
	KindWordPress Kind = "wordpress" // Plugins optional (wordpress.org slugs)
	KindGo        Kind = "go"        // needs Package (module path)
	KindGitHub    Kind = "github"    // needs Repo
)

// DefaultDistribution is the JDK distribution a jdk product without one gets.
const DefaultDistribution = "temurin"

// MinInterval is the shortest poll interval a source may be given: the upstream feeds are shared and rate limited.
const MinInterval = time.Minute

// Component is one part of a product tracked on its own, e.g. a library a Spring Boot release manages.
type Component struct {
	Name     string   `yaml:"name"`     // display name, e.g. "spring-framework"
	Packages []string `yaml:"packages"` // Maven "group:artifact", at least one
}

// Product is one tracked product.
type Product struct {
	ID           string      `yaml:"id"` // ^[a-z0-9][a-z0-9-]*$, unique
	Name         string      `yaml:"name"`
	Kind         Kind        `yaml:"kind"`
	Package      string      `yaml:"package,omitempty"`
	Repo         string      `yaml:"repo,omitempty"` // GitHub "owner/name"
	Major        int         `yaml:"major,omitempty"`
	Distribution string      `yaml:"distribution,omitempty"`
	Running      []string    `yaml:"running,omitempty"` // versions in use; may be empty
	Components   []Component `yaml:"components,omitempty"`
	Plugins      []string    `yaml:"plugins,omitempty"`
	Images       []string    `yaml:"images,omitempty"` // repository globs, no tag; leading "**/" = any registry+path
	Icon         string      `yaml:"icon,omitempty"`
	Note         string      `yaml:"note,omitempty"`
	EOL          string      `yaml:"eol,omitempty"` // endoflife.date product slug; kinds go and github only
	// VersionEnv names an image variable holding the version (NGINX_VERSION); when the image has it, it wins over tag
	// and label. Needs Images. Such a product may share an image pattern with one product without a variable: the
	// image then feeds both, this one by its variable (the wordpress image carries PHP_VERSION).
	VersionEnv string `yaml:"version_env,omitempty"`
	// CPEs are NVD vendor:product pairs ("f5:nginx") whose CVEs NVD is asked for; kind github only, at most MaxCPEs.
	CPEs []string `yaml:"cpes,omitempty"`
	// Registry is the image repository (host/path, no glob) whose tags decide which releases count as stable: a
	// release without a tag there is never latest, a fix or an upgrade target.
	Registry string `yaml:"registry,omitempty"`
}

// MaxVersionEnvLen caps the name of a version variable (and the hub's reported values): longer ones are dropped
// from agent reports, so a watchlist naming one could never match.
const MaxVersionEnvLen = 64

// MaxCPEs caps a product's CPEs: each one is a paced NVD request per pass.
const MaxCPEs = 4

// Watchlist is conf/watchlist.yaml.
type Watchlist struct {
	Products []Product `yaml:"products"`
	// Intervals maps a source name to its poll interval as a Go duration ("15m"), at least MinInterval.
	Intervals map[string]string `yaml:"intervals,omitempty"`
	// OwnImages are repository globs of our own images ("ghcr.io/trick77/*"); a reported image matching one becomes a
	// product of its own. Each starts with a literal registry host: the host of an agent-reported image name is
	// untrusted, and SBOMs are fetched only from hosts the operator names here.
	OwnImages []string `yaml:"own_images,omitempty"`
}

// OwnImage reports whether repository (host/path, no tag or digest, e.g. "ghcr.io/trick77/radar-agent") matches one
// of the own_images patterns: same segment count, the host equal, every further segment by path.Match.
func (w Watchlist) OwnImage(repository string) bool {
	if repository != strings.ToLower(repository) || strings.Contains(repository, "@") {
		return false
	}
	segs := strings.Split(repository, "/")
	if len(segs) < 2 || strings.Contains(segs[len(segs)-1], ":") {
		return false
	}
	for _, pat := range w.OwnImages {
		if matchOwn(strings.Split(pat, "/"), segs) {
			return true
		}
	}
	return false
}

func matchOwn(pat, segs []string) bool {
	if len(pat) != len(segs) || pat[0] != segs[0] {
		return false
	}
	for i := 1; i < len(pat); i++ {
		if ok, err := path.Match(pat[i], segs[i]); err != nil || !ok {
			return false
		}
	}
	return true
}

// checkOwnImages checks the own_images patterns; see Watchlist.OwnImages for why the host must be literal.
func checkOwnImages(pats []string) []error {
	var errs []error
	fault := func(pat, format string, args ...any) {
		errs = append(errs, fmt.Errorf("own_images: pattern %q "+format, append([]any{pat}, args...)...))
	}
	seen := map[string]bool{}
	for _, pat := range pats {
		switch {
		case pat == "":
			fault(pat, "is empty")
			continue
		case seen[pat]:
			fault(pat, "listed twice")
			continue
		}
		seen[pat] = true
		if strings.TrimSpace(pat) != pat {
			fault(pat, "has surrounding whitespace")
		}
		if pat != strings.ToLower(pat) {
			fault(pat, "must be lowercase")
		}
		segs := strings.Split(pat, "/")
		if strings.Contains(segs[len(segs)-1], ":") || strings.Contains(pat, "@") {
			fault(pat, "must not have a tag or digest")
		}
		if len(segs) < 2 {
			fault(pat, "needs a registry host and a path")
			continue
		}
		if strings.Contains(pat, "**") {
			fault(pat, "must not contain **")
		}
		if !literalHost(segs[0]) {
			fault(pat, "must start with a literal registry host, got %q", segs[0])
		}
		for _, seg := range segs[1:] {
			if seg == "" {
				fault(pat, "has an empty segment")
				continue
			}
			if _, err := path.Match(seg, ""); errors.Is(err, path.ErrBadPattern) {
				fault(pat, "has a bad segment %q", seg)
			}
		}
	}
	return errs
}

// literalHost reports whether s is a registry host without glob characters: a name with a dot, a name with a
// ":port", or localhost.
func literalHost(s string) bool {
	if s == "" || strings.ContainsAny(s, `*?[\`) {
		return false
	}
	name, port, hasPort := strings.Cut(s, ":")
	if name == "" {
		return false
	}
	if hasPort {
		if port == "" || strings.Trim(port, "0123456789") != "" {
			return false
		}
		return true
	}
	return strings.Contains(name, ".") || name == "localhost"
}

var (
	idPattern        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	repoPattern      = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	packagistPattern = regexp.MustCompile(`^[^/\s]+/[^/\s]+$`)
	// goModulePattern is a Go module path: a host with a dot, then optional path segments, e.g.
	// "github.com/traefik/traefik/v3" or "tailscale.com".
	goModulePattern = regexp.MustCompile(`^[A-Za-z0-9_~-]+(?:\.[A-Za-z0-9_~-]+)+(?:/[A-Za-z0-9._~-]+)*$`)
	eolPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)
	// VersionEnvPattern is the name of an image variable that may carry a version; the agent reports only those.
	VersionEnvPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]*_VERSION$`)
	cpePart           = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
)

// Load reads and checks path, then fills the defaults. Unknown keys are an error, so a typo cannot silently drop a
// setting; so is a second YAML document in the file.
func Load(path string) (Watchlist, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator's BACKEND_CONF_DIR
	if err != nil {
		return Watchlist{}, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var w Watchlist
	if err := dec.Decode(&w); err != nil {
		if errors.Is(err, io.EOF) {
			return Watchlist{}, fmt.Errorf("%s: empty file", path)
		}
		return Watchlist{}, fmt.Errorf("%s: %w", path, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Watchlist{}, fmt.Errorf("%s: more than one YAML document", path)
	}
	w.normalize()
	if err := w.Validate(); err != nil {
		return Watchlist{}, fmt.Errorf("%s: %w", path, err)
	}
	w.fillDefaults()
	return w, nil
}

// normalize rewrites values into the form they are stored and compared in, ahead of Validate so a duplicate shows:
// a go or github product's running versions lose one leading "v", as its releases are stored without it.
func (w *Watchlist) normalize() {
	for i := range w.Products {
		p := &w.Products[i]
		if p.Kind != KindGo && p.Kind != KindGitHub {
			continue
		}
		for j, v := range p.Running {
			p.Running[j] = TrimGoVersionPrefix(v)
		}
	}
}

// TrimGoVersionPrefix drops one leading "v" or "V" from a Go version ("v3.8.0" → "3.8.0").
func TrimGoVersionPrefix(v string) string {
	if strings.HasPrefix(v, "v") || strings.HasPrefix(v, "V") {
		return v[1:]
	}
	return v
}

func (w *Watchlist) fillDefaults() {
	for i := range w.Products {
		p := &w.Products[i]
		switch p.Kind {
		case KindJDK:
			if p.Distribution == "" {
				p.Distribution = DefaultDistribution
			}
		case KindMavenBoot:
			if len(p.Components) == 0 {
				p.Components = DefaultBootComponents()
			}
		}
	}
}

// Validate reports every fault at once, each naming the product it is in.
func (w Watchlist) Validate() error {
	var errs []error
	if len(w.Products) == 0 && len(w.OwnImages) == 0 {
		errs = append(errs, errors.New("no products"))
	}
	errs = append(errs, checkOwnImages(w.OwnImages)...)
	seen := map[string]bool{}
	imageOwner := map[string][]imageOwner{}
	for i, p := range w.Products {
		label := p.ID
		if label == "" {
			label = fmt.Sprintf("#%d", i+1)
		}
		fault := func(format string, args ...any) {
			errs = append(errs, fmt.Errorf("product %s: "+format, append([]any{label}, args...)...))
		}
		switch {
		case !idPattern.MatchString(p.ID):
			fault("id %q must match %s", p.ID, idPattern)
		case seen[p.ID]:
			fault("duplicate id")
		}
		seen[p.ID] = true
		if strings.TrimSpace(p.Name) == "" {
			fault("name is empty")
		}
		if p.Repo != "" && !repoPattern.MatchString(p.Repo) {
			fault("repo %q must be GitHub owner/name", p.Repo)
		}
		checkRunning(p.Running, fault)
		checkKind(p, fault)
		checkImages(p, label, imageOwner, fault)
		if p.Registry != "" {
			if err := registry.ValidRepository(p.Registry); err != nil {
				fault("registry: %v", err)
			}
		}
	}
	for name, v := range w.Intervals {
		d, err := time.ParseDuration(v)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("interval %s: %w", name, err))
		case d < MinInterval:
			errs = append(errs, fmt.Errorf("interval %s: %s is shorter than %s", name, v, MinInterval))
		}
	}
	return errors.Join(errs...)
}

func checkRunning(running []string, fault func(string, ...any)) {
	seen := map[string]bool{}
	for _, v := range running {
		switch {
		case v == "":
			fault("running version is empty")
		case strings.TrimSpace(v) != v:
			fault("running version %q has surrounding whitespace", v)
		case seen[v]:
			fault("running version %q listed twice", v)
		}
		seen[v] = true
	}
}

// ImageMajors are the major versions whose images a product takes: a jdk product its major, a go product the major
// of its module path; nil (every major) for the other kinds and for a jdk product without a major. A github product
// takes every major: one repo carries them all.
func (p Product) ImageMajors() []int {
	switch p.Kind {
	case KindJDK:
		if p.Major > 0 {
			return []int{p.Major}
		}
	case KindGo:
		return GoModuleMajors(p.Package)
	}
	return nil
}

var (
	goMajorSuffix  = regexp.MustCompile(`/v([0-9]+)$`)
	gopkgInVersion = regexp.MustCompile(`^gopkg\.in/.*\.v([0-9]+)$`)
)

// GoModuleMajors are the majors a Go module path covers: N for a "/vN" suffix (N >= 2), N for a gopkg.in path ending
// in ".vN", else 0 and 1, the majors that need no suffix.
func GoModuleMajors(module string) []int {
	for _, re := range []*regexp.Regexp{gopkgInVersion, goMajorSuffix} {
		if m := re.FindStringSubmatch(module); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil && (n >= 2 || re == gopkgInVersion) {
				return []int{n}
			}
		}
	}
	return []int{0, 1}
}

// imageOwner is a product listing an image pattern.
type imageOwner struct {
	label  string
	kind   Kind
	majors []int
	env    string // the product's version_env; "" = none
}

// shares reports whether o and other may list the same pattern. Two jdk products, or two go products, whose majors do
// not overlap may, as the mapper tells their images apart by the tag's major. So may two products of which at least
// one reads its version from a variable and the variables differ: the image then feeds both (the wordpress image
// carries PHP in PHP_VERSION), the one without a variable being the image's primary product. Pairwise this keeps a
// pattern to at most one product without a variable and to distinct variables.
func (o imageOwner) shares(other imageOwner) bool {
	if o.label == other.label {
		return false
	}
	if (o.env != "" || other.env != "") && o.env != other.env {
		return true
	}
	if o.kind != other.kind || len(o.majors) == 0 || len(other.majors) == 0 {
		return false
	}
	for _, m := range o.majors {
		if slices.Contains(other.majors, m) {
			return false
		}
	}
	return true
}

// checkImages checks a product's image patterns; owner maps each pattern seen so far to the products listing it, so
// one pattern cannot name two products (the exceptions are imageOwner.shares').
func checkImages(p Product, label string, owner map[string][]imageOwner, fault func(string, ...any)) {
	me := imageOwner{label: label, kind: p.Kind, majors: p.ImageMajors(), env: p.VersionEnv}
	for _, pat := range p.Images {
		if pat == "" {
			fault("image pattern is empty")
			continue
		}
		if pat != strings.ToLower(pat) {
			fault("image pattern %q must be lowercase", pat)
		}
		if strings.Contains(pat[strings.LastIndex(pat, "/")+1:], ":") || strings.Contains(pat, "@") {
			fault("image pattern %q must not have a tag or digest", pat)
		}
		for i, seg := range strings.Split(pat, "/") {
			if strings.Contains(seg, "**") {
				if i != 0 || seg != "**" {
					fault("image pattern %q: ** is only allowed as the whole first segment", pat)
				}
				continue
			}
			if _, err := path.Match(seg, ""); errors.Is(err, path.ErrBadPattern) {
				fault("image pattern %q: bad segment %q", pat, seg)
			}
		}
		clash := -1
		for i, prev := range owner[pat] {
			if !me.shares(prev) {
				clash = i
				break
			}
		}
		switch {
		case clash < 0:
			owner[pat] = append(owner[pat], me)
		case owner[pat][clash].label == label:
			fault("image pattern %q listed twice", pat)
		case me.env != "" && owner[pat][clash].env == me.env:
			fault("image pattern %q: products %s and %s read the same variable", pat, owner[pat][clash].label, label)
		default:
			fault("image pattern %q is also listed by product %s", pat, owner[pat][clash].label)
		}
	}
}

// checkKind checks the fields a kind needs and refuses the ones that do not belong to it.
func checkKind(p Product, fault func(string, ...any)) {
	var allowed map[string]bool
	switch p.Kind {
	case KindPyPI:
		allowed = map[string]bool{"package": true}
		if p.Package == "" {
			fault("kind pypi needs package")
		}
	case KindPackagist:
		allowed = map[string]bool{"package": true}
		if !packagistPattern.MatchString(p.Package) {
			fault("kind packagist needs package as vendor/name, got %q", p.Package)
		}
	case KindGo:
		allowed = map[string]bool{"package": true, "eol": true}
		if !goModulePattern.MatchString(p.Package) {
			fault("kind go needs package as a module path, got %q", p.Package)
		}
		checkEOL(p.EOL, fault)
	case KindGitHub:
		allowed = map[string]bool{"eol": true, "cpes": true}
		if p.Repo == "" {
			fault("kind github needs repo")
		}
		checkEOL(p.EOL, fault)
		checkCPEs(p.CPEs, fault)
	case KindJDK:
		allowed = map[string]bool{"major": true, "distribution": true}
		if p.Major <= 0 {
			fault("kind jdk needs a positive major")
		}
	case KindMavenBoot:
		allowed = map[string]bool{"components": true}
		checkComponents(p.Components, fault)
		if len(p.Images) > 0 {
			fault("images: not supported for kind maven-boot (an image tag is the application's version, not Spring Boot's)")
		}
		if p.Registry != "" {
			fault("registry: not supported for kind maven-boot (an image tag is the application's version, not Spring Boot's)")
		}
	case KindWordPress:
		allowed = map[string]bool{"plugins": true}
		checkPlugins(p, fault)
	case KindPHP:
		allowed = map[string]bool{}
	default:
		fault("unknown kind %q", p.Kind)
		return
	}
	// version_env goes with images, which every kind but maven-boot takes.
	allowed["version_env"] = p.Kind != KindMavenBoot
	if p.VersionEnv != "" && allowed["version_env"] {
		if len(p.Images) == 0 {
			fault("version_env: needs images")
		}
		switch {
		case len(p.VersionEnv) > MaxVersionEnvLen:
			fault("version_env: at most %d characters", MaxVersionEnvLen)
		case !VersionEnvPattern.MatchString(p.VersionEnv):
			fault("version_env: want an image variable ending in _VERSION, got %q", p.VersionEnv)
		}
	}
	set := map[string]bool{
		"package":      p.Package != "",
		"major":        p.Major != 0,
		"distribution": p.Distribution != "",
		"components":   len(p.Components) > 0,
		"plugins":      len(p.Plugins) > 0,
		"eol":          p.EOL != "",
		"version_env":  p.VersionEnv != "",
		"cpes":         len(p.CPEs) > 0,
	}
	for _, field := range []string{"package", "major", "distribution", "components", "plugins", "eol", "version_env",
		"cpes"} {
		if set[field] && !allowed[field] {
			fault("%s does not belong to kind %s", field, p.Kind)
		}
	}
}

// checkEOL checks an endoflife.date slug; "" is fine.
func checkEOL(slug string, fault func(string, ...any)) {
	if slug != "" && !eolPattern.MatchString(slug) {
		fault("eol: want an endoflife.date product slug, got %q", slug)
	}
}

// checkCPEs checks NVD vendor:product pairs: each well-formed, at most MaxCPEs, none twice.
func checkCPEs(cpes []string, fault func(string, ...any)) {
	if len(cpes) > MaxCPEs {
		fault("cpes: at most %d, got %d", MaxCPEs, len(cpes))
	}
	seen := map[string]bool{}
	for _, c := range cpes {
		vendor, product, ok := strings.Cut(c, ":")
		switch {
		case !ok || !cpePart.MatchString(vendor) || !cpePart.MatchString(product):
			fault("cpes: want vendor:product, got %q", c)
		case seen[c]:
			fault("cpes: %q listed twice", c)
		}
		seen[c] = true
	}
}

func checkComponents(cs []Component, fault func(string, ...any)) {
	seen := map[string]bool{}
	for _, c := range cs {
		switch {
		case strings.TrimSpace(c.Name) == "":
			fault("component name is empty")
		case seen[c.Name]:
			fault("component %q listed twice", c.Name)
		}
		seen[c.Name] = true
		if len(c.Packages) == 0 {
			fault("component %q has no packages", c.Name)
		}
		for _, pkg := range c.Packages {
			group, artifact, _ := strings.Cut(pkg, ":")
			if strings.Count(pkg, ":") != 1 || group == "" || artifact == "" {
				fault("component %q: package %q must be group:artifact", c.Name, pkg)
			}
		}
	}
}

func checkPlugins(p Product, fault func(string, ...any)) {
	seen := map[string]bool{}
	for _, slug := range p.Plugins {
		switch {
		case !idPattern.MatchString(slug):
			fault("plugin %q must be a wordpress.org slug", slug)
		case slug == p.ID:
			fault("plugin %q has the product's own id", slug)
		case seen[slug]:
			fault("plugin %q listed twice", slug)
		}
		seen[slug] = true
	}
}

// DefaultBootComponents is what a maven-boot product without components tracks: the libraries a Spring Boot release
// manages whose advisories matter most.
func DefaultBootComponents() []Component {
	return []Component{
		{Name: "spring-boot", Packages: []string{
			"org.springframework.boot:spring-boot",
			"org.springframework.boot:spring-boot-autoconfigure",
			"org.springframework.boot:spring-boot-actuator",
		}},
		{Name: "spring-framework", Packages: []string{
			"org.springframework:spring-core",
			"org.springframework:spring-beans",
			"org.springframework:spring-context",
			"org.springframework:spring-expression",
			"org.springframework:spring-web",
			"org.springframework:spring-webmvc",
			"org.springframework:spring-webflux",
		}},
		{Name: "spring-security", Packages: []string{
			"org.springframework.security:spring-security-core",
			"org.springframework.security:spring-security-web",
			"org.springframework.security:spring-security-config",
			"org.springframework.security:spring-security-crypto",
		}},
		{Name: "tomcat", Packages: []string{
			"org.apache.tomcat.embed:tomcat-embed-core",
			"org.apache.tomcat.embed:tomcat-embed-websocket",
		}},
		{Name: "jackson", Packages: []string{
			"com.fasterxml.jackson.core:jackson-databind",
			"com.fasterxml.jackson.core:jackson-core",
		}},
		{Name: "logback", Packages: []string{
			"ch.qos.logback:logback-classic",
			"ch.qos.logback:logback-core",
		}},
		{Name: "log4j", Packages: []string{
			"org.apache.logging.log4j:log4j-core",
			"org.apache.logging.log4j:log4j-api",
		}},
		{Name: "snakeyaml", Packages: []string{"org.yaml:snakeyaml"}},
		{Name: "netty", Packages: []string{
			"io.netty:netty-codec-http",
			"io.netty:netty-handler",
			"io.netty:netty-common",
		}},
		{Name: "hibernate", Packages: []string{"org.hibernate.orm:hibernate-core"}},
	}
}
