package store

import "time"

// Product is a tracked product as the watchlist last listed it.
//
// Table: product
type Product struct {
	ID   string
	Name string
	// Kind is the watchlist kind: pypi, maven-boot, jdk, php, packagist or wordpress.
	Kind string
	// Repo is the GitHub owner/name, empty when none is given.
	Repo string
	Icon string
	Note string
	// Position is the product's place in the watchlist, from 0.
	Position int
	// FirstSeen is when the product was first synced from the watchlist.
	FirstSeen time.Time
	// BaselineAt is when the first full ingest finished; nil while it is pending, so the findings of the first
	// ingest do not each fire an alert.
	BaselineAt *time.Time
}

// Component is a part of a product looked up on its own. Role is self (the product itself), managed (a library a
// Spring Boot release manages) or plugin (a WordPress plugin).
//
// Table: component
type Component struct {
	ID        int64
	ProductID string
	Name      string
	Role      string
}

// ComponentPackage is one name a component is known by in an advisory ecosystem: ("Maven",
// "org.springframework:spring-core"), ("PyPI", "litellm"), ("JDK", "temurin-25").
//
// Table: component_package
type ComponentPackage struct {
	ComponentID int64
	Ecosystem   string
	Name        string
}

// RunningVersion is a version of a product in use. Source "file" rows come from the watchlist; another source (an
// inventory feed) keeps its own rows, which the watchlist sync never touches.
//
// Table: running_version
type RunningVersion struct {
	ProductID string
	Version   string
	Source    string
	// Hosts counts the hosts running the version; 1 for the watchlist.
	Hosts int
	// Since is when the version was first seen in use.
	Since time.Time
}

// SourceState is how an upstream source last went: its last success and failure, the failure's text and the
// source's resume cursor.
//
// Table: source_state
type SourceState struct {
	Source  string
	LastOK  *time.Time
	LastErr *time.Time
	ErrText string
	Cursor  string
}
