# Radar

Self-hosted watchlist for vulnerable open-source software and for public addresses on blocklists.

Radar knows which versions are in use on the hosts and checks them against the public advisory databases. The result is
not a list of CVEs: it says what to upgrade, to which release and how urgent it is, and a push is sent when something
new comes up.

The network gets the same watch: public addresses, domains and subnets are checked against threat feeds, and a listing
raises an alert.

![The overview: five things that need action, each with the upgrade to install and why, then key figures, how every product and every watched address stands, and what changed](docs/img/overview.png)

- **The running versions, not the latest ones.** A finding counts when it affects a version that is run. The version
  comes from an agent on the host or is set by hand in the UI.
- **What to do, in order.** Every finding is one to act on now, soon or just to watch, or it waits for a fix. Known
  exploitation (CISA KEV), a public exploit, critical severity or a high EPSS forecast make it urgent.
- **The release to go to.** Radar names the upgrade for each running version, says how many of the open findings it
  closes, and checks the target for known vulnerabilities of its own.
- **Many kinds of software.** PyPI and Packagist packages, Spring Boot with the libraries it pins, JDKs, PHP, WordPress
  with its plugins, Go programs, and anything released on GitHub.
- **Self-built images too.** The SBOM of container images built in-house is read, and what is vulnerable inside them is
  reported.
- **Host agent.** A small agent reports the containers of a host; Radar matches them to the products on the watchlist.
- **Alerts on any channel.** Mail, chat or push through [shoutrrr](https://containrrr.dev/shoutrrr/), each with a link
  to mute the finding.
- **Own addresses on threat feeds.** A watched domain is followed to the addresses it leads to. Listed neighbours in the
  same announced network are shown for context, without an alert.
- **Plain words, optionally.** A language model can explain a vulnerability and what an attacker needs. Its texts are
  for reading only: they never decide a level or an alert.
- **Open to coding agents.** A read-only MCP server gives an agent the findings and the versions that fix them.
- **One container.** A single image with its database inside, sign-in by OpenID Connect or an admin token.

![A vulnerability: what it is in plain words, the upgrade that fixes it, why it is urgent, the affected versions and what happened so far](docs/img/vuln.png)

Both screenshots show invented data.
