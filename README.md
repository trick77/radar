# Radar

Self-hosted vulnerability watchlist for the open-source software you run.

Radar knows which versions are in use on your hosts and checks them against the public advisory databases. It does not
hand you a list of CVEs: it says what to upgrade, to which release and how urgent it is, and sends a push when something
new comes up.

![The overview: five things that need action, each with the upgrade to install and why, then key figures, how every product and every watched address stands, and what changed](docs/img/overview.png)

- **Your versions, not the latest ones.** A finding counts when it affects a version you run. The version comes from an
  agent on the host or is set by hand in the UI.
- **What to do, in order.** Every finding is one to act on now, soon or just to watch, or it waits for a fix. Known
  exploitation (CISA KEV), a public exploit, critical severity or a high EPSS forecast make it urgent.
- **The release to go to.** Radar names the upgrade for each running version, says how many of the open findings it
  closes, and checks the target for known vulnerabilities of its own.
- **Many kinds of software.** PyPI and Packagist packages, Spring Boot with the libraries it pins, JDKs, PHP, WordPress
  with its plugins, Go programs, and anything released on GitHub.
- **Your own images too.** Radar reads the SBOM of the container images you build and reports what is vulnerable inside
  them.
- **Host agent.** A small agent reports the containers of a host; Radar matches them to the products on the watchlist.
- **Alerts where you want them.** Mail, chat or push through [shoutrrr](https://containrrr.dev/shoutrrr/), each with a
  link to mute the finding.
- **Your addresses on threat feeds.** Radar watches your public addresses, domains and subnets and alerts when one of
  them shows up on a blocklist.
- **Plain words, if you like.** A language model can explain a vulnerability and what an attacker needs. Its texts are
  for reading only: they never decide a level or an alert.
- **Open to coding agents.** A read-only MCP server gives an agent the findings and the versions that fix them.
- **One container.** A single image with its database inside, sign-in by OpenID Connect or an admin token.

![A vulnerability: what it is in plain words, the upgrade that fixes it, why it is urgent, the affected versions and what happened so far](docs/img/vuln.png)

Both screenshots show invented data.
