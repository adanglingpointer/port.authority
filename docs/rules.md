# Imported rule sets: OWASP CRS and Suricata / Emerging Threats

port.authority has its own signatures and model. It can also use two community rule sets. Neither
is bundled: you import them, and port.authority translates the parts it can evaluate faithfully.

## OWASP Core Rule Set (ModSecurity SecRules)

```sh
port-authority crs import https://github.com/coreruleset/coreruleset/archive/refs/tags/v4.10.0.tar.gz
# or a local release archive / an unpacked rules/ directory:
port-authority crs import /opt/coreruleset/rules
port-authority crs status
```

```toml
[crs]
enabled = true
sources = ["https://github.com/coreruleset/coreruleset/archive/refs/tags/v4.10.0.tar.gz"]  # re-imported every update_interval
paranoia_level = 1
anomaly_threshold = 5
```

(`port-authority rules import-crs SOURCE` does the same as `crs import`.) Pick the release you want
from the CRS project; the example version above is only an example.

**What is translated.** The request-side rule files (`REQUEST-9xx-*.conf`): chained rules, paranoia
levels (rules above `paranoia_level` are left out), the variables `ARGS`, `ARGS_NAMES`,
`ARGS_GET/POST`, `REQUEST_COOKIES(_NAMES)`, `REQUEST_HEADERS(_NAMES)`, `REQUEST_FILENAME`,
`REQUEST_BASENAME`, `REQUEST_URI(_RAW)`, `REQUEST_LINE`, `REQUEST_METHOD`, `REQUEST_PROTOCOL`,
`QUERY_STRING`, `REQUEST_BODY` with `:name` and `:/regex/` selectors, `!` exclusions and `&` counts;
the operators `@rx @pm @pmFromFile @streq @contains @containsWord @beginsWith @endsWith @within
@eq @gt @ge @lt @le @validateByteRange @unconditionalMatch`; and the common transformations
(`lowercase`, `urlDecode(Uni)`, `htmlEntityDecode`, whitespace/comment/null removal,
`normalizePath`, `cmdLine`, `length`, `trim`). JSON bodies are flattened into `ARGS` (`json.a.b`).

**What is not.** Rules that depend on ModSecurity's own state (`TX` variables other than the paranoia
gate, `MULTIPART_*`, `REQBODY_*`), libinjection (`@detectSQLi`, `@detectXSS`: port.authority's own
SQLi/XSS signatures and model cover that ground), response-side rules, and the few regexes using
PCRE syntax that Python's `re` cannot compile. `crs status` lists the counts by reason.

**Scoring.** Like CRS: critical 5 points, error 4, warning 3, notice 2. A request whose points reach
`anomaly_threshold` (CRS's default inbound threshold is 5) scores at least 90, which blocks in
enforce mode. Below that, the highest rule severity is used (critical 90, error 75, warning 60,
notice 45), which feeds LLM review, challenges in the proxy hook, and correlation.

Four protocol-shape rules (920100, 920180, 920280, 920290) are disabled by default because they
judge details that a request reconstructed from a log line or a proxy subrequest cannot preserve
(e.g. a missing Host header). Re-enable with `port-authority crs enable 920280` if your traffic
reaches the pipeline intact. Disable noisy rules with `crs disable 942100` or
`[crs] disabled_ids`; false-positive feedback from the dashboard suppresses `CRS-<id>` like any
other rule.

**Measured** (CRS `main` as of 2026-12-10, version 4.32.0-dev, paranoia level 1, on port.authority's
own synthetic seed corpus, not a standard benchmark): 136 rules translated; 18 of 9,000 benign
requests (0.2 %) reached the block score, mostly 942190/932235/932370 on SQL- and shell-like words in
ordinary text; 1,889 of 2,592 attack samples (73 %) were blocked by CRS alone; ~3 ms per request
in pure Python. CRS adds coverage alongside port.authority's own rules rather than replacing them,
and it costs CPU, so it is best used where requests are already parsed: the proxy hook and web log
sensors.

## Suricata / Emerging Threats

```sh
port-authority rules import https://rules.emergingthreats.net/open/suricata-7.0.3/emerging-all.rules.tar.gz
```

HTTP and payload rules from the selected categories are translated (`[suricata]` in the config).
`port-authority rules status` shows what was imported and skipped.

## Testing rules against old logs

Before trusting a new or changed rule, run it over the access logs you already have:

```
port-authority rules test /var/www/vhosts/*/logs                 # built-in + rules.d, every access log
port-authority rules test --only PA-8007,PA-8008 /var/log/nginx   # just these rules
port-authority rules test --rule-file mine.toml --top 20 access.log.gz
```

It needs no running daemon. For each rule it prints the hits, the number of addresses, the status codes and the
commonest requests. Hits the server answered with **2xx** are listed first and marked `!!`: either the attack worked
or the rule catches real visitors. `--json` gives the same report for scripts; `-v` also lists rules that never hit.
