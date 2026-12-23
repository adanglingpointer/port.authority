# API protection: OpenAPI enforcement and API discovery

Runs in the reverse-proxy hook (`docs/proxy.md`), so it needs `[proxy] enabled = true`.

```toml
[api]
enabled = true
specs = ["/etc/port-authority/api/shop.json"]   # OpenAPI 3; YAML needs PyYAML
```

## Enforcement

Requests under a spec's server base path (`servers[].url`, e.g. `/api`) are checked against it.
Other paths (your website) are left alone.

| Violation | Score (configurable) |
|---|---|
| path not in the spec | `unknown_path_score` 60 |
| method not defined for the path | `method_score` 60 |
| missing required parameter, wrong type, value outside `enum`/`minimum`/`maximum`/`pattern`/length, body missing a required property, extra property where `additionalProperties: false`, invalid JSON | `schema_score` 70 |

Scores feed the normal decision: below the block threshold (90) they are logged and can trigger LLM
review; at or above it they block in enforce mode. Raise a score to 90 to block that class of
violation outright. API requests are never sent a browser challenge.

Supported JSON Schema: `type` (incl. lists of types and `nullable`), `enum`, `const`, `pattern`,
`minLength`/`maxLength`, `minimum`/`maximum`/`exclusive*`, `minItems`/`maxItems`, `items`,
`properties`, `required`, `additionalProperties`, `allOf`/`anyOf`/`oneOf`, `format`
(`uuid`, `email`, `date`, `date-time`, `ipv4`, `ipv6`, `uri`) and local `$ref`s. Specs are reloaded
when the file changes (`port-authority api reload` forces it).

Body checks need a proxy that forwards bodies (Envoy, Traefik where supported); nginx's
`auth_request` does not, so with nginx only the path, method, query and headers are checked.

## Discovery

With `discovery = true` (the default), endpoints seen through the hook are learned: ID-like path
segments (numbers, UUIDs, hashes) become `{id}`, and methods, query parameter names, JSON body fields
and content types are counted (values are never stored).

```sh
port-authority api discovered                   # everything seen, and whether the spec documents it
port-authority api discovered --shadow          # endpoints in use that no spec documents
port-authority api discovered --openapi -o seen.json   # an OpenAPI skeleton of observed traffic
```

The skeleton describes only what was observed; review it before using it as an enforced spec.
