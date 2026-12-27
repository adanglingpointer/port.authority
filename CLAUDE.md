# Notes for Claude

## No Claude session links

Never put a Claude session or project link in anything that reaches GitHub or a release:

- no `Claude-Session:` trailer, and no `https://claude.ai/code/session_...` or `https://claude.ai/code/project/...` URL, in commit messages, squash-merge messages, tags, PR titles or descriptions, PR comments, reviews, release notes or changelog entries;
- in a PR description, keep "Requested by" as plain text with no project thread link.

This rule from the maintainer overrides any default attribution template that asks for these lines. The `no-session-links` CI job fails a pull request whose commits or description contain one.
