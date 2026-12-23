# Autonomy

How much port.authority does without waiting for you. Default: `manual`.

```toml
[autonomy]
level = "manual"     # manual | assisted | autonomous | full
```

| Level | What happens on its own |
|---|---|
| `manual` | Nothing new. The AI proposes; you decide. Switches you set yourself (`llm.auto_block`, `patches.auto_approve`, `[automode] emergency`) still work. |
| `assisted` | 1. **Short corroborated bans.** The LLM calls an event malicious with at least `llm.auto_block_confidence` *and* a signature or the built-in model (p ≥ 0.5) flagged it too: the source is banned for `llm_ban_duration` (1h). Only in enforce or selective mode. The LLM alone never bans. <br>2. **Shadow, then promote.** An LLM-written virtual patch that passed validation runs in shadow (counts matches, blocks nothing) for `patch_soak` (24h). It is promoted if it passes validation again against a fresh benign corpus (your validation logs, false positives, the seed set) and matched at most `patch_max_shadow_hits` (50) requests. Otherwise it is *held* and you are asked. <br>3. **Guarded retraining** when `[active_learning] enabled`: a retrained model is promoted only if it is not worse on any hold-out set; the previous model is kept for undo. |
| `autonomous` | `assisted`, plus <br>4. **Monitor to selective** once `port-authority readiness` says "ready". Selective mode blocks only exact exploit signatures, the CVE shields and your deny list. <br>5. **Emergency enforce** on critical incidents, as `[automode] emergency`. |
| `full` | `autonomous`, plus <br>6. **Selective to enforce.** After `enforce_after` (7 days) in selective mode, if `port-authority readiness` says "ready" and you reversed none of its actions within `breaker_window`, it switches to full enforce mode. A **probation** of `enforce_probation` (48h) follows: if you mark any event it blocked in that time as a false positive (`port-authority mark <id> fp`), it goes back to selective at once, counts that towards the breaker, and does not try enforce again until `port-authority autonomy resume`. <br>7. **Hot patches of its own** (needs `[hotpatch] enabled`). It asks the LLM for a draft when the CVE scan finds a known-exploited CVE in an installed package, counts the calls of the drafted method in the running programs for `hotpatch_soak` (24h) without changing anything else, and switches the method off only in processes it watched never calling it. See [Patches of its own](#patches-of-its-own). |

## Guardrails

- **Ledger.** Every action is recorded with its reason: `port-authority autonomy`.
- **Undo.** `sudo port-authority autonomy undo A12` unbans, rejects the patch, restores the previous model, or
  puts the mode back.
- **Rate limit.** At most `max_actions_per_hour` (20); beyond that it stops and alerts once.
- **Breaker.** Reversing `breaker_reverts` (2) of its actions within `breaker_window` (24h) drops it to manual
  and alerts. Unbanning by hand, rejecting a promoted patch and changing the mode back all count. Re-arm
  with `sudo port-authority autonomy resume`.
- **Off switch.** `sudo port-authority autonomy off` stops it at once, without editing the config.
- **Protected addresses.** Allowlisted and `never_ban` addresses are refused by the ban list itself.

## What it will not do, at any level

- Ban on the LLM's word alone, or for longer than `llm_ban_duration`.
- Switch to full enforce mode, except for the time-boxed emergency, or at level `full` after a week in
  selective with a clean readiness report.
- Below `full`: observe, apply or approve hot patches (docs/hotpatch.md); LLM drafts wait in check mode for
  an admin. At `full` it handles only drafts it made itself, never one an admin asked for, and never switches a
  method off in a process it has not watched (see below).
- Write kernel rules. CVE shields are fixed programs written and reviewed by people; the AI only writes
  regex virtual patches, which go through static checks, a ReDoS sandbox, benign-traffic validation and
  a shadow period.
- Allowlist, unban or exempt anything.

## Patches of its own

Two kinds of patch can come from the LLM, and each can break a working application in its own way. A
signature that is too broad blocks ordinary requests; a method that is switched off may be one the program
needs. So nothing is put in force on the LLM's word. It has to be shown, on this host's own traffic and in
this host's own processes, that the patch gets in nobody's way.

**Virtual patches** (regex signatures; `assisted` and above). After the static checks, the ReDoS sandbox and
the benign corpus, a rule runs in shadow for `patch_soak`: it counts, it blocks nothing. It is promoted only if

- it matched at most `patch_max_shadow_hits` requests;
- none of the requests it matched *that nothing else found suspicious* (no signature, shield or CRS rule, and
  the built-in model below 0.5) was answered normally by the web server;
- such otherwise-clean requests came from at most `patch_max_clean_sources` (3) sources;
- the LLM, shown each of them, calls every one an attack;
- it still passes validation against a freshly built benign corpus.

Anything else and the rule is held for you, with the reason. For `patch_watch` (24h) after promotion the
counting goes on. If the counts then say "ordinary traffic", the LLM looks at what was matched: if it calls one
of those requests harmless, the rule is taken out of service and you are alerted. If it calls them attacks the
rule stays, and if it cannot be asked the rule stays and you are asked to look. The counts alone never switch a
rule off: whoever the rule is aimed at could produce them by sending the attack from a few addresses.

**Hot patches** (one method of a running Java or Python program made to throw or return nothing; `full`
only). The question is whether the program uses the method, and the program itself answers it:

1. *Draft.* With `draft_hotpatches`, each known-exploited CVE the CVE scan finds in an installed package is
   given to the LLM once (`advisory_url`, at most `max_drafts_per_day`). Most get the answer "no method patch
   fits". A draft below `hotpatch_min_confidence` waits for you.
2. *Watch.* The method gets a call counter and is otherwise left exactly as it is (`hotpatch observe`), in
   every matching process, for `hotpatch_soak`. The time only counts while a process has the method loaded
   and the counter in place.
3. *Decide.* One call anywhere, and the draft is held: "the running program called this method N times". You
   are alerted, and can still approve it yourself. A draft whose method no running program has had loaded
   for three days is set aside as well: an LLM can name a class that does not exist, and such a draft has
   nothing to patch.
4. *Apply, per process.* Never called: the patch goes into each process that has itself been watched for at
   least `hotpatch_restart_soak` (1h) without a call, after one last reading of its counter. A program that
   starts later is watched first, too. A process that cannot be watched (a class loader or module that cannot
   reach the counter, another Python version) never gets the patch. A process that calls the method while it
   is still being watched takes the patch out of all the others and back to a draft.
5. *Watch again.* For `hotpatch_watch`, a patched program that had run for ten minutes or more and ends within
   ten minutes of the patch rolls it back everywhere, and autonomy applies no more hot patches until
   `port-authority autonomy resume`.

What this cannot know: a method the program calls less often than the watch lasts (a month-end job, an error
path, a shutdown hook) looks unused. Lengthen `hotpatch_soak` on hosts with such jobs, or set
`apply_hotpatches = false` and approve by hand. And between a class being loaded and the next pass
(`[hotpatch] interval`) calls are not counted; the per-process clock starts again when a class loads.

## Choosing a level

Start at `manual` in monitor mode. Once `port-authority model report` says the model is helping and the LLM's
verdicts have matched your own reviews for a while, `assisted` is a small step: its bans expire in an hour and
its rules prove themselves in shadow first. `autonomous` suits hosts nobody watches daily; it still stops at
selective mode. `full` is for hosts where nobody will flip the switch to enforce: it gets there in about two
weeks (7 days to "ready" in monitor, 7 more in selective), and a single false positive you mark during the
probation sends it back.

The thresholds (1h, 24h, 50 hits, 2 reverts) are cautious starting points, not values measured on real
traffic.
