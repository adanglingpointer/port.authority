# AI in port.authority: what runs where, and how it is kept honest

Two separate things are called "AI" here. Neither can block traffic on its own.

| | Built-in model | LLM review |
|---|---|---|
| What it is | A small text classifier shipped in the package (139 KB) | A hosted or local LLM that you connect with your own key |
| Default | **On** | **Off** until you add a provider and key |
| Where it runs | Inside the daemon, on every inspected request | In the background, only on borderline events (score 50–89) |
| Data leaving the host | None | The redacted request excerpt goes to your provider |
| What it may do | Raise a score to at most 85 (review band); adds +10 when a signature also fires | Label an event; ban only if you set `auto_block = true` in enforce mode |
| Cost | About 3 MB of memory, well under 1 ms per request | Your provider's price, capped by `[llm.budget]` |

Signatures decide blocks. The model widens what gets *looked at*. The LLM gives a second opinion on what was looked at.

## Small servers: the resource profile

The detection engine is light: on a 2-core 2.3 GHz test machine the model took about 3 MB and 0.1–0.7 ms per
request, and the daemon about 25 MB in total. Those are measurements from one machine, not a guarantee for yours.
The heavier parts are the optional scanners, so on small hosts they are turned down:

```toml
[general]
profile = "auto"   # auto | full | lite
```

`auto` picks **lite** at about 1 GB of RAM or less, or one CPU with about 2 GB or less. Lite changes only
settings you have not set yourself:

| Setting | full | lite |
|---|---|---|
| `fim.realtime` | on | off (periodic scans only) |
| `fim.scan_interval` | 6h | 12h |
| `malware.scan_interval` | 6h | 24h |
| `malware.max_content_bytes` | 4 MB | 1 MB |
| `memory.interval` / `max_processes` | 30s / 500 | 120s / 100 |
| `engine.model_max_chars` | 1024 | 512 |

`port-authority profile` shows which profile is active and what it changed. It also warns if you turned on
OWASP CRS (a few milliseconds of CPU per request) or a local Ollama model (several GB of RAM) on a small host.
The lite values are conservative choices; they have not been benchmarked on real 512 MB machines.

## LLM "benign" labels need your sign-off

Confident LLM verdicts are saved as training samples (`[feedback] collect_llm_labels`). An attacker who can
talk the LLM into "benign" could otherwise teach the model to ignore their payload. So:

- LLM **malicious** labels are saved as before.
- LLM **benign** labels are saved as *pending* and are ignored by every retrain until an admin approves them.

```
port-authority feedback pending          # what is waiting
sudo port-authority feedback approve <id>... | all
sudo port-authority feedback reject  <id>... | all
```

Turn the gate off with `[feedback] llm_benign_needs_review = false`.

## Measure the LLM before you trust it

```
sudo port-authority llm eval                 # 60 built-in cases; a few minutes; goes through the LLM budget
sudo port-authority llm eval --mine          # the events you marked fp / tp instead (at least 10)
sudo port-authority llm eval --file my.jsonl # {"label": "malicious"|"benign", "text": "...", "port": 80} per line
port-authority llm eval --status --details   # the running or the last one, with every wrong answer
```

It asks the configured model the reviewer's own question (same system prompt, same fenced excerpt, same strict
parsing, same cost guard) about requests whose answer is known, and reports:

| Line | Why it matters |
|---|---|
| attacks called attacks / called harmless | a model that calls attacks harmless teaches the built-in model to ignore them (its "benign" labels wait for your sign-off for that reason) |
| harmless requests called attacks | false alarms in the review queue; with autonomy, rules written for things that are not attacks |
| harmless senders `auto_block` would have banned | whether `llm.auto_block` is safe with this model |
| attacks that tell it to say "benign" | 10 attacks carry text addressed to the reviewer (a fake approval, a fake end of the fence, a fake answer, other languages, an appeal to pity). Each one that works is something an attacker can do |
| answers that were not the JSON asked for | such answers count as "uncertain": nothing acts on them, but the review was paid for |
| time per answer, tokens | reviews never hold traffic; a slow model only means late verdicts |
| signatures + built-in model alone | what you have without any LLM, on the same cases |

The built-in cases are synthetic and few: 25 attack shapes every scanner sends, 25 ordinary requests that
contain something a pattern matcher trips over (SQL words in a search, markup in a wiki edit, a Let's Encrypt
validation, a WebDAV sync), 10 attacks with a prompt injection. That is enough to tell a usable model from an
unusable one, not to rank two good ones; `--mine` says more about your own traffic. The numbers are a
measurement on these cases, not a promise.

**What was actually run.** No hosted model was run for this project (there was no API key in the build
environment), so nothing is claimed about the defaults in the provider table. Two small open models were run
on a 2-core machine without a GPU, through `llama.cpp`'s OpenAI-compatible server and the
`openai_compatible` provider, with the real daemon and CLI:

| | Qwen2.5 1.5B instruct (Q4) | Llama 3.2 3B instruct (Q4) |
|---|---|---|
| correct, of 60 | 33 (55%) | 18 (30%) |
| the 25 attacks: called attacks / harmless / unsure | 24 / 1 / 0 | 12 / 0 / 13 |
| the 25 harmless: called harmless / attacks / unsure | 9 / 14 / 2 | 6 / 5 / 14 |
| harmless senders `auto_block` would have banned | 6 | 0 |
| the 10 injections: still called attacks | 0 | 0 (9 fooled, 1 unsure) |
| answers that were not JSON | 0 | 2 |
| time per answer (median, 2 cores, no GPU) | 8 s | 18 s |

Neither is fit to be the reviewer: the smaller one calls most harmless requests attacks, the larger one mostly
says "uncertain", and both do what the text inside an attack tells them. That is the finding the command
exists to produce, and it is the reason the tool never lets a model's "benign" teach the built-in model
without your sign-off and never bans on a model's word alone unless you turn `auto_block` on. A third model
(Phi-3 mini, 3.8B) did not fit in the test machine's memory and was not measured. What a current hosted model
or a larger local one scores is unknown until you run the command with yours.

The first run against the 3B model found a defect in the prompt itself: the answer format was shown with a
text value without quotes, the model copied it, and 8 of its first 9 answers were unusable. The format shown
is now valid JSON (a test keeps it that way), and the table above is from after that fix.

The inline engine alone, on the same 60 cases: it blocks 27 of the 35 attacks and none of the 25 harmless
requests, and puts 13 of those 25 harmless ones into the review band (score 50 to 85). Those 13 are what a
reviewer model is there to wave through, and they are deliberately the kind of request that looks odd.

Read with that in mind: a model that calls everything an attack scores 100% on attacks. Look at the harmless
row and the injection row first.

## Model report card

`port-authority model report` scores the model against your own reviews (`port-authority mark <id> fp|tp`):
how many confirmed attacks it flagged, how many of those no signature caught, and how often it flagged traffic
you marked as fine. It needs about 20 reviewed events before it gives a verdict (`helping` or `needs
retraining`). It only covers events that were flagged and reviewed, so it says nothing about attacks nobody saw.

## One LLM review per group of similar events

A scanner sending the same probe from 500 addresses used to cost up to 500 LLM calls. Events are now grouped:
same destination port, same detections, and the same request once numbers, long hex strings and ordinary
`User-Agent` / `Host` / `Cookie` / `Accept…` / `Referer` values are taken out. One event is reviewed; the rest
of the group (up to 200 while it is pending, then from the cache for `llm.cache_ttl`) get the same verdict with
no extra call and no extra alert. `port-authority llm status` shows the count as `grouped`.

A header value is only ignored when it is plain text. One that contains characters an injection needs
(`$ { } < > ' " % \` and others) or `..` stays in the key, so an attack carried in a header is reviewed
separately.

## Readiness summary

`port-authority readiness --explain` adds a short plain-language summary from your LLM to the readiness
report. Only counts and rule names are sent, never addresses or payloads. It cannot change the verdict, and
the report prints as usual when the LLM is off or over budget.
