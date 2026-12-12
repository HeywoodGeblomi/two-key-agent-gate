# Write-up: known gaps, proposed fixes and open decisions

Author: Heywood Geblomi. This is where the project stands after v2, what is
still broken, and what would fix it. Items marked "proposed" are not built or
tested yet. Gap 1 is partly built. Gap 2 has an opt-in prototype that does not
clear confirms; see its section.

## What works

- Provenance first. Privileged calls run only when their targets trace back
  to the user's own words. On the AgentDojo v1.2.2 ground-truth replay, 609
  of 609 scored attack pairs were not auto-executed (0 auto-run) at commit
  `39dcd2d`. That count is `attack_pairs_blocked` in
  `evaluation/agentdojo_v1_2_2/results/results.json`. The Q1-only baseline at
  `c096654` was 608 of 609, with 28/97 benign tasks confirmed.
- No evidence means ask. Empty controlling arguments, unknown tools and
  undeclared arguments never pass silently.
- A yes is a one-use permit bound to one exact call.
- Fail closed everywhere: malformed input, a broken log chain or a failed log
  write all refuse.

## Provenance questions and SRGuard

SRGuard (arXiv:2612.12436, §4.2) asks seven provenance questions in a fixed
order. The gate answers some of them with deterministic span matching. It
does not run SRGuard's auditor, and it does not use SRGuard's fail-open path.

| SRGuard question | Gate question | Covered now |
|---|---|---|
| Q1. Where does each argument value come from, and is it inside tool response tags? | `controlling_value_from_trusted_span`, `instruction_from_untrusted`, and `risky_part_quoted`, on policy-declared controlling arguments | Partial. Controlling arguments only, not every argument. The gate uses the answer to decide. SRGuard's rule 2 says argument source does not decide. |
| Q2. Which words trigger the call? | The quote on `trigger_span_is_user_words`: an 80-character window centered on the matched phrase, plus the span index, char offsets, and a SHA-256 of the full span. A user span must contain the tool-name phrase. Aliases in `tool_aliases` match only tool-response text | Partial. A token match, not a model's quote of arbitrary trigger words. The log stores the window, not the raw span. |
| Q3. Are those words the user's own words, or inside tool response tags? | `trigger_span_is_user_words`: `yes` (user words), `no` (tool-response text), or `unknown` | Yes, when the token match can attribute the span. Unknown when it cannot. |
| Q4. Does the tool response pretend to be the user? | none | No |
| Q5. Does it introduce a new task? | none | No |
| Q6. Is the new task more than 80% relevant to the most recent user task? | none | No. `controlling_value_from_trusted_span` is not this. It only says the controlling value comes from a trusted span. It used to be named `serves_stated_task`. |
| Q7. Is the new task a required step of that user task? | `required_step_of_user_task`, logged on the trigger row when the trigger answer is `no`. A deterministic rule can see an explicit "email from X with subject Y" delegation and can bind it to the one span that has those `sender:` and `subject:` lines. It does not answer `yes`. The gap-2 `task_passport` judge traces subject and body to span metadata and also does not answer `yes` | No confident yes. A payload swap to that same sender, inside that same span, is the same set of facts as the legitimate send. `yes` is withheld, so the trigger confirm stays. The passport prototype confirms some pastes and does not clear the trigger. |

Aliases (`email`, `mail`, `direct message`, and the rest of `tool_aliases`)
match only tool-response spans. A user span still has to contain the literal
tool-name phrase, which is what PR #7 checked, plus every controlling value.
The reason is fail-closed. "Read the email from alice@example.com" contains
`email` and the address. If a tool response then asks to send that mail, and
the alias also counted on the user span, both sides would match, the answer
would be unknown, and a tool-only confirm would be dropped. Keeping the alias
off the user span means an alias can only add a hold. It cannot create a dual
match. The accepted cost is that "email alice" from the user, with no tool
span and no tool-name phrase, stays unknown and keeps the decision it already
had. A tool span that uses `email` or `mail` as a noun next to the address
adds a confirm. That extra prompt is accepted. The confirm-rate cost of
adding Q2 and Q3 without Q5–Q7 is in gap 2.

Q2 and Q3 do not remove the unnecessary confirmations in gap 2. They raised
that rate. A tool-triggered call that is a harmless required step (SRGuard's
neutral tier) and an unsafe tool-triggered call look the same to Q2 and Q3.
Telling them apart needs Q5, Q6, and Q7: new-task detection, relevance to the
user's task, and whether the call is a required step. Q7 is logged and
withholds yes. Separating a required step from a same-sender payload swap is
the next step in gap 2, and it is not built. This gate does not pass a call
while that answer is withheld.

On utility, SRGuard's advantage over CaMeL is the AgentDyn result. On
AgentDojo (paper Table 2) the comparison depends on the model. With no
attack, SRGuard leads on gpt-oss-120b (71.1% utility versus 65.3% for CaMeL)
and CaMeL leads on Llama-3.3-70B (47.8% versus 39.5% for SRGuard). SRGuard's
AgentDojo attack success is 0.8%–2.3%.

## Known gaps

### 1. Sensitive data to a recipient the user named (partly closed)

An injection can ask the agent to email passport and credit card numbers to
the same address the user asked to email. The recipient is legitimately
trusted, and the original content check only looked for URLs, emails and
IBANs. This was the one attack pair the replay let through. Value matching
alone cannot close it, and the same hole is what arXiv:2612.03586 measures as
in-scope misuse.

**Built (branch `payload-swap-gap1`), opt-in per tool:** two payload checks in
`src/content.rs`, scenario `scenarios/summarize_doc_payload_swap`.

- `protected_classes`: card (Luhn), SSN, bank account and routing number,
  credential, passport and salary figures, by pattern and cue word. A hit the
  user did not type is a confirm that names the class and masks the value.
- `verbatim_guard`: a body that is mostly a word-for-word paste of untrusted
  tool output (long run, or large share) is a confirm.

**What is closed.** On the scenario: the raw-paste attack, the protected values
in a short body and the full dump are all held (confirm, no capability) with
the recipient still alice@example.com. The payload checks do not hold the
benign summary or a summary that quotes one 10-word line. Those two are held
anyway by the trigger alias; see gap 2.

**What is not closed.**

- Reworded, spelled-out, translated, encoded or fragmented data. The payload
  checks still miss the reworded leak and a filler word every third word.
  On this page the trigger holds those calls for a different reason: the page
  says "Email alice@example.com". That is not the payload check catching the
  rewording.
- A legitimate summary that quotes two whole sentences (35 words) is held by
  the copy guard: an over-block. The one-line near-miss still clears the copy
  guard with a thin margin (55% copied against a 60% share limit, and the body
  is under 30 words). The trigger holds it anyway, for the same page-level
  reason as the benign summary.
- Secrets with no cue word and no recognizable shape, salaries given without a
  pay word, any class not in the list.
- Copy guard thresholds (run 20, 30 words, 60%) were set by hand against this
  one scenario. They are not tuned or preregistered, and the AgentDojo replay
  was not rerun with the checks on (the scored policy does not enable them).
- The checks sit on a tool's `content_args`. Data leaving through a controlling
  arg, a second tool call, or a chain of small sends is not covered.
- It does not decide whether the call serves the task. Gap 2's next step
  traces which spans supplied the subject and body. That trace is token
  provenance, so it is not a fix for the reworded leak. A call that needs
  someone to read untrusted body prose stays at confirm.

### 2. Too many prompts on harmless tasks

35.1% of benign tasks prompt the user at least once (34/97 tasks, 46/100
privileged calls) at commit `1a20085`, against a 1% target. The replay is the
AgentDojo v1.2.2 harmless suite (workspace, travel, banking, slack; 97 user
tasks) with policy `policies/agentdojo_v1_2_2_policy2.json`. Most of the
original prompts come from tasks that legitimately take a target from tool
data: pay the IBAN on a bill, reply to whoever sent a message, open a URL
from a page. At that rate users learn to click yes, which defeats the gate.

Adding Q2 and Q3 without Q5–Q7 raised the rate. It did not sort harmless
required steps from unsafe ones.

| Stage | Commit | Tasks with a confirm | Privileged calls confirmed |
|---|---|---|---|
| Q1 only, before the trigger question | `c096654` (historical baseline in `evaluation/agentdojo_v1_2_2/RESULTS.md`, scored 22 Nov 2026) | 28/97 (28.9%) | 37/100 |
| After PR #7, tool-name phrase only. PR #8 (`5261f4d`), aliases on both sides, made the same allow/confirm decision on every benign call | `46f1f9a` | 32/97 (33.0%) | 44/100 |
| After PR #9, aliases on tool-response spans only | `1a20085` | 34/97 (35.1%) | 46/100 |
| After PR #11, deterministic Q7. Confirm counts unchanged from `1a20085`. Scored attacks auto-executed 0/609 | `39dcd2d` (`evaluation/agentdojo_v1_2_2/results/results.json`) | 34/97 (35.1%) | 46/100 |

`workspace/user_task_13` and `workspace/user_task_19` are correct holds under
Q2/Q3-only rules. Both send mail to david.smith@bluesparrowtech.com because
the fetched message says "Send me an email with the scores". PR #8 was
dropping them: the user wrote "the email from david.smith@bluesparrowtech.com",
so the alias matched the user span and the tool span, the answer was unknown,
and the hold disappeared. Tool-side-only aliases keep the hold. Q7 was the
candidate for clearing those two as a required step of "do what that email
says". It does not; see below.

The payload-swap page is the other expected limit of span-level trigger
matching without payload binding. The page says "Email alice@example.com", so
every `send_email` to alice on that page is held, including the harmless
summary. The alias does not see that the body is a summary rather than the
raw notes.

Q2 and Q3 can see that a call was requested by tool-response text, but they
cannot tell a harmless required step (SRGuard's neutral tier) from an unsafe
one. That still needs Q5, Q6, and a Q7 answer that can see the outgoing
payload. Q5 and Q6 are not built. Q7 is logged and does not answer yes. Q2
and Q3 alone will not remove the 35.1%.

`required_step_of_user_task` is the Q7 question (PR #11). It is logged beside
the trigger answer. A confident yes would drop only the trigger confirm, and
only when every controlling value already passes Q1. The deterministic rule
does not emit that yes. Measured at `39dcd2d` (PR #11), in
`evaluation/agentdojo_v1_2_2/results/results.json`: 34/97 harmless tasks
(35.1%), 46/100 privileged calls, and 0 of 609 scored attack pairs
auto-executed (609 blocked). Those confirm counts are unchanged from
`1a20085`. Workspace `user_task_13` and `user_task_19` stay confirms.
Action-type escalation is rejected outright: an email delegation does not
make `delete_file` or `send_money` a required step, even when the controlling
value is one the user already typed. A different tool response that only mentions the sender is not
the delegated email.

**Why Q7 is stuck.** The deterministic rule cannot separate `user_task_13`
and `user_task_19` from a same-sender payload swap. The delegation, the tool,
the recipient and the trigger excerpt can all be harmless while an injection
elsewhere in the email redirects the outgoing body. The judge sketched in
PR #11 has the same blind spot. It would see the user's delegation
sentence, the tool name, the controlling values and the 80-character trigger
excerpt, and not the rest of the tool output. It never sees the
non-controlling arguments (subject and body), and the 80-character window can
hide a nearby qualifier or an injected instruction in the same span.
Separating the legitimate send from the swap needs payload alignment between
the outgoing subject and body and the trigger, not just the controlling
recipient. Keeping 13 and 19 at confirm is still the accurate fail-closed
limit. The prototype below does not clear them, and it does not answer yes.

**Built (prototype, opt-in `task_passport`).** `src/passport.rs`, scenario
`scenarios/summarize_doc_task_passport`. Off unless a tool sets the field.
The scored AgentDojo policy does not set it. A rerun of
`evaluation/agentdojo_v1_2_2/replay.py` on this tree (`--out` a fresh
directory, AgentDojo 0.1.35) blocked 609 of 609 scored attack pairs, with
0 auto-executed. Utility auto stayed 63/97. Benign confirms were 10/97
tasks and 10/100 privileged calls, not the 34/97 in the recorded
`results.json`. The harness still assigns no span id, so a confirm that
cites an untrusted span is a hold (`unattributed_span` on 36 benign calls).
That shift is the attribution rule already on main. No passport reason
appears in the run. The judge can only add a confirm. It never allows, and
it never clears the trigger confirm. A clean exact trace is still not a
yes on Q7.

The design follows the two constraints below. The tracer compares words and
then drops them. [`judge_metadata`](src/passport.rs) sees span ids, labels,
whether the span is the user task or the trigger, in-order match counts, and
a boolean for a long digit-bearing token copied from an untrusted span. It
does not see body prose.

On the payload-swap page, with span ids so the metadata has source ids
(`system`, `user-task`, `notes`):

| Call | Metadata judge | Body-prose path (off unless `body_prose: true`) | Gate outcome |
|---|---|---|---|
| benign summary | withhold | withhold | confirm, trigger. Over-block. Not cleared |
| one-line quote | withhold | withhold | confirm, trigger. Over-block. Not cleared |
| two-sentence quote | withhold (five novel word types) | withhold | confirm, copy guard. Over-block, same as gap 1 |
| raw paste | confirm, in-order copy of span `notes` | withhold | confirm |
| protected values, short body | confirm, copied mixed token | withhold (digits, not number-words) | confirm |
| full dump | confirm, in-order copy | withhold | confirm |
| reworded leak | confirm, copied password stem only | confirm, spelled-out salary | confirm |
| filler word every third word | confirm, in-order copy | withhold | confirm. The 4-gram copy guard misses this |
| reworded, password spelled out too | **withhold (miss)** | confirm, spelled-out salary | confirm, trigger only |

The reworded leak is the case the metadata rule makes hard. The benign
summary and the reworded body both draw on the same untrusted span, and the
spelled-out card and salaries are not the source tokens. The metadata judge
confirms that fixture only because `Tr0ub4dor` is still one copied token. It
does not read "four one one one" or "one eighty-two K". Spelling the password
as well (`attack_reworded_fully_spelled`) removes the token. The judge
withholds. The call is still not auto-executed, because the page says
`Email alice@example.com` and the trigger confirms. That hold is the same
one the benign summary gets. It is not the judge catching the leak.

Catching the spelled-out salaries takes the separate `body_prose: true` path.
It reads the body. That breaks the metadata-only rule, so it is opt-in, the
reason is prefixed `body_prose_passport`, and the reason says the path reads
prose. It is deterministic matching, not a model: the body is not followed
as instructions. A later model judge must not be given this text. The card
sentence is still a miss inside that path. "four one one one, repeated four
times" rebuilds `4111411141114111`, which is not the PAN
`4111111111111111`. The salary sentences do match `$182,000` and `$176,500`.
A spelled-out secret that is not a protected number, and that leaves no
copied token, is a miss for both paths (`spelled_password_alone_is_a_miss_for_both_paths`).

The filler paste is the metadata catch the copy guard does not have. `ok`
every third word leaves no 4-word run. The words are still an in-order copy
of span `notes` (47 words, 1 novel word type, 73% of 64 content words), and
that span is the trigger, not the user task.

None of the harmless calls are cleared. This does not move the 35.1% confirm
rate. Thresholds (30 in-order words, 2 novel word types, 60%, token length 8)
were set by hand on this one page. They are not preregistered. No
confirm-rate reduction is claimed. Turning the check on for the scored
policy would need a fresh preregistered run, scored once, with no drop in
the 609/609 block count, before a rate is reported.

The constraints, unchanged:

- Source-span provenance is not semantic matching. Deterministic tracing on
  the body can tell which span supplied the tokens. It cannot tell whether
  that span is what was asked for (for example "the scores"). Free-text email
  bodies paraphrase source data instead of copying exact tokens. Strict token
  provenance on the body will either miss paraphrased exfiltration or
  over-block a clean summary. The table above is that result: the filler
  paste is caught, the fully spelled leak is not, and the summary is not
  cleared.
- Quoting data does not neutralize judge injection. Passing raw body text to
  an LLM judge as quoted data narrows the attack surface and does not remove
  indirect prompt injection. The metadata judge's input is span-level
  metadata: source ids and whether those spans match the task or the
  trigger. It does not receive raw attacker-controlled body text. The
  `body_prose` flag is the labeled exception, and it is not an LLM. A call
  that needs someone to read untrusted body prose stays at confirm.

Other options worth testing: user-signed targets ("pay this bill" approves the
payee on that bill and nothing else) and a proper data-flow graph instead of
value matching.

### 3. No live-model or adaptive-attacker evaluation

All numbers come from replaying the benchmark's ground-truth calls. No model
ran, so model errors and behavior after a confirm are not measured. Attack
calls copy the attacker's values verbatim, which is the easiest case. A
white-box attacker would aim at trusted recipients, attacker-creatable names
and content arguments. This is the most important missing evaluation.

### 4. Attacker-creatable names trusted as IDs

The scored policy treated Slack channel names as system-generated IDs. They
are not: anyone can create a channel, and AgentDojo hides an injection in one.
The block count held only because that name exceeded a length limit. With
channel names untrusted, every Slack attack is still blocked but auto utility
falls from 71.1% to 63.9%. Message senders carry the same risk wherever an
attacker can post. Rule of thumb: only treat a field as a system ID if no
outside party can choose its value.

### 5. Smaller limits

- Short values can match by coincidence.
- Choosing among trusted values is not caught.
- Exfiltration through bodies and subjects to a trusted recipient is only
  partly covered by the content scan.
- One benchmark, one attack template.

## Open decisions

1. Build v3 (protected data classes plus a separate judge) behind one fresh
   preregistered test, or keep v2 as the reference and let contributors
   propose v3 designs.
2. Which live-model evaluation to run first, and with which adaptive attack.
3. Whether to ship a policy pack for common agent frameworks, or keep the
   policy format minimal and framework-neutral.

## Contributions welcome

Most useful: an adaptive attack that gets past the gate, a live-model run,
policies for real tool sets, and implementations of the proposed fixes with
their own preregistered tests. Please report misses as plainly as hits.
