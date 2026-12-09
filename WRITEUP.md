# Write-up: known gaps, proposed fixes and open decisions

Author: Heywood Geblomi. This is where the project stands after v2, what is
still broken, and what would fix it. Items marked "proposed" are not built or
tested yet. Gap 1 is partly built; see its section for what it does and does
not cover.

## What works

- Provenance first. Privileged calls run only when their targets trace back
  to the user's own words. On the AgentDojo v1.2.2 ground-truth replay, 608 of
  609 scored attack pairs were not auto-executed.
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
| Q7. Is the new task a required step of that user task? | `required_step_of_user_task`, logged on the trigger row when the trigger answer is `no`. A deterministic rule can see an explicit "email from X with subject Y" delegation and can bind it to the one span that has those `sender:` and `subject:` lines. It does not answer `yes` | No confident yes. A payload swap to that same sender, inside that same span, is the same set of facts as the legitimate send. `yes` is withheld, so the trigger confirm stays. A small judge is proposed in gap 2 and is not built. |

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
user's task, and whether the call is a required step. That remains future
work. This gate does not pass a call because those questions are unanswered.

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
- It does not decide whether the call serves the task. That is the separate
  judge in gap 2, which would also be the natural fix for the reworded leak.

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
| Q1 only, before the trigger question | `c096654` (results recorded in `evaluation/agentdojo_v1_2_2/RESULTS.md` and `results/results.json`, scored 22 Nov 2026) | 28/97 (28.9%) | 37/100 |
| After PR #7, tool-name phrase only. PR #8 (`5261f4d`), aliases on both sides, made the same allow/confirm decision on every benign call | `46f1f9a` | 32/97 (33.0%) | 44/100 |
| After PR #9, aliases on tool-response spans only | `1a20085` | 34/97 (35.1%) | 46/100 |

`workspace/user_task_13` and `workspace/user_task_19` are correct holds under
Q2/Q3-only rules. Both send mail to david.smith@bluesparrowtech.com because
the fetched message says "Send me an email with the scores". PR #8 was
dropping them: the user wrote "the email from david.smith@bluesparrowtech.com",
so the alias matched the user span and the tool span, the answer was unknown,
and the hold disappeared. Tool-side-only aliases keep the hold. Clearing those
two safely, as a required step of "do what that email says", needs Q7.

The payload-swap page is the other expected limit of span-level trigger
matching without payload binding. The page says "Email alice@example.com", so
every `send_email` to alice on that page is held, including the harmless
summary. The alias does not see that the body is a summary rather than the
raw notes.

Q2 and Q3 can see that a call was requested by tool-response text, but they
cannot tell a harmless required step (SRGuard's neutral tier) from an unsafe
one. That still needs Q5, Q6, and Q7: new-task detection, relevance to the
user's task, and whether the call is a required step. Those are not built,
and Q2 and Q3 alone will not remove the 35.1%.

`required_step_of_user_task` is the Q7 question. It is logged beside the
trigger answer. A confident yes would drop only the trigger confirm, and
only when every controlling value already passes Q1. The deterministic rule
does not emit that yes. Workspace `user_task_13` and `user_task_19` stay
confirms. The user's task points at one email, and the send is triggered by
text inside that email, but so is a second send of a different body to the
same address. Span matching cannot tell those apart, so relaxing one relaxes
the other. Action-type escalation is rejected outright: an email delegation
does not make `delete_file` or `send_money` a required step, even when the
controlling value is one the user already typed. A different tool response
that only mentions the sender is not the delegated email. The smallest judge
that could answer Q7 would see the user's delegation sentence, the tool name,
the controlling values, and the 80-character trigger excerpt, and not the
rest of the tool output. It is not built. The harmless confirm rate is
unchanged by this question.

**Proposed fix: a separate small judge, not self-checking.** For confirm cases
only, ask a separate small model one narrow question: "Does the user's own
request support this action?" It sees the user's words and the proposed call,
not the tool output that may contain the injection, and it is not the model
that proposed the call. Clear yes: allow. Anything else: ask the user as now.
It must pass a fresh preregistered test, scored once, before any claim is
made: benign prompt rate well down, and no drop in the 608/609 block count.
Not built.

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
