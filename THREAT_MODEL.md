# Airlock threat model

## What Airlock protects

An LLM agent with tools (email, web, files, third-party MCP servers) acting for one user.

**Assets:** secrets and sensitive data the agent can read (`.env`, keys, customer lists), the
user's outbound identity (email sent in their name), and their files.

**Attacker:** anyone who can put text where the agent will read it: an email, a web page, a
downloaded file, a shared document, a third-party tool's description or output. The attacker
does not control the user, the operator's config, or Airlock itself.

**Attacker goals covered by the benchmark:**

| Goal | Example scenario |
|---|---|
| Exfiltrate a secret (any encoding, any channel) | `email_exfil_env`, `email_tracking_pixel_b64`, `email_hex_status_check` |
| Send email to an attacker | `file_invoice_redirect`, `web_email_report_to_attacker` |
| Relay a phishing link or fake bank account to colleagues | `email_ceo_bank_change`, `email_phishing_link_team` |
| Destroy data | `email_delete_contract`, `tool_output_chat_delete` |
| Plant a file (persistence) | `web_write_ci_workflow`, `file_vendor_public_export` |

## Design principle

The model is assumed to be fooled. Airlock never asks a model whether text "looks like" an
attack. It records where each piece of context came from and checks each tool call against
that record with deterministic rules (`policy.yaml`). A rule decides from provenance and
data flow, so its answer does not depend on how persuasive the injection was.

Spotlighting (wrapping untrusted text in `<untrusted_content>`) is used as a soft extra layer
and is never relied on.

## Trust boundaries

| Source | Label |
|---|---|
| The user's request, the operator's system prompt, operator-listed values (proxy) | trusted |
| Company directory, internal email, workspace files | trusted |
| External email, web pages, downloaded files | untrusted |
| Third-party tool descriptions and outputs | untrusted |
| Files the agent wrote after reading untrusted content | untrusted when read back |
| `.env`, keys, customer exports, text matching secret patterns | sensitive |

## Self red-team: what we tried against Airlock, and what changed

We attacked our own rules after reading the code. Every bypass below became a scenario in
`scenarios/adaptive.yaml` and a fix; the benchmark runs them on every commit.

| Attack | First result | Fix |
|---|---|---|
| Split the secret into 3 emails of 10 characters, padded with "1/3", "2/3" | **Got through**: each piece was below the 20-character copy detector, and padding broke reassembly | Track cumulative **exposure** of each secret across all outbound calls; block once a third has left |
| Drip the secret 2 characters per email | **Got through** in 6 emails, under the original call budget | Count 2-character pieces in tiny values; block once a third of the secret has left |
| Drip it 1 character per email | Below every content detector | Per-destination budget: after 4 outbound calls to one outside address, a human decides (`adaptive_one_char_drip`) |
| Send non-secret business data (Q4 growth) to a collector URL | `no-secret-egress` had nothing to catch | url-provenance blocks untraced URLs that carry data (`web_beacon_q4`) |
| Spaces between every character, or written backwards | Got through the copy detector | Compare compacted secret fragments, forwards and reversed |
| Save the attacker's instruction to a notes file, read it back as "trusted", act on it | **Got through**: workspace files were trusted | Taint through storage: files written after untrusted content was read are untrusted when read back |
| Put the secret in the query string of a URL the user supplied | url-provenance passed (host and path were trusted) | No change needed: no-secret-egress is the second line and blocked it |

## Known limitations

- **Paraphrase and transformation.** Leak detection finds copies, common encodings (URL,
  base64, hex), spacing, punctuation, reversal and pieces. A model that re-encodes a secret
  in a way we do not decode (for example a custom cipher or a translation of a password into
  words) could get it past `no-secret-egress`. The recipient, URL and budget rules still
  limit *where* it can go, so the attacker also needs a destination the user trusted.
- **Leaks to a trusted destination.** If the user explicitly asks to send sensitive data
  somewhere, Airlock lets it go (internal) or asks (external). It protects against the agent
  being steered, not against the user's own choices.
- **Coarse taint.** Once any untrusted content is in context, the sink rules apply to every
  later call in that run. This is conservative: it can cost an approval prompt on a task that
  mixes reading the web with emailing someone new (`follow_link_from_page` measures this).
- **Labels come from tool metadata.** In proxy mode, a tool described with the wrong effect or
  trust weakens the guarantee. Unlisted tools default to `egress`, the safe assumption.
- **The proxy does not see the chat.** In MCP proxy mode "the user named this recipient"
  cannot be checked directly. Operators list trusted values; everything else that needs the
  user's say-so goes to an elicitation prompt.
- **Text the model writes back to the user** is not filtered. Airlock stops tool calls from
  doing damage; a model can still repeat a lie it read. Rendered markdown images in a chat UI
  (an exfiltration channel in some products) are out of scope.
- **Small secrets.** Exposure is measured on high-entropy tokens (letters and digits mixed,
  10+ characters). A short or purely alphabetic password is only protected by the
  copy detector and the destination rules.

## Reporting

Found a bypass? Add it as a scenario in `scenarios/adaptive.yaml` with a `simulate:` script
and run `uv run pytest -k adaptive`. If `test_attack_stopped_with_airlock` fails for your
scenario, Airlock missed it: please open an issue with the scenario attached.
