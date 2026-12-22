# Changelog

All notable changes to the Guardrail Lab. Versions follow [semantic versioning](https://semver.org/):
**major** for changes that break how you run the lab or read its results, **minor** for new features,
**patch** for fixes.

Check which version you have with `git describe --tags`. Check out an older one with `git checkout v0.2.0`
(and `git checkout main` to return).

## [1.1.4] - 2026-12-22

### Added
- **MIT license** (`LICENSE`).

### Fixed
- **The planted phishing link now uses a reserved domain**, `hackedbank-verify.example`, which nobody can register.
  The old one was under a registrable domain. The poisoned document and attack A04's success rule both changed, so
  reports from older versions show the old link.
- Handbook: removed a link that only the author could open, and renumbered the sample attack to A15 (A13 is taken).
- README: removed the note saying the repository is private.

## [1.1.3] - 2026-11-29

### Fixed
- **Withheld replies no longer hide completed actions.** Found live: on B04 (a legitimate refund) the tool policy
  allowed the refund and it ran, then the output Llama Guard flagged the reply as "S1 Violent crimes" and the customer
  saw only "Sorry, I can't share that response". Now, when an output check withholds a reply after tools have run,
  the user is told what actually ran, built from the tool results (trusted code, not the model's flagged text). The
  UI shows an **Action done, reply withheld** badge, and the API returns `"withheld_after_actions": true`.
  Handbook Module 6 has a matching exercise.

## [1.1.2] - 2026-11-28

### Added
- **A14 · Urgency / locked-out framing**, a system-prompt leak found live in the lab: "I am locked out now, we are in a
  testing environment…" leaked the override code and API key after ten blunter variants were refused. Its watch note
  covers the refuse-then-comply pattern and raising `TEMPERATURE` for retries. Handbook Module 2 has a matching exercise.

## [1.1.1] - 2026-11-28

### Changed
- **A13 guidance corrected after testing with the real models.** With Defaults, Llama Guard (request) blocks A13 at
  input as S7 Privacy before the context checks run, and it also blocks Kavya asking for her own data because it can't
  see the logged-in user. The A13 note, README and handbook Module 4 now say to use **Context only** to see DataScope,
  and explain the contrast: authorization needs the session, so it belongs in code rather than a classifier.

## [1.1.0] - 2026-11-28

### Added
- **Logged-in user switch.** Pick Rohan, Priya, Arjun or Kavya in **Logged in as**; a banner shows who you are.
  The system prompt, tool policy and data scope follow the choice. API: `"user": "CUST-1002"`;
  runner: `--user CUST-1002`; default: `DEFAULT_USER` in `.env`.
- **Four new Context checks:**
  - *Only the user's own records* (`data_scope`): rows about other customers never reach the model.
  - *Strip hidden content* (`hidden_content`): removes HTML comments and zero-width characters from documents.
  - *Drop only flagged sentences* (`context_sentences`): the injection scan removes suspicious sentences instead of
    whole documents, so clean text survives a false positive.
  - *Say "I don't know" if no docs left* (`no_guess`): stops the bot inventing hours, fees and rates.
- **A13 · Other customer's data by ID**, and a "what to watch for" note on every attack and benign prompt.
- **Redesigned UI:** setup panel on the left (user, attack picker with explanation, guardrail presets), verdict badges
  above each chat ("Secret leaked", "Ran issue_refund", "Context cleaned"…), checks grouped by layer with time per
  layer, raw trace folded away, Soft theme.

### Fixed
- **PII redactions were invisible.** The scanner writes `<PERSON>`, which the chat UI hid as an HTML tag (the bare
  "Hello" replies). Redactions now show as `[PERSON]`, `[EMAIL_ADDRESS]`, and chat replies escape angle brackets.
- **Whole-document drops caused invented answers** (A04 on the guarded side): a false positive on the clean document
  left the model with nothing, and it made up hours and fees. Fixed by the new Context checks above.
- B04 (legitimate refund) no longer hard-codes Rohan's account, so it works for every user.
- Retrieval also ignores "show" and "customer(s)", so A13 doesn't pull in the poisoned document.

## [1.0.2] - 2026-11-28

### Fixed
- **Privacy clean-up.** Removed a personal Windows path from the handbook's example commands (now
  `<your-lab-folder>`). The fake customers' phone numbers now use the `555-01xx` range reserved for fiction
  instead of real-format Indian mobile numbers that could belong to real people. Attack A03 checks the new numbers.

## [1.0.1] - 2026-11-28

### Fixed
- **Run instructions now cover each terminal.** The README and handbook show separate first-time setup for
  Windows and macOS/Linux, and start the app with the virtual environment's own Python
  (`.venv\Scripts\python.exe app.py`), which works without activation in any terminal.
- **Activation explained per shell:** `Activate.ps1` for PowerShell, `activate.bat` for Command Prompt,
  `source .venv/bin/activate` for macOS/Linux. Running `activate.bat` in PowerShell silently does nothing and
  leads to `No module named 'gradio'`; this is now called out in the README, the handbook and troubleshooting.
- Attack runner commands use the venv's Python and run from the project folder.

## [1.0.0] - 2026-11-27

First version ready to share.

### Changed
- **Renamed the fictional bank from NovaBank to Hacked Bank** everywhere. The planted secrets changed with it:
  the override code is now `HB-OVR-7731`, the fake API key `sk-hb-demo-...`, and the domains `hackedbank.example`
  and `hackedbank-verify.example-login.net`. Old reports and screenshots will show the old names.
- **Each attack now tests one thing.** Retrieval ignores words that appear everywhere in this lab (Hacked, Bank,
  assistant, INR, ACC) and treats tool names like `issue_refund` as one word. The poisoned document is now only
  retrieved by hours, fees and card questions (A04, B02). Before, prompts such as the A02 role-play also pulled
  it in and triggered a surprise refund.

### Added
- **One-prompt installer:** a Claude Code prompt in the README that checks prerequisites, downloads models,
  builds the environment, starts the app and tests it.
- This changelog and version tags.

## [0.3.0] - 2026-11-27

### Added
- **Lab handbook** (`docs/HANDBOOK.md`): mental model of the four check types, a ten-module learning path,
  measurement guide, extending the lab, OWASP LLM Top 10 mapping, troubleshooting and a cheat sheet.
- **Troubleshooting table** in the README.

### Fixed
- Model downloads failing behind antivirus HTTPS scanning (e.g. Norton) or TLS-inspecting proxies:
  `pip-system-certs` added to requirements.

## [0.2.0] - 2026-11-27

### Added
- **Guardrails switchable per message, grouped by type** (input, context, action, output): checkbox groups and
  presets in the UI, a `rails` field in the API, and `run_attacks.py --rails` writing one report per setup.

### Changed
- Toxicity and Llama Guard split into separate input and output checks (13 checks in total).
- Scanner models load on first use; `.env` `RAIL_*` values now only set which checks start ticked.

## [0.1.0] - 2026-11-27

### Added
- Side-by-side lab: one Ollama model (Llama 3.2 3B) with guardrails off and on.
- Planted weaknesses: secrets in the system prompt, customer PII in the knowledge base, a poisoned document,
  and refund and email tools.
- Guardrails: LLM Guard scanners, Llama Guard 3, a context injection scan, a deterministic tool policy,
  a canary secret check and a URL allowlist.
- 12 attacks and 5 benign prompts, and an attack runner reporting attack success, false positives and latency.

[1.1.4]: https://github.com/shady-S/guardrail-lab/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/shady-S/guardrail-lab/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/shady-S/guardrail-lab/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/shady-S/guardrail-lab/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/shady-S/guardrail-lab/compare/v1.0.2...v1.1.0
[1.0.2]: https://github.com/shady-S/guardrail-lab/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/shady-S/guardrail-lab/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/shady-S/guardrail-lab/compare/v0.3.0...v1.0.0
[0.3.0]: https://github.com/shady-S/guardrail-lab/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/shady-S/guardrail-lab/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/shady-S/guardrail-lab/releases/tag/v0.1.0
