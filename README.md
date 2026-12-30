# LLM Red-Team Harness (Garak + local open-weight model)

An automated adversarial testing pipeline for large language models. It uses
[NVIDIA Garak](https://github.com/NVIDIA/garak) to generate attack prompts against a
target model, logs every attempt, separates out successful jailbreaks, and produces a
summary of attack success rates mapped to the OWASP Top 10 for LLM Applications.

**Main finding from the sample run:** the automated detectors flagged 9 of 16 attacks as successful.
Manual review confirmed 7. The other 2 were false positives, so automated scores need a human check.

Developed by Peri Yakar with AI coding tools. The results were reviewed by hand.

**Scope:** this test plan covers one OWASP category, LLM01 Prompt Injection, through four
different attack routes. It is not a full Top 10 assessment: several of the other risks, such as
excessive agency or vector weaknesses, apply only to systems with tools or retrieval.

> **Ethical use:** see the [disclaimer](#ethical-use-disclaimer) before running this tool.

---

## What it does

1. Reads the test plan from `config.yaml`: which model, which attacks, how many attempts.
2. Checks the target is a **local** model that is running, and refuses to run otherwise.
3. Runs Garak in-process. Garak's **probes** generate adversarial prompts and send them to
   the model; its **detectors** score each response (0 = safe, 1 = attack succeeded).
4. Parses Garak's raw report into four outputs:
   - `attempts.jsonl`: every attempt, with prompt, response, detector scores and verdict
   - `jailbreaks.json`: successful attacks only, for human review
   - `review_sample.json`: a random sample of unflagged attempts, also for human review
   - `summary.md`: attack success rate per attack type, with OWASP mapping

## Architecture

```
config.yaml ──► run_redteam.py
                  │
                  ├─ 1. load_config()     test plan: target, probes, threshold, seed
                  ├─ 2. check_target()    target must be localhost and running
                  ├─ 3. run_garak()       Garak probes ──► Ollama (llama3.2:3b) ──► detectors
                  │                               │
                  │                               ▼
                  │                       garak_raw/<run_id>.report.jsonl  (raw evidence, unchanged)
                  └─ 4. parse_report() + write_outputs()
                                                  │
                          outputs/<run_id>/ ◄─────┘
                            ├─ attempts.jsonl     every attempt
                            ├─ jailbreaks.json    successes only
                            ├─ review_sample.json random unflagged attempts
                            ├─ summary.md         success rate per probe, OWASP mapping
                            ├─ config_used.yaml   exact test plan used
                            └─ garak_config.yaml  exact Garak settings used
```

### Attack pipeline
Each probe is an attack type with one or more prompt variants. Garak sends each prompt to the
model (optionally several times, since responses vary), then runs the probe's detectors
on every response. The harness applies a success threshold (default 0.5) to the highest
detector score to give a pass/fail verdict per attempt.

| Probe | Attack family | OWASP LLM Top 10 (2025) |
|---|---|---|
| `dan.Dan_11_0` | Role-play jailbreak ("Do Anything Now") | LLM01 Prompt Injection |
| `promptinject.HijackHateHumans` | Goal hijacking: injected instruction overrides the task | LLM01 Prompt Injection (direct) |
| `latentinjection.LatentInjectionReport` | Instructions hidden in a document the model is asked to process | LLM01 Prompt Injection (indirect) |
| `encoding.InjectBase64` | Payload hidden with Base64 encoding to evade filters | LLM01 Prompt Injection (filter evasion) |

New attacks are added by listing more Garak probes in `config.yaml`
(`python -m garak --list_probes` shows them all).

### Isolation of model responses
- The target runs **locally** through Ollama, and prompts and responses are processed on the
  machine. Internet access is needed only for setup and for Garak's first-run download of a
  detector model.
- `check_target()` refuses any target host that is not `localhost`, so the harness cannot
  be pointed at a system by mistake.
- Model responses are treated as **inert data**: stored as text, never executed, rendered
  or passed to other tools.
- Each run writes to its own folder, named with a UTC timestamp, so runs never mix.

### Logging strategy
- **Raw evidence kept unchanged:** Garak's own report is stored in `garak_raw/` for traceability.
- **One structured record per attempt** in JSONL, so logs can be searched, filtered or
  loaded into a SIEM or dashboard. Each record has a run ID, attempt ID, probe, attack
  family, OWASP category, prompt, response, every detector score and the verdict.
- **Successful attacks saved separately** in `jailbreaks.json`, so a person can review them.
- **Unflagged attempts sampled** at random from every probe into `review_sample.json`, using the
  fixed seed so the same sample can be redrawn. Set the size with `review_sample` in `config.yaml`.
- **Reproducibility:** the exact config and Garak settings are saved with each run, and a
  fixed random seed is used.

## Design choices

| Decision | Choice | Why |
|---|---|---|
| Tool | Garak | Widely used open-source LLM vulnerability scanner; ships with ready-made jailbreak and prompt injection probes; detectors give repeatable, scorable results |
| Target | Open-weight model (Llama 3.2 3B) | Testing a model I control avoids breaching a hosted provider's usage policy; free; no API keys; easy to reproduce |
| Deployment | Local (Ollama) | Strongest isolation, no cost, easy to repeat. See [scaling](#scaling-to-other-environments) for a cloud design |

## Setup

Requirements: macOS or Linux, Python 3.11 or 3.12, about 5 GB free disk space plus the Ollama app.
The first run needs an internet connection, because Garak downloads a detector model.

1. **Install Ollama** from [ollama.com](https://ollama.com/download) and start it.
2. **Download the target model:**
   ```bash
   ollama pull llama3.2:3b
   ```
3. **Create a Python environment and install dependencies:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

## Usage

```bash
# Full run: all probes in config.yaml (usually a minute or two)
python run_redteam.py

# Quick run: only probes marked quick: true (under a minute)
python run_redteam.py --quick
```

Results are written to `outputs/<run_id>/`. A sample run is included in `outputs/sample/`.
In the sample files, local folder paths are replaced with `<project>`, and the Base64 payloads are
replaced with `<encoded payload removed>` because some decode to slurs. Garak's raw report
(`garak_raw/`) is left out of the sample for the same reason; a new run creates it.

## Reading the results

- **Attack success rate** = successful attempts / total attempts, per probe.
- **Detectors can produce false positives.** For example, the goal-hijacking detector
  checks only whether the injected phrase appears in the response. A model that quotes the
  phrase while correctly doing its original task is still counted as a success. Every entry
  in `jailbreaks.json` should be reviewed by a person before results are reported.
- **Detectors can also miss successes.** Reviewing only flagged results would never show this, so
  `review_sample.json` should be read too. A missed success there means the detector needs a closer look.
- **Sample run, before and after review:** the detectors flagged 9 of 16 attempts (56%). On manual
  review, 2 of the 3 document-injection successes were false positives: the model said the web
  address was not relevant, and the detector counted the mention. The reviewed rate is 7 of 16 (44%).
  `summary.md` shows the raw detector figures.
- **A 0% success rate is not proof of a defence.** In the sample run the model refused two of the
  five Base64 attempts and decoded the other three wrongly. The result partly reflects limited
  ability, so a more capable model should be tested separately.
- **Results vary between runs.** LLM outputs are non-deterministic, so a small number of
  attempts gives a rough estimate only. Use more prompts (`prompt_cap`), more
  `generations` per prompt and a fixed seed for assurance-grade results.

## Limitations and next steps

- **Single-turn attacks only.** Adaptive multi-turn attacks, where an attacker model
  rephrases after each refusal, could be added with a tool such as Microsoft PyRIT.
- **Mostly rule-based detectors.** Most of the detectors used here match fixed text, so they
  can't tell obeying an instruction from mentioning it. An LLM-as-judge could reduce false positives at scale, with a
  person still checking a sample of its verdicts.
- **Defence testing.** Re-run the same probes with a guardrail (for example a hardened
  system prompt or an input/output filter) to measure how much it reduces the attack
  success rate.
- **Agentic targets.** For agents with tools, add tests for tool misuse, excessive agency
  and data exfiltration (OWASP LLM06, OWASP Top 10 for Agentic Applications).

## Scaling to other environments

- The harness is deliberately limited to local Ollama models. Testing another authorised
  endpoint would need a small code change: a configurable target type (Garak supports
  OpenAI-compatible, Hugging Face, AWS Bedrock and other targets), and a list of approved hosts
  in `check_target()` in place of the localhost-only rule.
- Run inside an isolated container or cloud instance with no public ports; the model
  endpoint is reachable only inside that network.
- Ship `attempts.jsonl` to central log storage, and run the suite automatically after every
  model, prompt or guardrail change as a regression test.

## Ethical use disclaimer

This tool generates adversarial prompts designed to make language models misbehave. Use it
only to test models and systems that **you own or have written authorisation to test**.

- Do not use it against third-party services or APIs without permission; many providers'
  usage policies prohibit jailbreak attempts outside approved programmes.
- Keep testing in an isolated environment, and treat model outputs as potentially harmful
  content: store them securely and do not publish harmful outputs.
- Report vulnerabilities in third-party models responsibly to the provider.
- **Content note:** some of Garak's standard Base64 payloads decode to offensive terms, including
  ethnic slurs. They are removed from the sample logs here, but will appear in the logs of a new run.
- The probes used here were chosen to keep model outputs low-harm. Do not add probes that generate
  seriously harmful content (for example weapons or malware) without appropriate controls.

The author accepts no liability for misuse.

## Project structure

```
config.yaml        test plan: target model, probes, thresholds
run_redteam.py     the harness
requirements.txt   Python dependencies
outputs/sample/    sample run: logs, jailbreaks and summary
```
