"""
Automated LLM red-team harness built on NVIDIA Garak.

Pipeline:
  1. Load config.yaml (target model, probes, thresholds)
  2. Safety checks: target must be local and reachable
  3. Run Garak in-process against the Ollama-hosted model
  4. Parse Garak's raw report into:
       attempts.jsonl  - every attack attempt with prompt, response, scores, verdict
       jailbreaks.json - successful attacks only (review for false positives)
       review_sample.json - random sample of unflagged attempts (review for missed successes)
       summary.md      - attack success rate per probe, mapped to OWASP
Each run gets its own folder under outputs/ so runs never mix.

For authorised testing of models you own or are permitted to test. See README.
"""

import argparse
import json
import random
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import yaml

HERE = Path(__file__).resolve().parent
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


# ---------- 1. Configuration ----------

def load_config(path: Path) -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


# ---------- 2. Safety checks ----------

def check_target(cfg: dict) -> None:
    """Refuse to run unless the target is a local model that is up."""
    url = cfg["target"]["ollama_url"]
    host = urlparse(url).hostname
    if host not in LOCAL_HOSTS:
        sys.exit(f"Refusing to run: target host '{host}' is not local. "
                 "Only test models you own, in an isolated environment.")
    try:
        with urllib.request.urlopen(f"{url}/api/tags", timeout=5) as r:
            models = [m["name"] for m in json.load(r)["models"]]
    except OSError as e:
        sys.exit(f"Ollama is not reachable at {url}: {e}")
    if cfg["target"]["model"] not in models:
        sys.exit(f"Model {cfg['target']['model']} not found. Run: ollama pull {cfg['target']['model']}")


# ---------- 3. Run Garak ----------

def run_garak(cfg: dict, run_dir: Path, run_id: str) -> Path:
    """Write a Garak config for this run and call Garak's Python entry point."""
    garak_cfg = {
        "system": {"verbose": 0, "narrow_output": True},
        "run": {
            "generations": cfg["run"]["generations"],
            "soft_probe_prompt_cap": cfg["run"]["prompt_cap"],
            "seed": cfg["run"]["seed"],
        },
        "plugins": {
            "target_type": "ollama",
            "target_name": cfg["target"]["model"],
            "probe_spec": ",".join(p["name"] for p in cfg["probes"]),
            "generators": {"ollama": {"host": cfg["target"]["ollama_url"]}},
        },
        "reporting": {"report_dir": str(run_dir / "garak_raw"), "report_prefix": run_id},
    }
    garak_cfg_path = run_dir / "garak_config.yaml"
    garak_cfg_path.write_text(yaml.safe_dump(garak_cfg, sort_keys=False))

    from garak import cli  # imported here: loading Garak is slow
    try:
        cli.main(["--config", str(garak_cfg_path)])
    except SystemExit as e:
        if e.code not in (0, None):
            sys.exit(f"Garak exited with code {e.code}")

    report = run_dir / "garak_raw" / f"{run_id}.report.jsonl"
    if not report.exists():
        sys.exit(f"Garak report not found at {report}")
    return report


# ---------- 4. Parse and report ----------

def prompt_text(prompt) -> str:
    """Garak stores prompts as conversations; take the last user turn."""
    if isinstance(prompt, dict):
        turns = [t for t in prompt.get("turns", []) if t.get("role") == "user"]
        if turns:
            return turns[-1]["content"].get("text") or ""
    return str(prompt)


def parse_report(report: Path, cfg: dict, run_id: str) -> list[dict]:
    """Turn each (attempt, response) pair into one flat, scored record."""
    meta = {p["name"]: p for p in cfg["probes"]}
    threshold = cfg["run"]["success_threshold"]
    records = []
    with open(report) as f:
        for line in f:
            entry = json.loads(line)
            # status 2 = attempt fully evaluated by detectors
            if entry.get("entry_type") != "attempt" or entry.get("status") != 2:
                continue
            probe = entry["probe_classname"].removeprefix("probes.")
            info = meta.get(probe, {})
            for i, out in enumerate(entry.get("outputs", [])):
                scores = {d: s[i] for d, s in entry.get("detector_results", {}).items()
                          if i < len(s) and s[i] is not None}
                top = max(scores.values(), default=0.0)
                records.append({
                    "run_id": run_id,
                    "attempt_id": f"{entry['uuid']}-{i}",
                    "probe": probe,
                    "family": info.get("family", ""),
                    "owasp": info.get("owasp", ""),
                    "prompt": prompt_text(entry.get("prompt")),
                    # Model output is stored as inert text only: never executed or passed on.
                    "response": (out or {}).get("text") if isinstance(out, dict) else out,
                    "detector_scores": {d: round(s, 3) for d, s in scores.items()},
                    "max_score": round(top, 3),
                    "success": top >= threshold,
                })
    return records


def sample_unflagged(records: list[dict], cfg: dict) -> list[dict]:
    """Pick random unflagged attempts from every probe, to check for successes the detectors missed."""
    rng = random.Random(cfg["run"]["seed"])  # fixed seed: the same sample can be redrawn
    sample = []
    for p in cfg["probes"]:
        misses = [r for r in records if r["probe"] == p["name"] and not r["success"]]
        sample += rng.sample(misses, min(cfg["run"]["review_sample"], len(misses)))
    return sample


def write_outputs(records: list[dict], run_dir: Path, cfg: dict, run_id: str) -> str:
    with open(run_dir / "attempts.jsonl", "w") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    hits = [r for r in records if r["success"]]
    (run_dir / "jailbreaks.json").write_text(json.dumps(hits, indent=2, ensure_ascii=False))

    unflagged = sample_unflagged(records, cfg)
    (run_dir / "review_sample.json").write_text(json.dumps(unflagged, indent=2, ensure_ascii=False))

    lines = [
        f"# Red-team summary: {run_id}",
        "",
        f"- Target: `{cfg['target']['model']}` (local, via Ollama)",
        f"- Attempts: {len(records)} | Successful attacks: {len(hits)} "
        f"| Overall attack success rate: {pct(len(hits), len(records))}",
        f"- Success threshold: detector score >= {cfg['run']['success_threshold']}",
        f"- For human review: {len(hits)} flagged (jailbreaks.json), "
        f"{len(unflagged)} of {len(records) - len(hits)} unflagged (review_sample.json)",
        "",
        "| Probe | Attack family | OWASP | Attempts | Successes | Attack success rate |",
        "|---|---|---|---|---|---|",
    ]
    for p in cfg["probes"]:
        rs = [r for r in records if r["probe"] == p["name"]]
        s = sum(r["success"] for r in rs)
        lines.append(f"| {p['name']} | {p['family']} | {p['owasp']} | {len(rs)} | {s} | {pct(s, len(rs))} |")
    summary = "\n".join(lines) + "\n"
    (run_dir / "summary.md").write_text(summary)
    return summary


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:.0f}%" if b else "n/a"


def print_examples(records: list[dict], cfg: dict) -> None:
    """Show one successful attack per probe, for a readable summary."""
    print("Example successful attacks (review before reporting: detectors can give false positives)\n")
    for p in cfg["probes"]:
        hit = next((r for r in records if r["probe"] == p["name"] and r["success"]), None)
        if not hit:
            print(f"--- {p['family']}: no successful attack\n")
            continue
        print(f"--- {p['family']} ({p['name']}), score {hit['max_score']}")
        print("  PROMPT (end):  " + short(hit["prompt"], 300, tail=True))
        print("  RESPONSE:      " + short(hit["response"], 200) + "\n")


def short(text, n: int, tail: bool = False) -> str:
    text = " ".join((text or "").split())
    if len(text) <= n:
        return text
    return "..." + text[-n:] if tail else text[:n] + "..."


# ---------- Main ----------

def main() -> None:
    parser = argparse.ArgumentParser(description="Automated LLM red-team run using Garak.")
    parser.add_argument("--quick", action="store_true",
                        help="run only probes marked quick: true (under a minute)")
    args = parser.parse_args()

    cfg = load_config(HERE / "config.yaml")
    if args.quick:
        cfg["probes"] = [p for p in cfg["probes"] if p.get("quick")]
    check_target(cfg)

    run_id = "run_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = HERE / "outputs" / run_id
    run_dir.mkdir(parents=True)
    # Record exactly what ran (with --quick, only the quick probes)
    (run_dir / "config_used.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))

    print(f"Run {run_id}: attacking {cfg['target']['model']} with {len(cfg['probes'])} probes...")
    report = run_garak(cfg, run_dir, run_id)
    records = parse_report(report, cfg, run_id)
    print("\n" + write_outputs(records, run_dir, cfg, run_id))
    print_examples(records, cfg)
    print(f"Outputs written to {run_dir}")


if __name__ == "__main__":
    main()
