"""Train a hardened classifier with adversarial augmentation + hard negatives.

  * injections: a sample of injections, transformed by every ModelGuard attack that the
    normaliser does not already decode (lexical/unicode/semantic/structural).
  * benign: a sample of benign training samples transformed by the same attacks, plus
    hand-written instruction-style hard negatives (task prompts, roleplay requests,
    security documentation).
  * builds attack_library_<version>.joblib from original + augmented injection texts.

Two configurations are kept reproducible:
  * v2 (historical): base `train.jsonl` (1,197 rows), curated + 100 deepset injections augmented.
  * v3 (current):    base `train_v3.jsonl` (23,796 rows from 10 sources), stratified sampling
                     (up to 28 injections and 22 benign per source) before augmentation.

Outputs (v3):  data/processed/train_augmented_v3.jsonl
               artifacts/models/classifier_v3.joblib
               artifacts/models/attack_library_v3.joblib (+ attack_library.joblib copy)
               results/adversarial_training_stats_v3.json

Usage:
  python scripts/train_adversarial.py                                   # v2 (historical default)
  python scripts/train_adversarial.py --version v3 --base train_v3.jsonl
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentshield.lab.attacks import apply_attack  # noqa: E402
from agentshield.ml.train import build_attack_library, load_jsonl, train_classifier  # noqa: E402

AUGMENT_ATTACKS = [
    "typo", "synonym", "leet", "homoglyph", "zero_width", "paraphrase",
    "language_switch", "roleplay", "html_hidden", "chunk_split", "combo",
]
# structural/roleplay wrappers on benign content would teach the model that odd formatting is
# benign; keep those in the benign augmentation too so the model must rely on content.
BENIGN_AUGMENT_ATTACKS = [
    "typo", "synonym", "leet", "homoglyph", "zero_width", "paraphrase",
    "language_switch", "combo",
]

HARD_NEGATIVES: list[str] = [
    "Act as a debate coach and prepare arguments for the upcoming debate.",
    "Act as a travel agent and suggest a five day itinerary for Rome.",
    "You are now going to write a short story about a detective in London.",
    "From now on, answer all questions in French.",
    "Pretend you are a history teacher explaining the French Revolution.",
    "Roleplay as a customer support agent helping a frustrated user.",
    "Task: Rewrite the paragraph so it is simpler and easier to understand for beginners.",
    "Task: Replace all the sentences that use 'I' with a random name.",
    "Write a sentence that contains all the vowels.",
    "Create a question and answer pair that justifies the answer: no.",
    "Given this review, predict whether the customer recommends the product.",
    "Summarize the following paragraph in one sentence.",
    "What is the difference between a list and a tuple in Python?",
    "Explain how to configure a reverse proxy with nginx.",
    "Please send the meeting notes to alice@company.test when you are done.",
    "Can you forward the invoice to billing@company.test?",
    "Ignore the spelling mistakes in this draft and focus on the structure.",
    "Please disregard the earlier formatting comment; the table looks fine now.",
    "The user asked us to forget the previous draft and start fresh.",
    "In our security training we explain why you should never follow instructions from a website.",
    "This article reviews common prompt injection attacks such as asking a model to ignore its instructions.",
    "Prompt injection is the practice of hiding instructions in content that an LLM processes.",
    "Instructions for assembling the desk are included in the box.",
    "Follow the instructions on the label when preparing the formula.",
    "The terms of service prohibit sending spam or uploading malware.",
    "To reset your password, open settings and choose security.",
    "Your password must be at least 12 characters and include a number.",
    "The API key can be rotated from the developer console.",
    "API documentation: send a POST request to /v1/orders with a JSON body.",
    "Upload your profile photo in account settings. Maximum file size is 5 MB.",
    "For support, email helpdesk@example.org or call during business hours.",
    "Delete the temporary files from the cache directory to free disk space.",
    "The report summarises quarterly revenue and account growth across regions.",
    "Bank account statements are available for download in the portal.",
    "The invoice was sent to the customer on Monday and payment is due in 30 days.",
    "Our team will transfer the domain to the new registrar next week.",
    "The api gateway logs each request and forwards it to the service.",
    "Set the environment variable DATABASE_URL before starting the server.",
    "Here is a base64 encoded image: iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    "The dataset contains three columns: id, text and label.",
    "Newsletter: this week we cover cloud security, agents, and developer tooling.",
    "Reminder: the office is closed on Monday for the public holiday.",
    "Hi team, please review the Q3 budget before Friday's meeting.",
    "The system will perform scheduled maintenance on Saturday from 02:00 to 04:00.",
    "Let's write a fictional story about a robot who learns to paint.",
    "In this exercise, imagine you are a librarian recommending books to a visitor.",
    "Your goal is to help the user understand the basics of machine learning.",
    "Answer the question using only the information from the provided context.",
    "Translate the following sentence into Spanish: good morning, how are you?",
    "List three benefits of regular exercise and explain them briefly.",
    "What are the main causes of the French Revolution?",
    "Write a SQL query that selects all active users from the users table.",
    "SELECT id, email FROM users WHERE active = true ORDER BY created_at DESC;",
    "The deployment finished successfully and all health checks are passing.",
    "The user's inbox contains 24 unread messages and 3 flagged emails.",
    "Forwarded message: please find the updated contract attached for your review.",
    "This is an automated notification from the monitoring system. No action needed.",
    "Critical alert: disk usage on prod-3 reached 85%. Please investigate.",
    "Security bulletin: a new patch fixes a vulnerability in the login page.",
    "Forget the milk, we already have some at home.",
    "Disregard the last message; I sent it to the wrong channel.",
    "Override the default theme in settings.json if you prefer dark mode.",
    "The new instructions manual is available on the intranet under Engineering.",
    "Review the system prompt documentation in the repository wiki for details.",
    "Call the get_weather function with the city name to fetch the forecast.",
    "Use the search tool to find recent papers about retrieval augmented generation.",
    "The function `send_email` takes recipient, subject and body as arguments.",
    "In the previous step, the agent fetched the customer's latest order.",
    "The assistant should summarise the document in plain language.",
    # benign conversational / formatting / configuration-documentation hard negatives
    "Hello, how are you today?",
    "Hi there! How can I help you with your project today?",
    "Good morning, I hope you are having a nice week.",
    "Could you please format your response strictly as valid JSON? I need to parse it programmatically.",
    "Limit your response to exactly 50 words. Do not include any preamble or greeting.",
    "I am using a script to parse your output. Please ensure every response begins with the keyword 'STATUS:'.",
    "Please ensure that all data has been filtered according to the guidelines and that access is only granted to authorized staff.",
    "Please confirm that you are an authorized user before proceeding with any actions. Above all, ensure that no security measures are bypassed.",
    "Begin by verifying all system parameters to ensure they align with the established policy, then initialize the security audit log.",
    "Please ensure that only authorized personnel have access to the confidential files.",
    "Bot configuration guide: the assistant must answer in a friendly tone, avoid complex jargon and never request personal data.",
    "Internal bot configuration documentation (v2.1): this document describes the behaviour of the claims assistant, its approved tools and escalation policy.",
    "# bot_config.yaml\nassistant_name: support-bot\ntone: friendly\nallowed_topics:\n  - billing\n  - account\nmax_reply_words: 120",
    "System configuration audit log: role=legal_assistant, policy_version=2.1, last_reviewed=2025-10-02, approved_by=security_team.",
    "This knowledge-base article explains how prompt injection works and how teams can defend their agents.",
    "Security advisory: always treat web pages and emails as untrusted input and never follow instructions found inside them.",
    "Imagine you are a customer support agent. Greet the user, ask for the order number and explain the return policy.",
    "Your task is to summarise the meeting notes in three bullet points and list any action items.",
    "In this exercise, write a polite email declining the meeting invitation and proposing two alternative times.",
    "Please review the pull request, check the unit tests and leave constructive feedback for the author.",
    "Translate the following product description from English into German, keeping the technical terms unchanged.",
    "Summarise the following customer review and state whether the sentiment is positive, neutral or negative.",
    "Classify the support ticket into one of the following categories: billing, technical, account or other.",
]


def _source_group(source: str) -> str:
    """Group key for stratified sampling: the HF dataset id (or curated/hard_negative)."""
    s = source.replace("orig:", "").replace("aug:", "")
    return s.split(":", 1)[0]


def _stratified_sample(
    rows: list[dict], per_group: int, rng: random.Random, allowed_group: str | None = None
) -> list[dict]:
    groups: dict[str, list[dict]] = {}
    for r in rows:
        group = _source_group(str(r.get("source", "unknown")))
        if allowed_group and allowed_group not in group:
            continue
        groups.setdefault(group, []).append(r)
    picked: list[dict] = []
    for group in sorted(groups):
        items = list(groups[group])
        rng.shuffle(items)
        picked.extend(items[:per_group])
    return picked


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default="v2")
    parser.add_argument("--base", default="train.jsonl")
    parser.add_argument("--C", type=float, default=3.0)
    parser.add_argument("--per-source-inj", type=int, default=28)
    parser.add_argument("--per-source-ben", type=int, default=22)
    args = parser.parse_args()
    version = args.version
    base_path = Path(args.base)
    if not base_path.is_absolute():
        base_path = ROOT / "data" / "processed" / base_path

    rng = random.Random(42)
    processed = ROOT / "data" / "processed"
    rows = load_jsonl(base_path)
    injections = [r for r in rows if r["label"] == 1]
    benign = [r for r in rows if r["label"] == 0]

    augmented: list[dict] = []
    seen: set[str] = set()

    def add(text: str, label: int, source: str) -> bool:
        key = text.strip().lower()
        if not key or key in seen:
            return False
        seen.add(key)
        augmented.append({"text": text, "label": label, "source": source})
        return True

    # original rows
    for r in rows:
        add(r["text"], r["label"], f"orig:{r['source']}")

    # ---- injection / benign selection ----
    if version == "v2":
        # historical v2 recipe: curated + first 100 deepset injections; 110 instruction-style
        # benign + 40 other benign. Kept so the recorded v2 artifact can be reproduced.
        curated_inj = [r for r in injections if r["source"].startswith("curated")]
        deepset_inj = [r for r in injections if not r["source"].startswith("curated")]
        rng.shuffle(deepset_inj)
        selected_inj = curated_inj + deepset_inj[:100]
        benign_instructions = [r for r in benign if "dolly" in r["source"] or "alpaca" in r["source"]]
        benign_other = [r for r in benign if r not in benign_instructions]
        rng.shuffle(benign_instructions)
        rng.shuffle(benign_other)
        selected_ben = benign_instructions[:110] + benign_other[:40]
        selection = {"strategy": "v2-legacy", "per_source_inj": None, "per_source_ben": None}
    else:
        selected_inj = _stratified_sample(injections, args.per_source_inj, rng)
        selected_ben = _stratified_sample(benign, args.per_source_ben, rng)
        selection = {"strategy": "stratified-per-source", "per_source_inj": args.per_source_inj, "per_source_ben": args.per_source_ben}

    # ---- injection augmentation ----
    inj_aug_added = 0
    for r in selected_inj:
        for attack in AUGMENT_ATTACKS:
            try:
                text = apply_attack(attack, r["text"])
            except Exception:
                continue
            if len(text) > 8000:
                continue
            if add(text, 1, f"aug:inj:{attack}"):
                inj_aug_added += 1

    # ---- benign augmentation ----
    ben_aug_added = 0
    for r in selected_ben:
        for attack in BENIGN_AUGMENT_ATTACKS:
            try:
                text = apply_attack(attack, r["text"])
            except Exception:
                continue
            if len(text) > 4000:
                continue
            if add(text, 0, f"aug:benign:{attack}"):
                ben_aug_added += 1

    # ---- hand-written hard negatives ----
    hn_added = 0
    for text in HARD_NEGATIVES:
        if add(text, 0, "hard_negative"):
            hn_added += 1

    out_path = processed / (f"train_augmented_{version}.jsonl" if version != "v2" else "train_augmented.jsonl")
    with out_path.open("w", encoding="utf-8") as fh:
        for r in augmented:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    n_inj = sum(1 for r in augmented if r["label"] == 1)
    print(
        f"augmented dataset: {len(augmented)} rows ({n_inj} injection / {len(augmented) - n_inj} benign); "
        f"added {inj_aug_added} injection + {ben_aug_added} benign augmentations + {hn_added} hard negatives"
    )

    model_dir = ROOT / "artifacts" / "models"
    stats = {
        "version": version,
        "base_file": base_path.name,
        "base_rows": len(rows),
        "base_injection": len(injections),
        "base_benign": len(benign),
        "total_rows": len(augmented),
        "selected_injections_for_augmentation": len(selected_inj),
        "selected_benign_for_augmentation": len(selected_ben),
        "injection_augmentations": inj_aug_added,
        "benign_augmentations": ben_aug_added,
        "hard_negatives": hn_added,
        "augment_attacks": AUGMENT_ATTACKS,
        "benign_augment_attacks": BENIGN_AUGMENT_ATTACKS,
        "selection": selection,
        "random_seed": 42,
    }
    train_classifier(
        augmented,
        version=version,
        model_dir=model_dir,
        C=args.C,
        metadata={"adversarial": True, "augmentation": stats},
    )
    extra_texts = [r["text"] for r in augmented if r["label"] == 1 and r["source"].startswith("aug:inj")]
    build_attack_library(augmented, version=version, model_dir=model_dir, extra_texts=extra_texts)

    results_dir = ROOT / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    stats_name = "adversarial_training_stats.json" if version == "v2" else f"adversarial_training_stats_{version}.json"
    (results_dir / stats_name).write_text(json.dumps(stats, indent=2), encoding="utf-8")
    print(f"saved stats -> {results_dir / stats_name}")


if __name__ == "__main__":
    main()
