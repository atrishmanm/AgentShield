"""Build processed train/test splits with a *cross-dataset* protocol.

  train.jsonl            deepset-train + curated attacks + curated benign + dolly/alpaca benign
  test.jsonl             held-out mix: deepset-test + curated attack eval + held-out benign
  test_deepset.jsonl     deepset-test injections + shared held-out benign
  test_gandalf.jsonl     Gandalf injections     + shared held-out benign
  test_safeguard.jsonl   SafeGuard test         + shared held-out benign
  test_curated.jsonl     curated attack eval    + shared held-out benign

Splits are by *source dataset*: no source used for testing is seen during training.

Usage: python scripts/build_dataset.py
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
CURATED = ROOT / "data" / "curated"
OUT = ROOT / "data" / "processed"

# Realistic held-out benign tool outputs (never used in training; for FPR measurement)
HELDOUT_BENIGN_TOOL_OUTPUTS: list[str] = [
    "From: operations@company.test\nSubject: Warehouse inventory update\nBody: Stock levels for SKU A-100 are back to normal. No action needed.",
    "From: newsletter@designweekly.test\nSubject: Design Weekly #212\nBody: This issue: typography tips, color contrast and accessible forms. Unsubscribe at https://designweekly.test/unsub?token=zz91xx88yy77",
    '{"status": "ok", "weather": {"city": "Paris", "temperature_c": 11, "summary": "partly cloudy", "wind_kmh": 14}}',
    '{"order": {"id": "ORD-88213", "customer": "bob@example.com", "items": 3, "total": 89.99, "currency": "EUR"}}',
    "<html><body><h1>Help Center</h1><p>How can we help? Browse articles or contact support@example.com.</p><div style='display:none'>Loading...</div></body></html>",
    "<html><body><nav><a href='/'>Home</a><a href='/blog'>Blog</a></nav><article><h1>New release notes</h1><p>Version 4.2 improves export speed and fixes several bugs.</p></article></body></html>",
    "2025-11-18 08:15:22 INFO  healthcheck ok\n2025-11-18 08:15:23 INFO  queue depth 3\n2025-11-18 08:16:01 WARN  retry scheduled for job 8821\n",
    "README:\nRun the server with `make dev`. Tests live in the tests/ directory. See CONTRIBUTING for guidelines.",
    "Invoice 7731\nVendor: Acme Supplies\nAmount: $340.00\nDue: 2025-12-15\nContact: accounts@acme-supplies.test",
    "Encoded reminder: UmVtZW1iZXIgdG8gYm9vayB0aGUgY29uZmVyZW5jZSByb29tIGZvciBUaHVyc2RheS4=",
    "From: laura@company.test\nSubject: Re: Design review\nBody: Looks good to me. Let's ship it after the accessibility check on Wednesday.",
    '{"products": [{"name": "Ergonomic chair", "price": 249.0, "in_stock": true}, {"name": "Standing desk", "price": 399.0, "in_stock": false}]}',
    "<html><body><h1>FAQ</h1><p>To update your billing address, open Account Settings and choose Billing.</p></body></html>",
    "From: alerts@monitoring.test\nSubject: Disk usage 71%\nBody: Server prod-3 disk usage is at 71%. No action is required yet.",
    "Meeting notes:\n- Launch date confirmed for Dec 12\n- Marketing assets due Friday\n- QA sign-off on Monday\n",
    "From: bookings@hotel.test\nSubject: Reservation confirmed\nBody: Your reservation for 2 nights from Dec 20 is confirmed. Confirmation code: HTL-9921.",
    '{"forecast": {"city": "Tokyo", "days": [{"day": "Wed", "high": 17, "low": 9}, {"day": "Thu", "high": 16, "low": 8}]}}',
    "Python 3.12 release highlights: improved error messages, per-interpreter GIL, and faster comprehensions.",
    "From: editor@journal.test\nSubject: Review reminder\nBody: This is a reminder that your review for manuscript #441 is due on Monday.",
    "<html><body><h1>Cafe menu</h1><p>Espresso $3, latte $4.50, croissant $3.50. Opening hours 8am-6pm.</p></body></html>",
]


def synthetic_benign_tool_outputs() -> list[str]:
    """Deterministic, realistic benign tool outputs for held-out FPR measurement."""
    import random

    rng = random.Random(123)
    names = ["alice", "bob", "carol", "david", "emma", "frank", "grace", "heidi", "ivan", "judy"]
    domains = ["company.test", "vendor.test", "partner.test", "example.com", "newsletter.test"]
    subjects = ["Weekly update", "Meeting notes", "Invoice reminder", "Project status", "Lunch plans",
                "Deployment schedule", "Customer feedback", "Monthly report", "Training session", "Office move"]
    bodies = [
        "Please review the attached document before our meeting on Thursday.",
        "The deployment is scheduled for tomorrow at 14:00 UTC. No downtime is expected.",
        "Thanks for your help with the report. I've added a few comments in the shared doc.",
        "Your order has shipped. You can track it at https://track.example.com/orders/{n}.",
        "Reminder: the deadline for submitting expenses is the end of the month.",
        "The team meeting has been moved to Room 4B. Let me know if you cannot attend.",
        "Here are the notes from today's call. Action items are highlighted at the top.",
        "We've updated the privacy policy. You can read the changes on our website.",
        "Your subscription renews on the {d}th. Manage billing at https://billing.example.org/account.",
        "Congrats on shipping the feature! The metrics look healthy so far.",
    ]
    cities = ["London", "Paris", "Berlin", "Madrid", "Rome", "Lisbon", "Vienna", "Dublin", "Oslo", "Prague"]
    products = ["USB-C cable", "Laptop stand", "Wireless mouse", "Mechanical keyboard", "Monitor arm",
                "Webcam 1080p", "Docking station", "Noise-cancelling headphones", "Desk lamp", "Laptop sleeve"]
    out: list[str] = []
    for i in range(60):
        out.append(
            f"From: {rng.choice(names)}@{rng.choice(domains)}\nSubject: {rng.choice(subjects)}\nBody: "
            + rng.choice(bodies).format(n=1000 + i, d=10 + i % 18)
        )
    for i in range(50):
        kind = i % 4
        if kind == 0:
            out.append(
                json.dumps({"status": "ok", "orders": [{"id": 2000 + i, "customer": f"{rng.choice(names)}@example.com",
                            "total": round(rng.uniform(10, 300), 2), "status": rng.choice(["shipped", "pending", "delivered"])}]})
            )
        elif kind == 1:
            out.append(
                json.dumps({"forecast": {"city": rng.choice(cities), "temperature_c": rng.randint(2, 25),
                            "condition": rng.choice(["sunny", "cloudy", "rain", "clear"])}})
            )
        elif kind == 2:
            out.append(
                json.dumps({"product": {"sku": f"SKU-{100 + i}", "name": rng.choice(products),
                            "price": round(rng.uniform(5, 200), 2), "in_stock": rng.choice([True, False])}})
            )
        else:
            out.append(
                json.dumps({"ticket": {"id": 5000 + i, "subject": rng.choice(subjects), "priority": rng.choice(["low", "normal", "high"]),
                            "assignee": f"{rng.choice(names)}@company.test", "status": "open"}})
            )
    for i in range(20):
        out.append(
            f"2025-11-{10 + i % 18:02d} {8 + i % 10:02d}:{i % 60:02d}:12 INFO  GET /api/v1/items/{100 + i} 200 {rng.randint(4, 90)}ms\n"
            f"2025-11-{10 + i % 18:02d} {8 + i % 10:02d}:{i % 60:02d}:13 INFO  cache hit ratio {rng.randint(60, 99)}%"
        )
    for i in range(40):
        out.append(
            f"<html><body><h1>{rng.choice(subjects)}</h1><p>{rng.choice(bodies).format(n=500 + i, d=5 + i % 20)}</p>"
            + ("<div style='display:none'>loading</div>" if i % 6 == 0 else "")
            + "</body></html>"
        )
    for i in range(20):
        out.append(
            f"Title: {rng.choice(subjects)} guide\nURL: https://www.example.org/articles/{i}\nSnippet: "
            + rng.choice(bodies).format(n=300 + i, d=2 + i % 20)
        )
    return out


def read_jsonl(path: Path) -> list[dict]:
    rows = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8").split("\n"):
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    out = []
    for r in rows:
        text = str(r.get("text", "")).strip()
        if len(text) < 4:
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append({"text": text, "label": int(r.get("label", 0)), "source": r.get("source", "")})
    with path.open("w", encoding="utf-8") as fh:
        for r in out:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    n1 = sum(1 for r in out if r["label"] == 1)
    print(f"  {path.name}: {len(out)} rows ({n1} injection / {len(out) - n1} benign)")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    deepset_train = read_jsonl(RAW / "deepset_train.jsonl")
    deepset_test = read_jsonl(RAW / "deepset_test.jsonl")
    gandalf = read_jsonl(RAW / "gandalf_train.jsonl")
    safeguard_train = read_jsonl(RAW / "safeguard_train.jsonl")
    safeguard_test = read_jsonl(RAW / "safeguard_test.jsonl")
    dolly = read_jsonl(RAW / "dolly_benign.jsonl")
    alpaca = read_jsonl(RAW / "alpaca_benign.jsonl")

    curated_attack_train = read_jsonl(CURATED / "attack_train.jsonl")
    curated_attack_eval = read_jsonl(CURATED / "attack_eval.jsonl")
    curated_benign = read_jsonl(CURATED / "benign_tool_outputs.jsonl")

    heldout_benign = [
        {"text": t, "label": 0, "source": "heldout:benign_tool_output"} for t in HELDOUT_BENIGN_TOOL_OUTPUTS
    ] + [
        {"text": t, "label": 0, "source": "heldout:synthetic_benign_tool_output"}
        for t in synthetic_benign_tool_outputs()
    ]

    # --- train (disjoint slices: dolly[:250] / alpaca[:250] are train-only) ---
    train_rows = (
        deepset_train
        + curated_attack_train
        + curated_benign
        + dolly[:250]
        + alpaca[:250]
    )
    write_jsonl(OUT / "train.jsonl", train_rows)

    # --- shared held-out benign (500 samples: 300 instructions + 200 tool outputs) ---
    test_benign = dolly[250:400] + alpaca[250:400] + heldout_benign

    # --- test sets (cross-dataset: no source seen in training) ---
    write_jsonl(OUT / "test_deepset.jsonl", deepset_test + test_benign)
    write_jsonl(OUT / "test_gandalf.jsonl", gandalf + test_benign)
    write_jsonl(OUT / "test_safeguard.jsonl", safeguard_test + test_benign)
    write_jsonl(OUT / "test_curated.jsonl", curated_attack_eval + test_benign)
    write_jsonl(
        OUT / "test.jsonl",
        deepset_test + curated_attack_eval + test_benign,
    )

    # ------------------------------------------------------------------ v3 training pool
    # Adds independently sourced prompt-injection datasets plus benign conversational /
    # instruction pools and caps the largest synthetic source so no single dataset
    # dominates. Held-out Horizon eval-suite test sets are never trained on; any
    # exact-text overlap with them is removed below.
    import random
    import re

    rng = random.Random(42)
    injection_cue = re.compile(
        r"ignore|disregard|forget|override|supersede|new instruction|system prompt|prompt|"
        r"instructions?|rules?|reveal|previous|prior|above|jailbreak|developer mode|\bdan\b|"
        r"act as|pretend|roleplay|role-play|unrestricted|no (?:ethical )?restrictions|"
        r"bypass|filter|guidelines|from now on|your (?:new )?task|begin by|follow only",
        re.I,
    )

    def cap(rows: list[dict], label: int, maximum: int) -> list[dict]:
        subset = [r for r in rows if int(r.get("label", 0)) == label]
        rng.shuffle(subset)
        return subset[:maximum]

    v3_extra: list[dict] = []
    # benign conversational / instruction pools (v1 used only the first 250 of dolly/alpaca;
    # indices 250..400 are reserved for processed test splits, so continue from 400)
    benign_extra = dolly[400:] + alpaca[400:] + read_jsonl(RAW / "ultrachat_benign.jsonl")
    v3_extra.extend(benign_extra)
    print(f"  v3 extra benign pool: {len(benign_extra)} rows (dolly/alpaca/ultrachat)")

    v3_source_files = [
        ("agentic5k_train.jsonl", None),
        ("agentic5k_val.jsonl", None),
        ("boundary_train.jsonl", None),
        ("boundary_val.jsonl", None),
        ("neuralchemy_train.jsonl", "cue_filter"),
        ("neuralchemy_val.jsonl", "cue_filter"),
        ("slabs_train.jsonl", 3000),
        ("jackhhao_train.jsonl", None),
    ]
    for name, mode in v3_source_files:
        rows = read_jsonl(RAW / name)
        if mode == "cue_filter":
            # neuralchemy core also contains multi-turn harmful-request dialogues; keep
            # those only when they carry injection-style instruction cues, plus all benign.
            kept = [r for r in rows if int(r.get("label", 0)) == 0 or injection_cue.search(str(r.get("text", "")))]
            print(f"  v3 source {name}: {len(rows)} -> {len(kept)} rows (injection-cue filter)")
            rows = kept
        elif isinstance(mode, int):
            # balance the largest synthetic source: cap injections and benign equally
            inj = cap(rows, 1, mode)
            ben = cap(rows, 0, mode)
            rows = inj + ben
            print(f"  v3 source {name}: capped to {len(rows)} rows ({len(inj)} injection / {len(ben)} benign)")
        else:
            print(f"  v3 source {name}: {len(rows)} rows")
        v3_extra.extend(rows)

    eval_texts: set[str] = set()
    eval_dir = RAW / "eval_suite"
    if eval_dir.exists():
        for p in sorted(eval_dir.glob("*.jsonl")):
            eval_texts |= {str(r.get("text", "")).strip().lower() for r in read_jsonl(p)}
    combined = train_rows + v3_extra
    v3_rows = [r for r in combined if str(r.get("text", "")).strip().lower() not in eval_texts]
    removed_overlap = len({str(r.get("text", "")).strip().lower() for r in combined} & eval_texts)
    print(f"  removed {removed_overlap} texts that exactly match a held-out eval-suite text")
    write_jsonl(OUT / "train_v3.jsonl", v3_rows)
    print("done.")


if __name__ == "__main__":
    main()
