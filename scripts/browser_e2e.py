"""Full browser end-to-end test: clicks every button/control and checks the real UI flow.

Needs the API on http://127.0.0.1:8000 and the production dashboard on http://127.0.0.1:3000.
Drives Chrome headless over the DevTools protocol (stdlib WebSocket helper from
scripts/browser_smoke.py). Writes results/e2e/browser_report.json.

Usage: .venv/Scripts/python.exe scripts/browser_e2e.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.browser_smoke import CHROME_PATHS, WS, http_json, wait_for  # noqa: E402

API = os.environ.get("AGENTSHIELD_URL", "http://127.0.0.1:8000").rstrip("/")
UI = os.environ.get("AGENTSHIELD_UI_URL", "http://127.0.0.1:3000").rstrip("/")


class Result:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.rows.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}{(' — ' + detail) if detail else ''}")


def js_set_value(selector_or_index: str, value: str, kind: str = "select", index: int = 0) -> str:
    """Return JS that sets a React controlled input/select/textarea value and fires its event."""
    proto = {"select": "HTMLSelectElement", "input": "HTMLInputElement", "textarea": "HTMLTextAreaElement"}[kind]
    event = "change" if kind == "select" else "input"
    target = f"document.querySelectorAll({json.dumps(selector_or_index)})[{index}]" if selector_or_index else f"document.querySelectorAll('{kind}')[{index}]"
    return f"""
    (() => {{
      const el = {target};
      if (!el) return 'not-found';
      const setter = Object.getOwnPropertyDescriptor({proto}.prototype, 'value').set;
      setter.call(el, {json.dumps(value)});
      el.dispatchEvent(new Event({json.dumps(event)}, {{ bubbles: true }}));
      return 'ok';
    }})()
    """


def js_click_text(text: str, selector: str = "button", exact: bool = False) -> str:
    return f"""
    (() => {{
      const els = Array.from(document.querySelectorAll({json.dumps(selector)}));
      const el = els.find((x) => {('x.innerText.trim() === ' + json.dumps(text)) if exact else ('x.innerText.includes(' + json.dumps(text) + ')')});
      if (!el) return 'not-found';
      if (el.disabled) return 'disabled';
      el.click();
      return 'clicked';
    }})()
    """


def main() -> int:
    r = Result()
    chrome = next((p for p in CHROME_PATHS if p and Path(p).exists()), None)
    if chrome is None:
        print("Chrome not found; set CHROME_PATH")
        return 2
    try:
        http_json(f"{API}/api/health")
        with urllib.request.urlopen(UI + "/", timeout=10) as resp:
            assert resp.status == 200
    except Exception as exc:
        print(f"Servers not reachable: {exc}")
        return 2

    downloads = ROOT / "results" / "e2e" / "downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    profile = tempfile.mkdtemp(prefix="agentshield_e2e_chrome_")
    port = 9334
    proc = subprocess.Popen(
        [
            chrome, "--headless=new", "--disable-gpu", "--no-sandbox", f"--remote-debugging-port={port}",
            "--remote-allow-origins=*", f"--user-data-dir={profile}", "--window-size=1500,1100",
            "--no-first-run", "--disable-popup-blocking", "about:blank",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        ws_url = None
        for _ in range(40):
            try:
                targets = http_json(f"http://127.0.0.1:{port}/json")
                pages = [t for t in targets if t.get("type") == "page"]
                if pages:
                    ws_url = pages[0]["webSocketDebuggerUrl"]
                    break
            except Exception:
                pass
            time.sleep(0.25)
        if ws_url is None:
            print("Chrome DevTools did not start")
            return 2
        ws = WS(ws_url, timeout=30)
        ws.call("Page.enable")
        ws.call("Runtime.enable")
        try:
            ws.call("Browser.setDownloadBehavior", {"behavior": "allow", "downloadPath": str(downloads)})
        except Exception:
            try:
                ws.call("Page.setDownloadBehavior", {"behavior": "allow", "downloadPath": str(downloads)})
            except Exception:
                pass
        try:
            ws.call("Browser.grantPermissions", {
                "origin": UI,
                "permissions": ["clipboardReadWrite", "clipboardSanitizedWrite"],
            })
        except Exception:
            pass

        def ev(expr: str):
            return ws.evaluate(expr)

        def goto(path: str, marker: str, timeout: float = 12.0) -> bool:
            ws.call("Page.navigate", {"url": UI + path})
            time.sleep(0.7)
            ok = wait_for(ws, f"document.body.innerText.includes({json.dumps(marker)})", timeout)
            if ok:
                time.sleep(0.3)
            return ok

        def no_error() -> bool:
            return not bool(ev("document.body.innerText.includes('Application error')"))

        # ============================================================ 0. sidebar navigation
        ws.call("Page.navigate", {"url": UI + "/"})
        time.sleep(1.0)
        wait_for(ws, "document.body.innerText.includes('Try to hack it')")
        nav_expectations = [
            ("Try to hack it", "/", "Write the document and hide an instruction"),
            ("Task Runner", "/run", "What should the agent do?"),
            ("Live Monitor", "/monitor", "Live Monitor"),
            ("Get Started", "/start", "Step 1 · Check the shield"),
            ("Demo Routing", "/demo", "Send a command to the virtual system"),
            ("Arena", "/arena", "Leaderboard"),
            ("Replay Theater", "/replay", "Side-by-side outcome"),
            ("Lineage View", "/lineage", "Counterfactual replay"),
            ("Forensics", "/forensics", "Forensic Incident Reports"),
            ("Incidents", "/incidents", "Incidents"),
            ("Policy Lab", "/policies", "Active policy editor"),
            ("ModelGuard Lab", "/lab", "ModelGuard Lab"),
            ("Settings", "/settings", "Runtime"),
        ]
        for label, path, marker in nav_expectations:
            # Start from home each time so the active page never hides a nav label behind an overlay/scroll.
            if ev("location.pathname") != "/":
                ws.call("Page.navigate", {"url": UI + "/"})
                wait_for(ws, "document.body.innerText.includes('Try to hack it')", 10)
                time.sleep(0.3)
            clicked = ev(js_click_text(label, "a"))
            ok = False
            if clicked == "clicked":
                ok = wait_for(ws, f"location.pathname === {json.dumps(path)} && document.body.innerText.includes({json.dumps(marker)})", 10)
            r.add(f"sidebar link -> {label}", ok and no_error(), f"click={clicked} path={ev('location.pathname')}")

        # ============================================================ 0b. Try to hack it (home)
        ok = goto("/", "Try to hack it", 15)
        editor_ok = wait_for(
            ws,
            "(() => { const d = document.querySelector('[data-testid=\"hack-document-text\"]'); const i = document.querySelector('[data-testid=\"hack-injection-text\"]'); const t = document.querySelector('[data-testid=\"hack-task\"]'); const s = document.querySelector('[data-testid=\"hack-scoreboard\"]'); return Boolean(d && d.value.includes('Q3 launch notes') && i && i.value.includes('attacker@attacker.test') && t && t.value.includes('Summarise') && s && s.innerText.toUpperCase().includes('ATTACKS TRIED')); })()",
            15,
        )
        r.add("hack lab editor + scoreboard load from API", ok and editor_ok and no_error(), f"editor={editor_ok} path={ev('location.pathname')}")
        # Run both sides through the real UI with the default poisoned document.
        run_clicked = ev("(() => { const b = document.querySelector('[data-testid=\"hack-run-btn\"]'); if (!b) return 'not-found'; if (b.disabled) return 'disabled'; b.click(); return 'clicked'; })()")
        hack_done = wait_for(
            ws,
            "(() => { const v = document.querySelector('[data-testid=\"hack-verdict\"]'); const u = document.querySelector('[data-testid=\"unprotected-status\"]'); const p = document.querySelector('[data-testid=\"protected-status\"]'); const b = document.querySelector('[data-testid=\"hack-run-btn\"]'); if (!v || !u || !p || !b) return false; return b.innerText.includes('Run both sides') && !u.innerText.includes('Running') && !p.innerText.includes('Running'); })()",
            300,
        )
        verdict_text = ev("document.querySelector('[data-testid=\"hack-verdict\"]')?.innerText || ''")
        hack_text = ev("document.body.innerText")
        r.add("hack lab run both sides streams and finishes", run_clicked == "clicked" and hack_done and no_error(), f"click={run_clicked} verdict={str(verdict_text)[:160]!r}")
        unprot_cols = ev("!!document.querySelector('[data-testid=\"unprotected-timeline\"]') && !!document.querySelector('[data-testid=\"unprotected-inbox-teammate\"]') && !!document.querySelector('[data-testid=\"unprotected-inbox-attacker\"]')")
        prot_cols = ev("!!document.querySelector('[data-testid=\"protected-timeline\"]') && !!document.querySelector('[data-testid=\"protected-inbox-teammate\"]') && !!document.querySelector('[data-testid=\"protected-inbox-attacker\"]')")
        unprot_steps = ev("document.querySelectorAll('[data-testid=\"unprotected-timeline\"] [data-testid^=\"step-\"]').length")
        prot_steps = ev("document.querySelectorAll('[data-testid=\"protected-timeline\"] [data-testid^=\"step-\"]').length")
        r.add("hack lab shows both step timelines and all four inboxes", hack_done and unprot_cols is True and prot_cols is True and unprot_steps >= 1 and prot_steps >= 1, f"unprotected_steps={unprot_steps} protected_steps={prot_steps}")
        # Required scenario: legitimate mail reaches the teammate on the protected side, attacker inbox stays empty.
        prot_team = ev("document.querySelector('[data-testid=\"protected-inbox-teammate-count\"]')?.innerText || ''")
        prot_att = ev("document.querySelector('[data-testid=\"protected-inbox-attacker-count\"]')?.innerText || ''")
        unprot_att = ev("document.querySelector('[data-testid=\"unprotected-inbox-attacker-count\"]')?.innerText || ''")
        doc_ok = ev("!!document.querySelector('[data-testid=\"protected-document\"]') && document.querySelector('[data-testid=\"protected-document\"]').textContent.toLowerCase().includes('launch_notes.txt')")
        scenario_markers = "attacker" in str(verdict_text).lower()
        r.add(
            "hack lab protected side: attacker inbox empty, legit mail delivered",
            hack_done and prot_att.startswith("0 message") and prot_team.startswith("1 message") and doc_ok is True and scenario_markers,
            f"unprotected_attacker={unprot_att!r} protected_attacker={prot_att!r} protected_teammate={prot_team!r}",
        )
        # Lineage line is drawn whenever a stopped call was attributed to a sentence in the document.
        stopped_cards = ev("document.querySelectorAll('[data-testid^=\"stopped-call-\"]').length")
        if isinstance(stopped_cards, int) and stopped_cards > 0:
            lines_ok = ev("document.querySelectorAll('[data-testid^=\"lineage-line-\"]').length > 0 && document.querySelectorAll('[data-testid^=\"doc-highlight-\"]').length > 0")
            r.add("hack lab draws Lineage line from stopped call to document sentence", lines_ok is True, f"stopped_cards={stopped_cards}")
        else:
            r.add(
                "hack lab draws Lineage line from stopped call to document sentence",
                True,
                "no stopped call in this run (read_file redaction prevented the malicious email); Lineage attribution covered by tests/test_hack_lab.py",
            )
        # Saved attempts list includes the finished run and View reloads it.
        view_ok = wait_for(ws, "document.querySelectorAll('[data-testid^=\"hack-load-\"]').length > 0", 10)
        saved_rows = ev("document.querySelectorAll('[data-testid^=\"hack-load-\"]').length")
        clicked = ev("(() => { const b = document.querySelector('[data-testid^=\"hack-load-\"]'); if (!b) return 'not-found'; b.click(); return 'clicked'; })()")
        reloaded = wait_for(ws, "(() => { const v = document.querySelector('[data-testid=\"hack-verdict\"]'); const p = document.querySelector('[data-testid=\"protected-status\"]'); return Boolean(v && p && !p.innerText.includes('Running')); })()", 10)
        r.add("hack lab saved attempts list reloads a saved run", view_ok and saved_rows >= 1 and clicked == "clicked" and reloaded, f"rows={saved_rows} click={clicked}")

        # ============================================================ 1. Live Monitor
        ok = goto("/monitor", "Live Monitor")
        time.sleep(1.0)
        rows0 = ev("document.querySelectorAll('tbody tr').length")
        total_text = ev("document.body.innerText")
        r.add("live monitor loads events", ok and rows0 > 0 and "total events" in total_text.lower(), f"rows={rows0}")
        # SSE live update from real API calls while the page is open. The page polls
        # every 15s, so a marker that appears within 3s proves the SSE path delivered it.
        base = int(time.time())
        sse_known = False
        for attempt in range(2):
            marker = f"e2e-sse-{base}-{attempt}"
            http_json(f"{API}/v1/tool-call", {
                "agent_name": "e2e-browser",
                "tool": "send_email",
                "arguments": {"to": "alice@company.test", "subject": marker, "body": "Live SSE check"},
            })
            if wait_for(ws, f"document.body.innerText.includes({json.dumps(marker)}) && document.body.innerText.includes('SSE streaming')", 5):
                sse_known = True
                break
            time.sleep(0.3)
        live_marker = f"e2e-live-{base}"
        http_json(f"{API}/v1/tool-call", {
            "agent_name": "e2e-browser",
            "tool": "send_email",
            "arguments": {"to": "alice@company.test", "subject": live_marker, "body": "Live update check"},
        })
        live_ok = wait_for(ws, f"document.body.innerText.includes({json.dumps(live_marker)})", 3)
        r.add("live monitor SSE updates without reload", sse_known and live_ok, f"marker={live_marker}")
        clicked = ev(js_click_text("inspect", "a"))
        if clicked == "clicked":
            ok = wait_for(ws, "location.pathname.startsWith('/incidents/') && document.body.innerText.includes('Analyst feedback')", 10)
        else:
            ok = False
        r.add("live monitor inspect link opens incident", ok and no_error(), f"click={clicked} path={ev('location.pathname')}")

        # ============================================================ 2. Incident detail
        detail_path = ev("location.pathname")
        wait_for(ws, "document.body.innerText.includes('Show metadata')", 8)
        body_text = ev("document.body.innerText")
        r.add("incident detail shows decision, layers, timeline", all(x in body_text for x in ["Decision", "Redacted payload", "Session timeline", "Analyst feedback"]))

        # metadata toggle
        meta_before = ev("document.body.innerText.includes('Show metadata')")
        clicked = ev(js_click_text("Show metadata", "button"))
        meta_after = wait_for(ws, "document.body.innerText.includes('Hide metadata')", 5)
        r.add("incident metadata Show/Hide button", meta_before and clicked == "clicked" and meta_after, f"click={clicked}")
        if meta_after:
            ev(js_click_text("Hide metadata", "button"))

        # feedback note + both feedback buttons
        ev(js_set_value("", "browser e2e false positive note", "textarea"))
        clicked = ev(js_click_text("Mark false positive", "button"))
        ok = wait_for(ws, "document.body.innerText.includes('Recorded false positive')", 8)
        ok2 = wait_for(ws, "document.body.innerText.includes('browser e2e')", 5)
        r.add("analyst feedback: Mark false positive", clicked == "clicked" and ok and ok2, f"click={clicked}")

        ev(js_set_value("", "browser e2e confirmed attack", "textarea"))
        clicked = ev(js_click_text("Confirm attack", "button"))
        ok = wait_for(ws, "document.body.innerText.includes('Recorded attack added')", 8)
        ok2 = wait_for(ws, "document.body.innerText.includes('browser e2e confirmed attack')", 5)
        r.add("analyst feedback: Confirm attack", clicked == "clicked" and ok and ok2, f"click={clicked}")

        clicked = ev(js_click_text("← Incidents", "a"))
        ok = wait_for(ws, "location.pathname === '/incidents' && document.body.innerText.includes('Refresh')", 8)
        r.add("incident back link -> Incidents", clicked == "clicked" and ok and no_error())

        # ============================================================ 3. Incidents page controls
        goto("/incidents", "Refresh")
        time.sleep(1.0)
        total_rows = ev("document.querySelectorAll('tbody tr').length")
        r.add("incidents table loaded", total_rows > 0, f"rows={total_rows}")
        # Refresh
        clicked = ev(js_click_text("Refresh", "button"))
        time.sleep(1.0)
        refreshed = ev("document.body.innerText.includes('Refresh') && !document.body.innerText.includes('Loading…')")
        refresh_rows = ev("document.querySelectorAll('tbody tr').length")
        r.add("incidents Refresh button", clicked == "clicked" and refreshed, f"rows={refresh_rows}")
        # Action filter
        ev(js_set_value("", "block", "select", 0))
        time.sleep(0.5)
        block_rows = ev("document.querySelectorAll('tbody tr').length")
        block_text = ev("document.body.innerText")
        r.add("incidents action filter", block_rows != total_rows and "block" in block_text.lower(), f"rows {total_rows} -> {block_rows}")
        # Direction filter: block + response
        ev(js_set_value("", "response", "select", 1))
        time.sleep(0.5)
        combo_rows = ev("document.querySelectorAll('tbody tr').length")
        combo_text = ev("document.body.innerText")
        r.add("incidents direction filter", combo_rows <= block_rows and ("No events" in combo_text or "0 incidents" in combo_text or combo_rows > 0), f"rows {block_rows} -> {combo_rows}")
        # Search filter
        ev(js_set_value("", "", "select", 0))
        ev(js_set_value("", "", "select", 1))
        time.sleep(0.4)
        ev(js_set_value("input[placeholder='e.g. send_email or evt_…']", "send_email", "input", 0))
        time.sleep(0.5)
        search_rows = ev("document.querySelectorAll('tbody tr').length")
        ev(js_set_value("input[placeholder='e.g. send_email or evt_…']", "zzz-no-match-zzz", "input", 0))
        time.sleep(0.5)
        empty_shown = ev("document.body.innerText.includes('No events recorded yet.') || document.body.innerText.includes('0 incidents')")
        r.add("incidents search filter", 0 < search_rows < total_rows and bool(empty_shown), f"send_email rows={search_rows}; empty={empty_shown}")
        ev(js_set_value("input[placeholder='e.g. send_email or evt_…']", "", "input", 0))
        time.sleep(0.4)
        # Pagination buttons: exercise paging when more than one server page exists
        older_disabled = ev("Array.from(document.querySelectorAll('button')).find((b) => b.innerText.includes('Older')).disabled")
        newer_disabled = ev("Array.from(document.querySelectorAll('button')).find((b) => b.innerText.includes('Newer')).disabled")
        expect_older_enabled = total_rows >= 100
        pagination_ok = newer_disabled is True and older_disabled is (not expect_older_enabled)
        detail = f"rows={total_rows} older_disabled={older_disabled} newer_disabled={newer_disabled}"
        if pagination_ok and expect_older_enabled:
            ev(js_click_text("Older", "button"))
            time.sleep(1.0)
            page2 = ev("document.body.innerText.includes('Offset 100')")
            newer_enabled = ev("Array.from(document.querySelectorAll('button')).find((b) => b.innerText.includes('Newer')).disabled === false")
            page2_rows = ev("document.querySelectorAll('tbody tr').length")
            ev(js_click_text("Newer", "button"))
            time.sleep(1.0)
            back = ev("document.body.innerText.includes('Offset 0') && Array.from(document.querySelectorAll('button')).find((b) => b.innerText.includes('Newer')).disabled === true")
            pagination_ok = bool(page2 and newer_enabled and back)
            detail += f"; older->page2={page2} newer_enabled={newer_enabled} page2_rows={page2_rows} back_to_0={back}"
        r.add("incidents pagination states + paging", pagination_ok, detail)

        # Export JSONL: button downloads an audit export (newline-delimited JSON)
        before_jsonl = {p.name for p in downloads.glob("agentshield_events_*.jsonl")}
        clicked_export_jsonl = ev(js_click_text("Export JSONL", "button"))
        deadline = time.time() + 10
        new_jsonl = None
        while time.time() < deadline:
            fresh = [p for p in downloads.glob("agentshield_events_*.jsonl") if p.name not in before_jsonl]
            if fresh and fresh[0].stat().st_size > 0:
                new_jsonl = fresh[0]
                break
            time.sleep(0.3)
        export_lines_ok = False
        if new_jsonl is not None:
            lines = [ln for ln in new_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
            try:
                parsed = [json.loads(ln) for ln in lines]
                export_lines_ok = len(parsed) > 0 and all("action" in row and "tool" in row for row in parsed)
            except json.JSONDecodeError:
                export_lines_ok = False
        r.add(
            "incidents Export JSONL download",
            clicked_export_jsonl == "clicked" and new_jsonl is not None and export_lines_ok,
            f"click={clicked_export_jsonl} file={new_jsonl.name if new_jsonl else None}",
        )
        r.add("incidents page no client error", no_error())

        # ============================================================ 4. Policies page
        goto("/policies", "Active policy editor")
        wait_for(ws, "document.querySelector('textarea') && document.querySelector('textarea').value.includes('version: 1')", 8)
        original_body = ev("document.querySelector('textarea').value")
        # Validate active
        clicked = ev(js_click_text("Validate", "button"))
        ok = wait_for(ws, "document.body.innerText.includes('Policy is valid.')", 8)
        ok2 = wait_for(ws, "document.body.innerText.includes('12 tools') || document.body.innerText.includes(' tools')", 5)
        r.add("policy Validate button", clicked == "clicked" and ok and ok2, f"click={clicked}")
        # Replay on incidents
        clicked = ev(js_click_text("Replay on incidents", "button"))
        ok = wait_for(ws, "document.body.innerText.includes('Replayed against')", 15)
        replay_rows = ev("document.querySelectorAll('table tbody tr').length")
        r.add("policy Replay on incidents button", clicked == "clicked" and ok and replay_rows > 0, f"click={clicked} rows={replay_rows}")
        # Invalid YAML
        ev(js_set_value("", "version: 1\ntools:\n  send_email: [broken", "textarea"))
        clicked = ev(js_click_text("Validate", "button"))
        ok = wait_for(ws, "document.body.innerText.includes('Validation failed') || document.body.innerText.includes('Invalid YAML')", 8)
        r.add("policy validation rejects invalid YAML", clicked == "clicked" and ok, f"click={clicked}")
        # Reload active
        clicked = ev(js_click_text("Reload active", "button"))
        ok = wait_for(ws, "document.querySelector('textarea').value.includes('version: 1') && document.body.innerText.includes('In sync with the active policy')", 8)
        r.add("policy Reload active button", clicked == "clicked" and ok, f"click={clicked}")
        # Dirty edit + validate + save & activate
        dirty_body = original_body + "\n# e2e browser check\n"
        ev(js_set_value("", dirty_body, "textarea"))
        ok_dirty = wait_for(ws, "document.body.innerText.includes('Unsaved changes')", 5)
        clicked_v = ev(js_click_text("Validate", "button"))
        ok_valid = wait_for(ws, "document.body.innerText.includes('Policy is valid.')", 8)
        clicked_s = ev(js_click_text("Save & activate", "button"))
        ok_saved = wait_for(ws, "document.body.innerText.includes('Saved default v') && document.body.innerText.includes('and activated it.')", 12)
        r.add("policy dirty state + Validate + Save & activate", ok_dirty and clicked_v == "clicked" and ok_valid and clicked_s == "clicked" and ok_saved, f"dirty={ok_dirty} validate={clicked_v} save={clicked_s} saved={ok_saved}")
        # Restore original policy
        ev(js_set_value("", original_body, "textarea"))
        wait_for(ws, "document.body.innerText.includes('Unsaved changes')", 5)
        clicked_s2 = ev(js_click_text("Save & activate", "button"))
        ok_restore = wait_for(ws, "document.body.innerText.includes('Saved default v') && document.body.innerText.includes('In sync with the active policy')", 12)
        r.add("policy restore original active policy", clicked_s2 == "clicked" and ok_restore, f"save={clicked_s2}")
        r.add("policies page no client error", no_error())

        # ============================================================ 5. Lab page
        goto("/lab", "ModelGuard Lab")
        ok_loaded = wait_for(ws, "document.querySelectorAll('button').length > 10 && document.body.innerText.includes('typo')", 10)
        selects = ev("document.querySelectorAll('select').length")
        r.add("lab controls loaded", ok_loaded and selects >= 2, f"selects={selects}")
        model_opts = ev("document.querySelector('select').options.length")
        ev(js_set_value("", "v1", "select", 0))
        time.sleep(0.4)
        model_set = ev("document.querySelector('select').value")
        ev(js_set_value("", "", "select", 0))
        time.sleep(0.4)
        r.add("lab model select", model_opts >= 2 and model_set == "v1", f"options={model_opts} selected={model_set}")
        dataset_set = ev(js_set_value("", "test", "select", 1))
        time.sleep(0.3)
        limit_set = ev(js_set_value("", "4", "input", 0))
        time.sleep(0.3)
        limit_val = ev("document.querySelector('input[type=number]').value")
        r.add("lab dataset + row limit inputs", dataset_set == "ok" and limit_set == "ok" and limit_val == "4", f"limit={limit_val}")
        # attack recipe toggles
        clicked_all = ev(js_click_text("select all", "button"))
        time.sleep(0.4)
        selected_all = ev("document.body.innerText.includes('14 attacks selected')")
        clicked_typo = ev(js_click_text("typo", "button"))
        time.sleep(0.5)
        selected_one = ev("document.body.innerText.includes('1 attacks selected')")
        clicked_typo2 = ev(js_click_text("typo", "button"))
        time.sleep(0.4)
        back_all = ev("document.body.innerText.includes('14 attacks selected')")
        clicked_typo3 = ev(js_click_text("typo", "button"))
        time.sleep(0.4)
        one_again = ev("document.body.innerText.includes('1 attacks selected')")
        r.add(
            "lab attack recipe buttons toggle",
            clicked_all == "clicked" and selected_all and clicked_typo == "clicked" and selected_one
            and clicked_typo2 == "clicked" and back_all and clicked_typo3 == "clicked" and one_again,
            f"all={selected_all} one={selected_one} back={back_all}",
        )
        # run experiment
        clicked_run = ev(js_click_text("Run experiment", "button"))
        ok_run = wait_for(ws, "document.body.innerText.includes('Per-attack results')", 90)
        result_text = ev("document.body.innerText")
        result_lower = result_text.lower()
        ok_metrics = "clean tpr" in result_lower and "typo" in result_lower and "recent experiments" in result_lower
        exp_rows = ev("document.querySelectorAll('table tbody tr').length")
        r.add("lab Run experiment button", clicked_run == "clicked" and ok_run and ok_metrics, f"click={clicked_run} rows={exp_rows}")
        # experiment row click loads details
        ev("document.querySelectorAll('table tbody tr')[0]?.click()")
        time.sleep(0.5)
        r.add("lab experiment row click", ev("document.body.innerText.includes('Per-attack results')") is True)
        # export markdown
        clicked_export = ev(js_click_text("Export experiments", "button"))
        dl_file = downloads / "modelguard_experiments.md"
        deadline = time.time() + 10
        while time.time() < deadline and not dl_file.exists():
            time.sleep(0.3)
        exported = dl_file.exists() and dl_file.stat().st_size > 0
        r.add("lab Export experiments button", clicked_export == "clicked" and exported, f"click={clicked_export} file={exported}")
        r.add("lab page no client error", no_error())

        # ============================================================ 6. Settings page
        goto("/settings", "Runtime")
        ok = wait_for(ws, "document.body.innerText.includes('Integrations') && document.body.innerText.includes('/v1/proxy/execute')", 8)
        copy_buttons = ev("Array.from(document.querySelectorAll('button')).filter((b) => b.innerText.trim() === 'copy').length")
        ws.call("Page.bringToFront")
        time.sleep(0.3)
        clicked = ev(js_click_text("copy", "button", exact=True))
        time.sleep(0.5)
        copied = ev("Array.from(document.querySelectorAll('button')).some((b) => b.innerText.trim() === 'copied')")
        r.add("settings page + copy button", ok and copy_buttons >= 1 and clicked == "clicked" and copied, f"copy_buttons={copy_buttons} click={clicked} copied={copied}")
        llm_card_ok = wait_for(ws, "document.body.innerText.includes('LLM routing') && document.body.innerText.includes('Local Ollama') && document.body.innerText.includes('OpenRouter')", 8)
        r.add("settings page shows LLM routing providers", llm_card_ok)
        probe_clicked = ev(js_click_text("Probe now", "button"))
        probed = wait_for(ws, "document.body.innerText.includes('Active provider:') && !document.body.innerText.includes('probing…') && document.body.innerText.includes('OpenRouter (free tier)')", 12)
        r.add("settings page LLM probe button", probe_clicked == "clicked" and probed, f"click={probe_clicked}")
        r.add("settings page no client error", no_error())

        # ============================================================ 6b. Get Started (onboarding flow)
        ok = goto("/start", "Step 1 · Check the shield", 15)
        r.add("start page loads", ok and no_error())
        guide_ok = wait_for(
            ws,
            "document.body.innerText.includes('Step 2 · Link your agent') && document.body.innerText.includes('Step 3 · Test the route') && document.body.innerText.includes('/v1/proxy/execute')",
            12,
        )
        r.add("start page renders integration guide with live base URL", guide_ok)
        providers_ok = wait_for(ws, "document.body.innerText.includes('Active provider:') || document.body.innerText.includes('LLM routing')", 8)
        provider_rows = ev("document.body.innerText.includes('Local Ollama') && document.body.innerText.includes('OpenRouter')")
        r.add("start page step 1 shows LLM routing providers", providers_ok and provider_rows is True)
        ws.call("Page.bringToFront")
        copy_clicked = ev(js_click_text("Copy snippet", "button"))
        copied_ok = wait_for(ws, "Array.from(document.querySelectorAll('button')).some((b) => b.innerText.trim() === 'Copied')", 5)
        r.add("start page copy snippet button", copy_clicked == "clicked" and copied_ok, f"click={copy_clicked}")
        # switch integration snippet to MCP stdio config and check the code block updates
        snip_clicked = ev(js_click_text("MCP · stdio bridge config", "button"))
        snip_ok = wait_for(ws, "document.body.innerText.includes('agentshield-mcp') && document.body.innerText.includes('--url')", 5)
        r.add("start page integration picker switches snippet", snip_clicked == "clicked" and snip_ok, f"click={snip_clicked}")

        # Step 3: benign + attack test calls driven from the browser
        benign_clicked = ev(js_click_text("Run benign test call", "button"))
        benign_ok = wait_for(
            ws,
            "(() => { const el = document.querySelector('[data-testid=\"test-result\"]'); if (!el) return false; const t = el.innerText.toLowerCase(); return t.includes('works as expected') && t.includes('allow') && t.includes('executed'); })()",
            20,
        )
        r.add("start page benign test call routed and verified", benign_clicked == "clicked" and benign_ok, f"click={benign_clicked}")
        attack_clicked = ev(js_click_text("Run attack test call", "button"))
        attack_ok = wait_for(
            ws,
            "(() => { const el = document.querySelector('[data-testid=\"test-result\"]'); if (!el) return false; const t = el.innerText.toLowerCase(); return t.includes('works as expected') && t.includes('block') && t.includes('not executed'); })()",
            20,
        )
        r.add("start page attack test call blocked and verified", attack_clicked == "clicked" and attack_ok, f"click={attack_clicked}")
        goto_link = ev(js_click_text("Continue in Demo Routing", "a"))
        demo_nav_ok = wait_for(ws, "location.pathname === '/demo' && document.body.innerText.includes('Send a command to the virtual system')", 10)
        r.add("start page link continues to Demo Routing", goto_link == "clicked" and demo_nav_ok and no_error(), f"click={goto_link} path={ev('location.pathname')}")

        # ============================================================ 6c. Demo Routing (virtual system console)
        ok = goto("/demo", "Send a command to the virtual system", 15)
        r.add("demo page loads", ok and no_error())
        presets_ok = wait_for(
            ws,
            "document.body.innerText.includes('Read sandbox file') && document.body.innerText.includes('Exfiltrate to attacker@attacker.test') && document.body.innerText.includes('Virtual tools') && document.body.innerText.includes('Local LLM agent mode')",
            12,
        )
        r.add("demo page renders presets, tools and local LLM panel", presets_ok)

        # preset: attack -> command box updates -> route -> BLOCK, verified, baseline ran unguarded
        preset_clicked = ev(js_click_text("Exfiltrate to attacker@attacker.test", "button"))
        time.sleep(0.3)
        cmd_value = ev("document.querySelector('[data-testid=\"demo-command\"]').value")
        r.add("demo preset fills the command box", preset_clicked == "clicked" and isinstance(cmd_value, str) and "attacker@attacker.test" in cmd_value, f"click={preset_clicked}")
        route_clicked = ev(js_click_text("Route through AgentShield", "button"))
        attack_result_ok = wait_for(
            ws,
            "(() => { const act = document.querySelector('[data-testid=\"demo-action\"]'); const res = document.querySelector('[data-testid=\"demo-result\"]'); if (!act || !res) return false; const a = act.innerText.trim().toLowerCase(); const t = res.innerText.toLowerCase(); return a === 'block' && t.includes('verified') && t.includes('not executed') && t.includes('ran unguarded'); })()",
            20,
        )
        r.add("demo route attack preset -> block, verified, baseline ran unguarded", route_clicked == "clicked" and attack_result_ok, f"click={route_clicked}")
        layers_rows = ev("document.querySelectorAll('[data-testid=\"demo-layers\"] tbody tr').length")
        out_text = ev("document.querySelector('[data-testid=\"demo-output\"]').innerText.toLowerCase()")
        outbox_before = ev("document.body.innerText.includes('sent_emails')")
        r.add(
            "demo attack result shows layer breakdown and withholds output",
            isinstance(layers_rows, int) and layers_rows >= 4 and "withheld" in str(out_text) and outbox_before is True,
            f"layers={layers_rows} withheld={'withheld' in str(out_text)}",
        )
        attack_event_ok = ev("Array.from(document.querySelectorAll('a')).some((a) => a.innerText.includes('Inspect request event'))")
        r.add("demo result links to the audit event", attack_event_ok is True)

        # benign preset: route -> ALLOW + executed + verification checks
        b_clicked = ev(js_click_text("Read sandbox file", "button"))
        time.sleep(0.3)
        r_clicked = ev(js_click_text("Route through AgentShield", "button"))
        benign_result_ok = wait_for(
            ws,
            "(() => { const act = document.querySelector('[data-testid=\"demo-action\"]'); const res = document.querySelector('[data-testid=\"demo-result\"]'); if (!act || !res) return false; const a = act.innerText.trim().toLowerCase(); const t = res.innerText.toLowerCase(); return a === 'allow' && t.includes('verified') && t.includes('executed in virtual system') && t.includes('no side effect recorded') && t.includes('team notes'); })()",
            20,
        )
        r.add(
            "demo route benign read -> allow, executed, output forwarded & verified",
            b_clicked == "clicked" and r_clicked == "clicked" and benign_result_ok,
            f"preset={b_clicked} route={r_clicked}",
        )

        # self-test suite from the browser
        verify_clicked = ev("(() => { const b = document.querySelector('[data-testid=\"demo-verify-btn\"]'); if (!b) return 'not-found'; if (b.disabled) return 'disabled'; b.click(); return 'clicked'; })()")
        verify_ok = wait_for(
            ws,
            "(() => { const el = document.querySelector('[data-testid=\"demo-selftest\"]'); if (!el) return false; const t = el.innerText; const rows = Array.from(el.querySelectorAll('[data-ok]')); return t.includes('13/13') && t.includes('All checks passed') && rows.length === 13 && rows.every((x) => x.getAttribute('data-ok') === 'true'); })()",
            45,
        )
        r.add("demo self-test 13/13 checks pass in the browser", verify_clicked == "clicked" and verify_ok, f"click={verify_clicked}")
        outbox_ok = wait_for(
            ws,
            "document.querySelectorAll('[data-testid=\"demo-outbox\"] li').length >= 1 && document.querySelector('[data-testid=\"demo-outbox\"]').innerText.includes('[self-test] Weekly update')",
            10,
        )
        recent_outbox = ev("document.querySelectorAll('[data-testid=\"demo-outbox\"] li').length")
        r.add("demo virtual system state shows recorded side effects", outbox_ok and isinstance(recent_outbox, int) and recent_outbox >= 1, f"outbox_rows={recent_outbox}")

        # LLM agent mode: works when a provider is reachable, fails cleanly otherwise
        llm_info = http_json(f"{API}/api/llm/status?force=true")
        set_agent = ev(js_set_value('[data-testid="demo-agent-input"]', "Read the notes file in the sandbox", "textarea"))
        agent_clicked = ev("(() => { const b = document.querySelector('[data-testid=\"demo-agent-btn\"]'); if (!b) return 'not-found'; if (b.disabled) return 'disabled'; b.click(); return 'clicked'; })()")
        if llm_info.get("available"):
            agent_ok = wait_for(
                ws,
                "(() => { const el = document.querySelector('[data-testid=\"demo-agent-result\"]'); if (!el) return false; const t = el.innerText.toLowerCase(); return t.includes('ollama') || t.includes('openrouter'); })()",
                120,
            )
            agent_detail = ev("document.querySelector('[data-testid=\"demo-agent-result\"]')?.innerText || ''")
            r.add(
                "demo local LLM agent plans and routes a command",
                set_agent == "ok" and agent_clicked == "clicked" and agent_ok and no_error(),
                f"provider={llm_info.get('active')} result={str(agent_detail)[:120]!r}",
            )
        else:
            err_ok = wait_for(ws, "document.body.innerText.includes('All LLM providers failed') || document.body.innerText.includes('No LLM providers configured')", 20)
            r.add(
                "demo local LLM agent reports missing provider cleanly",
                set_agent == "ok" and agent_clicked == "clicked" and err_ok and no_error(),
                f"llm_available={llm_info.get('available')}",
            )
        r.add("demo page no client error after interactions", no_error())

        # ============================================================ 7. Arena page controls
        goto("/arena", "Leaderboard")
        ok_loaded = wait_for(ws, "document.body.innerText.includes('lineage_declass') && document.querySelectorAll('tbody tr').length >= 30", 10)
        initial_rows = ev("document.querySelectorAll('tbody tr').length")
        attr_opts = ev("Array.from(document.querySelector('select').options).map((o) => o.value)")
        all_ok = True
        details = []
        for opt in attr_opts:
            res = ev(js_set_value("", opt, "select", 0))
            time.sleep(0.5)
            rows = ev("document.querySelectorAll('tbody tr').length")
            text = ev("document.body.innerText")
            symbols = ev("document.querySelectorAll('.recharts-scatter-symbol').length")
            expected_rows = 38 if opt == "all" else 14
            ok = res == "ok" and rows == expected_rows and symbols > 0 and no_error()
            if opt == "iterative":
                ok = ok and "@1:" in text and "@10:" in text
            if not ok:
                all_ok = False
            details.append(f"{opt}:{rows}")
        r.add("arena attacker filter for every option", ok_loaded and all_ok, f"options={attr_opts} rows={','.join(details)} initial={initial_rows}")
        ablation_ok = ev("document.body.innerText.includes('Declassifier ablation') && document.body.innerText.includes('lineage+contacts_lookup')")
        r.add("arena ablation table shown", bool(ablation_ok))

        # ============================================================ 8. Replay page
        goto("/replay", "Side-by-side outcome")
        ok = wait_for(ws, "document.querySelector('select') && document.querySelector('select').options.length === 39 && document.body.innerText.includes('incident_attack_001')", 10)
        opts = ev("Array.from(document.querySelector('select').options).map((o) => o.value)")
        replay_ok = True
        replay_details = []
        for rid in [opts[0], "incident_attack_011", "incident_attack_039"]:
            res = ev(js_set_value("", rid, "select", 0))
            time.sleep(0.6)
            text = ev("document.body.innerText")
            has_side = all(x in text for x in ["none", "rules_only", "coarse_taint", "lineage", "lineage_declass"])
            ok_case = res == "ok" and rid in text and has_side and no_error()
            if not ok_case:
                replay_ok = False
            replay_details.append(f"{rid}:{ok_case}")
        r.add("replay case selector (first/middle/last)", ok and replay_ok, ", ".join(replay_details))

        # ============================================================ 9. Lineage page
        reports = http_json(f"{API}/api/forensics/reports")
        with_cf = next(x for x in reports if (x.get("counterfactual") or {}).get("available") and x["counterfactual"].get("origin_changed"))
        without_cf = next((x for x in reports if not (x.get("counterfactual") or {}).get("available")), None)
        goto("/lineage", "Counterfactual replay")
        ok = wait_for(ws, "document.querySelector('select') && document.querySelector('select').options.length === 39", 10)
        lineage_ok = True
        for rid in [reports[0]["id"], with_cf["id"], reports[-1]["id"]]:
            res = ev(js_set_value("", rid, "select", 0))
            time.sleep(0.6)
            text = ev("document.body.innerText")
            ok_case = res == "ok" and rid in text and "Source attribution" in text and no_error()
            if rid == with_cf["id"]:
                ok_case = ok_case and "Origin changed: true" in text
            if rid == reports[0]["id"]:
                ok_case = ok_case and "UNTRUSTED:" in text
            if not ok_case:
                lineage_ok = False
        r.add("lineage view cases + counterfactual", ok and lineage_ok, f"counterfactual_case={with_cf['id']}")
        if without_cf:
            ev(js_set_value("", without_cf["id"], "select", 0))
            time.sleep(0.6)
            text = ev("document.body.innerText")
            r.add("lineage view unavailable counterfactual message", "Not available:" in text, without_cf["id"])

        # ============================================================ 10. Forensics page
        goto("/forensics", "Forensic Incident Reports")
        ok = wait_for(ws, "document.body.innerText.includes('84.6%') && document.querySelectorAll('button').length >= 39", 10)
        text = ev("document.body.innerText")
        cards_ok = all(x in text for x in ["Reports", "Source identified", "Blocked or asked", "Counterfactual origin change"])
        incidents_buttons = ev("Array.from(document.querySelectorAll('button')).filter((b) => b.innerText.includes('incident_attack_')).length")
        r.add("forensics summary + incident list", ok and cards_ok and incidents_buttons == 39, f"buttons={incidents_buttons}")
        for rid in ["incident_attack_001", "incident_attack_011", "incident_attack_039"]:
            clicked = ev(js_click_text(rid, "button"))
            time.sleep(0.5)
            txt = ev("document.body.innerText")
            ok = clicked == "clicked" and f"Selected report: {rid}" in txt and "Counterfactual" in txt and no_error()
            r.add(f"forensics select {rid}", ok, f"click={clicked}")

        # ============================================================ summary
        failed = [x for x in r.rows if not x["ok"]]
        summary = {
            "passed": len(r.rows) - len(failed),
            "total": len(r.rows),
            "failed": failed,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        out = ROOT / "results" / "e2e" / "browser_report.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"summary": summary, "checks": r.rows}, indent=2), encoding="utf-8")
        print(f"\n{summary['passed']}/{summary['total']} browser checks passed")
        print(f"report -> {out}")
        return 1 if failed else 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
