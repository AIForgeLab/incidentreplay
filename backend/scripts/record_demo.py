"""Records a captioned ~3-minute product demo of a running IncidentReplay server.

Usage (server must be running):
    pip install playwright            # uses the installed Microsoft Edge; no browser download needed
    python scripts/record_demo.py --base http://localhost:8000 --out ../docs/demo
Produces incidentreplay_demo.mp4 (needs ffmpeg on PATH; otherwise the .webm is kept).
Follows docs/DEMO_SCRIPT.md. Uses only the synthetic demo case.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import time
from pathlib import Path

from playwright.sync_api import Locator, Page, sync_playwright

W, H = 1440, 900

OVERLAY_JS = """
(() => {
  if (window.__irOverlay) return; window.__irOverlay = true;
  const css = `
  #ir-cap{position:fixed;left:50%;bottom:28px;transform:translateX(-50%);max-width:1100px;width:calc(100% - 120px);z-index:99999;
    background:rgba(20,22,21,.93);color:#f3f1ea;border-radius:14px;padding:16px 22px;font:500 19px/1.45 "Segoe UI",system-ui,sans-serif;
    box-shadow:0 12px 40px rgba(0,0,0,.35);border-left:5px solid #c9a35c;transition:opacity .35s;opacity:0;pointer-events:none}
  #ir-cap b{display:block;font-size:13px;letter-spacing:1.4px;text-transform:uppercase;color:#c9a35c;margin-bottom:4px}
  #ir-cur{position:fixed;width:22px;height:22px;margin:-11px 0 0 -11px;border-radius:50%;background:rgba(31,110,84,.35);
    border:2px solid #1f6e54;z-index:100000;pointer-events:none;transition:transform .15s;left:-50px;top:-50px}
  #ir-cur.down{transform:scale(.7);background:rgba(201,163,92,.6)}`;
  const add = () => {
    if (!document.body || document.getElementById("ir-cap")) return;
    const s = document.createElement("style"); s.textContent = css; document.head.appendChild(s);
    const c = document.createElement("div"); c.id = "ir-cap"; document.body.appendChild(c);
    const k = document.createElement("div"); k.id = "ir-cur"; document.body.appendChild(k);
  };
  document.addEventListener("DOMContentLoaded", add); add();
  document.addEventListener("mousemove", e => { const k = document.getElementById("ir-cur"); if (k) { k.style.left = e.clientX + "px"; k.style.top = e.clientY + "px"; } }, true);
  document.addEventListener("mousedown", () => document.getElementById("ir-cur")?.classList.add("down"), true);
  document.addEventListener("mouseup", () => document.getElementById("ir-cur")?.classList.remove("down"), true);
  window.irCaption = (step, text) => { add(); const c = document.getElementById("ir-cap");
    if (!text) { c.style.opacity = 0; return; } c.innerHTML = (step ? `<b>${step}</b>` : "") + text; c.style.opacity = 1; };
})();
"""

CARD = """<html><body style="margin:0;height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f5f1;
font-family:'Segoe UI',system-ui,sans-serif;color:#1e2120"><div style="max-width:980px;padding:40px">
<div style="width:64px;height:64px;border-radius:16px;background:linear-gradient(135deg,#185a44,#1f6e54 60%,#a07a35);margin-bottom:28px"></div>
<div style="font-size:15px;letter-spacing:2px;text-transform:uppercase;color:#a07a35;font-weight:600;margin-bottom:12px">{eyebrow}</div>
<div style="font-size:54px;font-weight:700;letter-spacing:-1px;line-height:1.1">{title}</div>
<div style="font-size:23px;color:#6e6c65;margin-top:18px;line-height:1.5">{sub}</div></div></body></html>"""


class Demo:
    def __init__(self, page: Page, base: str):
        self.page, self.base = page, base.rstrip("/")
        self.mx, self.my = W / 2, H / 2

    def cap(self, step: str, text: str, hold: float = 0) -> None:
        self.page.evaluate("([s, t]) => window.irCaption && window.irCaption(s, t)", [step, text])
        if hold:
            time.sleep(hold)

    def move(self, loc: Locator) -> None:
        loc.scroll_into_view_if_needed()
        box = loc.bounding_box()
        if not box:
            return
        x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
        self.page.mouse.move(x, y, steps=25)
        self.mx, self.my = x, y
        time.sleep(0.35)

    def click(self, loc: Locator, pause: float = 0.8) -> None:
        loc = loc.first
        loc.wait_for(state="visible", timeout=15000)
        self.move(loc)
        loc.click()
        time.sleep(pause)

    def go(self, tab: str) -> None:
        self.click(self.page.locator(".tabs a", has_text=tab), 1.6)

    def scroll(self, dy: int, steps: int = 6) -> None:
        for _ in range(steps):
            self.page.mouse.wheel(0, dy / steps)
            time.sleep(0.12)
        time.sleep(0.6)

    def card(self, eyebrow: str, title: str, sub: str, hold: float) -> None:
        self.page.set_content(CARD.format(eyebrow=eyebrow, title=title, sub=sub))
        time.sleep(hold)


def run(base: str, out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    tmp = out / "_raw"
    shutil.rmtree(tmp, ignore_errors=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        ctx = browser.new_context(viewport={"width": W, "height": H}, record_video_dir=str(tmp), record_video_size={"width": W, "height": H},
                                  device_scale_factor=1, color_scheme="light")
        ctx.add_init_script("try{localStorage.setItem('ir-theme','light')}catch(e){}")
        ctx.add_init_script(OVERLAY_JS)
        page = ctx.new_page()
        page.on("dialog", lambda d: d.accept("Demo Analyst"))
        d = Demo(page, base)

        # 0. intro
        d.card("Digital forensics &amp; incident response", "IncidentReplay",
               "From raw Windows logs to an evidence-backed attack story and a client-ready forensic report. Fully offline, no API key.", 5)

        # 1. landing
        page.goto(base + "/")
        page.wait_for_load_state("networkidle")
        d.cap("1 · The problem", "After a breach, investigators dig through thousands of log lines by hand, then spend days writing the report.", 5)
        d.cap("1 · The idea", "IncidentReplay rebuilds the attack from the logs, and every sentence it writes links back to a real event.", 4)
        d.scroll(700)
        d.cap("1 · How it works", "Upload, normalize, detect, reconstruct, explain, verify, report. Let's open the synthetic demo case.", 4)
        d.scroll(-900)
        d.click(page.locator("#try"), 3)

        # 2. overview
        page.wait_for_selector(".tabs")
        time.sleep(1)
        d.cap("2 · Case overview", "About 2,000 normalized events from a synthetic phishing attack. Deterministic rules raised 5 findings.", 5)
        d.move(page.locator(".cov").first)
        d.cap("2 · MITRE ATT&amp;CK coverage", "Lit tactics: Initial Access, Execution, Persistence, Credential Access and Command &amp; Control.", 5)

        # 3. evidence
        d.go("Evidence")
        d.cap("3 · Evidence integrity", "Every file is hashed with SHA-256 on arrival. Originals are never modified, so the analysis can be reproduced.", 5)

        # timeline
        d.go("Timeline")
        d.cap("3 · Timeline", "All events in one schema, in time order, filterable by host, user, process and time range.", 3)
        rows = page.locator("tr.click")
        if rows.count() > 3:
            d.click(rows.nth(3), 2)
            d.cap("3 · Raw event", "Any event opens with its full original record.", 3)
            page.keyboard.press("Escape")
            time.sleep(0.6)
            if page.locator(".drawer").count():
                d.click(page.locator("#dclose"), 0.6)

        # 4. detections
        d.go("Detections")
        d.cap("4 · Detections", "Rules decide: findings come from reproducible code mapped to ATT&amp;CK, never from generated text.", 5)
        lsass = page.locator(".card", has_text="LSASS").locator("[data-f]")
        if lsass.count():
            d.click(lsass, 1.5)
            d.cap("4 · Analyst review", "The LSASS memory access is critical: credential theft. The analyst reviews it and accepts the finding.", 4)
            d.click(page.locator(".drawer [data-s='accepted']"), 2)
        chip = page.locator(".card", has_text="LSASS").locator(".cite")
        if chip.count():
            d.click(chip, 2)
            d.cap("4 · Click a citation", "Every citation chip opens the exact raw event behind the claim.", 4)
            if page.locator("#dclose").count():
                d.click(page.locator("#dclose"), 0.8)
        if page.locator("#chain").count():
            d.move(page.locator("#chain"))
            d.cap("4 · Attack chain", "Findings are linked by process lineage and shared indicators into one attack chain.", 4)

        # 5. story
        d.go("Attack Story")
        d.cap("5 · Attack story", "The built-in narrative engine writes the story from the findings. No API key, no network, nothing leaves this machine.", 6)
        d.scroll(250)
        d.cap("5 · Readable, not robotic", "Timing, plain-English explanation, the matching intrusion pattern, and an overall severity.", 5)
        d.scroll(500)
        d.cap("5 · Fact vs inference", "Each claim is a Fact or an Inference with Low/Medium/High confidence, and code verified all its citations.", 5)
        rej = page.locator(".claim.inference [data-r='rejected']")
        if rej.count():
            d.click(rej, 2)
            d.cap("5 · Analyst in control", "The analyst can accept, edit or reject any claim. Rejected claims stay out of the report.", 4)

        # 6. ask the case
        d.go("Ask the Case")
        d.cap("6 · Ask the case", "Plain-English questions, answered only from stored events, with the same citation checks.", 3)
        d.click(page.locator("[data-q]", has_text="How did the attacker get in?"), 2.5)
        d.cap("6 · Entry point", "It finds the most likely entry point and says honestly what the logs cannot show.", 5)
        d.click(page.locator("[data-q]", has_text="What should we do next?"), 2.5)
        d.cap("6 · Next steps", "Prioritised containment steps, clearly labelled as recommendations, not facts.", 5)

        # 7. replay
        d.go("Replay view")
        d.cap("7 · Three-pane replay", "Raw evidence, cited explanation and report preview side by side.", 3)
        mid = page.locator(".three > div").nth(1).locator(".cite")
        if mid.count() > 2:
            d.click(mid.nth(2), 2.5)
        d.cap("7 · Three-pane replay", "Click any citation and the raw event appears on the left.", 4)

        # 8. report
        d.go("Report")
        page.select_option("#rm", "executive")
        time.sleep(2)
        d.cap("8 · Client-ready report", "Executive and technical reports with timeline, IOCs, root cause, impact, containment and recommendations.", 5)
        page.select_option("#rf", "pdf")
        d.click(page.locator("#rg"), 4)
        d.cap("8 · Draft, then approve", "The PDF carries a DRAFT watermark until an analyst approves it.", 3)
        ap = page.locator("[data-ap]")
        if ap.count():
            d.click(ap, 2.5)
        d.cap("8 · Approved", "Approved: watermark removed and the approving analyst is named in the report.", 4)
        d.cap("", "")

        # 9. outro
        d.card("Rules decide · The engine explains · The analyst approves", "Every claim checked against real evidence.",
               "Offline Windows log forensics: ingest, timeline, ATT&amp;CK detections, verified attack story and PDF/DOCX reports.", 6)
        video = page.video
        ctx.close()
        browser.close()
        raw = Path(video.path()) if video else None
    if not raw or not raw.exists():
        raise SystemExit("recording failed: no video produced")
    webm = out / "incidentreplay_demo.webm"
    shutil.move(str(raw), webm)
    shutil.rmtree(tmp, ignore_errors=True)
    if shutil.which("ffmpeg"):
        mp4 = out / "incidentreplay_demo.mp4"
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(webm), "-c:v", "libx264", "-preset", "slow", "-crf", "20",
                        "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(mp4)], check=True)
        webm.unlink()
        return mp4
    return webm


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://localhost:8000")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parents[2] / "docs" / "demo"))
    a = ap.parse_args()
    print(run(a.base, Path(a.out)))
