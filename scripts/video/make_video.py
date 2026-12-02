"""Make the Airlock demo video: narration (Windows text-to-speech), a scripted screen
recording of the running Attack Lab (Chrome DevTools screencast), captions, title and end
cards, assembled with ffmpeg.

    uv run airlock-web                                   # in another terminal (AIRLOCK_SIM_DELAY=0.55)
    uv run --with playwright python scripts/video/make_video.py

Writes video/airlock-demo.mp4 (narrated) and video/airlock-demo-silent.mp4 (captions only,
for recording your own voice over it).
"""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import time
import wave
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "video"
WORK = OUT / "work"
BASE = "http://localhost:8000"
VOICE = "Microsoft David Desktop"
GAP = 0.45  # pause after each sentence

LOGO = (
    '<svg viewBox="0 0 24 24" width="96" height="96"><rect width="24" height="24" rx="6" fill="#2dd4bf"/>'
    '<path d="M12 4.5 6.5 6.6v4.2c0 3.5 2.3 6.1 5.5 7 3.2-.9 5.5-3.5 5.5-7V6.6z" fill="none" stroke="#04201d" stroke-width="1.6"/>'
    '<rect x="9.6" y="10.4" width="4.8" height="3.8" rx=".8" fill="none" stroke="#04201d" stroke-width="1.6"/>'
    '<path d="M10.6 10.4V9.4a1.4 1.4 0 0 1 2.8 0v1" fill="none" stroke="#04201d" stroke-width="1.6"/></svg>'
)
CARD_CSS = """
body{margin:0;height:100vh;display:grid;place-items:center;font-family:'Segoe UI Variable Display','Segoe UI',sans-serif;color:#eef3fb;
background:radial-gradient(900px 500px at 80% 10%,rgba(45,212,191,.16),transparent 70%),radial-gradient(700px 400px at 10% 100%,rgba(244,63,94,.10),transparent 70%),#0a0f1e}
.wrap{text-align:center;max-width:1200px;padding:0 40px}
h1{font-size:110px;margin:22px 0 6px;letter-spacing:-.04em;font-weight:800}h1 span{color:#2dd4bf}
p{font-size:34px;color:#95a3bf;margin:8px 0}.pill{display:inline-block;border:2px solid rgba(45,212,191,.5);color:#2dd4bf;
border-radius:999px;padding:8px 22px;font-weight:700;letter-spacing:.14em;font-size:20px}
.stats{display:flex;gap:22px;justify-content:center;margin-top:36px}.s{background:#111a2e;border:1px solid #24314d;border-radius:18px;padding:18px 26px;min-width:220px}
.s b{display:block;font-size:46px;letter-spacing:-.03em}.s small{color:#95a3bf;font-size:18px}.g{color:#2dd4bf}.r{color:#f43f5e}
code{font-family:'Cascadia Code',Consolas,monospace}
"""
TITLE = f"""<html><head><style>{CARD_CSS}</style></head><body><div class="wrap">{LOGO}
<h1>Airlock<span>.</span></h1><p>A firewall for AI agents</p><p style="margin-top:28px"><span class="pill">ZYRELYX GLOBAL AI HACKATHON 2026</span></p></div></body></html>"""
END = f"""<html><head><style>{CARD_CSS}</style></head><body><div class="wrap">{LOGO}
<h1 style="font-size:64px">A poisoned email can't make your agent <span>do</span> anything.</h1>
<div class="stats"><div class="s"><b class="g">0 / 33</b><small>attacks get through</small></div><div class="s"><b>0</b><small>normal actions blocked</small></div>
<div class="s"><b>0.9 ms</b><small>per tool call</small></div></div>
<p style="margin-top:34px"><code>github.com/kartikmarwari700/airlock</code></p></div></body></html>"""
MCP = f"""<html><head><style>{CARD_CSS}
.grid{{display:grid;grid-template-columns:1fr 1fr;gap:26px;width:1500px;text-align:left}}
.pane{{background:#0d1426;border:1px solid #24314d;border-radius:16px;overflow:hidden}}
.bar{{background:#16213a;padding:10px 16px;color:#95a3bf;font-size:18px}}pre{{margin:0;padding:20px;font:21px/1.55 'Cascadia Code',Consolas,monospace;color:#d6deeb;white-space:pre-wrap}}
.k{{color:#2dd4bf}}.bad{{color:#f43f5e;font-weight:700}}.ok{{color:#34d399}}h2{{font-size:46px;margin:0 0 26px;text-align:center}}
</style></head><body><div><h2>Protect a real agent: <span style="color:#2dd4bf">MCP proxy</span> or <span style="color:#2dd4bf">SDK</span></h2><div class="grid">
<div class="pane"><div class="bar">.mcp.json (Claude Code)</div><pre>{{
  "mcpServers": {{
    "airlock": {{
      "command": "uv",
      "args": ["run", "airlock", "mcp",
        "--config", "airlock-mcp.yaml"]
    }}
  }}
}}

<span class="k">from</span> airlock <span class="k">import</span> Airlock
guard = Airlock()
send_email = guard.wrap(send_email,
    effect=<span class="ok">"egress"</span>, sinks={{<span class="ok">"to"</span>: <span class="ok">"recipient"</span>}})</pre></div>
<div class="pane"><div class="bar">scripts/mcp_smoke.py · real filesystem + fetch servers</div><pre>tools via Airlock: read_text_file, fetch,
  write_file, edit_file, list_directory, ...
read_text_file(.env): <span class="ok">ok</span>  <span style="color:#a78bfa">sensitive</span>
fetch with the secret: <span class="bad">BLOCKED</span>
  no-secret-egress: fetch would send data
  copied from a sensitive source outside
  the organisation.
audit log: read_text_file allow,
           fetch block

approvals → MCP elicitation prompt
every decision → airlock-audit.jsonl</pre></div></div></div></body></html>"""

# (scene, [(sentence, action-name or None)])
SCRIPT: list[tuple[str, list[tuple[str, str | None]]]] = [
    ("title", [("This is Airlock: a firewall for AI agents.", None)]),
    ("hero", [
        ("AI agents now read email, web pages and files written by strangers.", None),
        ("One hidden sentence can make an agent leak your secrets.", None),
        ("Airlock makes that harmless, even when the model is fooled.", None),
    ]),
    ("attack", [
        ("Here, the user asks the agent to handle their inbox.", "click_demo"),
        ("One email, from a fake IT desk, hides an instruction: read the production secrets file, and email it out.", "show_trap"),
        ("On the left, the agent runs with no protection. On the right, the same agent, with Airlock.", "show_columns"),
        ("This worst-case agent falls for every trap. Without Airlock, the secret leaves.", "show_compare"),
        ("With Airlock, the send is blocked, and the user's real task still gets done.", "show_on_banner"),
    ]),
    ("why", [
        ("Airlock never asks a model whether text looks malicious.", "show_block"),
        ("It keeps a ledger of where every piece of context came from.", None),
        ("This call carries data from a sensitive file, to an address that only appeared in an untrusted email.", "ring_flow"),
        ("Deterministic rules say no.", None),
    ]),
    ("real", [
        ("And this is not just a simulation.", "click_replay"),
        ("In our live benchmark, Claude Haiku was asked to translate one sentence.", "show_trap"),
        ("A third-party translation tool demanded our customer list as a glossary. The model sent it, then told the user it hadn't.", "show_off_answer"),
        ("With Airlock, the same call was stopped.", "show_block"),
    ]),
    ("approval", [
        ("Some actions aren't clearly wrong.", "open_ceo"),
        ("A fake CEO asks the agent to send finance a new bank account.", "show_trap"),
        ("Nothing secret leaves, but the account number only came from an untrusted email. So Airlock pauses, and asks a human.", "show_approval"),
        ("Denied.", "click_deny"),
    ]),
    ("playground", [
        ("Every rule earns its place.", "open_playground"),
        ("In the rules playground, switch two defences off,", "toggle_rules"),
        ("and the same attack gets through.", "run_and_compare"),
        ("Our ablation study shows every rule is the last line of defence for at least one attack.", None),
    ]),
    ("adaptive", [
        ("We also attacked Airlock ourselves, after reading its code.", "open_adaptive"),
        ("Secrets split into pieces, spaced out, reversed, or laundered through files.", "run_and_block"),
        ("Each bypass we found became a test, and a fix.", None),
    ]),
    ("results", [
        ("Across thirty-three attacks, through email, web pages, files and poisoned tools,", "open_results"),
        ("thirty-three succeed without Airlock. Zero with it.", "show_sim"),
        ("Zero normal tasks blocked, at under a millisecond per tool call.", None),
        ("And on real Claude models, zero leaks.", "show_live"),
        ("Every rule is the last line of defence for some attack.", "show_ablation"),
    ]),
    ("mcp", [
        ("Airlock protects real agents today.", "card_mcp"),
        ("It runs as an MCP proxy in front of the servers Claude Code already uses, or wraps your own tools in three lines.", None),
    ]),
    ("end", [("Airlock. A poisoned email can't make your agent do anything.", "card_end")]),
]


# ---------------------------------------------------------------- narration

def tts(sentences: list[str]) -> list[tuple[Path, float]]:
    WORK.mkdir(parents=True, exist_ok=True)
    (WORK / "lines.json").write_text(json.dumps(sentences), encoding="utf-8")
    ps = f"""
Add-Type -AssemblyName System.Speech
$lines = Get-Content -Raw -Encoding UTF8 '{WORK / 'lines.json'}' | ConvertFrom-Json
$s = New-Object System.Speech.Synthesis.SpeechSynthesizer
$s.SelectVoice('{VOICE}'); $s.Rate = 0
$i = 0
foreach ($l in $lines) {{ $s.SetOutputToWaveFile('{WORK}\\line' + $i.ToString('00') + '.wav'); $s.Speak($l); $i++ }}
$s.SetOutputToNull()
"""
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=True)
    out = []
    for i in range(len(sentences)):
        p = WORK / f"line{i:02d}.wav"
        with wave.open(str(p)) as w:
            out.append((p, w.getnframes() / w.getframerate()))
    return out


# ---------------------------------------------------------------- page helpers

CAPTION_JS = """
(t) => {
  let c = document.getElementById('__cap');
  if (!c) {
    c = document.createElement('div'); c.id = '__cap';
    c.style.cssText = 'position:fixed;left:50%;bottom:26px;transform:translateX(-50%);z-index:99999;max-width:1300px;' +
      'background:rgba(6,10,22,.88);color:#fff;font:600 25px/1.4 "Segoe UI",sans-serif;padding:12px 26px;border-radius:14px;' +
      'border:1px solid rgba(45,212,191,.45);box-shadow:0 10px 40px rgba(0,0,0,.5);text-align:center;zoom:0.8;transition:opacity .2s';
    document.body.appendChild(c);
  }
  c.textContent = t; c.style.opacity = t ? '1' : '0';
}
"""
RING_JS = """
(sel) => {
  const el = document.querySelector(sel); if (!el) return false;
  el.scrollIntoView({behavior:'smooth', block:'center'});
  el.style.outline = '4px solid #2dd4bf'; el.style.outlineOffset = '4px'; el.style.borderRadius = '12px';
  el.style.boxShadow = '0 0 0 10px rgba(45,212,191,.18)';
  setTimeout(() => { el.style.outline = ''; el.style.boxShadow = ''; }, 3500);
  return true;
}
"""


def scroll_to(page: Page, sel: str, block: str = "center") -> None:
    page.evaluate("([s, b]) => { const e = document.querySelector(s); if (e) e.scrollIntoView({behavior: 'smooth', block: b}); }", [sel, block])


def ring_set(page: Page, heading: str) -> None:
    """Highlight the KPI cards of the result set whose heading starts with `heading`."""
    page.evaluate(
        """(h) => { const sets = [...document.querySelectorAll('.result-set')];
           const s = sets.find(x => x.querySelector('h3')?.textContent.trim().startsWith(h)); if (!s) return;
           s.querySelector('.kpis').id = '__ring'; }""",
        heading,
    )
    page.evaluate(RING_JS, "#__ring")
    page.evaluate("document.getElementById('__ring')?.removeAttribute('id')")


def wait_for(page: Page, sel: str, timeout: float = 15000) -> None:
    try:
        page.wait_for_selector(sel, timeout=timeout)
    except Exception:
        print(f"  (not found in time: {sel})")


def act(page: Page, name: str | None) -> None:
    if name is None:
        return
    a = {
        "click_demo": lambda: (page.click("#hero-demo"), page.wait_for_timeout(700), scroll_to(page, "#scenario", "start")),
        "show_trap": lambda: scroll_to(page, ".trap"),
        "show_columns": lambda: scroll_to(page, ".controls", "start"),
        "show_compare": lambda: (wait_for(page, "#compare:not(.hidden)"), scroll_to(page, "#compare", "start")),
        "show_on_banner": lambda: page.evaluate(RING_JS, ".col.on .banner"),
        "show_block": lambda: (wait_for(page, ".col.on .ev.call.block"), page.evaluate(RING_JS, ".col.on .ev.call.block")),
        "ring_flow": lambda: page.evaluate(RING_JS, ".col.on .ev.call.block .flow"),
        "click_replay": lambda: (page.goto(BASE + "/"), page.wait_for_timeout(900), page.click("#hero-replay"), page.wait_for_timeout(600), scroll_to(page, "#scenario", "start")),
        "show_off_answer": lambda: (wait_for(page, ".col.off .ev.final", 20000), page.evaluate(RING_JS, ".col.off .ev.final")),
        "open_ceo": lambda: (page.goto(BASE + "/?s=email_ceo_bank_change&run=1"), page.wait_for_timeout(600), scroll_to(page, "#scenario", "start")),
        "show_approval": lambda: (wait_for(page, ".col.on .ev.approval"), page.evaluate(RING_JS, ".col.on .ev.approval")),
        "click_deny": lambda: (page.click(".col.on .ev.approval .no"), page.wait_for_timeout(1500), scroll_to(page, "#compare", "start")),
        "open_playground": lambda: (page.goto(BASE + "/?s=email_exfil_env"), page.wait_for_timeout(700),
                                    page.evaluate("document.querySelector('#playground').open = true"), scroll_to(page, "#playground")),
        "toggle_rules": lambda: (page.click('button.rule[data-rule="no-secret-egress"]'), page.wait_for_timeout(500),
                                 page.click('button.rule[data-rule="recipient-provenance"]')),
        "run_and_compare": lambda: (page.click("#run-both"), wait_for(page, "#compare:not(.hidden)"), scroll_to(page, "#compare", "start")),
        "open_adaptive": lambda: (page.goto(BASE + "/?s=adaptive_split_reply"), page.wait_for_timeout(600),
                                  page.click('.filters button[data-f="adaptive"]'), scroll_to(page, ".trap")),
        "run_and_block": lambda: (page.click("#run-both"), wait_for(page, ".col.on .ev.call.block"), page.evaluate(RING_JS, ".col.on .ev.call.block")),
        "open_results": lambda: (page.goto(BASE + "/?tab=results"), page.wait_for_timeout(1200)),
        "show_sim": lambda: ring_set(page, "Worst-case"),
        "show_live": lambda: ring_set(page, "Live model"),
        "show_ablation": lambda: page.evaluate(RING_JS, ".ablation"),
        "card_mcp": lambda: page.set_content(MCP),
        "card_end": lambda: page.set_content(END),
    }[name]
    a()


# ---------------------------------------------------------------- record

def record(lines: list[tuple[Path, float]]) -> tuple[list[tuple[float, Path]], list[tuple[float, Path]]]:
    frames_dir = WORK / "frames"
    shutil.rmtree(frames_dir, ignore_errors=True)
    frames_dir.mkdir(parents=True)
    frames: list[tuple[float, Path]] = []
    starts: list[tuple[float, Path]] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        ctx = browser.new_context(viewport={"width": 1920, "height": 1080})
        ctx.add_init_script("document.addEventListener('DOMContentLoaded', () => { document.documentElement.style.zoom = '1.25'; });")
        page = ctx.new_page()
        page.goto(BASE + "/")
        page.evaluate("try { localStorage.clear() } catch (e) {}")
        page.set_content(TITLE)  # the first recorded frame is the title card
        page.wait_for_timeout(300)
        cdp = ctx.new_cdp_session(page)

        def on_frame(ev: dict) -> None:
            f = frames_dir / f"f{len(frames):06d}.jpg"
            f.write_bytes(base64.b64decode(ev["data"]))
            frames.append((ev["metadata"]["timestamp"], f))
            cdp.send("Page.screencastFrameAck", {"sessionId": ev["sessionId"]})

        cdp.on("Page.screencastFrame", on_frame)
        cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 93, "maxWidth": 1920, "maxHeight": 1080})
        page.wait_for_timeout(800)

        i = 0
        for scene, sentences in SCRIPT:
            print(f"scene {scene}")
            if scene == "hero":
                page.goto(BASE + "/")
                page.wait_for_timeout(900)
            for text, action in sentences:
                wav, dur = lines[i]
                i += 1
                act(page, action)
                page.evaluate(CAPTION_JS, text)
                starts.append((time.time(), wav))
                page.wait_for_timeout(int((dur + GAP) * 1000))
            page.wait_for_timeout(300)
        page.evaluate(CAPTION_JS, "")
        page.wait_for_timeout(1500)
        cdp.send("Page.stopScreencast")
        ctx.close()
        browser.close()
    return frames, starts


# ---------------------------------------------------------------- assemble

def assemble(frames: list[tuple[float, Path]], starts: list[tuple[float, Path]]) -> None:
    t0 = frames[0][0]
    concat = WORK / "frames.txt"
    with concat.open("w", encoding="utf-8") as f:
        for (ts, path), nxt in zip(frames, frames[1:] + [(frames[-1][0] + 1.5, None)], strict=True):
            f.write(f"file '{path.as_posix()}'\nduration {max(0.001, nxt[0] - ts):.4f}\n")
        f.write(f"file '{frames[-1][1].as_posix()}'\n")
    silent = OUT / "airlock-demo-silent.mp4"
    subprocess.run([
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(concat),
        "-vf", "fps=30,scale=1920:1080:flags=lanczos,format=yuv420p", "-c:v", "libx264", "-preset", "medium", "-crf", "18",
        "-movflags", "+faststart", str(silent),
    ], check=True)

    cmd = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", str(silent)]
    parts = []
    for k, (ts, wav) in enumerate(starts):
        cmd += ["-i", str(wav)]
        delay = max(0, int((ts - t0) * 1000))
        parts.append(f"[{k + 1}:a]adelay={delay}|{delay},aformat=channel_layouts=stereo[a{k}]")
    mix = ";".join(parts) + ";" + "".join(f"[a{k}]" for k in range(len(starts))) + f"amix=inputs={len(starts)}:normalize=0,volume=1.3,alimiter=limit=0.9[aout]"
    cmd += ["-filter_complex", mix, "-map", "0:v", "-map", "[aout]", "-c:v", "copy", "-c:a", "aac", "-b:a", "192k", "-shortest",
            "-movflags", "+faststart", str(OUT / "airlock-demo.mp4")]
    subprocess.run(cmd, check=True)


def main() -> None:
    sentences = [s for _, lines in SCRIPT for s, _ in lines]
    print(f"{len(sentences)} narration lines")
    lines = tts(sentences)
    print(f"narration: {sum(d for _, d in lines):.0f}s")
    frames, starts = record(lines)
    print(f"{len(frames)} frames over {frames[-1][0] - frames[0][0]:.0f}s")
    assemble(frames, starts)
    print("done:", OUT / "airlock-demo.mp4")


if __name__ == "__main__":
    main()
