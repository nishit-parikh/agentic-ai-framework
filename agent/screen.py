"""tools that see the page as a screen.

screenshot() saves the 1024 x 640 viewport as screen-001.png, screen-002.png, ... in AGENT_SCREENS (default
05-web-and-screen-tools/screens/ next to agent/), with a numbered mark drawn on each link, button and textbox, and returns
{screen, width, height, dialog, marks: [{n, role, name, x, y}]}, where x, y is the centre of the mark in pixels.

click_at(x, y) clicks that pixel with the mouse, as a person would: whatever is on top there gets the click, so
while a dialog covers the page the click lands on the dialog. It returns {x, y, hit, changed, url}: hit is the
link, button, textbox or dialog under the pixel (or null), and changed says whether the url, the page text or
the dialog differs after the click. Focus alone is not a change.

type_keys(text) types into the element that has the focus and returns {typed, focus}.

The tools share task 1's browser, so the page is opened with open_page and the allowed origin holds here too.
"""
import glob
import os
import re
import time

from . import browser

WIDTH, HEIGHT = 1024, 640
MAX_KEYS = 1000
NAV_WAIT_MS = 250  # how long after a click to look for a navigation that it started
DEFAULT_SCREENS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "05-web-and-screen-tools", "screens")

_watch = {"navs": 0, "loads": 0, "page": None}

# Runs in the page: the role and name of what is at a pixel, the nearest link, button, textbox or dialog.
_HIT_JS = """([x, y]) => {
  const clean = s => (s || "").replace(/\\s+/g, " ").trim();
  const roleOf = el => {
    const r = el.getAttribute && el.getAttribute("role");
    if (["link", "button", "textbox", "dialog", "alertdialog"].includes(r)) return r === "alertdialog" ? "dialog" : r;
    const tag = el.tagName ? el.tagName.toLowerCase() : "";
    if (tag === "a" && el.hasAttribute("href")) return "link";
    if (tag === "button") return "button";
    if (tag === "textarea") return "textbox";
    if (tag === "dialog") return "dialog";
    if (tag === "input") {
      const t = (el.getAttribute("type") || "text").toLowerCase();
      if (["submit", "button", "reset", "image"].includes(t)) return "button";
      if (t !== "hidden" && t !== "checkbox" && t !== "radio") return "textbox";
    }
    return null;
  };
  const nameOf = el => {
    let n = clean(el.getAttribute("aria-label"));
    if (n) return n;
    if ((el.tagName === "INPUT" || el.tagName === "TEXTAREA") && el.labels && el.labels.length) {
      const label = el.labels[0].cloneNode(true);
      label.querySelectorAll("input, textarea, select").forEach(x => x.remove());
      return clean(label.textContent);
    }
    if (el.tagName === "INPUT") return clean(el.value || el.getAttribute("placeholder"));
    return clean(el.innerText || el.textContent).slice(0, 80);
  };
  let el = x === null ? document.activeElement : document.elementFromPoint(x, y);
  if (x === null && (!el || el === document.body || el === document.documentElement)) return null;
  for (; el && el.nodeType === 1; el = el.parentElement) {
    const role = roleOf(el);
    if (role) return `${role} "${nameOf(el)}"`;
  }
  return null;
}"""

_STATE_JS = """() => {
  const d = [...document.querySelectorAll("[role=dialog], [role=alertdialog], dialog[open]")]
    .filter(e => e.getClientRects().length > 0).map(e => e.getAttribute("aria-label") || "dialog");
  return {url: location.href, text: document.body ? document.body.innerText : "", dialog: d.join("|")};
}"""

# Draws a numbered label on each mark, for the screenshot only; pointer-events: none, removed right after.
_DRAW_JS = """(marks) => {
  const layer = document.createElement("div");
  layer.id = "agent-marks";
  layer.style.cssText = "position:fixed;inset:0;pointer-events:none;z-index:2147483647";
  for (const m of marks) {
    const box = document.createElement("div");
    box.style.cssText = `position:fixed;left:${m.left}px;top:${m.top}px;width:${m.w}px;height:${m.h}px;` +
      "outline:2px solid #e4007c;box-sizing:border-box";
    const tag = document.createElement("div");
    tag.textContent = m.n;
    tag.style.cssText = `position:fixed;left:${Math.max(0, m.left - 2)}px;top:${Math.max(0, m.top - 14)}px;` +
      "background:#e4007c;color:#fff;font:bold 11px/13px sans-serif;padding:0 3px;border-radius:2px";
    layer.append(box, tag);
  }
  document.documentElement.append(layer);
}"""

# The box of every element that browser.view() tagged, in viewport pixels.
_BOXES_JS = """() => [...document.querySelectorAll("[data-srt-ref]")].map(el => {
  const r = el.getBoundingClientRect();
  return {ref: el.getAttribute("data-srt-ref"), left: r.left, top: r.top, w: r.width, h: r.height};
})"""


class ScreenError(browser.BrowserError):
    """A screen tool could not do what was asked."""


def _open_page():
    if not browser.opened():
        raise ScreenError("no page is open: call open_page first")
    return browser.page()


def _watching(p):
    """Count main-frame navigations and loads on p, so a click can tell whether it started one."""
    if _watch["page"] is p:
        return
    _watch.update(navs=0, loads=0, page=p)

    def on_request(req):
        if req.is_navigation_request() and req.frame == p.main_frame:
            _watch["navs"] += 1

    def on_load(_):
        _watch["loads"] += 1

    p.on("request", on_request)
    p.on("load", on_load)


def _state(p):
    for _ in range(3):  # a navigation can destroy the context while it is read; read again after it loads
        try:
            return p.evaluate(_STATE_JS)
        except Exception:
            browser._settle(p)
    return {"url": p.url, "text": "", "dialog": ""}


def _screens_dir():
    d = os.environ.get("AGENT_SCREENS", "").strip() or DEFAULT_SCREENS
    os.makedirs(d, exist_ok=True)
    return os.path.abspath(d)


def _next_file(d):
    used = [int(m.group(1)) for f in glob.glob(os.path.join(d, "screen-*.png"))
            if (m := re.fullmatch(r"screen-(\d+)\.png", os.path.basename(f)))]
    return os.path.join(d, f"screen-{max(used, default=0) + 1:03d}.png")


def _whole(v, name, limit):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise ScreenError(f"{name} must be a whole number of pixels, not {v!r}")
    if isinstance(v, float) and not v.is_integer():
        raise ScreenError(f"{name} must be a whole number of pixels, not {v}; use a mark's x and y")
    v = int(v)
    if not 0 <= v < limit:
        raise ScreenError(f"{name} = {v} is off the screen: {name} goes from 0 to {limit - 1}")
    return v


# ---------------------------------------------------------------- the tools

def screenshot():
    """Save the screen with its marks and return {screen, width, height, dialog, marks}."""
    p = _open_page()
    v = browser.view(p)  # tags the links, buttons and textboxes, and names the dialog
    names = {e["ref"]: e for e in v["elements"]}
    marks, drawn = [], []
    for b in p.evaluate(_BOXES_JS):
        e = names.get(b["ref"])
        x, y = round(b["left"] + b["w"] / 2), round(b["top"] + b["h"] / 2)
        if e is None or b["w"] <= 0 or b["h"] <= 0 or not (0 <= x < WIDTH and 0 <= y < HEIGHT):
            continue  # off the screen: the model cannot click it until the page scrolls
        n = len(marks) + 1
        marks.append({"n": n, "role": e["role"], "name": e["name"], "x": x, "y": y})
        drawn.append({**b, "n": n})
    path = _next_file(_screens_dir())
    p.evaluate(_DRAW_JS, drawn)
    try:
        p.screenshot(path=path, full_page=False)
    finally:
        p.evaluate("() => document.getElementById('agent-marks')?.remove()")
    return {"screen": path, "width": WIDTH, "height": HEIGHT, "dialog": v["dialog"], "marks": marks}


def click_at(x, y):
    """Click the pixel (x, y) and return {x, y, hit, changed, url}."""
    x, y = _whole(x, "x", WIDTH), _whole(y, "y", HEIGHT)
    p = _open_page()
    _watching(p)
    before = _state(p)
    hit = p.evaluate(_HIT_JS, [x, y])
    navs, loads = _watch["navs"], _watch["loads"]
    p.mouse.click(x, y)
    deadline = time.monotonic() + NAV_WAIT_MS / 1000
    while time.monotonic() < deadline and _watch["navs"] == navs:
        p.wait_for_timeout(25)
    if _watch["navs"] > navs:  # the click started a navigation: wait for the new page's load
        deadline = time.monotonic() + browser.TIMEOUT_MS / 1000
        while time.monotonic() < deadline and _watch["loads"] == loads:
            p.wait_for_timeout(25)
        browser._settle(p)
    browser.check_landing(p)
    after = _state(p)
    changed = any(before[k] != after[k] for k in ("url", "text", "dialog"))
    return {"x": x, "y": y, "hit": hit, "changed": changed, "url": after["url"]}


def type_keys(text):
    """Type text into the focused element and return {typed, focus}; with no focus nothing is typed."""
    if not isinstance(text, str):
        raise ScreenError("text must be a string")
    if len(text) > MAX_KEYS:
        raise ScreenError(f"text is {len(text)} characters; type at most {MAX_KEYS} at a time")
    p = _open_page()
    focus = p.evaluate(_HIT_JS, [None, None])
    if focus is None:
        return {"typed": "", "focus": None}
    p.keyboard.type(text)
    return {"typed": text, "focus": focus}


SCREENSHOT = {
    "name": "screenshot",
    "description": ("Take a screenshot of the open page (1024 x 640 pixels) and save it as a PNG. Returns its file, "
                    "the dialog that covers the page (or null), and marks: each link, button and textbox on the "
                    "screen with a number n, its role and name, and x, y, the centre of the mark in pixels. "
                    "Open a page with open_page first."),
    "parameters": {"type": "object", "properties": {}, "additionalProperties": False},
    "fn": screenshot,
    "clip": False,  # a handful of marks, well under the clip, which would cut the JSON
}

CLICK_AT = {
    "name": "click_at",
    "description": ("Click the mouse at pixel x, y of the screen (whole numbers, x 0-1023, y 0-639), such as the "
                    "centre of a mark from the latest screenshot. Returns hit, what was under the pointer, and "
                    "changed, whether the page changed. A dialog over the page takes every click until it is "
                    "answered; click a textbox to focus it before type_keys."),
    "parameters": {"type": "object",
                   "properties": {"x": {"type": "integer", "description": "Pixels from the left, 0-1023"},
                                  "y": {"type": "integer", "description": "Pixels from the top, 0-639"}},
                   "required": ["x", "y"], "additionalProperties": False},
    "fn": click_at,
    "clip": False,
}

TYPE_KEYS = {
    "name": "type_keys",
    "description": ("Type text with the keyboard into the element that has the focus (click a textbox first) and "
                    "return focus, the element that got the keys, or null when nothing had the focus and nothing "
                    "was typed. It does not submit a form."),
    "parameters": {"type": "object",
                   "properties": {"text": {"type": "string", "description": "The text to type"}},
                   "required": ["text"], "additionalProperties": False},
    "fn": type_keys,
    "clip": False,
}
