"""browser tools that see a page by its structure.

open_page(url), click(ref) and type_text(ref, text) drive one Chromium page through Playwright and return a
page view: a JSON object with exactly url, title, dialog, elements and text. Each element is {ref, role, name},
plus value for a textbox; refs are e1, e2, ... in document order and are renumbered on every view, so a ref is
only good for the latest view.

The browser may only reach one origin, read from AGENT_BROWSER_ORIGIN on every call (unset or empty means
http://127.0.0.1:8705, the console's default): open_page refuses any
other address, and a route on the context aborts every request (a link, a redirect, a script) that leaves it.

The browser starts on the first call, headless unless AGENT_HEADED=1, and is closed when Python exits.
Task 2's screen tools share the same page through page() and allowed().
"""
import atexit
import json
import os
import urllib.parse

DEFAULT_ORIGIN = "http://127.0.0.1:8705"   # the console's own port, when AGENT_BROWSER_ORIGIN is unset
TEXT_CHARS = 2000      # the page text in a view is cut here, so a view stays well under the loop's clip
MAX_ELEMENTS = 80
TIMEOUT_MS = 10000

_pw = None       # the Playwright driver
_browser = None
_page = None
_opened = False  # True once open_page has loaded a page


class BrowserError(Exception):
    """The browser tool could not do what was asked; the loop reports it to the model as error: ..."""


# ---------------------------------------------------------------- the allowed origin

def _origin_of(url):
    """(scheme, host, port) of an http(s) URL, or None when it is not one or carries a user name."""
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port
    except ValueError:
        return None
    if u.scheme not in ("http", "https") or not u.hostname or u.username is not None or "@" in u.netloc:
        return None
    return u.scheme, u.hostname.lower(), port or (443 if u.scheme == "https" else 80)


def origin():
    """The allowed origin from AGENT_BROWSER_ORIGIN, read now: DEFAULT_ORIGIN when it is unset or empty,
    BrowserError when it is set to something that is not an origin."""
    raw = os.environ.get("AGENT_BROWSER_ORIGIN", "").strip() or DEFAULT_ORIGIN
    o = _origin_of(raw)
    if o is None:
        raise BrowserError(f"AGENT_BROWSER_ORIGIN is not an origin: {raw!r}; use an address such as {DEFAULT_ORIGIN}")
    return o


def allowed(url):
    """True when url is on the allowed origin: the same scheme, host and port, and no user name."""
    o = _origin_of(url)
    return o is not None and o == origin()


def _shown(o):
    scheme, host, port = o
    return f"{scheme}://{host}:{port}"


# ---------------------------------------------------------------- the browser

def _route(route):
    try:
        ok = allowed(route.request.url)
    except BrowserError:
        ok = False
    if ok or route.request.url.startswith(("about:", "data:")):
        route.continue_()
    else:
        route.abort("blockedbyclient")


def page():
    """The one page, starting the browser on the first call."""
    global _pw, _browser, _page
    if _page is not None and not _page.is_closed():
        return _page
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise BrowserError("Playwright is not installed: pip install -r 05-web-and-screen-tools/requirements.txt") from None
    if _pw is None:
        _pw = sync_playwright().start()
        atexit.register(close)
    if _browser is None:
        _browser = _pw.chromium.launch(headless=os.environ.get("AGENT_HEADED") != "1")
    context = _browser.new_context(viewport={"width": 1024, "height": 640}, device_scale_factor=1)
    context.route("**/*", _route)
    _page = context.new_page()
    _page.set_default_timeout(TIMEOUT_MS)
    return _page


def close():
    """Close the page, the browser and the driver; safe to call twice."""
    global _pw, _browser, _page, _opened
    for thing in (_browser, _pw):
        try:
            if thing is _pw and thing is not None:
                thing.stop()
            elif thing is not None:
                thing.close()
        except Exception:
            pass
    _pw = _browser = _page = None
    _opened = False


def opened():
    """True once open_page has loaded a page on the allowed origin (task 2's tools need one)."""
    return _opened and _page is not None and not _page.is_closed()


def check_landing(p):
    """Public name for _check_landing, for the screen tools."""
    _check_landing(p)


def _settle(p):
    try:
        p.wait_for_load_state("load", timeout=TIMEOUT_MS)
    except Exception:
        pass


def _check_landing(p):
    """After a load or a click, refuse a page that ended up off the allowed origin."""
    global _opened
    if not allowed(p.url):
        try:
            p.goto("about:blank")
        except Exception:
            pass
        _opened = False
        raise BrowserError("the page left the allowed origin; open a page on " + _shown(origin()))


# ---------------------------------------------------------------- the page view

# Runs in the page: tags every visible link, button and textbox with data-srt-ref and returns the view.
_VIEW_JS = """([maxElements, textChars]) => {
  const clean = s => (s || "").replace(/\\s+/g, " ").trim();
  const visible = el => {
    if (el.closest("[hidden], [aria-hidden=true]")) return false;
    const st = getComputedStyle(el);
    if (st.visibility === "hidden" || st.display === "none") return false;
    return el.getClientRects().length > 0;
  };
  const roleOf = el => {
    const r = el.getAttribute("role");
    if (r === "link" || r === "button" || r === "textbox") return r;
    const tag = el.tagName.toLowerCase();
    if (tag === "a" && el.hasAttribute("href")) return "link";
    if (tag === "button") return "button";
    if (tag === "textarea") return "textbox";
    if (tag === "input") {
      const t = (el.getAttribute("type") || "text").toLowerCase();
      if (["submit", "button", "reset", "image"].includes(t)) return "button";
      if (["text", "search", "email", "url", "tel", "password", "number", ""].includes(t)) return "textbox";
    }
    return null;
  };
  const nameOf = el => {
    let n = clean(el.getAttribute("aria-label"));
    if (n) return n;
    const by = el.getAttribute("aria-labelledby");
    if (by) {
      n = clean(by.split(/\\s+/).map(id => (document.getElementById(id) || {}).textContent || "").join(" "));
      if (n) return n;
    }
    if (el.tagName === "INPUT" || el.tagName === "TEXTAREA") {
      if (el.labels && el.labels.length) {
        const label = el.labels[0].cloneNode(true);
        label.querySelectorAll("input, textarea, select").forEach(x => x.remove());
        n = clean(label.textContent);
        if (n) return n;
      }
      if (["submit", "button", "reset"].includes((el.type || "").toLowerCase())) return clean(el.value);
      return clean(el.getAttribute("placeholder") || el.getAttribute("title"));
    }
    return clean(el.innerText || el.textContent) || clean(el.getAttribute("title"));
  };
  document.querySelectorAll("[data-srt-ref]").forEach(el => el.removeAttribute("data-srt-ref"));
  const elements = [];
  for (const el of document.querySelectorAll("a, button, input, textarea, [role=link], [role=button], [role=textbox]")) {
    if (elements.length >= maxElements) break;
    const role = roleOf(el);
    if (!role || el.disabled || !visible(el)) continue;
    const ref = "e" + (elements.length + 1);
    el.setAttribute("data-srt-ref", ref);
    const e = {ref, role, name: nameOf(el)};
    if (role === "textbox") e.value = el.value !== undefined ? el.value : clean(el.textContent);
    elements.push(e);
  }
  let dialog = null;
  for (const d of document.querySelectorAll("[role=dialog], [role=alertdialog], dialog[open]")) {
    if (visible(d)) { dialog = nameOf(d) || clean(d.querySelector("b, h1, h2, h3")?.textContent) || "dialog"; break; }
  }
  let text = (document.body ? document.body.innerText : "").replace(/\\n{3,}/g, "\\n\\n").trim();
  if (text.length > textChars) text = text.slice(0, textChars) + `\\n[truncated: ${text.length} characters in total]`;
  return {url: location.href, title: document.title, dialog, elements, text};
}"""

_last = {"elements": [], "dialog": None}   # the latest view, to check refs against


def view(p=None):
    """The page view of the current page, as a dict; it also becomes the latest view for refs."""
    p = p or page()
    v = p.evaluate(_VIEW_JS, [MAX_ELEMENTS, TEXT_CHARS])
    _last.clear()
    _last.update(v)
    return v


def _target(ref):
    """The latest view's element for ref, checked: BrowserError for an unknown ref or one under the dialog."""
    if not _opened:
        raise BrowserError("no page is open: call open_page first")
    if not isinstance(ref, str):
        raise BrowserError("ref must be text such as e3, from the latest page view")
    e = next((e for e in _last["elements"] if e["ref"] == ref), None)
    if e is None:
        known = ", ".join(e["ref"] for e in _last["elements"]) or "none"
        raise BrowserError(f"no element {ref} in the latest page view (refs there: {known}); "
                           "refs change with every view, so use one from the latest")
    p = page()
    loc = p.locator(f'[data-srt-ref="{ref}"]')
    if loc.count() != 1:
        raise BrowserError(f"{ref} is gone from the page; call open_page again for a fresh view")
    if _last.get("dialog"):
        inside = loc.evaluate("el => !!el.closest('[role=dialog], [role=alertdialog], dialog[open]')")
        if not inside:
            raise BrowserError(f'the dialog "{_last["dialog"]}" covers the page, so {ref} {e["role"]} '
                               f'"{e["name"]}" cannot be reached; answer the dialog first')
    return e, loc


def _dumps(v):
    return json.dumps(v, ensure_ascii=False)


# ---------------------------------------------------------------- the tools

def open_page(url):
    """Load url, which must be on the allowed origin, and return its page view."""
    global _opened
    if not isinstance(url, str) or not url.strip():
        raise BrowserError("url must be an address such as " + _shown(origin()) + "/")
    url = url.strip()
    if not allowed(url):
        raise BrowserError(f"{url} is not on the allowed origin {_shown(origin())}; only that origin can be opened")
    p = page()
    try:
        response = p.goto(url, wait_until="load")
    except Exception as e:
        _opened = False
        raise BrowserError(f"could not load {url}: {str(e).splitlines()[0]}") from None
    _check_landing(p)
    _opened = True
    v = view(p)
    if response is not None and response.status >= 400:
        raise BrowserError(f"{url} answered HTTP {response.status}")
    return _dumps(v)


def click(ref):
    """Click the element ref of the latest view and return the page view after it."""
    e, loc = _target(ref)
    p = page()
    try:
        loc.click(timeout=TIMEOUT_MS)
    except Exception as ex:
        raise BrowserError(f"could not click {ref} {e['role']} \"{e['name']}\": {str(ex).splitlines()[0]}") from None
    _settle(p)
    _check_landing(p)
    return _dumps(view(p))


def type_text(ref, text):
    """Replace the text in the textbox ref of the latest view and return the page view after it."""
    if not isinstance(text, str):
        raise BrowserError("text must be a string")
    e, loc = _target(ref)
    if e["role"] != "textbox":
        raise BrowserError(f"{ref} is a {e['role']} (\"{e['name']}\"), not a textbox; type_text only fills a textbox")
    try:
        loc.fill(text, timeout=TIMEOUT_MS)
    except Exception as ex:
        raise BrowserError(f"could not type into {ref}: {str(ex).splitlines()[0]}") from None
    return _dumps(view())


_REF = {"type": "string", "description": "An element's ref, such as e3, from the latest page view"}

OPEN_PAGE = {
    "name": "open_page",
    "description": ("Open a web page on the allowed console origin and return its page view as JSON: url, title, "
                    "dialog (the name of a dialog that covers the page, or null), elements (each link, button and "
                    "textbox with a ref such as e3, its role and name, and a textbox's value) and the page text. "
                    "When dialog is not null, answer the dialog before anything else. "
                    "Any other origin is refused."),
    "parameters": {"type": "object",
                   "properties": {"url": {"type": "string", "description": "The full address to open"}},
                   "required": ["url"], "additionalProperties": False},
    "fn": open_page,
    "clip": False,   # a view bounds itself (TEXT_CHARS, MAX_ELEMENTS); the clip would cut its JSON
}

CLICK = {
    "name": "click",
    "description": ("Click a link or button by its ref from the latest page view and return the new page view. "
                    "Refs are renumbered in every view. While a dialog covers the page, only the dialog's own "
                    "buttons can be clicked: answer it first, then click again. An action button changes "
                    "the console at once; the notice at the top of the new view confirms what it did."),
    "parameters": {"type": "object", "properties": {"ref": _REF}, "required": ["ref"], "additionalProperties": False},
    "fn": click,
    "clip": False,
}

TYPE_TEXT = {
    "name": "type_text",
    "description": ("Replace the text in a textbox, by its ref from the latest page view, and return the new page "
                    "view. It does not submit the form: click the form's button after it."),
    "parameters": {"type": "object",
                   "properties": {"ref": _REF, "text": {"type": "string", "description": "The text to put in the box"}},
                   "required": ["ref", "text"], "additionalProperties": False},
    "fn": type_text,
    "clip": False,
}
