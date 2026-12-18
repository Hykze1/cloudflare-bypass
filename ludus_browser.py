"""Browser-side Ludus/Cloudflare toolkit shared by the Ludus scrapers.

Moved verbatim from artcentretheatres_plano/run_extractor.py, which
theatreharrisburg and olathe_west_highschool_theatre previously imported
(and aliased class attributes) from directly:

- Cloudflare challenge detection / passive wait (module functions):
  ``cloudflare_challenge_diagnosis``, ``try_dom_click_turnstile``,
  ``wait_for_cloudflare_challenge``.
- ``LudusBrowserMixin``: the anti-detection stack (stealth + JS-error capture
  scripts, environment-fingerprint and egress-IP logging, sticky US Proxy 2
  session). Mix it in ahead of BaseExtractor:
  ``class X(LudusBrowserMixin, BaseExtractor)``. It defines no BaseExtractor
  method names; get_sb_kwargs stays per scraper (each adds its own flags).

Not merged here: the NovaExtractor-based Ludus scrapers
(kalamazoo_civic_theatre, wmich_theatre -> novabillings) and the many
"ported from artcentretheatres_plano" copies elsewhere, which have diverged.
"""

from __future__ import annotations

import base64
import random
import re
import socket
import threading
import time
from typing import Any

from utils.config import config
from utils.scraping_helpers import human_delay, safe_get_denver

# Patient-poll budget for wait_for_cloudflare_challenge (moved from
# artcentretheatres_plano_config, unchanged). The Ludus portal sits behind
# Cloudflare from the very first request — a passive "Just a moment..."
# style challenge that clears on its own given enough time. Patient polling
# wait, not a fixed sleep. Callers with their own budget pass `timeout=`.
CLOUDFLARE_WAIT_SECONDS = 90
CLOUDFLARE_POLL_INTERVAL = 3.0

# The Ludus portal sits behind Cloudflare from the very first request (per
# the user) — a passive challenge, same shape as the one already proven
# out for TicketSource elsewhere in this codebase (clears on its own given
# enough time; no interactive solver needed or attempted here). Kept in
# this Ludus module rather than the shared scraping_helpers module, since
# that module's own TicketSource-challenge additions have been found to be
# missing/reverted independently of these scrapers.
#
# Confirmed live (both cases captured directly): a real challenge page's
# <title> is always exactly "Just a moment..." — that's the one reliable
# signal. Page-source substrings like "cloudflare", "challenges.cloudflare
# .com", "cf_chl_opt", "cf-turnstile-", "challenge-platform/h/b/" are NOT
# reliable here: they all appear in the CSP header of every normal, fully
# -loaded page on this site too (Cloudflare proxies every request whether
# or not a challenge is active), which caused a real false-positive live
# (a 481KB fully-loaded page with real show content, misreported as a
# stuck challenge for the entire wait). Only markers confirmed to appear
# in a challenge page's *visible* text — never observed on a normal page
# — are kept for the page-source fallback.
CLOUDFLARE_CHALLENGE_TITLES = (
    "just a moment",
    "attention required",
    "please wait",
    "one more step",
)
CLOUDFLARE_CHALLENGE_BODY_MARKERS = (
    "performing security verification",
    "checking if your connection",
    "verify you are human",
    "distil",
    "incapsula",
)


def cloudflare_challenge_diagnosis(sb) -> dict[str, Any]:
    """Full diagnostic snapshot — current URL, page title, page length,
    and exactly which signal (if any) matched — so a cloud-only failure
    can be diagnosed from logs alone instead of guessed at."""
    try:
        current_url = sb.get_current_url() or ""
    except Exception as exc:
        current_url = f"<get_current_url failed: {exc}>"
    try:
        title = sb.get_title() or ""
    except Exception as exc:
        title = f"<get_title failed: {exc}>"
    try:
        page_source = sb.get_page_source() or ""
    except Exception as exc:
        page_source = ""
        page_source_error = str(exc)
    else:
        page_source_error = None

    title_lower = title.lower()
    matched = next(
        (f"title:{m}" for m in CLOUDFLARE_CHALLENGE_TITLES if m in title_lower), None
    )
    if not matched:
        page_source_lower = page_source.lower()
        matched = next(
            (
                f"body:{m}"
                for m in CLOUDFLARE_CHALLENGE_BODY_MARKERS
                if m in page_source_lower
            ),
            None,
        )
    if not matched and "captcha" in current_url.lower():
        matched = "captcha-in-url"
    return {
        "current_url": current_url,
        "title": title,
        "page_source_len": len(page_source),
        "page_source_error": page_source_error,
        "matched_marker": matched,
        "challenge_present": matched is not None,
    }


def try_dom_click_turnstile(sb, custom_logger=None) -> bool:
    """Opportunistic, non-interactive click on a Cloudflare Turnstile
    checkbox iframe if one is present. Deliberately does NOT fall back to
    PyAutoGUI-based solvers (e.g. uc_gui_handle_captcha/uc_gui_handle_cf):
    those crash headless containers outright (a missing tkinter/mouseinfo
    dependency calls sys.exit(1), which no try/except can catch) — a risk
    already confirmed elsewhere in this codebase."""
    try:
        frame = sb.find_element('iframe[src*="challenges.cloudflare.com"]')
    except Exception:
        if custom_logger:
            custom_logger.info("  Turnstile click: no challenge iframe present")
        return False
    try:
        sb.switch_to_frame(frame)
        sb.click('input[type="checkbox"]')
        sb.switch_to_default_content()
        if custom_logger:
            custom_logger.info("  Turnstile click: clicked checkbox")
        return True
    except Exception as exc:
        try:
            sb.switch_to_default_content()
        except Exception:
            pass
        if custom_logger:
            custom_logger.info("  Turnstile click: failed (%s)", exc)
        return False


def wait_for_cloudflare_challenge(
    sb, custom_logger=None, timeout: float = CLOUDFLARE_WAIT_SECONDS
) -> bool:
    """Patiently poll for the Cloudflare challenge to clear on its own,
    trying an opportunistic DOM-level Turnstile click along the way.
    Returns True once cleared, False if it never clears within `timeout`.
    Logs every poll (url, page length, matched marker) so a cloud-only
    failure can be diagnosed from logs alone."""
    start = time.time()
    deadline = start + timeout
    attempt = 0
    while time.time() < deadline:
        attempt += 1
        diag = cloudflare_challenge_diagnosis(sb)
        if custom_logger:
            custom_logger.info(
                "  Cloudflare poll #%d (%.0fs elapsed): url=%s title=%r page_len=%s "
                "marker=%s page_source_error=%s",
                attempt,
                time.time() - start,
                diag["current_url"],
                diag["title"],
                diag["page_source_len"],
                diag["matched_marker"],
                diag["page_source_error"],
            )
        if not diag["challenge_present"]:
            if custom_logger:
                custom_logger.info(
                    "  Cloudflare challenge cleared after %.0fs", time.time() - start
                )
            return True
        if attempt % 3 == 0:
            try_dom_click_turnstile(sb, custom_logger)
        human_delay(CLOUDFLARE_POLL_INTERVAL, CLOUDFLARE_POLL_INTERVAL + 1)
    final_diag = cloudflare_challenge_diagnosis(sb)
    if custom_logger:
        custom_logger.warning(
            "  Cloudflare challenge did not clear within %.0fs — final: %s",
            timeout,
            final_diag,
        )
    return not final_diag["challenge_present"]


class LudusBrowserMixin:
    """Anti-detection browser stack for Ludus scrapers (from
    artcentretheatres_plano). Expects ``self.custom_logger`` (BaseExtractor).

    Ported from sewell_barn_theatre (dev branch), which hit the exact same
    "Cloud Run always stuck on Cloudflare regardless of proxy" symptom: see
    the comment below for the two root causes and fixes.
    """

    # ------------------------------------------------------------------
    # Browser setup — anti-detection, ported from sewell_barn_theatre (dev
    # branch), which hit the exact same "Cloud Run always stuck on
    # Cloudflare regardless of proxy" symptom and root-caused it via direct
    # evidence (a live fingerprint diff + an egress-IP check) rather than
    # guessing: Cloud Run's container has no GPU, so Chrome's WebGL falls
    # back to a software renderer ("SwiftShader") — a textbook headless/
    # datacenter tell that Cloudflare-family anti-bot systems score
    # client-side, independent of proxy/IP. A second, separate bug was
    # also found there: the plain start_local_proxy_2() forwarder opens a
    # fresh upstream connection per accepted socket with no sticky-session
    # component, so different requests within one browser session can
    # land on different residential exit IPs — enough to get a
    # cf_clearance cookie issued from one IP and then rejected on a later
    # request from a different one, with no visible error. Both fixes are
    # ported here since this scraper shows the identical "works locally,
    # permanently stuck on Cloud Run, proxy makes no difference" pattern.
    # ------------------------------------------------------------------

    # Captures any real JS exception/rejection firing anywhere on the page
    # (including inside Cloudflare's own challenge iframe, since this is
    # registered via Page.addScriptToEvaluateOnNewDocument, same as the
    # stealth patches below, which runs on every document).
    _ERROR_CAPTURE_JS = (
        "window.__cf_debug_errors=window.__cf_debug_errors||[];"
        "window.addEventListener('error',function(e){try{"
        "window.__cf_debug_errors.push('error: '+(e.message||'')+' @ '+"
        "(e.filename||'')+':'+(e.lineno||''));"
        "}catch(_){}});"
        "window.addEventListener('unhandledrejection',function(e){try{"
        "var r=e.reason;"
        "window.__cf_debug_errors.push('rejection: '+"
        "(r&&r.message?r.message:String(r)));"
        "}catch(_){}});"
    )

    _STEALTH_SCRIPT = (
        "Object.defineProperty(navigator,'plugins',{get:()=>{"
        "const p=[{name:'Chrome PDF Plugin',filename:'internal-pdf-viewer',description:'Portable Document Format'},"
        "{name:'Chrome PDF Viewer',filename:'mhjfbmdgcfjbbpaeojofohoefgiehjai',description:''},"
        "{name:'Native Client',filename:'internal-nacl-plugin',description:''}];"
        "p.__proto__=PluginArray.prototype;return p;}});"
        "const _ogp=WebGLRenderingContext.prototype.getParameter;"
        "WebGLRenderingContext.prototype.getParameter=function(p){"
        "if(p===37445)return 'Intel Inc.';"
        "if(p===37446)return 'Intel Iris OpenGL Engine';"
        "return _ogp.call(this,p);};"
        # Cloud Run's container has no GPU device, so Chrome falls back to
        # a software renderer ("SwiftShader Device (Subzero)") — patch
        # BOTH WebGLRenderingContext and WebGL2RenderingContext (a
        # separate prototype chain in Chrome; patching only one leaves the
        # real SwiftShader string leaking through the other).
        "if(window.WebGL2RenderingContext){"
        "const _ogp2=WebGL2RenderingContext.prototype.getParameter;"
        "WebGL2RenderingContext.prototype.getParameter=function(p){"
        "if(p===37445)return 'Intel Inc.';"
        "if(p===37446)return 'Intel Iris OpenGL Engine';"
        "return _ogp2.call(this,p);};}"
        "Object.defineProperty(navigator,'deviceMemory',{get:()=>8});"
        "Object.defineProperty(navigator,'hardwareConcurrency',{get:()=>8});"
        "document.hasFocus=()=>true;"
        "Object.defineProperty(navigator,'webdriver',{get:()=>false});"
        "Object.defineProperty(screen,'width',{get:()=>1920});"
        "Object.defineProperty(screen,'height',{get:()=>1080});"
        "Object.defineProperty(screen,'availWidth',{get:()=>1920});"
        "Object.defineProperty(screen,'availHeight',{get:()=>1040});"
        "Object.defineProperty(window,'outerWidth',{get:()=>1920});"
        "Object.defineProperty(window,'outerHeight',{get:()=>1080});"
        "if(!window.chrome){window.chrome={runtime:{},loadTimes:function(){},csi:function(){},app:{}}}"
        "Object.defineProperty(navigator,'languages',{get:()=>['en-US','en']});"
    )

    def _inject_stealth(self, sb) -> None:
        """Register stealth script via CDP (persists across navigations,
        including inside Cloudflare's own challenge iframe) and patch the
        already-live page too."""
        try:
            sb.execute_cdp_cmd(
                "Page.addScriptToEvaluateOnNewDocument",
                {"source": self._ERROR_CAPTURE_JS + self._STEALTH_SCRIPT},
            )
        except Exception:
            pass
        try:
            sb.execute_script(self._ERROR_CAPTURE_JS + self._STEALTH_SCRIPT)
        except Exception:
            pass

    _FINGERPRINT_JS = """
    function safe(fn) { try { return fn(); } catch (e) { return '<error: ' + e + '>'; } }
    function glString(kind) {
        var c = document.createElement('canvas');
        var ctx = c.getContext(kind);
        if (!ctx) return 'no-' + kind + '-context';
        var dbg = ctx.getExtension('WEBGL_debug_renderer_info');
        if (!dbg) return 'no-debug-renderer-info-extension';
        return ctx.getParameter(dbg.UNMASKED_VENDOR_WEBGL) + ' / ' + ctx.getParameter(dbg.UNMASKED_RENDERER_WEBGL);
    }
    var gl = safe(function() { return glString('webgl') || glString('experimental-webgl'); });
    var gl2 = safe(function() { return glString('webgl2'); });
    return JSON.stringify({
        userAgent: safe(function(){return navigator.userAgent}),
        platform: safe(function(){return navigator.platform}),
        webdriver: safe(function(){return navigator.webdriver}),
        languages: safe(function(){return navigator.languages}),
        hardwareConcurrency: safe(function(){return navigator.hardwareConcurrency}),
        deviceMemory: safe(function(){return navigator.deviceMemory}),
        webgl: gl,
        webgl2: gl2,
        screen: safe(function(){return screen.width+'x'+screen.height}),
        innerSize: safe(function(){return window.innerWidth+'x'+window.innerHeight}),
        pluginsLength: safe(function(){return navigator.plugins.length}),
        cookieEnabled: safe(function(){return navigator.cookieEnabled}),
        connectionType: safe(function(){return navigator.connection ? navigator.connection.effectiveType : 'n/a'})
    });
    """

    def _log_environment_fingerprint(self, sb) -> None:
        """One-time raw dump of what Chrome actually reports in this
        process, so a Cloud Run log can be diffed directly against a local
        one instead of guessing which signal differs."""
        try:
            raw = sb.execute_script(self._FINGERPRINT_JS)
            self.custom_logger.info("  Environment fingerprint: %s", raw)
        except Exception as e:
            self.custom_logger.warning(
                "  Could not capture environment fingerprint: %s", e
            )
        try:
            caps = sb.driver.capabilities
            browser_version = caps.get("browserVersion") or caps.get("version")
            chrome_caps = caps.get("chrome") or {}
            self.custom_logger.info(
                "  Real browser version (WebDriver capabilities): %s "
                "(chromedriverVersion=%s)",
                browser_version,
                chrome_caps.get("chromedriverVersion")
                if isinstance(chrome_caps, dict)
                else None,
            )
        except Exception as e:
            self.custom_logger.warning(
                "  Could not capture WebDriver capabilities: %s", e
            )

    def _log_egress_ip(self, sb) -> None:
        """One-time check of the actual outbound IP this browser session
        uses, logged before any real navigation — confirms the configured
        proxy is genuinely carrying traffic end-to-end inside the Cloud
        Run container rather than silently falling back to a direct
        connection (which would make every prior proxy on/off comparison
        on Cloud Run meaningless)."""
        try:
            if not safe_get_denver(sb, "https://api.ipify.org/?format=json", wait=8):
                self.custom_logger.warning("  Egress IP check: navigation failed")
                return
            body = sb.get_page_source() or ""
            text = re.sub(r"<[^>]+>", " ", body)
            text = re.sub(r"\s+", " ", text).strip()[:200]
            self.custom_logger.info("  Egress IP (as seen by ipify): %s", text)
        except Exception as e:
            self.custom_logger.warning("  Egress IP check failed: %s", e)

    def _start_local_proxy_2_us_sticky(self):
        """Same as BaseExtractor.start_local_proxy_2(), except it pins one
        Oxylabs sticky session (US exit IP) for the whole run instead of a
        fresh upstream connection per accepted socket.

        Ported from sewell_barn_theatre's own UK-sticky fix for the
        identical underlying session/IP-consistency problem: without a
        sticky session, each distinct host contacted during one browser
        session can land on a different residential exit IP within what
        Cloudflare sees as a single browsing session — an early request
        can get a cf_clearance cookie issued, then a later request needed
        to finalize the challenge arrives from a different IP and never
        gets accepted. No JS error, no visible network failure, just
        permanently stuck — exactly this scraper's observed Cloud Run
        symptom. Kept on this mixin rather than added to BaseExtractor since
        PROXY2 is shared with other scrapers — scoped to the Ludus scrapers
        that opt in. Uses cc-US (not sewell_barn's cc-GB): every venue using
        it is in the US (first written for Plano, TX).
        """
        if not config.is_proxy2_configured():
            return None, lambda: None

        upstream_host, upstream_port_str = config.PROXY2_HOST.rsplit(":", 1)
        upstream_port = int(upstream_port_str)

        session_id = f"{random.getrandbits(40):010x}"
        sticky_user = f"customer-{config.PROXY2_USER}-cc-US-sessid-{session_id}"
        auth_b64 = base64.b64encode(
            f"{sticky_user}:{config.PROXY2_PASS}".encode()
        ).decode()
        auth_header = f"Proxy-Authorization: Basic {auth_b64}\r\n".encode()

        def _pipe(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    data = src.recv(32768)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        def _inject_auth(raw: bytes) -> bytes:
            idx = raw.find(b"\r\n")
            if idx == -1:
                return raw
            return raw[: idx + 2] + auth_header + raw[idx + 2 :]

        def _handle(client: socket.socket) -> None:
            upstream = None
            try:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = client.recv(4096)
                    if not chunk:
                        return
                    buf += chunk

                upstream = socket.create_connection(
                    (upstream_host, upstream_port), timeout=20
                )
                upstream.sendall(_inject_auth(buf))

                first_line = buf.split(b"\r\n", 1)[0]

                if first_line.upper().startswith(b"CONNECT"):
                    resp = b""
                    while b"\r\n\r\n" not in resp:
                        chunk = upstream.recv(4096)
                        if not chunk:
                            break
                        resp += chunk

                    if b" 200 " not in resp:
                        client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                        return

                    client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    t = threading.Thread(
                        target=_pipe, args=(upstream, client), daemon=True
                    )
                    t.start()
                    _pipe(client, upstream)
                    t.join()
                else:
                    while True:
                        data = upstream.recv(32768)
                        if not data:
                            break
                        client.sendall(data)

            except OSError as exc:
                self.custom_logger.debug(
                    "Local US sticky proxy 2 connection error: %s", exc
                )
            finally:
                for s in (upstream, client):
                    if s:
                        try:
                            s.close()
                        except OSError:
                            pass

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as _s:
            _s.bind(("127.0.0.1", 0))
            local_port = _s.getsockname()[1]

        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", local_port))
        server.listen(64)
        server.settimeout(1.0)

        stop_event = threading.Event()

        def _serve() -> None:
            while not stop_event.is_set():
                try:
                    client, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=_handle, args=(client,), daemon=True).start()
            server.close()

        threading.Thread(target=_serve, daemon=True).start()

        local_addr = f"127.0.0.1:{local_port}"
        self.custom_logger.info(
            "Local US sticky proxy 2 started on %s -> %s (session %s)",
            local_addr,
            config.PROXY2_HOST,
            session_id,
        )

        def stop() -> None:
            stop_event.set()

        return local_addr, stop
