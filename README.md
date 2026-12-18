
<img width="1376" height="768" alt="image" src="https://github.com/user-attachments/assets/ec0f2745-911c-4f5a-8922-2e124032865e" />


# Cloudflare Challenge Handling Across Ludus & TicketSource Scrapers

**Key takeaway:** our scrapers don't try to defeat Cloudflare's bot detection outright — they
distinguish *passive* challenges (which clear on their own if the session looks human enough)
from *interactive* Turnstile checkboxes (which need real keyboard input, since the control sits
in a closed shadow DOM that no automation selector can reach), and pair both with sticky
residential proxy sessions so a cleared challenge's `cf_clearance` token stays valid for the rest
of the run.

## Passive challenges (Ludus portal)

Source: `src/utils/ludus_browser.py` (`cloudflare_challenge_diagnosis`,
`wait_for_cloudflare_challenge`).

The Ludus portal sits behind Cloudflare from the very first request. Detection relies on a single
reliable signal confirmed live: a real challenge page's `<title>` is always exactly
`"Just a moment..."`. Page-source substring matching (`cloudflare`, `cf-turnstile-`,
`cf_chl_opt`, etc.) was tried and dropped — it false-positived on a fully loaded 481KB normal page
with real show content, because Cloudflare's CSP header contains those strings on every page it
proxies, challenged or not.

The scraper patiently polls for the challenge to clear (90s budget, 3s interval) rather than
sleeping blindly, with an opportunistic DOM-level Turnstile click attempted on each poll in case an
interactive checkbox appears. No interactive solver is attempted here by default — the passive wait
alone clears it.

## Interactive challenges (TicketSource)

Source: `src/utils/ticketsource_cloudflare.py` (`turnstile_keyboard_round`).

TicketSource's Turnstile checkbox lives inside a closed shadow root, unreachable by any CSS/XPath
selector — including SeleniumBase's own `solve_captcha()`. The working fix:

- Run headed Chrome under Xvfb (not headless) with software-GL flags and a UK locale — the
  challenge behaves inconsistently headless.
- Dispatch genuine OS-level keystrokes via `pyautogui` (`Tab` then `Space`) rather than Selenium's
  synthetic events, since Cloudflare's challenge distinguishes the two.
- Loop up to 3 rounds of 8 Tab+Space presses, checking after every press whether the challenge has
  cleared, exiting as soon as it has.

Verified live in Docker (UK residential sticky proxy, headed Chrome under Xvfb): cleared in 2 key
presses across both scrapers currently using it (`sewell_barn_theatre`,
`the_festivehall_petersfield`).

## Session stability: sticky proxies

Both approaches are paired with a sticky residential proxy session — one proxy identity for the
whole run, not per-request rotation — because `cf_clearance` is bound to the exit IP. Clearing the
challenge and then switching egress IP invalidates the clearance instantly, even on a successful
solve.

A `regenerate()` path exists for the case where the sticky session itself lands on an IP that
Cloudflare/TicketSource has already blocklisted at the network level. This is distinguishable from
an active challenge: a blocklisted IP produces an identical Chrome network-error interstitial
across multiple domains (confirmed live: 3/3 retries on a bad session hit the same error on both
`ticketsource.co.uk` and `.com`, while a freshly rotated session reached a normal challenge page
immediately).

## Scope note

This covers the Ludus and TicketSource anti-bot handling specifically. Other platforms referenced
elsewhere (NovaBilling, Etix) have their own readers (`src/utils/ludus_helpers.py`'s NovaExtractor
path, `src/scrapers/american_theatre_guild_common/etix_reader.py`) but no confirmed Cloudflare- or
captcha-handling logic of their own as of this writeup — they were not reviewed here and should not
be assumed to work the same way.
