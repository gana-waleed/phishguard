# PhishGuard

[![CI](https://github.com/gana-waleed/phishguard/actions/workflows/ci.yml/badge.svg)](https://github.com/gana-waleed/phishguard/actions/workflows/ci.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-063a78) [![Portfolio](https://img.shields.io/badge/portfolio-gana--waleed.vercel.app-0c4486)](https://gana-waleed.vercel.app) [![More projects](https://img.shields.io/badge/more%20projects-%40gana--waleed-04305f)](https://github.com/gana-waleed)

**An explainable phishing-URL risk analyzer. It tells you *why* a link looks dangerous, not just *that* it does.**

PhishGuard reads a URL the way a careful security analyst would. It checks for brand names in the wrong place, look-alike letters from other alphabets, disguised IP addresses, the `@` trick and more. Each finding comes with a plain-English explanation. It uses static analysis only and never opens the link, so it is safe to run on anything.

> Part of the portfolio of **Gana Waleed**, Software Engineering student at the Egyptian Chinese University (class of 2027).
> Theme: *cybersecurity + embedded systems: securing systems from the transistor to the browser.*
> This project is the **application / user-security** layer: it secures the moment a human decides whether to click.

![PhishGuard demo analysing a Cyrillic homograph of paypal: high risk, 90/100, with three explained findings](docs/demo-screenshot.png)

- **Zero dependencies.** Plain JavaScript ES modules, with no build step.
- **One core, two runtimes.** `src/phishguard.js` runs unchanged in the browser and in Node 18+.
- **278 tests** with Node's built-in test runner (`node --test`), including fuzzing and ReDoS guards.
- **Explainable scoring.** The score is the sum of the visible findings' weights, with no hidden logic.

---

## Why

Phishing is consistently reported as one of the most common ways attackers get a first foothold in an organisation. Many industry reports place it at or near the top of initial-access vectors. For current figures, see sources such as the Verizon *Data Breach Investigations Report* or CISA and ENISA threat reports. No statistics are invented here.

Most protections show a red page or nothing at all. That stops one link but does not teach anyone to spot the next one. PhishGuard does both:

- It **detects** the classic disguises: subdomain tricks, homographs, typo-squats and encoded IPs.
- It **explains** each one in words a non-expert understands, specific to the URL in front of them.

## Features

- **33 explainable findings**, grouped into the checks below.
- **RFC 3492 punycode decoder written from scratch**. It reveals what `xn--pypal-4ve.test` really says (`pаypal.test`, with a Cyrillic "а").
- **Homoglyph skeletons.** `paypa1`, `rnicrosoft`, `g00gle`, `vvhatsapp` and Cyrillic look-alikes normalise to the brand they imitate.
- **Damerau-Levenshtein typo-squat detection** against a configurable list of protected domains.
- **Browser-accurate parsing.** It uses the same WHATWG URL parser as the browser. It also looks at the *raw* input, because the parser normalises away the tricks (`3232235777` becomes `192.168.1.1`).
- **CLI** with a readable, colourised report or `--json`, safe against terminal-escape injection.
- **Live demo page** with a strict Content Security Policy and Trusted Types. Untrusted text is only rendered through `textContent`, and the URL is never turned into a link.

## Quick start

```bash
git clone https://github.com/gana-waleed/phishguard
cd phishguard

npm test                                    # runs the test suite (node --test), no install needed
node bin/phishguard.js "paypal.com.account-verify.example/signin"
node bin/phishguard.js "http://3232235777/" --json
npm run demo                                # opens a local server at http://127.0.0.1:8080/demo/
```

Requires Node 18 or newer. There is nothing to `npm install`.

## Example output

Real output of the CLI (colours removed):

```text
$ node bin/phishguard.js "http://paypal.com.account-verify.example/signin"
PhishGuard  ·  static analysis only, the URL was not opened

  Input        http://paypal.com.account-verify.example/signin
  Hostname     paypal.com.account-verify.example
  Registered   account-verify.example

  Risk score   77/100  ███████████████░░░░░  HIGH RISK

  Findings (4)

  HIGH    +35  “paypal” appears before the real domain
               The address starts with “paypal.com.”, but the domain that
               actually controls this site is “account-verify.example”, not
               paypal.com. Anyone who owns a domain can put any words in front
               of it, and people tend to read the start of an address and stop.

  MEDIUM  +20  Fake domain ending in the middle (“.com.”)
               The address contains “.com.” before the real domain:
               “paypal.com.account-verify.example”. Readers see “.com” and think
               the domain ends there, but the domain that controls this site is
               “account-verify.example”, at the very end.

  LOW     +12  Sensitive words in the link: signin, verify, account
               Words like these appear here together with other warning signs.
               That combination is typical of credential-phishing pages that
               want your password or payment details.

  LOW     +10  Not using HTTPS
               This link uses plain http://. The connection is not encrypted and
               no certificate proves who runs the site. Legitimate login pages
               always use https://. HTTPS alone does not make a site safe,
               though: phishing sites get certificates too.
```

Second example, trimmed (`...` marks removed lines):

```text
$ node bin/phishguard.js "http://3232235777/"
  ...
  Input        http://3232235777/
  Normalized   http://192.168.1.1/
  Hostname     192.168.1.1

  Risk score   55/100  ███████████░░░░░░░░░  HIGH RISK

  MEDIUM  +25  Uses a raw IP address instead of a name
  HIGH    +20  IP address written in a disguised form
               The host “3232235777” is really the IP address 192.168.1.1,
               written as a single decimal number. ...
  LOW     +10  Not using HTTPS
```

## The checks

The score is the sum of the weights, capped to 0-100. Verdicts: **low** below 25, **medium** from 25 to 54, **high** from 55. *Severity* describes a signal on its own. *Weight* is its contribution to the score.

| Finding id | What it catches | Severity | Weight |
|---|---|---|---|
| `unparseable` | Input that is not a valid URL, or longer than 8,192 characters (we fail closed) | high | 60 |
| `dangerous-scheme` | `javascript:`, `data:`, `vbscript:` links | high | 100 |
| `no-scheme` | No `http(s)://` given, so http is assumed and noted | info | 0 |
| `not-https` | Plain `http://` | low | 10 |
| `unusual-scheme` | `ftp:`, `mailto:`, `file:`… presented as a link | medium | 15 |
| `invisible-characters` | Zero-width and right-to-left-override characters | high | 30 |
| `userinfo` | `https://www.google.com@evil.example/`: the real host is after `@` | high | 40 (55 if the decoy looks like a domain) |
| `ip-host` | Host is an IPv4/IPv6 literal | medium | 25 |
| `encoded-ip` | IPv4 written as an integer, in hex or octal (`3232235777`, `0xC0A80101`, `0300.0250.1.1`) | high | +20 |
| `encoded-hostname` | Percent-encoding inside the hostname | medium | 20 |
| `punycode` | `xn--` labels, shown decoded | low | 10 |
| `mixed-script` | Latin mixed with Cyrillic/Greek/… in one label (UTS #39 inspired) | high | 35 |
| `confusable-label` | Label made entirely of look-alike letters (all-Cyrillic "аррӏе") | medium | 25 |
| `trusted-domain` | Exact protected domain or its subdomain (lowers the score) | info | −30 |
| `lookalike-domain` | Homoglyph skeleton equal to a protected name, or Damerau-Levenshtein distance ≤ 2 (length-aware) | high/medium | 45 / 40 / 30 |
| `brand-in-subdomain` | `paypal.com.account-verify.example` | high | 35 |
| `brand-in-domain` | Combosquatting: `paypal-secure-login.example` | medium | 25 |
| `brand-other-suffix` | Brand name under another ending (`paypal.test`, `paypal.github.io`) | low/medium | 10 / 25 on free hosting |
| `brand-in-path` | Brand name only in the path or query | medium | 15 |
| `deep-subdomains` | 3+ subdomain levels (5+ is medium) | low/medium | 10 / 20 |
| `tld-in-subdomain` | A fake ending such as `.com.` in the middle of the host | medium | 20 |
| `long-url` / `long-hostname` | URL of 200+ characters, hostname of 50+ characters | low | 10 |
| `many-hyphens` / `many-digits` | 2+ hyphens or 4+ digits in the registered name | low | 10 |
| `shortener` | Known URL shorteners that hide the destination | medium | 25 |
| `free-hosting` | Shared hosting suffixes (`github.io`, `netlify.app`, …) | low | 10 |
| `abused-tld` | Small, conservative list of *frequently abused* TLDs (configurable) | low | 10 |
| `non-standard-port` | An explicit port such as `:8443` | medium | 15 |
| `double-encoding` / `heavy-encoding` | `%25XX` sequences / 10+ percent-encoded characters | medium / low | 20 / 10 |
| `risky-extension` | Links to `.exe .apk .scr .msi .bat .js …`, or disguised `invoice.pdf.exe` | medium / high | 20 / 35 |
| `sensitive-keywords` | login, signin, verify, account, update, secure, wallet, password, bank… | low | 5 alone, 12 with other signals |

All lists and weights are exported constants (`WEIGHTS`, `LIMITS`, `ABUSED_TLDS`, …) in `src/phishguard.js`.

## Usage

### In the browser

```html
<script type="module">
  import { analyzeUrl } from './src/phishguard.js';

  const result = analyzeUrl('paypa1.test/login');
  console.log(result.verdict, result.score, result.findings);
</script>
```

(Under a strict CSP, put that code in a `.js` file, as `demo/demo.js` does.)

### In Node

```js
import { analyzeUrl, punycodeToUnicode, registeredDomainOf, editDistance } from './src/phishguard.js';

analyzeUrl('https://www.google.com@login-verify.example/').verdict; // 'high'
punycodeToUnicode('xn--mnchen-3ya.de');                            // 'münchen.de'
registeredDomainOf('www.ecu.edu.eg');                              // 'ecu.edu.eg'
editDistance('paypal', 'paypa1');                                  // 1

// Options: protect your own domains, tune lists.
analyzeUrl('https://rnybank.test/', {
  protectedDomains: ['mybank.example'], // replaces the default list (spread DEFAULT_PROTECTED_DOMAINS to extend it)
  abusedTlds: ['zip', 'mov'],           // replaces ABUSED_TLDS
  shorteners: ['bit.ly'],               // replaces URL_SHORTENERS
  extraSuffixes: ['com.ng'],            // added to the built-in suffix list
  maxEditDistance: 2,                   // upper bound for typo-squat matching
});
```

The result has this shape:

```js
{
  input: 'paypa1.test/login',
  normalizedUrl: 'http://paypa1.test/login',
  hostname: 'paypa1.test',
  registeredDomain: 'paypa1.test',
  score: 57,               // 0-100
  verdict: 'high',         // 'low' | 'medium' | 'high'
  findings: [{ id, severity, weight, title, explanation }, ...] // heaviest first
}
```

Other exported helpers: `punycodeDecode`, `parseIPv4`, `domainParts`, `skeleton`, `latinLookalike`, `scriptsOf`, `scoreFindings`, `verdictFor`.

### On the command line

```text
node bin/phishguard.js <url> [--json] [--no-color]
```

Colours are used only when the output is a terminal (and `NO_COLOR` is not set). Exit code is 0 after a successful analysis and 2 for usage errors. Control and bidi characters from the URL are printed as visible `\u{…}` escapes, so a malicious URL cannot inject terminal escape sequences.

### Embedding the demo

`demo/` is a static page. Serve `demo/` and `src/` side by side (same relative layout) and link to it or embed it in an `<iframe>`. Add `?theme=light` or `?theme=dark` to force a colour scheme. The page makes no network requests of its own. Note that `frame-ancestors` cannot be set from a `<meta>` CSP, so set it as an HTTP header if you need to control who may embed the page.

## Design decisions

- **Explainability over a black box.** Each check is a small pure function that returns findings with a title and an explanation built from the actual URL. The score is the clamped sum of their weights (a test asserts this). Anyone can see why a link scored 77, and weights are easy to argue about and tune.
- **Static only, so it is safe.** PhishGuard never fetches, resolves or renders the URL. Analysing a malicious link cannot trigger a drive-by download, tell the attacker their link was opened, or be abused for server-side request forgery. It also keeps what you check private and makes results deterministic and instant. The trade-off is that it cannot see page content, certificates or domain age (see Limitations).
- **Zero dependencies.** Nothing to install means no supply-chain risk and a codebase small enough to audit in one sitting. The core has no imports at all (a test enforces this), so the demo and the CLI run the exact same code.
- **Think like the browser, then look at what it hides.** The URL is parsed with the WHATWG `URL` class that browsers use, so "what is the real host?" gets the browser's answer. The raw input is inspected as well, because normalisation erases evidence: `0xC0A80101` becomes `192.168.1.1` and `%67oogle` becomes `google`.
- **Fail closed, and stay fast.** Input that cannot be parsed scores *high*. A security tool should not wave through what it cannot understand. Input over 8,192 characters is refused for the same reason. Regexes are written to avoid catastrophic backtracking (ReDoS), and a robustness test fuzzes the analyzer and bounds its worst-case time.
- **Precision where weights are heavy.** Brand names only match as whole words, so `pineapple` does not trigger `apple`. Sensitive keywords match as substrings, but they carry little weight.
- **Length-aware typo threshold.** The rule is "distance ≤ 2", but on short names two edits turn one real word into another (`github` → `gitlab`). So names of 5-6 letters allow one edit and names of 4 or fewer letters only match homoglyphs. Homoglyph skeletons still catch `g00gle` (two edits).
- **The demo must not be an attack surface.** All rendering uses `textContent`. The analysed URL is never a link. The CSP is strict (`default-src 'none'`, no inline code, `connect-src 'none'`, `form-action 'none'`), and Trusted Types make any accidental `innerHTML` throw.

## Limitations (honest)

- **Heuristics can be evaded.** A freshly registered, neutral-looking domain (`docs-portal.example`) hosting a perfect fake login page scores *low*, because the URL is clean even though the page is not. Compromised legitimate sites, open redirects on trusted domains (`trusted.example/redirect?url=…`) and links hidden in QR codes are not caught either.
- **False positives exist.** Honest names close to a brand are flagged (`ample.com` is one edit from `apple.com`). So are brand-owned domains with extra words (`paypal-community.com`), shortener links and URLs with an explicit port.
- **No reputation or threat-intelligence data.** There are no blocklists, no domain age, no WHOIS, no certificate transparency and no page content.
- **Not a replacement** for Google Safe Browsing, Microsoft SmartScreen, browser and e-mail-gateway protections, or user training. It is a learning and triage tool.
- **Simplified data.** The suffix list is a small built-in subset; production code should use the full [Public Suffix List](https://publicsuffix.org/). The confusables map is a small subset of Unicode's `confusables.txt` (UTS #39). Script-mixing rules are simplified from UTS #39.
- **The fixtures are crafted, not an evaluation.** `test/fixtures/urls.json` holds benign and suspicious URLs written by the author to exercise the checks. Passing them shows the checks behave as designed. It says nothing about real-world precision or recall.
- Explanations are English only.

## Roadmap

- **Browser extension (Manifest V3):** check links on hover or right-click with the same core module and minimal permissions.
- **Full Public Suffix List**, bundled as a build-time snapshot.
- **Optional reputation lookups** (for example the Google Safe Browsing Update API with hash prefixes, or URLhaus), strictly opt-in and kept separate from the static core.
- **ML model** trained on a public dataset such as PhishTank (phishing) plus a top-sites list (benign), with proper evaluation: time-based train/test split, precision/recall and false-positive rate at a chosen operating point. It would keep explanations through per-feature contributions.
- Redirect-parameter analysis, the full UTS #39 confusables table, and Arabic explanations.

## Project structure

```text
phishguard/
├── src/phishguard.js        # the pure core: parsing, checks, scoring (no imports)
├── bin/phishguard.js        # CLI wrapper (Node only)
├── demo/                    # standalone demo page (index.html, demo.js, demo.css)
├── scripts/serve.js         # tiny local static server for the demo (npm run demo)
├── test/                    # node --test suites + crafted fixtures
├── docs/HOW-IT-WORKS.md     # learning guide: URL anatomy, punycode, edit distance, scoring, interview Q&A
├── package.json             # "type": "module", no dependencies
└── LICENSE                  # MIT
```

New to the internals? Start with **[docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md)**.

## Author

**Gana Waleed**, Software Engineering, Egyptian Chinese University (class of 2027).

## License

[MIT](LICENSE) © 2026 Gana Waleed
