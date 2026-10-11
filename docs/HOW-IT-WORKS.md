# How PhishGuard works: a learning guide

This guide explains everything PhishGuard does, from what a URL is made of to how punycode is decoded bit by bit. The goal is that you can rebuild the project from scratch, and defend every decision in an interview.

**Contents**

1. [Anatomy of a URL](#1-anatomy-of-a-url)
2. [How attackers disguise links](#2-how-attackers-disguise-links)
3. [Punycode, step by step (RFC 3492)](#3-punycode-step-by-step-rfc-3492)
4. [Edit distance and look-alike detection](#4-edit-distance-and-look-alike-detection)
5. [The scoring model](#5-the-scoring-model)
6. [Code walk-through](#6-code-walk-through)
7. [Ten likely interview questions](#7-ten-likely-interview-questions)

---

## 1. Anatomy of a URL

```text
  https://www.google.com@login.paypal.com.evil.example:8443/account/verify?next=%2Fhome#top
  └─┬─┘   └─────┬──────┘ └─────────────┬─────────────┘ └┬─┘└──────┬──────┘└─────┬─────┘└┬─┘
  scheme    userinfo                 host             port      path          query
                                                                                    fragment
```

| Part | Meaning | Why phishers care |
|---|---|---|
| **scheme** | How to fetch: `https`, `http`, `ftp`… or `javascript:`/`data:`, which don't fetch anything | `javascript:` runs code, `http` means no certificate |
| **userinfo** | Optional `user:password@`. It is ignored when the browser picks the site | A perfect place to write a fake domain |
| **host** | The server, as a name or an IP address | The only part that decides **who you are talking to** |
| **port** | Defaults to 443 (https) or 80 (http) and is hidden when it is the default | Odd ports suggest throwaway servers |
| **path, query, fragment** | Chosen freely by whoever owns the host | Brand names here prove nothing |

### Who owns a host? The registered domain

A host is read **right to left**:

```text
  login.paypal.com.evil.example
  └──────┬───────┘ └┬─┘ └──┬──┘
    subdomains    label  suffix
                   └────┬─────┘
              registered domain  =  "evil.example"
```

- The **public suffix** is an ending under which anyone can register names: `com`, `eg`, but also `co.uk`, `edu.eg` and even `github.io`.
- The **registered domain** (also called "eTLD+1") is the public suffix plus one label. **Whoever owns the registered domain controls every subdomain to its left.** The owner of `evil.example` can create `login.paypal.com.evil.example` in seconds.

You cannot find the suffix by "taking the last label": `bbc.co.uk` is registered under `co.uk`, and `alice.github.io` belongs to Alice, not GitHub. The real answer comes from the [Public Suffix List](https://publicsuffix.org/) (PSL), with thousands of rules. PhishGuard ships a small built-in subset (`MULTI_PART_SUFFIXES`, including `com.eg`, `edu.eg`, `gov.eg`) and uses the PSL's *longest match* idea. Production code should use the full PSL.

### What the browser does to a URL before using it

PhishGuard parses URLs with the WHATWG `URL` class, the same parser browsers use. It normalises a lot:

| You type | The browser actually uses |
|---|---|
| `http://3232235777/` | `http://192.168.1.1/` |
| `http://0300.0250.1.1/` | `http://192.168.1.1/` (leading zero = octal) |
| `http://%67oogle.com/` | `http://google.com/` |
| `http://pаypal.test/` (Cyrillic а) | `http://xn--pypal-4ve.test/` |
| `java⇥script:alert(1)` (with a tab) | `javascript:alert(1)` (tabs and newlines are removed) |
| `http://example.com:80/` | `http://example.com/` |

That is why PhishGuard looks at **two views**: the parsed URL (the browser's truth: where will this really go?) and the **raw input** (the evidence: was it disguised?).

---

## 2. How attackers disguise links

### 2.1 Subdomain tricks

`https://paypal.com.account-verify.example/signin`

People read left to right and stop at the first familiar thing. The brand and even a fake `.com.` come first, while the real registered domain (`account-verify.example`) sits at the end, cut off on a phone. PhishGuard reports `brand-in-subdomain`, `tld-in-subdomain` and `deep-subdomains`.

### 2.2 The userinfo (`@`) trick

`https://www.google.com@login-verify.example/`

The URL syntax (RFC 3986) allows `user:password@host`. Everything before the **last** `@` is a username, so the host is `login-verify.example`. Browsers handle such links differently: some show a warning, some silently drop the username from the address bar. But in an e-mail or chat message the reader only sees text that *starts* with `www.google.com`. PhishGuard reports `userinfo` and names the real host.

### 2.3 Homoglyphs and IDN homograph attacks

Domain names can contain non-ASCII letters (Internationalised Domain Names, IDN). Many alphabets have letters that look identical to Latin ones:

| Looks like | Actually | Code point |
|---|---|---|
| a | Cyrillic а | U+0430 |
| o | Greek ο | U+03BF |
| l | Cyrillic palochka ӏ | U+04CF |
| p | Cyrillic р | U+0440 |

`аррӏе.test` (all Cyrillic) and `apple.test` look the same on screen but are different domains. In DNS the Cyrillic one is stored as **punycode**: `xn--80ak6aa92e.test`.

Modern browsers apply *IDN display policies*: if a label mixes scripts suspiciously or resembles a famous domain, they show the `xn--` form instead. The policies differ between browsers, and they do not apply to link *text* in e-mails, PDFs or chat apps, where the attacker controls what is displayed.

PhishGuard:

1. decodes every `xn--` label with its own RFC 3492 decoder (`punycode` finding, which shows the Unicode form);
2. finds the scripts in each label using Unicode property escapes (`\p{Script=Cyrillic}`), and flags mixes that real languages don't use (`mixed-script`). This is inspired by the "highly restrictive" profile of Unicode UTS #39, which allows, for example, Japanese Han + Hiragana + Katakana + Latin;
3. flags single-script labels whose letters *all* imitate Latin (`confusable-label`);
4. computes a **skeleton** (section 4.4) and compares it with protected brands (`lookalike-domain`).

Legitimate IDNs are not punished beyond a small `punycode` weight: `münchen.example`, the Japanese `3年B組金八先生.jp`, or the Egyptian Arabic `مثال.مصر` (`xn--mgbh0fb.xn--wgbh1c`) all score **low**.

### 2.4 Typo-squatting and combosquatting

- **Typo-squatting:** register a near miss, such as `goolge` (letters swapped), `paypa1` (1 for l), `rnicrosoft` (rn for m) or `faceboook` (extra letter).
- **Combosquatting:** add words to the brand, such as `paypal-secure-login.example`.

PhishGuard measures edit distance and skeleton equality for the first (`lookalike-domain`), and whole-word brand matching for the second (`brand-in-domain`).

### 2.5 Link shorteners

`bit.ly/…` hides the destination until you click. Shorteners are legitimate, but they are also popular for hiding phishing links. PhishGuard can't (and won't) expand them, because expanding means fetching. It says so (`shortener`).

### 2.6 Disguised IP addresses

Browsers accept IPv4 addresses as one number, in hex, in octal, or with fewer than four parts:

```text
3232235777      = 0xC0A80101  = 0300.0250.1.1  = 192.168.257  = 192.168.1.1
```

Few people recognise `3232235777` as an address at all, which is the point. PhishGuard re-implements the WHATWG IPv4 parser (`parseIPv4`) on the raw host and reports both `ip-host` and `encoded-ip`.

### 2.7 Invisible characters and double extensions

- The right-to-left override (U+202E) reverses the text that follows. A file really called `…fdp.exe` can be displayed as `…exe.pdf`. Zero-width spaces can hide inside a brand name (`invisible-characters`).
- `invoice.pdf.exe` is a program pretending to be a PDF, especially on systems that hide the last extension (`risky-extension`, high severity).

### 2.8 What PhishGuard cannot see

Page content, certificates, domain age, reputation, redirects (including open redirects on trusted sites such as `trusted.example/redirect?url=evil`), and links inside QR codes or images. A brand-new domain with a neutral name serving a perfect fake page has a clean URL and scores low. This is the main limitation of URL-only analysis (see question 7).

---

## 3. Punycode, step by step (RFC 3492)

### 3.1 Why it exists

DNS only allows the letters a-z, digits and hyphens. IDNA converts each Unicode label into an ASCII-compatible form: the prefix `xn--` followed by the label encoded with **Punycode** (RFC 3492). `münchen` becomes `xn--mnchen-3ya`.

> Fun fact: sample (A) in RFC 3492 is Egyptian Arabic, «ليهمابتكلموشعربي؟» ("Why can't they just speak Arabic?"), encoded as `egbpdaj6bu4bxfgehfvwxn`. PhishGuard's tests decode it, along with the RFC's Chinese, Czech, Hebrew, Spanish and Japanese samples.

### 3.2 The format

```text
   m n c h e n - 3 y a
   └────┬────┘ │ └─┬─┘
  basic (ASCII) │  deltas: where and which non-ASCII characters to insert
  characters    └ last hyphen = delimiter
```

1. All ASCII characters of the original word, in order, come first.
2. If there were any, a `-` follows.
3. Then come one or more **deltas**, each a number written in base 36 (`a`-`z` = 0-25, `0`-`9` = 26-35).

### 3.3 The state counter `i`

The encoder and decoder agree on an imaginary walk through every possible (code point, position) pair:

```text
for n = 128, 129, 130, …            (every non-ASCII code point, in order)
  for position = 0 … length(output)  (every place it could be inserted)
     i = i + 1
```

So a single integer `i` encodes both **which** character to insert and **where**:

```text
code point = n + floor(i / (length + 1))
position   = i mod (length + 1)
```

Each delta says "advance `i` by this much, then insert". Deltas are differences, so they stay small, and small numbers need few digits.

### 3.4 Generalized variable-length integers

A delta is written least significant digit first. There is no length prefix. Instead, each digit position *k* (k = 36, 72, 108, …) has a **threshold** `t`:

```text
t = 1             if k ≤ bias
t = 26            if k ≥ bias + 26
t = k − bias      otherwise
```

A digit **smaller than `t` is the last digit**. Otherwise more digits follow, and the place value grows by `(36 − t)` each time. This is a mixed-radix number system whose radix adapts to how big the numbers usually are.

### 3.5 Bias adaptation

After every insertion the decoder recomputes `bias` from the last delta (`punyAdapt`). It scales the delta down (strongly the first time, using `damp = 700`, and then by half). It accounts for how long the string already is, and picks the bias that makes the *next* delta short. That is why punycode is compact for both Latin words with one accent and long CJK strings.

### 3.6 Worked example: `mnchen-3ya` → `münchen`

Start: output = `mnchen` (6 characters), `n = 128`, `bias = 72`, `i = 0`. Read the delta `3ya`:

| k | char | digit | i after this digit | t | last digit? | next weight w |
|---|---|---|---|---|---|---|
| 36 | `3` | 29 | 0 + 29×1 = **29** | 1 (k ≤ bias) | 29 ≥ 1, no | 1 × (36−1) = 35 |
| 72 | `y` | 24 | 29 + 24×35 = **869** | 1 (k ≤ bias) | 24 ≥ 1, no | 35 × 35 = 1225 |
| 108 | `a` | 0 | 869 + 0 = **869** | 26 (k ≥ bias+26) | 0 < 26, **yes** | |

Now insert. The output would have length 6 + 1 = 7:

- code point = 128 + floor(869 / 7) = 128 + 124 = **252 = U+00FC = ü**
- position = 869 mod 7 = **1**

Inserting `ü` at index 1 of `mnchen` gives **`münchen`**. (In other words, the encoder walked 124 full rounds of 7 positions from code point 128, plus 1 more.)

### 3.7 In the code

`punycodeDecode()` in `src/phishguard.js` follows RFC 3492 section 6.2 line by line, including the overflow checks (`maxInt = 0x7fffffff`). It throws `RangeError` on malformed input. `punycodeToUnicode()` applies it to each `xn--` label of a hostname and never throws: a broken label is shown as it is.

---

## 4. Edit distance and look-alike detection

### 4.1 Damerau-Levenshtein (optimal string alignment)

The edit distance between two strings is the minimum number of single-character **insertions, deletions and substitutions**. Damerau added **swaps of two neighbouring characters**, which matter because `goolge` is a typical typo. It is computed with dynamic programming: `d[i][j]` is the distance between the first `i` characters of `a` and the first `j` characters of `b`.

```text
d[i][0] = i          d[0][j] = j
d[i][j] = min( d[i-1][j]   + 1,                 delete
               d[i][j-1]   + 1,                 insert
               d[i-1][j-1] + (a[i]≠b[j] ? 1:0), substitute / match
               d[i-2][j-2] + 1   if a[i]=b[j-1] and a[i-1]=b[j] )   swap
```

PhishGuard implements the **optimal string alignment** (OSA) variant: a substring cannot be edited twice. So `ca → abc` costs 3, where unrestricted Damerau-Levenshtein says 2. For short domain names the difference does not matter, and OSA is simpler to explain. A test documents this behaviour.

### 4.2 Example: `paypa1` vs `paypal`

|   | ε | p | a | y | p | a | l |
|---|---|---|---|---|---|---|---|
| **ε** | 0 | 1 | 2 | 3 | 4 | 5 | 6 |
| **p** | 1 | 0 | 1 | 2 | 3 | 4 | 5 |
| **a** | 2 | 1 | 0 | 1 | 2 | 3 | 4 |
| **y** | 3 | 2 | 1 | 0 | 1 | 2 | 3 |
| **p** | 4 | 3 | 2 | 1 | 0 | 1 | 2 |
| **a** | 5 | 4 | 3 | 2 | 1 | 0 | 1 |
| **1** | 6 | 5 | 4 | 3 | 2 | 1 | **1** |

The bottom-right cell is the answer: **1** (substitute `1` → `l`).

**Complexity:** O(m·n) time and memory, where m and n are the string lengths. For domain labels (around 10 characters) compared against 11 protected names, this is negligible. The function works on Unicode **code points** (`Array.from`), not UTF-16 units, so a Cyrillic letter or an emoji counts as one character.

### 4.3 Skeletons: undoing visual tricks

Edit distance alone treats `g00gle` as two edits away from `google`, the same distance as `github` → `gitlab`. But only one of those pairs *looks* the same. The `skeleton()` function maps a string to what a human sees:

1. Non-Latin look-alikes become Latin: Cyrillic `а` → `a`, Greek `ο` → `o`, Armenian `օ` → `o`, …
2. Accents are stripped: `NFD` normalisation splits `é` into `e` + a combining accent, which is removed.
3. ASCII confusables are folded together: `0`→`o`, `1`/`i`→`l`, `3`→`e`, `5`→`s`.
4. Character pairs that look like one letter: `rn`→`m`, `vv`→`w`, `cl`→`d`.

Both sides are folded, so mapping `i` to `l` is safe even though it looks odd (`linkedin` and `1inkedin` both become `llnkedln`). Skeletons are only used for *comparison*. For *display*, `latinLookalike()` only does step 1, so explanations show readable words.

### 4.4 The look-alike rule

For each protected domain, compare its name (the registered label, e.g. `paypal`) with the candidate's name:

1. **Same skeleton** (and not identical) → *"Looks like paypal.com"* (high, 45).
2. Otherwise compute `min(distance(raw), distance(skeletons))`. If it is within the allowed distance → *"Very close to …"* (1 edit: high, 40; 2 edits: medium, 30).

The allowed distance depends on the protected name's length. It is 2 for names of 7+ letters, 1 for 5-6 letters and 0 for 4 or fewer. On short words, two edits can turn one real word into another (`github` ↔ `gitlab`). The skeleton rule still catches visual tricks on short names (`g00gle`). Comparing names rather than full domains means `paypa1.net` is caught as well as `paypa1.com`.

The exact protected domain, or any subdomain of it, is **trusted** (−30) instead.

### 4.5 Brand placement: whole words only

To find brands in subdomains, paths and combosquats, text is split into words (`tokenize`), and each word's skeleton is compared with each brand's skeleton. Matching whole words keeps `pineapple` from triggering `apple`. The price is missing glued-together forms like `paypalsecure`. That is a deliberate precision-over-recall choice, because brand findings carry heavy weights.

---

## 5. The scoring model

```text
score   = clamp( Σ finding.weight , 0, 100 )
verdict = low     if score < 25
          medium  if 25 ≤ score < 55
          high    if score ≥ 55
```

**Design rule:** *one* strong signal gives **medium** ("be careful"), and *several* signals together give **high** ("very likely phishing"). A single look-alike (45) is medium, while a look-alike plus a login keyword (45 + 12 = 57) is high.

- **Severity versus weight.** Severity says how worrying a finding is *on its own*. Weight is its contribution to the score. `encoded-ip` has high severity but only +20, because it always comes on top of `ip-host` (+25), for 45 in total.
- **Context-dependent weights.** Sensitive keywords count 5 alone (real login pages say "login" too), but 12 next to any other warning sign.
- **Negative weight.** A trusted protected domain gives −30, so a few weak findings on `accounts.google.com/signin` still end at 0.
- **Fail closed.** Unparseable input, or input longer than 8,192 characters, gives 60 (high). `javascript:` and `data:` give 100.
- **No hidden logic.** A test asserts that `score === clamp(sum of weights)` and `verdict === verdictFor(score)` for every result.

Worked examples (real outputs):

| URL | Findings (weights) | Score | Verdict |
|---|---|---|---|
| `https://mail.google.com/mail/u/0/` | trusted (−30) | 0 | low |
| `https://example.xyz/` | abused TLD (10) | 10 | low |
| `https://bit.ly/abc` | shortener (25) | 25 | medium |
| `https://rnicrosoft.test/` | look-alike of microsoft.com (45) | 45 | medium |
| `paypa1.test/login` | look-alike (45) + keywords (12) + no-scheme (0) | 57 | high |
| `http://paypal.com.account-verify.example/signin` | brand in subdomain (35) + `.com.` in subdomain (20) + keywords (12) + http (10) | 77 | high |

**Where do the weights come from?** Expert judgement, written down in one table (`WEIGHTS`). The crafted fixtures in `test/fixtures/urls.json` (benign must be low, suspicious must be at least medium) catch regressions when weights change. They are **not** an accuracy measurement. Measuring accuracy needs a labelled real-world dataset (see question 6 and the roadmap).

---

## 6. Code walk-through

### 6.1 Map of `src/phishguard.js`

| Section | What's inside |
|---|---|
| Types | JSDoc typedefs: `Finding`, `AnalysisResult`, `AnalyzeOptions` |
| 1. Configuration | Protected domains, suffix list, shorteners, TLDs, keywords, `WEIGHTS`, `LIMITS`, `VERDICT_THRESHOLDS` |
| 2. Look-alike characters | `LATIN_LOOKALIKES`, `latinLookalike()`, `skeleton()` |
| 3. Punycode | `punycodeDecode()`, `punycodeToUnicode()` |
| 4. IPv4 parsing | `parseIPv4()` (WHATWG rules: hex, octal, 1-4 parts) |
| 5. Domain helpers | `domainParts()`, `registeredDomainOf()` |
| 6. Edit distance | `editDistance()`, `allowedEditDistance()` |
| 7. Unicode scripts | `scriptsOf()`, allowed script mixes |
| 8. Scoring | `scoreFindings()`, `verdictFor()` |
| 9. Text utilities | `finding()`, `safeDecode()`, `tokenize()`, … |
| 10. Parsing into a Context | `cleanInput()`, `detectScheme()`, `rawAuthorityParts()`, `buildContext()` |
| 11. The checks | One small pure function per check |
| 12. Public entry point | `analyzeUrl()` |

### 6.2 Data flow

```text
analyzeUrl(input, options)
  ├─ resolveSettings(options)   lists → Sets, protected domains → { domain, label, skeleton }
  ├─ buildContext(input)        clean like the browser → detect scheme → new URL() → raw authority
  │     └─ fatal?               unparseable / javascript: / data:  → return early with that finding
  ├─ runChecks(ctx)             scheme, invisible chars, then every HOST_CHECK, then keywords last
  ├─ sort by weight (stable)    deterministic order
  └─ score → verdict            clamp(sum) and thresholds
```

The **Context** is computed once and shared by every check. It holds the parsed `URL`, the raw userinfo/host/rest as typed, the ASCII and Unicode hostname, the registered domain, label, suffix and subdomains, the decoded path and query, and the trusted protected domain if there is one. Checks never re-parse anything.

### 6.3 Anatomy of a check

Every check has the same shape: take the context, return zero or more findings.

```js
/** Non-default ports. (simplified) */
function checkPort(ctx) {
  if (!ctx.url.port) return [];            // the URL parser already drops default ports
  return [
    finding('non-standard-port', 'medium', WEIGHTS.nonStandardPort,
      `Unusual port (:${ctx.url.port})`,
      'Websites normally use the default port … An explicit port often means a self-hosted, temporary or misconfigured server.'),
  ];
}
```

**Adding a new check:** write a function like the one above, add its weight to `WEIGHTS`, add it to `HOST_CHECKS`, and write a positive and a negative test in `test/checks.test.js`. The CLI and the demo pick it up automatically.

### 6.4 The other pieces

- **`bin/phishguard.js`** parses arguments (`--json`, `--no-color`, `--`), prints a wrapped report, and escapes control and bidi characters so a hostile URL cannot inject terminal escape sequences.
- **`demo/`** has `index.html` (strict CSP and Trusted Types, no inline code), `demo.js` (renders only with `createElement` + `textContent`) and `demo.css` (light/dark tokens, responsive, reduced-motion aware).
- **`scripts/serve.js`** is a small (about 70 lines) static server for local use. It listens on 127.0.0.1 only, is read-only, serves an allowlist of folders, and is safe against path traversal.
- **`test/`** has one file per area: punycode (RFC samples), domains, IPv4, edit distance and scripts, every check (positive and negative), scoring, crafted fixtures, the CLI, robustness (seeded fuzzing, an input-length cap and a time bound on adversarial inputs, which guard against ReDoS and quadratic blow-ups), and static safety guards. The guards check that the core has no imports or network APIs, that the demo has no `innerHTML` and a strict CSP, and that examples use only reserved domains.

---

## 7. Ten likely interview questions

**1. Why does PhishGuard never fetch the URL? Wouldn't looking at the page be more accurate?**
Fetching would be more informative, but it changes the security model. Opening an attacker's link can trigger a drive-by download, confirm to the attacker that the link was opened (many phishing kits log visitors or show different content to scanners), and on a server it creates an SSRF risk. Static analysis is safe on any input, private (nothing leaves the device), deterministic and instant, and it works offline in the browser. The trade-off is blindness to page content, certificates and domain age. That is why the roadmap keeps reputation lookups opt-in and separate from the static core.

**2. What is a registered domain, and why do you need a suffix list?**
The registered domain (eTLD+1) is the public suffix plus one label. Whoever owns it controls every subdomain to its left, so it answers "who am I really talking to?" You cannot get it by taking the last two labels: `bbc.co.uk` is under `co.uk`, and `alice.github.io` belongs to Alice, not GitHub. Browsers use the Public Suffix List for this, also to scope cookies. I ship a small subset with longest-match lookup and document that production code should use the full PSL.

**3. Explain an IDN homograph attack and how your tool detects it.**
Unicode has letters from other scripts that look identical to Latin letters, for example Cyrillic `а` (U+0430). An attacker registers `pаypal`, which is stored in DNS as `xn--pypal-4ve`. I decode the punycode myself, detect which scripts each label uses with Unicode property escapes, and flag mixes that real languages don't use (Latin + Cyrillic) following UTS #39. I also flag labels made entirely of look-alikes, and compare a homoglyph *skeleton* of the name against protected brands. Legitimate IDNs like `münchen` or Arabic `مصر` domains stay low.

**4. Walk me through punycode decoding.**
ASCII characters are copied from before the last hyphen. The rest is a series of deltas, each a little-endian base-36 number with no length field. Each digit position has a threshold `t` (derived from a running bias), and a digit below `t` ends the number. The decoded value advances a counter `i` that encodes both the code point (`n += i div (len+1)`) and the insert position (`i mod (len+1)`). After each insertion the bias is re-tuned so the next delta needs as few digits as possible. For `mnchen-3ya` the delta is 869: code point 128 + 869 div 7 = 252 (`ü`) at position 869 mod 7 = 1.

**5. Why Damerau-Levenshtein, what is its complexity, and why not just "distance ≤ 2"?**
Typos are mostly single insertions, deletions, substitutions and *swapped neighbours* (`goolge`). Plain Levenshtein counts a swap as 2, Damerau as 1. It is O(m·n) dynamic programming, trivial for domain labels. A flat threshold of 2 on short names flags real, unrelated sites, since `github` and `gitlab` are two edits apart. So the threshold scales with length, and visual tricks are caught separately by skeleton equality (`g00gle` → `google`). I also use the OSA variant and can explain how it differs from full Damerau-Levenshtein.

**6. How did you choose the weights, and how would you evaluate the tool properly?**
The weights are expert judgement, kept in one table with a simple rule: one strong signal gives medium, stacked signals give high. My fixtures are crafted to exercise the checks, so they are regression tests, not an evaluation. A real evaluation needs a labelled dataset, for example PhishTank or OpenPhish for phishing and a top-sites list such as Tranco for benign URLs. It should use a **time-based** split (attackers adapt) and report precision, recall and the false-positive rate at the chosen threshold. The base rate also matters: if 1% of links are phishing, even a 1% false-positive rate means roughly half of all alerts are false alarms.

**7. How would an attacker evade PhishGuard?**
They would use a fresh domain with a neutral name (no brand, no hyphens, `.com`, HTTPS), which gives a clean URL. They could also host on a compromised legitimate site, chain through an open redirect on a trusted domain, hide the link in a QR code or image, or glue words together (`paypalsecure`) to dodge whole-word brand matching. URL heuristics are one layer of defence in depth. They complement reputation services (Safe Browsing), e-mail authentication (SPF, DKIM, DMARC), phishing-resistant MFA (FIDO2 or passkeys, which defeat credential phishing even when the user is fooled), and user training. That last one is what the explanations are for.

**8. How is the demo page itself protected?**
The analysed URL is untrusted input, so it is never used as HTML or as a link. Everything is rendered with `createElement` and `textContent`, and the URL appears only as text inside `<code>`. A strict CSP in a `<meta>` tag sets `default-src 'none'`, allows scripts and styles only from `'self'` (no inline code, hence separate files), and blocks connections (`connect-src 'none'`) and form submission (`form-action 'none'`). It also enables Trusted Types (`require-trusted-types-for 'script'`), so even an accidental `innerHTML` throws in supporting browsers. `frame-ancestors` cannot be set in a meta tag, so it has to be an HTTP header. Static tests guard all of this.

**9. Why does `http://3232235777/` open 192.168.1.1, and how do you detect it?**
The WHATWG URL standard keeps the old `inet_aton` behaviour. An IPv4 host can have 1-4 parts, each in decimal, hex (`0x`) or octal (leading `0`), and the last part fills the remaining bytes. 3232235777 = 0xC0A80101 = 192·2²⁴ + 168·2¹⁶ + 1·2⁸ + 1. The `URL` parser normalises it to `192.168.1.1`, which erases the evidence, so I extract the raw host from the input and run my own parser on it. If the raw form is not canonical dotted decimal, it was disguised. I use plain arithmetic instead of bit shifts, because most JavaScript bit operators (`<<`, `>>`, `|`, `&`) work on signed 32-bit integers, so addresses from 128.0.0.0 upwards would come out negative.

**10. How do you make the same code run in the browser and in Node, and how would you ship it as an extension?**
The core has **no imports** and uses only standard ECMAScript plus the `URL` class, which both platforms provide. Node-specific code (argument parsing, `process`, terminal output) lives only in the CLI, and a test fails if the core ever references `process`, `document` or `fetch`. For a Manifest V3 extension I would import the same module. A content script would check a link on hover or focus and show the explanations in a small, Shadow-DOM-isolated tooltip. Permissions would be kept minimal (`activeTab` rather than broad host permissions), and the extension would make no network calls by default.
