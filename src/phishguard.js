/**
 * PhishGuard: an explainable, static phishing-URL risk analyzer.
 *
 * The rules this file follows (they explain most of the design choices):
 *
 *  1. Static analysis only. We never fetch, open, resolve or preview the URL.
 *     The only parsing help we use is the WHATWG `URL` class. It only processes
 *     strings and is built into every modern browser and into Node 18+.
 *  2. No imports. The same file runs in a browser `<script type="module">` and
 *     in Node, so the live demo and the CLI always give the same answer.
 *  3. Explainable. Each check is a small pure function. It returns findings
 *     that carry a plain-English explanation. The score is the sum of the
 *     findings' weights, so anyone can audit how a URL got its verdict.
 *  4. Deterministic. The same input and options always give the same output.
 *     There are no clocks, no randomness and no network calls.
 *
 * @module phishguard
 * @author Gana Waleed
 * @license MIT
 */

// ---------------------------------------------------------------------------
// Types (JSDoc only, so the file stays plain JavaScript)
// ---------------------------------------------------------------------------

/**
 * @typedef {'info'|'low'|'medium'|'high'} Severity
 * @typedef {'low'|'medium'|'high'} Verdict
 */

/**
 * One reason the URL looks risky (or, for negative weights, reassuring).
 * @typedef {Object} Finding
 * @property {string}   id          Stable machine-readable id, e.g. "ip-host".
 * @property {Severity} severity    How worrying this signal is on its own.
 * @property {number}   weight      Points added to the score (negative = reassuring).
 * @property {string}   title       Short headline for humans.
 * @property {string}   explanation Plain-English reason, specific to this URL.
 */

/**
 * @typedef {Object} AnalysisResult
 * @property {string}      input            Exactly what the caller passed in.
 * @property {string|null} normalizedUrl    The URL as a browser would serialise it.
 * @property {string|null} hostname         ASCII (punycode) hostname, no trailing dot.
 * @property {string|null} registeredDomain The part someone actually registered, e.g. "example.co.uk".
 * @property {number}      score            0-100, higher means riskier.
 * @property {Verdict}     verdict          'low' | 'medium' | 'high'.
 * @property {Finding[]}   findings         Sorted from heaviest to lightest weight.
 */

/**
 * @typedef {Object} AnalyzeOptions
 * @property {string[]} [protectedDomains] Replaces DEFAULT_PROTECTED_DOMAINS (spread the default to extend it).
 * @property {string[]} [abusedTlds]       Replaces ABUSED_TLDS.
 * @property {string[]} [shorteners]       Replaces URL_SHORTENERS.
 * @property {string[]} [extraSuffixes]    Added to MULTI_PART_SUFFIXES (e.g. ["com.ng"]).
 * @property {number}   [maxEditDistance]  Upper bound for typo-squat detection (default 2).
 */

// ---------------------------------------------------------------------------
// 1. Configuration: every list and number the analyzer uses lives here
// ---------------------------------------------------------------------------

/** Well-known global services that phishers love to imitate. */
export const DEFAULT_PROTECTED_DOMAINS = Object.freeze([
  'google.com',
  'microsoft.com',
  'apple.com',
  'amazon.com',
  'paypal.com',
  'facebook.com',
  'instagram.com',
  'whatsapp.com',
  'netflix.com',
  'github.com',
  'linkedin.com',
]);

/**
 * A small, hand-picked subset of the Public Suffix List (PSL): endings under
 * which people register names, so "example.co.uk" is the registered domain,
 * not "co.uk". Production code should use the full PSL
 * (https://publicsuffix.org/), which has thousands of entries and changes
 * often. This list is only big enough for the demo and the tests.
 */
export const MULTI_PART_SUFFIXES = Object.freeze([
  // United Kingdom
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'ltd.uk', 'plc.uk', 'nhs.uk', 'sch.uk',
  // Egypt
  'com.eg', 'edu.eg', 'gov.eg', 'org.eg', 'net.eg', 'sci.eg', 'eun.eg', 'mil.eg', 'name.eg', 'info.eg',
  // Australia, Japan, Brazil, China and a few other common ones
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'com.br', 'net.br', 'org.br', 'gov.br',
  'com.cn', 'net.cn', 'org.cn', 'edu.cn', 'gov.cn',
  'co.in', 'co.nz', 'co.za', 'co.kr', 'com.mx', 'com.tr', 'com.sa', 'com.sg', 'com.hk',
  // "Private" suffixes: shared hosting platforms where anyone can get a
  // subdomain, so "alice.github.io" and "bob.github.io" have different owners.
  'github.io', 'gitlab.io', 'netlify.app', 'vercel.app', 'pages.dev', 'workers.dev',
  'web.app', 'firebaseapp.com', 'herokuapp.com', 'blogspot.com', 'azurewebsites.net', 'glitch.me',
]);

/** The suffixes above where anyone can publish a site for free in minutes. */
export const HOSTING_SUFFIXES = Object.freeze([
  'github.io', 'gitlab.io', 'netlify.app', 'vercel.app', 'pages.dev', 'workers.dev',
  'web.app', 'firebaseapp.com', 'herokuapp.com', 'blogspot.com', 'azurewebsites.net', 'glitch.me',
]);

/** Link shorteners hide where a link really goes until you click it. */
export const URL_SHORTENERS = Object.freeze([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'v.gd', 'buff.ly', 'rebrand.ly',
  'cutt.ly', 'shorturl.at', 'rb.gy', 'tiny.cc', 't.ly', 's.id', 'bit.do', 'lnkd.in',
]);

/**
 * TLDs that appear often in phishing reports. The list is short on purpose:
 * most domains under these endings are harmless, so this is a weak signal.
 * "zip" and "mov" are here because they look like file names.
 */
export const ABUSED_TLDS = Object.freeze(['tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'icu', 'zip', 'mov']);

/** Words that credential-phishing pages use to sound urgent or official. */
export const SENSITIVE_KEYWORDS = Object.freeze([
  'login', 'log-in', 'logon', 'signin', 'sign-in', 'verify', 'verification', 'account',
  'update', 'secure', 'wallet', 'password', 'passwd', 'bank', 'confirm', 'billing',
]);

/** File types that can run code when opened (on at least one major OS). */
export const RISKY_EXTENSIONS = Object.freeze(['exe', 'apk', 'scr', 'msi', 'bat', 'js', 'cmd', 'vbs', 'ps1', 'jar', 'hta']);

/** Harmless-looking extensions used as a disguise, e.g. "invoice.pdf.exe". */
const DECOY_EXTENSIONS = Object.freeze(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'jpg', 'jpeg', 'png', 'txt']);

/** Subdomain labels that look like the end of a domain ("paypal.com.evil.example"). */
const TLD_LOOKALIKE_LABELS = new Set(['com', 'net', 'org', 'edu', 'gov', 'co', 'info', 'biz']);

/**
 * How much each signal adds to the score. Keeping all weights in one table
 * makes the scoring model easy to review and tune.
 * Rule of thumb: one strong signal is enough for "medium", and several
 * signals together reach "high".
 */
export const WEIGHTS = Object.freeze({
  unparseable: 60,
  dangerousScheme: 100,
  notHttps: 10,
  unusualScheme: 15,
  invisibleCharacters: 30,
  userinfo: 40,
  userinfoLooksLikeDomain: 55,
  ipHost: 25,
  encodedIp: 20,
  encodedHostname: 20,
  punycode: 10,
  mixedScript: 35,
  confusableLabel: 25,
  trustedDomain: -30,
  lookalikeHomoglyph: 45,
  lookalikeOneEdit: 40,
  lookalikeTwoEdits: 30,
  brandInSubdomain: 35,
  brandInDomain: 25,
  brandOnHosting: 25,
  brandInPath: 15,
  brandOtherSuffix: 10,
  deepSubdomains: 10,
  veryDeepSubdomains: 20,
  tldInSubdomain: 20,
  longUrl: 10,
  longHostname: 10,
  manyHyphens: 10,
  manyDigits: 10,
  shortener: 25,
  freeHosting: 10,
  abusedTld: 10,
  nonStandardPort: 15,
  heavyEncoding: 10,
  doubleEncoding: 20,
  riskyExtension: 20,
  disguisedExtension: 35,
  keywordsAlone: 5,
  keywordsCombined: 12,
});

/** Thresholds for the "how much is too much" checks. */
export const LIMITS = Object.freeze({
  deepSubdomains: 3, // labels before the registered domain
  veryDeepSubdomains: 5,
  longUrl: 200, // characters in the normalised URL
  longHostname: 50, // characters in the hostname
  manyHyphens: 2, // in the registered label
  manyDigits: 4, // in the registered label
  heavyEncoding: 10, // %XX sequences after the host
  maxInputLength: 8192, // longer input is refused (fail closed); real links are far shorter
});

/**
 * Verdict thresholds: score < 25 is low, 25 to 54 is medium, 55 or more is high.
 */
export const VERDICT_THRESHOLDS = Object.freeze({ medium: 25, high: 55 });

// ---------------------------------------------------------------------------
// 2. Look-alike characters (homoglyphs)
// ---------------------------------------------------------------------------

/**
 * Non-Latin characters that render (almost) identically to a Latin letter.
 * This is a small, hand-checked subset of Unicode's confusables.txt (UTS #39).
 * Code points are written as escapes on purpose: as literal characters they
 * would look exactly like the Latin letter, which is the whole problem.
 */
const LATIN_LOOKALIKES = Object.freeze({
  // Cyrillic
  '\u{430}': 'a', // а
  '\u{441}': 'c', // с
  '\u{501}': 'd', // ԁ
  '\u{435}': 'e', // е
  '\u{4bb}': 'h', // һ
  '\u{456}': 'i', // і (Ukrainian i)
  '\u{458}': 'j', // ј
  '\u{4cf}': 'l', // ӏ (palochka)
  '\u{43e}': 'o', // о
  '\u{440}': 'p', // р
  '\u{51b}': 'q', // ԛ
  '\u{455}': 's', // ѕ
  '\u{475}': 'v', // ѵ
  '\u{51d}': 'w', // ԝ
  '\u{445}': 'x', // х
  '\u{443}': 'y', // у
  // Greek
  '\u{3b1}': 'a', // α
  '\u{3f2}': 'c', // ϲ (lunate sigma)
  '\u{3b9}': 'i', // ι
  '\u{3ba}': 'k', // κ
  '\u{3bf}': 'o', // ο
  '\u{3c1}': 'p', // ρ
  '\u{3c5}': 'u', // υ
  '\u{3bd}': 'v', // ν
  '\u{3c7}': 'x', // χ
  '\u{3b3}': 'y', // γ
  // Armenian
  '\u{570}': 'h', // հ
  '\u{578}': 'n', // ո
  '\u{585}': 'o', // օ
  '\u{57d}': 'u', // ս
  // Latin letters from other blocks
  '\u{131}': 'i', // ı (dotless i)
  '\u{251}': 'a', // ɑ (Latin alpha)
  '\u{261}': 'g', // ɡ (script g)
  '\u{269}': 'i', // ɩ (Latin iota)
  '\u{1c0}': 'l', // ǀ (dental click)
});

/**
 * ASCII characters that pass for each other in many fonts, folded to one
 * representative ("paypa1" and "paypal" both become "paypal"). Both sides of
 * a comparison are folded, so mapping "i" to "l" is safe even though it looks odd.
 */
const ASCII_FOLDS = Object.freeze({ 0: 'o', 1: 'l', i: 'l', 3: 'e', 5: 's' });

/** Character pairs that look like a single letter: "rn" looks like "m". */
const SEQUENCE_FOLDS = Object.freeze([
  ['rn', 'm'],
  ['vv', 'w'],
  ['cl', 'd'],
]);

/**
 * Replace non-Latin look-alike characters with the Latin letter they imitate.
 * Used for *display* ("this Cyrillic label is made to look like 'apple'").
 * @param {string} text
 * @returns {string}
 */
export function latinLookalike(text) {
  return Array.from(text.toLowerCase(), (ch) => LATIN_LOOKALIKES[ch] ?? ch).join('');
}

/**
 * The "skeleton" of a string: what it looks like once every visual trick is
 * undone. Two strings with the same skeleton look the same to a human.
 * Used for *comparison* only. The output can look odd ("linkedin" becomes "llnkedln").
 * @param {string} text
 * @returns {string}
 */
export function skeleton(text) {
  // 1. Cyrillic/Greek/... look-alikes become Latin.
  // 2. Accents are stripped: NFD splits "é" into "e" + a combining mark, and we drop the marks.
  let s = latinLookalike(text).normalize('NFD').replace(/\p{M}/gu, '');
  // 3. ASCII confusables (0/o, 1/l/i, ...) are folded together.
  s = Array.from(s, (ch) => ASCII_FOLDS[ch] ?? ch).join('');
  // 4. Multi-character tricks ("rn" for "m").
  for (const [from, to] of SEQUENCE_FOLDS) s = s.split(from).join(to);
  return s;
}

// ---------------------------------------------------------------------------
// 3. Punycode (RFC 3492), implemented from the RFC with no library
// ---------------------------------------------------------------------------

/** Parameter values that RFC 3492 section 5 fixes for IDNA. */
const PUNY = Object.freeze({
  base: 36,
  tMin: 1,
  tMax: 26,
  skew: 38,
  damp: 700,
  initialBias: 72,
  initialN: 0x80, // the first non-ASCII code point
  maxInt: 0x7fffffff, // the RFC's overflow guard (32-bit signed)
});

/**
 * Value of one base-36 punycode digit: a-z/A-Z are 0-25 and 0-9 are 26-35.
 * Returns `base` (an impossible digit) for anything else.
 * @param {number} code char code
 * @returns {number}
 */
function punyDigitValue(code) {
  if (code >= 0x30 && code <= 0x39) return code - 0x30 + 26; // '0'-'9'
  if (code >= 0x41 && code <= 0x5a) return code - 0x41; // 'A'-'Z'
  if (code >= 0x61 && code <= 0x7a) return code - 0x61; // 'a'-'z'
  return PUNY.base;
}

/**
 * Bias adaptation (RFC 3492 section 6.1). After each inserted character the
 * decoder adjusts the bias so the next delta uses the fewest digits. This
 * lets punycode stay short for both alphabetic and CJK text.
 * @param {number} delta
 * @param {number} numPoints
 * @param {boolean} firstTime
 * @returns {number}
 */
function punyAdapt(delta, numPoints, firstTime) {
  const { base, tMin, tMax, skew, damp } = PUNY;
  let d = firstTime ? Math.floor(delta / damp) : Math.floor(delta / 2);
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > Math.floor(((base - tMin) * tMax) / 2)) {
    d = Math.floor(d / (base - tMin));
    k += base;
  }
  return k + Math.floor(((base - tMin + 1) * d) / (d + skew));
}

/**
 * Decode one punycode string (the part after "xn--") into Unicode.
 * Follows the decoding procedure in RFC 3492 section 6.2.
 *
 * @example punycodeDecode('mnchen-3ya') // => 'münchen'
 * @param {string} input
 * @returns {string}
 * @throws {RangeError} on malformed input
 */
export function punycodeDecode(input) {
  const { base, tMin, tMax, initialBias, initialN, maxInt } = PUNY;
  /** @type {number[]} code points decoded so far */
  const output = [];

  // Step 1: the ASCII ("basic") characters are stored first, in order, before
  // the LAST hyphen. Copy them to the output unchanged.
  const delimiter = input.lastIndexOf('-');
  const basicLength = delimiter > 0 ? delimiter : 0;
  for (let j = 0; j < basicLength; j++) {
    const code = input.charCodeAt(j);
    if (code >= 0x80) throw new RangeError('punycode: non-ASCII character in the basic section');
    output.push(code);
  }

  // Step 2: each remaining group of digits is a variable-length integer (a
  // "delta"). The decoder walks through every (code point, position) pair in
  // order. The delta says how many pairs to skip before the next insertion.
  let n = initialN; // current code point being inserted
  let bias = initialBias;
  let i = 0; // combined position/code-point state
  let pos = basicLength > 0 ? basicLength + 1 : 0;

  while (pos < input.length) {
    const oldI = i;
    let weight = 1;
    // Read one generalized variable-length integer, least significant digit first.
    for (let k = base; ; k += base) {
      if (pos >= input.length) throw new RangeError('punycode: truncated input');
      const digit = punyDigitValue(input.charCodeAt(pos++));
      if (digit >= base) throw new RangeError('punycode: invalid character');
      if (digit > Math.floor((maxInt - i) / weight)) throw new RangeError('punycode: overflow');
      i += digit * weight;
      // The threshold t decides whether this digit is the last one.
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      if (weight > Math.floor(maxInt / (base - t))) throw new RangeError('punycode: overflow');
      weight *= base - t;
    }

    const length = output.length + 1;
    bias = punyAdapt(i - oldI, length, oldI === 0);
    // i encodes both "which code point" (i / length) and "where" (i % length).
    if (Math.floor(i / length) > maxInt - n) throw new RangeError('punycode: overflow');
    n += Math.floor(i / length);
    i %= length;
    if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) throw new RangeError('punycode: invalid code point');
    output.splice(i, 0, n);
    i++;
  }

  return String.fromCodePoint(...output);
}

/**
 * Convert every "xn--" label of a hostname to Unicode. A label that fails to
 * decode is left as it is, so this function never throws.
 * @example punycodeToUnicode('xn--mnchen-3ya.de') // => 'münchen.de'
 * @param {string} hostname
 * @returns {string}
 */
export function punycodeToUnicode(hostname) {
  return hostname
    .split('.')
    .map((label) => {
      if (!/^xn--/i.test(label)) return label;
      try {
        return punycodeDecode(label.slice(4));
      } catch {
        return label;
      }
    })
    .join('.');
}

// ---------------------------------------------------------------------------
// 4. IPv4 parsing (the way browsers do it, including the odd forms)
// ---------------------------------------------------------------------------

/**
 * Parse one IPv4 part as the WHATWG URL spec does: "0x" means hex, a leading
 * "0" means octal, anything else is decimal.
 * @param {string} part
 * @returns {number|null}
 */
function parseIPv4Number(part) {
  if (part === '') return null;
  let radix = 10;
  let digits = part;
  if (/^0x/i.test(part)) {
    radix = 16;
    digits = part.slice(2);
  } else if (part.length > 1 && part.startsWith('0')) {
    radix = 8;
    digits = part.slice(1);
  }
  if (digits === '') return 0; // "0x" on its own means zero
  const valid = radix === 16 ? /^[0-9a-f]+$/i : radix === 8 ? /^[0-7]+$/ : /^[0-9]+$/;
  return valid.test(digits) ? parseInt(digits, radix) : null;
}

/**
 * Interpret a host the way a browser does when it looks like an IPv4
 * address. Browsers accept 1-4 parts in decimal, hex or octal, so
 * "3232235777", "0xC0A80101" and "0300.0250.1.1" all mean 192.168.1.1.
 *
 * @param {string} host raw host text (no port, no brackets)
 * @returns {{ address: string, canonical: boolean } | null}
 *   `canonical` is false when the host was written in an unusual form.
 */
export function parseIPv4(host) {
  const parts = host.split('.');
  if (parts.length > 1 && parts[parts.length - 1] === '') parts.pop(); // trailing dot
  if (parts.length === 0 || parts.length > 4) return null;

  const numbers = parts.map(parseIPv4Number);
  if (numbers.some((n) => n === null)) return null;
  const nums = /** @type {number[]} */ (numbers);

  // Every part except the last is one byte. The last part fills the bytes
  // that are left: in "192.168.257", 257 covers the last two bytes.
  if (nums.slice(0, -1).some((n) => n > 255)) return null;
  const last = nums[nums.length - 1];
  if (last >= 256 ** (5 - nums.length)) return null;

  let value = last;
  nums.slice(0, -1).forEach((n, index) => {
    value += n * 256 ** (3 - index);
  });
  // Plain arithmetic, not bit operators: most JavaScript bit operators work
  // on 32-bit *signed* integers, so addresses at 128.0.0.0 and above would
  // come out negative.
  const address = [2 ** 24, 2 ** 16, 2 ** 8, 1].map((unit) => Math.floor(value / unit) % 256).join('.');
  return { address, canonical: host.replace(/\.$/, '') === address };
}

// ---------------------------------------------------------------------------
// 5. Domain helpers
// ---------------------------------------------------------------------------

const DEFAULT_SUFFIX_SET = new Set(MULTI_PART_SUFFIXES);

/** Cache: suffix set → number of labels in its longest entry (e.g. 2 for "co.uk"). */
const maxSuffixLabelsCache = new WeakMap();

/** @param {Set<string>} suffixes */
function maxSuffixLabels(suffixes) {
  let max = maxSuffixLabelsCache.get(suffixes);
  if (max === undefined) {
    max = Math.max(1, ...Array.from(suffixes, (s) => s.split('.').length));
    maxSuffixLabelsCache.set(suffixes, max);
  }
  return max;
}

/**
 * @typedef {Object} DomainParts
 * @property {string}   publicSuffix     e.g. "co.uk"
 * @property {string}   registeredDomain e.g. "example.co.uk"
 * @property {string}   registeredLabel  e.g. "example"
 * @property {string[]} subdomainLabels  e.g. ["www"]
 */

/**
 * Split a hostname into subdomains, registered name and public suffix.
 * Returns null for IP addresses, single-label hosts ("localhost") and hosts
 * that are themselves a public suffix ("co.uk").
 *
 * @param {string} hostname
 * @param {Set<string>|string[]} [suffixes] multi-part suffixes to recognise
 * @returns {DomainParts|null}
 */
export function domainParts(hostname, suffixes = DEFAULT_SUFFIX_SET) {
  const host = String(hostname).toLowerCase().replace(/\.$/, '');
  if (!host || host.startsWith('[') || parseIPv4(host)) return null;
  const labels = host.split('.');
  if (labels.length < 2 || labels.includes('')) return null;

  const known = suffixes instanceof Set ? suffixes : new Set(suffixes);
  // Longest match wins, as in the PSL algorithm: try the longest possible
  // ending first ("a.b.c", then "b.c"). No suffix has more labels than the
  // longest list entry, so we only try that many. If nothing matches, the
  // last label on its own is the suffix.
  let suffixLength = 1;
  for (let n = Math.min(maxSuffixLabels(known), labels.length); n > 1; n--) {
    if (known.has(labels.slice(-n).join('.'))) {
      suffixLength = n;
      break;
    }
  }
  if (labels.length <= suffixLength) return null;

  const registered = labels.slice(-(suffixLength + 1));
  return {
    publicSuffix: registered.slice(1).join('.'),
    registeredDomain: registered.join('.'),
    registeredLabel: registered[0],
    subdomainLabels: labels.slice(0, -(suffixLength + 1)),
  };
}

/**
 * The registered domain (eTLD+1) of a hostname, e.g.
 * "mail.google.com" → "google.com", "www.bbc.co.uk" → "bbc.co.uk".
 * @param {string} hostname
 * @param {Set<string>|string[]} [suffixes]
 * @returns {string|null}
 */
export function registeredDomainOf(hostname, suffixes = DEFAULT_SUFFIX_SET) {
  return domainParts(hostname, suffixes)?.registeredDomain ?? null;
}

// ---------------------------------------------------------------------------
// 6. Edit distance
// ---------------------------------------------------------------------------

/**
 * Damerau-Levenshtein distance, "optimal string alignment" variant: the
 * minimum number of single-character insertions, deletions, substitutions or
 * swaps of two neighbouring characters needed to turn `a` into `b`.
 * ("paypal" → "paypa1" = 1, "google" → "goolge" = 1.)
 *
 * This is classic dynamic programming. d[i][j] is the distance between the
 * first i characters of a and the first j characters of b. It runs in
 * O(len(a) * len(b)) time, which is tiny for domain names. It works on code
 * points, so a Cyrillic letter counts as one character.
 *
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
export function editDistance(a, b) {
  const s = Array.from(a);
  const t = Array.from(b);
  /** @type {number[][]} */
  const d = Array.from({ length: s.length + 1 }, (_, i) => [i, ...new Array(t.length).fill(0)]);
  for (let j = 0; j <= t.length; j++) d[0][j] = j;

  for (let i = 1; i <= s.length; i++) {
    for (let j = 1; j <= t.length; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      d[i][j] = Math.min(
        d[i - 1][j] + 1, // delete
        d[i][j - 1] + 1, // insert
        d[i - 1][j - 1] + cost, // substitute (or match)
      );
      // Swap of two neighbours ("ab" ↔ "ba") counts as one edit.
      if (i > 1 && j > 1 && s[i - 1] === t[j - 2] && s[i - 2] === t[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
  }
  return d[s.length][t.length];
}

/**
 * How many edits still count as a "typo" of a protected name. Short names
 * have many innocent neighbours ("github" is two edits from "gitlab"), so we
 * allow fewer edits for them.
 * @param {string} protectedLabel
 * @param {number} max user-configurable ceiling
 * @returns {number}
 */
function allowedEditDistance(protectedLabel, max) {
  const length = Array.from(protectedLabel).length;
  const byLength = length >= 7 ? 2 : length >= 5 ? 1 : 0;
  return Math.min(max, byLength);
}

// ---------------------------------------------------------------------------
// 7. Unicode scripts
// ---------------------------------------------------------------------------

/** Scripts we name explicitly. Any other letter is reported as "Other". */
const SCRIPT_PATTERNS = Object.freeze([
  ['Latin', /\p{Script=Latin}/u],
  ['Cyrillic', /\p{Script=Cyrillic}/u],
  ['Greek', /\p{Script=Greek}/u],
  ['Armenian', /\p{Script=Armenian}/u],
  ['Arabic', /\p{Script=Arabic}/u],
  ['Hebrew', /\p{Script=Hebrew}/u],
  ['Han', /\p{Script=Han}/u],
  ['Hiragana', /\p{Script=Hiragana}/u],
  ['Katakana', /\p{Script=Katakana}/u],
  ['Hangul', /\p{Script=Hangul}/u],
  ['Bopomofo', /\p{Script=Bopomofo}/u],
  ['Thai', /\p{Script=Thai}/u],
  ['Devanagari', /\p{Script=Devanagari}/u],
  ['Georgian', /\p{Script=Georgian}/u],
  ['Cherokee', /\p{Script=Cherokee}/u],
]);

/**
 * Script combinations that real names legitimately use (from the "highly
 * restrictive" profile in Unicode UTS #39). For example, Japanese mixes
 * Han, Hiragana, Katakana and Latin.
 */
const ALLOWED_SCRIPT_MIXES = Object.freeze([
  ['Latin', 'Han', 'Hiragana', 'Katakana'],
  ['Latin', 'Han', 'Bopomofo'],
  ['Latin', 'Han', 'Hangul'],
]);

/**
 * Which writing systems the letters in `text` belong to, in order of first
 * appearance. Digits, hyphens and combining marks belong to no script.
 * @param {string} text
 * @returns {string[]}
 */
export function scriptsOf(text) {
  /** @type {string[]} */
  const found = [];
  for (const ch of text) {
    if (!/\p{L}/u.test(ch) || /[\p{Script=Common}\p{Script=Inherited}]/u.test(ch)) continue;
    const match = SCRIPT_PATTERNS.find(([, pattern]) => pattern.test(ch));
    const name = match ? match[0] : 'Other';
    if (!found.includes(name)) found.push(name);
  }
  return found;
}

/**
 * @param {string[]} scripts
 * @returns {boolean} true when the mix is not one real languages use
 */
function isSuspiciousScriptMix(scripts) {
  if (scripts.length <= 1) return false;
  return !ALLOWED_SCRIPT_MIXES.some((allowed) => scripts.every((s) => allowed.includes(s)));
}

// ---------------------------------------------------------------------------
// 8. Scoring
// ---------------------------------------------------------------------------

/**
 * Sum of the finding weights, kept between 0 and 100.
 * @param {Finding[]} findings
 * @returns {number}
 */
export function scoreFindings(findings) {
  const total = findings.reduce((sum, f) => sum + f.weight, 0);
  return Math.max(0, Math.min(100, total));
}

/**
 * Map a 0-100 score to a verdict using VERDICT_THRESHOLDS.
 * @param {number} score
 * @returns {Verdict}
 */
export function verdictFor(score) {
  if (score >= VERDICT_THRESHOLDS.high) return 'high';
  if (score >= VERDICT_THRESHOLDS.medium) return 'medium';
  return 'low';
}

// ---------------------------------------------------------------------------
// 9. Small text utilities
// ---------------------------------------------------------------------------

/**
 * @param {string} id
 * @param {Severity} severity
 * @param {number} weight
 * @param {string} title
 * @param {string} explanation
 * @returns {Finding}
 */
function finding(id, severity, weight, title, explanation) {
  return { id, severity, weight, title, explanation };
}

/** decodeURIComponent that never throws (a malformed "%zz" is left as-is). */
function safeDecode(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

/** Split text into lowercase words on anything that isn't a letter or digit. */
function tokenize(text) {
  return text.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
}

/** "U+202E" style label for a character. */
function codePointLabel(ch) {
  return `U+${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}`;
}

/** Join a list as "a, b and c". */
function humanList(items) {
  return items.length <= 1 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

/** Wrap in typographic quotes for explanations. */
const q = (text) => `“${text}”`;

const plural = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;

// ---------------------------------------------------------------------------
// 10. Parsing the input into a context object that all checks share
// ---------------------------------------------------------------------------

/** Schemes that run code or carry content instead of naming a web server. */
const DANGEROUS_SCHEMES = new Set(['javascript', 'data', 'vbscript']);

/** Schemes we recognise even without "//" after the colon. */
const KNOWN_SCHEMES = new Set(['http', 'https', 'ftp', 'ws', 'wss', 'file', 'mailto', 'tel', 'sms', 'blob', 'about', ...DANGEROUS_SCHEMES]);

const DEFAULT_PORTS = Object.freeze({ http: '80', https: '443', ftp: '21', ws: '80', wss: '443' });

/** Invisible or text-direction characters and their names. */
const INVISIBLE_CHARACTERS = Object.freeze({
  '\u{ad}': 'soft hyphen',
  '\u{200b}': 'zero-width space',
  '\u{200c}': 'zero-width non-joiner',
  '\u{200d}': 'zero-width joiner',
  '\u{200e}': 'left-to-right mark',
  '\u{200f}': 'right-to-left mark',
  '\u{202a}': 'left-to-right embedding',
  '\u{202b}': 'right-to-left embedding',
  '\u{202c}': 'pop directional formatting',
  '\u{202d}': 'left-to-right override',
  '\u{202e}': 'right-to-left override',
  '\u{2060}': 'word joiner',
  '\u{2066}': 'left-to-right isolate',
  '\u{2067}': 'right-to-left isolate',
  '\u{2068}': 'first strong isolate',
  '\u{2069}': 'pop directional isolate',
  '\u{feff}': 'zero-width no-break space',
});

/**
 * @typedef {Object} ProtectedEntry
 * @property {string} domain   as configured, e.g. "paypal.com"
 * @property {string} label    registered label in Unicode, e.g. "paypal"
 * @property {string} skeleton skeleton(label)
 */

/**
 * @typedef {Object} Settings
 * @property {ProtectedEntry[]} protected
 * @property {Set<string>} abusedTlds
 * @property {Set<string>} shorteners
 * @property {Set<string>} suffixes
 * @property {number} maxEditDistance
 */

/**
 * Everything the checks need, computed once.
 * @typedef {Object} Context
 * @property {string}   input            the original input
 * @property {URL}      url              WHATWG-parsed URL
 * @property {string}   scheme           lowercase, without ":"
 * @property {boolean}  schemeAssumed    true if we added "http://"
 * @property {string}   rawUserinfo      text before "@" exactly as typed
 * @property {string}   rawHost          host exactly as typed (before browser normalisation)
 * @property {string}   rawRest          everything after the authority, as typed
 * @property {string}   hostname         ASCII hostname, no trailing dot ('' if none)
 * @property {string}   unicodeHostname  hostname with punycode decoded
 * @property {0|4|6}    ipVersion        0 when the host is a name
 * @property {string|null} registeredDomain
 * @property {string|null} registeredLabel        ASCII
 * @property {string|null} unicodeRegisteredLabel
 * @property {string|null} publicSuffix
 * @property {string[]} subdomainLabels           ASCII
 * @property {string[]} unicodeSubdomainLabels
 * @property {string}   path             decoded pathname
 * @property {string}   query            decoded search string
 * @property {ProtectedEntry|null} trustedBy the protected domain this host belongs to
 * @property {Settings} settings
 */

/**
 * @param {AnalyzeOptions} options
 * @returns {Settings}
 */
function resolveSettings(options) {
  const lower = (/** @type {string} */ s) => String(s).trim().toLowerCase().replace(/\.$/, '');
  const suffixes = new Set([...MULTI_PART_SUFFIXES, ...(options.extraSuffixes ?? []).map(lower)]);
  const protectedDomains = (options.protectedDomains ?? DEFAULT_PROTECTED_DOMAINS).map(lower).filter(Boolean);

  return {
    protected: protectedDomains.map((domain) => {
      const label = punycodeToUnicode(domainParts(domain, suffixes)?.registeredLabel ?? domain);
      return { domain, label, skeleton: skeleton(label) };
    }),
    abusedTlds: new Set((options.abusedTlds ?? ABUSED_TLDS).map(lower)),
    shorteners: new Set((options.shorteners ?? URL_SHORTENERS).map(lower)),
    suffixes,
    maxEditDistance: Number.isInteger(options.maxEditDistance) ? Math.max(0, /** @type {number} */ (options.maxEditDistance)) : 2,
  };
}

/**
 * Clean the input the way the WHATWG URL parser does. It strips leading and
 * trailing control characters and spaces, and deletes every tab and newline,
 * even in the middle. Doing the same means we analyse what the browser
 * actually sees: "java\nscript:" really is "javascript:".
 * @param {string} input
 * @returns {string}
 */
function cleanInput(input) {
  // eslint-disable-next-line no-control-regex
  return input.replace(/^[\x00-\x20]+|[\x00-\x20]+$/g, '').replace(/[\t\n\r]/g, '');
}

/**
 * Return the scheme if the text clearly has one. "localhost:3000" and
 * "example.com:8080/x" also match the scheme syntax, so we only accept known
 * schemes or ones followed by "//".
 * @param {string} text
 * @returns {string|null}
 */
function detectScheme(text) {
  const match = /^([a-z][a-z0-9+.-]*):/i.exec(text);
  if (!match) return null;
  const scheme = match[1].toLowerCase();
  const rest = text.slice(match[0].length);
  return KNOWN_SCHEMES.has(scheme) || rest.startsWith('//') ? scheme : null;
}

/**
 * Pull the userinfo, host and the rest out of the URL *as typed*. We need
 * the raw text because the URL parser normalises away exactly the tricks we
 * want to see: it turns "3232235777" into "192.168.1.1" and "%67oogle" into "google".
 * Like browsers, we treat "\" as "/" and split userinfo at the LAST "@".
 * @param {string} urlString
 */
function rawAuthorityParts(urlString) {
  const match = /^[a-z][a-z0-9+.-]*:[/\\]*([^/\\?#]*)/i.exec(urlString);
  if (!match) return { userinfo: '', host: '', rest: '' };
  const authority = match[1];
  const at = authority.lastIndexOf('@');
  const hostAndPort = authority.slice(at + 1);
  let host = hostAndPort;
  if (hostAndPort.startsWith('[')) {
    host = hostAndPort.slice(0, hostAndPort.indexOf(']') + 1) || hostAndPort; // IPv6 literal
  } else if (hostAndPort.includes(':')) {
    host = hostAndPort.slice(0, hostAndPort.lastIndexOf(':')); // drop the port
  }
  return {
    userinfo: at === -1 ? '' : authority.slice(0, at),
    host,
    rest: urlString.slice(match[0].length),
  };
}

/**
 * Turn raw input into a Context. Fails with "fatal" findings when there is
 * nothing more to analyse (unparseable input or a script/data scheme).
 *
 * @param {unknown} input
 * @param {Settings} settings
 * @returns {{ ctx: Context } | { fatal: Finding[], normalizedUrl: string|null }}
 */
function buildContext(input, settings) {
  if (typeof input !== 'string') {
    return { fatal: [unparseable('the input is not text')], normalizedUrl: null };
  }
  const cleaned = cleanInput(input);
  if (!cleaned) return { fatal: [unparseable('the input is empty')], normalizedUrl: null };

  const scheme = detectScheme(cleaned);
  if (scheme && DANGEROUS_SCHEMES.has(scheme)) {
    let normalizedUrl = cleaned;
    try {
      normalizedUrl = new URL(cleaned).href;
    } catch {
      // keep the cleaned text
    }
    return { fatal: [dangerousScheme(scheme)], normalizedUrl };
  }

  // Refuse huge input instead of spending unbounded time on it (fail closed).
  if (cleaned.length > LIMITS.maxInputLength) {
    return { fatal: [unparseable(`it is longer than ${LIMITS.maxInputLength} characters, which is far beyond any real link, so we refuse to analyse it`)], normalizedUrl: null };
  }

  // No scheme: assume http://, the same thing a browser address bar does.
  const prepared = scheme ? cleaned : `${cleaned.startsWith('//') ? 'http:' : 'http://'}${cleaned}`;

  /** @type {URL} */
  let url;
  try {
    url = new URL(prepared);
  } catch {
    return { fatal: [unparseable('it does not follow URL syntax, for example because of spaces or invalid characters in the host')], normalizedUrl: null };
  }

  const raw = rawAuthorityParts(prepared);
  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  const ipVersion = hostname.startsWith('[') ? 6 : /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) ? 4 : 0;
  const parts = ipVersion ? null : domainParts(hostname, settings.suffixes);

  /** @type {Context} */
  const ctx = {
    input,
    url,
    scheme: url.protocol.slice(0, -1),
    schemeAssumed: !scheme,
    rawUserinfo: raw.userinfo,
    rawHost: raw.host,
    rawRest: raw.rest,
    hostname,
    unicodeHostname: punycodeToUnicode(hostname),
    ipVersion,
    registeredDomain: parts?.registeredDomain ?? null,
    registeredLabel: parts?.registeredLabel ?? null,
    unicodeRegisteredLabel: parts ? punycodeToUnicode(parts.registeredLabel) : null,
    publicSuffix: parts?.publicSuffix ?? null,
    subdomainLabels: parts?.subdomainLabels ?? [],
    unicodeSubdomainLabels: (parts?.subdomainLabels ?? []).map(punycodeToUnicode),
    path: safeDecode(url.pathname),
    query: safeDecode(url.search),
    trustedBy: hostname
      ? settings.protected.find((p) => hostname === p.domain || hostname.endsWith(`.${p.domain}`)) ?? null
      : null,
    settings,
  };
  return { ctx };
}

// ---------------------------------------------------------------------------
// 11. The checks. Each one is a pure function: (Context) => Finding[]
// ---------------------------------------------------------------------------

/** @param {string} reason */
function unparseable(reason) {
  return finding(
    'unparseable',
    'high',
    WEIGHTS.unparseable,
    'Not a valid web address',
    `We could not read this as a URL: ${reason}. A real link always follows URL syntax, so a broken one is either a typo or an attempt to confuse filters. We treat input we cannot analyse as risky. Security tools should fail closed.`,
  );
}

/** @param {string} scheme */
function dangerousScheme(scheme) {
  const what =
    scheme === 'data'
      ? 'A “data:” link carries a whole page or file inside the link itself, so there is no real website or domain to check. It has been used to show fake login pages that look like they come from nowhere.'
      : `A “${scheme}:” link does not open a website. It tells the browser to run the code written in the link, inside the page you are on. Attackers use it to steal sessions or take actions as you.`;
  return finding('dangerous-scheme', 'high', WEIGHTS.dangerousScheme, `Runs code or embedded content (${scheme}:)`, `${what} Do not open links like this.`);
}

/** Missing scheme, plain http, or an unusual scheme. */
function checkScheme(/** @type {Context} */ ctx) {
  if (ctx.schemeAssumed) {
    return [
      finding(
        'no-scheme',
        'info',
        0,
        'No scheme given, so we assumed http://',
        'The input did not start with http:// or https://, so we analysed it as http:// (as a browser address bar would). We cannot tell whether the real link uses HTTPS, so we did not count that against it.',
      ),
    ];
  }
  if (ctx.scheme === 'https') return [];
  if (ctx.scheme === 'http') {
    return [
      finding(
        'not-https',
        'low',
        WEIGHTS.notHttps,
        'Not using HTTPS',
        'This link uses plain http://. The connection is not encrypted and no certificate proves who runs the site. Legitimate login pages always use https://. HTTPS alone does not make a site safe, though: phishing sites get certificates too.',
      ),
    ];
  }
  return [
    finding(
      'unusual-scheme',
      'medium',
      WEIGHTS.unusualScheme,
      `Not a normal web link (${ctx.scheme}:)`,
      `This link uses “${ctx.scheme}:” instead of https://. That is unusual for a link you are asked to click. The browser may hand it to another app or start a download instead of showing a page.`,
    ),
  ];
}

/** Zero-width and text-direction characters that hide or reorder text. */
function checkInvisibleCharacters(/** @type {Context} */ ctx) {
  const found = [...new Set(Array.from(ctx.input).filter((ch) => ch in INVISIBLE_CHARACTERS))];
  if (found.length === 0) return [];
  const names = found.map((ch) => `${codePointLabel(ch)} (${INVISIBLE_CHARACTERS[/** @type {keyof typeof INVISIBLE_CHARACTERS} */ (ch)]})`);
  return [
    finding(
      'invisible-characters',
      'high',
      WEIGHTS.invisibleCharacters,
      'Hidden or text-reversing characters',
      `The link contains ${humanList(names)}. These characters are invisible or flip the direction of the text that follows. A right-to-left override can make the end of “…fdp.exe” display backwards as “…exe.pdf”, so a program looks like a document. Invisible characters can also hide inside a brand name. Real links do not need them.`,
    ),
  ];
}

/** "https://www.google.com@evil.example/": everything before "@" is a decoy. */
function checkUserinfo(/** @type {Context} */ ctx) {
  if (!ctx.url.username && !ctx.url.password) return [];
  const decoy = safeDecode(ctx.rawUserinfo);
  // "x.yz" anywhere in the decoy. One character before the dot is enough;
  // "[...]+\." here would backtrack quadratically on long input (ReDoS).
  const looksLikeDomain = /[\p{L}\p{N}-]\.\p{L}{2}/u.test(decoy);
  return [
    finding(
      'userinfo',
      'high',
      looksLikeDomain ? WEIGHTS.userinfoLooksLikeDomain : WEIGHTS.userinfo,
      'Real destination hidden after “@”',
      `In a web address, everything before “@” is treated as a username and ignored when choosing the site. ${q(decoy)} is only a decoy. The real site is ${q(ctx.unicodeHostname)}.${looksLikeDomain ? ' The decoy is made to look like a domain name, which is a classic disguise.' : ''}`,
    ),
  ];
}

/** Hosts that are IP addresses, including hex/octal/integer disguises. */
function checkIpHost(/** @type {Context} */ ctx) {
  if (!ctx.ipVersion) return [];
  const findings = [
    finding(
      'ip-host',
      'medium',
      WEIGHTS.ipHost,
      'Uses a raw IP address instead of a name',
      `The link points to the IP address ${ctx.hostname} instead of a domain name. Legitimate services almost always use names. A bare IP address hides who runs the server and is common in throwaway attack infrastructure.`,
    ),
  ];
  if (ctx.ipVersion === 4) {
    const rawHost = safeDecode(ctx.rawHost).toLowerCase();
    const parsed = parseIPv4(rawHost);
    if (parsed && !parsed.canonical) {
      findings.push(
        finding(
          'encoded-ip',
          'high',
          WEIGHTS.encodedIp,
          'IP address written in a disguised form',
          `The host ${q(ctx.rawHost)} is really the IP address ${parsed.address}, written ${describeIPv4Notation(rawHost)}. Browsers accept these odd forms, but people do not recognise them as addresses. That is exactly why attackers use them.`,
        ),
      );
    }
  }
  return findings;
}

/** Describe how an IPv4 address was disguised, for the explanation. */
function describeIPv4Notation(/** @type {string} */ rawHost) {
  const parts = rawHost.replace(/\.$/, '').split('.');
  const kindOf = (/** @type {string} */ p) => (/^0x/i.test(p) ? 'hexadecimal' : p.length > 1 && p.startsWith('0') ? 'octal' : 'decimal');
  const kinds = [...new Set(parts.map(kindOf))];
  const bases = humanList(kinds);
  if (parts.length === 1) return `as a single ${bases} number`;
  if (parts.length < 4) return `as only ${parts.length} parts instead of 4 (${bases})`;
  return kinds.includes('octal') ? 'with leading zeros, which browsers read as octal' : `in ${bases}`;
}

/** "%67oogle.com": percent-encoding inside the hostname. */
function checkEncodedHostname(/** @type {Context} */ ctx) {
  if (!ctx.rawHost.includes('%')) return [];
  return [
    finding(
      'encoded-hostname',
      'medium',
      WEIGHTS.encodedHostname,
      'Percent-encoded characters in the domain',
      `The host was written as ${q(ctx.rawHost)}, which the browser decodes to ${q(ctx.unicodeHostname)}. There is no legitimate reason to percent-encode a domain name. It is done to get past filters and confuse readers.`,
    ),
  ];
}

/** Punycode ("xn--") labels: show what they decode to. */
function checkPunycode(/** @type {Context} */ ctx) {
  const labels = ctx.hostname.split('.').filter((l) => l.startsWith('xn--'));
  if (labels.length === 0) return [];
  return [
    finding(
      'punycode',
      'low',
      WEIGHTS.punycode,
      `Internationalised domain: reads as ${q(ctx.unicodeHostname)}`,
      `Part of this domain is stored as punycode (${humanList(labels.map(q))}). Punycode is how non-ASCII letters are written in domain names. Decoded, the domain reads ${q(ctx.unicodeHostname)}. International domains are legitimate, but they also allow look-alike letters from other alphabets, so check the decoded form carefully.`,
    ),
  ];
}

/** Mixed alphabets in one label, or a label made entirely of look-alikes. */
function checkScripts(/** @type {Context} */ ctx) {
  /** @type {Finding[]} */
  const findings = [];
  for (const label of ctx.unicodeHostname.split('.')) {
    if (/^[\x00-\x7f]*$/.test(label)) continue; // plain ASCII: nothing to mix
    const scripts = scriptsOf(label);
    const imitates = latinLookalike(label);
    const imitatesAscii = /^[\x00-\x7f]+$/.test(imitates);

    if (isSuspiciousScriptMix(scripts)) {
      findings.push(
        finding(
          'mixed-script',
          'high',
          WEIGHTS.mixedScript,
          `Mixes alphabets in one name (${humanList(scripts)})`,
          `The name ${q(label)} mixes letters from ${humanList(scripts)}. Real names almost never do this. It is the signature of a homograph attack, where for example a Cyrillic “\u{430}” replaces a Latin “a”.${imitatesAscii ? ` It is made to look like ${q(imitates)}.` : ''}`,
        ),
      );
    } else if (scripts.length === 1 && scripts[0] !== 'Latin' && imitatesAscii) {
      findings.push(
        finding(
          'confusable-label',
          'medium',
          WEIGHTS.confusableLabel,
          `Written entirely in look-alike letters (${q(imitates)})`,
          `${q(label)} uses only ${scripts[0]} letters, but they are chosen to look like the Latin word ${q(imitates)}. On screen the two are almost impossible to tell apart.`,
        ),
      );
    }
  }
  return findings;
}

/** Exact match of a protected domain (or a subdomain of one): reassuring. */
function checkTrusted(/** @type {Context} */ ctx) {
  const p = ctx.trustedBy;
  if (!p) return [];
  const relation = ctx.hostname === p.domain ? `This is ${p.domain} itself` : `This is a subdomain of ${p.domain}`;
  return [
    finding(
      'trusted-domain',
      'info',
      WEIGHTS.trustedDomain,
      `Trusted domain (${p.domain})`,
      `${relation}, which is on the protected list, so the score is lowered. Even trusted sites can host open redirects or content uploaded by users, so other findings still matter.`,
    ),
  ];
}

/** Look-alikes of protected domains: homoglyphs and near-miss typos. */
function checkLookalike(/** @type {Context} */ ctx) {
  const label = ctx.unicodeRegisteredLabel;
  if (!label || ctx.trustedBy) return [];
  const labelSkeleton = skeleton(label);
  const length = (/** @type {string} */ text) => Array.from(text).length;

  /** @type {{ entry: ProtectedEntry, homoglyph: boolean, distance: number } | null} */
  let best = null;
  for (const entry of ctx.settings.protected) {
    if (label === entry.label) continue; // same name, other ending: handled by checkBrandPlacement
    const homoglyph = labelSkeleton === entry.skeleton;
    const allowed = allowedEditDistance(entry.label, ctx.settings.maxEditDistance);
    // Shortcut: the edit distance is at least the difference in length, so
    // names that are far too long or short can be skipped without the DP table.
    const tooFar =
      Math.abs(length(label) - length(entry.label)) > allowed && Math.abs(length(labelSkeleton) - length(entry.skeleton)) > allowed;
    if (!homoglyph && tooFar) continue;
    // Measure both the raw name and the de-disguised name, and keep the closer one.
    const distance = homoglyph ? 0 : Math.min(editDistance(label, entry.label), editDistance(labelSkeleton, entry.skeleton));
    if (!homoglyph && distance > allowed) continue;
    const rank = homoglyph ? 0 : distance;
    if (!best || rank < (best.homoglyph ? 0 : best.distance)) best = { entry, homoglyph, distance };
  }
  if (!best) return [];

  const domain = ctx.registeredDomain;
  const { entry } = best;
  if (best.homoglyph) {
    return [
      finding(
        'lookalike-domain',
        'high',
        WEIGHTS.lookalikeHomoglyph,
        `Looks like ${entry.domain}`,
        `${q(punycodeToUnicode(domain ?? label))} is not ${entry.domain}. But once look-alike characters are undone (0→o, 1→l, rn→m, Cyrillic or Greek letters → Latin, accents removed), its name reads exactly ${q(entry.label)}. Swapping in characters that look the same is a deliberate impersonation trick.`,
      ),
    ];
  }
  const oneEdit = best.distance === 1;
  return [
    finding(
      'lookalike-domain',
      oneEdit ? 'high' : 'medium',
      oneEdit ? WEIGHTS.lookalikeOneEdit : WEIGHTS.lookalikeTwoEdits,
      `Very close to ${entry.domain}`,
      `The name ${q(label)} is only ${plural(best.distance, 'edit')} away from ${q(entry.label)} (a letter added, removed, swapped or changed). Typo-squatters register near-miss names and hope you won't notice the difference.`,
    ),
  ];
}

/** Brand names placed where they do not belong. */
function checkBrandPlacement(/** @type {Context} */ ctx) {
  const label = ctx.unicodeRegisteredLabel;
  if (!ctx.hostname || ctx.trustedBy) return [];
  const brands = ctx.settings.protected;
  /** Brands whose skeleton equals the skeleton of a whole word in `tokens`. */
  const brandsIn = (/** @type {string[]} */ tokens) => {
    const skeletons = new Set(tokens.map(skeleton));
    return brands.filter((b) => skeletons.has(b.skeleton));
  };
  /** @type {Finding[]} */
  const findings = [];
  // For IP hosts there is no registered domain, so we name the host itself.
  const domain = ctx.registeredDomain ? punycodeToUnicode(ctx.registeredDomain) : ctx.unicodeHostname;

  // a) "paypal.com.account-verify.example": brand to the left of the real domain.
  const subdomain = ctx.unicodeSubdomainLabels.join('.');
  const inSubdomain = brandsIn(tokenize(subdomain));
  if (inSubdomain.length) {
    findings.push(
      finding(
        'brand-in-subdomain',
        'high',
        WEIGHTS.brandInSubdomain,
        `${humanList(inSubdomain.map((b) => q(b.label)))} appears before the real domain`,
        `The address starts with ${q(`${subdomain}.`)}, but the domain that actually controls this site is ${q(domain)}, not ${humanList(inSubdomain.map((b) => b.domain))}. Anyone who owns a domain can put any words in front of it, and people tend to read the start of an address and stop.`,
      ),
    );
  }

  // b) The registered name itself uses a brand (not applicable to IP hosts).
  const exact = label ? brands.find((b) => b.label === label) : undefined;
  if (exact) {
    // "paypal.co" or "paypal.github.io": same name, different ending.
    const onHosting = HOSTING_SUFFIXES.includes(ctx.publicSuffix ?? '');
    findings.push(
      finding(
        'brand-other-suffix',
        onHosting ? 'medium' : 'low',
        onHosting ? WEIGHTS.brandOnHosting : WEIGHTS.brandOtherSuffix,
        `Uses the name ${q(exact.label)} but is not ${exact.domain}`,
        onHosting
          ? `${q(domain)} is a site on ${ctx.publicSuffix}, where anyone can create a site called ${q(exact.label)} in minutes. The official domain is ${exact.domain}.`
          : `${q(domain)} uses the name ${q(exact.label)} with a different ending than the official ${exact.domain}. Big brands do own some country versions (like .co.uk), but so can impostors. Make sure it is an address the company actually uses.`,
      ),
    );
  } else if (label) {
    // "paypal-secure-login.example": brand plus extra words ("combosquatting").
    const words = tokenize(label);
    const inLabel = words.length > 1 ? brandsIn(words) : [];
    if (inLabel.length) {
      findings.push(
        finding(
          'brand-in-domain',
          'medium',
          WEIGHTS.brandInDomain,
          `Brand name combined with other words (${q(label)})`,
          `The domain ${q(domain)} contains ${humanList(inLabel.map((b) => q(b.label)))} plus other words. This trick, called combosquatting (brand-secure, brand-login, ...), makes a fake domain look official. The real one is ${humanList(inLabel.map((b) => b.domain))}.`,
        ),
      );
    }
  }

  // c) Brand in the path or query: weaker, but common in phishing kits.
  const alreadyReported = new Set([...inSubdomain, ...(exact ? [exact] : [])]);
  const inPath = brandsIn(tokenize(`${ctx.path} ${ctx.query}`)).filter((b) => !alreadyReported.has(b));
  if (inPath.length) {
    findings.push(
      finding(
        'brand-in-path',
        'medium',
        WEIGHTS.brandInPath,
        `${humanList(inPath.map((b) => q(b.label)))} appears in the path, not the domain`,
        `The brand name appears after the domain, but the site itself is ${q(domain)}, not ${humanList(inPath.map((b) => b.domain))}. Anyone can put any word in the path of their own site, so a brand name there proves nothing.`,
      ),
    );
  }
  return findings;
}

/** Deep subdomain chains and fake domain endings in the middle. */
function checkSubdomains(/** @type {Context} */ ctx) {
  if (!ctx.registeredDomain) return [];
  const labels = ctx.subdomainLabels;
  const domain = punycodeToUnicode(ctx.registeredDomain);
  /** @type {Finding[]} */
  const findings = [];
  if (labels.length >= LIMITS.deepSubdomains) {
    const veryDeep = labels.length >= LIMITS.veryDeepSubdomains;
    findings.push(
      finding(
        'deep-subdomains',
        veryDeep ? 'medium' : 'low',
        veryDeep ? WEIGHTS.veryDeepSubdomains : WEIGHTS.deepSubdomains,
        `Many subdomain levels (${labels.length})`,
        `This host has ${labels.length} levels in front of the real domain (${domain}). Long chains of subdomains push the real domain out of view, especially on a phone screen where the address bar is short.`,
      ),
    );
  }
  const tld = labels.find((l) => TLD_LOOKALIKE_LABELS.has(l));
  if (tld) {
    findings.push(
      finding(
        'tld-in-subdomain',
        'medium',
        WEIGHTS.tldInSubdomain,
        `Fake domain ending in the middle (“.${tld}.”)`,
        `The address contains “.${tld}.” before the real domain: ${q(ctx.unicodeHostname)}. Readers see “.${tld}” and think the domain ends there, but the domain that controls this site is ${q(domain)}, at the very end.`,
      ),
    );
  }
  return findings;
}

/** Very long URLs and hostnames. */
function checkLength(/** @type {Context} */ ctx) {
  /** @type {Finding[]} */
  const findings = [];
  const urlLength = ctx.url.href.length;
  if (urlLength >= LIMITS.longUrl) {
    findings.push(
      finding(
        'long-url',
        'low',
        WEIGHTS.longUrl,
        `Very long URL (${urlLength} characters)`,
        'Very long links are hard to check and can bury the important part (the domain) in noise. This is weak on its own, because many tracking links are long.',
      ),
    );
  }
  if (ctx.hostname.length >= LIMITS.longHostname) {
    findings.push(
      finding(
        'long-hostname',
        'low',
        WEIGHTS.longHostname,
        `Very long hostname (${ctx.hostname.length} characters)`,
        'Real sites keep their names short and memorable. A very long hostname is often padding meant to push the real domain out of sight.',
      ),
    );
  }
  return findings;
}

/** Lots of hyphens or digits in the registered name. */
function checkLabelShape(/** @type {Context} */ ctx) {
  const label = ctx.unicodeRegisteredLabel;
  if (!label) return [];
  /** @type {Finding[]} */
  const findings = [];
  const hyphens = (label.match(/-/g) ?? []).length;
  const digits = (label.match(/\p{N}/gu) ?? []).length;
  if (hyphens >= LIMITS.manyHyphens) {
    findings.push(
      finding(
        'many-hyphens',
        'low',
        WEIGHTS.manyHyphens,
        `Many hyphens in the domain name (${hyphens})`,
        `${q(label)} strings several words together with hyphens. Brands rarely use names like “secure-login-update”. Phishers do, because it sounds official.`,
      ),
    );
  }
  if (digits >= LIMITS.manyDigits) {
    findings.push(
      finding(
        'many-digits',
        'low',
        WEIGHTS.manyDigits,
        `Many digits in the domain name (${digits})`,
        `${q(label)} contains ${digits} digits. Domains that are generated automatically or thrown away after one campaign often contain lots of numbers.`,
      ),
    );
  }
  return findings;
}

/** Link shorteners hide the real destination. */
function checkShortener(/** @type {Context} */ ctx) {
  const { shorteners } = ctx.settings;
  if (!shorteners.has(ctx.hostname) && !shorteners.has(ctx.registeredDomain ?? '')) return [];
  return [
    finding(
      'shortener',
      'medium',
      WEIGHTS.shortener,
      'Link shortener hides the destination',
      `${ctx.registeredDomain ?? ctx.hostname} is a URL shortener, so the real destination stays hidden until you click. Shorteners are legitimate, but they are also used to disguise phishing links. Use the shortener's preview feature or a link expander before opening it.`,
    ),
  ];
}

/** Free hosting platforms where anyone can publish under a shared suffix. */
function checkHosting(/** @type {Context} */ ctx) {
  const suffix = ctx.publicSuffix;
  if (!suffix || !HOSTING_SUFFIXES.includes(suffix)) return [];
  return [
    finding(
      'free-hosting',
      'low',
      WEIGHTS.freeHosting,
      `Hosted on a free, shared platform (${suffix})`,
      `Anyone can publish a site under ${suffix} for free, in minutes. Plenty of honest projects live there, but banks and big brands do not host their official login pages there.`,
    ),
  ];
}

/** TLDs that show up often in phishing campaigns (a weak signal). */
function checkAbusedTld(/** @type {Context} */ ctx) {
  if (ctx.ipVersion || !ctx.hostname) return [];
  const tld = ctx.hostname.split('.').pop() ?? '';
  if (!ctx.settings.abusedTlds.has(tld)) return [];
  const fileLike = tld === 'zip' || tld === 'mov' ? ` It also looks like a file name, so “something.${tld}” can be mistaken for a download.` : '';
  return [
    finding(
      'abused-tld',
      'low',
      WEIGHTS.abusedTld,
      `Domain ending frequently abused in phishing (.${tld})`,
      `The “.${tld}” ending is frequently abused in phishing campaigns, often because names there are cheap or were once free. That says nothing certain about this particular site. It only means you should check more carefully.${fileLike}`,
    ),
  ];
}

/** Non-default ports. */
function checkPort(/** @type {Context} */ ctx) {
  if (!ctx.url.port) return []; // the URL parser already drops default ports
  const usual = DEFAULT_PORTS[/** @type {keyof typeof DEFAULT_PORTS} */ (ctx.scheme)];
  return [
    finding(
      'non-standard-port',
      'medium',
      WEIGHTS.nonStandardPort,
      `Unusual port (:${ctx.url.port})`,
      `Websites normally use the default port${usual ? ` (${usual} for ${ctx.scheme})` : ''}, which never appears in the address. An explicit port like :${ctx.url.port} often means a self-hosted, temporary or misconfigured server.`,
    ),
  ];
}

/** Heavy or double percent-encoding after the host. */
function checkEncoding(/** @type {Context} */ ctx) {
  /** @type {Finding[]} */
  const findings = [];
  const sequences = (ctx.rawRest.match(/%[0-9a-f]{2}/gi) ?? []).length;
  if (/%25[0-9a-f]{2}/i.test(ctx.rawRest)) {
    findings.push(
      finding(
        'double-encoding',
        'medium',
        WEIGHTS.doubleEncoding,
        'Double encoding (“%25…”)',
        '“%25” is an encoded “%” sign, so parts of this link are encoded twice. This is a known way to get past security filters that decode only once.',
      ),
    );
  }
  if (sequences >= LIMITS.heavyEncoding) {
    findings.push(
      finding(
        'heavy-encoding',
        'low',
        WEIGHTS.heavyEncoding,
        `Heavily percent-encoded (${sequences} encoded characters)`,
        'Large amounts of %XX encoding make a link unreadable to people and can hide words from simple filters. Some legitimate links do it too (for example, search queries in other languages).',
      ),
    );
  }
  return findings;
}

/** Links that download a program, especially one disguised as a document. */
function checkRiskyExtension(/** @type {Context} */ ctx) {
  const fileName = ctx.path.split('/').pop() ?? '';
  const match = /\.([a-z0-9]{1,5})$/i.exec(fileName);
  const extension = match?.[1].toLowerCase() ?? '';
  if (!RISKY_EXTENSIONS.includes(extension)) return [];
  const decoy = new RegExp(`\\.(${DECOY_EXTENSIONS.join('|')})\\.${extension}$`, 'i').exec(fileName);
  if (decoy) {
    return [
      finding(
        'risky-extension',
        'high',
        WEIGHTS.disguisedExtension,
        `Program disguised as a document (.${decoy[1].toLowerCase()}.${extension})`,
        `The link points to ${q(fileName)}. It looks like a .${decoy[1].toLowerCase()} file, but the real type is .${extension}, which can run code on your device when opened. Double extensions like this are a classic malware trick, especially since some systems hide the last extension.`,
      ),
    ];
  }
  return [
    finding(
      'risky-extension',
      'medium',
      WEIGHTS.riskyExtension,
      `Direct download of a .${extension} file`,
      `The link points straight at ${q(fileName)}. A .${extension} file can run code on your device when opened. Legitimate services rarely send programs as links in messages. Download software from the vendor's official site instead.`,
    ),
  ];
}

/**
 * Sensitive words. Weak alone (real login pages use them too) and stronger
 * next to other warning signs. That is why this check runs last and looks at
 * the findings produced so far.
 * @param {Context} ctx
 * @param {Finding[]} others findings from the other checks
 */
function checkSensitiveKeywords(ctx, others) {
  if (!ctx.hostname) return [];
  const text = `${ctx.unicodeHostname} ${ctx.path} ${ctx.query}`.toLowerCase();
  const words = SENSITIVE_KEYWORDS.filter((k) => text.includes(k));
  if (words.length === 0) return [];
  const combined = others.some((f) => f.weight > 0);
  return [
    finding(
      'sensitive-keywords',
      'low',
      combined ? WEIGHTS.keywordsCombined : WEIGHTS.keywordsAlone,
      `Sensitive words in the link: ${words.join(', ')}`,
      combined
        ? 'Words like these appear here together with other warning signs. That combination is typical of credential-phishing pages that want your password or payment details.'
        : 'Words like these are normal on real sites, so on their own they are only a weak signal. They matter more when other warning signs are present.',
    ),
  ];
}

/** Checks that need a hostname, in display order. */
const HOST_CHECKS = Object.freeze([
  checkUserinfo,
  checkIpHost,
  checkEncodedHostname,
  checkPunycode,
  checkScripts,
  checkTrusted,
  checkLookalike,
  checkBrandPlacement,
  checkSubdomains,
  checkLength,
  checkLabelShape,
  checkShortener,
  checkHosting,
  checkAbusedTld,
  checkPort,
  checkEncoding,
  checkRiskyExtension,
]);

/**
 * Run every check on a context.
 * @param {Context} ctx
 * @returns {Finding[]}
 */
function runChecks(ctx) {
  const findings = [...checkScheme(ctx), ...checkInvisibleCharacters(ctx)];
  // URLs without a host (mailto:, file:///...) only get the generic checks.
  if (ctx.hostname) {
    for (const check of HOST_CHECKS) findings.push(...check(ctx));
    findings.push(...checkSensitiveKeywords(ctx, findings));
  }
  return findings;
}

// ---------------------------------------------------------------------------
// 12. Public entry point
// ---------------------------------------------------------------------------

/**
 * Analyse a URL and explain why it might be a phishing link.
 *
 * This is static analysis only. The URL is never fetched, opened or resolved.
 *
 * @example
 * analyzeUrl('http://paypal.com.account-verify.example/signin').verdict // => 'high'
 *
 * @param {string} input   a URL, with or without a scheme
 * @param {AnalyzeOptions} [options]
 * @returns {AnalysisResult}
 */
export function analyzeUrl(input, options = {}) {
  const settings = resolveSettings(options ?? {});
  const outcome = buildContext(input, settings);
  const ctx = 'ctx' in outcome ? outcome.ctx : null;
  const findings = ctx ? runChecks(ctx) : /** @type {{ fatal: Finding[] }} */ (outcome).fatal;

  // Heaviest first. Array.prototype.sort is stable, so ties keep check order
  // and the output is deterministic.
  const sorted = [...findings].sort((a, b) => b.weight - a.weight);
  const score = scoreFindings(sorted);

  return {
    input: typeof input === 'string' ? input : String(input),
    normalizedUrl: ctx ? ctx.url.href : /** @type {{ normalizedUrl: string|null }} */ (outcome).normalizedUrl,
    hostname: ctx?.hostname || null,
    registeredDomain: ctx?.registeredDomain ?? null,
    score,
    verdict: verdictFor(score),
    findings: sorted,
  };
}
