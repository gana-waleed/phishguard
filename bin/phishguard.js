#!/usr/bin/env node
/**
 * PhishGuard command-line interface.
 *
 *   node bin/phishguard.js <url> [--json]
 *
 * This file is a thin Node-only wrapper. All the analysis lives in the pure,
 * browser-compatible core (../src/phishguard.js). Like the core, it never
 * opens or fetches the URL.
 *
 * Exit codes: 0 = analysed (whatever the verdict), 2 = usage error.
 *
 * @author Gana Waleed
 * @license MIT
 */
import { analyzeUrl, punycodeToUnicode } from '../src/phishguard.js';

const USAGE = `PhishGuard: explainable phishing-URL risk analysis (static, never opens the URL)

Usage:
  phishguard <url> [--json]
  phishguard -- <url>        (use "--" if the URL itself starts with "-")

Options:
  --json      print the full analysis as JSON
  --no-color  disable colours (also respects the NO_COLOR environment variable)
  -h, --help  show this help

Examples:
  phishguard "paypal.com.account-verify.example/signin"
  phishguard "http://3232235777/" --json`;

/**
 * Characters that must never reach a terminal raw. The URL is untrusted
 * input: ANSI escape sequences could rewrite the screen (terminal injection),
 * and bidi controls could visually reorder the report.
 */
// eslint-disable-next-line no-control-regex
const UNSAFE_FOR_TERMINAL = /[\x00-\x1f\x7f-\x9f\u{ad}\u{200b}-\u{200f}\u{2028}-\u{202e}\u{2060}-\u{2069}\u{feff}]/gu;

/** Show unsafe characters as visible \u{...} escapes instead of interpreting them. */
function printable(text) {
  return String(text).replace(UNSAFE_FOR_TERMINAL, (ch) => `\\u{${(ch.codePointAt(0) ?? 0).toString(16)}}`);
}

/**
 * JSON.stringify already escapes C0 controls inside strings, but not DEL, C1
 * or bidi/invisible characters. We escape those as well, so the JSON is still
 * valid and safe to print. The newlines added by pretty-printing are kept.
 */
const UNSAFE_IN_JSON = /[\x7f-\x9f\u{ad}\u{200b}-\u{200f}\u{2028}-\u{202e}\u{2060}-\u{2069}\u{feff}]/gu;

function terminalSafeJson(value) {
  return JSON.stringify(value, null, 2).replace(UNSAFE_IN_JSON, (ch) => `\\u${(ch.codePointAt(0) ?? 0).toString(16).padStart(4, '0')}`);
}

/**
 * Minimal ANSI styling that turns itself off when colours are not wanted.
 * @param {boolean} enabled
 */
function makeStyle(enabled) {
  const wrap = (open, close) => (text) => (enabled ? `\x1b[${open}m${text}\x1b[${close}m` : text);
  return {
    bold: wrap(1, 22),
    dim: wrap(2, 22),
    red: wrap(31, 39),
    yellow: wrap(33, 39),
    green: wrap(32, 39),
    cyan: wrap(36, 39),
  };
}

/**
 * Greedy word wrap, so long explanations stay readable in narrow terminals.
 * @param {string} text
 * @param {number} width
 * @returns {string[]}
 */
function wrap(text, width) {
  const lines = [];
  let line = '';
  for (const word of text.split(/\s+/)) {
    if (line && line.length + 1 + word.length > width) {
      lines.push(line);
      line = word;
    } else {
      line = line ? `${line} ${word}` : word;
    }
  }
  if (line) lines.push(line);
  return lines;
}

/**
 * Turn an analysis result into a human-readable report.
 * @param {import('../src/phishguard.js').AnalysisResult} result
 * @param {{ color: boolean, width: number }} options
 * @returns {string}
 */
function formatReport(result, { color, width }) {
  const s = makeStyle(color);
  const verdictColor = { low: s.green, medium: s.yellow, high: s.red }[result.verdict];
  const severityColor = { info: s.dim, low: s.cyan, medium: s.yellow, high: s.red };
  const textWidth = Math.max(40, Math.min(width, 100) - 15);

  const filled = Math.round(result.score / 5);
  const bar = '█'.repeat(filled) + '░'.repeat(20 - filled);

  const out = [];
  out.push(s.bold('PhishGuard') + s.dim('  ·  static analysis only, the URL was not opened'));
  out.push('');
  out.push(`  Input        ${printable(result.input)}`);
  if (result.normalizedUrl && result.normalizedUrl !== result.input) out.push(`  Normalized   ${printable(result.normalizedUrl)}`);
  if (result.hostname) {
    out.push(`  Hostname     ${printable(result.hostname)}`);
    // Punycode hosts: also show what the user would actually see.
    const readsAs = punycodeToUnicode(result.hostname);
    if (readsAs !== result.hostname) out.push(`  Reads as     ${printable(readsAs)}`);
  }
  if (result.registeredDomain) out.push(`  Registered   ${printable(result.registeredDomain)}`);
  out.push('');
  out.push(`  Risk score   ${s.bold(`${result.score}/100`)}  ${verdictColor(bar)}  ${verdictColor(s.bold(`${result.verdict.toUpperCase()} RISK`))}`);
  out.push('');

  if (result.findings.length === 0) {
    out.push('  No warning signs found. Static checks cannot prove a link is safe, so stay alert.');
    return out.join('\n');
  }

  out.push(s.bold(`  Findings (${result.findings.length})`));
  for (const f of result.findings) {
    const weight = f.weight > 0 ? `+${f.weight}` : String(f.weight);
    const tag = severityColor[f.severity](f.severity.toUpperCase().padEnd(6));
    out.push('');
    out.push(`  ${tag} ${weight.padStart(4)}  ${s.bold(printable(f.title))}`);
    for (const line of wrap(printable(f.explanation), textWidth)) out.push(`               ${line}`);
  }
  return out.join('\n');
}

/**
 * @param {string[]} args command-line arguments (without node and script path)
 * @returns {number} exit code
 */
function main(args) {
  let json = false;
  let color = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
  const positional = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') {
      positional.push(...args.slice(i + 1));
      break;
    } else if (arg === '--json') json = true;
    else if (arg === '--no-color') color = false;
    else if (arg === '-h' || arg === '--help') {
      console.log(USAGE);
      return 0;
    } else if (arg.startsWith('-') && arg.length > 1) {
      console.error(`Unknown option: ${printable(arg)}\n\n${USAGE}`);
      return 2;
    } else positional.push(arg);
  }

  if (positional.length !== 1) {
    console.error(`${positional.length === 0 ? 'Please give a URL to analyse.' : 'Please give exactly one URL (quote it if it contains spaces or "&").'}\n\n${USAGE}`);
    return 2;
  }

  const result = analyzeUrl(positional[0]);
  console.log(json ? terminalSafeJson(result) : formatReport(result, { color, width: process.stdout.columns || 80 }));
  return 0;
}

process.exitCode = main(process.argv.slice(2));
