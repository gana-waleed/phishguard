/**
 * PhishGuard demo page.
 *
 * Security rules for this file (the demo must not become an attack surface itself):
 *  - Untrusted text (the URL and everything derived from it, including
 *    finding explanations) is only ever written with `textContent`. Never
 *    innerHTML, never as a link (<a href>), never into src/href/style attributes.
 *  - Nothing leaves the page: no fetch, no storage, no analytics. The CSP in
 *    index.html enforces that (connect-src 'none'), and Trusted Types make
 *    string-to-HTML sinks such as innerHTML throw.
 *
 * @author Gana Waleed
 * @license MIT
 */
import { analyzeUrl, punycodeToUnicode } from '../src/phishguard.js';

/**
 * Look up a required element. Fail loudly if the HTML and JS drift apart.
 * @param {string} id
 * @returns {HTMLElement}
 */
function byId(id) {
  const element = document.getElementById(id);
  if (!element) throw new Error(`PhishGuard demo: missing #${id}`);
  return element;
}

const form = /** @type {HTMLFormElement} */ (byId('analyze-form'));
const input = /** @type {HTMLInputElement} */ (byId('url-input'));
const status = byId('status');
const result = byId('result');
const gaugeFill = byId('gauge-fill');
const gaugeScore = byId('gauge-score');
const verdict = byId('verdict');
const advice = byId('advice');
const detailNormalized = byId('detail-normalized');
const detailHostname = byId('detail-hostname');
const detailRegistered = byId('detail-registered');
const detailUnicodeRow = byId('detail-unicode-row');
const detailUnicode = byId('detail-unicode');
const findingsList = byId('findings');
const noFindings = byId('no-findings');

const VERDICT_LABEL = { low: 'Low risk', medium: 'Medium risk', high: 'High risk' };
const VERDICT_ADVICE = {
  low: 'No strong warning signs. Static checks cannot prove a link is safe, so still check the domain before you enter a password.',
  medium: 'Be careful. Read the reasons below, and do not enter passwords or payment details unless you are sure of the domain.',
  high: 'Likely dangerous. Do not open it or enter any information. If it claims to be from a company, type that company’s address yourself instead.',
};
const SEVERITY_LABEL = { info: 'Info', low: 'Low', medium: 'Medium', high: 'High' };

/**
 * Create an element with optional class and text. Text always goes through textContent.
 * @param {string} tag
 * @param {string} [className]
 * @param {string} [text]
 */
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/** "+45 pts" / "−30 pts" */
function formatWeight(weight) {
  if (weight > 0) return `+${weight} pts`;
  if (weight < 0) return `−${Math.abs(weight)} pts`;
  return '0 pts';
}

/**
 * @param {import('../src/phishguard.js').Finding} finding
 * @returns {HTMLLIElement}
 */
function renderFinding(finding) {
  const item = /** @type {HTMLLIElement} */ (el('li', 'finding'));
  item.dataset.severity = finding.severity;
  const head = el('div', 'finding-head');
  head.append(el('span', 'badge', SEVERITY_LABEL[finding.severity]), el('span', 'weight', formatWeight(finding.weight)));
  item.append(head, el('h4', 'finding-title', finding.title), el('p', 'finding-text', finding.explanation));
  return item;
}

/**
 * Show an analysis result.
 * @param {import('../src/phishguard.js').AnalysisResult} analysis
 */
function render(analysis) {
  result.hidden = false;
  result.dataset.verdict = analysis.verdict;

  // The arc has pathLength=100, so the dash offset is simply "100 - score".
  gaugeFill.setAttribute('stroke-dashoffset', String(100 - analysis.score));
  gaugeScore.textContent = String(analysis.score);

  verdict.textContent = VERDICT_LABEL[analysis.verdict];
  advice.textContent = VERDICT_ADVICE[analysis.verdict];

  // Shown as plain text in <code>, never as a clickable link.
  detailNormalized.textContent = analysis.normalizedUrl ?? '(could not be parsed)';
  detailHostname.textContent = analysis.hostname ?? 'none';
  detailRegistered.textContent = analysis.registeredDomain ?? 'none';
  // Punycode hosts: also show the Unicode form a victim would actually see.
  const readsAs = analysis.hostname ? punycodeToUnicode(analysis.hostname) : '';
  detailUnicode.textContent = readsAs;
  detailUnicodeRow.hidden = !readsAs || readsAs === analysis.hostname;

  findingsList.replaceChildren(...analysis.findings.map(renderFinding));
  noFindings.hidden = analysis.findings.length > 0;

  const count = analysis.findings.length;
  status.textContent = `${VERDICT_LABEL[analysis.verdict]}: score ${analysis.score} out of 100, ${count} finding${count === 1 ? '' : 's'}.`;
}

/** @param {string} value */
function analyze(value) {
  if (!value.trim()) {
    input.setAttribute('aria-invalid', 'true');
    status.textContent = 'Please enter a link to analyse.';
    input.focus();
    return;
  }
  input.removeAttribute('aria-invalid');
  // Pass the raw value: the analyzer does its own cleaning, and trimming here
  // could hide invisible characters that the analyzer should report.
  render(analyzeUrl(value));
}

form.addEventListener('submit', (event) => {
  event.preventDefault(); // nothing is ever submitted (CSP form-action 'none' as a backstop)
  analyze(input.value);
});

for (const button of document.querySelectorAll('button.example')) {
  button.addEventListener('click', () => {
    input.value = /** @type {HTMLButtonElement} */ (button).dataset.url ?? '';
    analyze(input.value);
  });
}

// Optional ?theme=light|dark, so an embedding page can force a colour scheme.
// Only these two values are accepted (allowlist, not blocklist).
const theme = new URLSearchParams(window.location.search).get('theme');
if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
