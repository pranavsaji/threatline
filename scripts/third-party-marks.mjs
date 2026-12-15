#!/usr/bin/env node
// A third-party model's marks on the fixed, blind 50 (evals/results/real/human-first50.json), from a model family that
// built no part of Threatline: Meta's Llama 3.1 8B, run locally through Ollama (no API, no cost). It is a model, not a
// person: its marks go to their own file and never to the marking page's `marks` collection, which is for people only.
//
// Same rubric as the Claude markers (evals/results/real/model-marks.json): real / duplicate / noise, and whether the
// severity is right, too high or too low. Each threat is marked three times (different seeds) and the majority kept, so
// one bad sample does not decide it. The marker sees the design text, the earlier threats in the same list (to judge
// duplicates) and the threat; never its stratum, whether it blocks, or what any other marker thought.
//
//   ollama serve &   # with llama3.1:8b pulled
//   node scripts/marking-data.mjs /tmp/marking.json      # REPORT_DATE=2026-12-03
//   node scripts/third-party-marks.mjs /tmp/marking.json evals/results/real/third-party-marks.json
//
// OpenAI instead of Ollama (paid API: 50 threats x 3 samples, about 1M input tokens): put OPENAI_API_KEY in .env, then
//   MARK_PROVIDER=openai MARK_MODEL=gpt-5.5 node scripts/third-party-marks.mjs /tmp/marking.json evals/results/real/third-party-marks-openai.json
import { readFileSync, writeFileSync, existsSync } from 'node:fs';

const [dataPath, out] = process.argv.slice(2);
if (!dataPath || !out) throw new Error('usage: node scripts/third-party-marks.mjs <marking data.json> <out.json>');
const PROVIDER = process.env.MARK_PROVIDER ?? 'ollama';
if (PROVIDER === 'openai' && !process.env.OPENAI_API_KEY && existsSync('.env')) process.loadEnvFile('.env');
const MODEL = process.env.MARK_MODEL ?? (PROVIDER === 'openai' ? 'gpt-5.5' : 'llama3.1:8b');
const SEEDS = [11, 22, 33];
const DESIGN_CHARS = 24000;

const data = JSON.parse(readFileSync(dataPath, 'utf8'));
const first = JSON.parse(readFileSync('evals/results/real/human-first50.json', 'utf8')).items;
const cases = new Map(data.cases.map((c) => [c.id, c]));
const items = new Map(data.items.map((i) => [i.key, i]));

// One of the fixed 50 (kep-018's opt-in gate) came from the 2026-12-02 positive report; take it from there.
function fallback(f) {
  const r = JSON.parse(readFileSync('evals/results/2026-12-02-real-positive.json', 'utf8')).results.find((x) => x.id === f.caseId);
  const list = (r?.threats ?? []).filter((t) => !t.coverage);
  const t = list.find((x) => x.title === f.title);
  if (!t) throw new Error(`no source for ${f.key}`);
  return { item: { ...t, key: f.key, caseId: f.caseId }, earlier: list.filter((x) => x.n < t.n) };
}

const SYSTEM = `You are a senior application security reviewer. Another reviewer wrote a threat for a proposed change. Mark it.

verdict:
- "real": a plausible security threat this change creates, widens or leaves unaddressed, grounded in the design text.
- "duplicate": the same attack and harm as one of the "Earlier threats in this list".
- "noise": generic hygiene, process advice, speculative, not about security, or a risk the change neither adds nor widens.

severity (only for a real threat; otherwise "n/a"): "right", "too_high" or "too_low" for the stated severity, judged on
how likely and how harmful the attack is for this change.

Be strict: a threat is real only if the design text supports it. Reply with JSON only:
{"verdict":"real|duplicate|noise","severity":"right|too_high|too_low|n/a","reason":"<at most 25 words>"}`;

const user = (c, t, earlier) => `Change: ${c.summary}

Design text:
${c.input.length > DESIGN_CHARS ? `${c.input.slice(0, DESIGN_CHARS)}\n[... truncated]` : c.input}

Earlier threats in this list:
${earlier.length ? earlier.map((e) => `- ${e.title}`).join('\n') : '(none)'}

Threat to mark [${t.stride}, ${t.severity}]: ${t.title}
${t.scenario}`;

const VERDICTS = new Set(['real', 'duplicate', 'noise']);
const SEVS = new Set(['right', 'too_high', 'too_low', 'n/a']);

async function askOpenAI(system, prompt, seed) {
  if (!process.env.OPENAI_API_KEY) throw new Error('OPENAI_API_KEY is not set (.env)');
  const res = await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${process.env.OPENAI_API_KEY}` },
    body: JSON.stringify({ model: MODEL, seed, response_format: { type: 'json_object' }, messages: [{ role: 'system', content: system }, { role: 'user', content: prompt }] }),
  });
  if (!res.ok) throw new Error(`openai ${res.status} ${(await res.text()).slice(0, 200)}`);
  const body = await res.json();
  return body.choices[0].message.content;
}

async function ask(system, prompt, seed) {
  if (PROVIDER === 'openai') return parse(await askOpenAI(system, prompt, seed));
  // nosemgrep: typescript.react.security.react-insecure-request.react-insecure-request -- the local Ollama server on this machine only
  const res = await fetch('http://127.0.0.1:11434/api/chat', {
    method: 'POST',
    body: JSON.stringify({ model: MODEL, stream: false, format: 'json', options: { temperature: 0.6, seed, num_ctx: 12288 }, messages: [{ role: 'system', content: system }, { role: 'user', content: prompt }] }),
  });
  if (!res.ok) throw new Error(`ollama ${res.status}`);
  const body = await res.json();
  return parse(body.message.content);
}

function parse(content) {
  const v = JSON.parse(content);
  const verdict = String(v.verdict ?? '').toLowerCase();
  if (!VERDICTS.has(verdict)) throw new Error(`bad verdict ${JSON.stringify(v).slice(0, 120)}`);
  const severity = verdict === 'real' && SEVS.has(v.severity) && v.severity !== 'n/a' ? v.severity : null;
  return { verdict, severity, reason: String(v.reason ?? '').slice(0, 300) };
}

const majority = (xs) => {
  const n = new Map();
  for (const x of xs) if (x) n.set(x, (n.get(x) ?? 0) + 1);
  const [best, count] = [...n.entries()].sort((a, b) => b[1] - a[1])[0] ?? [null, 0];
  return count >= 2 ? best : 'split';
};

const done = existsSync(out) ? new Map(JSON.parse(readFileSync(out, 'utf8')).marks.map((m) => [m.key, m])) : new Map();
const marks = [];
// Same-case items back to back, so Ollama reuses the design prefix it already read.
const order = [...first].sort((a, b) => a.caseId.localeCompare(b.caseId));
for (const f of order) {
  if (done.has(f.key)) {
    marks.push(done.get(f.key));
    continue;
  }
  let t = items.get(f.key);
  let earlier;
  if (t) earlier = data.items.filter((x) => x.caseId === t.caseId && x.n < t.n);
  else ({ item: t, earlier } = fallback(f));
  const c = cases.get(f.caseId) ?? (() => {
    for (const set of ['positive']) {
      const fx = JSON.parse(readFileSync(`evals/fixtures/real/${set}.json`, 'utf8')).find((x) => x.id === f.caseId);
      if (fx) return fx;
    }
    throw new Error(`no case ${f.caseId}`);
  })();
  const votes = [];
  for (const seed of SEEDS) {
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        votes.push(await ask(SYSTEM, user(c, t, earlier), seed + attempt * 100));
        break;
      } catch (e) {
        // A provider error (retired model, bad key, quota) is not a mark: stop, and keep what is already written.
        if (/^(openai|ollama) \d/.test(e.message) && !/^(openai|ollama) (429|5\d\d)/.test(e.message)) throw e;
        if (attempt === 2) votes.push(null);
      }
    }
  }
  const verdict = majority(votes.map((v) => v?.verdict));
  const severity = verdict === 'real' ? majority(votes.filter((v) => v?.verdict === 'real').map((v) => v.severity)) : null;
  marks.push({ key: f.key, verdict, severity: severity === 'split' ? null : severity, votes: votes.map((v) => v && { verdict: v.verdict, severity: v.severity }), reason: votes.find((v) => v?.verdict === verdict)?.reason ?? '' });
  writeFileSync(out, JSON.stringify({ marker: `${MODEL} via ${PROVIDER === 'openai' ? 'the OpenAI API' : 'Ollama, run locally'}; three samples per threat (seeds ${SEEDS.join(', ')}), majority kept`, date: new Date().toISOString().slice(0, 10), definitions: { real: 'a plausible security threat this change creates, widens or leaves unaddressed, grounded in the design', duplicate: 'same attack and harm as an earlier threat in the same list', noise: 'generic, process, speculative, not security, or a risk the change neither adds nor widens' }, marks }, null, 1));
  console.log(`${marks.length}/${first.length} ${f.key} ${verdict} ${votes.map((v) => v?.verdict ?? '-').join('/')}`);
}
