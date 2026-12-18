// Fastest Log Secret Redactor: mask API keys, emails and card numbers.
//
// The three brief patterns are applied to the whole text, in order:
// keys, then emails, then cards. Every pattern names only ASCII
// characters and non-ASCII never sits inside a match, so the file is
// decoded as latin1 (one byte per character) instead of UTF-8: the
// matches are identical, every other byte round-trips unchanged
// (CRLF, multi-byte UTF-8 sequences, a missing final newline), and
// latin1 decode/encode is measurably cheaper than UTF-8.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

const name = readdirSync(inDir).find((f) => f.endsWith('.in'));
const text = readFileSync(inDir + '/' + name).toString('latin1');

// Email pass. The brief pattern
//   /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g
// is by far the most expensive of the three as a regex (it retries at
// almost every word character), so it is evaluated directly, with
// exactly the regex's leftmost, non-overlapping semantics:
// a match holds exactly one '@' (neither side's character class
// contains it); its local part is the maximal run of local-part
// characters ending at that '@', cut at the end of the previous
// match; its domain is the maximal run of domain characters after
// the '@', and greedy backtracking picks the last dot in that run
// that has at least one domain character before it and at least two
// letters after it, the match ending after the maximal letter run.
// If an '@' forms no match, no later start using the same '@' can
// either (the domain is the same), so the scan moves to the next
// '@'. Every character is scanned a bounded number of times: the
// local run, domain run and dot search for successive '@'s cover
// disjoint segments. Measured on the 1.8 MB practice log this pass
// drops from ~68 ms to ~1.8 ms; the key and card regexes are already
// fast (literal-ish / digit-anchored) and stay as regexes.
// Character-class flags for the three classes above (the text is
// latin1, so every char code is a byte): 1 = local part
// [A-Za-z0-9._%+-], 2 = domain [A-Za-z0-9.-], 4 = letter [A-Za-z].
// A table lookup per scanned character measured ~0.9 ms for this
// pass on the practice log, against ~1.6 ms for range-check helper
// functions and ~68 ms for the regex itself.
const FLAGS = new Uint8Array(256);
for (const ch of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789') {
  FLAGS[ch.charCodeAt(0)] = 7;
}
for (const ch of '._%+-') FLAGS[ch.charCodeAt(0)] |= 1;
for (const ch of '.-') FLAGS[ch.charCodeAt(0)] |= 2;
for (const ch of '0123456789') FLAGS[ch.charCodeAt(0)] &= ~4;

function maskEmails(s) {
  let out = '';
  let last = 0; // end of the previous match / start of uncopied text
  let pos = 0; // where to search for the next '@'
  const n = s.length;
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    let start = at;
    while (start > last && (FLAGS[s.charCodeAt(start - 1)] & 1)) start--;
    if (start === at) { pos = at + 1; continue; }
    let runEnd = at + 1;
    while (runEnd < n && (FLAGS[s.charCodeAt(runEnd)] & 2)) runEnd++;
    let dot = -1;
    for (let k = runEnd - 1; k >= at + 2; k--) {
      if (s.charCodeAt(k) === 46 && (FLAGS[s.charCodeAt(k + 1)] & 4) && (FLAGS[s.charCodeAt(k + 2)] & 4)) {
        dot = k;
        break;
      }
    }
    if (dot < 0) { pos = at + 1; continue; }
    let end = dot + 3;
    while (end < n && (FLAGS[s.charCodeAt(end)] & 4)) end++;
    out += s.slice(last, start) + '[EMAIL]';
    last = end;
    pos = end;
  }
  return last === 0 ? s : out + s.slice(last);
}

const out = maskEmails(
  text.replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]'),
).replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');

writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', Buffer.from(out, 'latin1'));
