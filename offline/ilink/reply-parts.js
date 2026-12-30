import { wechatTextMaxBytes as limit } from '../../wechat/reply.js';

const graphemes = new Intl.Segmenter(undefined, { granularity: 'grapheme' });

function* lineUnits(line) {
  if (Buffer.byteLength(line) <= limit) {
    yield line;
    return;
  }
  // Keep hashes, paths and identifiers together even within a long log line.
  let token = '';
  for (const { segment } of graphemes.segment(line)) {
    if (/^[A-Za-z0-9_./:+\\=-]$/u.test(segment)) {
      if (token.length === limit) {
        yield token;
        token = '';
      }
      token += segment;
    } else {
      if (token) yield token;
      token = '';
      if (Buffer.byteLength(segment) <= limit) yield segment;
      else yield* segment;
    }
  }
  if (token) yield token;
}

function* blockUnits(lines) {
  const block = lines.join('');
  if (Buffer.byteLength(block) <= limit) yield block;
  else for (const line of lines) yield* lineUnits(line);
}

function* reportUnits(text) {
  let lines = [];
  let fence;
  for (const [line] of text.matchAll(/[^\n]*\n|[^\n]+$/gu)) {
    const mark = /^ {0,3}(\x60{3,}|~{3,})/u.exec(line)?.[1];
    if (!fence && mark) {
      if (lines.length) yield* blockUnits(lines);
      lines = [];
      fence = mark;
    } else if (fence && mark?.startsWith(fence) && line.trim() === mark) {
      fence = undefined;
    }
    lines.push(line);
    if (!fence && (mark || !line.trim())) {
      yield* blockUnits(lines);
      lines = [];
    }
  }
  if (lines.length) yield* blockUnits(lines);
}

// Worker quote reconstruction uses offsets into the original, unmodified reply.
export function splitReply(text) {
  if (Buffer.byteLength(text) <= limit) return [text];
  const segments = [];
  let part = '';
  let size = 0;
  for (const unit of reportUnits(text)) {
    const bytes = Buffer.byteLength(unit);
    if (size + bytes > limit) {
      segments.push(part);
      part = '';
      size = 0;
    }
    part += unit;
    size += bytes;
  }
  if (part) segments.push(part);
  // A full line followed by a separator at the byte limit can strand a blank message.
  for (const [index, segment] of segments.entries()) {
    if (segment.trim()) continue;
    const left = Math.max(0, index - 1);
    const pair = segments[left] + segments[left + 1];
    const midpoint = Buffer.byteLength(pair) / 2;
    let offset = 0;
    for (const glyph of graphemes.segment(pair)) {
      offset += Buffer.byteLength(glyph.segment);
      if (offset < midpoint) continue;
      const cut = glyph.index + glyph.segment.length;
      const a = pair.slice(0, cut), b = pair.slice(cut);
      if (offset <= limit && a.trim() && b.trim()) segments.splice(left, 2, a, b);
      break;
    }
  }
  return segments;
}
