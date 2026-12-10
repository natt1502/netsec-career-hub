export interface HighlightSegment {
  text: string;
  match: boolean;
}

export function normalizeVietnamese(input: string): string {
  return input
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/đ/g, 'd')
    .replace(/Đ/g, 'D')
    .toLowerCase()
    .trim();
}

export function matchesVietnameseQuery(fields: string[], query: string): boolean {
  const normQuery = normalizeVietnamese(query);
  if (!normQuery) return true;
  const tokens = normQuery.split(/\s+/).filter(Boolean);
  const haystack = fields.map(normalizeVietnamese).join(' ');
  return tokens.every((tok) => haystack.includes(tok));
}

export function splitHighlightSegments(text: string, query: string): HighlightSegment[] {
  const cleanQuery = query.trim();
  if (!cleanQuery) {
    return [{ text, match: false }];
  }

  // Xây bảng ánh xạ vị trí từ chuỗi đã bỏ dấu về chuỗi gốc an toàn (không dùng innerHTML hay Regex không escape)
  const normChars: string[] = [];
  const normToOrigStart: number[] = [];
  const normToOrigEnd: number[] = [];

  for (let i = 0; i < text.length; ) {
    const codePoint = text.codePointAt(i);
    if (codePoint === undefined) break;
    const charLen = codePoint > 0xffff ? 2 : 1;
    const origChar = text.slice(i, i + charLen);
    const normPiece = normalizeVietnamese(origChar);
    for (let k = 0; k < normPiece.length; k++) {
      normChars.push(normPiece[k] ?? '');
      normToOrigStart.push(i);
      normToOrigEnd.push(i + charLen);
    }
    i += charLen;
  }

  const normHaystack = normChars.join('');
  const normNeedle = normalizeVietnamese(cleanQuery);
  if (!normNeedle) {
    return [{ text, match: false }];
  }

  const ranges: Array<[number, number]> = [];
  let cursor = 0;
  while (cursor <= normHaystack.length - normNeedle.length) {
    const idx = normHaystack.indexOf(normNeedle, cursor);
    if (idx === -1) break;
    const startOrig = normToOrigStart[idx];
    const endOrig = normToOrigEnd[idx + normNeedle.length - 1];
    if (startOrig !== undefined && endOrig !== undefined && endOrig > startOrig) {
      ranges.push([startOrig, endOrig]);
    }
    cursor = idx + normNeedle.length;
  }

  if (ranges.length === 0) {
    return [{ text, match: false }];
  }

  const segments: HighlightSegment[] = [];
  let pos = 0;
  for (const [start, end] of ranges) {
    if (start > pos) {
      segments.push({ text: text.slice(pos, start), match: false });
    }
    if (end > start) {
      segments.push({ text: text.slice(start, end), match: true });
      pos = end;
    }
  }
  if (pos < text.length) {
    segments.push({ text: text.slice(pos), match: false });
  }
  return segments;
}
