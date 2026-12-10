import { describe, expect, it } from 'vitest';
import { matchesVietnameseQuery, normalizeVietnamese, splitHighlightSegments } from '../src/lib/searchText';

describe('searchText', () => {
  it('normalizes Vietnamese diacritics and letter đ/Đ consistently', () => {
    expect(normalizeVietnamese('Đường Dẫn Cổng')).toBe('duong dan cong');
    expect(matchesVietnameseQuery(['Độ trễ đường truyền WAN'], 'duong truyen')).toBe(true);
    expect(matchesVietnameseQuery(['Kiểm tra cổng 3389'], 'cong 3389')).toBe(true);
  });

  it('highlights safely with regex metacharacters and XSS payloads without breaking', () => {
    const segs = splitHighlightSegments('Chạy lệnh grep [a-z] <script>alert(1)</script>', 'script');
    expect(segs.some((s) => s.match && s.text === 'script')).toBe(true);

    const noCrash = splitHighlightSegments('test (ip) [cidr]', '[cidr');
    expect(noCrash.map((s) => s.text).join('')).toBe('test (ip) [cidr]');
  });
});
