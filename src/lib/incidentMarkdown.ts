import type { IncidentDraft } from '../types/hub';
import { formatUtc7Timestamp } from './storage';

export function buildIncidentReportMarkdown(draft: IncidentDraft, timestamp: string = formatUtc7Timestamp()): string {
  return [
    `# BÁO CÁO SỰ CỐ AN NINH / HẠ TẦNG MẠNG (${draft.ticketId || 'INC-DRAFT'})`,
    '',
    `- **Tiêu đề:** ${draft.title || '(Chưa nhập tiêu đề)'}`,
    `- **Mức độ ưu tiên:** ${draft.severity}`,
    `- **Thời gian lập phiếu:** ${timestamp}`,
    `- **Nguồn phát hiện / Người báo:** ${draft.reporter || 'N/A'}`,
    `- **Hệ thống bị ảnh hưởng:** ${draft.affectedSystem || 'N/A'}`,
    '',
    '## 1. Triệu chứng ghi nhận (Symptom)',
    draft.symptom || '(Chưa mô tả)',
    '',
    '## 2. Bằng chứng thu thập (Evidence: PacketGuard / LogGuard / NetDiag)',
    draft.evidenceSummary || '(Chưa đính kèm bằng chứng)',
    '',
    '## 3. Thao tác cô lập & xử lý tức thời (Containment)',
    draft.containmentActions || '(Chưa cập nhật)',
    '',
    '## 4. Nguyên nhân gốc rễ (Root Cause)',
    draft.rootCause || '(Đang điều tra)',
    '',
    '## 5. Hành động phòng ngừa tái diễn (Prevention)',
    draft.nextPrevention || '(Đang đề xuất)',
    '',
  ].join('\n');
}
