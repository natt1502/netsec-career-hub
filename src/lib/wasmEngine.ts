import type { IncidentDraft } from '../types/hub';

export interface WasmSecurityAlert {
  rule: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW' | string;
  title: string;
  plain_summary: string;
  detail: string;
  recommendation: string;
  source_ip: string;
  target: string;
}

export interface PcapAnalysisReport {
  file_name: string;
  format_label: string;
  status: 'CLEAN' | 'WARNING' | 'CRITICAL' | string;
  total_packets: number;
  total_bytes: number;
  duration_seconds: number;
  protocol_counts: Array<{ protocol: string; count: number }>;
  top_talkers: Array<{ ip: string; packets: number; bytes: number }>;
  top_dns: Array<{ domain: string; count: number }>;
  alerts: WasmSecurityAlert[];
  sample_packets: Array<{
    index: number;
    timestamp_utc7: string;
    src: string;
    dst: string;
    protocol: string;
    length: number;
    info: string;
    suspicious: boolean;
  }>;
  warnings: string[];
}

export interface LogAnalysisReport {
  file_name: string;
  detected_format: string;
  status: 'CLEAN' | 'WARNING' | 'CRITICAL' | string;
  total_lines: number;
  parsed_events: number;
  skipped_lines: number;
  suspicious_count: number;
  top_ips: Array<{ ip: string; events: number; suspicious: number }>;
  alerts: WasmSecurityAlert[];
  sample_events: Array<{
    line_no: number;
    timestamp_utc7: string;
    source_ip: string;
    kind: string;
    summary: string;
    suspicious: boolean;
  }>;
  warnings: string[];
}

interface NetsecWasmExports {
  memory: WebAssembly.Memory;
  wasm_alloc: (len: number) => number;
  wasm_dealloc: (ptr: number, len: number) => void;
  wasm_result_ptr: () => number;
  wasm_result_len: () => number;
  analyze_pcap_bytes: (ptr: number, len: number, namePtr: number, nameLen: number) => number;
  analyze_log_bytes: (
    ptr: number,
    len: number,
    year: number,
    namePtr: number,
    nameLen: number,
  ) => number;
}

let cachedExportsPromise: Promise<NetsecWasmExports> | null = null;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8');

async function instantiateFromBytes(bytes: Uint8Array): Promise<NetsecWasmExports> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const instantiated = await WebAssembly.instantiate(copy.buffer, {});
  return instantiated.instance.exports as unknown as NetsecWasmExports;
}

export async function loadWasmModule(wasmBytesOverride?: Uint8Array): Promise<NetsecWasmExports> {
  if (wasmBytesOverride) {
    return instantiateFromBytes(wasmBytesOverride);
  }
  if (!cachedExportsPromise) {
    cachedExportsPromise = (async () => {
      const response = await fetch('/wasm/netsec_wasm.wasm');
      if (!response.ok) {
        throw new Error(`Không tải được module Rust WASM (HTTP ${response.status}).`);
      }
      if (typeof WebAssembly.instantiateStreaming === 'function') {
        try {
          const streamed = await WebAssembly.instantiateStreaming(response.clone(), {});
          return streamed.instance.exports as unknown as NetsecWasmExports;
        } catch {
          // Dự phòng khi server trả Content-Type không phải application/wasm
        }
      }
      const buf = new Uint8Array(await response.arrayBuffer());
      return instantiateFromBytes(buf);
    })();
  }
  return cachedExportsPromise;
}

function readResultJson<T>(exports: NetsecWasmExports, code: number): T {
  const ptr = exports.wasm_result_ptr();
  const len = exports.wasm_result_len();
  const view = new Uint8Array(exports.memory.buffer, ptr, len);
  const jsonText = textDecoder.decode(view);
  const parsed = JSON.parse(jsonText) as T & { error?: string };
  if (code !== 0) {
    throw new Error(parsed.error || 'Lỗi phân tích dữ liệu trong Rust WASM.');
  }
  return parsed;
}

export async function analyzePcapWithWasm(
  bytes: Uint8Array,
  fileName: string,
  wasmBytesOverride?: Uint8Array,
): Promise<{ report: PcapAnalysisReport; durationMs: number }> {
  const exports = await loadWasmModule(wasmBytesOverride);
  const nameBytes = textEncoder.encode(fileName || 'capture.pcap');

  const t0 = performance.now();
  const dataPtr = exports.wasm_alloc(bytes.byteLength);
  const namePtr = exports.wasm_alloc(nameBytes.byteLength);

  try {
    // Luôn tạo view mới từ memory.buffer sau mỗi lần wasm_alloc để tránh lỗi detach
    new Uint8Array(exports.memory.buffer, dataPtr, bytes.byteLength).set(bytes);
    new Uint8Array(exports.memory.buffer, namePtr, nameBytes.byteLength).set(nameBytes);

    const code = exports.analyze_pcap_bytes(dataPtr, bytes.byteLength, namePtr, nameBytes.byteLength);
    const report = readResultJson<PcapAnalysisReport>(exports, code);
    return { report, durationMs: Math.max(0.1, performance.now() - t0) };
  } finally {
    exports.wasm_dealloc(dataPtr, bytes.byteLength);
    exports.wasm_dealloc(namePtr, nameBytes.byteLength);
  }
}

export async function analyzeLogWithWasm(
  bytes: Uint8Array,
  fileName: string,
  year: number = new Date().getFullYear(),
  wasmBytesOverride?: Uint8Array,
): Promise<{ report: LogAnalysisReport; durationMs: number }> {
  const exports = await loadWasmModule(wasmBytesOverride);
  const nameBytes = textEncoder.encode(fileName || 'server.log');

  const t0 = performance.now();
  const dataPtr = exports.wasm_alloc(bytes.byteLength);
  const namePtr = exports.wasm_alloc(nameBytes.byteLength);

  try {
    new Uint8Array(exports.memory.buffer, dataPtr, bytes.byteLength).set(bytes);
    new Uint8Array(exports.memory.buffer, namePtr, nameBytes.byteLength).set(nameBytes);

    const code = exports.analyze_log_bytes(
      dataPtr,
      bytes.byteLength,
      year,
      namePtr,
      nameBytes.byteLength,
    );
    const report = readResultJson<LogAnalysisReport>(exports, code);
    return { report, durationMs: Math.max(0.1, performance.now() - t0) };
  } finally {
    exports.wasm_dealloc(dataPtr, bytes.byteLength);
    exports.wasm_dealloc(namePtr, nameBytes.byteLength);
  }
}

export function buildIncidentDraftFromAnalysis(
  kind: 'pcap' | 'log',
  report: PcapAnalysisReport | LogAnalysisReport,
): IncidentDraft {
  const hasHigh = report.alerts.some((a) => a.severity === 'HIGH');
  const severity: IncidentDraft['severity'] = hasHigh
    ? 'P1 - Nghiêm trọng'
    : report.alerts.length > 0
      ? 'P2 - Cao'
      : 'P3 - Trung bình';

  const topAlert = report.alerts[0];
  const toolLabel = kind === 'pcap' ? 'PacketGuard WASM' : 'LogGuard WASM';
  const evidenceLines =
    report.alerts.length > 0
      ? report.alerts.map((a) => `- [${a.rule}] ${a.title}: ${a.detail}`).join('\n')
      : `- Không phát hiện cảnh báo bất thường trong file ${report.file_name}.`;

  const actions =
    report.alerts.length > 0
      ? Array.from(new Set(report.alerts.map((a) => a.recommendation)))
          .map((rec, i) => `${i + 1}. ${rec}`)
          .join('\n')
      : '1. Lưu trữ hồ sơ kiểm tra sạch để đối chiếu sau này.';

  return {
    ticketId: `INC-${new Date().getFullYear()}-${String(Math.floor(100 + Math.random() * 899))}`,
    title: topAlert
      ? topAlert.title
      : `Kiểm tra tệp ${report.file_name} (${report.status})`,
    severity,
    reporter: `${toolLabel} (${report.file_name})`,
    affectedSystem:
      topAlert && topAlert.source_ip
        ? `Nguồn: ${topAlert.source_ip} -> Đích: ${topAlert.target}`
        : report.file_name,
    symptom: topAlert
      ? topAlert.plain_summary
      : `Phân tích ${report.file_name} bằng Rust WASM ghi nhận trạng thái ${report.status}.`,
    evidenceSummary: evidenceLines,
    containmentActions: actions,
    rootCause: 'Đang xác minh thêm từ thiết bị mạng / cấu hình dịch vụ liên quan.',
    nextPrevention:
      'Bật giám sát định kỳ bằng PacketGuard/LogGuard và khóa các quy tắc tường lửa tối thiểu.',
  };
}
