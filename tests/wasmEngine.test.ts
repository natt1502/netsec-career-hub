import { describe, expect, it } from 'vitest';
import {
  analyzeLogWithWasm,
  analyzePcapWithWasm,
  buildIncidentDraftFromAnalysis,
} from '../src/lib/wasmEngine';

interface NodeFsModule {
  readFileSync(filePath: string): Uint8Array;
}

interface NodePathModule {
  join(...segments: string[]): string;
}

interface NodeProcess {
  cwd(): string;
  getBuiltinModule(id: 'node:fs'): NodeFsModule;
  getBuiltinModule(id: 'node:path'): NodePathModule;
}

const nodeProc = (globalThis as unknown as { process: NodeProcess }).process;
const nodeFs = nodeProc.getBuiltinModule('node:fs');
const nodePath = nodeProc.getBuiltinModule('node:path');

const ROOT = nodeProc.cwd();
const WASM_PATH = nodePath.join(ROOT, 'public', 'wasm', 'netsec_wasm.wasm');
const SAMPLES_DIR = nodePath.join(ROOT, 'crates', 'netsec-wasm', 'fixtures');

describe('Rust WebAssembly engine (netsec_wasm.wasm)', () => {
  it('analyzes real PCAP samples accurately', async () => {
    const wasmBytes = new Uint8Array(nodeFs.readFileSync(WASM_PATH));

    const normalBytes = new Uint8Array(
      nodeFs.readFileSync(nodePath.join(SAMPLES_DIR, '01_normal_web_dns.pcap')),
    );
    const normalRes = await analyzePcapWithWasm(normalBytes, '01_normal_web_dns.pcap', wasmBytes);
    expect(normalRes.report.status).toBe('CLEAN');
    expect(normalRes.report.alerts).toHaveLength(0);

    const attackBytes = new Uint8Array(
      nodeFs.readFileSync(nodePath.join(SAMPLES_DIR, '02_attack_portscan_arpspoof.pcap')),
    );
    const attackRes = await analyzePcapWithWasm(
      attackBytes,
      '02_attack_portscan_arpspoof.pcap',
      wasmBytes,
    );
    expect(attackRes.report.status).toBe('CRITICAL');
    const rules = attackRes.report.alerts.map((a) => a.rule);
    expect(rules).toContain('PORT_SCAN');
    expect(rules).toContain('ARP_SPOOF');

    const draft = buildIncidentDraftFromAnalysis('pcap', attackRes.report);
    expect(draft.severity).toBe('P1 - Nghiêm trọng');
    expect(draft.evidenceSummary).toContain('PORT_SCAN');
  });

  it('analyzes real Log samples accurately and rejects invalid inputs', async () => {
    const wasmBytes = new Uint8Array(nodeFs.readFileSync(WASM_PATH));

    const webLogBytes = new Uint8Array(
      nodeFs.readFileSync(nodePath.join(SAMPLES_DIR, '02_web_attack_sqli_xss_dirscan.log')),
    );
    const webRes = await analyzeLogWithWasm(
      webLogBytes,
      '02_web_attack_sqli_xss_dirscan.log',
      2026,
      wasmBytes,
    );
    const webRules = webRes.report.alerts.map((a) => a.rule);
    expect(webRules).toContain('WEB_ATTACK_SIGNATURE');
    expect(webRules).toContain('DIR_SCAN_404');
    expect(webRules).toContain('WEB_LOGIN_BRUTE_FORCE');

    const sshLogBytes = new Uint8Array(
      nodeFs.readFileSync(nodePath.join(SAMPLES_DIR, '03_ssh_bruteforce_and_offhours.log')),
    );
    const sshRes = await analyzeLogWithWasm(
      sshLogBytes,
      '03_ssh_bruteforce_and_offhours.log',
      2026,
      wasmBytes,
    );
    const sshRules = sshRes.report.alerts.map((a) => a.rule);
    expect(sshRules).toContain('SSH_BRUTE_FORCE');
    expect(sshRules).toContain('SSH_COMPROMISE');
    expect(sshRules).toContain('OFF_HOURS_LOGIN');

    await expect(
      analyzePcapWithWasm(new Uint8Array([1, 2, 3, 4]), 'bad.pcap', wasmBytes),
    ).rejects.toThrow();
    await expect(
      analyzeLogWithWasm(
        new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00]),
        'binary.log',
        2026,
        wasmBytes,
      ),
    ).rejects.toThrow();
  });
});
