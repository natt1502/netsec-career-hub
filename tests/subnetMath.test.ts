import { describe, expect, it } from 'vitest';
import { allocateVlsmPlan, inspectIpv4Cidr } from '../src/lib/subnetMath';

describe('subnetMath', () => {
  it('inspects standard /24 network accurately', () => {
    const res = inspectIpv4Cidr('192.168.10.42/24');
    expect(res.cidr).toBe('192.168.10.0/24');
    expect(res.network).toBe('192.168.10.0');
    expect(res.broadcast).toBe('192.168.10.255');
    expect(res.netmask).toBe('255.255.255.0');
    expect(res.wildcard).toBe('0.0.0.255');
    expect(res.firstUsable).toBe('192.168.10.1');
    expect(res.lastUsable).toBe('192.168.10.254');
    expect(res.usableHosts).toBe(254);
    expect(res.isPrivate).toBe(true);
  });

  it('supports RFC 3021 /31 and /32 host routes plus /0 default route', () => {
    const p2p = inspectIpv4Cidr('10.0.0.1/31');
    expect(p2p.usableHosts).toBe(2);
    expect(p2p.firstUsable).toBe('10.0.0.0');
    expect(p2p.lastUsable).toBe('10.0.0.1');

    const single = inspectIpv4Cidr('1.1.1.1/32');
    expect(single.usableHosts).toBe(1);
    expect(single.isPrivate).toBe(false);

    const def = inspectIpv4Cidr('0.0.0.0/0');
    expect(def.totalAddresses).toBe(4294967296);
    expect(def.broadcast).toBe('255.255.255.255');
  });

  it('allocates non-overlapping VLSM blocks from largest to smallest and catches overflow', () => {
    const rows = allocateVlsmPlan('192.168.10.0/24', [
      { label: 'Mgmt', hosts: 10 },
      { label: 'Sales', hosts: 50 },
      { label: 'IT', hosts: 20 },
    ]);
    expect(rows.map((r) => r.label)).toEqual(['Sales', 'IT', 'Mgmt']);
    expect(rows[0]?.cidr).toBe('192.168.10.0/26');
    expect(rows[1]?.cidr).toBe('192.168.10.64/27');
    expect(rows[2]?.cidr).toBe('192.168.10.96/28');

    expect(() =>
      allocateVlsmPlan('192.168.1.0/25', [
        { label: 'Big', hosts: 100 },
        { label: 'Second', hosts: 30 },
      ]),
    ).toThrow(/Không đủ không gian/);
  });
});
