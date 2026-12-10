export interface CidrInspection {
  cidr: string;
  network: string;
  broadcast: string;
  netmask: string;
  wildcard: string;
  prefix: number;
  firstUsable: string;
  lastUsable: string;
  usableHosts: number;
  totalAddresses: number;
  binaryMask: string;
  isPrivate: boolean;
  stepsVi: string[];
}

export interface VlsmRequirementInput {
  label: string;
  hosts: number;
}

export interface VlsmResultRow {
  label: string;
  hostsRequested: number;
  hostsUsable: number;
  cidr: string;
  network: string;
  broadcast: string;
  firstUsable: string;
  lastUsable: string;
  netmask: string;
  prefix: number;
  wastedHosts: number;
}

export function parseIpv4ToUint32(ip: string): number {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) {
    throw new Error(`Địa chỉ IPv4 phải có đúng 4 octet: "${ip}"`);
  }
  let acc = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      throw new Error(`Octet IPv4 không hợp lệ: "${part}"`);
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      throw new Error(`Giá trị octet vượt quá 0..255: "${part}"`);
    }
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc;
}

export function uint32ToIpv4(value: number): string {
  const v = value >>> 0;
  return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].join('.');
}

function prefixToMaskUint32(prefix: number): number {
  if (prefix === 0) return 0;
  return (0xffffffff << (32 - prefix)) >>> 0;
}

function isPrivateIpv4(uintIp: number): boolean {
  const b0 = (uintIp >>> 24) & 255;
  const b1 = (uintIp >>> 16) & 255;
  if (b0 === 10) return true;
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return true;
  if (b0 === 192 && b1 === 168) return true;
  return false;
}

function formatBinaryMask(maskInt: number): string {
  return [24, 16, 8, 0]
    .map((shift) => ((maskInt >>> shift) & 255).toString(2).padStart(8, '0'))
    .join('.');
}

export function inspectIpv4Cidr(rawInput: string): CidrInspection {
  const trimmed = rawInput.trim();
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx === -1) {
    throw new Error('Cần nhập theo định dạng IP/Prefix (ví dụ 192.168.10.0/24).');
  }
  const ipStr = trimmed.slice(0, slashIdx).trim();
  const prefixStr = trimmed.slice(slashIdx + 1).trim();
  if (!/^\d{1,2}$/.test(prefixStr)) {
    throw new Error(`Prefix không hợp lệ: "/${prefixStr}".`);
  }
  const prefix = Number(prefixStr);
  if (prefix < 0 || prefix > 32) {
    throw new Error(`Prefix phải nằm trong khoảng /0 đến /32 (nhận /${prefix}).`);
  }

  const ipInt = parseIpv4ToUint32(ipStr);
  const maskInt = prefixToMaskUint32(prefix);
  const wildcardInt = (~maskInt) >>> 0;
  const networkInt = (ipInt & maskInt) >>> 0;
  const broadcastInt = (networkInt | wildcardInt) >>> 0;
  const hostBits = 32 - prefix;
  const totalAddresses = Math.pow(2, hostBits);

  let usableHosts = Math.max(0, totalAddresses - 2);
  let firstUsable = uint32ToIpv4((networkInt + 1) >>> 0);
  let lastUsable = uint32ToIpv4((broadcastInt - 1) >>> 0);

  const stepsVi: string[] = [
    `Bước 1: Đổi prefix /${prefix} thành Subnet Mask nhị phân ${formatBinaryMask(maskInt)} (${uint32ToIpv4(maskInt)}).`,
    `Bước 2: Lấy IP AND Mask để tìm Network Address = ${uint32ToIpv4(networkInt)}; lật bit phần host ra Broadcast = ${uint32ToIpv4(broadcastInt)}.`,
    `Bước 3: Số bit host = 32 - ${prefix} = ${hostBits} → Tổng số địa chỉ trong dải = 2^${hostBits} = ${totalAddresses.toLocaleString('en-US')}.`,
  ];

  if (prefix === 32) {
    usableHosts = 1;
    firstUsable = uint32ToIpv4(networkInt);
    lastUsable = uint32ToIpv4(networkInt);
    stepsVi.push('Bước 4 (Ngoại lệ /32): Đây là Host Route / Loopback đơn lẻ, 1 địa chỉ dùng được.');
  } else if (prefix === 31) {
    usableHosts = 2;
    firstUsable = uint32ToIpv4(networkInt);
    lastUsable = uint32ToIpv4(broadcastInt);
    stepsVi.push('Bước 4 (RFC 3021 /31): Dùng cho kết nối Point-to-Point giữa 2 router, gán thẳng cả 2 IP.');
  } else {
    stepsVi.push(
      `Bước 4: Trừ 2 địa chỉ (Network + Broadcast) → Còn ${usableHosts.toLocaleString('en-US')} IP khả dụng (${firstUsable} → ${lastUsable}).`,
    );
  }

  return {
    cidr: `${uint32ToIpv4(networkInt)}/${prefix}`,
    network: uint32ToIpv4(networkInt),
    broadcast: uint32ToIpv4(broadcastInt),
    netmask: uint32ToIpv4(maskInt),
    wildcard: uint32ToIpv4(wildcardInt),
    prefix,
    firstUsable,
    lastUsable,
    usableHosts,
    totalAddresses,
    binaryMask: formatBinaryMask(maskInt),
    isPrivate: isPrivateIpv4(networkInt),
    stepsVi,
  };
}

export function allocateVlsmPlan(baseCidr: string, requirements: VlsmRequirementInput[]): VlsmResultRow[] {
  if (requirements.length === 0) {
    throw new Error('Cần ít nhất 1 phòng ban/phân đoạn để chia VLSM.');
  }
  const base = inspectIpv4Cidr(baseCidr);
  const cleaned = requirements.map((r) => {
    const label = r.label.trim() || 'Subnet';
    if (!Number.isInteger(r.hosts) || r.hosts <= 0) {
      throw new Error(`Số host của "${label}" phải là số nguyên dương.`);
    }
    return { label, hosts: r.hosts };
  });

  cleaned.sort((a, b) => b.hosts - a.hosts || a.label.localeCompare(b.label));

  const baseStart = parseIpv4ToUint32(base.network);
  const baseEnd = parseIpv4ToUint32(base.broadcast);
  let cursor = baseStart;
  const rows: VlsmResultRow[] = [];

  for (const item of cleaned) {
    const hostBits = item.hosts === 1 ? 2 : Math.ceil(Math.log2(item.hosts + 2));
    const prefix = 32 - hostBits;
    if (prefix < 0 || hostBits > 31) {
      throw new Error(`Số host cho "${item.label}" quá lớn cho IPv4.`);
    }
    const blockSize = Math.pow(2, hostBits);
    const rem = cursor % blockSize;
    if (rem !== 0) {
      cursor += blockSize - rem;
    }
    if (cursor + blockSize - 1 > baseEnd) {
      throw new Error(
        `Không đủ không gian trong ${base.cidr} để cấp /${prefix} (${blockSize} IP) cho "${item.label}".`,
      );
    }

    const maskInt = prefixToMaskUint32(prefix);
    const netStr = uint32ToIpv4(cursor);
    const bcastInt = (cursor + blockSize - 1) >>> 0;
    const usable = blockSize - 2;

    rows.push({
      label: item.label,
      hostsRequested: item.hosts,
      hostsUsable: usable,
      cidr: `${netStr}/${prefix}`,
      network: netStr,
      broadcast: uint32ToIpv4(bcastInt),
      firstUsable: uint32ToIpv4((cursor + 1) >>> 0),
      lastUsable: uint32ToIpv4((bcastInt - 1) >>> 0),
      netmask: uint32ToIpv4(maskInt),
      prefix,
      wastedHosts: usable - item.hosts,
    });
    cursor += blockSize;
  }

  return rows;
}
