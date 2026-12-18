use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

const MAX_REASONABLE_PACKET: usize = 10_000_000;
const PORT_SCAN_PORT_THRESHOLD: usize = 15;
const SYN_FLOOD_MIN_SYN: usize = 100;
const SYN_FLOOD_MAX_ACK_RATIO: f64 = 0.10;
const TCP_RST_RATIO_THRESHOLD: f64 = 0.20;
const TCP_MIN_PACKETS_FOR_RST_CHECK: usize = 10;
const HTTP_SENSITIVE_KEYWORDS: [&str; 5] = [
    "password=",
    "passwd=",
    "pwd=",
    "authorization: basic",
    "api_key=",
];

#[derive(Debug, Clone, Serialize)]
pub struct SecurityAlert {
    pub rule: String,
    pub severity: String,
    pub title: String,
    pub plain_summary: String,
    pub detail: String,
    pub recommendation: String,
    pub source_ip: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolCount {
    pub protocol: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct TalkerStat {
    pub ip: String,
    pub packets: usize,
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsStat {
    pub domain: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SamplePacket {
    pub index: usize,
    pub timestamp_utc7: String,
    pub src: String,
    pub dst: String,
    pub protocol: String,
    pub length: usize,
    pub info: String,
    pub suspicious: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcapReport {
    pub file_name: String,
    pub format_label: String,
    pub status: String,
    pub total_packets: usize,
    pub total_bytes: usize,
    pub duration_seconds: f64,
    pub protocol_counts: Vec<ProtocolCount>,
    pub top_talkers: Vec<TalkerStat>,
    pub top_dns: Vec<DnsStat>,
    pub alerts: Vec<SecurityAlert>,
    pub sample_packets: Vec<SamplePacket>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct PacketRecord {
    index: usize,
    ts_sec: f64,
    length: usize,
    src_mac: String,
    protocol: String,
    src_ip: String,
    dst_ip: String,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    arp_sender_mac: Option<String>,
    tcp_syn: bool,
    tcp_ack: bool,
    tcp_rst: bool,
    seq_num: Option<u32>,
    tcp_payload_len: usize,
    dns_query: Option<String>,
    http_payload: Option<String>,
    info: String,
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

fn read_u16(b: &[u8], off: usize, e: Endian) -> Option<u16> {
    let slice = b.get(off..off + 2)?;
    Some(match e {
        Endian::Little => u16::from_le_bytes([slice[0], slice[1]]),
        Endian::Big => u16::from_be_bytes([slice[0], slice[1]]),
    })
}

fn read_u32(b: &[u8], off: usize, e: Endian) -> Option<u32> {
    let slice = b.get(off..off + 4)?;
    Some(match e {
        Endian::Little => u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]),
        Endian::Big => u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]),
    })
}

fn read_be_u16(b: &[u8], off: usize) -> Option<u16> {
    read_u16(b, off, Endian::Big)
}

fn read_be_u32(b: &[u8], off: usize) -> Option<u32> {
    read_u32(b, off, Endian::Big)
}

fn fmt_mac(raw: &[u8]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]
    )
}

pub fn format_epoch_utc7(epoch_sec: f64) -> String {
    let secs = if epoch_sec.is_finite() && epoch_sec >= 0.0 {
        epoch_sec.floor() as i64
    } else {
        0
    };
    let shifted = secs + 7 * 3600;
    let days = shifted.div_euclid(86_400);
    let rem = shifted.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}")
}

/// Thuật toán Howard Hinnant chuyển số ngày từ 1970-01-01 sang (năm, tháng, ngày).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn parse_dns_qname(dns_payload: &[u8]) -> Option<String> {
    if dns_payload.len() < 13 {
        return None;
    }
    let qdcount = read_be_u16(dns_payload, 4)?;
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    let mut jumps = 0u8;

    while pos < dns_payload.len() {
        let len_byte = dns_payload[pos];
        if len_byte == 0 {
            break;
        }
        if (len_byte & 0xC0) == 0xC0 {
            if pos + 1 >= dns_payload.len() || jumps >= 16 {
                break;
            }
            let ptr = (((len_byte & 0x3F) as usize) << 8) | (dns_payload[pos + 1] as usize);
            if ptr >= dns_payload.len() {
                break;
            }
            pos = ptr;
            jumps += 1;
            continue;
        }
        let l = len_byte as usize;
        pos += 1;
        let end = pos.checked_add(l)?;
        if end > dns_payload.len() {
            break;
        }
        let label = String::from_utf8_lossy(&dns_payload[pos..end]).into_owned();
        if !label.is_empty() {
            labels.push(label);
        }
        pos = end;
    }

    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

fn decode_packet(
    index: usize,
    ts_sec: f64,
    length: usize,
    link_type: u32,
    data: &[u8],
) -> Option<PacketRecord> {
    let mut src_mac = String::from("00:00:00:00:00:00");
    let mut offset = 0usize;
    let mut ethertype: u16;

    match link_type {
        1 => {
            if data.len() < 14 {
                return None;
            }
            src_mac = fmt_mac(&data[6..12]);
            ethertype = read_be_u16(data, 12)?;
            offset = 14;
        }
        113 => {
            if data.len() < 16 {
                return None;
            }
            let addr_len = read_be_u16(data, 4)?;
            if addr_len == 6 {
                src_mac = fmt_mac(&data[6..12]);
            }
            ethertype = read_be_u16(data, 14)?;
            offset = 16;
        }
        276 => {
            if data.len() < 20 {
                return None;
            }
            ethertype = read_be_u16(data, 0)?;
            if data[11] == 6 {
                src_mac = fmt_mac(&data[12..18]);
            }
            offset = 20;
        }
        101 => {
            let first = *data.first()?;
            let ver = first >> 4;
            ethertype = match ver {
                4 => 0x0800,
                6 => 0x86DD,
                _ => return None,
            };
        }
        228 => ethertype = 0x0800,
        229 => ethertype = 0x86DD,
        0 => {
            if data.len() < 4 {
                return None;
            }
            let fam_le = read_u32(data, 0, Endian::Little)?;
            let fam_be = read_u32(data, 0, Endian::Big)?;
            offset = 4;
            if fam_le == 2 || fam_be == 2 {
                ethertype = 0x0800;
            } else if matches!(fam_le, 10 | 23 | 24 | 28 | 30)
                || matches!(fam_be, 10 | 23 | 24 | 28 | 30)
            {
                ethertype = 0x86DD;
            } else {
                return Some(PacketRecord {
                    index,
                    ts_sec,
                    length,
                    src_mac,
                    protocol: "OTHER".into(),
                    src_ip: String::new(),
                    dst_ip: String::new(),
                    src_port: None,
                    dst_port: None,
                    arp_sender_mac: None,
                    tcp_syn: false,
                    tcp_ack: false,
                    tcp_rst: false,
                    seq_num: None,
                    tcp_payload_len: 0,
                    dns_query: None,
                    http_payload: None,
                    info: format!("Loopback family {fam_le}"),
                });
            }
        }
        _ => {
            return Some(PacketRecord {
                index,
                ts_sec,
                length,
                src_mac,
                protocol: "OTHER".into(),
                src_ip: String::new(),
                dst_ip: String::new(),
                src_port: None,
                dst_port: None,
                arp_sender_mac: None,
                tcp_syn: false,
                tcp_ack: false,
                tcp_rst: false,
                seq_num: None,
                tcp_payload_len: 0,
                dns_query: None,
                http_payload: None,
                info: format!("LinkType {link_type}"),
            });
        }
    }

    if matches!(link_type, 1 | 113 | 276) {
        while matches!(ethertype, 0x8100 | 0x88A8) && offset + 4 <= data.len() {
            ethertype = read_be_u16(data, offset + 2)?;
            offset += 4;
        }
    }

    let body = data.get(offset..)?;
    match ethertype {
        0x0806 => decode_arp(index, ts_sec, length, src_mac, body),
        0x0800 => decode_ipv4(index, ts_sec, length, src_mac, body),
        0x86DD => decode_ipv6(index, ts_sec, length, src_mac, body),
        _ => Some(PacketRecord {
            index,
            ts_sec,
            length,
            src_mac,
            protocol: "OTHER".into(),
            src_ip: String::new(),
            dst_ip: String::new(),
            src_port: None,
            dst_port: None,
            arp_sender_mac: None,
            tcp_syn: false,
            tcp_ack: false,
            tcp_rst: false,
            seq_num: None,
            tcp_payload_len: 0,
            dns_query: None,
            http_payload: None,
            info: format!("EtherType 0x{ethertype:04x}"),
        }),
    }
}

fn decode_arp(
    index: usize,
    ts_sec: f64,
    length: usize,
    src_mac: String,
    body: &[u8],
) -> Option<PacketRecord> {
    if body.len() < 28 {
        return None;
    }
    let htype = read_be_u16(body, 0)?;
    let ptype = read_be_u16(body, 2)?;
    let hlen = body[4];
    let plen = body[5];
    let op = read_be_u16(body, 6)?;

    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
        return Some(PacketRecord {
            index,
            ts_sec,
            length,
            src_mac,
            protocol: "ARP".into(),
            src_ip: String::new(),
            dst_ip: String::new(),
            src_port: None,
            dst_port: None,
            arp_sender_mac: None,
            tcp_syn: false,
            tcp_ack: false,
            tcp_rst: false,
            seq_num: None,
            tcp_payload_len: 0,
            dns_query: None,
            http_payload: None,
            info: format!("ARP op={op}"),
        });
    }

    let s_mac = fmt_mac(&body[8..14]);
    let s_ip = Ipv4Addr::new(body[14], body[15], body[16], body[17]).to_string();
    let t_ip = Ipv4Addr::new(body[24], body[25], body[26], body[27]).to_string();
    let info = match op {
        1 => format!("ARP Request: Who has {t_ip}? Tell {s_ip}"),
        2 => format!("ARP Reply: {s_ip} is at {s_mac}"),
        _ => format!("ARP op={op}: {s_ip}"),
    };

    Some(PacketRecord {
        index,
        ts_sec,
        length,
        src_mac,
        protocol: "ARP".into(),
        src_ip: s_ip,
        dst_ip: t_ip,
        src_port: None,
        dst_port: None,
        arp_sender_mac: Some(s_mac),
        tcp_syn: false,
        tcp_ack: false,
        tcp_rst: false,
        seq_num: None,
        tcp_payload_len: 0,
        dns_query: None,
        http_payload: None,
        info,
    })
}

fn decode_ipv4(
    index: usize,
    ts_sec: f64,
    length: usize,
    src_mac: String,
    body: &[u8],
) -> Option<PacketRecord> {
    if body.len() < 20 || (body[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((body[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ihl > body.len() {
        return None;
    }
    let total_len = read_be_u16(body, 2)? as usize;
    let ip_end = if total_len >= ihl {
        body.len().min(total_len)
    } else {
        body.len()
    };
    let s_ip = Ipv4Addr::new(body[12], body[13], body[14], body[15]).to_string();
    let d_ip = Ipv4Addr::new(body[16], body[17], body[18], body[19]).to_string();
    let frag_offset = read_be_u16(body, 6)? & 0x1FFF;
    if frag_offset > 0 {
        return Some(PacketRecord {
            index,
            ts_sec,
            length,
            src_mac,
            protocol: "OTHER".into(),
            src_ip: s_ip,
            dst_ip: d_ip,
            src_port: None,
            dst_port: None,
            arp_sender_mac: None,
            tcp_syn: false,
            tcp_ack: false,
            tcp_rst: false,
            seq_num: None,
            tcp_payload_len: 0,
            dns_query: None,
            http_payload: None,
            info: format!("IPv4 Fragment (proto={}, offset={})", body[9], frag_offset * 8),
        });
    }

    decode_l4(
        index,
        ts_sec,
        length,
        src_mac,
        s_ip,
        d_ip,
        body[9],
        &body[ihl..ip_end],
    )
}

fn decode_ipv6(
    index: usize,
    ts_sec: f64,
    length: usize,
    src_mac: String,
    body: &[u8],
) -> Option<PacketRecord> {
    if body.len() < 40 {
        return None;
    }
    let payload_len = read_be_u16(body, 4)? as usize;
    let s_bytes: [u8; 16] = body[8..24].try_into().ok()?;
    let d_bytes: [u8; 16] = body[24..40].try_into().ok()?;
    let s_ip = Ipv6Addr::from(s_bytes).to_string();
    let d_ip = Ipv6Addr::from(d_bytes).to_string();
    let end = body.len().min(40 + payload_len);
    decode_l4(index, ts_sec, length, src_mac, s_ip, d_ip, body[6], &body[40..end])
}

#[allow(clippy::too_many_arguments)]
fn decode_l4(
    index: usize,
    ts_sec: f64,
    length: usize,
    src_mac: String,
    src_ip: String,
    dst_ip: String,
    proto: u8,
    payload: &[u8],
) -> Option<PacketRecord> {
    match proto {
        1 => {
            let desc = match payload.first().copied() {
                Some(8) => "Echo Request (ping)".to_string(),
                Some(0) => "Echo Reply (pong)".to_string(),
                Some(3) => "Destination Unreachable".to_string(),
                Some(11) => "Time Exceeded".to_string(),
                Some(t) => format!("Type {t}"),
                None => "Empty".to_string(),
            };
            Some(PacketRecord {
                index,
                ts_sec,
                length,
                src_mac,
                protocol: "ICMP".into(),
                src_ip,
                dst_ip,
                src_port: None,
                dst_port: None,
                arp_sender_mac: None,
                tcp_syn: false,
                tcp_ack: false,
                tcp_rst: false,
                seq_num: None,
                tcp_payload_len: 0,
                dns_query: None,
                http_payload: None,
                info: format!("ICMP {desc}"),
            })
        }
        58 => Some(PacketRecord {
            index,
            ts_sec,
            length,
            src_mac,
            protocol: "ICMP".into(),
            src_ip,
            dst_ip,
            src_port: None,
            dst_port: None,
            arp_sender_mac: None,
            tcp_syn: false,
            tcp_ack: false,
            tcp_rst: false,
            seq_num: None,
            tcp_payload_len: 0,
            dns_query: None,
            http_payload: None,
            info: "ICMPv6".into(),
        }),
        6 => {
            if payload.len() < 20 {
                return None;
            }
            let src_port = read_be_u16(payload, 0)?;
            let dst_port = read_be_u16(payload, 2)?;
            let seq_num = read_be_u32(payload, 4)?;
            let data_offset = ((payload[12] >> 4) as usize) * 4;
            if data_offset < 20 || data_offset > payload.len() {
                return None;
            }
            let flags = payload[13];
            let tcp_syn = (flags & 0x02) != 0;
            let tcp_ack = (flags & 0x10) != 0;
            let tcp_fin = (flags & 0x01) != 0;
            let tcp_rst = (flags & 0x04) != 0;
            let tcp_psh = (flags & 0x08) != 0;

            let mut flag_names = Vec::new();
            if tcp_syn {
                flag_names.push("SYN");
            }
            if tcp_ack {
                flag_names.push("ACK");
            }
            if tcp_fin {
                flag_names.push("FIN");
            }
            if tcp_rst {
                flag_names.push("RST");
            }
            if tcp_psh {
                flag_names.push("PSH");
            }
            let flag_str = if flag_names.is_empty() {
                "NONE".to_string()
            } else {
                flag_names.join(",")
            };

            let app_data = &payload[data_offset..];
            let http_prefixes: [&[u8]; 8] = [
                b"GET ",
                b"POST ",
                b"PUT ",
                b"DELETE ",
                b"HEAD ",
                b"PATCH ",
                b"OPTIONS ",
                b"HTTP/1.",
            ];
            let is_http = http_prefixes.iter().any(|p| app_data.starts_with(p));

            let (protocol, http_payload, info) = if is_http {
                let text = String::from_utf8_lossy(&app_data[..app_data.len().min(2048)]).into_owned();
                let first_line = text.lines().next().unwrap_or("HTTP").chars().take(90).collect::<String>();
                ("HTTP".to_string(), Some(text), first_line)
            } else {
                (
                    "TCP".to_string(),
                    None,
                    format!("{src_port} -> {dst_port} [{flag_str}] Seq={seq_num} Len={}", app_data.len()),
                )
            };

            Some(PacketRecord {
                index,
                ts_sec,
                length,
                src_mac,
                protocol,
                src_ip,
                dst_ip,
                src_port: Some(src_port),
                dst_port: Some(dst_port),
                arp_sender_mac: None,
                tcp_syn,
                tcp_ack,
                tcp_rst,
                seq_num: Some(seq_num),
                tcp_payload_len: app_data.len(),
                dns_query: None,
                http_payload,
                info,
            })
        }
        17 => {
            if payload.len() < 8 {
                return None;
            }
            let src_port = read_be_u16(payload, 0)?;
            let dst_port = read_be_u16(payload, 2)?;
            let app_data = &payload[8..];
            let dns_query = if src_port == 53 || dst_port == 53 {
                parse_dns_qname(app_data)
            } else {
                None
            };
            let (protocol, info) = if let Some(ref q) = dns_query {
                ("DNS".to_string(), format!("DNS Query: {q}"))
            } else {
                (
                    "UDP".to_string(),
                    format!("UDP {src_port} -> {dst_port} Len={}", app_data.len()),
                )
            };

            Some(PacketRecord {
                index,
                ts_sec,
                length,
                src_mac,
                protocol,
                src_ip,
                dst_ip,
                src_port: Some(src_port),
                dst_port: Some(dst_port),
                arp_sender_mac: None,
                tcp_syn: false,
                tcp_ack: false,
                tcp_rst: false,
                seq_num: None,
                tcp_payload_len: 0,
                dns_query,
                http_payload: None,
                info,
            })
        }
        _ => Some(PacketRecord {
            index,
            ts_sec,
            length,
            src_mac,
            protocol: "OTHER".into(),
            src_ip,
            dst_ip,
            src_port: None,
            dst_port: None,
            arp_sender_mac: None,
            tcp_syn: false,
            tcp_ack: false,
            tcp_rst: false,
            seq_num: None,
            tcp_payload_len: 0,
            dns_query: None,
            http_payload: None,
            info: format!("IP Proto {proto}"),
        }),
    }
}

fn parse_pcap_bytes(data: &[u8]) -> Result<(String, Vec<PacketRecord>, Vec<String>), String> {
    if data.is_empty() {
        return Err("File rỗng (0 byte), không có dữ liệu gói tin.".into());
    }
    if data.len() < 4 {
        return Err("File quá ngắn, không phải định dạng .pcap hoặc .pcapng hợp lệ.".into());
    }

    let magic = &data[0..4];
    if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
        return parse_pcapng(data);
    }

    let (endian, divisor, label) = match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => (Endian::Little, 1_000_000.0, "pcap (little-endian, us)"),
        [0xa1, 0xb2, 0xc3, 0xd4] => (Endian::Big, 1_000_000.0, "pcap (big-endian, us)"),
        [0x4d, 0x3c, 0xb2, 0xa1] => (Endian::Little, 1_000_000_000.0, "pcap (little-endian, ns)"),
        [0xa1, 0xb2, 0x3c, 0x4d] => (Endian::Big, 1_000_000_000.0, "pcap (big-endian, ns)"),
        _ => {
            return Err("Định dạng file không được hỗ trợ. Chỉ nhận file .pcap hoặc .pcapng từ Wireshark.".into());
        }
    };

    if data.len() < 24 {
        return Err("Global Header của file .pcap bị cắt cụt (thiếu 24 bytes chuẩn).".into());
    }

    let link_type = read_u32(data, 20, endian).ok_or("Không đọc được LinkType.")?;
    let mut pos = 24usize;
    let mut packets = Vec::new();
    let mut warnings = Vec::new();
    let mut idx = 1usize;

    while pos < data.len() {
        if pos + 16 > data.len() {
            warnings.push("Phần cuối file .pcap bị cắt cụt ở Packet Header.".into());
            break;
        }
        let ts_sec = read_u32(data, pos, endian).unwrap_or(0) as f64;
        let ts_sub = read_u32(data, pos + 4, endian).unwrap_or(0) as f64;
        let incl_len = read_u32(data, pos + 8, endian).unwrap_or(0) as usize;
        let orig_len = read_u32(data, pos + 12, endian).unwrap_or(0) as usize;
        pos += 16;

        if incl_len > MAX_REASONABLE_PACKET {
            warnings.push(format!("Gói #{idx} có kích thước bất thường ({incl_len} bytes), dừng đọc."));
            break;
        }
        if pos + incl_len > data.len() {
            warnings.push(format!("Gói #{idx} bị cắt cụt dữ liệu."));
            break;
        }

        let payload = &data[pos..pos + incl_len];
        pos += incl_len;
        let ts = ts_sec + ts_sub / divisor;
        if let Some(rec) = decode_packet(idx, ts, orig_len.max(incl_len), link_type, payload) {
            packets.push(rec);
        }
        idx += 1;
    }

    Ok((label.to_string(), packets, warnings))
}

fn parse_pcapng(data: &[u8]) -> Result<(String, Vec<PacketRecord>, Vec<String>), String> {
    if data.len() < 28 {
        return Err("Section Header Block của file .pcapng bị thiếu dữ liệu.".into());
    }
    let endian = match &data[8..12] {
        [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
        [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
        _ => return Err("Byte-order magic của file .pcapng không hợp lệ.".into()),
    };

    let mut pos = 0usize;
    let mut interfaces: Vec<(u32, f64)> = Vec::new();
    let mut packets = Vec::new();
    let mut warnings = Vec::new();
    let mut idx = 1usize;

    while pos + 12 <= data.len() {
        let block_type = read_u32(data, pos, endian).unwrap_or(0);
        let block_len = read_u32(data, pos + 4, endian).unwrap_or(0) as usize;
        if block_len < 12 || pos + block_len > data.len() {
            warnings.push("Phát hiện block .pcapng bị cắt cụt ở cuối file.".into());
            break;
        }

        let body = &data[pos + 8..pos + block_len - 4];
        match block_type {
            0x0a0d0d0a => {
                // SHB mới: reset bảng interface theo đặc tả pcapng
                interfaces.clear();
            }
            0x00000001 => {
                if body.len() >= 8 {
                    let link_type = read_u16(body, 0, endian).unwrap_or(1) as u32;
                    let mut divisor = 1_000_000.0;
                    // Option if_tsresol (code = 9)
                    let mut opt_pos = 8usize;
                    while opt_pos + 4 <= body.len() {
                        let opt_code = read_u16(body, opt_pos, endian).unwrap_or(0);
                        let opt_len = read_u16(body, opt_pos + 2, endian).unwrap_or(0) as usize;
                        opt_pos += 4;
                        if opt_code == 0 || opt_pos + opt_len > body.len() {
                            break;
                        }
                        if opt_code == 9 && opt_len >= 1 {
                            let val = body[opt_pos];
                            if (val & 0x80) == 0 {
                                divisor = 10f64.powi(val as i32);
                            } else {
                                divisor = 2f64.powi((val & 0x7F) as i32);
                            }
                        }
                        let padded = (opt_len + 3) & !3;
                        opt_pos += padded;
                    }
                    interfaces.push((link_type, divisor));
                }
            }
            0x00000006 if body.len() >= 20 => {
                let iface_id = read_u32(body, 0, endian).unwrap_or(0) as usize;
                let ts_high = read_u32(body, 4, endian).unwrap_or(0) as u64;
                let ts_low = read_u32(body, 8, endian).unwrap_or(0) as u64;
                let cap_len = read_u32(body, 12, endian).unwrap_or(0) as usize;
                let orig_len = read_u32(body, 16, endian).unwrap_or(0) as usize;
                if cap_len <= MAX_REASONABLE_PACKET && 20 + cap_len <= body.len() {
                    let (link_type, divisor) =
                        interfaces.get(iface_id).copied().unwrap_or((1, 1_000_000.0));
                    let ts_ticks = ((ts_high << 32) | ts_low) as f64;
                    let ts_sec = ts_ticks / divisor;
                    let payload = &body[20..20 + cap_len];
                    if let Some(rec) =
                        decode_packet(idx, ts_sec, orig_len.max(cap_len), link_type, payload)
                    {
                        packets.push(rec);
                    }
                    idx += 1;
                }
            }
            _ => {}
        }

        let padded_len = (block_len + 3) & !3;
        pos += padded_len;
    }

    Ok(("pcapng".to_string(), packets, warnings))
}

pub fn analyze_pcap(data: &[u8], file_name: &str) -> Result<PcapReport, String> {
    let (format_label, packets, warnings) = parse_pcap_bytes(data)?;

    let total_packets = packets.len();
    let total_bytes: usize = packets.iter().map(|p| p.length).sum();

    let valid_ts: Vec<f64> = packets
        .iter()
        .map(|p| p.ts_sec)
        .filter(|t| *t > 0.0)
        .collect();
    let duration_seconds = if valid_ts.len() >= 2 {
        let min_t = valid_ts.iter().copied().fold(f64::INFINITY, f64::min);
        let max_t = valid_ts.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        ((max_t - min_t) * 1000.0).round() / 1000.0
    } else {
        0.0
    };

    let mut proto_counter: HashMap<String, usize> = HashMap::new();
    let mut talker_packets: HashMap<String, usize> = HashMap::new();
    let mut talker_bytes: HashMap<String, usize> = HashMap::new();
    let mut dns_counter: HashMap<String, usize> = HashMap::new();

    let mut syn_ports_by_pair: HashMap<(String, String), HashSet<u16>> = HashMap::new();
    let mut syn_counts: HashMap<(String, String), usize> = HashMap::new();
    let mut ack_counts: HashMap<(String, String), usize> = HashMap::new();
    let mut arp_table: HashMap<String, HashSet<String>> = HashMap::new();
    type CleartextHitMap = HashMap<(String, String), Vec<(usize, String, String)>>;
    let mut cleartext_hits: CleartextHitMap = HashMap::new();
    let mut seen_seqs: HashMap<(String, u16, String, u16), HashSet<u32>> = HashMap::new();
    let mut retrans_packets: HashSet<usize> = HashSet::new();
    let mut retrans_flows: HashSet<String> = HashSet::new();
    let mut total_tcp = 0usize;
    let mut rst_tcp = 0usize;
    let mut suspicious_indices: HashSet<usize> = HashSet::new();

    for pkt in &packets {
        *proto_counter.entry(pkt.protocol.clone()).or_insert(0) += 1;
        if !pkt.src_ip.is_empty() {
            *talker_packets.entry(pkt.src_ip.clone()).or_insert(0) += 1;
            *talker_bytes.entry(pkt.src_ip.clone()).or_insert(0) += pkt.length;
        }
        if pkt.protocol == "DNS" {
            if let Some(ref q) = pkt.dns_query {
                *dns_counter.entry(q.clone()).or_insert(0) += 1;
            }
        }

        if pkt.protocol == "ARP" && !pkt.src_ip.is_empty() && pkt.src_ip != "0.0.0.0" {
            let mac = pkt.arp_sender_mac.as_deref().unwrap_or(&pkt.src_mac);
            if mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff" {
                arp_table
                    .entry(pkt.src_ip.clone())
                    .or_default()
                    .insert(mac.to_string());
            }
        }

        if pkt.protocol == "HTTP" {
            if let Some(ref body) = pkt.http_payload {
                let lower = body.to_lowercase();
                let matched: Vec<&str> = HTTP_SENSITIVE_KEYWORDS
                    .iter()
                    .copied()
                    .filter(|kw| lower.contains(kw))
                    .collect();
                if !matched.is_empty() && !pkt.src_ip.is_empty() && !pkt.dst_ip.is_empty() {
                    let first_line = body.lines().next().unwrap_or("HTTP").chars().take(80).collect();
                    cleartext_hits
                        .entry((pkt.src_ip.clone(), pkt.dst_ip.clone()))
                        .or_default()
                        .push((pkt.index, matched.join(", "), first_line));
                    suspicious_indices.insert(pkt.index);
                }
            }
        }

        if (pkt.protocol == "TCP" || pkt.protocol == "HTTP")
            && !pkt.src_ip.is_empty()
            && !pkt.dst_ip.is_empty()
        {
            total_tcp += 1;
            if pkt.tcp_rst {
                rst_tcp += 1;
            }
            let is_syn_only = pkt.tcp_syn && !pkt.tcp_ack;
            if is_syn_only {
                let pair = (pkt.src_ip.clone(), pkt.dst_ip.clone());
                *syn_counts.entry(pair.clone()).or_insert(0) += 1;
                if let Some(dp) = pkt.dst_port {
                    syn_ports_by_pair.entry(pair).or_default().insert(dp);
                }
            }
            if pkt.tcp_ack && !pkt.tcp_syn {
                *ack_counts
                    .entry((pkt.src_ip.clone(), pkt.dst_ip.clone()))
                    .or_insert(0) += 1;
            }

            if let (Some(sp), Some(dp), Some(seq)) = (pkt.src_port, pkt.dst_port, pkt.seq_num) {
                let flow = (pkt.src_ip.clone(), sp, pkt.dst_ip.clone(), dp);
                if is_syn_only {
                    seen_seqs.entry(flow).or_default().clear();
                } else if pkt.tcp_payload_len > 0 {
                    let set = seen_seqs.entry(flow).or_default();
                    if !set.insert(seq) {
                        retrans_packets.insert(pkt.index);
                        retrans_flows.insert(format!("{}:{sp} -> {}:{dp}", pkt.src_ip, pkt.dst_ip));
                        suspicious_indices.insert(pkt.index);
                    }
                }
            }
        }
    }

    let mut alerts = Vec::new();

    // Luật 1: PORT_SCAN
    let mut scan_pairs: Vec<_> = syn_ports_by_pair.iter().collect();
    scan_pairs.sort_by_key(|a| std::cmp::Reverse(a.1.len()));
    for ((src, dst), ports) in scan_pairs {
        if ports.len() >= PORT_SCAN_PORT_THRESHOLD {
            let mut sorted_ports: Vec<u16> = ports.iter().copied().collect();
            sorted_ports.sort_unstable();
            let preview: Vec<String> = sorted_ports.iter().take(10).map(|p| p.to_string()).collect();
            alerts.push(SecurityAlert {
                rule: "PORT_SCAN".into(),
                severity: "HIGH".into(),
                title: format!("Phát hiện Quét Cổng (Port Scan) từ {src}"),
                plain_summary: format!(
                    "Máy {src} đang dò liên tiếp {} cổng dịch vụ trên {dst} để tìm điểm yếu.",
                    ports.len()
                ),
                detail: format!(
                    "{src} gửi gói SYN tới {} cổng khác nhau trên {dst} (mẫu: {}).",
                    ports.len(),
                    preview.join(", ")
                ),
                recommendation: "Kiểm tra máy nguồn có đang chạy nmap/masscan không và chặn trên Firewall nếu bất thường.".into(),
                source_ip: src.clone(),
                target: dst.clone(),
            });
            for pkt in &packets {
                if pkt.src_ip == *src && pkt.dst_ip == *dst && pkt.tcp_syn && !pkt.tcp_ack {
                    suspicious_indices.insert(pkt.index);
                }
            }
        }
    }

    // Luật 2: SYN_FLOOD
    for ((src, dst), &syns) in &syn_counts {
        if syns >= SYN_FLOOD_MIN_SYN {
            let acks = ack_counts.get(&(src.clone(), dst.clone())).copied().unwrap_or(0);
            let ratio = acks as f64 / syns as f64;
            if ratio < SYN_FLOOD_MAX_ACK_RATIO {
                alerts.push(SecurityAlert {
                    rule: "SYN_FLOOD".into(),
                    severity: "HIGH".into(),
                    title: format!("Nghi vấn Tấn Công SYN Flood vào {dst}"),
                    plain_summary: format!(
                        "Máy {src} xả {syns} yêu cầu mở kết nối nhưng gần như không hoàn tất bắt tay ({:.1}%).",
                        ratio * 100.0
                    ),
                    detail: format!("{src} -> {dst}: {syns} gói SYN nhưng chỉ có {acks} gói ACK."),
                    recommendation: "Bật SYN Cookies trên server và giới hạn tốc độ SYN trên Firewall.".into(),
                    source_ip: src.clone(),
                    target: dst.clone(),
                });
            }
        }
    }

    // Luật 3: ARP_SPOOF
    let mut arp_entries: Vec<_> = arp_table.iter().collect();
    arp_entries.sort_by(|a, b| a.0.cmp(b.0));
    for (ip, macs) in arp_entries {
        if macs.len() >= 2 {
            let mut mac_list: Vec<String> = macs.iter().cloned().collect();
            mac_list.sort();
            alerts.push(SecurityAlert {
                rule: "ARP_SPOOF".into(),
                severity: "HIGH".into(),
                title: format!("Cảnh báo Giả Mạo ARP (ARP Spoofing) tại IP {ip}"),
                plain_summary: format!(
                    "Có {} địa chỉ MAC khác nhau cùng nhận là chủ sở hữu IP {ip} — dấu hiệu nghe lén mạng LAN.",
                    mac_list.len()
                ),
                detail: format!("IP {ip} xuất hiện với các MAC: {}.", mac_list.join(", ")),
                recommendation: "Kiểm tra bảng ARP (`arp -a`), truy vết cổng Switch của MAC lạ và bật DHCP Snooping + DAI.".into(),
                source_ip: ip.clone(),
                target: mac_list.join(" / "),
            });
            for pkt in &packets {
                if pkt.protocol == "ARP" && pkt.src_ip == *ip {
                    suspicious_indices.insert(pkt.index);
                }
            }
        }
    }

    // Luật 4: HTTP_CLEARTEXT
    for ((src, dst), hits) in &cleartext_hits {
        let mut kw_set: BTreeMap<String, ()> = BTreeMap::new();
        for (_, kws, _) in hits {
            for kw in kws.split(", ") {
                kw_set.insert(kw.to_string(), ());
            }
        }
        let kws: Vec<String> = kw_set.keys().cloned().collect();
        let sample_line = hits.first().map(|h| h.2.as_str()).unwrap_or("");
        alerts.push(SecurityAlert {
            rule: "HTTP_CLEARTEXT".into(),
            severity: "HIGH".into(),
            title: format!("Lộ Mật Khẩu / Token Qua HTTP Không Mã Hóa ({src} → {dst})"),
            plain_summary: "Dữ liệu đăng nhập đang truyền ở dạng chữ rõ (không có HTTPS), ai bắt gói tin cũng đọc được.".into(),
            detail: format!("Phát hiện {} gói HTTP chứa [{}]. Mẫu: {sample_line}", hits.len(), kws.join(", ")),
            recommendation: "Bắt buộc chuyển dịch vụ sang HTTPS (TLS) và đổi ngay mật khẩu vừa bị lộ.".into(),
            source_ip: src.clone(),
            target: dst.clone(),
        });
    }

    // Luật 5: TCP_ANOMALY
    if !retrans_packets.is_empty() {
        let mut flows: Vec<String> = retrans_flows.into_iter().collect();
        flows.sort();
        alerts.push(SecurityAlert {
            rule: "TCP_ANOMALY".into(),
            severity: "MEDIUM".into(),
            title: "Phát hiện Truyền Lại Gói Tin (TCP Retransmission)".into(),
            plain_summary: format!(
                "Có {} gói tin phải gửi lại do rớt gói hoặc nghẽn mạng.",
                retrans_packets.len()
            ),
            detail: format!(
                "Lặp lại Sequence Number trên các luồng: {}.",
                flows.into_iter().take(5).collect::<Vec<_>>().join("; ")
            ),
            recommendation: "Kiểm tra dây cáp, chất lượng đường truyền WAN hoặc tình trạng quá tải tại máy đích.".into(),
            source_ip: String::new(),
            target: "TCP Flows".into(),
        });
    } else if total_tcp >= TCP_MIN_PACKETS_FOR_RST_CHECK {
        let rst_ratio = rst_tcp as f64 / total_tcp as f64;
        if rst_ratio > TCP_RST_RATIO_THRESHOLD {
            alerts.push(SecurityAlert {
                rule: "TCP_ANOMALY".into(),
                severity: "MEDIUM".into(),
                title: "Tỷ lệ Gói Ngắt Kết Nối (TCP RST) Cao Bất Thường".into(),
                plain_summary: format!(
                    "{:.1}% gói TCP bị đóng đột ngột (RST) — thường do cổng đóng hoặc Firewall chặn.",
                    rst_ratio * 100.0
                ),
                detail: format!("{rst_tcp}/{total_tcp} gói TCP mang cờ RST."),
                recommendation: "Kiểm tra dịch vụ đích có đang mở cổng không hoặc có Firewall chặn giữa đường.".into(),
                source_ip: String::new(),
                target: "TCP RST".into(),
            });
        }
    }

    let status = if alerts.iter().any(|a| a.severity == "HIGH") {
        "CRITICAL"
    } else if !alerts.is_empty() {
        "WARNING"
    } else {
        "CLEAN"
    }
    .to_string();

    let mut protocol_counts: Vec<ProtocolCount> = proto_counter
        .into_iter()
        .map(|(protocol, count)| ProtocolCount { protocol, count })
        .collect();
    protocol_counts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.protocol.cmp(&b.protocol)));

    let mut top_talkers: Vec<TalkerStat> = talker_packets
        .into_iter()
        .map(|(ip, count)| TalkerStat {
            bytes: talker_bytes.get(&ip).copied().unwrap_or(0),
            ip,
            packets: count,
        })
        .collect();
    top_talkers.sort_by(|a, b| b.packets.cmp(&a.packets).then_with(|| a.ip.cmp(&b.ip)));
    top_talkers.truncate(10);

    let mut top_dns: Vec<DnsStat> = dns_counter
        .into_iter()
        .map(|(domain, count)| DnsStat { domain, count })
        .collect();
    top_dns.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
    top_dns.truncate(10);

    // Ưu tiên chọn tối đa 200 gói tin đại diện (gói đáng ngờ trước)
    let mut selected_indices = HashSet::new();
    let mut sample_packets = Vec::new();
    for pkt in &packets {
        if suspicious_indices.contains(&pkt.index) {
            selected_indices.insert(pkt.index);
            sample_packets.push(to_sample_packet(pkt, true));
            if sample_packets.len() >= 200 {
                break;
            }
        }
    }
    if sample_packets.len() < 200 {
        for pkt in &packets {
            if selected_indices.contains(&pkt.index) {
                continue;
            }
            sample_packets.push(to_sample_packet(pkt, false));
            if sample_packets.len() >= 200 {
                break;
            }
        }
    }
    sample_packets.sort_by_key(|p| p.index);

    Ok(PcapReport {
        file_name: file_name.to_string(),
        format_label,
        status,
        total_packets,
        total_bytes,
        duration_seconds,
        protocol_counts,
        top_talkers,
        top_dns,
        alerts,
        sample_packets,
        warnings,
    })
}

fn to_sample_packet(pkt: &PacketRecord, suspicious: bool) -> SamplePacket {
    let src = match (pkt.src_ip.is_empty(), pkt.src_port) {
        (false, Some(sp)) => format!("{}:{sp}", pkt.src_ip),
        (false, None) => pkt.src_ip.clone(),
        (true, _) => pkt.src_mac.clone(),
    };
    let dst = match (pkt.dst_ip.is_empty(), pkt.dst_port) {
        (false, Some(dp)) => format!("{}:{dp}", pkt.dst_ip),
        (false, None) => pkt.dst_ip.clone(),
        (true, _) => "-".into(),
    };
    SamplePacket {
        index: pkt.index,
        timestamp_utc7: format_epoch_utc7(pkt.ts_sec),
        src,
        dst,
        protocol: pkt.protocol.clone(),
        length: pkt.length,
        info: pkt.info.clone(),
        suspicious,
    }
}
