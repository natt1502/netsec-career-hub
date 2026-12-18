use crate::pcap::{civil_from_days, format_epoch_utc7, SecurityAlert};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

const WINDOW_SECONDS: i64 = 300;
const SSH_BRUTE_FORCE_THRESHOLD: usize = 10;
const SSH_COMPROMISE_MIN_FAILS: usize = 5;
const COMPROMISE_LOOKBACK_SECONDS: i64 = 3600;
const WEB_LOGIN_BRUTE_FORCE_THRESHOLD: usize = 10;
const DIR_SCAN_404_THRESHOLD: usize = 15;
const OFF_HOURS_START: u32 = 22;
const OFF_HOURS_END: u32 = 6;
const MAX_LINE_LEN: usize = 16_384;

const SCANNER_USER_AGENTS: [&str; 10] = [
    "gobuster",
    "dirbuster",
    "ffuf",
    "nikto",
    "sqlmap",
    "wpscan",
    "nuclei",
    "hydra",
    "masscan",
    "nmap",
];

#[derive(Debug, Clone, Serialize)]
pub struct LogIpStat {
    pub ip: String,
    pub events: usize,
    pub suspicious: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SampleLogEvent {
    pub line_no: usize,
    pub timestamp_utc7: String,
    pub source_ip: String,
    pub kind: String,
    pub summary: String,
    pub suspicious: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogReport {
    pub file_name: String,
    pub detected_format: String,
    pub status: String,
    pub total_lines: usize,
    pub parsed_events: usize,
    pub skipped_lines: usize,
    pub suspicious_count: usize,
    pub top_ips: Vec<LogIpStat>,
    pub alerts: Vec<SecurityAlert>,
    pub sample_events: Vec<SampleLogEvent>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventKind {
    WebRequest,
    SshFailed,
    SshInvalidUser,
    SshAccepted,
    SshOther,
}

impl EventKind {
    fn as_label(self) -> &'static str {
        match self {
            EventKind::WebRequest => "WEB",
            EventKind::SshFailed => "SSH_FAIL",
            EventKind::SshInvalidUser => "SSH_INVALID",
            EventKind::SshAccepted => "SSH_OK",
            EventKind::SshOther => "SSH_INFO",
        }
    }
}

#[derive(Debug, Clone)]
struct LogEvent {
    line_no: usize,
    epoch: i64,
    source_ip: String,
    kind: EventKind,
    method: String,
    path: String,
    status: u16,
    user_agent: String,
    user: String,
    summary: String,
    suspicious: bool,
}

/// Chuyển ngày/giờ UTC thành epoch seconds (thuật toán Howard Hinnant).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn month_num(s: &str) -> Option<u32> {
    match s.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn to_epoch(year: i64, month: u32, day: u32, h: i64, m: i64, s: i64, tz_offset_sec: i64) -> i64 {
    let days = days_from_civil(year, month, day);
    days * 86_400 + h * 3600 + m * 60 + s - tz_offset_sec
}

fn parse_tz_offset(raw: &str) -> Option<i64> {
    if raw == "Z" || raw == "z" {
        return Some(0);
    }
    let clean: String = raw.chars().filter(|c| *c != ':').collect();
    if clean.len() != 5 {
        return None;
    }
    let sign = match clean.as_bytes()[0] {
        b'+' => 1i64,
        b'-' => -1i64,
        _ => return None,
    };
    let hh: i64 = clean[1..3].parse().ok()?;
    let mm: i64 = clean[3..5].parse().ok()?;
    Some(sign * (hh * 3600 + mm * 60))
}

/// Giải mã URL 2 vòng (chống double URL-encoding) theo tuyến tính O(N).
fn url_decode_twice(raw: &str) -> String {
    let capped = if raw.len() > 4096 { &raw[..4096] } else { raw };
    let once = url_decode_once(capped);
    url_decode_once(&once)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn url_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_login_path(path: &str) -> bool {
    let clean = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    let trimmed = clean.trim_end_matches('/');
    let last = trimmed.rsplit('/').next().unwrap_or("");
    let stem = last
        .strip_suffix(".php")
        .or_else(|| last.strip_suffix(".aspx"))
        .or_else(|| last.strip_suffix(".jsp"))
        .or_else(|| last.strip_suffix(".html"))
        .unwrap_or(last);

    matches!(stem, "login" | "signin" | "wp-login" | "xmlrpc")
        || trimmed.ends_with("/oauth/token")
        || trimmed.ends_with("/auth/token")
}

fn classify_web_attacks(raw_url: &str) -> Vec<&'static str> {
    if raw_url.is_empty() || raw_url == "-" {
        return Vec::new();
    }
    let capped = if raw_url.len() > 4096 {
        &raw_url[..4096]
    } else {
        raw_url
    };
    let decoded = url_decode_twice(capped);
    let mut hits = Vec::new();

    for candidate in [decoded.as_str(), capped] {
        let lower = candidate.to_ascii_lowercase();
        let has_sqli = lower.contains("union select")
            || lower.contains("union all select")
            || lower.contains("information_schema")
            || lower.contains("' or 1=1")
            || lower.contains("' or '1'='1")
            || lower.contains("\" or 1=1")
            || lower.contains(" or 1=1")
            || lower.contains("sleep(")
            || lower.contains("benchmark(")
            || lower.contains("waitfor delay")
            || lower.contains("; drop table")
            || lower.contains("'; drop")
            || lower.contains("'--")
            || lower.contains("'#");
        if has_sqli && !hits.contains(&"SQL Injection (SQLi)") {
            hits.push("SQL Injection (SQLi)");
        }

        let has_xss = lower.contains("<script")
            || lower.contains("</script")
            || lower.contains("onerror=")
            || lower.contains("onload=")
            || lower.contains("javascript:")
            || lower.contains("<img")
            || lower.contains("<svg")
            || lower.contains("alert(")
            || lower.contains("document.cookie");
        if has_xss && !hits.contains(&"Cross-Site Scripting (XSS)") {
            hits.push("Cross-Site Scripting (XSS)");
        }

        let has_lfi = lower.contains("../")
            || lower.contains("..\\")
            || lower.contains("..;/")
            || lower.contains("/etc/passwd")
            || lower.contains("/etc/shadow")
            || lower.contains("win.ini")
            || lower.contains("boot.ini")
            || lower.contains("php://filter")
            || lower.contains("php://input");
        if has_lfi && !hits.contains(&"Path Traversal / LFI") {
            hits.push("Path Traversal / LFI");
        }
    }

    hits
}

fn parse_access_time(raw: &str) -> Option<i64> {
    // Format: 06/Dec/2026:10:15:00 +0700
    let mut parts = raw.split_whitespace();
    let dt_part = parts.next()?;
    let tz_part = parts.next()?;
    let tz_sec = parse_tz_offset(tz_part)?;
    let (date_str, hms_str) = dt_part.split_once(':')?;
    let date_segs: Vec<&str> = date_str.split('/').collect();
    if date_segs.len() != 3 {
        return None;
    }
    let day: u32 = date_segs[0].parse().ok()?;
    let mon = month_num(date_segs[1])?;
    let year: i64 = date_segs[2].parse().ok()?;
    let hms_segs: Vec<&str> = hms_str.split(':').collect();
    if hms_segs.len() != 3 {
        return None;
    }
    let hh: i64 = hms_segs[0].parse().ok()?;
    let mm: i64 = hms_segs[1].parse().ok()?;
    let ss: i64 = hms_segs[2].parse().ok()?;
    Some(to_epoch(year, mon, day, hh, mm, ss, tz_sec))
}

fn parse_access_line(line: &str, line_no: usize) -> Option<LogEvent> {
    let lb = line.find('[')?;
    let rb = line[lb..].find(']')? + lb;
    let prefix = line[..lb].trim();
    let ip = prefix.split_whitespace().next()?.to_string();
    if !looks_like_ip(&ip) {
        return None;
    }
    let time_str = &line[lb + 1..rb];
    let epoch = parse_access_time(time_str)?;

    let rest = line[rb + 1..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    let req_end = rest[1..].find('"')? + 1;
    let req = &rest[1..req_end];
    let after_req = rest[req_end + 1..].trim_start();
    let mut after_parts = after_req.split_whitespace();
    let status: u16 = after_parts.next()?.parse().ok()?;
    let _bytes = after_parts.next()?;

    let mut req_parts = req.split_whitespace();
    let method = req_parts.next().unwrap_or("-").to_string();
    let raw_url = req_parts.next().unwrap_or("/").to_string();
    let path = raw_url.split('?').next().unwrap_or(&raw_url).to_string();

    // Tách User-Agent ở cuối nếu là Combined Log
    let mut ua = String::new();
    if let Some(last_q) = after_req.rfind('"') {
        if let Some(prev_q) = after_req[..last_q].rfind('"') {
            ua = after_req[prev_q + 1..last_q].to_string();
        }
    }

    let attacks = classify_web_attacks(&raw_url);
    let suspicious = !attacks.is_empty()
        || (method.eq_ignore_ascii_case("POST")
            && is_login_path(&path)
            && matches!(status, 401 | 403));

    Some(LogEvent {
        line_no,
        epoch,
        source_ip: ip,
        kind: EventKind::WebRequest,
        method: method.clone(),
        path,
        status,
        user_agent: ua,
        user: String::new(),
        summary: format!("{method} {raw_url} -> {status}"),
        suspicious,
    })
}

fn parse_syslog_line(line: &str, line_no: usize, default_year: i64) -> Option<LogEvent> {
    // Thử ISO-8601 trước: 2026-12-06T02:14:09+07:00 host proc[pid]: msg
    let (epoch, proc_name, msg) = if line.len() > 20 && line.as_bytes().get(4) == Some(&b'-') {
        let mut parts = line.splitn(4, char::is_whitespace);
        let iso = parts.next()?;
        let _host = parts.next()?;
        let proc_raw = parts.next()?;
        let msg = parts.next()?.trim_start();
        let epoch = parse_iso8601(iso)?;
        let proc_name = proc_raw.split(['[', ':']).next().unwrap_or("");
        (epoch, proc_name, msg)
    } else {
        // Syslog RFC 3164: Dec  6 02:10:00 host sshd[2400]: msg
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 6 {
            return None;
        }
        let mon = month_num(tokens[0])?;
        let day: u32 = tokens[1].parse().ok()?;
        let hms: Vec<&str> = tokens[2].split(':').collect();
        if hms.len() != 3 {
            return None;
        }
        let hh: i64 = hms[0].parse().ok()?;
        let mm: i64 = hms[1].parse().ok()?;
        let ss: i64 = hms[2].parse().ok()?;
        // Quy ước log Linux cục bộ theo UTC+7 giống log-guard
        let epoch = to_epoch(default_year, mon, day, hh, mm, ss, 7 * 3600);
        let colon_pos = line.find(": ")?;
        let header = &line[..colon_pos];
        let proc_raw = header.split_whitespace().last().unwrap_or("");
        let proc_name = proc_raw.split('[').next().unwrap_or("");
        let msg = &line[colon_pos + 2..];
        (epoch, proc_name, msg)
    };

    if !proc_name.starts_with("sshd") && proc_name != "sudo" {
        return None;
    }

    if let Some((user, ip)) = parse_ssh_failed(msg) {
        return Some(LogEvent {
            line_no,
            epoch,
            source_ip: ip,
            kind: EventKind::SshFailed,
            method: String::new(),
            path: String::new(),
            status: 0,
            user_agent: String::new(),
            user: user.clone(),
            summary: format!("SSH thất bại cho user '{user}'"),
            suspicious: true,
        });
    }

    if let Some((user, ip)) = parse_ssh_invalid_user(msg) {
        return Some(LogEvent {
            line_no,
            epoch,
            source_ip: ip,
            kind: EventKind::SshInvalidUser,
            method: String::new(),
            path: String::new(),
            status: 0,
            user_agent: String::new(),
            user: user.clone(),
            summary: format!("SSH tài khoản không tồn tại '{user}'"),
            suspicious: true,
        });
    }

    if let Some((method, user, ip)) = parse_ssh_accepted(msg) {
        let local_hour = ((epoch + 7 * 3600).rem_euclid(86_400) / 3600) as u32;
        let off_hours = !(OFF_HOURS_END..OFF_HOURS_START).contains(&local_hour);
        return Some(LogEvent {
            line_no,
            epoch,
            source_ip: ip,
            kind: EventKind::SshAccepted,
            method: method.clone(),
            path: String::new(),
            status: 0,
            user_agent: String::new(),
            user: user.clone(),
            summary: format!("SSH đăng nhập thành công ({method}) cho '{user}'"),
            suspicious: off_hours,
        });
    }

    Some(LogEvent {
        line_no,
        epoch,
        source_ip: String::new(),
        kind: EventKind::SshOther,
        method: String::new(),
        path: String::new(),
        status: 0,
        user_agent: String::new(),
        user: String::new(),
        summary: msg.chars().take(100).collect(),
        suspicious: false,
    })
}

fn parse_iso8601(raw: &str) -> Option<i64> {
    if raw.len() < 19 {
        return None;
    }
    let year: i64 = raw[0..4].parse().ok()?;
    let mon: u32 = raw[5..7].parse().ok()?;
    let day: u32 = raw[8..10].parse().ok()?;
    let hh: i64 = raw[11..13].parse().ok()?;
    let mm: i64 = raw[14..16].parse().ok()?;
    let ss: i64 = raw[17..19].parse().ok()?;
    let tail = &raw[19..];
    let tz_sec = if let Some(pos) = tail.find(['+', '-', 'Z', 'z']) {
        parse_tz_offset(&tail[pos..]).unwrap_or(7 * 3600)
    } else {
        7 * 3600
    };
    Some(to_epoch(year, mon, day, hh, mm, ss, tz_sec))
}

fn parse_ssh_failed(msg: &str) -> Option<(String, String)> {
    if !msg.starts_with("Failed ") {
        return None;
    }
    let for_pos = msg.find(" for ")?;
    let after_for = &msg[for_pos + 5..];
    let after_inv = after_for.strip_prefix("invalid user ").unwrap_or(after_for);
    let from_pos = after_inv.find(" from ")?;
    let user = after_inv[..from_pos].trim().to_string();
    let ip = after_inv[from_pos + 6..].split_whitespace().next()?.to_string();
    Some((user, ip))
}

fn parse_ssh_invalid_user(msg: &str) -> Option<(String, String)> {
    let rest = msg.strip_prefix("Invalid user ")?;
    let from_pos = rest.find(" from ")?;
    let user = rest[..from_pos].trim().to_string();
    let ip = rest[from_pos + 6..].split_whitespace().next()?.to_string();
    Some((user, ip))
}

fn parse_ssh_accepted(msg: &str) -> Option<(String, String, String)> {
    let rest = msg.strip_prefix("Accepted ")?;
    let mut parts = rest.split_whitespace();
    let method = parts.next()?.to_string();
    if parts.next()? != "for" {
        return None;
    }
    let user = parts.next()?.to_string();
    if parts.next()? != "from" {
        return None;
    }
    let ip = parts.next()?.to_string();
    Some((method, user, ip))
}

fn looks_like_ip(s: &str) -> bool {
    s.contains('.') || s.contains(':')
}

fn max_in_sliding_window(epochs: &[i64], window_sec: i64) -> (usize, i64, i64) {
    if epochs.is_empty() {
        return (0, 0, 0);
    }
    let mut ordered = epochs.to_vec();
    ordered.sort_unstable();
    let mut dq = VecDeque::new();
    let mut best = 0usize;
    let mut best_start = 0i64;
    let mut best_end = 0i64;
    for ts in ordered {
        dq.push_back(ts);
        while let Some(&front) = dq.front() {
            if ts - front > window_sec {
                dq.pop_front();
            } else {
                break;
            }
        }
        if dq.len() > best {
            best = dq.len();
            best_start = *dq.front().unwrap_or(&ts);
            best_end = ts;
        }
    }
    (best, best_start, best_end)
}

fn max_distinct_paths_in_window(items: &[(i64, String)], window_sec: i64) -> (usize, Vec<String>) {
    if items.is_empty() {
        return (0, Vec::new());
    }
    let mut ordered = items.to_vec();
    ordered.sort_by_key(|x| x.0);
    let mut dq: VecDeque<(i64, String)> = VecDeque::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut best_distinct = 0usize;
    let mut best_paths = Vec::new();

    for (ts, path) in ordered {
        *counts.entry(path.clone()).or_insert(0) += 1;
        dq.push_back((ts, path));
        while let Some((front_ts, _)) = dq.front() {
            if ts - *front_ts > window_sec {
                if let Some((_, old_path)) = dq.pop_front() {
                    if let Some(c) = counts.get_mut(&old_path) {
                        *c -= 1;
                        if *c == 0 {
                            counts.remove(&old_path);
                        }
                    }
                }
            } else {
                break;
            }
        }
        if counts.len() > best_distinct {
            best_distinct = counts.len();
            let mut keys: Vec<String> = counts.keys().cloned().collect();
            keys.sort();
            keys.truncate(8);
            best_paths = keys;
        }
    }
    (best_distinct, best_paths)
}

pub fn analyze_log(data: &[u8], year: i32, file_name: &str) -> Result<LogReport, String> {
    if data.is_empty() {
        return Err("File log rỗng (0 byte), không có dữ liệu để phân tích.".into());
    }
    let binary_sigs: [&[u8]; 6] = [
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x0a\x0d\x0d\x0a",
        b"\x89PNG",
        b"%PDF",
        b"PK\x03\x04",
    ];
    if binary_sigs.iter().any(|sig| data.starts_with(sig)) {
        return Err("Đây là file nhị phân (PCAP/ảnh/PDF/ZIP), không phải file nhật ký văn bản.".into());
    }

    let text = String::from_utf8_lossy(data);
    let default_year = if year > 1970 { year as i64 } else { 2026 };

    let mut events = Vec::new();
    let mut total_lines = 0usize;
    let mut skipped_lines = 0usize;
    let mut has_web = false;
    let mut has_ssh = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        total_lines += 1;
        let line = if line.len() > MAX_LINE_LEN {
            &line[..MAX_LINE_LEN]
        } else {
            line
        };

        if let Some(ev) = parse_access_line(line, line_no) {
            has_web = true;
            events.push(ev);
        } else if let Some(ev) = parse_syslog_line(line, line_no, default_year) {
            has_ssh = true;
            events.push(ev);
        } else {
            skipped_lines += 1;
        }
    }

    let detected_format = match (has_web, has_ssh) {
        (true, true) => "Web Access + Linux SSH Log",
        (true, false) => "Nginx/Apache Access Log",
        (false, true) => "Linux SSH Auth Log",
        (false, false) => "Không nhận diện được định dạng log",
    }
    .to_string();

    // Chống đếm trùng cặp Invalid user + Failed password trong cùng 2 giây
    let mut ssh_failed_epochs: HashMap<String, Vec<i64>> = HashMap::new();
    let mut ssh_accepted_events: HashMap<String, Vec<(i64, String)>> = HashMap::new();
    let mut recent_invalid: HashMap<(String, String), Vec<i64>> = HashMap::new();

    for ev in &events {
        if ev.kind == EventKind::SshInvalidUser && !ev.source_ip.is_empty() {
            recent_invalid
                .entry((ev.source_ip.clone(), ev.user.clone()))
                .or_default()
                .push(ev.epoch);
            ssh_failed_epochs
                .entry(ev.source_ip.clone())
                .or_default()
                .push(ev.epoch);
        }
    }

    for ev in &events {
        match ev.kind {
            EventKind::SshFailed if !ev.source_ip.is_empty() => {
                let is_dup = recent_invalid
                    .get(&(ev.source_ip.clone(), ev.user.clone()))
                    .map(|list| list.iter().any(|&t| (ev.epoch - t).abs() <= 2))
                    .unwrap_or(false);
                if !is_dup {
                    ssh_failed_epochs
                        .entry(ev.source_ip.clone())
                        .or_default()
                        .push(ev.epoch);
                }
            }
            EventKind::SshAccepted if !ev.source_ip.is_empty() => {
                ssh_accepted_events
                    .entry(ev.source_ip.clone())
                    .or_default()
                    .push((ev.epoch, ev.user.clone()));
            }
            _ => {}
        }
    }

    let mut alerts = Vec::new();

    // Luật 1: SSH_BRUTE_FORCE
    for (ip, epochs) in &ssh_failed_epochs {
        let (best, start, end) = max_in_sliding_window(epochs, WINDOW_SECONDS);
        if best >= SSH_BRUTE_FORCE_THRESHOLD {
            alerts.push(SecurityAlert {
                rule: "SSH_BRUTE_FORCE".into(),
                severity: "HIGH".into(),
                title: format!("Dò Mật Khẩu SSH Hàng Loạt từ {ip}"),
                plain_summary: format!(
                    "IP {ip} thử sai đăng nhập SSH {best} lần chỉ trong vòng 5 phút."
                ),
                detail: format!(
                    "Cửa sổ {} -> {}: {best} lần thất bại.",
                    format_epoch_utc7(start as f64),
                    format_epoch_utc7(end as f64)
                ),
                recommendation: "Chặn IP nguồn trên UFW/Firewall và tắt đăng nhập SSH bằng mật khẩu.".into(),
                source_ip: ip.clone(),
                target: "SSH :22".into(),
            });
        }
    }

    // Luật 2: SSH_COMPROMISE
    for (ip, accepted_list) in &ssh_accepted_events {
        if let Some(fail_epochs) = ssh_failed_epochs.get(ip) {
            for (ok_ts, user) in accepted_list {
                let prior_fails = fail_epochs
                    .iter()
                    .filter(|&&f| f <= *ok_ts && (*ok_ts - f) <= COMPROMISE_LOOKBACK_SECONDS)
                    .count();
                if prior_fails >= SSH_COMPROMISE_MIN_FAILS {
                    alerts.push(SecurityAlert {
                        rule: "SSH_COMPROMISE".into(),
                        severity: "HIGH".into(),
                        title: format!("NGUY HIỂM: Chiếm Quyền SSH Thành Công ({ip} -> user '{user}')"),
                        plain_summary: format!(
                            "IP {ip} đã dò sai {prior_fails} lần rồi đăng nhập thành công vào tài khoản '{user}'."
                        ),
                        detail: format!(
                            "Accepted lúc {} UTC+7 sau {prior_fails} lần thất bại trước đó.",
                            format_epoch_utc7(*ok_ts as f64)
                        ),
                        recommendation: "Khóa ngay tài khoản bị lộ (`usermod -L`), chặn IP nguồn và kiểm tra crontab/authorized_keys.".into(),
                        source_ip: ip.clone(),
                        target: format!("user:{user}"),
                    });
                }
            }
        }
    }

    // Luật 3, 4, 5 trên Web Access Log
    let mut login_fails_by_ip: HashMap<String, Vec<i64>> = HashMap::new();
    let mut dir404_by_ip: HashMap<String, Vec<(i64, String)>> = HashMap::new();
    let mut scanner_ua_by_ip: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut attack_hits_by_ip: HashMap<String, BTreeSet<&'static str>> = HashMap::new();
    let mut attack_samples_by_ip: HashMap<String, Vec<String>> = HashMap::new();

    for ev in &events {
        if ev.kind != EventKind::WebRequest {
            continue;
        }
        let ua_lower = ev.user_agent.to_ascii_lowercase();
        for tool in SCANNER_USER_AGENTS {
            if ua_lower.contains(tool) {
                scanner_ua_by_ip
                    .entry(ev.source_ip.clone())
                    .or_default()
                    .insert(tool.to_string());
            }
        }

        if ev.method.eq_ignore_ascii_case("POST")
            && is_login_path(&ev.path)
            && matches!(ev.status, 401 | 403)
        {
            login_fails_by_ip
                .entry(ev.source_ip.clone())
                .or_default()
                .push(ev.epoch);
        }

        if ev.status == 404 {
            dir404_by_ip
                .entry(ev.source_ip.clone())
                .or_default()
                .push((ev.epoch, ev.path.clone()));
        }

        let attacks = classify_web_attacks(&ev.summary);
        if !attacks.is_empty() {
            let entry = attack_hits_by_ip.entry(ev.source_ip.clone()).or_default();
            for a in attacks {
                entry.insert(a);
            }
            let samples = attack_samples_by_ip.entry(ev.source_ip.clone()).or_default();
            if samples.len() < 3 {
                samples.push(ev.summary.chars().take(90).collect());
            }
        }
    }

    for (ip, epochs) in &login_fails_by_ip {
        let (best, _, _) = max_in_sliding_window(epochs, WINDOW_SECONDS);
        if best >= WEB_LOGIN_BRUTE_FORCE_THRESHOLD {
            alerts.push(SecurityAlert {
                rule: "WEB_LOGIN_BRUTE_FORCE".into(),
                severity: "HIGH".into(),
                title: format!("Dò Mật Khẩu Trang Đăng Nhập Web từ {ip}"),
                plain_summary: format!(
                    "IP {ip} gửi {best} yêu cầu POST đăng nhập sai (401/403) trong 5 phút."
                ),
                detail: format!("{best} lần POST thất bại vào cổng login trong cửa sổ 300s."),
                recommendation: "Bật Rate Limiting / Captcha tại `/login` và `/admin/login` trên Cloudflare WAF.".into(),
                source_ip: ip.clone(),
                target: "Web Login".into(),
            });
        }
    }

    for (ip, types) in &attack_hits_by_ip {
        let list: Vec<&str> = types.iter().copied().collect();
        let samples = attack_samples_by_ip
            .get(ip)
            .map(|s| s.join(" | "))
            .unwrap_or_default();
        alerts.push(SecurityAlert {
            rule: "WEB_ATTACK_SIGNATURE".into(),
            severity: "HIGH".into(),
            title: format!("Phát hiện Tấn Công Web ({}) từ {ip}", list.join(", ")),
            plain_summary: format!(
                "IP {ip} gửi mã khai thác {} (đã phát hiện cả dạng mã hóa URL 2 vòng).",
                list.join(", ")
            ),
            detail: format!("Mẫu request: {samples}"),
            recommendation: "Kiểm tra xem request đó có trả mã HTTP 200 hoặc 500 không và chặn IP trên WAF.".into(),
            source_ip: ip.clone(),
            target: "Web App".into(),
        });
    }

    for (ip, items) in &dir404_by_ip {
        let (distinct, paths) = max_distinct_paths_in_window(items, WINDOW_SECONDS);
        if distinct >= DIR_SCAN_404_THRESHOLD {
            let tools = scanner_ua_by_ip
                .get(ip)
                .map(|s| s.iter().cloned().collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            let tool_note = if tools.is_empty() {
                String::new()
            } else {
                format!(" Công cụ phát hiện qua User-Agent: {tools}.")
            };
            alerts.push(SecurityAlert {
                rule: "DIR_SCAN_404".into(),
                severity: "MEDIUM".into(),
                title: format!("Quét Thư Mục / File Ẩn (404 Scan) từ {ip}"),
                plain_summary: format!(
                    "IP {ip} dò {distinct} đường dẫn khác nhau trong 5 phút để tìm file nhạy cảm.{tool_note}"
                ),
                detail: format!("Một số đường dẫn bị dò: {}.", paths.join(", ")),
                recommendation: "Đảm bảo không lộ `.env`, `.git`, file backup trong web root.".into(),
                source_ip: ip.clone(),
                target: "Web Paths".into(),
            });
        }
    }

    // Luật 6: OFF_HOURS_LOGIN
    for (ip, accepted_list) in &ssh_accepted_events {
        for (ts, user) in accepted_list {
            let local_hour = ((*ts + 7 * 3600).rem_euclid(86_400) / 3600) as u32;
            if !(OFF_HOURS_END..OFF_HOURS_START).contains(&local_hour) {
                alerts.push(SecurityAlert {
                    rule: "OFF_HOURS_LOGIN".into(),
                    severity: "MEDIUM".into(),
                    title: format!("Đăng nhập SSH Ngoài Giờ Hành Chính ({ip} -> '{user}')"),
                    plain_summary: format!(
                        "Tài khoản '{user}' đăng nhập SSH thành công lúc {} UTC+7 (khung 22:00–05:59).",
                        format_epoch_utc7(*ts as f64)
                    ),
                    detail: format!("IP nguồn {ip}, user '{user}'."),
                    recommendation: "Đối chiếu với lịch trực bảo trì; nếu không có lịch, kiểm tra ngay dấu vết xâm nhập.".into(),
                    source_ip: ip.clone(),
                    target: format!("user:{user}"),
                });
            }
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

    let mut ip_total: HashMap<String, usize> = HashMap::new();
    let mut ip_susp: HashMap<String, usize> = HashMap::new();
    let mut suspicious_count = 0usize;

    for ev in &events {
        if ev.suspicious {
            suspicious_count += 1;
        }
        if !ev.source_ip.is_empty() {
            *ip_total.entry(ev.source_ip.clone()).or_insert(0) += 1;
            if ev.suspicious {
                *ip_susp.entry(ev.source_ip.clone()).or_insert(0) += 1;
            }
        }
    }

    let mut top_ips: Vec<LogIpStat> = ip_total
        .into_iter()
        .map(|(ip, count)| LogIpStat {
            suspicious: ip_susp.get(&ip).copied().unwrap_or(0),
            ip,
            events: count,
        })
        .collect();
    top_ips.sort_by(|a, b| b.suspicious.cmp(&a.suspicious).then_with(|| b.events.cmp(&a.events)));
    top_ips.truncate(10);

    // Chọn tối đa 200 dòng (ưu tiên dòng đáng ngờ trước)
    let mut chosen = HashSet::new();
    let mut sample_events = Vec::new();
    for ev in &events {
        if ev.suspicious {
            chosen.insert(ev.line_no);
            sample_events.push(to_sample_event(ev));
            if sample_events.len() >= 200 {
                break;
            }
        }
    }
    if sample_events.len() < 200 {
        for ev in &events {
            if chosen.contains(&ev.line_no) {
                continue;
            }
            sample_events.push(to_sample_event(ev));
            if sample_events.len() >= 200 {
                break;
            }
        }
    }
    sample_events.sort_by_key(|e| e.line_no);

    let mut warnings = Vec::new();
    if events.is_empty() {
        warnings.push("Không đọc được dòng log chuẩn Nginx/Apache hoặc Linux SSH nào.".into());
    }
    let _ = civil_from_days(0); // giữ liên kết sạch module lịch

    Ok(LogReport {
        file_name: file_name.to_string(),
        detected_format,
        status,
        total_lines,
        parsed_events: events.len(),
        skipped_lines,
        suspicious_count,
        top_ips,
        alerts,
        sample_events,
        warnings,
    })
}

fn to_sample_event(ev: &LogEvent) -> SampleLogEvent {
    SampleLogEvent {
        line_no: ev.line_no,
        timestamp_utc7: format_epoch_utc7(ev.epoch as f64),
        source_ip: if ev.source_ip.is_empty() {
            "-".into()
        } else {
            ev.source_ip.clone()
        },
        kind: ev.kind.as_label().to_string(),
        summary: ev.summary.clone(),
        suspicious: ev.suspicious,
    }
}
