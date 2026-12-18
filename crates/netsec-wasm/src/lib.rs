pub mod log_forensics;
pub mod pcap;

use std::alloc::{alloc, dealloc, Layout};
use std::slice;
use std::sync::Mutex;

static RESULT_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn set_result_bytes(bytes: Vec<u8>) {
    if let Ok(mut guard) = RESULT_BUF.lock() {
        *guard = bytes;
    }
}

fn set_error_json(msg: &str) -> i32 {
    let payload = serde_json::json!({ "error": msg });
    set_result_bytes(payload.to_string().into_bytes());
    -1
}

#[no_mangle]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    let size = len.max(1);
    let Ok(layout) = Layout::from_size_align(size, 1) else {
        return std::ptr::null_mut();
    };
    unsafe { alloc(layout) }
}

/// # Safety
/// `ptr` phải được cấp phát bởi `wasm_alloc` với cùng `len`.
#[no_mangle]
pub unsafe extern "C" fn wasm_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    let size = len.max(1);
    if let Ok(layout) = Layout::from_size_align(size, 1) {
        dealloc(ptr, layout);
    }
}

#[no_mangle]
pub extern "C" fn wasm_result_ptr() -> *const u8 {
    if let Ok(guard) = RESULT_BUF.lock() {
        guard.as_ptr()
    } else {
        std::ptr::null()
    }
}

#[no_mangle]
pub extern "C" fn wasm_result_len() -> usize {
    if let Ok(guard) = RESULT_BUF.lock() {
        guard.len()
    } else {
        0
    }
}

/// # Safety
/// `ptr` và `name_ptr` phải trỏ tới vùng nhớ hợp lệ do caller cấp phát.
#[no_mangle]
pub unsafe extern "C" fn analyze_pcap_bytes(
    ptr: *const u8,
    len: usize,
    name_ptr: *const u8,
    name_len: usize,
) -> i32 {
    if ptr.is_null() && len > 0 {
        return set_error_json("Con trỏ dữ liệu PCAP không hợp lệ.");
    }
    let data = if len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr, len)
    };
    let file_name = if name_ptr.is_null() || name_len == 0 {
        "capture.pcap".to_string()
    } else {
        let name_bytes = slice::from_raw_parts(name_ptr, name_len);
        String::from_utf8_lossy(name_bytes).into_owned()
    };

    match pcap::analyze_pcap(data, &file_name) {
        Ok(report) => match serde_json::to_vec(&report) {
            Ok(json) => {
                set_result_bytes(json);
                0
            }
            Err(e) => set_error_json(&format!("Lỗi đóng gói JSON: {e}")),
        },
        Err(e) => set_error_json(&e),
    }
}

/// # Safety
/// `ptr` và `name_ptr` phải trỏ tới vùng nhớ hợp lệ do caller cấp phát.
#[no_mangle]
pub unsafe extern "C" fn analyze_log_bytes(
    ptr: *const u8,
    len: usize,
    year: i32,
    name_ptr: *const u8,
    name_len: usize,
) -> i32 {
    if ptr.is_null() && len > 0 {
        return set_error_json("Con trỏ dữ liệu Log không hợp lệ.");
    }
    let data = if len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr, len)
    };
    let file_name = if name_ptr.is_null() || name_len == 0 {
        "server.log".to_string()
    } else {
        let name_bytes = slice::from_raw_parts(name_ptr, name_len);
        String::from_utf8_lossy(name_bytes).into_owned()
    };

    match log_forensics::analyze_log(data, year, &file_name) {
        Ok(report) => match serde_json::to_vec(&report) {
            Ok(json) => {
                set_result_bytes(json);
                0
            }
            Err(e) => set_error_json(&format!("Lỗi đóng gói JSON: {e}")),
        },
        Err(e) => set_error_json(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_real_pcap_samples_match_packet_guard() {
        let normal = include_bytes!("../../../../packet-guard/samples/01_normal_web_dns.pcap");
        let rep1 = pcap::analyze_pcap(normal, "01_normal_web_dns.pcap").expect("normal pcap");
        assert_eq!(rep1.status, "CLEAN");
        assert!(rep1.alerts.is_empty());

        let attack = include_bytes!("../../../../packet-guard/samples/02_attack_portscan_arpspoof.pcap");
        let rep2 = pcap::analyze_pcap(attack, "02_attack_portscan_arpspoof.pcap").expect("attack pcap");
        assert_eq!(rep2.status, "CRITICAL");
        let rules2: Vec<&str> = rep2.alerts.iter().map(|a| a.rule.as_str()).collect();
        assert!(rules2.contains(&"PORT_SCAN"), "missing PORT_SCAN: {rules2:?}");
        assert!(rules2.contains(&"ARP_SPOOF"), "missing ARP_SPOOF: {rules2:?}");

        let clear = include_bytes!("../../../../packet-guard/samples/03_cleartext_login_and_retransmit.pcap");
        let rep3 = pcap::analyze_pcap(clear, "03_cleartext_login_and_retransmit.pcap").expect("cleartext pcap");
        let rules3: Vec<&str> = rep3.alerts.iter().map(|a| a.rule.as_str()).collect();
        assert!(rules3.contains(&"HTTP_CLEARTEXT"), "missing HTTP_CLEARTEXT: {rules3:?}");
        assert!(rules3.contains(&"TCP_ANOMALY"), "missing TCP_ANOMALY: {rules3:?}");
    }

    #[test]
    fn test_real_log_samples_match_log_guard() {
        let normal = include_bytes!("../../../../log-guard/samples/01_normal_web_traffic.log");
        let rep1 = log_forensics::analyze_log(normal, 2026, "01_normal_web_traffic.log").expect("normal log");
        assert_eq!(rep1.status, "CLEAN");
        assert!(rep1.alerts.is_empty());

        let web_atk = include_bytes!("../../../../log-guard/samples/02_web_attack_sqli_xss_dirscan.log");
        let rep2 = log_forensics::analyze_log(web_atk, 2026, "02_web_attack_sqli_xss_dirscan.log").expect("web log");
        let rules2: Vec<&str> = rep2.alerts.iter().map(|a| a.rule.as_str()).collect();
        assert!(rules2.contains(&"WEB_ATTACK_SIGNATURE"), "missing WEB_ATTACK_SIGNATURE: {rules2:?}");
        assert!(rules2.contains(&"DIR_SCAN_404"), "missing DIR_SCAN_404: {rules2:?}");
        assert!(rules2.contains(&"WEB_LOGIN_BRUTE_FORCE"), "missing WEB_LOGIN_BRUTE_FORCE: {rules2:?}");

        let ssh_atk = include_bytes!("../../../../log-guard/samples/03_ssh_bruteforce_and_offhours.log");
        let rep3 = log_forensics::analyze_log(ssh_atk, 2026, "03_ssh_bruteforce_and_offhours.log").expect("ssh log");
        let rules3: Vec<&str> = rep3.alerts.iter().map(|a| a.rule.as_str()).collect();
        assert!(rules3.contains(&"SSH_BRUTE_FORCE"), "missing SSH_BRUTE_FORCE: {rules3:?}");
        assert!(rules3.contains(&"SSH_COMPROMISE"), "missing SSH_COMPROMISE: {rules3:?}");
        assert!(rules3.contains(&"OFF_HOURS_LOGIN"), "missing OFF_HOURS_LOGIN: {rules3:?}");
    }

    #[test]
    fn test_invalid_inputs_rejected() {
        assert!(pcap::analyze_pcap(&[], "empty.pcap").is_err());
        assert!(pcap::analyze_pcap(b"hello", "bad.pcap").is_err());
        assert!(log_forensics::analyze_log(b"\xd4\xc3\xb2\xa1\x02\x00", 2026, "bin.log").is_err());
    }
}
