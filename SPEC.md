# SPEC: NetSec Career Hub — V1

## Mục tiêu
Xây dựng **Trạm Tổng Hợp Năng Lực & Portfolio Tĩnh 0 đồng** trên Cloudflare Pages cho ngành **Mạng máy tính & Truyền thông dữ liệu (SOC Tier 1 / Network & IT Support)**:
1. Gom trực tiếp **3 demo HTML tương tác** của bộ công cụ Python (`PacketGuard`, `LogGuard`, `NetDiag`) tại `/demos/*.html`.
2. Gắn trực tiếp **3 kho học tập tĩnh đã hoàn thiện** (`VLU NetSec Pathfinder`, `NetSec Atlas`, `InfraOps Fieldbook`) tại `/apps/*/` mà không sửa mã nguồn gốc của chúng.
3. Bổ sung **8 Playbook xử lý sự cố 6 tháng đầu đi làm**, **Xưởng CIDR/VLSM + Incident Report Builder**, **Sổ Lệnh 36 tác vụ**, **Kịch bản demo phỏng vấn 5p + 20 Q&A tự kiểm tra 60s**, và **CV Builder song ngữ + GitHub README** tự chèn link sống.

## Nguồn chân lý & Lưu trữ
- Duy nhất `window.localStorage` tại khóa `netsec_career_hub_v1` (có Export/Import JSON sao lưu thủ công).
- Không có đăng nhập, không server trả phí, mọi liên kết demo nội bộ chạy 100% tĩnh trên Cloudflare Pages (`*.pages.dev`).
