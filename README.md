# NetSec Career Hub

Trạm tổng hợp Portfolio, Demo công cụ thực chiến (`PacketGuard`, `LogGuard`, `NetDiag`), Kho học tập (`VLU NetSec Pathfinder`, `NetSec Atlas`, `InfraOps Fieldbook`) và Sổ tay đi làm SOC Tier 1 / Network Support — đóng gói 100% tĩnh trên Cloudflare Pages (`*.pages.dev`).

## Chạy và đóng gói (PowerShell 5.1)

```powershell
cd C:\Users\Phuc\.gemini\antigravity\scratch\netsec-career-hub
npm install
npm run bundle     # Gom 3 demo HTML + build 3 app học tập vào public/
npm run typecheck
npm test
npm run build
npm run preview    # Kiểm tra trước tại http://127.0.0.1:4173
```
