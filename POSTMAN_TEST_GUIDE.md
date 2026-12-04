# Hướng dẫn Test Smart Card Simulator bằng Postman

Tài liệu này đi kèm với file [postman_collection.json](file:///c:/Users/ADMIN/Documents/School/SmartCard_Projects/smart-card-simulator/postman_collection.json) để bạn import và chạy test toàn bộ luồng từ đầu đến cuối trên Postman (cả **Local** lẫn **Ngrok**).

---

## 1. Chuẩn bị & Import vào Postman

1. Khởi động Simulator (và Ngrok nếu cần):
   ```powershell
   .\start-simulator-public.ps1
   ```
2. Mở **Postman** → bấm **Import** → kéo thả file `postman_collection.json` vào.
3. Chọn vào Collection **Smart Card Simulator — Full Test Suite** → tab **Variables**, kiểm tra 4 biến sau:

| Variable | Giá trị mặc định | Ghi chú |
| :--- | :--- | :--- |
| `baseUrl` | `http://localhost:8081` | Nếu test qua Ngrok, đổi thành URL `https://xxxx.ngrok-free.app` (không có `/` ở cuối). |
| `serviceToken` | `dev-simulator-secret-token-12345` | Đổi khớp với `-Token` bạn truyền khi chạy script. |
| `cardId` | `card_postman_001` | Mã thẻ lưu xuống `./simulator-data/cards/<cardId>.enc`. |
| `appletAid` | `F05353430101` | AID chuẩn ISO 7816-5 (có thể đổi sang `A00000000101` hoặc AID khác). |
| `sessionId` | *(Để trống)* | Request **1.1 Create Session** sẽ tự động lưu vào biến này. |

---

## 2. Chạy toàn bộ Collection tự động (Collection Runner)

1. Bấm chuột phải vào **Smart Card Simulator — Full Test Suite** → **Run collection**.
2. Giữ nguyên thứ tự các thư mục (`0` → `1` → `2` → `3` → `4`) và bấm **Run**.
3. Postman sẽ tự động chạy **24 request** theo đúng trình tự, tự lưu `sessionId` và kiểm tra toàn bộ assertion (`9000`, `6982`, `63C2`, `photoBytes`, `counter`, v.v.).

---

## 3. Chi tiết từng nhóm Test Case

### Nhóm 0 — Health & Sync
- **0.1 Health Check (`GET /actuator/health`):** Kiểm tra service sống (`status: "UP"`), không cần Bearer token.
- **0.2 List Sessions & Saved Cards (`GET /api/v1/simulators`):** Trả về `sessions[]` đang mở và `savedCardIds[]` đã lưu trên đĩa.

### Nhóm 1 — Phát hành thẻ mới (9 bước)
- **1.1 Create Session:** Tạo session thẻ trắng (`READY`) và tự lưu `sessionId`.
- **1.2 Install Applet:** Cài `StudentCardApplet` với `{{appletAid}}` → `APPLET_INSTALLED`.
- **1.3 SELECT Applet:** `00A4040006{{appletAid}}` → `9000` (`ACTIVE`).
- **1.4 INITIALIZE_CARD:** Khởi tạo `cardId = 01..10`, `studentId = SV001`, `PIN = 1234` → `9000`.
- **1.5 GENERATE_KEY_PAIR:** Sinh cặp khóa ECDSA `secp256r1` → `9000`.
- **1.6 GET_PUBLIC_KEY:** Trả về 67 bytes (`01 41 04||X||Y`, tương đương 134 ký tự HEX).
- **1.7 VERIFY_PIN (`1234`):** Mở quyền ghi Profile & Ảnh → `9000`.
- **1.8 SET_PROFILE:** Nạp TLV `studentCode=SV001`, `fullName=Test` → `9000`.
- **1.9a & 1.9b WRITE_PHOTO:** Gửi 2 chunk ảnh (`CLA=90` tại offset `0`, `CLA=80` tại offset `4`), tổng 8 bytes → `9000` và lưu snapshot `.enc` (v2).

### Nhóm 2 — Đọc dữ liệu KHÔNG cần PIN
- **2.1 Re-SELECT Applet:** Chọn lại Applet để reset cờ `pin.isValidated()` về `false`.
- **2.2 GET_CARD_INFO (`8011000000`):** Đọc được thông tin cơ bản không cần PIN → `9000`.
- **2.3 GET_PROFILE (`8041000000`):** Đọc lại chính xác chuỗi TLV đã ghi mà không cần PIN → `9000`.
- **2.4 GET_PHOTO_INFO (`8044000002`):** Trả về `0008` (8 bytes) không cần PIN → `9000`.
- **2.5 READ_PHOTO (`8043000008`):** Trả về đúng 8 bytes ảnh đã ghi (`FFD8FFE00010FFD9`) → `9000`.

### Nhóm 3 — Thao tác CẦN PIN & Negative Tests
- **3.1 `SET_PROFILE` khi chưa nhập PIN:** Thẻ chặn với `statusWord = 6982`.
- **3.2 `VERIFY_PIN` sai (`9999`):** Thẻ trả về `63C2` (còn 2 lần thử).
- **3.3 `VERIFY_PIN` đúng (`1234`):** Trả về `9000` (khôi phục lại số lần thử = 3).
- **3.4 `SIGN_TRANSACTION`:** Gửi 116 bytes payload → nhận 69 bytes (`00000001` counter + `40` + 64B chữ ký `R||S`) + `9000`.
- **3.5 `GET_COUNTER`:** Xác nhận counter tăng lên `00000001`.
- **3.6 `CHANGE_PIN`:** Đổi PIN `1234` → `5678` (`9000`).
- **3.7 `VERIFY_PIN` mới (`5678`):** Xác nhận PIN mới hoạt động (`9000`).

### Nhóm 4 — Inspect & Quản lý vòng đời Session
- **4.1 Get Session Status:** Kiểm tra trạng thái `ACTIVE`.
- **4.2 Inspect Card by SessionId (`GET /{sessionId}/card`):** Trả về `studentId: "SV001"`, `profile`, `photoBytes: 8`, không lộ PIN/Private Key.
- **4.3 Inspect Card by CardId (`GET /cards/{cardId}`):** Giải mã trực tiếp từ file `.enc` trên đĩa.
- **4.4 `RESET_CARD`:** Reset RAM/PIN, giữ nguyên dữ liệu thẻ → `APPLET_INSTALLED`.
- **4.5 `RECREATE`:** Xóa file `.enc` và tạo lại thẻ trắng → `READY`.
- **4.6 `DELETE` Terminate:** Đóng session → `TERMINATED`.
