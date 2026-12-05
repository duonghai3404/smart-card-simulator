# Yêu cầu Triển khai phía Backend (BE Requirements)

Tài liệu tổng hợp toàn bộ những gì **Backend (NestJS)** cần xây dựng, lưu trữ và xử lý để tích hợp đầy đủ với **Smart Card Simulator Service** (dựa trên [API_DOCUMENTATION.md](file:///c:/Users/ADMIN/Documents/School/SmartCard_Projects/smart-card-simulator/API_DOCUMENTATION.md)).

---

## 1. Hạ tầng & Kết nối Simulator Service

| Hạng mục | Yêu cầu BE phải đáp ứng |
| :--- | :--- |
| **Biến môi trường** | Cấu hình `SIMULATOR_BASE_URL` (vd: `http://localhost:8080` hoặc `:8081`), `SIMULATOR_SERVICE_TOKEN` (header `Authorization: Bearer <token>`), và `SIMULATOR_JWT_SECRET` (dùng ký HS256 Internal JWT gửi qua header `X-Internal-Token`). |
| **Tuần tự hóa APDU (Concurrency)** | Simulator khóa từng `sessionId` khi chạy APDU. BE **bắt buộc** dùng mutex/queue theo `sessionId` để gửi tuần tự từng lệnh, tránh lỗi `409 SESSION_BUSY`. |
| **Quản lý vòng đời Session** | Simulator giới hạn tối đa `100` session đồng thời (`TTL 30 phút`, **Idle 1 phút**, dọn dẹp mỗi `15 giây`). BE cần:<br>• Đóng session không dùng bằng `DELETE /api/v1/simulators/{sessionId}`.<br>• Tự tạo lại session từ `cardId` (`POST /api/v1/simulators`) + `SELECT` lại Applet nếu gặp `404 SESSION_NOT_FOUND` (hết hạn sau 1 phút không hoạt động hoặc Simulator restart). |
| **Xử lý lỗi 2 tầng** | Không chỉ check HTTP Status (`success: true`), BE **bắt buộc** kiểm tra `data.statusWord` (`"9000"` = thành công; mọi mã khác là lỗi từ Java Card). |

### 1.1. Xác thực 2 lớp & Internal Scoped JWT (`X-Internal-Token`)

Mọi request từ BE gọi sang Simulator (trừ `/actuator/health`, `/actuator/info`) phải đi kèm **2 header**:
1. `Authorization: Bearer <SIMULATOR_SERVICE_TOKEN>` — xác thực hệ thống BE được phép truy cập Simulator (`401` nếu thiếu/sai).
2. `X-Internal-Token: <HS256_JWT>` — JWT ngắn hạn (vd `exp` 60–300 giây) do BE tự ký bằng `SIMULATOR_JWT_SECRET`, chứa `scopes` (hoặc `role: "ADMIN"` để có toàn quyền). Thiếu scope yêu cầu sẽ nhận **`403 FORBIDDEN`**.

| Scope | API / Lệnh APDU được phép |
| :--- | :--- |
| `card:use` | Tạo/xem/đóng session, `reset (RESET_CARD)`, và các APDU thường (`SELECT`, `GET_CARD_INFO`, `GET_CARD_STATUS`, `VERIFY_PIN`, `CHANGE_PIN`, `GET_PIN_STATUS`, `GET_PUBLIC_KEY`, `GET_TRANSACTION_COUNTER`, `SET/GET_PROFILE`, `WRITE/READ/GET/CLEAR_PHOTO`, `SIGN_TRANSACTION`, `GET_CARD_CAPABILITIES` `0x51`). |
| `card:provision` | `POST .../applet/install`, APDU `INITIALIZE_CARD` (`0x10`), `GENERATE_KEY_PAIR` (`0x30`). |
| `card:admin` | `POST .../reset` (`RECREATE`), APDU `BLOCK_CARD` (`0x60`), `UNBLOCK_CARD` (`0x61` — `P1=0x00` mở khóa `BLOCKED`, `P1=0x01` mở lại thẻ `TERMINATED`), `TERMINATE_CARD` (`0x62`). |
| `system:read` | `GET /api/v1/simulators`, `GET .../card`, `GET .../cards/{cardId}`, `GET /actuator/metrics/**`. |

**Mẫu tạo `X-Internal-Token` trong NestJS / Node.js (không cần cài thêm thư viện):**
```ts
import { createHmac } from 'node:crypto';

export function signInternalJwt(
  secret: string,
  sub: string,
  scopes: string[],
  role?: 'ADMIN' | 'STUDENT',
  ttlSeconds = 120,
): string {
  const b64url = (obj: object) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const header = b64url({ alg: 'HS256', typ: 'JWT' });
  const payload = b64url({ sub, role, scopes, iat: now, exp: now + ttlSeconds });
  const sig = createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${sig}`;
}
```

---

## 2. Dữ liệu Backend phải tự lưu trong Database

Simulator chỉ lưu trạng thái nội bộ thẻ (`.enc`). BE cần lưu trong DB của mình:
- **Định danh & Liên kết:** `studentId`, `cardId` (UUID 16 bytes dùng khi khởi tạo thẻ), `appletAid` đã cài cho thẻ đó (chuẩn ISO 7816-5, vd: `F05353430101`).
- **Mật mã:** `publicKey` (65 bytes uncompressed `04||X||Y` lấy từ `GET_PUBLIC_KEY` hoặc lưu dạng PEM) để verify chữ ký giao dịch.
- **Chống phát lại (Anti-replay):** `lastTransactionCounter` (số nguyên 32-bit) để đảm bảo `counter` trả về từ `SIGN_TRANSACTION` luôn tăng nghiêm ngặt (`newCounter > lastTransactionCounter`).
- **Dữ liệu chi tiết mở rộng (không lưu trên thẻ):** Số dư tài khoản, lịch sử giao dịch, điểm rèn luyện, thông tin cá nhân chi tiết... để phục vụ luồng tra cứu có PIN.

---

## 3. Các luồng nghiệp vụ BE cần cài đặt

### 3.1. Đồng bộ danh sách thẻ khi khởi động / mở trang
- Gọi `GET /api/v1/simulators` để lấy `sessions` đang mở và `savedCardIds` đã lưu trên Simulator.
- Đối chiếu với DB của BE (hoặc gọi `GET /api/v1/simulators/cards/{cardId}` để đọc nhanh `studentId`, `profile`, `photoBase64`).

### 3.2. Phát hành thẻ mới / Thêm sinh viên (9 bước)
BE cần cung cấp endpoint nghiệp vụ (vd: `POST /cards/issue`) thực hiện tuần tự:
1. `POST /api/v1/simulators` (`cardId`, `profile: "STUDENT_CARD_V1"`).
2. `POST .../applet/install` với `appletAid` hợp lệ (5–16 bytes, RID bắt đầu bằng `A/D/E/F`).
3. `SELECT` (`00A40400 + Lc + <appletAid>`).
4. `INITIALIZE_CARD` (`80100000`: `01` + `cardId(16B)` + `studentId` + `PIN mặc định 4–8B`).
5. `GENERATE_KEY_PAIR` (`80300000`).
6. `GET_PUBLIC_KEY` (`8031000043`) → trích xuất `65 bytes` Public Key (`data[2..67]`) và lưu vào DB.
7. `VERIFY_PIN` (`80200000`) với PIN vừa tạo để mở quyền ghi.
8. `SET_PROFILE` (`90/80 40 00 00`) nạp hồ sơ TLV (chunk `≤ 200B/gói`).
9. `WRITE_PHOTO` (`90/80 42 P1 P2`) *(nếu có ảnh)* nạp ảnh JPEG `< 15 KB` (chunk `≤ 250B/gói`).
10. *(Tùy chọn)* `DELETE /api/v1/simulators/{sessionId}` để giải phóng slot session.

### 3.3. Đọc thông tin thẻ KHÔNG cần PIN (Quẹt thẻ / Xem nhanh)
- Qua APDU (sau `SELECT` Applet, **không cần `VERIFY_PIN`**):
  - `GET_CARD_INFO` (`8011000000`) → lấy `cardId`, `studentId`, `cardState`.
  - `GET_PROFILE` (`8041 P1 P2`) → đọc từng chunk `200B`, ghép lại và parse TLV (`0x01..0x07`) thành JSON.
  - `GET_PHOTO_INFO` (`8044000002`) → lấy 2 bytes `photoLength`; nếu `> 0` thì lặp `READ_PHOTO` (`8043 P1 P2`) theo chunk `250B` để ghép lại thành ảnh JPEG.
- Hoặc cho màn hình quản trị/debug của Simulator: gọi `GET /api/v1/simulators/cards/{cardId}` (hoặc `GET /{sessionId}/card`).

### 3.4. Xem thông tin chi tiết từ Database (BẮT BUỘC PIN)
- BE cung cấp endpoint (vd: `POST /cards/:cardId/details` nhận `pin` từ người dùng):
  1. Đảm bảo có session và đã `SELECT` Applet.
  2. Gửi `VERIFY_PIN` (`80200000`) với `pin` người dùng nhập.
  3. Nếu `statusWord === "9000"` → truy vấn DB trả về thông tin chi tiết (số dư, lịch sử giao dịch, thông tin mở rộng).
  4. Nếu `63Cx` → trả lỗi sai PIN kèm số lần còn lại `x`; nếu `6983` → cập nhật trạng thái thẻ bị khóa trong DB.

### 3.5. Chỉnh sửa thông tin thẻ & Đổi PIN (BẮT BUỘC PIN)
- **Cập nhật hồ sơ:** `VERIFY_PIN` → đọc bản TLV cũ (`GET_PROFILE`) hoặc lấy từ DB → merge field cần sửa → encode lại toàn bộ TLV (`≤ 1024B`) → gửi `SET_PROFILE` (`90/80 40`).
- **Cập nhật / Xóa ảnh:** `VERIFY_PIN` → gửi `WRITE_PHOTO` (`90/80 42`, bắt đầu từ `offset=0` để tự reset ảnh cũ) hoặc `CLEAR_PHOTO` (`80450000`).
- **Đổi PIN:** Gửi `CHANGE_PIN` (`80210000`: `oldLen + oldPin + newLen + newPin`).

### 3.6. Ký giao dịch & Verify chữ ký (`SIGN_TRANSACTION`)
- BE tạo `rawPayload` đúng **116 bytes** (`proto(1B) + payId(16B) + cardId(16B) + amount(8B) + currency(3B) + merchantHash(32B) + challenge(32B) + expiresAt(8B)`).
- Yêu cầu `VERIFY_PIN` → gửi `8050000074 + <116B hex>`.
- Nhận `69 bytes` trả về: `counter(4B) + 0x40(1B) + R||S(64B)`.
- Kiểm tra `counter > lastTransactionCounter` trong DB.
- Verify chữ ký trên `120 bytes = rawPayload(116B) + counter(4B)` bằng `crypto.verify('sha256', data120B, { key: publicKeyPem, dsaEncoding: 'ieee-p1363' }, sig64B)`.
- Chỉ xác nhận giao dịch thành công và cập nhật `lastTransactionCounter` khi verify hợp lệ.

---

## 4. Xử lý định dạng dữ liệu (Encoder / Decoder BE phải viết)

1. **Image Processor (Ảnh thẻ):**
   - Resize ảnh đầu vào về `160x200` hoặc `180x240`, nén định dạng **JPEG** sao cho dung lượng **≤ 15.360 bytes (15 KB)** (khuyến nghị `6–10 KB`).
   - Chia chunk tối đa `250 bytes/APDU` khi ghi (`CLA=90` cho gói giữa, `CLA=80` cho gói cuối) và khi đọc.
2. **TLV Encoder / Decoder (`Version 0x01`):**
   - Encode: `[0x01] + [tag(1B) + byteLen(1B) + UTF8Bytes]*`, tổng **≤ 1.024 bytes**, chia chunk `≤ 200 bytes/APDU`.
   - Decode: Đọc byte đầu `0x01`, lặp đọc `tag` (`0x01`–`0x07`), `len`, `UTF-8 string`.
3. **ECDSA Public Key Converter:**
   - Bỏ 2 byte header `01 41` ở response của `GET_PUBLIC_KEY`, lấy `65 bytes` (`04||X||Y`) ghép với ASN.1 SPKI prefix (`3059301306072a8648ce3d020106082a8648ce3d030107034200`) để dùng với `node:crypto`.

---

## 5. Checklist nghiệm thu cho Backend
- [ ] Có client wrapper gọi Simulator kèm `Authorization: Bearer` + `X-Internal-Token` (HS256 JWT đúng `scopes` theo từng thao tác) và queue tuần tự theo `sessionId`.
- [ ] Tự động khôi phục session + `SELECT` khi gặp `404 SESSION_NOT_FOUND` (sau 1 phút idle hoặc restart).
- [ ] Lưu được `cardId`, `appletAid`, `publicKey`, `lastTransactionCounter` vào DB.
- [ ] Hoàn thiện luồng Phát hành thẻ mới (9 bước, dùng scope `card:provision`) kèm nén ảnh `< 15 KB` và chunking `SET_PROFILE`/`WRITE_PHOTO`.
- [ ] Hoàn thiện luồng Đọc thẻ không cần PIN (`GET_CARD_INFO`, `GET_PROFILE`, `GET_PHOTO_INFO`, `READ_PHOTO`).
- [ ] Hoàn thiện luồng Xem chi tiết từ DB có xác thực PIN (`VERIFY_PIN` → `9000` mới trả data DB; xử lý `63Cx` / `6983`).
- [ ] Hoàn thiện luồng Sửa Profile / Ảnh / Đổi PIN (có `VERIFY_PIN`).
- [ ] Hoàn thiện luồng Ký & Verify `SIGN_TRANSACTION` (`120B`, `ieee-p1363`, check `counter`, xử lý `9A08` nếu tràn counter).
- [ ] Luồng Admin khóa/hủy/mở lại thẻ (`BLOCK_CARD` `80600000`, `TERMINATE_CARD` `80620000`, `UNBLOCK_CARD` `80610000` hoặc `80610100` để mở lại thẻ `TERMINATED`) dùng JWT có scope `card:admin`.
