# Yêu cầu Triển khai phía Backend (BE Requirements — v2.0)

Tài liệu tổng hợp đầy đủ các hạng mục **Backend** cần xây dựng, lưu trữ và xử lý để tích hợp 100% với **Smart Card Simulator Service** (xem thêm [API_DOCUMENTATION.md](API_DOCUMENTATION.md) và [docs/SIMULATOR_FLOWS_AND_BUSINESS.md](docs/SIMULATOR_FLOWS_AND_BUSINESS.md)).

---

## 1. Hạ tầng, Bảo mật & Kết nối Simulator

| Hạng mục | Yêu cầu BE bắt buộc đáp ứng |
| :--- | :--- |
| **Biến môi trường** | Cấu hình `SIMULATOR_BASE_URL` (vd `http://localhost:8080`), `SIMULATOR_SERVICE_TOKEN` (`Authorization: Bearer`), và `SIMULATOR_JWT_SECRET` (ký HS256 JWT cho `X-Internal-Token`). |
| **Xác thực 2 lớp** | Mọi request từ BE gửi sang Simulator đều phải kèm **đồng thời**:<br>1. `Authorization: Bearer <SIMULATOR_SERVICE_TOKEN>` (xác thực BE được phép vào Simulator).<br>2. `X-Internal-Token: <hs256_jwt>` với **scope tối thiểu** theo thao tác (`card:use`, `card:provision`, `card:admin`, `system:read`). |
| **Tuần tự hóa APDU** | Simulator khóa từng `sessionId` khi chạy APDU. BE **bắt buộc** dùng mutex/queue theo `sessionId` để gửi tuần tự từng lệnh, tránh `409 SESSION_BUSY`. |
| **Vòng đời Session (Idle 1 phút)** | Simulator giới hạn `100` session đồng thời (`TTL 30 phút`, **Idle 1 phút**, `@Scheduled` dọn dẹp mỗi `15 giây`). BE cần:<br>• Đóng session không dùng bằng `DELETE /api/v1/simulators/{sessionId}`.<br>• Tự tạo lại session từ `cardId` (`POST /api/v1/simulators`) + `SELECT` lại Applet khi gặp `404 SESSION_NOT_FOUND`.<br>• Gọi `VERIFY_PIN` lại trước khi ghi/ký vì trạng thái PIN reset sau `SELECT` hoặc hết phiên. |
| **Xử lý lỗi 2 tầng & Timeout** | • Tầng HTTP: xử lý `401`/`403` (auth/scope), `429 RATE_LIMIT_EXCEEDED` / `SESSION_LIMIT_EXCEEDED` (backoff), `503 SIMULATOR_UNAVAILABLE` (APDU timeout `5000ms` — **tuyệt đối không retry mù** lệnh `SIGN_TRANSACTION`).<br>• Tầng Java Card: luôn kiểm tra `data.statusWord === "9000"`, dịch mã SW (`63Cx`, `6982`, `6983`, `9A08`...) sang mã lỗi nghiệp vụ cho FE/Mobile. |
| **Không log dữ liệu nhạy cảm** | Không ghi PIN, token, hay full APDU chứa PIN vào log hoặc database. |

---

## 2. Dữ liệu Backend phải tự lưu trong PostgreSQL

Simulator chỉ lưu trạng thái nội bộ thẻ (`.enc`). BE là nguồn dữ liệu nghiệp vụ chính thức, cần lưu:
1. **Định danh & Liên kết:** `studentId`, `cardId` (UUID 16 bytes), `appletAid` (ISO 7816-5), trạng thái thẻ nghiệp vụ (`PENDING`, `ACTIVE`, `SUSPENDED`, `BLOCKED`, `REVOKED`).
2. **Mật mã (Credential):** `publicKey` (65 bytes uncompressed `04||X||Y` hoặc PEM), `algorithm`, `keyVersion`, `status` (`ACTIVE`, `SUSPENDED`, `REVOKED`). **Không lưu private key, không lưu PIN.**
3. **Chống phát lại (Anti-replay):** `lastTransactionCounter` (32-bit unsigned) và bảng `card_challenges` (32 bytes CSPRNG, `expiresAt`, `consumed`, gắn `paymentId` + `cardId`).
4. **Tài chính (Wallet & Ledger):** Số dư theo đơn vị **VNĐ (`BIGINT`)**, sổ cái double-entry bất biến (debit/credit cân bằng, không sửa/xóa), `idempotency_key` unique.
5. **Audit & Security Events:** Ghi nhận `PIN_VERIFICATION_FAILED`, `PIN_BLOCKED`, `CARD_SUSPENDED`, `CARD_TERMINATED`, `CARD_REACTIVATED`, `SIGNATURE_VERIFICATION_FAILED`, `REPLAY_ATTACK_DETECTED`, `COUNTER_ROLLBACK_DETECTED`, `PROVISIONING_FAILED`.

---

## 3. Các luồng nghiệp vụ BE cần triển khai

### 3.1. Phát hành thẻ mới (Provisioning — Scope `card:provision` + `card:use`)
1. Tạo bản ghi thẻ `PENDING` trong DB; sinh `cardId` (UUID) và `appletAid`.
2. `POST /api/v1/simulators` (`cardId`, `profile: "STUDENT_CARD_V1"`).
3. `POST .../applet/install` (`appletAid`).
4. `SELECT` (`00A40400 + Lc + <appletAid>`).
5. `INITIALIZE_CARD` (`80100000`: `01 + cardId(16B) + stuId + initialPin(4–8B)`).
6. `GENERATE_KEY_PAIR` (`80300000`).
7. `GET_PUBLIC_KEY` (`8031000043`) → trích 65 bytes (`data[2..67]`) lưu vào DB.
8. `VERIFY_PIN` (`80200000` với PIN ban đầu — **bắt buộc** trước bước ghi; không gọi lại `SELECT` sau bước này).
9. `SET_PROFILE` (`90/80 40 00 00`, chunk `≤ 200B`) — Applet tự mã hóa AES-128-CBC + MAC.
10. `WRITE_PHOTO` (`90/80 42 P1 P2`, chunk `≤ 250B`, ảnh JPEG `≤ 15 KB`) *(nếu có)*.
11. Lưu `publicKey`, `lastTransactionCounter = 0`, chuyển thẻ sang `ACTIVE` trong DB; `DELETE` session để giải phóng slot.
- *Lưu ý:* Nếu lỗi giữa chừng, **không** chuyển thẻ sang `ACTIVE`; khi retry kiểm tra `GET_CARD_STATUS` (`8012000006`) trước để tránh gọi lặp `INITIALIZE_CARD`/`GENERATE_KEY_PAIR`.

### 3.2. Đọc thông tin thẻ KHÔNG cần PIN (Scope `card:use`)
- Sau `SELECT`, gọi trực tiếp: `GET_CARD_INFO` (`8011`), `GET_PROFILE` (`8041 P1 P2`, Applet tự giải mã AES), `GET_PHOTO_INFO` (`8044`), `READ_PHOTO` (`8043 P1 P2`).
- *(Tùy chọn)* Gọi `GET_CARD_CAPABILITIES` (`8051000009`) để kiểm tra khả năng crypto của Applet (`ECDSA`, `AES`, `SHA256`, `Counter`).

### 3.3. Xác thực PIN, Khóa tạm có thời hạn & Đổi PIN lần đầu (Scope `card:use`)
- **Chính sách PIN:** Cố định đúng **6 chữ số `0–9`**, tổng tối đa **9 lần sai** trên thẻ (`63C8`..`63C1`, lần thứ 9 → `6983` khóa cứng chỉ Admin mở được).
- **Khóa tạm có thời hạn ở BE (3 đợt × 3 lần):**
  - Đợt 1 (khi `triesRemaining == 6`): BE đặt `pinLockedUntil = now + 5 phút` (tạm khóa 5 phút, chưa cho gọi tiếp xuống thẻ).
  - Đợt 2 (khi `triesRemaining == 3`): BE đặt `pinLockedUntil = now + 15 phút` (tạm khóa 15 phút).
  - Đợt 3 (nhận `6983`, `triesRemaining == 0`): Thẻ tự khóa cứng `STATE_BLOCKED` → BE cập nhật DB `BLOCKED`, chỉ Admin mở được bằng `UNBLOCK_CARD` (`80610000`, scope `card:admin`).
- **Bắt buộc đổi PIN lần đầu:** Sau khi đăng nhập, BE kiểm tra `GET_PIN_STATUS` (`8022000005` — byte thứ 5 `mustChangePin == 1`) hoặc gặp `9A0D` khi ký → ép người dùng gọi `CHANGE_PIN` sang PIN 6 số mạnh (không yếu như `123456`/`111111`, không trùng PIN cũ).
- **One-shot PIN:** Sau mỗi lần `SIGN_TRANSACTION` (`0x50`) thành công, thẻ tự reset trạng thái PIN → giao dịch tiếp theo bắt buộc `VERIFY_PIN` lại.

### 3.4. Sửa hồ sơ / Ảnh / Đổi PIN (Scope `card:use`, BẮT BUỘC PIN)
- **Sửa Profile:** `VERIFY_PIN` → merge TLV mới (`≤ 1024B`) → gửi `SET_PROFILE` (`90/80 40`).
- **Sửa/Xóa Ảnh:** `VERIFY_PIN` → `WRITE_PHOTO` từ `offset=0` hoặc `CLEAR_PHOTO` (`80450000`).
- **Đổi PIN:** `CHANGE_PIN` (`80210000`: `oldLen + oldPin + newLen + newPin`).

### 3.5. Thanh toán — Ký giao dịch & Xác minh chữ ký (Scope `card:use`)
1. BE kiểm tra trạng thái thẻ (`ACTIVE`), credential (`ACTIVE`), số dư đủ; tạo Payment `PENDING` kèm `challenge` 32B (CSPRNG) và `expiresAt`.
2. Build `rawPayload` **116 bytes** (`proto(1B)+payId(16B)+cardId(16B)+amount(8B)+currency(3B)+merchantHash(32B)+challenge(32B)+expiresAt(8B)`).
3. `VERIFY_PIN` → gửi `SIGN_TRANSACTION` (`8050000074 + <116B>`).
4. Nhận `69 bytes`: `counter(4B) + 0x40(1B) + R||S(64B)`. (Nếu `9A08` → counter tràn, yêu cầu thay thẻ).
5. **Verify phía BE (trước DB transaction):** kiểm tra `counter > lastTransactionCounter`, dựng lại `120 bytes = rawPayload gốc(116B) + counter(4B)`, verify ECDSA P-256 (`SHA-256`, `ieee-p1363`) bằng `publicKey` trong DB.
6. **Trong 1 DB transaction (không gọi Simulator bên trong):** lock Payment + CardSecurityState → kiểm tra `PENDING` & challenge chưa consume → consume challenge → cập nhật `lastTransactionCounter` → ghi Ledger → cập nhật Payment `COMPLETED` → Commit.

### 3.6. Quản trị vòng đời thẻ (Scope `card:admin` / `system:read`)
- **Khóa thẻ:** `BLOCK_CARD` (`80600000`) + cập nhật DB `BLOCKED`.
- **Mở khóa thẻ `BLOCKED`:** `UNBLOCK_CARD` (`80610000`) + cập nhật DB `ACTIVE`.
- **Hủy vĩnh viễn:** `TERMINATE_CARD` (`80620000`) + cập nhật DB `REVOKED`/`TERMINATED`.
- **Mở lại thẻ `TERMINATED` (chỉ Admin):** `UNBLOCK_CARD` (`80610100`, `P1=01`) + ghi audit mức Critical.
- **Reset trắng thẻ (xóa `.enc`):** `POST .../reset` với `{"mode": "RECREATE"}` (Scope `card:admin`).
- **Đồng bộ / Giám sát:** `GET /api/v1/simulators`, `GET .../cards/{cardId}`, `GET /actuator/metrics/**` (Scope `system:read`).

---

## 4. Encoder / Decoder BE cần cài đặt
1. **Internal JWT Signer:** Ký HS256 với `SIMULATOR_JWT_SECRET`, `exp` 60–300s (mẫu ở [API_DOCUMENTATION.md §5.1](API_DOCUMENTATION.md)).
2. **Image Processor:** Resize ảnh về `160×200` / `180×240`, nén JPEG `≤ 15360B` (`15 KB`), chunk `≤ 250B/APDU`.
3. **TLV Encoder / Decoder (`0x01`):** `[0x01] + [tag(1B) + len(1B) + UTF8]*`, tổng `≤ 1024B`, chunk `≤ 200B/APDU`.
4. **ECDSA Public Key Converter:** Bỏ 2 byte đầu `01 41`, ghép SPKI prefix `3059301306072a8648ce3d020106082a8648ce3d030107034200` + 65 bytes (`04||X||Y`).

---

## 5. Checklist nghiệm thu cho Backend
- [ ] Client wrapper gửi đủ `Authorization: Bearer` + `X-Internal-Token` (HS256 JWT đúng scope tối thiểu) và queue tuần tự theo `sessionId`.
- [ ] Tự động khôi phục session + `SELECT` khi gặp `404 SESSION_NOT_FOUND` (sau 1 phút idle hoặc restart).
- [ ] Xử lý đúng `429` (rate limit / session limit) và `503` (APDU timeout — không retry mù giao dịch).
- [ ] Lưu DB đủ `cardId`, `appletAid`, `publicKey`, `lastTransactionCounter`, trạng thái thẻ, `card_challenges`, ledger bất biến, audit log.
- [ ] Hoàn thiện luồng Phát hành thẻ (scope `card:provision`), Đọc thẻ không cần PIN, Xem DB có PIN, Sửa Profile/Ảnh/Đổi PIN.
- [ ] Hoàn thiện luồng Ký & Verify `SIGN_TRANSACTION` (`120B`, `ieee-p1363`, check `counter`, atomic ledger, xử lý `9A08`).
- [ ] Hoàn thiện luồng Admin khóa/hủy/mở lại thẻ (`80600000`, `80610000`, `80610100`, `80620000`) dùng scope `card:admin` kèm audit.
