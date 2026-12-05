# Smart Card Simulator Service — Backend Integration Specification

**Version:** `1.0.0`  
**Target Consumer:** Backend Service (NestJS / TypeScript)  
**Runtime:** Java 21 / Spring Boot `3.3.5` / `jCardSim 3.0.5.11`

---

## 1. Tổng quan & Quy ước kết nối

### 1.1. Endpoint & Authentication
| Tham số | Giá trị mặc định (Local) | Biến môi trường | Ghi chú |
| :--- | :--- | :--- | :--- |
| **Base URL** | `http://localhost:8080` *(hoặc `:8081`)* | — | Docker nội bộ: `http://simulator:8080` |
| **Content-Type** | `application/json` | — | Bắt buộc cho mọi `POST` request |
| **Auth Header** | `Authorization: Bearer <token>` | `SIMULATOR_SERVICE_TOKEN` | Mặc định dev: `dev-simulator-secret-token-12345`. Riêng `/actuator/health`, `/actuator/info` không cần auth. |
| **Internal JWT Header** | `X-Internal-Token: <hs256_jwt>` | `SIMULATOR_JWT_SECRET` | Mặc định dev: `dev-simulator-internal-jwt-secret-32bytes`. JWT HS256 ngắn hạn chứa `exp` và `scopes` (`card:use`, `card:provision`, `card:admin`, `system:read`) hoặc `role: "ADMIN"`. |

### 1.2. Giới hạn & Ràng buộc vận hành (SLA / Constraints)
- **Session TTL:** `30 phút` kể từ lúc tạo; **Idle Timeout:** `1 phút` không có hoạt động (dọn dẹp mỗi `15 giây`).
- **Số session đồng thời tối đa:** `100` (`429 SESSION_LIMIT_EXCEEDED`).
- **Concurrency trên mỗi Session:** Simulator giữ `ExecutionLock` theo từng `sessionId`. BE **phải gửi tuần tự** từng lệnh APDU trên cùng `sessionId`; gửi song song sẽ nhận `409 SESSION_BUSY`.
- **APDU Payload:** Tối đa `65535 bytes` (`413 APDU_TOO_LARGE`). Chuỗi `command` phải là HEX viết liền (`[0-9A-Fa-f]+`), độ dài chẵn, tối thiểu `8` ký tự (`4` bytes).
- **Persistence (AES-256-GCM):** Khi truyền `cardId` lúc tạo session, Simulator tự động mã hóa snapshot Applet xuống `./simulator-data/cards/<cardId>.enc` sau các lệnh làm thay đổi trạng thái thẻ (`INITIALIZE_CARD`, `VERIFY_PIN`, `CHANGE_PIN`, `GENERATE_KEY_PAIR`, `SIGN_TRANSACTION`, `CLEAR_PHOTO`, gói cuối `CLA=80` của `SET_PROFILE` và `WRITE_PHOTO`). Khi Simulator restart, gọi lại `POST /api/v1/simulators` với cùng `cardId` sẽ tự khôi phục toàn bộ trạng thái thẻ về `APPLET_INSTALLED`.

### 1.3. Envelope Response chuẩn (TypeScript Contract)

```ts
export interface SimulatorApiResponse<T> {
  success: boolean;
  data?: T;
  error?: {
    code: SimulatorErrorCode;
    message: string;
    details: unknown | null;
  };
}
```

> **Nguyên tắc xử lý lỗi 2 tầng cho BE:**
> 1. **Tầng HTTP (`success: false`):** Lỗi giao tiếp, xác thực, sai trạng thái session, hoặc APDU sai định dạng HEX.
> 2. **Tầng Java Card (`success: true`, HTTP `200 OK`):** Simulator đã chuyển lệnh vào thẻ thành công. BE **bắt buộc** kiểm tra `data.statusWord` (`"9000"` = thành công; mọi mã khác như `"63C2"`, `"6982"`, `"6983"` là lỗi nghiệp vụ từ trong thẻ).

---

## 2. Luồng tích hợp chuẩn cho Backend (Integration Playbooks)

### 2.1. Luồng A — Phát hành thẻ mới / Thêm sinh viên (1 Phiên tạo thẻ)
BE thực hiện tuần tự **9 bước** dưới đây *(không cần gọi `GET_PROFILE`, `READ_PHOTO`, `CLEAR_PHOTO`, `SIGN_TRANSACTION` hay `RESET_CARD`)*:

1. **Tạo Session trắng:** `POST /api/v1/simulators` với `{ cardId: "<uuid>", profile: "STUDENT_CARD_V1" }` → nhận `sessionId` (`status: READY`).
2. **Cài Applet:** `POST /api/v1/simulators/{sessionId}/applet/install` với `{ appletAid: "<AID 5–16B ISO 7816-5>" }` → `status: APPLET_INSTALLED`.
3. **Select Applet:** `POST .../apdu` với `00A40400 + Lc(1B) + <appletAid>` → `9000` (`status: ACTIVE`).
4. **Khởi tạo thẻ (`INITIALIZE_CARD`):** `POST .../apdu` với `80100000 + Lc + 01 + cardId(16B) + stuIdLen(1B) + stuId + pinLen(1B) + PIN(4–8B)` → `9000` (lưu `.enc`).
5. **Sinh cặp khóa (`GENERATE_KEY_PAIR`):** `POST .../apdu` với `80300000` → `9000` (lưu `.enc`).
6. **Lấy Public Key (`GET_PUBLIC_KEY`):** `POST .../apdu` với `8031000043` → `9000`, tách 65 bytes từ offset `2` (`04||X||Y`) để lưu vào DB của BE.
7. **Xác thực PIN (`VERIFY_PIN`):** `POST .../apdu` với `80200000 + Lc + pinLen(1B) + PIN` → `9000` (mở quyền ghi dữ liệu cá nhân trong phiên).
8. **Ghi Hồ sơ TLV (`SET_PROFILE`):** Đóng gói TLV (tối đa `1024B`), chia chunk `≤ 200B`: các gói đầu dùng `CLA=90`, gói cuối dùng `CLA=80`, `INS=40`, `P1P2=0000` → `9000` (gói cuối tự lưu `.enc`).
9. **Ghi Ảnh JPEG (`WRITE_PHOTO` — tùy chọn):** Ảnh JPEG nén `≤ 15360B` (`15 KB`), chia chunk `≤ 250B`: các gói đầu dùng `CLA=90`, gói cuối dùng `CLA=80`, `INS=42`, `P1P2=<offset 16-bit>` → `9000` (gói cuối tự lưu `.enc`).
10. *(Tùy chọn)* **Đóng Session:** `DELETE /api/v1/simulators/{sessionId}` (dữ liệu thẻ đã được lưu bền vững trong `<cardId>.enc`).

### 2.2. Luồng B — Mở lại thẻ đã phát hành (Restore Session)
1. Gọi `POST /api/v1/simulators` với `cardId` đã cấp → Simulator tự khôi phục từ `.enc` về `status: APPLET_INSTALLED`.
2. Gọi `SELECT` (`00A40400 + Lc + <appletAid>`) → `9000`.
3. **Đọc thông tin thẻ không cần PIN:** Gọi trực tiếp `GET_CARD_INFO` (`8011`), `GET_PROFILE` (`8041`), `GET_PHOTO_INFO` (`8044`), `READ_PHOTO` (`8043`).
4. **Thao tác cần bảo mật:** Gọi `VERIFY_PIN` (`80200000...`) → `9000`, sau đó thực hiện `SET_PROFILE` / `WRITE_PHOTO` / `CLEAR_PHOTO` / `SIGN_TRANSACTION` / `CHANGE_PIN`.

### 2.3. Luồng C — Ký giao dịch & Verify chữ ký (`SIGN_TRANSACTION`)
1. BE tạo `rawPayload` đúng **116 bytes**, gửi lệnh `8050000074 + <116B hex>`.
2. Thẻ trả về **69 bytes**: `counter(4B)` + `0x40(1B)` + `R(32B) || S(32B)`.
3. BE ghép **120 bytes** = `rawPayload(116B) + counter(4B)` và verify bằng Public Key (SPKI/PEM) đã lưu ở Bước 6 Luồng A với tùy chọn `dsaEncoding: 'ieee-p1363'`.

### 2.4. Luồng D — Người dùng xem thông tin chi tiết từ Database (Xác thực bằng PIN)
Áp dụng khi người dùng muốn xem các dữ liệu nhạy cảm / mở rộng lưu trên **Database của BE** (ví dụ: số dư tài khoản, lịch sử giao dịch, thông tin cá nhân chi tiết không lưu trên thẻ):
1. Đảm bảo có session đang mở và đã `SELECT` Applet (tạo mới từ `cardId` nếu chưa có).
2. BE nhận PIN từ người dùng, gửi `VERIFY_PIN` (`80200000 + Lc + pinLen(1B) + PIN`) qua `POST .../apdu`.
3. Kiểm tra `data.statusWord`:
   - **`9000`:** Xác thực chủ thẻ thành công → BE truy vấn Database theo `cardId` / `studentId` và trả thông tin chi tiết cho người dùng.
   - **`63Cx` / `6983`:** Từ chối truy cập, thông báo sai PIN (còn `x` lần) hoặc thẻ đã bị khóa PIN.

---

## 3. Đặc tả REST API Reference

### 3.1. Health Check
- `GET /actuator/health` *(No Auth)*
- **Response `200 OK`:** `{"status":"UP"}`

### 3.2. Liệt kê Session & Thẻ đã lưu
- `GET /api/v1/simulators`
- **Response `200 OK`:**
```json
{
  "success": true,
  "data": {
    "sessions": [
      {
        "sessionId": "sim_e8aebc945c10",
        "cardId": "7ccf6e11-0a41-42b9-9a23-123456789abc",
        "status": "ACTIVE",
        "applet": { "installed": true, "selected": true, "aid": "F05353430101" },
        "createdAt": "2026-12-03T10:00:00Z",
        "lastActivityAt": "2026-12-03T10:01:00Z",
        "expiresAt": "2026-12-03T10:30:00Z"
      }
    ],
    "savedCardIds": ["7ccf6e11-0a41-42b9-9a23-123456789abc"]
  }
}
```

### 3.3. Tạo Session
- `POST /api/v1/simulators`
- **Body:**
  - `profile` (`string`, **required**, non-blank): Tên cấu hình thẻ (vd: `"STUDENT_CARD_V1"`).
  - `cardId` (`string`, optional): ID định danh thẻ để lưu/khôi phục `.enc` (chỉ chứa `[A-Za-z0-9._-]`).
  - `metadata` (`object`, optional).
- **Response `201 Created`:**
```json
{
  "success": true,
  "data": {
    "sessionId": "sim_e8aebc945c10",
    "cardId": "7ccf6e11-0a41-42b9-9a23-123456789abc",
    "status": "READY",
    "createdAt": "2026-12-03T10:00:00Z",
    "expiresAt": "2026-12-03T10:30:00Z"
  }
}
```

### 3.4. Cài đặt Applet
- `POST /api/v1/simulators/{sessionId}/applet/install` *(Session phải ở trạng thái `READY`)*
- **Body:**
  - `appletAid` (`string`, **required**): HEX chuẩn ISO 7816-4/7816-5, chẵn `10–32` ký tự (`5–16` bytes), ký tự đầu thuộc `A|D|E|F`, khác all-zero.
  - `packageAid` (`string`, optional): HEX chuẩn AID nếu truyền.
  - `installParameters` (`string`, optional): HEX string.
- **Response `200 OK`:**
```json
{
  "success": true,
  "data": {
    "sessionId": "sim_e8aebc945c10",
    "status": "APPLET_INSTALLED",
    "appletAid": "F05353430101",
    "installedAt": "2026-12-03T10:00:05Z"
  }
}
```

### 3.5. Truyền lệnh APDU
- `POST /api/v1/simulators/{sessionId}/apdu` *(Session ở trạng thái `APPLET_INSTALLED`, `ACTIVE`, hoặc `IDLE`)*
- **Body:** `{"command": "<HEX string, even length, >= 8 chars>"}`
- **Response `200 OK`:**
```json
{
  "success": true,
  "data": {
    "sessionId": "sim_e8aebc945c10",
    "command": "00A4040006F05353430101",
    "response": "9000",
    "data": "",
    "sw1": "90",
    "sw2": "00",
    "statusWord": "9000",
    "executionTimeMs": 2
  }
}
```

### 3.6. Trạng thái Session
- `GET /api/v1/simulators/{sessionId}/status`
- **Response `200 OK`:** Trả về object `SessionStatusResponse` (như item trong `sessions[]` ở mục 3.2).

### 3.7. Inspect chi tiết dữ liệu trong thẻ
- `GET /api/v1/simulators/{sessionId}/card` *(đọc từ Applet đang chạy trong session)*
- `GET /api/v1/simulators/cards/{cardId}` *(giải mã trực tiếp từ file `<cardId>.enc` trên đĩa)*
- **Response `200 OK`:**
```json
{
  "success": true,
  "data": {
    "cardId": "7ccf6e11-0a41-42b9-9a23-123456789abc",
    "appletAid": "F05353430101",
    "cardState": "INITIALIZED",
    "cardIdHex": "0102030405060708090A0B0C0D0E0F10",
    "studentId": "SV001",
    "pinInitialized": true,
    "pinTriesRemaining": 3,
    "keyGenerated": true,
    "publicKeyHex": "04...",
    "transactionCounter": 1,
    "profileBytes": 14,
    "profile": {
      "studentCode": "SV001",
      "fullName": "Nguyen Van A"
    },
    "photoBytes": 8192,
    "photoBase64": "/9j/4AAQSkZJRg..."
  }
}
```
> *`pinBytes` và `privateKeyS` không bao giờ được xuất ra qua endpoint này.*

### 3.8. Reset Session
- `POST /api/v1/simulators/{sessionId}/reset`
- **Body:** `{"mode": "RESET_CARD"}` hoặc `{"mode": "RECREATE"}`
  - `RESET_CARD`: Reset thẻ ảo (xóa PIN validated, bỏ select Applet; giữ nguyên dữ liệu đã ghi).
  - `RECREATE`: Hủy runtime cũ, **xóa file `.enc`** và tạo lại thẻ trắng (`READY`).
- **Response `200 OK`:**
```json
{
  "success": true,
  "data": {
    "sessionId": "sim_e8aebc945c10",
    "status": "APPLET_INSTALLED",
    "resetMode": "RESET_CARD",
    "resetAt": "2026-12-03T10:05:00Z"
  }
}
```

### 3.9. Hủy Session (Idempotent)
- `DELETE /api/v1/simulators/{sessionId}`
- **Response `200 OK`:**
```json
{
  "success": true,
  "data": {
    "sessionId": "sim_e8aebc945c10",
    "status": "TERMINATED",
    "terminatedAt": "2026-12-03T10:10:00Z"
  }
}
```

---

## 4. Bảng mã lỗi HTTP & Java Card Status Words

### 4.1. HTTP Error Codes (Tầng Simulator)
| HTTP | `error.code` | Nguyên nhân & Cách BE xử lý |
| :---: | :--- | :--- |
| `400` | `INVALID_REQUEST` | JSON sai, thiếu field bắt buộc, `appletAid` sai chuẩn ISO 7816-5, hoặc `cardId` chứa ký tự không hợp lệ. |
| `401` | `UNAUTHORIZED` | Thiếu hoặc sai `Authorization: Bearer ...`. |
| `403` | `FORBIDDEN` | Không đủ quyền truy cập. |
| `404` | `SESSION_NOT_FOUND` | `sessionId` không tồn tại / đã hết hạn TTL/Idle, hoặc `cardId` chưa có snapshot `.enc`. |
| `409` | `SESSION_BUSY` | Session đang xử lý APDU khác. BE cần hàng đợi (queue/mutex) theo `sessionId`. |
| `409` | `INVALID_SESSION_STATE` | Gọi sai thứ tự vòng đời (vd: gửi APDU khi chưa `install`, hoặc `install` lại khi đã cài). |
| `413` | `APDU_TOO_LARGE` | Command vượt `65535` bytes. |
| `422` | `INVALID_APDU` | HEX không hợp lệ, độ dài lẻ, hoặc `< 4` bytes. |
| `429` | `SESSION_LIMIT_EXCEEDED` | Vượt `100` session đồng thời; cần đóng các session không dùng bằng `DELETE`. |
| `500` | `SIMULATOR_INTERNAL_ERROR` | Lỗi nội bộ `jCardSim` hoặc lỗi giải mã/ghi snapshot. |
| `503` | `SIMULATOR_UNAVAILABLE` | Dịch vụ simulator tạm thời không sẵn sàng. |

### 4.2. Status Words (`statusWord` trong tầng Applet)
| `statusWord` | Hằng số | Ý nghĩa & Hành động đề xuất cho BE |
| :---: | :--- | :--- |
| `9000` | `SW_SUCCESS` | Thực thi thành công. |
| `63Cx` | — | Sai PIN, còn `x` lần thử (`63C2` = còn 2, `63C1` = còn 1). |
| `6982` | `SW_SECURITY_STATUS_NOT_SATISFIED` | Chưa xác thực PIN (`VERIFY_PIN`). Yêu cầu người dùng nhập PIN. |
| `6983` | `SW_AUTH_BLOCKED` | PIN đã bị khóa (hết 3 lần thử sai). |
| `6A80` | `SW_WRONG_DATA` | Sai định dạng TLV, sai offset đọc, hoặc dữ liệu đầu vào không hợp lệ. |
| `6700` | `SW_WRONG_LENGTH` | Sai độ dài payload (vd: vượt `1024B` profile, vượt `15360B` ảnh, sai `116B` sign). |
| `6D00` | `SW_INS_NOT_SUPPORTED` | `INS` không được Applet hỗ trợ. |
| `6E00` | `SW_CLA_NOT_SUPPORTED` | `CLA` không hợp lệ (chỉ hỗ trợ `80`, và `90` cho chunk giữa của `SET_PROFILE`/`WRITE_PHOTO`). |
| `9A01` | `SW_CARD_NOT_INITIALIZED` | Thẻ chưa gọi `INITIALIZE_CARD`. |
| `9A02` | `SW_CARD_BLOCKED` | Thẻ đang ở trạng thái `BLOCKED`. |
| `9A03` | `SW_CARD_TERMINATED` | Thẻ đã `TERMINATED`. |
| `9A04` | `SW_KEY_PAIR_NOT_INIT` | Chưa gọi `GENERATE_KEY_PAIR`. |
| `9A05` | `SW_KEY_PAIR_ALREADY_INIT` | Cặp khóa đã được sinh trước đó. |
| `9A06` | `SW_INVALID_PIN_FORMAT` | PIN phải dài từ `4` đến `8` bytes. |
| `9A07` | `SW_INVALID_TRANSACTION_PAYLOAD` | Payload ký giao dịch khác `116` bytes hoặc sai `cardId`/`proto`. |
| `9A08` | `SW_COUNTER_OVERFLOW` | Tràn bộ đếm giao dịch 32-bit. |
| `9A09` | `SW_PROFILE_NOT_INIT` | Thẻ chưa có dữ liệu hồ sơ TLV. |
| `9A0B` | `SW_CARD_ALREADY_INIT` | Thẻ đã được `INITIALIZE_CARD` trước đó. |
| `9A0C` | `SW_PHOTO_NOT_INIT` | Thẻ chưa có dữ liệu ảnh. |

---

## 5. Đặc tả nhị phân APDU (`StudentCardApplet`)

### 5.1. Bảng tra cứu 17 lệnh APDU
| Nhóm | Tên lệnh | CLA INS P1 P2 | `Data` gửi vào | `Data` trả về (+ `9000`) |
| :--- | :--- | :--- | :--- | :--- |
| **Lifecycle** | `SELECT` | `00 A4 04 00` | `<appletAid>` (`5–16B`) | *(Rỗng)* |
| **Card** | `INITIALIZE_CARD` | `80 10 00 00` | `01(1B) + cardId(16B) + stuIdLen(1B) + stuId(≤32B) + pinLen(1B) + pin(4–8B)` | *(Rỗng)* |
| **Card** | `GET_CARD_INFO` | `80 11 00 00` | *(Rỗng, Le=`00`)* | `01(1B) + state(1B) + cardId(16B) + stuIdLen(1B) + stuId + 01(1B)` |
| **Card** | `GET_CARD_STATUS` | `80 12 00 00` | *(Rỗng, Le=`06`)* | `state(1B) + pinBlocked(1B) + attempts(1B) + validated(1B) + keyInit(1B) + 00(1B)` |
| **PIN** | `VERIFY_PIN` | `80 20 00 00` | `pinLen(1B) + pin(4–8B)` | *(Rỗng)* |
| **PIN** | `CHANGE_PIN` | `80 21 00 00` | `oldLen(1B) + oldPin + newLen(1B) + newPin` | *(Rỗng)* |
| **PIN** | `GET_PIN_STATUS` | `80 22 00 00` | *(Rỗng, Le=`04`)* | `pinInit(1B) + validated(1B) + attempts(1B) + blocked(1B)` |
| **Crypto** | `GENERATE_KEY_PAIR` | `80 30 00 00` | *(Rỗng)* | *(Rỗng)* |
| **Crypto** | `GET_PUBLIC_KEY` | `80 31 00 00` | *(Rỗng, Le=`43`)* | `01(1B) + 41(1B) + 04\|\|X(32B)\|\|Y(32B)` (`67B`) |
| **Crypto** | `GET_COUNTER` | `80 32 00 00` | *(Rỗng, Le=`04`)* | `counter(4B unsigned big-endian)` |
| **Profile** | `SET_PROFILE` *(cần PIN)* | `90/80 40 00 00` | `01(1B) + [tag(1B) + len(1B) + UTF-8]*` (`≤ 1024B`, chunk `≤ 200B`) | *(Rỗng)* |
| **Profile** | `GET_PROFILE` *(không cần PIN)* | `80 41 P1 P2` | *(Rỗng, `P1 P2` = offset 16-bit, Le=`C8`/`00`)* | Tối đa `200B`/lần |
| **Photo** | `WRITE_PHOTO` *(cần PIN)* | `90/80 42 P1 P2` | Chunk JPEG tại offset `P1 P2` (`≤ 15360B`, chunk `≤ 250B`, `P1P2=0000` reset ảnh cũ) | *(Rỗng)* |
| **Photo** | `READ_PHOTO` *(không cần PIN)* | `80 43 P1 P2` | *(Rỗng, `P1 P2` = offset 16-bit, Le=`FA`/`00`)* | Tối đa `250B`/lần |
| **Photo** | `GET_PHOTO_INFO` *(không cần PIN)* | `80 44 00 00` | *(Rỗng, Le=`02`)* | `photoLength(2B unsigned big-endian)` |
| **Photo** | `CLEAR_PHOTO` *(cần PIN)* | `80 45 00 00` | *(Rỗng)* | *(Rỗng)* |
| **Sign** | `SIGN_TRANSACTION` | `80 50 00 00` | `proto(1B)+payId(16B)+cardId(16B)+amount(8B)+currency(3B)+merchantHash(32B)+challenge(32B)+expiresAt(8B)` (`116B`) | `counter(4B) + 40(1B) + R(32B)\|\|S(32B)` (`69B`) |

### 5.2. Quy ước TLV Profile (`Version = 0x01`)
Cấu trúc: `[0x01] + [Tag (1B) | Length (1B, max 255) | Value (UTF-8)]*` (tổng ≤ `1024` bytes).

| Tag | Tên trường | Tag | Tên trường |
| :---: | :--- | :---: | :--- |
| `0x01` | `studentCode` | `0x05` | `major` |
| `0x02` | `fullName` | `0x06` | `className` |
| `0x03` | `email` | `0x07` | `academicYear` |
| `0x04` | `faculty` | | |

---

## 6. Reference Snippets cho NestJS / Node.js

### 6.1. Verify chữ ký `SIGN_TRANSACTION`
```ts
import * as crypto from 'node:crypto';

export function verifyTransactionSignature(
  uncompressedPubKey65B: Buffer, // 04 || X(32B) || Y(32B)
  rawPayload116B: Buffer,
  signResponse69B: Buffer,       // counter(4B) + 0x40(1B) + R||S(64B)
): boolean {
  const counter4B = signResponse69B.subarray(0, 4);
  const sigLen = signResponse69B[4]; // 0x40 = 64
  const signature64B = signResponse69B.subarray(5, 5 + sigLen);

  // Ghép SPKI DER header cho P-256 uncompressed key (26 bytes prefix + 65 bytes key)
  const spkiPrefix = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');
  const publicKey = crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, uncompressedPubKey65B]),
    format: 'der',
    type: 'spki',
  });

  const signedData120B = Buffer.concat([rawPayload116B, counter4B]);
  return crypto.verify('sha256', signedData120B, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature64B);
}
```

### 6.2. Build chuỗi APDU Chunking cho `WRITE_PHOTO`
```ts
export function buildWritePhotoApdus(jpegBuffer: Buffer): string[] {
  const CHUNK_SIZE = 250;
  const commands: string[] = [];
  for (let offset = 0; offset < jpegBuffer.length; offset += CHUNK_SIZE) {
    const chunk = jpegBuffer.subarray(offset, offset + CHUNK_SIZE);
    const isLast = offset + chunk.length >= jpegBuffer.length;
    const cla = isLast ? 0x80 : 0x90;
    const p1 = (offset >> 8) & 0xff;
    const p2 = offset & 0xff;
    const header = Buffer.from([cla, 0x42, p1, p2, chunk.length]);
    commands.push(Buffer.concat([header, chunk]).toString('hex').toUpperCase());
  }
  return commands;
}
```
