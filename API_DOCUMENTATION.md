# Smart Card Simulator Service — Backend Integration Specification (v2.0)

**Version:** `2.0.0`  
**Target Consumer:** Backend Service (NestJS / Go / TypeScript)  
**Runtime:** Java 21 / Spring Boot `3.3.5` / `jCardSim 3.0.5.11`

---

## 1. Tổng quan & Quy ước kết nối

### 1.1. Endpoint & Authentication 2 lớp
Mọi request gọi vào `/api/v1/simulators/**` và `/actuator/metrics/**` đều đi qua **3 lớp bảo vệ**:
1. **Rate Limiter (`RateLimitFilter`):** Mặc định `100 req/s` (`SIMULATOR_RATE_LIMIT_PER_SECOND`). Vượt ngưỡng trả `429 RATE_LIMIT_EXCEEDED`.
2. **Tầng 1 — Service Authentication (`Authorization`):** Chỉ hệ thống Backend sở hữu `SIMULATOR_SERVICE_TOKEN` mới được phép truy cập Simulator (`401 UNAUTHORIZED` nếu thiếu/sai).
3. **Tầng 2 — Internal Scoped JWT (`X-Internal-Token`):** JWT ngắn hạn ký bằng **HS256** với `SIMULATOR_JWT_SECRET`, chứa `exp` và `scopes` (hoặc `role: "ADMIN"`). Thiếu hoặc hết hạn → `401 UNAUTHORIZED`; không đủ scope → `403 FORBIDDEN`.

| Tham số | Giá trị mặc định (Dev) | Biến môi trường | Ghi chú |
| :--- | :--- | :--- | :--- |
| **Base URL** | `http://localhost:8080` *(hoặc `:8081`)* | `SERVER_PORT` | Docker nội bộ: `http://simulator:8080` |
| **Content-Type** | `application/json` | — | Bắt buộc cho mọi `POST` request |
| **Header 1 (BE Gate)** | `Authorization: Bearer <token>` | `SIMULATOR_SERVICE_TOKEN` | Dev: `dev-simulator-secret-token-12345`. Miễn cho `/actuator/health`, `/actuator/info`. |
| **Header 2 (Scope JWT)** | `X-Internal-Token: <hs256_jwt>` | `SIMULATOR_JWT_SECRET` | Dev: `dev-simulator-internal-jwt-secret-32bytes`. Bật/tắt qua `SIMULATOR_JWT_REQUIRED` (mặc định `true`). |
| **Master Key (.enc)** | Base64 32-byte AES key | `SIMULATOR_MASTER_KEY` | Mã hóa AES-256-GCM cho snapshot trên đĩa (`SIMULATOR_STORAGE_DIR`). |

### 1.2. Bảng phân quyền theo Scope (`X-Internal-Token`)
| Scope | API / Lệnh APDU được phép |
| :--- | :--- |
| `card:use` | `POST /api/v1/simulators`, `GET /{id}/status`, `DELETE /{id}`, `POST /{id}/reset` (`RESET_CARD`), và các APDU thường (`SELECT`, `0x11`, `0x12`, `0x20`, `0x21`, `0x22`, `0x31`, `0x32`, `0x33`, `0x34`, `0x40`–`0x45`, `0x50`, `0x51`). |
| `card:provision` | `POST /{id}/applet/install`, APDU `INITIALIZE_CARD` (`0x10`), `GENERATE_KEY_PAIR` (`0x30`), `GENERATE_RSA_KEY_PAIR` (`0x35`). |
| `card:admin` | `POST /{id}/reset` (`RECREATE`), APDU `BLOCK_CARD` (`0x60`), `UNBLOCK_CARD` (`0x61` — cả `P1=00` và `P1=01`), `TERMINATE_CARD` (`0x62`). |
| `system:read` | `GET /api/v1/simulators`, `GET /{id}/card`, `GET /cards/{cardId}`, `GET /actuator/metrics/**`. |

> Nếu payload JWT có `"role": "ADMIN"`, Simulator tự động cấp đủ cả 4 scope trên.

### 1.3. Ràng buộc vận hành (SLA & Constraints)
- **Session Timeout:** Absolute TTL `30 phút`; **Idle Timeout `1 phút`** không có lệnh; Background `@Scheduled` dọn dẹp mỗi **`15 giây`**.
- **Số session đồng thời tối đa:** `100` (`429 SESSION_LIMIT_EXCEEDED`).
- **Concurrency trên mỗi Session:** Khóa tuần tự theo `sessionId`. Gửi song song trên cùng `sessionId` → `409 SESSION_BUSY`.
- **APDU Execution Timeout:** `5000 ms` (`simulator.apdu.execution-timeout-ms`). Quá hạn → `503 SIMULATOR_UNAVAILABLE`.
- **APDU Payload:** Tối đa `65535 bytes` (`413 APDU_TOO_LARGE`). HEX viết liền `[0-9A-Fa-f]+`, độ dài chẵn, tối thiểu `8` ký tự (`4` bytes).
- **Bảo mật dữ liệu 2 lớp:**
  - *Trong Applet (RAM thẻ ảo):* Hồ sơ TLV (`SET_PROFILE`) được mã hóa **AES-128-CBC + PKCS#7 + IV ngẫu nhiên 16B + SHA-256 Encrypt-then-MAC** (`CryptoManager`).
  - *Trên ổ đĩa Simulator:* Toàn bộ `CardSnapshot` được mã hóa **AES-256-GCM** (gắn AAD theo `cardId`) lưu tại `./simulator-data/cards/<cardId>.enc`. Tự động khôi phục khi gọi lại `POST /api/v1/simulators` với cùng `cardId`.
- **Logging:** Xuất log dạng **Structured JSON** (`timestamp`, `level`, `service`, `thread`, `logger`, `message`), không ghi PIN hay private key.

### 1.4. Envelope Response chuẩn (TypeScript)
```ts
export interface SimulatorApiResponse<T> {
  success: boolean;
  data?: T;
  error?: {
    code: string;
    message: string;
    details: unknown | null;
  };
}
```

> **Nguyên tắc kiểm tra lỗi 2 tầng:**
> 1. **HTTP (`success: false`):** Lỗi mạng, xác thực (`401`/`403`), rate limit (`429`), session hết hạn (`404`), session bận (`409`), timeout (`503`), APDU sai HEX (`422`).
> 2. **Java Card (`success: true`, HTTP `200`):** Bắt buộc kiểm tra `data.statusWord` (`"9000"` = thành công; mọi mã khác như `"63C2"`, `"6982"`, `"6983"`, `"9A08"` là lỗi nghiệp vụ từ trong thẻ).

---

## 2. Đặc tả REST API Reference

### 2.1. Health, Info & Metrics
- `GET /actuator/health` *(No Auth)* → `{"status":"UP"}`
- `GET /actuator/info` *(No Auth)* → thông tin ứng dụng
- `GET /actuator/metrics/{metricName}` *(Scope: `system:read`)*
  - Các metric tùy chỉnh: `simulator.active_sessions`, `simulator.total_sessions_created`, `simulator.session_expired_total`, `simulator.session_creation_failures`, `simulator.apdu_requests_total`, `simulator.apdu_execution_duration`, `simulator.apdu_errors_total`, `simulator.errors_total`.

### 2.2. Liệt kê Session & Thẻ đã lưu
- `GET /api/v1/simulators` *(Scope: `system:read`)*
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
        "createdAt": "2026-12-05T10:00:00Z",
        "lastActivityAt": "2026-12-05T10:00:30Z",
        "expiresAt": "2026-12-05T10:30:00Z"
      }
    ],
    "savedCardIds": ["7ccf6e11-0a41-42b9-9a23-123456789abc"]
  }
}
```

### 2.3. Tạo / Khôi phục Session
- `POST /api/v1/simulators` *(Scope: `card:use`)*
- **Body:** `{ "cardId": "<optional, [A-Za-z0-9._-]>", "profile": "STUDENT_CARD_V1", "metadata": {} }`
- **Response `201 Created`:** Nếu `cardId` chưa có `.enc` → `status: "READY"`. Nếu `cardId` đã có `.enc` → Simulator tự giải mã khôi phục về `status: "APPLET_INSTALLED"`.

### 2.4. Cài đặt Applet
- `POST /api/v1/simulators/{sessionId}/applet/install` *(Scope: `card:provision`, session phải `READY`)*
- **Body:** `{ "appletAid": "F05353430101", "packageAid": "...", "installParameters": "..." }`
  - `appletAid`: HEX chẵn `10–32` ký tự (`5–16` bytes), ký tự đầu `A|D|E|F`, khác all-zero.
- **Response `200 OK`:** `status: "APPLET_INSTALLED"`.

### 2.5. Truyền lệnh APDU
- `POST /api/v1/simulators/{sessionId}/apdu` *(Scope phụ thuộc `INS`: `card:use` / `card:provision` / `card:admin`)*
- **Body:** `{ "command": "<HEX string>" }`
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

### 2.6. Xem trạng thái Session
- `GET /api/v1/simulators/{sessionId}/status` *(Scope: `card:use`)*

### 2.7. Inspect chi tiết dữ liệu thẻ (Admin/Debug)
- `GET /api/v1/simulators/{sessionId}/card` *(Scope: `system:read`)*
- `GET /api/v1/simulators/cards/{cardId}` *(Scope: `system:read`)*
- Trả về `cardId`, `appletAid`, `cardState`, `cardIdHex`, `studentId`, `pinInitialized`, `pinTriesRemaining`, `keyGenerated`, `publicKeyHex`, `transactionCounter`, `profileBytes`, `profile`, `photoBytes`, `photoBase64`.
- *Tuyệt đối không xuất `pinBytes` hay `privateKeyS`.*

### 2.8. Reset Session
- `POST /api/v1/simulators/{sessionId}/reset`
- **Body:**
  - `{ "mode": "RESET_CARD" }` *(Scope: `card:use`)*: Reset runtime thẻ (xóa PIN validated, bỏ select Applet; **giữ nguyên** dữ liệu đã lưu).
  - `{ "mode": "RECREATE" }` *(Scope: `card:admin`)*: Hủy runtime cũ, **xóa file `.enc` trên đĩa** và tạo lại thẻ trắng (`READY`).

### 2.9. Hủy Session (Idempotent)
- `DELETE /api/v1/simulators/{sessionId}` *(Scope: `card:use`)* → `status: "TERMINATED"` (dữ liệu `.enc` trên đĩa vẫn được giữ nguyên).

---

## 3. Bảng mã lỗi HTTP & Java Card Status Words

### 3.1. HTTP Error Codes
| HTTP | `error.code` | Nguyên nhân & Cách BE xử lý |
| :---: | :--- | :--- |
| `400` | `INVALID_REQUEST` | JSON sai, thiếu field, `appletAid` sai chuẩn ISO 7816-5, hoặc `cardId` không hợp lệ. |
| `401` | `UNAUTHORIZED` | Thiếu/sai `Authorization: Bearer` hoặc `X-Internal-Token` thiếu/sai chữ ký/hết hạn `exp`. |
| `403` | `FORBIDDEN` | JWT không có đủ `scope` yêu cầu cho endpoint hoặc mã lệnh `INS`. |
| `404` | `SESSION_NOT_FOUND` | Session hết hạn (1p idle / 30p TTL / restart) hoặc `cardId` chưa có `.enc`. |
| `409` | `SESSION_BUSY` | Session đang xử lý APDU khác → BE phải dùng queue/mutex theo `sessionId`. |
| `409` | `INVALID_SESSION_STATE` | Gọi sai thứ tự vòng đời (vd: gửi APDU khi chưa `install`). |
| `413` | `APDU_TOO_LARGE` | Command vượt `65535` bytes. |
| `422` | `INVALID_APDU` | HEX không hợp lệ, độ dài lẻ, hoặc `< 4` bytes. |
| `429` | `SESSION_LIMIT_EXCEEDED` | Vượt `100` session đồng thời → đóng session không dùng bằng `DELETE`. |
| `429` | `RATE_LIMIT_EXCEEDED` | Vượt giới hạn request/giây (`SIMULATOR_RATE_LIMIT_PER_SECOND`). |
| `500` | `SIMULATOR_INTERNAL_ERROR` | Lỗi nội bộ `jCardSim` hoặc lỗi mã hóa/giải mã snapshot. |
| `503` | `SIMULATOR_UNAVAILABLE` | Thực thi APDU quá timeout (`5000ms`) hoặc runtime chưa sẵn sàng. |

### 3.2. Java Card Status Words (`data.statusWord`)
| `SW` | Hằng số | Ý nghĩa & Hành động cho BE |
| :---: | :--- | :--- |
| `9000` | `SW_SUCCESS` | Thành công. |
| `63Cx` | — | Sai PIN, còn `x` lần thử trên thẻ (`63C8`..`63C1`, tối đa `9` lần = 3 đợt × 3 lần). |
| `6700` | `SW_WRONG_LENGTH` | Sai độ dài dữ liệu (vượt `1024B` profile, vượt `15360B` ảnh...). |
| `6982` | `SW_SECURITY_STATUS_NOT_SATISFIED` | Chưa `VERIFY_PIN` trong phiên hiện tại. |
| `6983` | `SW_AUTH_BLOCKED` | PIN đã bị khóa cứng (hết `9` lần thử sai — chỉ Admin mở được bằng `UNBLOCK_CARD`). |
| `6985` | `SW_CONDITIONS_NOT_SATISFIED` | Điều kiện/trạng thái không hợp lệ (hoặc sai MAC giải mã profile AES). |
| `6A80` | `SW_WRONG_DATA` | Sai định dạng TLV, sai `P1/P2`, sai offset. |
| `6D00` | `SW_INS_NOT_SUPPORTED` | `INS` không hỗ trợ. |
| `6E00` | `SW_CLA_NOT_SUPPORTED` | `CLA` không hợp lệ (chỉ `80`, và `90` cho chaining `SET_PROFILE`/`WRITE_PHOTO`). |
| `9A01` | `SW_CARD_NOT_INITIALIZED` | Thẻ chưa `INITIALIZE_CARD`. |
| `9A02` | `SW_CARD_BLOCKED` | Thẻ đang `BLOCKED`. |
| `9A03` | `SW_CARD_TERMINATED` | Thẻ đã `TERMINATED`. |
| `9A04` | `SW_KEY_PAIR_NOT_INIT` | Chưa `GENERATE_KEY_PAIR`. |
| `9A05` | `SW_KEY_PAIR_ALREADY_INIT` | Cặp khóa đã tồn tại. |
| `9A06` | `SW_INVALID_PIN_FORMAT` | PIN không hợp lệ: bắt buộc đúng `6` chữ số `0–9`, không trùng PIN cũ, không yếu (`000000`, `111111`, `123456`, `654321`). |
| `9A07` | `SW_INVALID_TRANSACTION_PAYLOAD` | Payload ký khác `116` bytes. |
| `9A08` | `SW_COUNTER_OVERFLOW` | Tràn bộ đếm giao dịch 32-bit (`0xFFFFFFFF`), cần cấp thẻ mới. |
| `9A09` | `SW_PROFILE_NOT_INIT` | Thẻ chưa có hồ sơ TLV. |
| `9A0A` | `SW_UNSUPPORTED_CRYPTO` | Runtime không hỗ trợ thuật toán mật mã yêu cầu. |
| `9A0B` | `SW_CARD_ALREADY_INIT` | Thẻ đã `INITIALIZE_CARD` trước đó. |
| `9A0C` | `SW_PHOTO_NOT_INIT` | Thẻ chưa có dữ liệu ảnh. |
| `9A0D` | `SW_PIN_CHANGE_REQUIRED` | Bắt buộc đổi PIN mặc định lần đầu (`CHANGE_PIN`) trước khi ký giao dịch (`SIGN_TRANSACTION`). |
| `9A0E` | `SW_RSA_KEY_NOT_INIT` | Thẻ chưa có cặp khóa RSA (chưa `GENERATE_RSA_KEY_PAIR`). |
| `9A0F` | `SW_RSA_KEY_ALREADY_INIT` | Cặp khóa RSA đã được sinh trước đó (mỗi thẻ chỉ sinh 1 lần). |

---

## 4. Đặc tả 24 lệnh APDU (`StudentCardApplet`)

| Nhóm | Tên lệnh | CLA INS P1 P2 | Scope | Cần PIN | `Data` gửi vào | `Data` trả về (+ `9000`) |
| :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **Select** | `SELECT` | `00 A4 04 00` | `card:use` | Không | `<appletAid>` (`5–16B`) | *(Rỗng)* |
| **Card** | `INITIALIZE_CARD` | `80 10 00 00` | `card:provision` | Không | `01(1B)+cardId(16B)+stuLen(1B)+stuId(≤32B)+06(1B)+pin(6 digits)` | *(Rỗng)* |
| **Card** | `GET_CARD_INFO` | `80 11 00 00` | `card:use` | Không | *(Le=`00`)* | `01(1B)+state(1B)+cardId(16B)+stuLen(1B)+stuId+01(1B)` |
| **Card** | `GET_CARD_STATUS` | `80 12 00 00` | `card:use` | Không | *(Le=`06`)* | `state(1B)+pinBlocked(1B)+attempts(1B)+validated(1B)+keyInit(1B)+profileInit(1B)` |
| **Card** | `GET_CARD_CAPABILITIES` | `80 51 00 00` | `card:use` | Không | *(Le=`09`)* | `proto(1B)+ver(2B)+caps(2B: bit0=ECDSA, bit1=AES, bit2=SHA256, bit4=Counter, bit5=RSA-auth)+maxCmd(2B)+maxResp(2B)` |
| **PIN** | `VERIFY_PIN` | `80 20 00 00` | `card:use` | — | `06(1B)+pin(6 digits)` | *(Rỗng)* |
| **PIN** | `CHANGE_PIN` | `80 21 00 00` | `card:use` | PIN cũ | `oldLen(1B)+oldPin+newLen(1B)+newPin` | *(Rỗng)* |
| **PIN** | `GET_PIN_STATUS` | `80 22 00 00` | `card:use` | Không | *(Le=`05`)* | `pinInit(1B)+validated(1B)+attempts(1B)+blocked(1B)+mustChangePin(1B)` |
| **Crypto** | `GENERATE_KEY_PAIR` | `80 30 00 00` | `card:provision` | Không | *(Rỗng)* | *(Rỗng)* |
| **Crypto** | `GET_PUBLIC_KEY` | `80 31 00 00` | `card:use` | Không | *(Le=`43`)* | `01(1B)+41(1B)+04\|\|X(32B)\|\|Y(32B)` (`67B`) |
| **Crypto** | `GET_COUNTER` | `80 32 00 00` | `card:use` | Không | *(Le=`04`)* | `counter(4B unsigned big-endian)` |
| **Crypto (RSA auth)** | `GENERATE_RSA_KEY_PAIR` | `80 35 00 00` | `card:provision` | Không | *(Rỗng)* | *(Rỗng)* — sinh 1 lần/thẻ, gọi trong provisioning sau `GENERATE_KEY_PAIR` |
| **Crypto (RSA auth)** | `GET_RSA_PUBLIC_KEY` | `80 33 00 00` | `card:use` | Không | *(Le=`85`)* | `02(1B)+80(1B)+N(128B)+E(3B=65537)` (`133B`) — BE lưu modulus để verify |
| **Auth (RSA)** | `AUTHENTICATE_CARD` | `80 34 00 00` | `card:use` | Không | `challenge(16–200B, đề xuất 48B = 32B random + 16B cardId)` | `signature(128B)` — RSA-1024 SHA-256 PKCS#1 v1.5 trên challenge; BE verify bằng modulus đã lưu |
| **Profile** | `SET_PROFILE` | `90/80 40 00 00` | `card:use` | **Có** | `01(1B)+[tag(1B)+len(1B)+UTF8]*` (`≤1024B`, chunk `≤200B`; thẻ tự mã hóa AES) | *(Rỗng)* |
| **Profile** | `GET_PROFILE` | `80 41 P1 P2` | `card:use` | Không | *(`P1P2`=offset, Le=`C8`/`00`; thẻ tự giải mã AES)* | Tối đa `200B`/lần |
| **Photo** | `WRITE_PHOTO` | `90/80 42 P1 P2` | `card:use` | **Có** | Chunk JPEG tại offset `P1P2` (`≤15360B`, chunk `≤250B`, `0000` reset ảnh cũ) | *(Rỗng)* |
| **Photo** | `READ_PHOTO` | `80 43 P1 P2` | `card:use` | Không | *(`P1P2`=offset, Le=`FA`/`00`)* | Tối đa `250B`/lần |
| **Photo** | `GET_PHOTO_INFO` | `80 44 00 00` | `card:use` | Không | *(Le=`02`)* | `photoLength(2B unsigned big-endian)` |
| **Photo** | `CLEAR_PHOTO` | `80 45 00 00` | `card:use` | **Có** | *(Rỗng)* | *(Rỗng)* |
| **Sign** | `SIGN_TRANSACTION` | `80 50 00 00` | `card:use` | **Có** | `proto(1B)+payId(16B)+cardId(16B)+amount(8B)+currency(3B)+merchantHash(32B)+challenge(32B)+expiresAt(8B)` (`116B`) | `counter(4B)+40(1B)+R(32B)\|\|S(32B)` (`69B`) |
| **Admin** | `BLOCK_CARD` | `80 60 00 00` | `card:admin` | Không | *(Rỗng)* | *(Rỗng)* |
| **Admin** | `UNBLOCK_CARD` | `80 61 P1 00` | `card:admin` | Không | `P1=00` mở `BLOCKED`; `P1=01` mở lại cả `TERMINATED` | *(Rỗng)* |
| **Admin** | `TERMINATE_CARD` | `80 62 00 00` | `card:admin` | Không | *(Rỗng)* | *(Rỗng)* |

### Quy ước TLV Profile (`Version = 0x01`)
`[0x01] + [Tag(1B) | Length(1B, max 255) | Value(UTF-8)]*` (tổng ≤ `1024B`):
- `0x01` `studentCode` | `0x02` `fullName` | `0x03` `email` | `0x04` `faculty` | `0x05` `major` | `0x06` `className` | `0x07` `academicYear` | `0x08` `cardSerial` *(tùy chọn, serial thẻ vật lý)*

---

## 5. Reference Snippets cho Backend (Node.js / TypeScript)

### 5.1. Ký Internal Scoped JWT (`X-Internal-Token`)
```ts
import { createHmac } from 'node:crypto';

export function signInternalJwt(
  secret: string,
  sub: string,
  scopes: string[],
  role?: 'ADMIN' | 'STUDENT' | 'OPERATOR',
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

### 5.2. Verify chữ ký `SIGN_TRANSACTION` (120 bytes, ECDSA P-256)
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

### 5.3. Build chuỗi APDU Chunking (`WRITE_PHOTO` / `SET_PROFILE`)
```ts
export function buildWritePhotoApdus(jpegBuffer: Buffer): string[] {
  const CHUNK_SIZE = 250;
  const commands: string[] = [];
  for (let offset = 0; offset < jpegBuffer.length; offset += CHUNK_SIZE) {
    const chunk = jpegBuffer.subarray(offset, offset + CHUNK_SIZE);
    const isLast = offset + chunk.length >= jpegBuffer.length;
    const cla = isLast ? 0x80 : 0x90;
    const header = Buffer.from([cla, 0x42, (offset >> 8) & 0xff, offset & 0xff, chunk.length]);
    commands.push(Buffer.concat([header, chunk]).toString('hex').toUpperCase());
  }
  return commands;
}
```
