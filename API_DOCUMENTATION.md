# Smart Card Simulator Service — API Documentation

Tài liệu tích hợp REST API dành cho **Backend (NestJS)** / **Client** kết nối với **Java Card Simulator Service (`jCardSim`)**.

---

## 1. Thông tin kết nối chung

- **Base URL (Local):** `http://localhost:8080`
- **Base URL (Docker nội bộ):** `http://simulator:8080`
- **Content-Type:** `application/json`
- **Applet AID mặc định:** `A00000000101`

### Xác thực (Service-to-Service Auth)
Mọi request tới `/api/v1/simulators/**` bắt buộc phải kèm header:

```http
Authorization: Bearer dev-simulator-secret-token-12345
```
*(Giá trị token lấy từ biến môi trường `SIMULATOR_SERVICE_TOKEN` khi deploy; endpoint `GET /actuator/health` không cần token).*

### Cách khởi động Simulator Service (Local)
```powershell
& "C:\Users\ASUS\.tools\apache-maven-3.9.9\bin\mvn.cmd" -o -f "smart-card-simulator\pom.xml" spring-boot:run -pl simulator-service
```

### Lưu trữ trạng thái Applet tại Local (AES-256-GCM)
- Khi tạo session kèm `cardId`, Simulator tự động lưu snapshot đã mã hóa AES-256-GCM của Applet vào `./simulator-data/cards/<cardId>.enc` sau các lệnh thay đổi trạng thái (`INITIALIZE_CARD`, `VERIFY_PIN`, `CHANGE_PIN`, `GENERATE_KEY_PAIR`, `SET_PROFILE` gói cuối, `SIGN_TRANSACTION`).
- Nếu Simulator restart và bạn gọi lại `POST /api/v1/simulators` với cùng `cardId`, session mới tự khôi phục trạng thái `APPLET_INSTALLED` cùng đầy đủ khóa ECDSA, PIN, số lần thử còn lại, `transactionCounter` và hồ sơ TLV.
- Biến môi trường cấu hình: `SIMULATOR_STORAGE_ENABLED` (`true`), `SIMULATOR_STORAGE_DIR` (`./simulator-data/cards`), `SIMULATOR_MASTER_KEY` (Base64 32 bytes). Gọi `POST .../reset` với `mode: "RECREATE"` sẽ xóa snapshot cũ để tạo lại thẻ trắng.

---

## 2. Cấu trúc Response chuẩn

### Thành công
```json
{
  "success": true,
  "data": { ... }
}
```

### Lỗi tầng HTTP / Simulator
```json
{
  "success": false,
  "error": {
    "code": "SESSION_NOT_FOUND",
    "message": "Simulator session does not exist: sim_xxx",
    "details": null
  }
}
```

> **Lưu ý quan trọng khi tích hợp APDU:**
> - **HTTP `200 OK`** chỉ có nghĩa Simulator đã chuyển lệnh vào thẻ thành công.
> - Kết quả thực thi bên trong Java Card nằm ở trường **`statusWord`** (ví dụ: `9000` = thành công, `63C2` = sai PIN còn 2 lần, `6983` = khóa PIN). Backend phải tự đọc `statusWord` để xử lý nghiệp vụ.

---

## 3. Chi tiết các Endpoint

### 3.1. Health Check
- **Endpoint:** `GET /actuator/health`
- **Auth:** Không cần
- **Response `200 OK`:**
```json
{
  "status": "UP"
}
```

---

### 3.2. Tạo Session thẻ ảo mới
- **Endpoint:** `POST /api/v1/simulators`
- **Request Body:**
```json
{
  "cardId": "7ccf6e11-0a41-42b9-9a23-123456789abc",
  "profile": "STUDENT_CARD_V1",
  "metadata": {
    "environment": "development"
  }
}
```
  - `profile` *(bắt buộc)*: Tên cấu hình thẻ.
  - `cardId`, `metadata` *(tùy chọn)*.

- **Response `201 Created`:**
```json
{
  "success": true,
  "data": {
    "sessionId": "sim_e8aebc945c10",
    "cardId": "7ccf6e11-0a41-42b9-9a23-123456789abc",
    "status": "READY",
    "createdAt": "2026-11-28T10:00:00Z",
    "expiresAt": "2026-11-28T10:30:00Z"
  }
}
```

---

### 3.3. Cài đặt Applet vào thẻ ảo
Chỉ gọi được khi session đang ở trạng thái `READY`.

- **Endpoint:** `POST /api/v1/simulators/{sessionId}/applet/install`
- **Request Body:**
```json
{
  "appletAid": "A00000000101",
  "packageAid": "A000000001",
  "installParameters": ""
}
```
  - `appletAid` *(bắt buộc)*: Chuỗi HEX chuẩn Java Card AID / ISO 7816-5 (độ dài chẵn 5–16 bytes / 10–32 ký tự HEX, ký tự đầu của RID thuộc `A`, `D`, `E`, hoặc `F`, ví dụ `A00000000101` hoặc `F05353430101`).
  - `packageAid`, `installParameters` *(tùy chọn, HEX string nếu có)*.

- **Response `200 OK`:**
```json
{
  "success": true,
  "data": {
    "sessionId": "sim_e8aebc945c10",
    "status": "APPLET_INSTALLED",
    "appletAid": "A00000000101",
    "installedAt": "2026-11-28T10:00:05Z"
  }
}
```

---

### 3.4. Gửi lệnh APDU (Transmit APDU)
Session phải ở trạng thái `APPLET_INSTALLED` hoặc `ACTIVE`.

- **Endpoint:** `POST /api/v1/simulators/{sessionId}/apdu`
- **Request Body:**
```json
{
  "command": "00A4040006A00000000101"
}
```
  - `command` *(bắt buộc)*: Chuỗi HEX viết liền (chỉ gồm `0-9A-Fa-f`, độ dài chẵn, tối thiểu 8 ký tự / 4 bytes).

- **Response `200 OK` (Ví dụ SELECT Applet thành công):**
```json
{
  "success": true,
  "data": {
    "sessionId": "sim_e8aebc945c10",
    "command": "00A4040006A00000000101",
    "response": "9000",
    "data": "",
    "sw1": "90",
    "sw2": "00",
    "statusWord": "9000",
    "executionTimeMs": 2
  }
}
```

- **Response `200 OK` (Ví dụ VERIFY_PIN sai còn 2 lần):**
```json
{
  "success": true,
  "data": {
    "sessionId": "sim_e8aebc945c10",
    "command": "80200000050439393939",
    "response": "63C2",
    "data": "",
    "sw1": "63",
    "sw2": "C2",
    "statusWord": "63C2",
    "executionTimeMs": 1
  }
}
```

---

### 3.5. Kiểm tra trạng thái Session
- **Endpoint:** `GET /api/v1/simulators/{sessionId}/status`
- **Response `200 OK`:**
```json
{
  "success": true,
  "data": {
    "sessionId": "sim_e8aebc945c10",
    "cardId": "7ccf6e11-0a41-42b9-9a23-123456789abc",
    "status": "ACTIVE",
    "applet": {
      "installed": true,
      "selected": true,
      "aid": "A00000000101"
    },
    "createdAt": "2026-11-28T10:00:00Z",
    "lastActivityAt": "2026-11-28T10:01:00Z",
    "expiresAt": "2026-11-28T10:30:00Z"
  }
}
```

---

### 3.6. Reset Simulator Session
- **Endpoint:** `POST /api/v1/simulators/{sessionId}/reset`
- **Request Body:**
```json
{
  "mode": "RESET_CARD"
}
```
  - `RESET_CARD`: Reset trạng thái thẻ ảo (xóa trạng thái PIN validated, bỏ select Applet; giữ dữ liệu đã ghi). Trạng thái chuyển về `APPLET_INSTALLED` (hoặc `READY`).
  - `RECREATE`: Hủy runtime cũ và tạo lại thẻ trắng mới hoàn toàn. Trạng thái chuyển về `READY`.

- **Response `200 OK`:**
```json
{
  "success": true,
  "data": {
    "sessionId": "sim_e8aebc945c10",
    "status": "APPLET_INSTALLED",
    "resetMode": "RESET_CARD",
    "resetAt": "2026-11-28T10:05:00Z"
  }
}
```

---

### 3.7. Hủy Session (Terminate)
Hỗ trợ idempotent (gọi xóa session không còn tồn tại vẫn trả về thành công).

- **Endpoint:** `DELETE /api/v1/simulators/{sessionId}`
- **Response `200 OK`:**
```json
{
  "success": true,
  "data": {
    "sessionId": "sim_e8aebc945c10",
    "status": "TERMINATED",
    "terminatedAt": "2026-11-28T10:10:00Z"
  }
}
```

---

## 4. Bảng mã lỗi HTTP (Error Codes)

| HTTP Status | Error Code | Ý nghĩa |
| :---: | :--- | :--- |
| `400` | `INVALID_REQUEST` | Thiếu field bắt buộc hoặc JSON sai cấu trúc |
| `401` | `UNAUTHORIZED` | Thiếu hoặc sai `Bearer` token |
| `404` | `SESSION_NOT_FOUND` | Session không tồn tại hoặc đã hết hạn (hoặc Simulator vừa restart) |
| `409` | `SESSION_BUSY` | Session đang xử lý một lệnh APDU khác cùng lúc |
| `409` | `INVALID_SESSION_STATE` | Gọi thao tác không hợp lệ với trạng thái hiện tại |
| `413` | `APDU_TOO_LARGE` | APDU vượt quá giới hạn `65535` bytes |
| `422` | `INVALID_APDU` | Chuỗi APDU không phải HEX hợp lệ, độ dài lẻ, hoặc < 4 bytes |
| `429` | `SESSION_LIMIT_EXCEEDED` | Vượt giới hạn `100` session đồng thời |
| `500` | `SIMULATOR_INTERNAL_ERROR` | Lỗi nội bộ runtime `jCardSim` |

---

## 5. Tài liệu tra cứu nhanh bộ lệnh APDU của `StudentCardApplet`

Thứ tự chuẩn cho một thẻ mới: `SELECT` $\rightarrow$ `INITIALIZE_CARD` $\rightarrow$ `GENERATE_KEY_PAIR` $\rightarrow$ `GET_PUBLIC_KEY` $\rightarrow$ `VERIFY_PIN` $\rightarrow$ `SIGN_TRANSACTION`.

| Bước | Tên lệnh | CLA INS P1 P2 | Dữ liệu vào (`Data`) | Dữ liệu ra (`data` + `SW`) |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **SELECT Applet** | `00 A4 04 00` | `06 A00000000101` | `9000` |
| **2** | **INITIALIZE_CARD** | `80 10 00 00` | `protoVer(1B) + cardId(16B) + stuIdLen(1B) + stuId + pinLen(1B) + pin` | `9000` |
| **3** | **GET_CARD_INFO** | `80 11 00 00` | *(Rỗng, Le=`00`)* | `protoVer(1B) + state(1B) + cardId(16B) + stuIdLen(1B) + stuId + credVer(1B)` + `9000` |
| **4** | **GET_CARD_STATUS** | `80 12 00 00` | *(Rỗng, Le=`06`)* | `state(1B) + pinBlocked(1B) + attempts(1B) + validated(1B) + keyInit(1B) + profileInit(1B)` + `9000` |
| **5** | **VERIFY_PIN** | `80 20 00 00` | `pinLen(1B) + pin` (4–8 bytes ASCII) | `9000` (đúng) / `63Cx` (sai còn `x` lần) / `6983` (khóa) |
| **6** | **CHANGE_PIN** | `80 21 00 00` | `oldLen(1B) + oldPin + newLen(1B) + newPin` | `9000` |
| **7** | **GET_PIN_STATUS** | `80 22 00 00` | *(Rỗng, Le=`04`)* | `pinInit(1B) + validated(1B) + attempts(1B) + blocked(1B)` + `9000` |
| **8** | **GENERATE_KEY_PAIR** | `80 30 00 00` | *(Rỗng)* | `9000` (sinh ECDSA secp256r1) |
| **9** | **GET_PUBLIC_KEY** | `80 31 00 00` | *(Rỗng, Le=`43`)* | `01(Alg) + 41(65B) + 04||X(32B)||Y(32B)` + `9000` |
| **10** | **GET_COUNTER** | `80 32 00 00` | *(Rỗng, Le=`04`)* | `counter(4B unsigned big-endian)` + `9000` |
| **11** | **SET_PROFILE (TLV)** | `80 40 00 00` / `90 40 00 00` | `version(1B=01) + [tag(1B) + len(1B) + UTF-8 value]*` (tối đa **1024B**; hỗ trợ chunking `200B/gói` dùng `CLA=90` cho gói giữa và `CLA=80` cho gói cuối) | `9000` / `6982` / `6A80` |
| **12** | **GET_PROFILE (TLV)** | `80 41 P1 P2` | *(Rỗng, `P1 P2` = 16-bit offset, `Le`=`C8` hoặc `00`)* | Tối đa `200B`/lần (`version(1B=01) + TLV...`) + `9000` / `6982` / `9A09` |
| **13** | **WRITE_PHOTO** | `80 42 P1 P2` / `90 42 P1 P2` | Chunk ảnh JPEG tại 16-bit offset `P1 P2` (tối đa **15360B**; dùng `CLA=90` cho gói giữa, `CLA=80` cho gói cuối để persist; `P1 P2=0000` tự reset độ dài ảnh cũ) | `9000` / `6982` / `6700` |
| **14** | **READ_PHOTO** | `80 43 P1 P2` | *(Rỗng, `P1 P2` = 16-bit offset, `Le`=`FA` (250) hoặc `00`)* | Tối đa `250B`/lần dữ liệu ảnh + `9000` / `6982` / `6A80` / `9A0C` |
| **15** | **GET_PHOTO_INFO** | `80 44 00 00` | *(Rỗng, `Le`=`02`)* | `photoLength(2B unsigned big-endian)` + `9000` / `6982` |
| **16** | **CLEAR_PHOTO** | `80 45 00 00` | *(Rỗng)* | `9000` / `6982` |
| **17** | **SIGN_TRANSACTION** | `80 50 00 00` | **116 bytes:** `proto(1B) + payId(16B) + cardId(16B) + amount(8B) + currency(3B) + merchantHash(32B) + challenge(32B) + expiresAt(8B)` | `counter(4B) + 40(64B) + R(32B)||S(32B)` + `9000` |

> **Quy ước Tag TLV cho `SET_PROFILE` / `GET_PROFILE` (Version `0x01`):**
> `0x01`=`studentCode`, `0x02`=`fullName`, `0x03`=`email`, `0x04`=`faculty`, `0x05`=`major`, `0x06`=`className`, `0x07`=`academicYear`.

### Lưu ý khi Backend Verify Chữ Ký (`SIGN_TRANSACTION`)
1. **Dữ liệu đem đi verify (120 bytes):** Ghép nguyên 116 bytes đã gửi vào thẻ + 4 bytes `counter` mà thẻ vừa trả về ở cuối.
2. **Public Key (65 bytes):** Lấy 65 bytes bắt đầu từ `04...` (bỏ 2 byte đầu `01 41`), chuyển đổi sang định dạng SPKI/PEM để dùng với `crypto` của Node.js.
3. **Signature (64 bytes):** Thẻ trả về chuẩn phẳng **IEEE P1363 (`R || S`)**, không phải DER. Trong Node.js `crypto.verify()`, truyền thêm tùy chọn `dsaEncoding: 'ieee-p1363'`.

---

## 6. Kịch bản chạy thử nhanh bằng PowerShell / cURL

```bash
# 1. Tạo session
curl -X POST http://localhost:8080/api/v1/simulators \
  -H "Authorization: Bearer dev-simulator-secret-token-12345" \
  -H "Content-Type: application/json" \
  -d '{"cardId":"card_001","profile":"STUDENT_CARD_V1"}'

# 2. Thay <SESSION_ID> bằng sessionId nhận được ở bước 1 để cài Applet
curl -X POST http://localhost:8080/api/v1/simulators/<SESSION_ID>/applet/install \
  -H "Authorization: Bearer dev-simulator-secret-token-12345" \
  -H "Content-Type: application/json" \
  -d '{"appletAid":"A00000000101"}'

# 3. Select Applet
curl -X POST http://localhost:8080/api/v1/simulators/<SESSION_ID>/apdu \
  -H "Authorization: Bearer dev-simulator-secret-token-12345" \
  -H "Content-Type: application/json" \
  -d '{"command":"00A4040006A00000000101"}'

# 4. Initialize Card (CardId 16B, StudentId: SV001, PIN: 1234)
curl -X POST http://localhost:8080/api/v1/simulators/<SESSION_ID>/apdu \
  -H "Authorization: Bearer dev-simulator-secret-token-12345" \
  -H "Content-Type: application/json" \
  -d '{"command":"801000001C010102030405060708090A0B0C0D0E0F100553563030310431323334"}'
```
