# Smart Card Simulator — Kiến trúc, Nghiệp vụ & Luồng Xử lý

Tài liệu này mô tả chi tiết **kiến trúc nội bộ, cơ chế bảo mật, vòng đời và toàn bộ luồng nghiệp vụ** của hệ thống **Smart Card Simulator** (`student-card-applet` + `simulator-service`).

---

## 1. Vai trò của Simulator trong toàn hệ thống

* **Simulator Service** là môi trường thực thi Java Card ảo (dựa trên `jCardSim 3.0.5.11`), đóng vai trò cầu nối REST/JSON giúp Backend giao tiếp APDU với `StudentCardApplet` mà không cần thẻ cứng.
* **Ranh giới trách nhiệm:**
  * **Simulator & Applet chịu trách nhiệm:** Quản lý PIN (`OwnerPIN`), sinh & bảo vệ Private Key ECDSA P-256, mã hóa hồ sơ trên thẻ (AES-128-CBC + SHA-256 MAC), tăng `transactionCounter`, ký giao dịch (`SIGN_TRANSACTION`), quản lý vòng đời trạng thái thẻ và lưu bền vững snapshot mã hóa (`.enc`).
  * **Simulator KHÔNG chịu trách nhiệm:** Quản lý tài khoản người dùng, số dư ví, sổ cái ledger, xác minh chữ ký hay quyết định thanh toán thành công (tất cả thuộc Backend).

---

## 2. Kiến trúc nội bộ 2 module

```mermaid
flowchart TB
    BE["Backend (NestJS / Go)"] -->|"HTTPS + Bearer Service Token + X-Internal-Token (JWT)"| RL["RateLimitFilter (100 req/s)"]
    RL --> AUTH["ServiceTokenAuthFilter + InternalJwtService (HS256 & Scopes)"]
    AUTH --> CTRL["SimulatorController (REST API + APDU Validation + INS Scope Check)"]
    CTRL --> SM["SessionManager (ExecutionLock + Metrics + Snapshot Trigger)"]
    SCH["SessionCleanupScheduler (@Scheduled 15s)"] --> SM
    SM --> REG["InMemorySessionRegistry (ConcurrentHashMap)"]
    SM --> STORE["LocalFileCardStateStore + CardSnapshotCrypto (AES-256-GCM .enc)"]
    SM --> ADP["JCardSimAdapter (ExecutorService Timeout 5000ms)"]
    ADP --> JCS["jCardSim CardSimulator"]

    subgraph Applet["StudentCardApplet (Modular Java Card Applet)"]
        JCS --> DISP["CommandDispatcher"]
        DISP --> H1["CardLifecycleHandler"]
        DISP --> H2["PinCommandHandler"]
        DISP --> H3["CryptoCommandHandler"]
        DISP --> H4["ProfileCommandHandler"]
        H1 & H2 & H3 & H4 --> CTX["AppletContext"]
        CTX --> M1["CardStateManager"]
        CTX --> M2["PinManager (OwnerPIN)"]
        CTX --> M3["KeyManager (ECDSA P-256)"]
        CTX --> M4["CounterManager (32-bit monotonic)"]
        CTX --> M5["SignatureManager (SHA256withECDSA -> R||S)"]
        CTX --> M6["CryptoManager (AES-128-CBC + SHA-256 MAC)"]
        CTX --> M7["StudentProfileManager (TLV + Photo)"]
    end
```

---

## 3. Cơ chế Bảo mật & Mã hóa 2 lớp

### 3.1. Bảo mật truy cập API (3 hàng rào)
1. **Rate Limiter (`RateLimitFilter`):** Giới hạn mặc định `100 req/s`, chặn flood request (`429 RATE_LIMIT_EXCEEDED`).
2. **Service Gate (`Authorization: Bearer <SIMULATOR_SERVICE_TOKEN>`):** Chỉ hệ thống BE sở hữu token dịch vụ mới vượt qua được cổng vào (`401 UNAUTHORIZED`).
3. **Scoped Internal JWT (`X-Internal-Token`):** JWT ngắn hạn ký **HS256** bởi BE bằng `SIMULATOR_JWT_SECRET`, phân quyền chi tiết đến từng route và từng mã lệnh `INS`:
   * `card:use` — Tạo/xem/đóng session, `RESET_CARD`, đọc thẻ, xác thực/đổi PIN, ghi/đọc profile & ảnh, ký giao dịch.
   * `card:provision` — Cài Applet, `INITIALIZE_CARD` (`0x10`), `GENERATE_KEY_PAIR` (`0x30`).
   * `card:admin` — `BLOCK_CARD` (`0x60`), `UNBLOCK_CARD` (`0x61` cả `P1=00/01`), `TERMINATE_CARD` (`0x62`), `RECREATE` (xóa `.enc`).
   * `system:read` — `GET /api/v1/simulators`, `GET .../card`, `GET .../cards/{cardId}`, `GET /actuator/metrics/**`.

### 3.2. Mã hóa dữ liệu lưu trữ (2 tầng độc lập)
1. **Trong bộ nhớ thẻ (`CryptoManager`):**
   * Khi gọi `SET_PROFILE` (`0x40`), `StudentProfileManager` kiểm tra định dạng TLV, sau đó gọi `CryptoManager` mã hóa **AES-128-CBC (PKCS#7) + IV ngẫu nhiên 16 bytes + SHA-256 Encrypt-then-MAC (32 bytes)** bằng cặp khóa sinh ngẫu nhiên nội bộ trên thẻ.
   * Khi gọi `GET_PROFILE` (`0x41`), thẻ xác minh MAC (so sánh hằng thời gian — phát hiện sửa đổi trả `6985`), giải mã vào buffer tạm, trả chunk dữ liệu và xóa sạch buffer tạm.
2. **Trên ổ đĩa Simulator (`LocalFileCardStateStore` + `CardSnapshotCrypto`):**
   * Sau mỗi lệnh làm đổi trạng thái thẻ (`INITIALIZE_CARD`, `VERIFY_PIN`, `CHANGE_PIN`, `GENERATE_KEY_PAIR`, `SIGN_TRANSACTION`, `CLEAR_PHOTO`, `BLOCK/UNBLOCK/TERMINATE`, gói cuối `CLA=80` của `SET_PROFILE` và `WRITE_PHOTO`), `SessionManager` xuất `CardSnapshot`, mã hóa **AES-256-GCM** (IV 12 bytes, tag 128-bit, AAD = `cardId`) dùng `SIMULATOR_MASTER_KEY`, rồi ghi atomic xuống `./simulator-data/cards/<cardId>.enc`.

---

## 4. Vòng đời Session & Vòng đời Thẻ

### 4.1. Vòng đời Session (trên RAM Simulator)
```mermaid
stateDiagram-v2
    [*] --> READY: POST /simulators (cardId mới)
    [*] --> APPLET_INSTALLED: POST /simulators (tự khôi phục từ .enc)
    READY --> APPLET_INSTALLED: POST /applet/install
    APPLET_INSTALLED --> ACTIVE: APDU SELECT (00 A4 ...)
    ACTIVE --> APPLET_INSTALLED: POST /reset (RESET_CARD)
    ACTIVE --> READY: POST /reset (RECREATE - xóa .enc)
    ACTIVE --> EXPIRED: Idle > 1 phút hoặc TTL > 30 phút
    APPLET_INSTALLED --> EXPIRED: Idle > 1 phút hoặc TTL > 30 phút
    READY --> EXPIRED: Idle > 1 phút hoặc TTL > 30 phút
    ACTIVE --> TERMINATED: DELETE /simulators/{id}
    EXPIRED --> [*]: SessionCleanupScheduler (mỗi 15s)
    TERMINATED --> [*]
```

* Mỗi session có `ReentrantLock` riêng (`ExecutionLock`): 2 lệnh APDU gửi cùng lúc lên cùng `sessionId` thì lệnh thứ 2 nhận ngay `409 SESSION_BUSY`.
* Mỗi lệnh APDU chạy trong `ExecutorService` có timeout `5000ms` (vượt quá → `503 SIMULATOR_UNAVAILABLE`).

### 4.2. Vòng đời Thẻ (bên trong `StudentCardApplet`)
```mermaid
stateDiagram-v2
    [*] --> UNINITIALIZED: installApplet()
    UNINITIALIZED --> INITIALIZED: INITIALIZE_CARD (0x10)
    INITIALIZED --> ACTIVE: GENERATE_KEY_PAIR (0x30)
    INITIALIZED --> BLOCKED: Sai PIN 3 lần / BLOCK_CARD (0x60)
    ACTIVE --> BLOCKED: Sai PIN 3 lần / BLOCK_CARD (0x60)
    BLOCKED --> ACTIVE: UNBLOCK_CARD P1=00 (đã có khóa)
    BLOCKED --> INITIALIZED: UNBLOCK_CARD P1=00 (chưa có khóa)
    INITIALIZED --> TERMINATED: TERMINATE_CARD (0x62)
    ACTIVE --> TERMINATED: TERMINATE_CARD (0x62)
    BLOCKED --> TERMINATED: TERMINATE_CARD (0x62)
    TERMINATED --> ACTIVE: UNBLOCK_CARD P1=01 (chỉ Admin, có khóa)
    TERMINATED --> INITIALIZED: UNBLOCK_CARD P1=01 (chỉ Admin, chưa có khóa)
```

---

## 5. Các luồng nghiệp vụ chi tiết

### 5.1. Luồng 1 — Phát hành thẻ mới (Provisioning)
```mermaid
sequenceDiagram
    autonumber
    participant BE as Backend (scope: card:provision + card:use)
    participant SIM as Simulator Service
    participant APP as StudentCardApplet
    participant DISK as Disk (.enc)

    BE->>SIM: POST /api/v1/simulators {cardId, profile}
    SIM-->>BE: 201 Created {sessionId, status: READY}
    BE->>SIM: POST /{id}/applet/install {appletAid}
    SIM->>APP: installApplet(aid)
    SIM->>DISK: Lưu snapshot ban đầu (.enc)
    SIM-->>BE: 200 {status: APPLET_INSTALLED}
    BE->>SIM: APDU SELECT (00A40400...)
    SIM->>APP: select() -> pin.reset()
    SIM-->>BE: 9000 (status: ACTIVE)
    BE->>SIM: APDU INITIALIZE_CARD (8010...)
    SIM->>APP: Lưu cardId, studentId, OwnerPIN -> INITIALIZED
    SIM->>DISK: Cập nhật .enc
    BE->>SIM: APDU GENERATE_KEY_PAIR (80300000)
    SIM->>APP: Sinh ECDSA P-256 -> ACTIVE
    SIM->>DISK: Cập nhật .enc
    BE->>SIM: APDU GET_PUBLIC_KEY (8031000043)
    SIM-->>BE: 01 41 + 65B (04||X||Y) + 9000
    BE->>SIM: APDU VERIFY_PIN (8020...)
    SIM-->>BE: 9000 (mở quyền ghi)
    BE->>SIM: APDU SET_PROFILE (90/80 40...) [chunks <= 200B]
    SIM->>APP: Validate TLV -> Mã hóa AES-128-CBC+MAC
    SIM->>DISK: Gói cuối (CLA=80) -> Cập nhật .enc
    BE->>SIM: APDU WRITE_PHOTO (90/80 42...) [chunks <= 250B]
    SIM->>DISK: Gói cuối (CLA=80) -> Cập nhật .enc
    BE->>SIM: DELETE /{id} (giải phóng RAM, giữ .enc)
```

### 5.2. Luồng 2 — Khôi phục thẻ sau Idle 1 phút hoặc Restart & Đọc thẻ
```mermaid
sequenceDiagram
    autonumber
    participant BE as Backend (scope: card:use)
    participant SIM as Simulator Service
    participant DISK as Disk (.enc)
    participant APP as StudentCardApplet

    BE->>SIM: POST /api/v1/simulators {cardId, profile}
    SIM->>DISK: Đọc <cardId>.enc
    SIM->>SIM: Giải mã AES-256-GCM (AAD = cardId)
    SIM->>APP: Cài lại Applet + restoreSnapshot() (mã hóa lại profile AES)
    SIM-->>BE: 201 {sessionId, status: APPLET_INSTALLED}
    BE->>SIM: APDU SELECT (00A40400...)
    SIM-->>BE: 9000 (status: ACTIVE)
    BE->>SIM: APDU GET_CARD_INFO (8011) / GET_PROFILE (8041) / READ_PHOTO (8043)
    SIM->>APP: Giải mã AES profile + kiểm tra MAC -> trả dữ liệu
    SIM-->>BE: Data + 9000 (không cần VERIFY_PIN)
```

### 5.3. Luồng 3 — Xác thực PIN & Ký giao dịch (`SIGN_TRANSACTION`)
```mermaid
sequenceDiagram
    autonumber
    participant BE as Backend (scope: card:use)
    participant SIM as Simulator Service
    participant APP as StudentCardApplet
    participant DISK as Disk (.enc)

    BE->>SIM: APDU VERIFY_PIN (8020...)
    SIM->>APP: OwnerPIN.check()
    alt PIN sai
        SIM->>DISK: Lưu pinTriesRemaining mới (nếu 0 -> BLOCKED)
        SIM-->>BE: 63Cx (còn x lần) hoặc 6983 (khóa)
    else PIN đúng
        SIM-->>BE: 9000
        BE->>SIM: APDU SIGN_TRANSACTION (8050000074 + 116B)
        SIM->>APP: Kiểm tra ACTIVE & PIN validated
        SIM->>APP: CounterManager.increment() (nếu 0xFFFFFFFF -> 9A08)
        SIM->>APP: Ký ECDSA-SHA256 trên 120B (116B || counter) -> DER sang R||S (64B)
        SIM->>DISK: Lưu counter mới vào .enc
        SIM-->>BE: counter(4B) + 40(1B) + R||S(64B) + 9000
        BE->>BE: Verify chữ ký với Public Key & kiểm tra counter > lastCounter
    end
```

### 5.4. Luồng 4 — Quản trị vòng đời thẻ (Khóa / Hủy / Mở lại thẻ)
* Yêu cầu JWT có scope **`card:admin`** (nếu thiếu → `403 FORBIDDEN` ngay tại `SimulatorController`).
* **Khóa thẻ:** `80600000` (`BLOCK_CARD`) → `STATE_BLOCKED`, reset PIN validated, lưu `.enc`.
* **Mở khóa thẻ bị khóa:** `80610000` (`UNBLOCK_CARD`, `P1=00`) → khôi phục `ACTIVE`/`INITIALIZED`, reset bộ đếm PIN về 3, lưu `.enc`. *(Nếu thẻ đang `TERMINATED` sẽ từ chối với `9A03`.)*
* **Hủy thẻ vĩnh viễn:** `80620000` (`TERMINATE_CARD`) → `STATE_TERMINATED`, lưu `.enc`.
* **Admin mở lại thẻ đã hủy:** `80610100` (`UNBLOCK_CARD`, `P1=01`) → đưa thẻ từ `TERMINATED` về `ACTIVE`/`INITIALIZED`, reset PIN tries, lưu `.enc`.
* **Xóa trắng thẻ ảo:** `POST /api/v1/simulators/{id}/reset` với `{"mode": "RECREATE"}` → hủy runtime, **xóa `<cardId>.enc`**, trả session về `READY`.
