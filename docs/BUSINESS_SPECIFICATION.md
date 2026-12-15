# Smart Student Card — Tài liệu Nghiệp vụ & Tích hợp (BA Spec)

| Mục | Nội dung |
| :--- | :--- |
| **Phiên bản** | `1.0` (đã đồng bộ với code Applet/Simulator hiện tại — 2026-12) |
| **Đối tượng đọc** | Backend (BE), Admin Web (FE), Mobile App (Flutter), QA |
| **Nguồn tổng hợp** | 4 tài liệu thiết kế trên Drive (System Design v1, Simulator Service, Java Card, Security), tài liệu "Tổng quan nghiệp vụ thẻ thông minh", và code thực tế của `student-card-applet` + `simulator-service` |
| **Chưa có trong nguồn** | Source code project BE (`BE_go`), FE (`StudentCard`), Mobile (`student_card_mobile`) — chưa đọc được, các mục phụ thuộc BE được đánh dấu **[CẦN XÁC NHẬN]** |

> [!IMPORTANT]
> **Cách đọc tài liệu này.** Mỗi mục có nhãn nguồn để bạn biết mức độ chắc chắn:
> - ✅ **[ĐÃ CÓ]** — đã triển khai trong code Applet/Simulator, có thể dựa vào ngay.
> - 📐 **[THIẾT KẾ]** — nằm trong tài liệu thiết kế, thuộc phạm vi BE/FE/Mobile, chưa kiểm chứng với code BE.
> - ❓ **[CẦN XÁC NHẬN]** — mâu thuẫn giữa các nguồn hoặc chưa có quyết định, xem mục 14.

---

## 1. Tổng quan

### 1.1. Mục tiêu sản phẩm
Xây dựng hệ thống **thẻ sinh viên thông minh** cho phép:
1. Admin phát hành thẻ cho sinh viên, quản lý vòng đời thẻ (kích hoạt, khóa, hủy, cấp lại).
2. Sinh viên dùng thẻ để **xem thông tin cá nhân**, **xác thực bằng PIN**, và **thanh toán/nạp tiền** (ví mô phỏng).
3. Mọi giao dịch được **ký số bằng khóa riêng nằm trong thẻ** và được Backend xác minh — đây là điểm cốt lõi của một đồ án Smart Card.
4. *(Mở rộng)* Ghi/đọc dữ liệu mã hóa lên thẻ **NTAG215/216** qua NFC.

### 1.2. Hai loại thẻ
| Tiêu chí | Java Card ảo (Core) | NTAG vật lý (Extension) |
| :--- | :--- | :--- |
| Môi trường | Applet chạy trên **jCardSim** trong *Simulator Service* | Thẻ NFC thật |
| PIN / giới hạn thử | Có (`OwnerPIN`, đúng 6 chữ số, tối đa **9 lần** sai) | Không |
| Khóa ký giao dịch | Có (ECDSA P-256, khóa riêng không rời thẻ) | Không |
| Xác thực thẻ (card auth) | Có (RSA-1024 challenge–response, INS `0x33`/`0x34`/`0x35`; tách bạch với chữ ký giao dịch ECDSA) | Không |
| Lưu dữ liệu | Hồ sơ TLV, ảnh JPEG, bộ đếm giao dịch | Chỉ ciphertext trong NDEF Text Record |
| Mục tiêu | Chứng minh Smart Card | Demo NFC thực tế |
| Trạng thái | ✅ **[ĐÃ CÓ]** | 📐 **[THIẾT KẾ]**, chưa triển khai |

> **Nguyên tắc:** Java Card là lõi bảo mật; NTAG chỉ là phương tiện lưu/trao đổi dữ liệu. NTAG **không** xác thực danh tính ở mức tin cậy cao (UID có thể bị sao chép).

### 1.3. Phạm vi
**Trong phạm vi (MVP):** đăng nhập & phân quyền; quản lý hồ sơ sinh viên; phát hành/kích hoạt/khóa/cấp lại thẻ; PIN; ký & xác minh giao dịch; ví, nạp tiền, thanh toán, lịch sử; audit log.

**Ngoài phạm vi:** điểm danh, thư viện, căn tin POS hoàn chỉnh, kiểm soát cửa, học phí, nhiều trường, cổng thanh toán thật, offline wallet, HSM, sinh trắc học, secure messaging hoàn chỉnh cho thẻ vật lý.

---

## 2. Kiến trúc & phân chia trách nhiệm

```mermaid
flowchart LR
    subgraph Client["Zone A — Client (không tin cậy)"]
        FE["Admin Web (Next.js)"]
        MOB["Mobile (Flutter)"]
    end
    subgraph Backend["Zone B — Backend (nguồn dữ liệu chính)"]
        BE["BE API + RBAC + Ledger"]
        DB[("PostgreSQL")]
    end
    subgraph Sim["Zone D — Simulator (chỉ dev/test)"]
        SIM["Simulator Service (Spring Boot)"]
        APP["Java Card Applet (jCardSim)"]
        ENC[("File .enc — snapshot mã hóa")]
    end
    FE -->|JWT người dùng| BE
    MOB -->|JWT người dùng| BE
    BE --> DB
    BE -->|"Service Token + Internal JWT (scope)"| SIM
    SIM --> APP
    SIM --> ENC
```

### 2.1. Ai chịu trách nhiệm điều gì
| Thành phần | Chịu trách nhiệm | **Không** được làm |
| :--- | :--- | :--- |
| **Admin Web (FE)** | Giao diện quản trị: sinh viên, thẻ, giao dịch, audit | Tự quyết định số dư, trạng thái thanh toán, quyền, tính hợp lệ chữ ký |
| **Mobile (Flutter)** | Giao diện sinh viên; nhập PIN; (tương lai) NFC client | Tự quyết định số dư; lưu PIN; gọi thẳng Simulator |
| **Backend** | Nghiệp vụ, RBAC, ledger, tạo challenge, **xác minh chữ ký**, chống replay, quản lý trạng thái thẻ nghiệp vụ, điều phối APDU | Giữ private key của thẻ; tin `success:true` do client/simulator tự khai |
| **Simulator Service** | Tạo thẻ ảo, nhận APDU, trả đúng Status Word, lưu/khôi phục snapshot | Quản lý tài khoản/ví/thanh toán; tự đổi SW của Applet |
| **Java Card Applet** | PIN, khóa riêng, ký giao dịch, bộ đếm, hồ sơ & ảnh trên thẻ | Ghi sổ ledger; quyết định giao dịch hoàn tất |
| **PostgreSQL** | Dữ liệu nghiệp vụ chính (sinh viên, thẻ, public key, ví, ledger, audit) | Lưu private key, PIN |

> [!WARNING]
> **FE và Mobile không bao giờ gọi trực tiếp Simulator.** Simulator không public ra Internet; chỉ BE gọi (kiến trúc chính thức). Mọi thao tác thẻ từ FE/Mobile đều đi qua API của BE.

> [!NOTE]
> Hiện Simulator có `CorsConfig` cho `localhost` để tiện debug UI cục bộ — đó **không** phải kiến trúc triển khai.

---

## 3. Tác nhân & phân quyền nghiệp vụ

### 3.1. Vai trò
| Vai trò | Mô tả | Giao diện |
| :--- | :--- | :--- |
| **ADMIN** | Quản trị sinh viên, phát hành/khóa/hủy/cấp lại thẻ, xem audit, nạp tiền | Admin Web |
| **STUDENT** | Xem hồ sơ & thẻ của mình, đổi PIN, nạp tiền, thanh toán, xem lịch sử | Mobile |
| **OPERATOR** | Tạo yêu cầu thanh toán tại điểm thu (khởi tạo giao dịch) | Admin Web (quyền hạn chế) |
| **SYSTEM** | Giao tiếp nội bộ BE ↔ Simulator | — |

### 3.2. Ma trận quyền (📐 theo tài liệu nghiệp vụ — ❓ BE cần xác nhận)
| Chức năng | ADMIN | STUDENT | OPERATOR |
| :--- | :---: | :---: | :---: |
| Đăng nhập | ✓ | ✓ | ✓ |
| Tạo sinh viên | ✓ | – | – |
| Cập nhật hồ sơ | ✓ | ✓ (của mình) | – |
| Phát hành thẻ | ✓ | – | – |
| Khóa / thu hồi / mở lại thẻ | ✓ | – | – |
| Xem thông tin thẻ | ✓ | ✓ (của mình) | Theo quyền |
| Đổi PIN | – | ✓ | – |
| Nạp tiền | ✓ | ✓ | – |
| Thanh toán | – | ✓ | ✓ (khởi tạo) |
| Xem lịch sử giao dịch | ✓ | ✓ (của mình) | Theo đơn vị |
| Ghi NTAG | ✓ | – | – |
| Đọc/giải mã NTAG | ✓ | ✓ (theo quyền) | – |
| Xem audit log | ✓ | – | – |

**Quy tắc đặc biệt:**
- **Admin không được biết PIN của sinh viên.** Admin chỉ có thể cấp lại/reset PIN theo quy trình an toàn, không đọc được PIN cũ.
- Hành động nhạy cảm (nạp tiền, khởi tạo thẻ, mở lại thẻ bị hủy) cần xác thực/ủy quyền riêng cho Admin.

### 3.3. Hai lớp phân quyền
| Lớp | Ai kiểm tra | Kiểm tra gì |
| :--- | :--- | :--- |
| **Lớp 1 — Backend** | BE | JWT người dùng, role (ADMIN/STUDENT/OPERATOR), quyền sở hữu thẻ, trạng thái nghiệp vụ |
| **Lớp 2 — Simulator** ✅ | Simulator | `Authorization: Bearer <service token>` + `X-Internal-Token` (JWT HS256) với **scope** theo thao tác |

Scope Simulator ✅ **[ĐÃ CÓ]** — BE tự map role người dùng sang scope khi ký Internal JWT:

| Scope | Cho phép | Gợi ý map từ vai trò BE |
| :--- | :--- | :--- |
| `card:use` | Tạo/xem/đóng session, `RESET_CARD`, APDU vận hành (đọc thẻ, `VERIFY_PIN`, `CHANGE_PIN`, profile/ảnh, `SIGN_TRANSACTION`) | STUDENT, OPERATOR, ADMIN |
| `card:provision` | Cài applet, `INITIALIZE_CARD`, `GENERATE_KEY_PAIR` | Luồng phát hành (ADMIN) |
| `card:admin` | `BLOCK_CARD`, `UNBLOCK_CARD` (cả mở lại thẻ hủy), `TERMINATE_CARD`, `RECREATE` | ADMIN |
| `system:read` | Liệt kê session/thẻ, inspect snapshot, metrics | ADMIN / công cụ vận hành |

> BE chỉ ký JWT với **scope tối thiểu** cho từng request. Ví dụ sinh viên xem thẻ → chỉ `card:use`.

---

## 4. Thuật ngữ
| Thuật ngữ | Giải thích |
| :--- | :--- |
| **Applet / AID** | Chương trình chạy trên thẻ / mã định danh loại applet (5–16 byte, hex). AID được truyền động khi cài, không hardcode |
| **APDU** | Lệnh nhị phân gửi vào thẻ: `CLA INS P1 P2 Lc DATA Le` |
| **SW (Status Word)** | 2 byte kết quả của thẻ. `9000` = thành công |
| **cardId** | ID thẻ do BE cấp (UUID). Là tên file snapshot `<cardId>.enc` và khóa khôi phục thẻ |
| **sessionId** | Phiên làm việc tạm trên Simulator (RAM), mất khi hết hạn/restart |
| **Snapshot (.enc)** | Trạng thái thẻ mã hóa AES-256-GCM lưu trên đĩa Simulator |
| **Challenge** | 32 byte ngẫu nhiên BE sinh cho mỗi giao dịch, dùng 1 lần, có hạn |
| **Counter** | Bộ đếm 32-bit trong thẻ, tăng mỗi lần ký, chống replay |
| **TLV** | Định dạng hồ sơ trên thẻ: `[tag][len][value]` |

---

## 5. Các mô hình trạng thái

### 5.1. Trạng thái thẻ trong Applet ✅
```mermaid
stateDiagram-v2
    [*] --> UNINITIALIZED
    UNINITIALIZED --> INITIALIZED: INITIALIZE_CARD
    INITIALIZED --> ACTIVE: GENERATE_KEY_PAIR
    ACTIVE --> BLOCKED: sai PIN 9 lần / BLOCK_CARD
    INITIALIZED --> BLOCKED: sai PIN 9 lần / BLOCK_CARD
    BLOCKED --> ACTIVE: UNBLOCK_CARD (đã có khóa)
    BLOCKED --> INITIALIZED: UNBLOCK_CARD (chưa có khóa)
    ACTIVE --> TERMINATED: TERMINATE_CARD
    BLOCKED --> TERMINATED: TERMINATE_CARD
    TERMINATED --> ACTIVE: UNBLOCK_CARD P1=01 (chỉ Admin, có khóa)
    TERMINATED --> INITIALIZED: UNBLOCK_CARD P1=01 (chỉ Admin, chưa có khóa)
```
| Mã | Trạng thái | Ý nghĩa | SW khi thao tác không hợp lệ |
| :---: | :--- | :--- | :--- |
| `00` | UNINITIALIZED | Mới cài applet | `9A01` |
| `01` | INITIALIZED | Đã có cardId/studentId/PIN, chưa có khóa | — |
| `02` | ACTIVE | Có khóa, ký được giao dịch | — |
| `03` | BLOCKED | Bị khóa (PIN hoặc admin) | `9A02` |
| `04` | TERMINATED | Đã hủy; chỉ Admin mở lại được | `9A03` |

### 5.2. Trạng thái thẻ nghiệp vụ trong Backend 📐
`PENDING → ACTIVE → (SUSPENDED / BLOCKED) → REVOKED/TERMINATED`

| Trạng thái BE | Ý nghĩa |
| :--- | :--- |
| `PENDING` | Đã tạo bản ghi, đang provisioning |
| `ACTIVE` | Provisioning xong, được dùng |
| `SUSPENDED` | Tạm khóa (mất thẻ/nghi ngờ lộ) — từ chối payment mới |
| `BLOCKED` | PIN bị khóa/khóa quản trị |
| `REVOKED` / `TERMINATED` | Hủy vĩnh viễn; cấp thẻ mới = tạo Card Record mới |

> [!IMPORTANT]
> **Trạng thái trong thẻ ≠ trạng thái trong BE.** Thẻ có thể `ACTIVE` ở Applet nhưng đã `SUSPENDED` ở BE. **BE là nguồn quyết định cuối** thẻ có được dùng hay không. BE phải kiểm tra trạng thái nghiệp vụ **trước** khi chấp nhận mọi giao dịch.
> Quy tắc: nếu provisioning thất bại, thẻ **không** được chuyển `ACTIVE`; ghi lỗi và cho phép retry có kiểm soát.

### 5.3. Trạng thái Session Simulator ✅ (BE xử lý, FE/Mobile không thấy)
`READY → APPLET_INSTALLED → ACTIVE → (IDLE) → EXPIRED / TERMINATED`

- **Idle timeout hiện tại: 1 phút** không có lệnh → session hết hạn; dọn dẹp mỗi 15 giây. TTL tuyệt đối 30 phút. Tối đa 100 session.
- Khi hết hạn: gửi lệnh nhận `404 SESSION_NOT_FOUND` → BE phải **tạo session mới cùng `cardId`** (tự khôi phục từ `.enc`), `SELECT` lại applet, và `VERIFY_PIN` lại nếu cần ghi/ký.
- ➜ **FE/Mobile không cần biết session.** BE che hoàn toàn vòng đời này (mục 8 & 11).

### 5.4. Trạng thái giao dịch 📐
| Trạng thái | Ý nghĩa |
| :--- | :--- |
| `PENDING` | Đã tạo yêu cầu (có challenge) |
| `AUTHORIZED` | Chữ ký hợp lệ, đã chấp thuận |
| `COMPLETED` | Ledger đã ghi nhận |
| `FAILED` | Xác thực/xử lý thất bại |
| `CANCELLED` | Đã hủy |
| `EXPIRED` | Challenge/yêu cầu hết hạn |

Chuyển trạng thái hợp lệ: `PENDING → AUTHORIZED → COMPLETED`; `PENDING → FAILED/CANCELLED/EXPIRED`. Không cho phép chuyển tùy ý.

---

## 6. Dữ liệu: lưu ở đâu

| Dữ liệu | Trên thẻ (Applet) | Simulator (.enc) | Backend DB |
| :--- | :---: | :---: | :---: |
| `cardId` (16 byte) | ✓ | ✓ | ✓ |
| `studentId` (≤ 32 byte) | ✓ | ✓ | ✓ |
| Hồ sơ TLV (≤ 1024 B) | ✓ | ✓ | ✓ (đầy đủ hơn) |
| Ảnh JPEG (≤ 15 KB) | ✓ | ✓ | tùy BE |
| PIN | ✓ (`OwnerPIN`) | ✓ (bản backup mã hóa, **chỉ cho simulator**) | **Không** |
| Private key | ✓ | ✓ (mã hóa, chỉ simulator) | **Không** |
| Public key (65 B) | ✓ | ✓ | ✓ |
| Transaction counter (4 B) | ✓ | ✓ | ✓ (`lastTransactionCounter`) |
| Số dư ví / ledger / lịch sử | ✗ | ✗ | ✓ **(nguồn chính thức)** |
| Tài khoản, role, audit | ✗ | ✗ | ✓ |

> [!NOTE]
> **Khác biệt so với tài liệu nghiệp vụ ban đầu:** tài liệu gốc cho phép Applet lưu số dư (offline simulator) và khuyên *không* lưu ảnh. **Thiết kế đã chốt sau đó** (System Design v1 / Java Card Design): *ví nằm ở Backend/PostgreSQL, Applet không giữ số dư authoritative*. Code hiện tại cũng theo hướng này (Applet **không** có lệnh `TOP_UP`/`PAYMENT`/`GET_BALANCE`) và **có** lưu ảnh ≤ 15 KB. Xem mục 14.

---

## 7. Các Use Case

Danh sách:
| ID | Use Case | Actor | Ưu tiên | Trạng thái |
| :--- | :--- | :--- | :---: | :---: |
| UC01 | Đăng nhập | Admin, Student, Operator | Must | 📐 |
| UC02 | Tạo/cập nhật hồ sơ sinh viên | Admin | Must | 📐 |
| UC03 | Phát hành thẻ | Admin | Must | ✅ (phần thẻ) |
| UC04 | Kích hoạt / khóa / mở khóa / hủy thẻ | Admin | Must | ✅ (phần thẻ) |
| UC05 | Xem thông tin thẻ & hồ sơ | Student, Admin | Must | ✅ |
| UC06 | Xác thực PIN | Student | Must | ✅ |
| UC07 | Đổi PIN | Student | Must | ✅ |
| UC08 | Cập nhật hồ sơ / ảnh trên thẻ | Student (của mình), Admin | Must | ✅ |
| UC09 | Nạp tiền | Student, Admin | Must | 📐 (BE) |
| UC10 | Thanh toán (ký + xác minh) | Student, Operator | Must | ✅ (ký) / 📐 (ledger) |
| UC11 | Xem lịch sử giao dịch / số dư | Student, Admin | Must | 📐 (BE) |
| UC12 | Cấp lại thẻ (mất/hỏng) | Admin | Should | 📐 |
| UC13 | Ghi/đọc NTAG mã hóa | Admin, Student | Could | 📐 |
| UC14 | Xem audit log | Admin | Should | 📐 |

> Ghi chú: "PIN" ở mỗi use case dưới đây do **người dùng nhập trên Mobile**; BE chuyển tiếp vào Applet. Xem cảnh báo bảo mật PIN ở mục 10.

### UC03 — Phát hành thẻ
| | |
| :--- | :--- |
| **Actor** | Admin (Admin Web) |
| **Tiền điều kiện** | Sinh viên đã tồn tại; Admin có quyền phát hành |
| **Hậu điều kiện** | Thẻ `ACTIVE` ở cả BE và Applet; public key đã lưu; liên kết thẻ ↔ sinh viên |
| **Scope Simulator** | `card:provision` + `card:use` |

**Luồng chính**
1. Admin chọn sinh viên, bấm *Phát hành thẻ*, nhập (hoặc hệ thống sinh) **PIN ban đầu** (đúng 6 chữ số).
2. BE tạo bản ghi thẻ `PENDING`, sinh `cardId` (UUID) và chọn `appletAid` (hợp lệ ISO 7816-5: 5–16 byte, ký tự đầu `A/D/E/F`).
3. BE thực hiện chuỗi Simulator (FE/Mobile **không** thấy):
   1. `POST /api/v1/simulators` `{cardId, profile:"STUDENT_CARD_V1"}`
   2. `POST .../applet/install` `{appletAid}`
   3. `SELECT` applet
   4. `INITIALIZE_CARD` (cardId + studentId + PIN)
   5. `GENERATE_KEY_PAIR`
   6. `GET_PUBLIC_KEY` → lấy 65 byte `04‖X‖Y`
   7. `VERIFY_PIN` (PIN vừa tạo — **bắt buộc** trước khi ghi)
   8. `SET_PROFILE` (TLV, chia chunk ≤ 200 B)
   9. `WRITE_PHOTO` *(nếu có ảnh, chunk ≤ 250 B)*
   10. *(tùy chọn)* `DELETE` session để giải phóng slot
4. BE lưu `publicKey`, `appletAid`, `cardId`, `lastTransactionCounter = 0`, ghi `card_events` + audit, chuyển thẻ `ACTIVE`.
5. FE hiển thị kết quả; (tùy quy trình) thông báo sinh viên đổi PIN lần đầu.

**Luồng ngoại lệ**
| Tình huống | Xử lý |
| :--- | :--- |
| Bất kỳ bước nào ở 3 thất bại | **Không** chuyển `ACTIVE`; giữ `PENDING`/`FAILED`; ghi lỗi; cho retry. Retry phải **kiểm tra trạng thái trước** — không tự tạo thẻ/khóa mới nếu thẻ đã được khởi tạo (`9A0B`, `9A05`) |
| `9A0B` (đã init) / `9A05` (đã có khóa) | Thẻ đã provision dở: đọc `GET_CARD_STATUS` để biết đang ở bước nào, tiếp tục từ bước còn thiếu |
| `6982` ở `SET_PROFILE`/`WRITE_PHOTO` | Chưa `VERIFY_PIN` hoặc đã bị reset do `SELECT`/hết phiên → `VERIFY_PIN` lại rồi ghi |
| `404 SESSION_NOT_FOUND` giữa chừng | Tạo lại session cùng `cardId`, `SELECT`, `VERIFY_PIN`, tiếp tục |
| Ảnh > 15 KB | FE/BE nén lại trước (mục 12) |

### UC04 — Khóa / mở khóa / hủy / mở lại thẻ
| Hành động | Điều kiện | Cách thực hiện (BE → Simulator) | Scope |
| :--- | :--- | :--- | :--- |
| **Khóa** thẻ | Admin | APDU `BLOCK_CARD` `80600000` → thẻ `BLOCKED` | `card:admin` |
| **Mở khóa** | Admin; thẻ `BLOCKED` | `UNBLOCK_CARD` `80610000` → `ACTIVE`/`INITIALIZED`, reset bộ đếm PIN | `card:admin` |
| **Hủy vĩnh viễn** | Admin | `TERMINATE_CARD` `80620000` → `TERMINATED` | `card:admin` |
| **Mở lại thẻ đã hủy** | **Chỉ Admin** | `UNBLOCK_CARD` `80610100` (`P1=01`) → `ACTIVE`/`INITIALIZE` | `card:admin` |

**Quy tắc:** BE phải cập nhật trạng thái BE + ghi `security_events`/audit **trước hoặc cùng lúc** với lệnh xuống thẻ. Sau khi khóa/hủy ở BE, mọi payment mới phải bị từ chối kể cả khi thẻ còn `ACTIVE` ở Applet.
**Nhắc:** mở lại thẻ `TERMINATED` làm trái "trạng thái cuối" của tài liệu Security → chỉ cho Admin, **bắt buộc audit mức Critical** ❓ (mục 14).

### UC05 — Xem thông tin thẻ & hồ sơ (không cần PIN)
| | |
| :--- | :--- |
| **Actor** | Student (Mobile) xem thẻ của mình; Admin xem bất kỳ |
| **Scope** | `card:use` (APDU đọc) |

**Luồng:** FE/Mobile gọi BE `GET` thông tin thẻ → BE kiểm tra quyền sở hữu → BE đảm bảo session (tạo mới từ `cardId` nếu cần) → `SELECT` → `GET_CARD_INFO` / `GET_PROFILE` (ghép chunk 200 B, parse TLV) / `GET_PHOTO_INFO` + `READ_PHOTO` (chunk 250 B) → trả JSON cho client.

**Dữ liệu trả về:** `cardId`, `cardState`, `studentId`, `profile{studentCode, fullName, email, faculty, major, className, academicYear}`, ảnh (base64 hoặc URL do BE cấp).

> ✅ Các lệnh **đọc profile/ảnh không yêu cầu PIN** (chỉ cần thẻ đã khởi tạo, không `BLOCKED`/`TERMINATED`). Các lệnh **ghi** mới cần PIN.
> Với **dữ liệu chi tiết trong DB của BE** (số dư, lịch sử, thông tin mở rộng) → xem UC06 (bắt buộc PIN).
> `GET /api/v1/simulators/cards/{cardId}` là endpoint **debug/quản trị** (scope `system:read`), **không** dùng cho luồng sinh viên.

### UC06 — Xác thực PIN & xem dữ liệu chi tiết
| | |
| :--- | :--- |
| **Actor** | Student |
| **Mục đích** | Chứng minh quyền chủ thẻ trước khi xem số dư/lịch sử/thông tin nhạy cảm, hoặc trước thao tác ghi/ký |

**Luồng chính**
1. Mobile hiển thị màn nhập PIN → gửi PIN lên BE (qua TLS).
2. BE đảm bảo session đã `SELECT`, gửi `VERIFY_PIN` (`80200000 …`).
3. Đọc `statusWord`:
   - `9000` → BE trả dữ liệu chi tiết từ DB theo `cardId/studentId`.
   - `63Cx` → sai PIN, **còn `x` lần** → hiển thị số lần còn lại.
   - `6983` → PIN bị khóa → thông báo liên hệ Admin; BE cập nhật trạng thái thẻ.
   - `9A02`/`9A03`/`9A01` → thẻ bị khóa/hủy/chưa khởi tạo.

**Quy tắc PIN:** đúng **6 chữ số `0–9`**; tổng tối đa **9 lần sai** trên thẻ (`63C8`..`63C1`, lần thứ 9 → `6983` + thẻ `BLOCKED`; bộ đếm bền vững trong `.enc`, không reset khi `SELECT`/tạo session mới/restart, chỉ reset bởi `UNBLOCK_CARD`); trạng thái "đã xác thực" **mất khi `SELECT`, deselect, `RESET_CARD`, hoặc hết phiên Simulator (1 phút idle)** → nên `VERIFY_PIN` ngay trước thao tác cần quyền. Sau mỗi lần `SIGN_TRANSACTION` thành công, thẻ tự reset trạng thái PIN (one-shot). BE áp thêm **khóa mềm 3 đợt × 3 lần** (5 phút / 15 phút) trước khi thẻ tự khóa cứng.

### UC07 — Đổi PIN
1. Mobile gửi `oldPin`, `newPin` (đúng 6 chữ số) lên BE.
2. BE `CHANGE_PIN` (`80210000`, `oldLen+oldPin+newLen+newPin`).
3. `9000` → thành công. `63Cx` → PIN cũ sai (còn x lần). `6983` → bị khóa. `9A06` → PIN mới sai định dạng (không đúng 6 số, hoặc **PIN yếu**: trùng PIN cũ, toàn chữ số giống nhau, hoặc chuỗi tăng/giảm tuần tự).

> ✅ **Bắt buộc đổi PIN lần đầu — đã triển khai trong Applet:** sau `INITIALIZE_CARD`, cờ `mustChangePin=1`; `GET_PIN_STATUS` (`8022`) trả byte cuối là cờ này; gọi `SIGN_TRANSACTION` khi chưa đổi PIN bị từ chối `9A0D`. BE/Mobile đọc cờ và cưỡng chế đổi PIN trước khi cho thanh toán.

### UC08 — Cập nhật hồ sơ / ảnh trên thẻ (cần PIN)
- **Sửa hồ sơ:** `VERIFY_PIN` → (đọc TLV cũ hoặc lấy từ DB) → merge trường cần sửa → encode lại **toàn bộ** TLV (≤ 1024 B) → `SET_PROFILE` (chunk ≤ 200 B; các gói đầu `CLA=90`, gói cuối `CLA=80`).
- **Sửa/xóa ảnh:** `VERIFY_PIN` → `WRITE_PHOTO` (bắt đầu `offset=0` để tự xóa ảnh cũ) hoặc `CLEAR_PHOTO` (`80450000`).
- Quyền: Student sửa hồ sơ của mình; Admin sửa của bất kỳ sinh viên. BE đồng bộ DB + thẻ; lỗi ở một bên phải rollback/ghi nhận lệch.

### UC09 — Nạp tiền 📐 (BE, không qua Applet)
- Tiền ở **ledger BE**, kiểu số nguyên **VNĐ (`BIGINT`)**, không dùng float.
- BE phải **xác thực yêu cầu nạp tiền** (không để client tự chỉ định số tiền rồi tin). Chỉ ghi ledger khi có căn cứ hợp lệ.
- Mỗi yêu cầu có `idempotency_key`; ghi 2 bút toán **debit/credit cân bằng**; không sửa/xóa ledger đã ghi.
- ❓ Nạp tiền có yêu cầu PIN/ký thẻ hay không (tài liệu gốc: "Nạp tiền phải xác thực PIN"; ledger BE chưa quy định) — cần chốt.

### UC10 — Thanh toán (ký giao dịch & xác minh)
| | |
| :--- | :--- |
| **Actor** | Operator tạo yêu cầu; Student xác nhận bằng PIN |
| **Tiền điều kiện** | Thẻ `ACTIVE` (BE & Applet); credential `ACTIVE`; đủ số dư (kiểm tra ở BE) |
| **Scope** | `card:use` |

```mermaid
sequenceDiagram
    autonumber
    actor OP as Operator (FE)
    participant BE as Backend
    actor ST as Student (Mobile)
    participant SIM as Simulator + Applet
    OP->>BE: Tạo thanh toán (amount, merchant)
    BE->>BE: Tạo paymentId, challenge 32B, expiresAt, lưu payload gốc (PENDING)
    BE-->>ST: Thông tin thanh toán
    ST->>BE: Xác nhận + nhập PIN
    BE->>SIM: SELECT, VERIFY_PIN
    SIM-->>BE: 9000 (hoặc 63Cx/6983)
    BE->>SIM: SIGN_TRANSACTION (rawPayload 116B)
    SIM-->>BE: counter(4B) + R‖S(64B) + 9000
    BE->>BE: Verify ECDSA, kiểm tra challenge/counter/trạng thái
    BE->>BE: Ledger + COMPLETED (1 DB transaction)
    BE-->>ST: Kết quả
    BE-->>OP: Kết quả
```

**Payload ký (hiện tại, ✅ theo code)** — `rawPayload` = **116 byte**, big-endian:
| Trường | Byte | Ghi chú |
| :--- | :---: | :--- |
| `protocolVersion` | 1 | `0x01` |
| `paymentId` | 16 | UUID nhị phân |
| `cardId` | 16 | UUID nhị phân (khớp thẻ) |
| `amount` | 8 | số nguyên VNĐ, > 0 |
| `currency` | 3 | ASCII, ví dụ `VND` |
| `merchantCodeHash` | 32 | SHA-256(UTF-8 merchantCode) |
| `challenge` | 32 | CSPRNG, dùng 1 lần |
| `expiresAt` | 8 | Unix epoch **giây** |

Thẻ tự thêm `counter` (4 byte) → dữ liệu được ký = **120 byte** (`rawPayload ‖ counter`), ECDSA P-256 + SHA-256, chữ ký chuẩn hóa `R(32)‖S(32)`.

> ❓ Tài liệu Security v1.1 yêu cầu thêm *domain separation* `SSC:PAYMENT:V1` (16 B) → 133/137 byte. Code hiện tại **chưa** có. Phải chốt **một** chuẩn chung cho BE ↔ Applet (mục 14).

### Xác thực thẻ bằng RSA (AUTHENTICATE_CARD) — tách bạch với ký giao dịch

Hệ thống có **hai kênh mật mã riêng biệt** trên cùng một thẻ:

| Kênh | Khóa | Thuật toán | Mục đích | Khi nào dùng |
| :--- | :--- | :--- | :--- | :--- |
| **Ký giao dịch** | ECDSA P-256 (`0x30`/`0x31`/`0x50`) | SHA-256 with ECDSA, `R‖S` 64 B | Chứng minh chủ thẻ duyệt **một giao dịch cụ thể** (amount, merchant, challenge…) | Mỗi lần thanh toán POS, kèm PIN one-shot |
| **Xác thực thẻ** | RSA-1024 (`0x35`/`0x33`/`0x34`) | SHA-256 with RSA, PKCS#1 v1.5, 128 B | Chứng minh **thẻ sở hữu khóa riêng** (mutual authentication lớp thẻ) | Mỗi lần BE cần xác nhận thẻ thật trước khi thao tác nhạy cảm |

**Giao thức xác thực thẻ (challenge–response):**

1. BE sinh `challenge` 48 byte = 32 byte CSPRNG random ‖ 16 byte đầu của UUID thẻ (buộc challenge vào đúng thẻ, chống relay giữa các thẻ).
2. BE gửi `80 34 00 00 Lc <challenge> Le=80` (scope `card:use`, **không cần PIN** — xác thực thẻ, không phải chủ thẻ).
3. Thẻ ký `challenge` bằng khóa RSA riêng (SHA-256, PKCS#1 v1.5) → trả 128 byte chữ ký.
4. BE verify bằng modulus RSA đã lưu lúc provisioning (`rsa_public_key_hex`, exponent cố định 65537) — `encoder.VerifyRsaSignature`.
5. Ghi security event `CARD_AUTHENTICATED` / `CARD_AUTH_FAILED`.

**Ràng buộc:** RSA-1024 chỉ chấp nhận cho **simulator** (jCardSim không hỗ trợ lớn hơn); thẻ thật sẽ dùng RSA-2048+. Cặp khóa RSA sinh **một lần** trong provisioning (bước 7/10), lưu snapshot trong `.enc` như khóa ECDSA. Challenge phải random và dùng 1 lần; thẻ không giữ trạng thái challenge (BE chịu trách nhiệm chống replay bằng cách không bao giờ reuse challenge).

**BE phải kiểm tra khi verify (thứ tự):**
1. Tìm payment, trạng thái còn `PENDING`. 2. Trạng thái thẻ & credential `ACTIVE`. 3. Lấy public key đã đăng ký. 4. `paymentId`, `cardId`, `amount`, `currency`, `merchantHash` khớp **payload gốc BE đã lưu** (không tin payload client gửi). 5. Challenge còn hạn & chưa dùng. 6. `counter > lastTransactionCounter`. 7. Verify ECDSA (`dsaEncoding: 'ieee-p1363'`). 8. Trong **một DB transaction**: khóa payment + trạng thái bảo mật thẻ → consume challenge → cập nhật counter → ghi ledger → `COMPLETED`; lỗi thì rollback. **Không gọi Simulator bên trong DB transaction.**

**Ngoại lệ**
| Tình huống | Xử lý |
| :--- | :--- |
| `6982` khi ký | Chưa `VERIFY_PIN` → yêu cầu nhập PIN |
| `9A07` / `6700` | Payload sai độ dài/`cardId`/proto → lỗi hệ thống, không retry mù |
| `9A08` | Counter tràn → thẻ phải thay credential/thẻ mới |
| **Timeout sau khi gửi `SIGN_TRANSACTION`** | **Không retry mù.** Thẻ có thể đã ký và tăng counter. Kiểm tra trạng thái/counter, dùng idempotency key; timeout ≠ thanh toán thất bại |
| `409 SESSION_BUSY` | BE phải tuần tự hóa APDU theo `sessionId` (queue/mutex) |
| Counter ≤ đã ghi | Từ chối, ghi `COUNTER_ROLLBACK_DETECTED` |

### UC11 — Số dư & lịch sử 📐
- Số dư lấy từ ledger BE (hoặc snapshot cập nhật cùng DB transaction). Lịch sử có phân trang theo `wallet`. Student chỉ xem của mình; Admin xem tất cả.
- Hiển thị tiền: số nguyên VNĐ, định dạng ở client.

### UC12 — Cấp lại thẻ (mất/hỏng) 📐
1. Admin chuyển thẻ cũ `SUSPENDED` (payment mới bị từ chối).
2. Xác thực sinh viên theo quy trình thay thế.
3. Tạo **Card Record mới** + provisioning mới (`cardId` mới, khóa mới, public key mới).
4. Credential cũ → `REVOKED` (giữ lịch sử để xác minh giao dịch cũ). Không ghi đè credential cũ.
5. Thẻ cũ `TERMINATED`. PIN bị khóa → mặc định MVP là **thay thẻ**, không có reset PIN tự động.

### UC13 — NTAG (mở rộng) 📐
`Dữ liệu sinh viên → AES-GCM (nonce, ciphertext, tag) → Base64 → NDEF Text Record → ghi NTAG → đọc lại để kiểm tra`.
- NTAG không tự mã hóa; mã hóa do ứng dụng ghi thẻ. **Base64 không phải mã hóa.**
- Khóa AES do hệ thống quản lý **ngoài thẻ**; không dùng UID/mã sinh viên làm khóa; không ghi khóa lên thẻ.
- Dung lượng: NTAG213 ≈ 144 B, NTAG215 ≈ 504 B, NTAG216 ≈ 888 B → dùng **215/216**, không lưu ảnh.
- Định dạng đề xuất: `{version, algorithm:"AES-128-GCM", nonce, ciphertext, tag}` rồi Base64, tiền tố `SCC1:`.

### UC14 — Audit log 📐
Ghi: ai (actor), làm gì, thẻ nào, kết quả, thời điểm, `correlationId`, IP. **Không ghi:** PIN, private key, token, APDU nhạy cảm, khóa mã hóa.
Sự kiện cần có: `PIN_VERIFICATION_FAILED`, `PIN_BLOCKED`, `CARD_SUSPENDED`, `CARD_TERMINATED`, `SIGNATURE_VERIFICATION_FAILED`, `REPLAY_ATTACK_DETECTED`, `COUNTER_ROLLBACK_DETECTED`, `INVALID_SESSION_ACCESS`, `KEY_ROTATION`, `PROVISIONING_FAILED`.

---

## 8. Quy tắc nghiệp vụ tổng hợp (Business Rules)

| ID | Quy tắc |
| :--- | :--- |
| BR-01 | Private key **không bao giờ** rời thẻ; BE/FE/Mobile không có API xuất private key |
| BR-02 | PIN do **Applet** kiểm tra; BE **không lưu, không log** PIN; Admin **không** biết PIN sinh viên |
| BR-03 | PIN đúng 6 chữ số; sai tối đa 9 lần rồi khóa (`6983`); bộ đếm bền vững trong `.enc`, không reset khi `SELECT`/session mới (chỉ `UNBLOCK_CARD` reset); PIN mới phải "mạnh" (không trùng cũ, không all-same, không tuần tự) |
| BR-04 | Mỗi thẻ một cặp khóa riêng; không dùng chung khóa giữa các thẻ |
| BR-05 | `GENERATE_KEY_PAIR` chỉ một lần/thẻ (`9A05`); thay khóa = thẻ/credential mới |
| BR-06 | Mỗi giao dịch có challenge riêng, **một lần**, có hạn, gắn với `paymentId` + `cardId` |
| BR-07 | Counter tăng **trước** khi ký, không giảm, không wrap; `incoming > lastAccepted` mới được chấp nhận |
| BR-08 | BE **luôn** dựng lại payload từ dữ liệu đã lưu rồi verify; không tin payload do client gửi |
| BR-09 | BE **không tin** `success:true` hay `9000` mà không tự verify chữ ký cho giao dịch tiền |
| BR-10 | Tiền = số nguyên VNĐ (`BIGINT`); ledger bất biến, double-entry, có `idempotency_key` |
| BR-11 | Hoàn tất giao dịch + ghi ledger trong **một** DB transaction; khóa payment & trạng thái thẻ |
| BR-12 | Thẻ `SUSPENDED/BLOCKED/TERMINATED/REVOKED` ở BE → **từ chối** payment dù Applet còn `ACTIVE` |
| BR-13 | Provisioning chỉ `ACTIVE` khi **mọi** bước thành công; retry phải kiểm tra trạng thái trước |
| BR-14 | Timeout APDU ≠ thất bại; không retry mù lệnh làm đổi trạng thái (ký, ghi) |
| BR-15 | Mọi lệnh APDU trên cùng session **tuần tự** (queue theo `sessionId`) |
| BR-16 | Dữ liệu cá nhân chỉ trả cho đúng chủ thẻ hoặc Admin; Student chỉ truy cập thẻ/ví/lịch sử **của mình** |
| BR-17 | Hành động nhạy cảm (khóa/hủy/mở lại/nạp tiền) phải có audit |
| BR-18 | Không log PIN, private key, token, full APDU nhạy cảm |

---

## 9. Bảo mật (tóm tắt cho FE/Mobile)

| Chủ đề | Quy định |
| :--- | :--- |
| Truyền tải | **TLS bắt buộc** giữa client ↔ BE và BE ↔ Simulator (nếu qua mạng không tin cậy) |
| Token người dùng | Access token ngắn hạn; refresh token revoke được; **không lưu PIN** trong SharedPreferences/Secure Storage; không log token |
| PIN trên Mobile | Chỉ giữ trong bộ nhớ vừa đủ để gửi; xóa ngay sau khi gửi; không cache; không ghi log |
| Simulator | Không public Internet; chỉ BE gọi; secret (`SERVICE_TOKEN`, `JWT_SECRET`, `MASTER_KEY`) lấy từ env/secret manager, **không** dùng giá trị mặc định dev ở production |
| Mô phỏng ≠ thật | jCardSim **không** bảo vệ khóa như phần cứng; `.enc` chỉ là persistence cho demo |
| Client không tin cậy | Client không quyết định số dư, trạng thái thanh toán/thẻ, quyền, tính hợp lệ chữ ký |

> [!WARNING]
> **Rủi ro PIN đi qua BE:** thiết kế gốc nêu *"PIN không gửi đến Backend"*, nhưng trong kiến trúc hiện tại (Mobile → BE → Simulator) **PIN buộc phải đi qua BE** vì Mobile không nói chuyện trực tiếp với thẻ ảo. Chấp nhận trong giai đoạn mô phỏng; khi chuyển sang thẻ thật, Mobile/bridge gửi APDU trực tiếp đến reader (BE không thấy PIN). Cần xác nhận bởi team ❓ (mục 14).

---

## 10. Ánh xạ lỗi → thông báo người dùng (FE/Mobile)

BE nên **dịch** SW sang mã lỗi nghiệp vụ; client **không** phụ thuộc vào SW thô.

| SW / HTTP | Ý nghĩa | Mã lỗi nghiệp vụ gợi ý | Thông báo gợi ý |
| :--- | :--- | :--- | :--- |
| `9000` | Thành công | — | — |
| `63Cx` | Sai PIN, còn x lần | `PIN_INCORRECT` (+`attemptsRemaining`) | "Sai PIN. Bạn còn x lần thử." |
| `6983` | PIN bị khóa | `PIN_BLOCKED` | "PIN đã bị khóa. Vui lòng liên hệ quản trị." |
| `6982` | Chưa xác thực PIN | `PIN_REQUIRED` | "Vui lòng nhập PIN để tiếp tục." |
| `9A01` | Thẻ chưa khởi tạo | `CARD_NOT_INITIALIZED` | "Thẻ chưa được kích hoạt." |
| `9A02` | Thẻ bị khóa | `CARD_BLOCKED` | "Thẻ đang bị khóa." |
| `9A03` | Thẻ đã hủy | `CARD_TERMINATED` | "Thẻ đã bị thu hồi." |
| `9A04` | Chưa có khóa | `KEY_NOT_READY` | lỗi hệ thống |
| `9A05`/`9A0B` | Đã khởi tạo/đã có khóa | `ALREADY_PROVISIONED` | lỗi hệ thống (retry provisioning) |
| `9A06` | PIN sai định dạng/yếu | `PIN_FORMAT_INVALID` | "PIN phải gồm đúng 6 chữ số và không được quá đơn giản." |
| `9A07`, `6700` | Payload/độ dài sai | `INVALID_PAYLOAD` | lỗi hệ thống |
| `9A08` | Tràn counter | `COUNTER_EXHAUSTED` | "Thẻ cần được thay mới." |
| `9A09` | Chưa có hồ sơ | `PROFILE_EMPTY` | "Thẻ chưa có thông tin hồ sơ." |
| `9A0C` | Chưa có ảnh | `PHOTO_EMPTY` | hiển thị ảnh mặc định |
| `9A0D` | Bắt buộc đổi PIN trước khi ký | `PIN_CHANGE_REQUIRED` | "Vui lòng đổi PIN trước khi thực hiện giao dịch." |
| `6A80` | Dữ liệu/TLV sai | `INVALID_DATA` | lỗi dữ liệu |
| `401` (Simulator) | Thiếu/sai token | — | lỗi nội bộ BE, **không** hiển thị cho user |
| `403` (Simulator) | Thiếu scope | — | lỗi cấu hình BE |
| `404 SESSION_NOT_FOUND` | Session hết hạn | — | **BE tự phục hồi**, client không thấy |
| `409 SESSION_BUSY` | Session bận | — | BE queue/retry có kiểm soát |
| `429 SESSION_LIMIT_EXCEEDED` | Quá số session | `SERVICE_BUSY` | "Hệ thống bận, vui lòng thử lại." |
| `5xx` | Lỗi simulator | `SERVICE_UNAVAILABLE` | "Dịch vụ tạm thời không khả dụng." |

---

## 11. Hợp đồng API cho FE / Mobile (📐 đề xuất — BE cần xác nhận)

Theo System Design v1, prefix `/api/v1`. **Danh sách này dựa trên tài liệu thiết kế, chưa đối chiếu với code BE thực tế** ❓ — vui lòng BE chốt và cập nhật.

| Nhóm | Method | Endpoint | Mục đích | Actor |
| :--- | :---: | :--- | :--- | :--- |
| Auth | POST | `/auth/login` | Đăng nhập | all |
| Auth | POST | `/auth/refresh` | Làm mới token | all |
| Auth | GET | `/auth/me` | Tài khoản hiện tại | all |
| Student | GET/POST | `/students`, `/students/:id` | DS/Tạo/Chi tiết sinh viên | Admin |
| Card | POST | `/cards/issue` | Phát hành thẻ (UC03) | Admin |
| Card | POST | `/cards/:id/activate` | Kích hoạt | Admin |
| Card | POST | `/cards/:id/block` | Khóa | Admin |
| Card | GET | `/cards/:id/events` | Lịch sử thẻ | Admin |
| Smart Card | POST | `/smart-cards/:id/provision` | Provision thẻ | Admin (nội bộ) |
| Smart Card | POST | `/smart-cards/:id/challenges` | Tạo challenge | BE nội bộ |
| Smart Card | POST | `/smart-cards/:id/verify` | BE xác minh chữ ký | BE nội bộ |
| Wallet | GET | `/wallets/me` | Xem ví | Student |
| Wallet | GET | `/wallets/me/transactions` | Lịch sử | Student |
| Payment | POST | `/payments` | Tạo thanh toán | Operator/Student |
| Payment | POST | `/payments/:id/authorize` | Gửi PIN/chữ ký | Student |
| Payment | GET | `/payments/:id` | Trạng thái | Operator/Student |
| NFC | POST | `/nfc/payloads`, `/nfc/payloads/verify` | NDEF payload | Admin |

> `/smart-cards/:id/verify` là API **BE tự xác minh chữ ký**, không phải API để client "yêu cầu BE tin kết quả verify của Simulator".

**Quy ước phản hồi (đề xuất):** envelope `{ success, data?, error?: { code, message, details } }`; HTTP status cho lỗi giao tiếp/xác thực, mã lỗi nghiệp vụ cho lỗi thẻ (mục 10). Định dạng tiền: số nguyên VNĐ. Thời gian: ISO-8601 UTC.

---

## 12. Yêu cầu riêng cho FE (Admin Web)

- **Quản lý sinh viên:** danh sách, tạo, sửa; upload ảnh.
- **Phát hành thẻ:** form chọn sinh viên + PIN ban đầu; hiển thị tiến trình provisioning (các bước ở UC03) và lỗi từng bước, nút **Retry** có kiểm soát (BE trả `step` đang dừng).
- **Xử lý ảnh trước khi gửi:** resize về **160×200** hoặc **180×240**, nén **JPEG ≤ 15.360 byte** (khuyến nghị 6–10 KB) — nếu BE không tự xử lý. ❓ Xác nhận ai nén (FE hay BE).
- **Quản lý thẻ:** xem trạng thái (BE + Applet), khóa / mở khóa / hủy / mở lại (chỉ hiện với ADMIN), cấp lại thẻ; mọi hành động hủy/mở lại có **hộp xác nhận 2 bước**.
- **Thanh toán (Operator):** nhập số tiền, mã merchant → hiển thị mã giao dịch/QR cho sinh viên xác nhận; theo dõi trạng thái `PENDING → COMPLETED`.
- **Audit log:** lọc theo thời gian/actor/thẻ/sự kiện.
- Ẩn/hiện chức năng theo role nhưng **không dựa vào ẩn UI để bảo mật** — BE luôn kiểm tra.

## 13. Yêu cầu riêng cho Mobile (Flutter)

- **Màn hình chính:** thẻ sinh viên (ảnh, họ tên, mã SV, khoa, trạng thái thẻ), số dư.
- **Xem thông tin:** hồ sơ (không cần PIN theo thiết kế thẻ); **xem số dư/lịch sử/thông tin nhạy cảm → yêu cầu nhập PIN** (UC06).
- **Nhập PIN:** bàn phím số riêng, ẩn ký tự, đúng 6 chữ số; hiển thị số lần còn lại khi sai (`63Cx`, tổng 9 lần); khi `6983` hiện hướng dẫn liên hệ Admin; **không** lưu PIN.
- **Đổi PIN** (UC07) và luồng bắt buộc đổi PIN lần đầu (đọc `mustChangePin` / SW `9A0D`) ✅ đã có trong Applet.
- **Xác nhận thanh toán:** hiển thị rõ số tiền, merchant, thời hạn → nhập PIN → kết quả. Không tự tính/hiển thị số dư "lạc quan" trước khi BE xác nhận `COMPLETED`.
- **Trạng thái thẻ:** thẻ bị khóa/hủy → ẩn chức năng thanh toán, hiển thị lý do.
- **Xử lý mạng:** không retry mù thanh toán khi timeout; dùng `idempotency_key` mỗi lần người dùng bấm xác nhận; sau timeout → truy vấn `GET /payments/:id` để biết kết quả thật.
- **NFC (tương lai):** đọc NDEF `SCC1:` → gửi payload lên BE để giải mã/xác minh; **không** giữ khóa giải mã trong app.
- Khi chuyển sang thẻ thật: Mobile/bridge nói chuyện reader trực tiếp (thay `SmartCardPort` bằng adapter PC/SC) — thiết kế UI không nên phụ thuộc Simulator.

---

## 14. Điểm cần chốt (Open Issues)

| # | Vấn đề | Các nguồn mâu thuẫn / thiếu | Đề xuất |
| :---: | :--- | :--- | :--- |
| 1 | **Số dư nằm ở đâu?** | ✅ **ĐÃ CHỐT:** ví & sổ cái thuộc Payment Gateway (Source of Truth); Applet/Simulator **không** giữ số dư | Không cần hành động thêm |
| 2 | **Payload ký 116/120 B vs 133/137 B** | ✅ **ĐÃ CHỐT:** code chốt **116/120 B**, không có domain separation `SSC:PAYMENT:V1` | BE ↔ Applet dùng 116/120 B như Phụ lục A |
| 3 | **Hồ sơ trên thẻ có mã hóa AES?** | ✅ **ĐÃ TRIỂN KHAI:** Applet mã hóa TLV AES-128-CBC + SHA-256 MAC (Encrypt-then-MAC); snapshot `.enc` AES-256-GCM | Không cần hành động thêm |
| 4 | **Ảnh trên thẻ** | Tài liệu gốc: không lưu ảnh. Code: lưu ≤ 15 KB | Giữ nếu cần demo; ghi rõ là khác thiết kế gốc |
| 5 | **PIN đi qua BE** | Thiết kế: PIN không đến BE. Kiến trúc hiện tại: bắt buộc qua BE | Chấp nhận cho simulator; cam kết không log PIN; thẻ thật sẽ bỏ BE khỏi đường đi PIN |
| 6 | **Bắt buộc đổi PIN lần đầu** | ✅ **ĐÃ TRIỂN KHAI:** Applet có `mustChangePin` (byte cuối `GET_PIN_STATUS`), chặn ký bằng `9A0D` | BE/Mobile đọc cờ và cưỡng chế đổi PIN |
| 7 | **Mở lại thẻ `TERMINATED`** | ✅ **ĐÃ CHỐT:** cho phép Admin qua `UNBLOCK_CARD P1=01`, scope `card:admin`; bắt buộc audit mức Critical ở BE | Giữ nguyên |
| 8 | **Nạp tiền cần PIN/chữ ký thẻ?** | ✅ **ĐÃ CHỐT (kiến trúc mới):** nạp qua Payment Gateway (VietQR SePay / tiền mặt), không qua Applet | Không cần hành động thêm |
| 9 | **Reset PIN khi bị khóa** | Security: MVP = thay thẻ; không UNBLOCK_PIN | Giữ "thay thẻ"; `UNBLOCK_CARD` chỉ Admin |
| 10 | **Ai nén ảnh** (FE hay BE) | ✅ BE có `encoder/photo.go` resize ≤180×240 + JPEG ≤15KB; FE Web Admin cũng nén trước | FE nén trước + BE validate |
| 11 | **Danh sách API BE thực tế** | ✅ BE (`backed_smart_card_server`) đã có; hợp đồng chốt tại `SHARED_API_CONTRACT.md` / `API_DOCUMENTATION.md` | Xem tài liệu BE |
| 12 | **Idle timeout 1 phút** | Hiện cấu hình 1 phút; ảnh hưởng UX nhập PIN → thao tác | BE luôn `VERIFY_PIN` ngay trước thao tác cần quyền; không giữ "đã xác thực" giữa các màn |
| 13 | **Cấp phát khóa JWT Simulator** | `SIMULATOR_JWT_SECRET`, `SIMULATOR_SERVICE_TOKEN` dùng chung BE ↔ Simulator | Quy trình tạo/xoay vòng secret cho từng môi trường |

---

## 15. Checklist cho từng nhóm

**Backend**
- [ ] Client wrapper gọi Simulator với `Authorization` + `X-Internal-Token` (scope tối thiểu) và queue tuần tự theo `sessionId`.
- [ ] Tự phục hồi session khi `404`; `VERIFY_PIN` lại trước thao tác cần quyền.
- [ ] Lưu `cardId`, `appletAid`, `publicKey`, `lastTransactionCounter`, trạng thái thẻ nghiệp vụ.
- [ ] Luồng phát hành (UC03), khóa/hủy/mở lại (UC04), đọc thẻ (UC05), PIN (UC06/07), sửa hồ sơ (UC08).
- [ ] Payment: challenge, verify ECDSA, anti-replay, ledger atomic, idempotency (UC10).
- [ ] Dịch SW → mã lỗi nghiệp vụ (mục 10); audit & security events.

**Admin Web (FE)**
- [ ] Màn quản lý sinh viên, phát hành thẻ (có tiến trình + retry), quản lý trạng thái thẻ, thanh toán Operator, audit.
- [ ] Phân quyền hiển thị theo role; xác nhận 2 bước cho hành động nhạy cảm.
- [ ] Xử lý ảnh (nếu FE chịu trách nhiệm) ≤ 15 KB.

**Mobile**
- [ ] Màn thẻ, hồ sơ, số dư/lịch sử (PIN), đổi PIN, xác nhận thanh toán.
- [ ] Không lưu PIN; idempotency key; xử lý timeout bằng truy vấn trạng thái.
- [ ] Hiển thị đúng thông báo theo mã lỗi nghiệp vụ.

**QA**
- [ ] Test PIN (đúng/sai/9 lần/khóa `6983`, PIN yếu bị từ chối `9A06`, `9A0D` khi chưa đổi PIN lần đầu), `6982` khi ghi chưa PIN, hết session 1 phút.
- [ ] Test payment: payload bị sửa, challenge dùng lại, counter cũ, timeout, hai request đồng thời cùng challenge.
- [ ] Test phân quyền 2 lớp: scope thiếu → `403`; sinh viên truy cập thẻ người khác → bị chặn.

---

## Phụ lục A — Tóm tắt lệnh APDU (✅ theo code)

CLA = `80` (và `90` cho chunk giữa của `SET_PROFILE`/`WRITE_PHOTO`). SELECT dùng `00 A4 04 00`.

| INS | Lệnh | Cần PIN | Ghi chú |
| :---: | :--- | :---: | :--- |
| `10` | INITIALIZE_CARD | — | Chỉ khi `UNINITIALIZED`; scope `card:provision` |
| `11` | GET_CARD_INFO | không | cardId, state, studentId |
| `12` | GET_CARD_STATUS | không | state, pinBlocked, attempts, validated, keyInit, profileInit |
| `20` | VERIFY_PIN | — | `63Cx` sai; `6983` khóa |
| `21` | CHANGE_PIN | PIN cũ trong lệnh | |
| `22` | GET_PIN_STATUS | không | |
| `30` | GENERATE_KEY_PAIR | — | Một lần; scope `card:provision` |
| `31` | GET_PUBLIC_KEY | không | 67 byte: `01‖41‖04‖X‖Y` |
| `32` | GET_TRANSACTION_COUNTER | không | 4 byte big-endian |
| `33` | GET_RSA_PUBLIC_KEY | không | 133 byte: `02‖80‖N(128)‖E(3)` — modulus RSA lưu tại BE để verify |
| `34` | AUTHENTICATE_CARD | không | challenge 16–200 B vào → chữ ký RSA-1024 SHA-256 PKCS#1 v1.5 (128 B) ra; **xác thực thẻ**, không dùng cho giao dịch |
| `35` | GENERATE_RSA_KEY_PAIR | — | Một lần/thẻ; scope `card:provision`; gọi trong provisioning sau `GENERATE_KEY_PAIR` |
| `40` | SET_PROFILE | **có** | TLV ≤ 1024 B, chunk ≤ 200 B |
| `41` | GET_PROFILE | không | offset = `P1P2`, ≤ 200 B/lần |
| `42` | WRITE_PHOTO | **có** | offset = `P1P2`, ≤ 250 B/chunk |
| `43` | READ_PHOTO | không | ≤ 250 B/lần |
| `44` | GET_PHOTO_INFO | không | 2 byte độ dài |
| `45` | CLEAR_PHOTO | **có** | |
| `50` | SIGN_TRANSACTION | **có** | 116 B vào → 69 B ra (`counter‖0x40‖R‖S`) |
| `51` | GET_CARD_CAPABILITIES | không | 9 byte: version, cờ crypto, độ dài tối đa |
| `60` | BLOCK_CARD | — | scope `card:admin` |
| `61` | UNBLOCK_CARD | — | `P1=00` mở khóa; `P1=01` mở lại thẻ hủy; scope `card:admin` |
| `62` | TERMINATE_CARD | — | scope `card:admin` |

**TLV hồ sơ (version `0x01`):** `[0x01] + ([tag][len][UTF-8 value])*`, tổng ≤ 1024 B.
Tag: `01 studentCode` · `02 fullName` · `03 email` · `04 faculty` · `05 major` · `06 className` · `07 academicYear`.

## Phụ lục B — Tham chiếu
- Đặc tả API & APDU chi tiết: [API_DOCUMENTATION.md](../API_DOCUMENTATION.md)
- Yêu cầu triển khai BE: [BE_REQUIREMENTS.md](../BE_REQUIREMENTS.md)
- Applet: `student-card-applet/` — Simulator: `simulator-service/`
