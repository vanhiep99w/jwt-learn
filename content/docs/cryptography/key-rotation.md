---
title: "Key Rotation — Deep Dive"
description: "Mổ xẻ cách xoay khóa ký JWT không downtime — nguyên lý overlap, vòng đời khóa (pending→active→retiring→retired), timeline với mốc GIỜ cụ thể, công thức overlap cho nhiều loại token, độ trễ lan truyền multi-region/CDN, ký qua KMS/HSM (private key không rời máy), giám sát theo kid, rotate khẩn cấp khi lộ khóa kèm runbook từng lệnh, và lỗi 'token chết hàng loạt'. Kèm code state-machine và anti-patterns."
---

# Key Rotation — Deep Dive

## Mục lục

- [Sự cố: xoay khóa lúc nửa đêm, sáng ra 100% token chết](#1-sự-cố-xoay-khóa-lúc-nửa-đêm-sáng-ra-100-token-chết)
- [Vì sao phải xoay khóa](#2-vì-sao-phải-xoay-khóa)
- [Nguyên lý overlap — chìa khóa của zero-downtime](#3-nguyên-lý-overlap--chìa-khóa-của-zero-downtime)
- [Vòng đời một khóa ký](#4-vòng-đời-một-khóa-ký)
- [Timeline cụ thể: một vòng rotate với mốc giờ](#5-timeline-cụ-thể-một-vòng-rotate-với-mốc-giờ)
- [Quy trình rotate định kỳ — từng bước & rollback](#6-quy-trình-rotate-định-kỳ--từng-bước--rollback)
- [Tính overlap window — nhiều loại token & token dài hạn](#7-tính-overlap-window--nhiều-loại-token--token-dài-hạn)
- [Độ trễ lan truyền: cache, multi-region, CDN](#8-độ-trễ-lan-truyền-cache-multi-region-cdn)
- [Ký qua KMS/HSM — private key không bao giờ rời ra](#9-ký-qua-kmshsm--private-key-không-bao-giờ-rời-ra)
- [Rotate khẩn cấp khi khóa bị lộ — runbook](#10-rotate-khẩn-cấp-khi-khóa-bị-lộ--runbook)
- [Giám sát rotate — metric theo kid](#11-giám-sát-rotate--metric-theo-kid)
- [Code thực chiến — state machine rotate với kid](#12-code-thực-chiến--state-machine-rotate-với-kid)
- [Anti-patterns cần tránh](#13-anti-patterns-cần-tránh)
- [Tóm tắt — Cheat sheet](#14-tóm-tắt--cheat-sheet)

---

## 1. Sự cố: xoay khóa lúc nửa đêm, sáng ra 100% token chết

Đội security yêu cầu xoay khóa ký JWT định kỳ. Một kỹ sư làm "đúng tinh thần": tạo cặp khóa RSA mới, thay private key ở auth server, thay public key ở JWKS — tất cả trong một lần deploy, **xóa hẳn khóa cũ**.

| Mốc minh họa | Điều gì xảy ra? |
| --- | --- |
| 23:00 | Issuer đổi khóa ký và đồng thời xóa khóa cũ khỏi JWKS. |
| 23:01 | Token cũ chưa hết hạn vẫn cần khóa A. Verifier không còn A thì từ chối các token đó. |
| Khi cache hết hạn | Số verifier không còn A có thể tăng dần, tùy cache và tải. |

Hàng triệu access token đang còn hạn (ký bằng khóa cũ) bỗng không verify được, vì JWKS không còn khóa cũ để đối chiếu. Toàn bộ người dùng bị đăng xuất cưỡng bức lúc nửa đêm. Refresh cũng fail vì refresh flow cũng verify. Một sự cố sản xuất kinh điển — và hoàn toàn tránh được.

> [!IMPORTANT]
> Sai lầm gốc: coi rotate là **thay thế tức thời** (cũ → mới). Đúng ra rotate là một **giai đoạn chuyển tiếp có overlap**: khóa mới bắt đầu ký, *trong khi* khóa cũ vẫn còn trong JWKS để verify nốt những token nó đã ký — cho tới khi token cũ hết hạn tự nhiên. `kid` + JWKS (xem [JWK & JWKS — Deep Dive](/cryptography/jwk-and-jwks/)) là thứ làm overlap khả thi.

---

## 2. Vì sao phải xoay khóa

- Giảm "blast radius": khóa dùng càng lâu, lộ ra thì càng nhiều token bị ảnh hưởng
- Tuân thủ: nhiều chuẩn (PCI-DSS, nội bộ) yêu cầu xoay khóa định kỳ
- Mật mã: hạn chế lượng dữ liệu ký bằng một khóa
- Quy trình sẵn sàng: rotate định kỳ = "diễn tập" để khi PHẢI rotate khẩn (lộ khóa) thì đội đã quen tay, không loay hoay giữa khủng hoảng

> [!NOTE]
> Lý do cuối quan trọng hơn vẻ ngoài: nếu chưa bao giờ rotate êm khi *bình thường*, thì lúc khóa bị lộ — đúng lúc áp lực cao nhất — sẽ là lần đầu thử, và rất dễ gây ra chính sự cố ở §1.

---

## 3. Nguyên lý overlap — chìa khóa của zero-downtime

Mấu chốt: **vai trò "ký" và "verify" của một khóa kết thúc ở hai thời điểm khác nhau.**

Khi đổi khóa ký, khóa cũ ngừng **ký** trước khi ngừng **verify**. Giữ public key cũ trong JWKS đến khi mọi token hợp lệ do nó ký đã hết hạn, tính cả leeway.

| Giai đoạn | Khóa A (cũ) | Khóa B (mới) |
| --- | --- | --- |
| Trước cutover | Ký và verify | Công bố public key trước, chưa ký |
| Overlap | Chỉ verify token đã cấp | Ký token mới và verify |
| Sau overlap | Gỡ public key sau expiry và leeway | Tiếp tục ký và verify |

- Công bố public key mới và xác nhận verifier có thể lấy nó trước khi dùng khóa mới để ký.
- Chỉ gỡ public key cũ sau khi hết cửa sổ chấp nhận token cũ, trừ trường hợp ứng phó khi khóa bị lộ.

---

## 4. Vòng đời một khóa ký

```d2 title="Vòng đời khóa ký khi xoay định kỳ"
direction: right
pending: Pending — đã công bố public key
active: Active — ký và verify
retiring: Retiring — chỉ verify
retired: Retired — bỏ khỏi JWKS
pending -> active: Verifier đã có thể lấy khóa mới
active -> retiring: Issuer chuyển khóa ký
retiring -> retired: Token cũ đã hết hạn, kể cả leeway
```

| Trạng thái | Có trong JWKS? | Dùng để ký? | Dùng để verify? | Ở trạng thái này bao lâu |
|------------|----------------|-------------|-----------------|--------------------------|
| **Pending** | ✅ (vừa thêm) | ❌ chưa | ✅ (sẵn sàng) | ≥ độ trễ lan truyền (cache TTL) |
| **Active** | ✅ | ✅ (khóa ký hiện hành) | ✅ | tới chu kỳ rotate kế tiếp |
| **Retiring** | ✅ | ❌ (đã nhường cho khóa mới) | ✅ (verify token cũ) | ≥ overlap (max token life + margin) |
| **Retired** | ❌ (đã gỡ) | ❌ | ❌ | vĩnh viễn |

> [!IMPORTANT]
> Giai đoạn **Pending** thường bị bỏ qua nhưng rất quan trọng: phải đợi khóa mới *lan truyền* tới mọi verifier (qua cache JWKS) **trước khi** dùng nó để ký. Nhảy thẳng từ "thêm khóa" sang "ký ngay" có thể khiến verifier còn cache cũ chưa thấy khóa → 401 cho token mới. Xem §8.

---

## 5. Timeline cụ thể: một vòng rotate với mốc giờ

Lý thuyết overlap dễ trôi tuột nếu không gắn số. Đặt tham số thật:

Ví dụ giả định: access token sống **15 phút**, verifier cache JWKS **10 phút**, cộng **5 phút** đệm cho leeway và thao tác. Chờ verifier thấy B trước khi đổi khóa ký; sau cutover, giữ A thêm 20 phút trong ví dụ này.

| Thời gian minh họa | Hành động | JWKS | Khóa ký |
| --- | --- | --- | --- |
| 10:00 | Công bố public key B (Pending) | A + B | A |
| 10:00–10:10 | Chờ và kiểm tra verifier thấy B | A + B | A |
| 10:10 | Ký bằng B; A chuyển Retiring | A + B | B |
| 10:10–10:30 | Giữ A để verify token cũ; token cuối của A hết hạn khoảng 10:25 | A + B | B |
| 10:30 | Gỡ A nếu đã qua thời hạn chấp nhận token của A | B | B |

**Vì sao KHÔNG có 401 ở bất kỳ mốc nào**

- Token ký bằng A (trước 10:10): A còn trong JWKS suốt tới 10:30 → verify OK
- Token ký bằng B (sau 10:10):   B đã ở trong JWKS từ 10:00 → mọi verifier thấy → OK
- 10:30 gỡ A: token A cuối đã hết hạn lúc 10:25 → không ai còn dùng A → OK

> [!TIP]
> Nếu verifier hỗ trợ "refetch khi gặp `kid` lạ" (xem [JWK & JWKS §8](/cryptography/jwk-and-jwks/)), bước chờ 10' ở Pending có thể an toàn hơn (khóa mới được kéo về ngay khi token đầu tiên ký bằng B xuất hiện). Nhưng vẫn nên giữ Pending để không phụ thuộc hoàn toàn vào refetch.

---

## 6. Quy trình rotate định kỳ — từng bước & rollback

1. Sinh B, công bố public key B và giữ A trong JWKS.
2. Xác nhận verifier ở các vùng đã lấy được B.
3. Chuyển issuer sang ký bằng B, đánh dấu A là chỉ dùng để verify.
4. Giữ public key A đến khi token cuối do A ký đã hết cửa sổ chấp nhận.
5. Gỡ A khỏi JWKS và xử lý vật liệu khóa theo chính sách.

**Bất biến kiểm tra ở mỗi bước (gate — không qua thì DỪNG)**

- Trước bước 3: mọi verifier ĐÃ thấy B?         (nếu không → token B sẽ 401)
- Trước bước 5: token cuối A ký ĐÃ hết hạn?      (nếu không → token A sẽ 401)

### Rollback — nếu khóa mới B "có vấn đề"

Nếu B lỗi vận hành, chỉ chuyển ký lại bằng A khi A vẫn an toàn và public key A còn được verifier tin cậy. Giữ B để verify token đã ký bằng B nếu không bị compromise. Nếu khóa bị lộ, dùng runbook khẩn, không rollback sang khóa đã lộ.

> [!TIP]
> Tự động hóa quy trình này (cron + trạng thái khóa trong KMS/secret store) thay vì làm tay. Mỗi bước nên **idempotent**, và "khóa ký hiện hành" nên là một **con trỏ** (pointer) tới `kid` — rotate = đổi con trỏ, rollback = đổi con trỏ ngược lại, không deploy code.

---

## 7. Tính overlap window — nhiều loại token & token dài hạn

Overlap (thời gian giữ khóa cũ trong JWKS sau khi ngừng ký) phải **≥ tuổi thọ tối đa của token mà khóa cũ còn có thể đã ký**.

Tính overlap từ thời điểm A ký token cuối: **TTL dài nhất của các token do A ký + phần đệm** (gồm leeway và sai lệch vận hành cần thiết). Thời gian phát tán B trước cutover là một cửa sổ riêng.

### Nhiều loại token ký bằng cùng khóa → lấy loại sống lâu nhất

| Loại token ký bằng khóa A | TTL | Overlap tối thiểu phải bao trùm |
|---------------------------|-----|---------------------------------|
| access token | 15' | 15' |
| id token (OIDC) | 1h | **1h** ← loại dài nhất quyết định |
| → overlap thực tế | | 1h + margin |

Nếu cùng khóa ký access token 15 phút và ID token 1 giờ, đừng tính overlap chỉ theo access token. Gỡ khóa sau 20 phút có thể làm ID token còn hạn không verify được.

### Token dài hạn làm overlap "phình" — và cách xử lý

**Nếu refresh/long-lived token = JWT ký, TTL 7 ngày**

**→ overlap phải ≥ 7 ngày → khóa cũ "sống" 7 ngày sau khi ngừng ký → rất bất tiện**

**CÁC HƯỚNG**

- Tách khóa: access (ngắn) và refresh (dài) dùng KHÓA RIÊNG → rotate độc lập
- Refresh KHÔNG là JWT tự-verify mà là opaque token tra DB (revoke tức thì, không phụ thuộc overlap khóa) — xem revocation/logout
- Rút ngắn TTL token dài + dùng refresh để gia hạn

> [!IMPORTANT]
> Refresh token thường **KHÔNG nên** là JWT ký bằng cùng khóa với access token, đúng vì lý do overlap này (và vì revoke). Token càng dài hạn thì càng nên là opaque + tra store, để rotate khóa ký access không bị token dài kéo dài overlap.

---

## 8. Độ trễ lan truyền: cache, multi-region, CDN

Verifier cache JWKS (xem [JWK & JWKS — Deep Dive §8](/cryptography/jwk-and-jwks/)), nên luôn có **độ trễ** giữa lúc bạn cập nhật JWKS và lúc *mọi* verifier thấy thay đổi. Trong hệ thống thật, độ trễ này là **tổng nhiều lớp**:

```d2 title="Public key mới phải đi qua các lớp cache trước khi đổi khóa ký"
direction: right
issuer: Issuer công bố JWKS
edge: CDN cache, nếu có
region_a: Verifier vùng A
region_b: Verifier vùng B
issuer -> edge: Tập khóa có cả A và B
edge -> region_a: Sau khi refresh cache
edge -> region_b: Sau khi refresh cache
```

| Thay đổi | Kiểm tra trước thao tác |
| --- | --- |
| Bắt đầu ký bằng B | Probe từng nhóm verifier hoặc xác nhận đường lấy B đã sẵn sàng; tính cả cache nhiều lớp |
| Gỡ A theo lịch | Chờ hết cửa sổ verify của token A; theo dõi cache và lỗi |
| Vô hiệu A do rò khóa | Có thể cần chặn `kid` ở verifier; xóa trên JWKS không vô hiệu cache ngay |

**Đường an toàn**

- Đặt TTL cache JWKS hợp lý (vd 5–15') và ĐỒNG NHẤT giữa các region nếu được
- Pending → Active đợi ≥ MAX cache/CDN TTL toàn hệ
- margin trong overlap phải cộng thêm độ trễ lan truyền này
- Hỗ trợ refetch-khi-kid-lạ ở verifier để rút ngắn rủi ro Pending

> [!WARNING]
> Sai lầm hay gặp ở hệ multi-region/CDN: tính TTL theo cache *ứng dụng* (10') mà quên CDN trước nó cũng cache (vd 1h). Region sau CDN có thể không thấy khóa mới tới **1 giờ** → token mới 401 cả giờ. Luôn lấy **MAX** mọi lớp cache.

---

## 9. Ký qua KMS/HSM — private key không bao giờ rời ra

Mô hình mạnh nhất cho production: private key **sinh ra và sống trong KMS/HSM**, không bao giờ export. App ký bằng cách **gọi API** của KMS, không cầm key.

```d2 title="Issuer yêu cầu KMS/HSM ký mà không nhận private key"
shape: sequence_diagram
issuer: Auth Server
kms: KMS / HSM
issuer -> kms: "Yêu cầu ký bằng key version active"
kms."Thao tác ký chạy trong ranh giới thiết bị; private key không xuất ra"
kms -> issuer: "Trả chữ ký để ghép vào JWS" {style.stroke-dash: 4}
```

### Rotate khi dùng KMS

1. Tạo key version V2 và publish public key V2 vào JWKS.
2. Kiểm verifier có thể xác minh token của V2.
3. Đổi key version đang ký sang V2; V1 chỉ còn dùng để verify.
4. Gỡ public key V1 khi đủ overlap; vô hiệu hoặc hủy V1 theo chính sách KMS.

```javascript
// Ví dụ ý niệm với AWS KMS (asymmetric sign)
import { KMSClient, SignCommand, GetPublicKeyCommand } from '@aws-sdk/client-kms';
const kms = new KMSClient({});

async function signJWT(signingInput, keyId) {
  const { Signature } = await kms.send(new SignCommand({
    KeyId: keyId,                       // = "kid ký hiện hành" (con trỏ)
    Message: Buffer.from(signingInput),
    MessageType: 'RAW',
    SigningAlgorithm: 'RSASSA_PKCS1_V1_5_SHA_256',  // ↔ RS256
  }));
  return Buffer.from(Signature).toString('base64url'); // ghép vào header.payload.<sig>
}
// public key cho JWKS: GetPublicKeyCommand → chuyển sang JWK (xem JWK & JWKS §5)
```

> [!TIP]
> KMS/HSM đổi bản chất "lộ khóa": private key không nằm trên disk app nên ít bị lộ qua log/dump/SSRF. Nhưng "lộ" giờ là **lộ quyền gọi Sign** (IAM role bị chiếm) — phòng thủ chuyển sang kiểm soát truy cập + audit log lời gọi Sign.

---

## 10. Rotate khẩn cấp khi khóa bị lộ — runbook

Khi private key **bị lộ**, ưu tiên đảo ngược: không chờ overlap, vì khóa lộ nghĩa là kẻ tấn công **đang ký token giả** bằng nó.

| Tình huống | Ưu tiên |
| --- | --- |
| Xoay định kỳ | Giữ overlap để token cũ còn hạn không gãy |
| Khóa bị lộ | Chặn khóa bị lộ theo runbook; chấp nhận yêu cầu đăng nhập lại hoặc gián đoạn nếu cần |

### Runbook khẩn (thứ tự thao tác)

```bash
# 0) Xác nhận & khoanh vùng: khóa nào lộ? kid gì? lộ qua đâu?

# 1) Sinh khóa mới B và publish vào JWKS, chuyển ký sang B NGAY
#    (đổi con trỏ "kid ký hiện hành" → B)

# 2) GỠ khóa lộ A khỏi JWKS NGAY — KHÔNG overlap
#    → mọi token ký bằng A (kể cả token thật) lập tức không verify được
curl -X POST https://internal-ops/jwks/remove --data '{"kid":"A"}'

# 3) Vô hiệu hóa refresh token nghi đã bị dùng (revoke hàng loạt nếu cần)
#    → buộc đăng nhập lại; chặn attacker dùng refresh để lấy access mới

# 4) Nếu dùng KMS: thu hồi quyền Sign bằng key A (disable key version / sửa IAM)
aws kms disable-key --key-id <A>     # hoặc gỡ quyền kms:Sign khỏi role bị chiếm

# 5) Thông báo: người dùng thật đăng nhập lại (đánh đổi chấp nhận được)

# 6) Điều tra hậu sự: vì sao lộ, có token giả nào đã được tạo, xoay các secret liên quan
```

> [!WARNING]
> Đừng "overlap" một khóa đã bị lộ — overlap nghĩa là vẫn chấp nhận token ký bằng nó, tức vẫn chấp nhận token giả của attacker. Khi lộ khóa, mục tiêu đảo từ "không downtime" sang "chặn ngay", và **chủ động** đăng xuất toàn bộ là đúng. Đây cũng là lý do nên có sẵn **danh sách revoke `kid`** ở verifier để "tắt" một khóa tức thì mà không chờ JWKS lan truyền.

---

## 11. Giám sát rotate — metric theo kid

Rotate "mù" rất nguy hiểm: bạn không biết còn ai dùng khóa cũ trước khi gỡ. Phát metric theo `kid`:

| Metric minh họa | Trả lời câu hỏi |
| --- | --- |
| `jwt_sign_total{kid}` | Issuer đang ký bằng khóa nào? |
| `jwt_verify_total{kid}` | Token do khóa nào ký vẫn đang được xác minh? |
| `jwt_verify_failures_total{reason}` | Lỗi chọn khóa hay xác minh có tăng sau cutover? |

**Cảnh báo nên đặt**

- verify_fail\{reason="unknown_kid"\} tăng vọt  → có thể gỡ khóa quá sớm (sự cố §1)
- vẫn còn verify\{kid=retiring\} sát giờ Retired → overlap chưa đủ, hoãn gỡ
- sign bằng \>1 kid cùng lúc                    → con trỏ active bị nhập nhằng

> [!TIP]
> Kết hợp timeline cố định (§5) với "data-driven retirement" (§11): dùng overlap tối thiểu làm sàn, nhưng chỉ thực sự gỡ khóa khi metric xác nhận `verify{kid}` đã về 0. Vừa an toàn vừa không giữ khóa cũ lâu hơn cần thiết.

---

## 12. Code thực chiến — state machine rotate với kid

### 12.1. Auth server: keystore + con trỏ active + build JWKS

```javascript
import { SignJWT, exportJWK, calculateJwkThumbprint } from 'jose';

// Kho khóa: nhiều khóa song song, mỗi khóa một kid + trạng thái
const keystore = new Map(); // kid -> { privateKey, publicKey, status }
let activeKid = null;       // CON TRỎ tới khóa đang KÝ (rotate = đổi con trỏ)

// JWKS chỉ publish PUBLIC key của khóa CHƯA retired (pending + active + retiring)
async function buildJWKS() {
  const keys = [];
  for (const [kid, k] of keystore) {
    if (k.status === 'retired') continue;
    const jwk = await exportJWK(k.publicKey);
    keys.push({ ...jwk, kid, use: 'sig', alg: 'RS256' });
  }
  return { keys };
}

async function sign(payload) {
  const k = keystore.get(activeKid);
  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'RS256', kid: activeKid }) // gắn kid để verifier chọn khóa
    .setIssuedAt()
    .setExpirationTime('15m')
    .sign(k.privateKey);
}
```

### 12.2. Vòng đời: add → promote → retire (idempotent)

```javascript
async function addPendingKey(kid, keyPair) {
  keystore.set(kid, { ...keyPair, status: 'pending' }); // vào JWKS, CHƯA ký
}

// Gọi sau khi đã đợi ≥ MAX cache/CDN TTL toàn hệ (§8)
function promote(kid) {
  if (activeKid && activeKid !== kid)
    keystore.get(activeKid).status = 'retiring';  // khóa cũ: chỉ verify
  keystore.get(kid).status = 'active';
  activeKid = kid;                                 // đổi con trỏ ký
}

// Rollback (nếu khóa mới lỗi): chỉ cần promote lại khóa cũ — nó vẫn trong JWKS
function rollbackTo(oldKid) { promote(oldKid); }

// Gọi sau overlap ≥ max token life + margin, VÀ khi metric verify{kid}≈0 (§11)
function retire(kid) {
  if (kid === activeKid) throw new Error('không retire khóa đang active');
  keystore.get(kid).status = 'retired'; // ra khỏi JWKS ở lần build kế tiếp
  // hủy private key an toàn (zeroize / xóa khỏi secret store / disable KMS version)
}
```

### 12.3. Verifier: không đổi gì — rotate trong suốt

```javascript
import { createRemoteJWKSet, jwtVerify } from 'jose';
const JWKS = createRemoteJWKSet(new URL('https://auth.example.com/.well-known/jwks.json'));

async function verify(token) {
  const { payload } = await jwtVerify(token, JWKS, { algorithms: ['RS256'] });
  return payload; // jose tự chọn khóa theo header.kid; rotate trong suốt với verifier
}
```

---

## 13. Anti-patterns cần tránh

| Anti-pattern | Hậu quả | Làm đúng |
|--------------|---------|----------|
| Thay khóa cũ → mới tức thời, xóa khóa cũ | Token cũ còn hạn chết hàng loạt (§1) | Overlap: giữ khóa cũ tới khi token cũ hết hạn |
| Ký bằng khóa mới ngay khi vừa thêm vào JWKS | Verifier cache cũ chưa thấy → 401 token mới | Pending → đợi ≥ MAX cache/CDN TTL → mới Active |
| Tính lan truyền theo cache app, quên CDN | Region sau CDN 401 cả giờ | Lấy MAX mọi lớp cache (§8) |
| Không gắn `kid` vào token | Không phân biệt được khóa khi có nhiều khóa | Luôn set `header.kid` |
| Overlap tính theo access, quên id/token dài | Token dài hạn chết sớm | Tính overlap theo loại sống lâu nhất (§7) |
| Refresh token là JWT ký cùng khóa access, TTL dài | Overlap phình theo refresh; khó revoke | Refresh opaque + tra store, hoặc khóa riêng |
| Hủy khóa cũ ngay khi promote khóa mới | Không rollback được nếu khóa mới lỗi | Giữ khóa cũ suốt overlap (mạng an toàn) |
| Overlap một khóa **đã bị lộ** | Vẫn chấp nhận token giả của attacker | Lộ khóa → gỡ ngay, runbook khẩn (§10) |
| Gỡ khóa "theo giờ" mà không nhìn metric | Gỡ sớm → 401; gỡ muộn → blast radius | Data-driven retirement: verify{kid}≈0 (§11) |
| Private key nằm trên disk app | Lộ qua log/dump/SSRF | Ký qua KMS/HSM, key không export (§9) |
| Rotate thủ công, không quy trình | Sai bước giữa khủng hoảng | Tự động hóa, idempotent, diễn tập định kỳ |
| Không bao giờ rotate ("đang chạy ổn") | Blast radius lớn khi lộ; lần đầu rotate là lúc khẩn | Rotate định kỳ để quen tay |

---

## 14. Tóm tắt — Cheat sheet

- Công bố B trước và xác nhận verifier thấy B.
- Chuyển ký sang B; giữ A để verify đến hết cửa sổ chấp nhận.
- Theo dõi lỗi chọn khóa và diễn tập rollback. Nếu lộ khóa, dùng runbook khẩn thay vì quy trình định kỳ.

**3 nguyên tắc xương sống:**

1. **Overlap là tất cả.** Khóa mới vào JWKS trước khi ký; khóa cũ ở lại tới khi token cuối hết hạn (và còn là mạng an toàn để rollback). `kid` + JWKS khiến verifier xoay khóa trong suốt, không cần đổi code.
2. **Pending tính theo độ trễ lan truyền THẬT.** Đợi ≥ MAX mọi lớp cache (app + CDN + multi-region) trước khi ký bằng khóa mới; cộng độ trễ này vào margin của overlap.
3. **Rotate định kỳ khác rotate khẩn.** Bình thường tối ưu zero-downtime, gỡ khóa theo metric `verify{kid}≈0`; khi lộ khóa, đảo mục tiêu sang chặn ngay (gỡ khóa + revoke refresh + thu quyền KMS). Và để private key trong KMS/HSM để "lộ app" không thành "lộ khóa".

Đọc kèm: [JWK & JWKS — Deep Dive](/cryptography/jwk-and-jwks/) (hạ tầng phát khóa) và [Token Validation Flow — Deep Dive](/internals/token-validation-flow/) (verifier resolve key qua kid).
