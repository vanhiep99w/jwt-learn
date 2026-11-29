---
title: "Issuing Token — Deep Dive"
description: "Mổ xẻ quy trình cấp JWT sau đăng nhập/refresh/service auth — từ xác thực danh tính tới dựng claims, chọn iat/exp/jti/kid, ký và trả token. Kèm dựng token thật tới từng byte base64url, chọn TTL theo loại token, nguyên tắc tối thiểu claim, idempotency & chống nhân bản, và anti-patterns."
---

# Issuing Token — Deep Dive

## Mục lục

- [Khoảnh khắc cấp token — nơi mọi quyết định bảo mật bắt đầu](#1-khoảnh-khắc-cấp-token--nơi-mọi-quyết-định-bảo-mật-bắt-đầu)
- [Ba ngữ cảnh cấp token](#2-ba-ngữ-cảnh-cấp-token)
- [Pipeline cấp token — 6 bước](#3-pipeline-cấp-token--6-bước)
- [Dựng claims — đặt gì vào, bỏ gì ra](#4-dựng-claims--đặt-gì-vào-bỏ-gì-ra)
- [Dựng token thật tới từng byte](#5-dựng-token-thật-tới-từng-byte)
- [Chọn TTL — exp bao lâu cho từng loại](#6-chọn-ttl--exp-bao-lâu-cho-từng-loại)
- [jti, kid & iat — ba field vận hành hay bị xem nhẹ](#7-jti-kid--iat--ba-field-vận-hành-hay-bị-xem-nhẹ)
- [Cấp đồng thời access + refresh](#8-cấp-đồng-thời-access--refresh)
- [Code thực chiến — issuer hoàn chỉnh](#9-code-thực-chiến--issuer-hoàn-chỉnh)
- [Anti-patterns cần tránh](#10-anti-patterns-cần-tránh)
- [Tóm tắt — Cheat sheet](#11-tóm-tắt--cheat-sheet)

---

## 1. Khoảnh khắc cấp token — nơi mọi quyết định bảo mật bắt đầu

Mọi bài về JWT thường tập trung vào *verify*. Nhưng verify chỉ kiểm tra lại những gì đã được quyết định lúc **cấp**. Một token sống 24 giờ, mang claim `role: admin` sai, hay thiếu `aud` — verifier không sửa được; nó chỉ trung thành thực thi đúng cái issuer đã ký.

Issuer quyết định chủ thể, quyền, API đích và thời hạn lúc cấp. Verifier xác minh quyết định đã ký, nhưng vẫn phải áp chính sách hiện hành của API.

> [!IMPORTANT]
> Cấp token là **điểm tập trung quyền lực** của cả hệ thống auth: đây là nơi danh tính (sau khi xác thực) được "đóng dấu" thành claim mà hàng chục verifier sẽ tin trong suốt vòng đời token. Sai ở bước cấp = sai ở mọi nơi verify. Doc này mổ xẻ từng quyết định trong khoảnh khắc đó.

---

## 2. Ba ngữ cảnh cấp token

Token được cấp trong ba tình huống khác nhau — mỗi tình huống "chứng minh danh tính" theo cách riêng trước khi issuer chịu ký:

| Ngữ cảnh | Căn cứ cấp | Kết quả |
| --- | --- | --- |
| Đăng nhập người dùng | Đã xác thực user, áp MFA nếu policy yêu cầu | Access token; có thể cấp refresh token |
| Refresh | Phiên và credential refresh còn hiệu lực | Access token mới, có thể kèm refresh token đã xoay |
| Client Credentials | Đã xác thực service client | Access token của service, thường không kèm refresh |

| Ngữ cảnh | Bằng chứng đầu vào | sub là ai | Có refresh không |
|----------|--------------------|-----------|-------------------|
| Đăng nhập | mật khẩu + MFA | người dùng | có |
| Refresh | refresh token | người dùng (giữ nguyên) | có (rotation) |
| Service | client credentials / mTLS | chính service | thường không (cấp lại bằng credentials) |

> [!NOTE]
> Điểm chung: **issuer không bao giờ ký nếu chưa có bằng chứng danh tính hợp lệ.** "Cấp token" luôn là *hệ quả* của một bước xác thực thành công trước đó — không phải hành động độc lập.

---

## 3. Pipeline cấp token — 6 bước

```d2 title="Issuer cấp token từ danh tính và quyền đã xác minh"
shape: sequence_diagram
client: "Client"
issuer: "Auth Server"
store: "Identity Store"
keys: "Key Store"
client -> issuer: "Yêu cầu cấp token"
issuer -> store: "Xác thực subject và tra quyền hiện hành"
store -> issuer: "Danh tính và quyền" {style.stroke-dash: 4}
issuer."Chọn audience, thời hạn và scopes được phép"
issuer -> keys: "Lấy kid của khóa đang active"
keys -> issuer: "Tham chiếu khóa ký" {style.stroke-dash: 4}
issuer."Dựng claims và ký theo policy của issuer"
issuer -> client: "Access token; refresh token nếu có" {style.stroke-dash: 4}
```

- Dừng nếu xác thực không đạt.
- Xét quyền hiện tại và giới hạn theo audience, scope và TTL.
- Ký bằng khóa active, ghi audit với ID và không log raw token.

---

## 4. Dựng claims — đặt gì vào, bỏ gì ra

Đây là quyết định cốt lõi. JWT trong access token thường **không mã hóa** (chỉ ký) — xem [Encoding vs Encryption](/fundamentals/encoding-vs-encryption/) — nên payload **ai đọc cũng được**.

**NÊN đặt (định danh + ủy quyền, không nhạy cảm)**

**iss  — ai cấp           sub — chủ thể (user id, KHÔNG phải email/PII nếu tránh được)**

**aud  — cho dịch vụ nào  exp/iat — thời gian**

**jti  — id token (revoke/log)   scope/roles — quyền (tối thiểu)**

**KHÔNG đặt**

- Mật khẩu, secret, số thẻ, token khác
- PII nhạy cảm (CMND, địa chỉ) — payload đọc được công khai
- Dữ liệu lớn / hay đổi (token phình + stale) — để verifier tra khi cần

> [!WARNING]
> Nguyên tắc **tối thiểu claim (least disclosure)**: chỉ nhét đủ để verifier ra quyết định ủy quyền *mà không phải gọi DB*. Mỗi claim thừa là (1) byte thừa gửi kèm mọi request, (2) dữ liệu có thể đọc bởi bất kỳ ai chặn được token, (3) thông tin dễ **stale** (quyền đổi nhưng token cũ vẫn mang quyền cũ tới khi hết hạn).

Ví dụ token mang role `admin` được cấp lúc 12:00 và hết hạn lúc 13:00. Nếu quyền bị gỡ lúc 12:10, claims không tự cập nhật. Với thao tác nhạy cảm, kiểm quyền hiện hành hoặc thu hồi credential cũ theo policy.

---

## 5. Dựng token thật tới từng byte

Lấy ví dụ cụ thể. Issuer dựng hai object JSON rồi base64url chúng (xem [JWT Structure](/fundamentals/jwt-structure/)).

Ví dụ cấp lúc 2024-06-25 10:40 UTC (`iat = 1719312000`) với TTL 15 phút, nên `exp = 1719312900` (10:55 UTC).

**Header** (JSON 43 byte):

```json
{"alg":"RS256","typ":"JWT","kid":"2024-q3"}
```

```text
base64url(header) =
   eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjIwMjQtcTMifQ
```

**Payload** (JSON 176 byte):

```json
{"iss":"https://auth.example.com","sub":"user_8f3a","aud":"api.payments",
 "iat":1719312000,"exp":1719312900,"jti":"a1b2c3d4",
 "scope":"read:orders write:orders","roles":["user"]}
```

```text
base64url(payload) =
   eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZS5jb20iLCJzdWIiOiJ1c2VyXzhmM2EiLCJhdWQi
   OiJhcGkucGF5bWVudHMiLCJpYXQiOjE3MTkzMTIwMDAsImV4cCI6MTcxOTMxMjkwMCwianRpIjoi
   YTFiMmMzZDQiLCJzY29wZSI6InJlYWQ6b3JkZXJzIHdyaXRlOm9yZGVycyIsInJvbGVzIjpbInVz
   ZXIiXX0
```

**Signing input** và chữ ký:

```text
SigningInput = base64url(header) || "." || base64url(payload)
signature    = base64url(RS256_Sign(privateKey_kid="2024-q3", SigningInput))
Token        = SigningInput || "." || signature
```

> [!NOTE]
> Cơ chế ký chi tiết (RS256/ES256/HS256 ở tầng byte) đã mổ trong [Chữ ký số JWT — Deep Dive](/internals/signature-deep-dive/). Điểm cần nhớ khi *cấp*: chữ ký phủ lên **header + payload** đã base64url — đổi bất kỳ byte claim nào sau khi ký đều làm chữ ký vỡ.

---

## 6. Chọn TTL — exp bao lâu cho từng loại

TTL (`exp - iat`) là đánh đổi giữa **bảo mật** (ngắn = blast radius nhỏ khi lộ) và **trải nghiệm/tải** (ngắn = refresh nhiều hơn).

| Loại token | TTL điển hình | Lý do |
|------------|---------------|-------|
| Access token | 5–15 phút | Lộ thì hết hạn nhanh; refresh gánh việc gia hạn |
| ID token (OIDC) | 5–60 phút | Chỉ để client biết "ai", dùng ngay sau login |
| Refresh token | vài ngày–vài tuần | Sống lâu nhưng **opaque + revoke được** (xem §8) |
| Service token | vài phút–1 giờ | Cấp lại dễ bằng client credentials |

Chọn TTL đủ ngắn để giới hạn rủi ro và đủ dài để không gây refresh liên tục. Dựa vào scope, mức nhạy cảm, khả năng thu hồi và tải đo được của hệ thống.

> [!IMPORTANT]
> TTL access ảnh hưởng trực tiếp tới **overlap window khi xoay khóa** (xem [Key Rotation §7](/cryptography/key-rotation/)) và tới **độ trễ thu hồi** (xem [Revocation & Logout](/lifecycle/revocation-and-logout/)). Đừng chọn TTL dài "cho tiện" — nó kéo theo cả chuỗi hệ quả vận hành.

---

## 7. jti, kid & iat — ba field vận hành hay bị xem nhẹ

| Field | Vai trò vận hành |
| --- | --- |
| `jti` | Định danh token cho audit hoặc thu hồi nhắm đích; không chống replay nếu thiếu cơ chế kiểm |
| `kid` | Gợi ý khóa trong tập khóa đã tin cậy |
| `iat` | Mốc cấp để kiểm tuổi hoặc thu hồi theo thời điểm nếu policy yêu cầu |

> [!TIP]
> `jti` + `iat` mở ra hai cơ chế thu hồi nhẹ: (1) denylist theo `jti` (revoke từng token — xem [Blacklist/Whitelist](/lifecycle/blacklist-whitelist/)); (2) `tokens_valid_after` theo user — đăng xuất toàn bộ bằng cách từ chối mọi token có `iat` trước mốc đó, không cần lưu danh sách token.

---

## 8. Cấp đồng thời access + refresh

Sau đăng nhập, issuer thường cấp **cặp**: access (ngắn, JWT) + refresh (dài, nên **opaque + lưu store**).

| Token được cấp | Client gửi tới |
| --- | --- |
| Access JWT, ví dụ TTL 15 phút | API đích trong audience |
| Refresh opaque lưu hash phía issuer | Token endpoint; cần trạng thái để rotation hoặc revoke |

**Vì sao refresh nên OPAQUE + lưu store (không phải JWT tự-verify)**

- Revoke được TỨC THÌ (xóa/đánh dấu ở DB) — JWT tự-verify thì không
- Hỗ trợ ROTATION + reuse detection (mỗi lần refresh đổi token mới; nếu token cũ bị dùng lại → dấu hiệu bị trộm → thu hồi cả họ token)

> [!IMPORTANT]
> Tách rõ vai trò: **access để gọi API (stateless, ngắn), refresh để gia hạn (stateful, dài, revoke được)**. Chi tiết hai loại và refresh rotation ở [Access Token vs Refresh Token](/lifecycle/access-token-vs-refresh-token/).

---

## 9. Code thực chiến — issuer hoàn chỉnh

```javascript
import { SignJWT } from 'jose';
import { randomBytes, createHash } from 'crypto';

// kid + private key của khóa ĐANG ACTIVE (xem Key Rotation)
const ACTIVE_KID = '2024-q3';
const privateKey = /* load private key cho ACTIVE_KID */;

async function issueAccessToken(user, audience) {
  // 2. Phân quyền: lấy quyền HIỆN HÀNH, không cache quyền cũ
  const { roles, scopes } = await loadCurrentAuthz(user.id);

  // 3. Dựng claims tối thiểu-đủ-dùng
  return new SignJWT({
    scope: scopes.join(' '),
    roles,                              // tối thiểu — không nhét PII
  })
    .setProtectedHeader({ alg: 'RS256', kid: ACTIVE_KID })  // 4+5
    .setIssuer('https://auth.example.com')
    .setSubject(user.id)                // sub = id, KHÔNG phải email
    .setAudience(audience)              // ghim đúng dịch vụ tiêu thụ
    .setIssuedAt()                      // iat = now
    .setExpirationTime('15m')           // exp ngắn
    .setJti(randomBytes(16).toString('hex'))  // jti 128-bit
    .sign(privateKey);
}

// Refresh token: OPAQUE, lưu HASH (không lưu plaintext)
async function issueRefreshToken(user, sessionId) {
  const raw = randomBytes(32).toString('base64url');   // token thật trả cho client
  const hash = createHash('sha256').update(raw).digest('hex');
  await db.refreshTokens.insert({
    hash, userId: user.id, sessionId,
    expiresAt: Date.now() + 7 * 864e5,  // 7 ngày
    rotatedFrom: null,
  });
  return raw;   // chỉ client giữ bản gốc; server chỉ có hash
}
```

> [!WARNING]
> Đừng để client chọn `alg` hay TTL. Issuer **cố định** thuật toán (`RS256`) và thời hạn. Mọi tham số ảnh hưởng bảo mật phải do issuer quyết, không phải tham số đầu vào từ request.

---

## 10. Anti-patterns cần tránh

| Anti-pattern | Hậu quả | Làm đúng |
|--------------|---------|----------|
| Cấp token khi xác thực chưa chắc chắn | Token hợp lệ cho danh tính sai | Chỉ ký sau khi xác thực + MFA OK |
| Nhét PII/secret vào payload | Lộ dữ liệu (payload đọc được) | Tối thiểu claim; cần bí mật → JWE |
| Cache quyền cũ khi cấp lại | Token mang quyền đã bị thu hồi | Lấy roles/scope tại thời điểm cấp |
| TTL access dài (giờ/ngày) | Lộ là nguy hiểm lâu; revoke chậm | 5–15'; dùng refresh để gia hạn |
| Refresh là JWT tự-verify | Không revoke được tức thì | Refresh opaque + lưu hash + rotation |
| Không gắn `kid` | Không xoay khóa được | Luôn gắn kid active vào header |
| `jti` đoán được / trùng | Replay, revoke sai token | jti từ CSPRNG, đủ entropy |
| Quên `aud` | Token dùng nhầm dịch vụ | Luôn ghim `aud` đúng consumer |
| Để client chọn alg/TTL | Tham số bảo mật bị thao túng | Issuer cố định alg + thời hạn |

---

## 11. Tóm tắt — Cheat sheet

- Xác thực chủ thể, tính quyền hiện hành, chọn audience và TTL.
- Giữ claims tối thiểu và ký bằng khóa active phù hợp với policy.
- Nếu có refresh token, quản lý theo phiên và không gửi cho resource API.

**3 nguyên tắc xương sống:**

1. **Cấp là nơi quyền lực tập trung — quyết định 1 lần, thực thi ở mọi verifier.** Sai claim/TTL/aud lúc cấp không sửa được về sau.
2. **Tối thiểu claim, TTL ngắn.** Payload đọc được công khai và dễ stale; nhét ít, hết hạn nhanh, dùng refresh để gia hạn.
3. **Tách access (JWT ngắn) khỏi refresh (opaque revoke được), gắn kid + jti.** Đây là nền cho xoay khóa, thu hồi và audit về sau.

Đọc tiếp: [Access Token vs Refresh Token — Deep Dive](/lifecycle/access-token-vs-refresh-token/).
