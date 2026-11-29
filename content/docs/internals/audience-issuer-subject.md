---
title: "Audience, Issuer, Subject — Ba Claim Định Danh"
description: "Mổ xẻ 3 claim định danh cốt lõi của JWT — sub (token này là của ai), iss (ai phát hành), aud (token này dành cho service nào) — cùng bài toán multi-audience, issuer confusion, sub namespace, và vì sao verify không check iss/aud là mở toang cửa. Văn phong đời thường, ẩn dụ thư tín, kèm code."
---

# Audience, Issuer, Subject — Ba Claim Định Danh

## Mục lục

- [Token của service A dùng được cho service B — vì sao?](#1-token-của-service-a-dùng-được-cho-service-b--vì-sao)
- [Ba claim định danh — ai, của ai, cho ai](#2-ba-claim-định-danh--ai-của-ai-cho-ai)
- [sub — Subject: token này là của ai](#3-sub--subject-token-này-là-của-ai)
- [iss — Issuer: ai phát hành token này](#4-iss--issuer-ai-phát-hành-token-này)
- [aud — Audience: token này dành cho service nào](#5-aud--audience-token-này-dành-cho-service-nào)
- [Hai claim bị bỏ qua nhiều nhất — và hậu quả](#6-hai-claim-bị-bỏ-qua-nhiều-nhất--và-hậu-quả)
- [Multi-audience — một token cho nhiều service](#7-multi-audience--một-token-cho-nhiều-service)
- [Issuer confusion — tấn công dùng token chéo issuer](#8-issuer-confusion--tấn-công-dùng-token-chéo-issuer)
- [sub namespace — định danh toàn cục vs theo tenant](#9-sub-namespace--định-danh-toàn-cục-vs-theo-tenant)
- [Code thực chiến — validate sub/iss/aud đầy đủ](#10-code-thực-chiến--validate-subissaud-đầy-đủ)
- [Tóm tắt — Cheat sheet](#11-tóm-tắt--cheat-sheet)

---

## 1. Token của service A dùng được cho service B — vì sao?

Một hệ thống có nhiều service dùng chung auth server và cùng key verify — ví dụ Blog và Wallet. Token được cấp riêng cho Blog (có `aud="blog-service"`), nhưng lại gọi được API của Wallet. Lý do: Wallet verify chữ ký đúng, check `exp` và `sub` đầy đủ, nhưng **không check `aud`** — nó không hề hỏi *"token này có thực sự dành cho mình không?"*. Token Blog biến thành chìa khoá mở được cả Wallet.

Đó là **cross-service token reuse** — lỗ hổng điển hình khi `aud` (audience) và `iss` (issuer) bị bỏ qua khi verify. Token vốn dành cho mục đích hẹp lại mở được service khác, phá vỡ ranh giới giữa các service.

> [!IMPORTANT]
> Verify chữ ký đúng chưa đủ; phải check token **dành cho service này** (`aud`) và **do đúng issuer phát hành** (`iss`). Đây là hai claim hay bị skip nhất — và là nguồn gốc của đa số lỗ hổng cross-service. Phần sau mổ xẻ chi tiết 3 claim định danh cốt lõi: `sub`, `iss`, `aud`.

---

## 2. Ba claim định danh — ai, của ai, cho ai

JWT có ba claim định danh cốt lõi, mỗi cái trả lời **một câu hỏi khác nhau**:

### 2.1. Bảng tổng quan

| Claim | Tên | Câu hỏi trả lời | Ví dụ |
|-------|-----|-----------------|-------|
| `sub` | Subject | Token này **của ai**? | `"sub": "user-123"` |
| `iss` | Issuer | **Ai phát hành** token? | `"iss": "https://auth.myapp.com"` |
| `aud` | Audience | Token **dành cho service nào**? | `"aud": "wallet-service"` |

```json
{
  "iss": "https://auth.example.invalid",
  "sub": "user-123",
  "aud": "wallet-service",
  "exp": 1750000900
}
```

### 2.2. Ẩn dụ: thư tín

Hiểu bằng đời thường — JWT giống **một bức thư**:

| Ẩn dụ lá thư | Claim | Câu hỏi |
| --- | --- | --- |
| Địa chỉ người gửi | `iss` | Issuer nào cấp token? |
| Người hoặc service được nhắc tới | `sub` | Token nói về chủ thể nào? |
| Người nhận | `aud` | Bên nhận nào được phép dùng token? |

Thư gửi cho **Wallet** mà Blog lỡ đọc được → Blog phải tự hỏi: *"thư này có gửi cho mình không?"* (check `aud`). Nếu không check, Blog đọc lén thư Wallet → leak.

> [!NOTE]
> Cả 3 claim đều là **registered claim** trong RFC 7519 — có nghĩa chuẩn, thư viện JWT hỗ trợ validate native. Nhưng **mặc định thư viện không require** — phải config verifier chủ động check. Đây là gap tạo ra đa số lỗ hổng cross-service.

---

## 3. sub — Subject: token này là của ai

`sub` (Subject) là claim định danh **chủ thể** của token — thường là **user ID**. Đây là claim quen thuộc nhất, dùng trong mọi app.

### 3.1. sub chứa gì

```json
{
  "sub": "user-123456",
  "iss": "https://auth.myapp.com",
  "aud": "api",
  "exp": 1735689600
}
```

`sub` là **string** — nội dung do issuer quyết định, thường là:

| Loại token | `sub` thường là |
|-----------|-----------------|
| User access token | User ID (`"user-123"`, `"auth0|abc"`) |
| Service token (machine) | Client ID (`"service-payment"`) |
| OAuth delegated | User ID gốc (người ủy quyền) |

### 3.2. Quy tắc: sub phải duy nhất (trong scope issuer)

`sub` phải **độc nhất trong scope của issuer** — không hai user cùng `sub`. Nhưng `sub` **không cần độc nhất toàn cục** giữa các issuer — `iss:auth-A, sub:user-1` khác `iss:auth-B, sub:user-1`.

Hai issuer có thể cùng cấp `sub=user-1`. Dùng cặp `(iss, sub)` để định danh trong hệ thống nhận nhiều issuer; đừng gộp hai tài khoản chỉ vì `sub` giống nhau.

### 3.3. Vì sao sub thường là ID, không phải email

Nhiều developer mới dùng `sub = email` (`"sub": "anne@example.com"`). Đây là anti-pattern:

Email có thể đổi hoặc được cấp lại. Dùng ID chủ thể ổn định cho `sub`; giữ email ở claim riêng nếu nghiệp vụ cần.

<Callout title="sub = stable ID, không phải thuộc tính thay đổi được">
`sub` phải là **định danh ổn định** — không đổi trong vòng đời user. User ID, UUID, opaque ID là tốt. Email, username, phone là tệ vì user có thể đổi. Khi `sub` đổi, mọi token cũ gắn với `sub` cũ trở nên vô nghĩa → race condition, audit log đứt gãy.
</Callout>

---

## 4. iss — Issuer: ai phát hành token này

`iss` (Issuer) định danh **bên phát hành** token — thường là **URL của auth server**. Verifier check `iss` để đảm bảo token do đúng nguồn cấp.

### 4.1. iss thường là gì

```json
{
  "iss": "https://auth.myapp.com",
  "sub": "user-123"
}
```

`iss` là **string**, thường là URL (để có namespace rõ ràng):

| Issuer ví dụ | Ý nghĩa |
|---------------|---------|
| `"https://auth.myapp.com"` | Auth server chính |
| `"https://auth.myapp.com/realms/tenant-A"` | Auth server cho tenant A (Keycloak realm) |
| `"my-app-internal"` | Issuer nội bộ (không URL, ít dùng) |

### 4.2. Vì sao phải check iss

Một hệ thống có thể có **nhiều issuer** cùng dùng key verify (hoặctin tưởng cùng JWKS). Không check `iss` → token từ issuer lạ được chấp nhận.

| Môi trường | Issuer kỳ vọng |
| --- | --- |
| Test | `https://test-auth.example.invalid` |
| Production | `https://auth.example.invalid` |

<Callout type="error" title="iss phân biệt môi trường">
Trong hệ thống có nhiều môi trường (dev/staging/prod) hoặc nhiều tenant, **không check `iss`** = token từ môi trường này dùng được cho môi trường khác. Đây là lỗi rất phổ biến khi dev/test/prod share key (misconfiguration). Check `iss` nghiêm ngặt chặn hoàn toàn tấn công này — token test có `iss=test` sẽ bị prod reject.
</Callout>

### 4.3. Verify iss đúng cách

Cấu hình giá trị issuer chính xác và khóa gắn với issuer đó. Nếu token từ issuer khác, từ chối; không tra metadata từ URL tùy ý lấy trong token.

`iss` phải là **exact match** (khớp chính xác chuỗi), không phải substring match. `"https://auth.myapp.com"` ≠ `"https://auth.myapp.com.evil.com"` (tên miền giả mạo).

---

## 5. aud — Audience: token này dành cho service nào

`aud` (Audience) định danh **service đích** của token. Đây là claim **bị bỏ qua nhiều nhất** và cũng **nguy hiểm nhất** khi bỏ qua (như bối cảnh §1).

### 5.1. aud chứa gì

```json
{
  "aud": "wallet-service",
  "sub": "user-123",
  "iss": "https://auth.myapp.com"
}
```

`aud` có thể là **string** hoặc **array of strings** (nhiều audience):

```json
// Một audience
"aud": "wallet-service"

// Nhiều audience
"aud": ["wallet-service", "blog-service"]
```

### 5.2. Vì sao aud quan trọng — giới hạn phạm vi token

`aud` định nghĩa **token này chỉ được dùng cho service nào**. Khi mỗi service check `aud`, token cấp cho Blog **không dùng được cho Wallet** — chặn cross-service reuse.

| `aud` | Blog API | Wallet API |
| --- | --- | --- |
| `blog-service` | Có thể chấp nhận nếu qua các kiểm tra khác | Từ chối |
| `wallet-service` | Từ chối | Có thể chấp nhận nếu qua các kiểm tra khác |

### 5.3. Verify aud đúng cách

Mỗi service config một `aud` mong đợi, verify token có chứa `aud` đó:

Wallet chấp nhận khi `aud` là `wallet-service` hoặc list chứa chính xác giá trị đó. Chuỗi chứa tên như một substring không đủ.

<Callout type="warn" title="aud là ranh giới service, không phải option">
Nhiều team coi `aud` là "tuỳ chọn" vì single-service ban đầu. Nhưng khi hệ thống lớn lên (thêm service thứ 2, thứ 3), không có `aud` = mọi token dùng chéo. **Luôn đặt `aud` từ ngày 1**, ngay cả khi chỉ có 1 service — chi phí rẻ, tránh refactor đau đớn sau. Đây là best practice RFC 8725.
</Callout>

---

## 6. Hai claim bị bỏ qua nhiều nhất — và hậu quả

Thống kê từ các incident JWT thực tế: **`iss` và `aud` là hai claim bị skip verify nhiều nhất**. Lý do phổ biến:

### 6.1. Vì sao hay bị bỏ qua

| Lý do | Tại sao sai |
|-------|-------------|
| *"Mình chỉ có 1 issuer, khỏi check iss"* | Khi thêm issuer thứ 2 → token chéo → refactor vội |
| *"Mình chỉ có 1 service, khỏi check aud"* | Khi thêm service thứ 2 → cross-service reuse (như §1) |
| *"Thư viện mặc định không check"* | Đúng — phải config chủ động, đó là gap |
| *"Check iss/aud làm chậm"* | Sai — string compare ~0.001ms, không đáng kể |

### 6.2. Hậu quả thực tế

| Bỏ qua | Hậu quả |
| --- | --- |
| `iss` | Không phân biệt đủ môi trường hoặc issuer được phép phát token |
| `aud` | Token có chữ ký đúng nhưng cấp cho API khác có thể bị chấp nhận |
| Cả hai | Phạm vi tin cậy không còn tương ứng với profile của API |

> [!IMPORTANT]
> Nguyên tắc: **luôn verify cả `iss` và `aud`**, kể cả khi hệ thống chỉ có 1 issuer/1 service. Chi phí bỏ qua = không gì, chi phí bỏ lỡ = incident bảo mật. Đây là top best practice trong [RFC 8725](https://datatracker.ietf.org/doc/html/rfc8725) và OWASP JWT Cheat Sheet.

---

## 7. Multi-audience — một token cho nhiều service

Đôi khi một token cần dùng cho **nhiều service** cùng lúc (vd token người dùng cuối gọi cả API + thông báo push). `aud` hỗ trợ dạng array.

### 7.1. Khi nào cần multi-audience

```json
{
  "aud": ["api-service", "push-service", "analytics-service"],
  "sub": "user-123"
}
```

| Tình huống | Có cần multi-aud? |
|-----------|-------------------|
| User gọi 1 API duy nhất | Không — `aud` đơn |
| User gọi API + push notification | Có thể — multi-aud |
| Service-to-service delegation | Thường aud đơn |

### 7.2. Trade-off multi-audience

| Phương án | Đánh đổi |
| --- | --- |
| Một token nhiều audience | Ít credential hơn cho client nhưng token lộ có phạm vi rộng hơn |
| Token riêng theo API | Ràng buộc audience/scope tốt hơn; client hoặc service cần nhiều lượt cấp/đổi token |

<Callout type="warn" title="Multi-audience tăng blast radius">
Khi `aud = [blog, wallet]`, token lộ → kẻ tấn công dùng được cho cả Blog **và** Wallet. Trong khi đó nếu chia 2 token riêng (`aud=blog` và `aud=wallet`), lộ token Blog chỉ ảnh hưởng Blog. **Best practice: aud đơn** cho service nhạy cảm; multi-aud chỉ cho các service cùng mức độ nhạy cảm. Không bao giờ gộp service nhạy cảm (payment) với service ít nhạy cảm (blog) trong cùng token.
</Callout>

### 7.3. Token exchange — aud cho service khác

Khi user cần gọi service có `aud` khác, **không sửa token** — dùng **token exchange** (RFC 8693) để lấy token mới có `aud` đúng:

```d2 title="Đổi audience khi được phép, không sửa token nguồn"
direction: right
client: Client có token cho Blog
auth: Auth Server xác minh token nguồn
policy: Được cấp quyền vào Wallet? {shape: diamond}
new: Access token mới có aud Wallet
wallet: Wallet verify token và kiểm quyền
reject: Yêu cầu đổi token bị từ chối
client -> auth -> policy
policy -> new: Có
new -> wallet: Client gọi Wallet
policy -> reject: Không
```

Chi tiết: [oauth2-oidc-integration](/implementation/oauth2-oidc-integration/).

---

## 8. Issuer confusion — tấn công dùng token chéo issuer

Một family attack kinh điển liên quan tới `iss`: **issuer confusion** — kẻ tấn công dùng token từ issuer này cho verifier tin tưởng issuer khác.

### 8.1. Kịch bản tấn công

Khi tin nhiều issuer, phân biệt chính sách và chất lượng xác thực của từng issuer. Không để một issuer có mức đảm bảo thấp hơn cấp quyền tương đương issuer chính chỉ vì cấu trúc claims giống nhau.

### 8.2. Biến thể: key confusion (RS256 → HS256)

Một biến thể nguy hiểm hơn kết hợp với [algorithm-confusion](/security/algorithm-confusion/): kẻ tấn công dùng **public key của RS256 issuer** làm HMAC secret, tạo token giả `alg=HS256`:

Ràng buộc mỗi issuer với bộ khóa, key type, thuật toán và token profile riêng. Từ chối token không đáp ứng tất cả các điều kiện, thay vì thử sang bộ khóa khác.

<Callout type="error" title="Whitelist cả alg lẫn iss">
Lỗi issuer confusion và algorithm confusion thường đi cùng nhau. Phòng thủ kép: (1) **whitelist thuật toán** ở verifier (chỉ RS256, không HS256), (2) **whitelist issuer** (chỉ accept iss từ danh sách cứng). Một trong hai lỏng lẻo → mở đường tấn công. Xem: [algorithm-confusion](/security/algorithm-confusion/).
</Callout>

### 8.3. Phòng thủ issuer confusion

- Liệt kê issuer được tin theo API.
- Ràng buộc khóa và allowed algorithms theo issuer.
- Kiểm issuer, audience và profile trước khi áp quyền; ánh xạ subject theo `(iss, sub)`.

> [!TIP]
> Best practice: **bind issuer với key**. Mỗi issuer có key riêng, verifier chọn key dựa trên `iss` trong token. Token iss-A chỉ verify được bằng key-A — chặn hoàn toàn confusion.

---

## 9. sub namespace — định danh toàn cục vs theo tenant

Trong multi-tenant, `sub` đặt sao cho đúng? Có hai mô hình, ảnh hưởng tới thiết kế.

### 9.1. Hai mô hình sub

| Mô hình | Ví dụ | Ưu/nhược |
|---------|-------|----------|
| **Toàn cục** (global unique) | `"sub": "user-uuid-1234"` | Đơn giản, sub độc nhất mọi nơi |
| **Theo tenant** | `"sub": "tenant-A:user-1"` | Cần parse, dễ trộn logic |

| Mô hình `sub` | Khi diễn giải |
| --- | --- |
| ID user ổn định toàn ứng dụng | Giữ tenant ở claim riêng và xác minh membership |
| Subject theo tenant hoặc sector | Phải hiểu định danh trong đúng context; không so chỉ chuỗi `sub` giữa các ranh giới |

### 9.2. Vì sao tách sub và tid

Trong [multi-tenant-saas](/case-studies/multi-tenant-saas/), mình đã nói: `sub` là định danh user, `tid` là tenant. Tách bạch hai thứ:

Ví dụ `{"sub":"user-uuid","tid":"tenant-A"}`. Claim `sub` cho biết chủ thể, `tid` cho biết tenant. API kiểm cả tenant của tài nguyên, không suy ra từ hình dạng `sub`.

> [!NOTE]
> Quy tắc: `sub` = định danh user **ổn định, độc nhất toàn cục** (UUID). `tid` = tenant, claim riêng. Đừng nhét tenant vào `sub` — tách bạch làm code rõ hơn, DB query nhanh hơn, audit trail sạch hơn. Chi tiết: [multi-tenant-saas](/case-studies/multi-tenant-saas/).

---

## 10. Code thực chiến — validate sub/iss/aud đầy đủ

Mẫu code Node.js validate đầy đủ 3 claim định danh + chữ ký + exp.

```typescript
import jwt, { JwtPayload } from 'jsonwebtoken';

// Mỗi service config riêng expected iss + aud
const SERVICE_CONFIG = {
  expectedIssuer: 'https://auth.myapp.com',
  expectedAudience: 'wallet-service',   // service này là Wallet
  allowedAlgorithms: ['RS256'],
};

export function validateToken(token: string): JwtPayload {
  const payload = jwt.verify(token, getPublicKey(), {
    algorithms: SERVICE_CONFIG.allowedAlgorithms,  // whitelist alg
    issuer: SERVICE_CONFIG.expectedIssuer,          // ★ check iss
    audience: SERVICE_CONFIG.expectedAudience,      // ★ check aud
    // exp, nbf tự check
  }) as JwtPayload;

  // ★ Require sub (một số thư viện không require)
  if (!payload.sub) {
    throw new Error('token missing sub claim');
  }

  // (Multi-tenant) Require tid nếu service là multi-tenant
  if (MULTI_TENANT && !payload.tid) {
    throw new Error('token missing tid claim');
  }

  return payload;
}

// Khi phát hành token — đặt đủ iss + aud + sub
export function issueAccessToken(userId: string, audience: string): string {
  return jwt.sign(
    {
      sub: userId,                                  // ★ của ai
      iss: 'https://auth.myapp.com',                // ★ ai cấp
      aud: audience,                                // ★ cho service nào
      tid: getCurrentTenant(),
      exp: Math.floor(Date.now() / 1000) + 15 * 60,
      iat: Math.floor(Date.now() / 1000),
    },
    PRIVATE_KEY,
    { algorithm: 'RS256', keyid: 'key-2024-Q3' },
  );
}
```

<Callout type="warn" title="Mặc định thư viện require — nhưng hãy check">
Tin tốt: `jsonwebtoken` (Node), PyJWT (Python), jjwt (Java) đều có option `issuer` và ` audience` built-in — khi config, thư viện reject token sai iss/aud tự động. Tin xấu: **phải chủ động config** — mặc định không check. Nguyên tắc: **mọi verifier đều phải set `issuer` + `audience`**, không có ngoại lệ. Đây là 2 dòng config rẻ tiền phòng tránh cả family attack.
</Callout>

---

## 11. Tóm tắt — Cheat sheet

**Ba claim định danh:**

- `iss`: issuer đã cấu hình, cùng nguồn khóa tin cậy.
- `sub`: chủ thể trong không gian tên của issuer.
- `aud`: API hoặc client đích theo profile.
- Không chuyển token sang API khác nếu audience không cho phép; xin token đúng audience.

**5 nguyên tắc bất di bất dịch:**

| # | Nguyên tắc | Vì sao |
|---|-----------|--------|
| 1 | **Luôn verify `iss`** | Chặn token chéo môi trường/issuer |
| 2 | **Luôn verify `aud`** | Chặn cross-service token reuse |
| 3 | **`sub` = stable ID, không phải email** | Tránh vỡ liên kết khi user đổi info |
| 4 | **Multi-tenant: tách `sub` và `tid`** | Code rõ, DB nhanh, audit sạch |
| 5 | **Whitelist cả alg + iss + aud** | Phòng thủ đôi (algorithm + issuer confusion) |

**Bảng verify bắt buộc:**

| Claim | Verifier phải làm | Mặc định thư viện |
|-------|-------------------|-------------------|
| `sub` | Require có (không null) | Không require |
| `iss` | Exact match với expected | Không check |
| `aud` | Contains expected_aud | Không check |
| `exp` | Reject nếu quá hạn | Check nếu có, không require |

**Bốn câu hỏi thường gặp:**

- **Token Blog dùng được cho Wallet sao?** — Có, nếu Wallet không check `aud`. Đây là lỗi cross-service reuse.
- **Nhiều service, có cần nhiều key?** — Không. Key có thể share, nhưng mỗi service phải check `aud` riêng.
- **`sub` nên là gì?** — User ID/UUID ổn định, độc nhất toàn cục. Không dùng email/username.
- **Multi-tenant, sub để sao?** — `sub` = user ID toàn cục + `tid` = tenant ID (claim riêng). Đừng ghép.

---

## Tài liệu tham khảo

- [RFC 7519 §4.1.2 — `sub` claim](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.2)
- [RFC 7519 §4.1.1 — `iss` claim](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.1)
- [RFC 7519 §4.1.3 — `aud` claim](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.3)
- [RFC 8725 §3.6 — Use aud and iss appropriately](https://datatracker.ietf.org/doc/html/rfc8725#section-3.6)
- Trong repo: [claims](/fundamentals/claims/), [token-validation-flow](/internals/token-validation-flow/), [multi-tenant-saas](/case-studies/multi-tenant-saas/), [algorithm-confusion](/security/algorithm-confusion/).
