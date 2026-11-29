---
title: "OAuth2 và OIDC Integration"
description: "Tích hợp OAuth2 và OpenID Connect ở tầng giao thức: vì sao dùng provider thay vì tự build auth, tổng quan các grant type (Authorization Code + PKCE, Client Credentials, Refresh, Password, Implicit), ba loại token (access, refresh, ID), discovery document, scopes vs claims, bảng chọn grant theo use case, anti-patterns và cheat sheet."
---

## Mục lục

- [1. Bối cảnh: đỡ viết 2.000 dòng auth — rồi bị tấn công](#1-bối-cảnh-đỡ-viết-2000-dòng-auth--rồi-bị-tấn-công)
- [2. Tổng quan: OAuth2 + OIDC là gì](#2-tổng-quan-oauth2--oidc-là-gì)
- [3. Hai lớp: ủy quyền (OAuth2) và xác thực (OIDC)](#3-hai-lớp-ủy-quyền-oauth2-và-xác-thực-oidc)
- [4. Ba loại token: access, refresh, ID](#4-ba-loại-token-access-refresh-id)
- [5. OAuth2 grant types — tổng quan](#5-oauth2-grant-types--tổng-quan)
- [6. Discovery document: `.well-known/openid-configuration`](#6-discovery-document-well-knownopenid-configuration)
- [7. Scopes vs claims](#7-scopes-vs-claims)
- [8. Chọn grant type theo use case](#8-chọn-grant-type-theo-use-case)
- [9. Authorization Code + PKCE: luồng đầy đủ](#9-authorization-code--pkce-luồng-đầy-đủ)
- [10. Anti-patterns](#10-anti-patterns)
- [11. Câu hỏi thường gặp](#11-câu-hỏi-thường-gặp)
- [12. Cheat sheet](#12-cheat-sheet)
- [Tài liệu tham khảo](#tài-liệu-tham-khảo)

---

## 1. Bối cảnh: đỡ viết 2.000 dòng auth — rồi bị tấn công

Một team startup quyết định "auth thì tự viết cũng được, có khó gì". Họ dựng bảng `users`, endpoint `/login` trả JWT, rồi tự lo:

- Đăng ký, đăng nhập, quên mật khẩu, đặt lại mật khẩu, verify email
- Session, refresh, rotation, revoke, multi-device
- Bcrypt + salt, chính sách mật khẩu, khóa tài khoản khi sai nhiều lần
- 2FA qua SMS, email, TOTP — rồi khôi phục khi mất thiết bị
- MFA theo bước, "nhớ thiết bị này", login anomaly detection
- SSO với Google, Microsoft, SAML cho khách hàng doanh nghiệp
- Audit log, consent screen, quản lý session của bên thứ ba
- … và rồi một CVE mới trên thư viện JWT, một cuộc review bảo mật phát hiện ký tự `none` vẫn được chấp nhận

Ba tháng sau, "module auth" vẫn chiếm phần lớn thời gian của 2 backend dev, còn tính năng chính thì đình trệ. Và cái module đó **vẫn kém an toàn hơn** Keycloak hay Auth0 — vốn được hàng nghìn người đánh giá, fix CVE trong vài giờ.

> [!IMPORTANT]
> Auth là **nguy hiểm, tốn thời gian, và không tạo ra lợi thế cạnh tranh**. OAuth2 + OIDC là giao thức chuẩn để **giao việc đó cho một provider** (Auth0, Keycloak, AWS Cognito, Okta, Google Identity…). Bạn đăng ký user, cấp token, verify token ở API — phần khó nhất (lưu mật khẩu, MFA, SSO, revoke) do provider lo. Doc này giải thích giao thức ở **tầng protocol**, để bạn hiểu mình đang dùng gì.

---

## 2. Tổng quan: OAuth2 + OIDC là gì

| Vai trò | Trách nhiệm |
| --- | --- |
| OAuth 2.0 | Ủy quyền truy cập tài nguyên; access token dành cho resource API |
| OpenID Connect | Thêm lớp xác thực; ID token là kết quả đăng nhập mà client xác minh |
| Identity Provider | Cấp token và công bố metadata giao thức |
| Relying Party / Client | Khởi tạo luồng, đối chiếu callback và xác minh ID token |

OAuth2 ra đời trước để giải bài toán **ủy quyền** (delegated authorization): "tôi muốn app Photo Printer đọc ảnh của tôi trên Google Photos, nhưng không muốn đưa mật khẩu Google cho nó". OIDC được xây **lên trên** OAuth2 để thêm **xác thực** (authentication): "người vừa đăng nhập vào app của tôi thực sự là alice@example.com". Hầu hết app hiện đại dùng **cả hai cùng lúc** — và gọi chung là "đăng nhập bằng OAuth2/OIDC".

---

## 3. Hai lớp: ủy quyền (OAuth2) và xác thực (OIDC)

Một nhầm lẫn kinh điển: **dùng OAuth2 (không có OIDC) để đăng nhập thì KHÔNG AN TOÀN**.

Ứng dụng xác minh đăng nhập bằng ID token theo policy của OIDC client. API kiểm access token theo policy của resource server. Hai loại token không thay thế nhau.

| Khía cạnh | OAuth2 (riêng) | OpenID Connect |
|-----------|----------------|----------------|
| Mục đích | Ủy quyền truy cập tài nguyên | Xác thực danh tính + ủy quyền |
| Token chính | Access token | **ID token** (+ access token) |
| Trả về "tôi là ai"? | Không đáng tin cậy | Có, qua ID token đã ký |
| Endpoint thêm | — | `/userinfo`, `id_token` trong response |
| Dùng cho "login"? | ❌ Không (bất chấp tên) | ✅ Có |

> [!TIP]
> Quy tắc nhanh: **muốn đăng nhập → OIDC; muốn gọi API thay user → OAuth2**. Thực tế 99% app cần cả hai, nên luôn bật OIDC khi config provider.

---

## 4. Ba loại token: access, refresh, ID

Đây là phần hay gây lẫn. Khi đăng nhập qua OIDC, provider thường trả về **cả ba** loại token — mỗi loại một mục đích, một người nhận, một cách xử lý.

<TypeTable
  type={{
    "Access token": {
      description: "Gọi API thay user. Ngắn hạn (5–60 phút). API verify chữ ký + claims.",
      type: "string (JWT hoặc opaque)",
    },
    "Refresh token": {
      description: "Xin access token mới khi hết hạn. Dài hạn (giờ–tuần). Chỉ gửi cho provider, KHÔNG cho API.",
      type: "string (thường opaque)",
    },
    "ID token": {
      description: "Chứng minh danh tính cho CLIENT (frontend), KHÔNG gửi cho API. JWT do provider ký.",
      type: "string (JWT)",
    },
  }}
/>

| Token | Gửi tới đâu? | Dùng để làm gì? |
| --- | --- | --- |
| Access | Resource API, ví dụ qua `Authorization: Bearer …` | Gọi API theo quyền đã cấp |
| Refresh | Token endpoint của issuer, không gửi cho API | Xin access token mới |
| ID | OIDC client, không gửi thay access token | Xác minh kết quả đăng nhập |

> [!IMPORTANT]
> Lỗi phổ biến: **gửi ID token cho API** (API dùng ID token để phân quyền), hoặc **dùng access token để biết user là ai mà không verify `sub`/`aud`**. ID token dành cho client, access token dành cho API — đừng trộn. Xem chi tiết từng claim ở [Audience, Issuer & Subject](/internals/audience-issuer-subject/) và vòng đời ở [Access vs Refresh Token](/lifecycle/access-token-vs-refresh-token/).

### 4.1 Vì sao tách access và refresh?

Access token **ngắn hạn** để nếu bị lộ thì cửa sổ lạm dụng nhỏ. Nhưng ngắn thì user phải đăng nhập lại liên tục — phiền. Nên tách ra refresh token **dài hạn**, lưu nơi an toàn, dùng để "gia hạn" access mà không cần mật khẩu. Chi tiết cách lưu trữ an toàn ở [Secure Storage](/security/secure-storage/) và triển khai silent refresh ở [SPA & Mobile Auth](/implementation/spa-and-mobile-auth/).

---

## 5. OAuth2 grant types — tổng quan

"Grant type" (hay "flow") là **cách app xin token**. Mỗi flow cho một ngữ cảnh khác nhau. Đây là phần hay nhầm nhất — chọn sai flow = lỗ hổng.

| Grant type | Khi nào dùng | Trạng thái |
|------------|--------------|-----------|
| **Authorization Code** + PKCE | SPA, mobile, web app có backend | ✅ Chuẩn hiện nay |
| **Client Credentials** | Machine-to-machine (service gọi service, cron job) | ✅ Dùng cho server |
| **Refresh Token** | Gia hạn access khi hết hạn | ✅ Luôn dùng kèm |
| **Password** (ROPC) | App tin cậy của chính bạn (ngày xưa) | ⚠ Deprecated — tránh |
| **Implicit** | SPA thời sơ khai (không có PKCE) | ⚠ Deprecated — tránh |
| **Device Code** | TV, console, thiết bị không có bàn phím | ✅ Cho IoT/TV |

### 5.1 Authorization Code + PKCE (chính)

Đây là flow **mặc định cho mọi app có người dùng** (SPA, mobile, web SSR). Có 2 bước tách biệt:

1. **Lấy authorization code** — qua trình duyệt (redirect), user đăng nhập tại provider.
2. **Đổi code lấy token** — qua backend (POST trực tiếp), kèm PKCE verifier và, với confidential client, xác thực client theo cấu hình đã đăng ký.

PKCE (Proof Key for Code Exchange) ràng buộc authorization code với một `code_verifier` ngẫu nhiên mà client tạo cho từng lượt đăng nhập. Nó không thay thế xác thực của confidential client. Với S256: gửi `code_challenge` (hash) khi xin code, gửi `code_verifier` (gốc) khi đổi code. Provider hash rồi so sánh — kẻ tấn công bắt được code cũng không đổi được vì thiếu verifier. Chi tiết code PKCE ở [SPA & Mobile Auth](/implementation/spa-and-mobile-auth/).

### 5.2 Client Credentials (machine-to-machine)

Không có người dùng — chỉ có **service gọi service**. Service A đăng ký với provider, nhận `client_id` + `client_secret`, gọi `/oauth/token` để lấy access token, rồi gọi service B. Phù hợp cron job, background worker, internal API. Code triển khai đầy đủ ở [Microservices Auth](/implementation/microservices-auth/).

Ví dụ tĩnh sau giả định client đăng ký phương thức `client_secret_basic`. Header xác thực và token trả về đều là giá trị minh họa; transcript không gửi request.

```protocol-exchange
title: Service đổi thông tin xác thực của chính nó lấy access token
variants:
  - id: client-credentials
    title: Client Credentials thành công
    request:
      method: POST
      url: https://issuer.example.invalid/oauth/token
      headers:
        - {id: auth, name: Authorization, value: 'Basic DEMO-CREDENTIALS'}
        - {id: type, name: Content-Type, value: application/x-www-form-urlencoded}
      body: {kind: text, text: 'grant_type=client_credentials&scope=inventory%3Aread'}
    response:
      status: 200
      statusText: OK
      headers:
        - {id: type, name: Content-Type, value: application/json}
        - {id: cache, name: Cache-Control, value: no-store}
        - {id: pragma, name: Pragma, value: no-cache}
      body:
        kind: json
        json: '{"access_token":"demo-inventory-token","token_type":"Bearer","expires_in":300,"scope":"inventory:read"}'
```

### 5.3 Refresh Token

Không phải flow đăng nhập độc lập — nó là cơ chế **gia hạn**. Khi access hết hạn, client gửi refresh token cho `/oauth/token` để lấy access mới (và đôi khi refresh mới). Authorization Code có thể trả refresh token theo policy của provider. Với Client Credentials, [RFC 6749 §4.4.3](https://www.rfc-editor.org/rfc/rfc6749#section-4.4.3) khuyến nghị không cấp refresh token.

### 5.4 Password grant & Implicit — vì sao deprecated

<Callout type="warning" title="Hai flow không nên dùng nữa">

**Password grant (Resource Owner Password Credentials):** app tự thu mật khẩu của người dùng. [RFC 9700 §2.4](https://www.rfc-editor.org/rfc/rfc9700#section-2.4) yêu cầu không dùng grant này. Dùng Authorization Code + PKCE để người dùng đăng nhập trực tiếp tại provider.

**Implicit grant:** trả access token qua phản hồi authorization thay vì đổi code tại token endpoint. Token dễ bị lộ và tái sử dụng hơn; [RFC 9700 §2.1.2](https://www.rfc-editor.org/rfc/rfc9700#section-2.1.2) khuyến nghị dùng Authorization Code thay thế.

</Callout>

---

## 6. Discovery document: `.well-known/openid-configuration`

Mỗi OIDC provider công bố một file JSON mô tả **tất cả endpoint, khóa, tính năng** nó hỗ trợ. Client chỉ cần biết URL provider là tự cấu hình được mọi thứ còn lại — không phải hardcode từng endpoint.

```http
GET https://accounts.google.com/.well-known/openid-configuration
```

```json
{
  "issuer": "https://accounts.google.com",
  "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
  "token_endpoint": "https://oauth2.googleapis.com/token",
  "userinfo_endpoint": "https://openidconnect.googleapis.com/v1/userinfo",
  "revocation_endpoint": "https://oauth2.googleapis.com/revoke",
  "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
  "scopes_supported": ["openid", "email", "profile"],
  "response_types_supported": ["code", "token"],
  "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
  "id_token_signing_alg_values_supported": ["RS256"]
}
```

- Dùng metadata của issuer đã tin cậy để tìm endpoint và kiểm issuer trả về.
- Dùng `jwks_uri` cho khóa verify theo profile của ID token hoặc access token JWT tương ứng.
- Kiểm tính năng mà provider công bố, ví dụ `code_challenge_methods_supported`; không giả định mọi provider hỗ trợ như nhau.

> [!TIP]
> Hãy mở thử `.well-known/openid-configuration` của provider bạn định dùng (Google, Auth0, Keycloak) — đó là "bảng kê năng lực" của nó. Nếu thiếu `revocation_endpoint` thì không logout chủ động được; thiếu PKCE trong `code_challenge_methods_supported` thì provider cũ, cân nhắc đổi.

---

## 7. Scopes vs claims

Hai khái niệm hay lẫn — một cái là **yêu cầu**, một cái là **được cấp**.

| Khái niệm | Ví dụ | Đọc khi nào? |
| --- | --- | --- |
| Scope | `openid`, `orders:read` | Client xin quyền; API đối chiếu quyền thực tế được cấp cho access token |
| Claim | `sub`, `iss`, `aud`, `exp` | Verifier dùng các thuộc tính trong token sau khi kiểm tra theo profile |

| | Scope | Claim |
|---|-------|-------|
| Ai đặt | App (trong request) | Provider (trong token) |
| Lúc nào | Lúc xin token | Lúc token được cấp |
| Dạng | Chuỗi permission (`openid email`) | Cặp key-value (`sub`, `email`, `name`) |
| Có thể bị từ chối? | Có (provider/consent giảm) | Token chỉ chứa claim của scope đã duyệt |

Ví dụ: app xin scope `email`, nhưng user **từ chối consent** → token được cấp nhưng **không** có claim `email`. Hoặc app xin `profile`, provider cấp `name` + `picture` nhưng không cấp `phone_number`. **Scope là mong muốn, claim là thực tế** — luôn đọc claim trong token để quyết định, đừng tin scope đã xin.

### 7.1 Scope chuẩn (OIDC) vs scope tự định nghĩa

<TypeTable
  type={{
    "openid": {
      description: "Bắt buộc để đây là OIDC (không phải OAuth2 thường). Bật trả ID token.",
    },
    "email": {
      description: "Yêu cầu claim email và email_verified.",
    },
    "profile": {
      description: "Yêu cầu claim name, family_name, given_name, picture, ...",
    },
    "offline_access": {
      description: "Yêu cầu refresh token (để gọi API khi user offline).",
    },
    "<custom>:<action>": {
      description: "Scope tự định nghĩa cho API của bạn, ví dụ orders:read, orders:write. API verify trong access token.",
    },
  }}
/>

> [!IMPORTANT]
> Scope `openid` chỉ ảnh hưởng **ID token** (đăng nhập). Scope `orders:read` ảnh hưởng **access token** (gọi API). Đừng nhầm: thêm `openid` vào access token rồi kỳ vọng API "đăng nhập được" — `openid` là tín hiệu OIDC, không phải quyền API.

---

## 8. Chọn grant type theo use case

Đây là bảng quyết định nhanh. Trước khi chọn flow, trả lời: **client có giữ được bí mật không? Có người dùng không?**

| Use case | Client giữ bí mật? | Có user? | Grant type |
|----------|-------------------|----------|------------|
| SPA (React, Vue) | ❌ | ✅ | Authorization Code + **PKCE** |
| Mobile (iOS, Android) | ❌ | ✅ | Authorization Code + **PKCE** |
| Web app có backend (Next SSR) | ✅ | ✅ | Authorization Code + PKCE và xác thực confidential client |
| Desktop app (Electron) | ❌ | ✅ | Authorization Code + **PKCE** |
| Service → Service (backend) | ✅ | ❌ | **Client Credentials** |
| Cron job, worker | ✅ | ❌ | **Client Credentials** |
| TV, console, IoT | ❌ | ✅ (nhập code trên điện thoại) | **Device Code** |
| Gia hạn access hết hạn | — | — | **Refresh Token** (kèm flow trên) |

Bắt đầu từ bảng trên: người dùng đăng nhập thì dùng Authorization Code + PKCE; tác vụ chỉ đại diện chính service thì dùng Client Credentials. Khả năng giữ bí mật quyết định cách xác thực client, không thay thế PKCE.

---

## 9. Authorization Code + PKCE: luồng đầy đủ

Đây là flow phổ biến nhất — đáng hiểu kỹ. Có hai giai đoạn tách rời: **(A) nhận code qua trình duyệt**, **(B) OIDC client gọi trực tiếp token endpoint**. Với BFF, chặng B chạy ở server; SPA public client có thể tự đổi code nếu provider hỗ trợ.

```d2 title="Hai chặng của Authorization Code + PKCE"
shape: sequence_diagram
user: "Trình duyệt"
app: "OIDC Client"
provider: "Identity Provider"
api: "Resource API"
user -> app: "Bấm đăng nhập"
app."Tạo state, nonce và PKCE verifier; tính challenge S256"
app -> user: "Redirect sang provider" {style.stroke-dash: 4}
user -> provider: "GET /authorize — state, nonce và code_challenge"
provider."Đăng nhập và consent tại provider"
provider -> user: "Redirect về callback kèm code và state" {style.stroke-dash: 4}
user -> app: "Chuyển code và state về client"
app."Đối chiếu state với phiên đăng nhập"
app -> provider: "POST /token — code, redirect_uri và code_verifier"
provider."Kiểm code và ràng buộc PKCE"
provider -> app: "Access token và ID token; refresh token nếu được cấp" {style.stroke-dash: 4}
app."Kiểm ID token, gồm issuer, audience, expiry và nonce"
app -> api: "GET /api/me — gửi access token, không gửi ID token"
api."Kiểm token dành cho API và quyền cần thiết"
api -> app: "Dữ liệu user" {style.stroke-dash: 4}
```

- **Chuẩn bị:** tạo `state`, `nonce` và PKCE verifier riêng cho mỗi lượt. Với S256, challenge là Base64URL của SHA-256 trên verifier.
- **Xin code:** gửi `response_type=code`, `client_id`, `redirect_uri`, scope `openid`, `state`, `nonce`, challenge và `code_challenge_method=S256` đến authorization endpoint.
- **Đổi code:** đối chiếu `state` ở callback. Gửi code, verifier, và `redirect_uri` tương ứng tới token endpoint; xác thực client nếu là confidential client.
- **Xác minh:** OIDC client kiểm ID token theo metadata và policy, gồm issuer, audience, expiry và nonce đã gửi. API nhận access token, không nhận ID token thay thế.

> [!TIP]
> Đây chỉ là **sơ đồ giao thức**. Code PKCE, lưu verifier, silent refresh, xử lý multi-tab — triển khai chi tiết ở [SPA & Mobile Auth](/implementation/spa-and-mobile-auth/). Phiên bản machine-to-machine (Client Credentials) + token exchange cho microservices ở [Microservices Auth](/implementation/microservices-auth/).

---

## 10. Anti-patterns

Những sai lầm gặp đi gặp lại khi tích hợp OAuth2/OIDC.

| Anti-pattern | Hậu quả | Nên làm |
|--------------|---------|---------|
| Dùng Password grant cho "tiện" | App thấy mật khẩu, không hỗ trợ MFA/SSO, không thu hồi | Authorization Code + PKCE |
| Dùng Implicit flow cho SPA | Token lộ trên URL, vào history/referrer | Authorization Code + PKCE |
| Lưu access token trong `localStorage` | XSS đọc trộm → lộ token | Access ở memory, refresh ở cookie HttpOnly / Keychain. Xem [Secure Storage](/security/secure-storage/) |
| Không verify ID token ở client | Kẻ tấn công fake ID token → đăng nhập giả | Verify chữ ký (JWKS) + `iss` + `aud` + `exp` + `nonce` |
| Gửi ID token cho API thay access | API dùng sai token, claim không bảo mật cho API | API chỉ nhận access token; đọc `sub` để biết user |
| Không kiểm `state` trong OAuth | CSRF luồng đăng nhập (login CSRF) | Sinh `state` random, kiểm khớp ở callback |
| Hardcode endpoint thay vì discovery | Đổi provider = sửa code khắp nơi | Đọc `.well-known/openid-configuration` |
| Không kiểm `aud`/`iss` khi verify | Token của provider khác vẫn được chấp nhận | Whitelist `iss`, kiểm `aud` = client_id/api-id |
| Bỏ `nonce` khi xin ID token | Token replay / ID token dùng lại được | Sinh `nonce`, kiểm trong ID token |
| Trust `scope` đã xin thay vì claim trong token | User từ chối consent nhưng app vẫn tin | Đọc claim thực tế trong token để quyết định |

<Callout type="warning" title="Verify ID token là BẮT BUỘC, không phải optional">

Nhiều team nghĩ "ID token do provider cấp thì tin được". Sai — ID token đến client qua query string/fragment, **kẻ tấn công có thể fake**. Luôn: (1) tải JWKS từ `jwks_uri`, (2) verify chữ ký RS256, (3) kiểm `iss` đúng provider, (4) `aud` đúng `client_id` của bạn, (5) `exp` chưa hết, (6) `nonce` khớp giá trị bạn sinh lúc xin. Bỏ bước nào cũng là lỗ hổng. Xem chi tiết ở [Token Validation Flow](/internals/token-validation-flow/).

</Callout>

---

## 11. Câu hỏi thường gặp

<Accordions>

<Accordion title="Khác nhau giữa OAuth2 và OIDC, nói một câu?">
OAuth2 là giao thức **ủy quyền** (cấp access token để gọi API thay user). OIDC là **lớp xác thực xây trên OAuth2** (thêm ID token chứng minh "ai đăng nhập"). Muốn đăng nhập → OIDC; muốn gọi API thay user → OAuth2. Thực tế luôn bật OIDC để có cả hai.
</Accordion>

<Accordion title="Access token nên là JWT hay opaque token?">
Tùy kiến trúc. **JWT** tự chứa → API verify bằng chữ ký, không cần gọi provider mỗi request (tốt cho microservices). **Opaque** (chuỗi ngẫu nhiên) → API phải gọi provider `/introspect` mỗi lần (chậm hơn nhưng thu hồi tức thì). Nhiều provider cho chọn `audience`: audience là API của bạn → JWT; audience là provider → opaque. Xem [Microservices Auth](/implementation/microservices-auth/).
</Accordion>

<Accordion title="Tôi tự chạy Keycloak hay dùng Auth0 (SaaS)?">
Tự chạy (Keycloak, ORY) = kiểm soát đầy đủ, không phụ thuộc nhà cung cấp, nhưng phải lo vận hành, backup, nâng cấp, fix CVE. SaaS (Auth0, Cognito, Okta) = nhanh, có SLA, nhưng tốn tiền (theo MAU), dữ liệu user nằm bên thứ ba. Quy tắc: nhỏ/già cấp tốc → SaaS; doanh nghiệp lớn, dữ liệu nhạy cảm, nhiều customization → tự chạy.
</Accordion>

<Accordion title="Có cần refresh token không nếu access token sống lâu?">
Không nên cho access sống lâu (>1h) — nếu lộ, cửa sổ lạm dụng lớn. Giữ access ngắn (5–15p) + refresh dài, lưu refresh nơi an toàn. Đổi new access = refresh token, không cần mật khẩu. Đừng chọn "access 30 ngày để khỏi refresh" — đó là tự tạo lỗ hổng. Xem [Access vs Refresh Token](/lifecycle/access-token-vs-refresh-token/).
</Accordion>

<Accordion title="Đăng nhập Google/Facebook thì là OAuth2 hay OIDC?">
Cả hai. Bạn dùng OIDC để biết "người này là ai" (ID token) + OAuth2 để truy cập API Google thay họ (access token). Khi chỉ cần đăng nhập (lấy email), bạn dùng phần OIDC; khi cần đọc Gmail/Drive, bạn xin thêm scope OAuth2. Nhiều thư viện (next-auth,passport) gói cả hai thành "social login".
</Accordion>

</Accordions>

---

## 12. Cheat sheet

- **Đăng nhập tương tác:** Authorization Code + PKCE; confidential client còn xác thực client.
- **Machine-to-machine:** Client Credentials với audience và scope vừa đủ.
- **Giữ ranh giới:** kiểm ID token ở client, dùng access token cho API, chỉ gửi refresh token tới token endpoint.

<Callout type="success" title="Một câu để nhớ">
<b>Đăng nhập = OIDC (ID token cho client), gọi API = OAuth2 (access token cho API), gia hạn = refresh token cho provider. Mọi app có user dùng Authorization Code + PKCE; mọi service dùng Client Credentials; đừng tự build auth, dùng provider + discovery.</b>
</Callout>

---

## Tài liệu tham khảo

- [SPA & Mobile Auth](/implementation/spa-and-mobile-auth/) — code PKCE chi tiết, silent refresh, lưu token phía client
- [Microservices Auth](/implementation/microservices-auth/) — Client Credentials cho service-to-service, token exchange, mTLS
- [Access vs Refresh Token](/lifecycle/access-token-vs-refresh-token/) — vì sao tách access (ngắn) và refresh (dài)
- [Secure Storage](/security/secure-storage/) — localStorage vs cookie vs memory, nơi lưu token an toàn
- [Audience, Issuer & Subject](/internals/audience-issuer-subject/) — ý nghĩa các claim khi verify token
- [Token Validation Flow](/internals/token-validation-flow/) — các bước verify JWT ở backend
- [Revocation & Logout](/lifecycle/revocation-and-logout/) — thu hồi access/refresh, logout với provider
- [Common Vulnerabilities](/security/common-vulnerabilities/) — các lỗi thường gặp với JWT/OAuth
