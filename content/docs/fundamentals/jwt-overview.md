---
title: "Tổng quan về JWT — Deep Dive"
description: "JWT thực sự là gì, vấn đề nó giải quyết, họ JOSE (JWS/JWE/JWK), vòng đời một token, khi nào NÊN và KHÔNG nên dùng — kèm số liệu kích thước thật và những hiểu lầm nền tảng."
---

## Mục lục

- [1. JWT thực sự là gì — định nghĩa lại](#1-jwt-thực-sự-là-gì--định-nghĩa-lại)
- [2. Vấn đề JWT sinh ra để giải quyết](#2-vấn-đề-jwt-sinh-ra-để-giải-quyết)
- [3. Giải phẫu nhanh: 3 phần, một chuỗi tự chứa](#3-giải-phẫu-nhanh-3-phần-một-chuỗi-tự-chứa)
- [4. Họ JOSE: JWT vs JWS vs JWE vs JWK](#4-họ-jose-jwt-vs-jws-vs-jwe-vs-jwk)
- [5. Vòng đời một JWT — từ cấp tới hết hạn](#5-vòng-đời-một-jwt--từ-cấp-tới-hết-hạn)
- [6. Kích thước thật & cái giá của "tự chứa"](#6-kích-thước-thật--cái-giá-của-tự-chứa)
- [7. Khi nào NÊN dùng JWT](#7-khi-nào-nên-dùng-jwt)
- [8. Khi nào KHÔNG nên dùng JWT](#8-khi-nào-không-nên-dùng-jwt)
- [9. JWT so với các loại token khác](#9-jwt-so-với-các-loại-token-khác)
- [10. Ba hiểu lầm nền tảng](#10-ba-hiểu-lầm-nền-tảng)
- [11. Anti-patterns cần tránh](#11-anti-patterns-cần-tránh)
- [12. Tóm tắt — Cheat sheet](#12-tóm-tắt--cheat-sheet)

---

## 1. JWT thực sự là gì — định nghĩa lại

Phần lớn người ta học JWT là "một chuỗi token dài để đăng nhập". Đúng nhưng vô dụng — nó không cho biết JWT *khác gì* một chuỗi ngẫu nhiên. Định nghĩa hữu ích hơn:

```
JWT = một mẩu JSON (claims) được ĐÓNG GÓI gọn + KÝ để chống sửa,
      sao cho ai cầm nó cũng TỰ ĐỌC được nội dung và TỰ KIỂM được tính toàn vẹn
      mà KHÔNG cần hỏi lại server đã cấp.
```

Hai từ khoá định nghĩa nên bản chất JWT:

- **Tự chứa:** token có thể mang định danh, quyền và thời hạn. API không cần tra session để đọc các claims, nhưng vẫn phải xác minh theo chính sách trước khi dùng.
- **Có chữ ký:** với JWS, chữ ký bảo vệ tính toàn vẹn chứ không giấu nội dung. Bất kỳ ai có token đều có thể đọc header và payload.

> [!IMPORTANT]
> Sự khác biệt cốt lõi giữa JWT và một "session id ngẫu nhiên": session id là một **con trỏ** (server phải tra trong store ra mới biết nó là ai); JWT là **dữ liệu tự thân** (đọc được claims, nhưng chỉ tin sau khi verify chữ ký và chính sách của API). Toàn bộ ưu — nhược điểm của JWT chảy ra từ đặc tính "tự chứa" này. Chi tiết byte-level của 3 phần ở [Cấu trúc JWT — Deep Dive](/fundamentals/jwt-structure/).

---

## 2. Vấn đề JWT sinh ra để giải quyết

Để hiểu JWT, phải thấy cái đau nó chữa: **xác thực ở hệ phân tán/không trạng thái**.

```d2 title="Khác biệt nằm ở dữ liệu API dùng để xác thực mỗi request"
direction: down
session: Session ID {
  client: Client
  api: API
  store: Shared session store {shape: cylinder}
  client -> api: Session ID qua cookie
  api -> store: Tra phiên còn hiệu lực
}
jwt: Access JWT tự chứa {
  client: Client
  api: API
  verifier: Khóa xác minh và policy của API
  client -> api: Access JWT qua Authorization
  api -> verifier: Kiểm chữ ký và claims cục bộ
}
```

Ở cả hai mô hình, API vẫn phải kiểm quyền cho thao tác. JWT chỉ bỏ bước tra session trong mô hình xác minh offline; nếu cần thu hồi tức thì hoặc lấy quyền mới nhất, API có thể vẫn phải tra trạng thái.

> [!NOTE]
> JWT không "tốt hơn" session — nó **đánh đổi**: bỏ được store tra-cứu-mỗi-request, nhưng đổi lại mất khả năng *thu hồi tức thì* (token đã ký thì còn hiệu lực tới khi hết hạn). Đây là trục đánh đổi trung tâm, mổ kỹ ở [Session vs Token](/fundamentals/session-vs-token/) và [Revocation & Logout](/lifecycle/revocation-and-logout/).

---

## 3. Giải phẫu nhanh: 3 phần, một chuỗi tự chứa

`BASE64URL(header).BASE64URL(payload).BASE64URL(signature)` — ba đoạn nối bằng hai dấu chấm. Ví dụ chi tiết từng byte ở [Cấu trúc JWT](/fundamentals/jwt-structure/).

Token minh họa đã hết hạn; ba phần nằm trên cùng một dòng:

```text
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjE1MTYyNDI2MjJ9.zDX8Thhog1JE4hTGFG97syI56W_nk0NTQb6KHRdjaDM
```

| Phần | Độ dài trong ví dụ | Nội dung |
| --- | --- | --- |
| Header | 36 ký tự | Metadata `alg=HS256`, `typ=JWT` |
| Payload | 116 ký tự | Claims `sub`, `name`, `role`, `iat`, `exp` |
| Signature | 43 ký tự | MAC dạng Base64URL |

Base64URL chỉ đổi biểu diễn: không cần khóa để đọc hai phần đầu của JWS. Dùng token mẫu, không dán token production vào công cụ công cộng.

Doc này không lặp lại phần mổ byte — chi tiết base64url, compact serialization, từng byte chữ ký ở [Cấu trúc JWT — Deep Dive](/fundamentals/jwt-structure/) và [Chữ ký số — Deep Dive](/internals/signature-deep-dive/).

---

## 4. Họ JOSE: JWT vs JWS vs JWE vs JWK

"JWT" hay bị dùng lẫn lộn với cả họ chuẩn JOSE (JSON Object Signing and Encryption). Phân biệt cho rõ:

| Tên | Là gì | Bảo vệ | Nội dung |
|-----|-------|--------|----------|
| **JWT** | Một *claim set* (JSON) được đóng gói | — | Khái niệm "token mang claims" |
| **JWS** | JWT được **ký** (signed) | Toàn vẹn + xác thực nguồn | Đọc được, không sửa được |
| **JWE** | JWT được **mã hoá** (encrypted) | Bí mật (+toàn vẹn) | KHÔNG đọc được nếu thiếu khoá |
| **JWK** | Biểu diễn **khoá** dạng JSON | — | Khoá để ký/verify (n, e, x, y...) |

```
QUAN HỆ:
   "JWT" trong thực tế gần như luôn nghĩa là JWS (token KÝ, không mã hoá).
   JWS:  header.payload.signature          → 3 phần, payload ĐỌC được
   JWE:  header.key.iv.ciphertext.tag      → 5 phần, payload MÃ HOÁ (đọc không ra)
   JWK:  {"kty":"RSA","n":"...","e":"AQAB"} → mô tả khoá, dùng cho JWKS endpoint
```

| Nhu cầu | Chọn |
| --- | --- |
| Xác minh nguồn và tính toàn vẹn; claims không cần giấu | JWS |
| Bên nhận cần đọc dữ liệu mà các bên trung gian không được thấy | Cân nhắc JWE; trước hết kiểm tra có thể bỏ dữ liệu nhạy cảm khỏi token không |

> [!TIP]
> Khi ai đó nói "JWT có mã hoá không?" — câu trả lời chuẩn: JWT bạn dùng hằng ngày là **JWS (chỉ ký, đọc được)**. Muốn mã hoá phải dùng **JWE**, và thường thì không nên — thay vì mã hoá token để giấu PII, hãy đừng đặt PII vào token. Chi tiết JWE ở [JWE — Token mã hoá](/cryptography/jwe-encrypted-token/), JWK ở [JWK & JWKS — Deep Dive](/cryptography/jwk-and-jwks/).

---

## 5. Vòng đời một JWT — từ cấp tới hết hạn

```d2 title="Một vòng đời access JWT"
shape: sequence_diagram
client: "Client"
issuer: "Auth Server"
api: "Resource API"
client -> issuer: "Đăng nhập"
issuer."Xác thực và ký access JWT"
issuer -> client: "Access JWT, có thể kèm refresh token" {style.stroke-dash: 4}
client -> api: "Request với Bearer JWT"
api."Kiểm chữ ký, issuer, audience và thời hạn, rồi kiểm quyền"
api -> client: "Trả dữ liệu nếu được phép" {style.stroke-dash: 4}
client -> issuer: "Xin access token mới bằng refresh token, nếu có"
issuer -> client: "Access token mới nếu phiên còn hiệu lực" {style.stroke-dash: 4}
```

| Giai đoạn | Bài liên quan |
| --- | --- |
| Cấp | [Issuing token](/lifecycle/issuing-token/) |
| Truyền | [HTTP transport](/implementation/http-transport-and-storage/) |
| Verify | [Token validation flow](/internals/token-validation-flow/) |
| Lưu | [Secure storage](/security/secure-storage/) |
| Gia hạn | [Expiration and renewal](/lifecycle/expiration-and-renewal/) |
| Thu hồi | [Revocation and logout](/lifecycle/revocation-and-logout/) |

> [!IMPORTANT]
> Điểm khiến JWT khác session nhất nằm ở giai đoạn ③ và ⑥: verify **cục bộ** (không tra store) là siêu năng lực của JWT, nhưng chính nó khiến **thu hồi tức thì khó** — vì server không "nắm" token nào đang sống. Đây là lý do mô hình chuẩn dùng access TTL ngắn + refresh token (xem [Access vs Refresh](/lifecycle/access-token-vs-refresh-token/)).

---

## 6. Kích thước thật & cái giá của "tự chứa"

"Tự chứa" không miễn phí: token mang theo claims nên to hơn một session id, và đi kèm MỌI request.

| Thành phần | Độ dài của ví dụ trên |
| --- | --- |
| Header | 36 byte |
| Payload | 116 byte |
| Signature | 43 byte |
| Hai dấu chấm | 2 byte |
| Tổng | 197 byte |

Token đi cùng mỗi request, nên kích thước ảnh hưởng tổng băng thông và giới hạn header/cookie. Đo theo payload và thuật toán thực tế; ví dụ signature RSA-2048 dài 342 ký tự Base64URL, còn HS256 dài 43.

> [!WARNING]
> Cám dỗ lớn nhất của người mới: "token tự chứa nên nhét luôn cả profile, danh sách quyền chi tiết, dữ liệu giỏ hàng vào cho khỏi query". Đừng. Mỗi byte thêm vào payload đi kèm **mọi request mãi mãi** cho tới khi token hết hạn, và claims trong token là **ảnh chụp đông cứng** — sửa quyền ở DB không cập nhật được token đã phát. Giữ payload tối thiểu (xem [Claims — Deep Dive](/fundamentals/claims/)).

---

## 7. Khi nào NÊN dùng JWT

```
✓ API stateless / nhiều instance sau load balancer
    → verify cục bộ, không cần session store chia sẻ → scale ngang dễ.

✓ Microservices / hệ phân tán
    → một auth server ký, mọi service tự verify bằng public key (RS256/ES256).

✓ Xác thực giữa các bên (federation / SSO / OIDC)
    → id_token của OpenID Connect chính là JWT; bên thứ ba verify bằng JWKS.

✓ Truy cập ngắn hạn, ít cần thu hồi tức thì
    → access token TTL 5–15' + refresh token cho phiên dài.

✓ Service-to-service / machine-to-machine
    → mỗi service mang JWT có scope hẹp, aud đúng đích.
```

> [!NOTE]
> Mẫu hình thắng lớn nhất của JWT: **access token sống ngắn, stateless, verify cục bộ** kết hợp **refresh token sống dài, có trạng thái, thu hồi được**. Tận dụng ưu điểm stateless của JWT cho phần "nóng" (mỗi request), giữ phần "cần thu hồi" ở token khác. Xem [Access vs Refresh — Deep Dive](/lifecycle/access-token-vs-refresh-token/).

---

## 8. Khi nào KHÔNG nên dùng JWT

JWT bị lạm dụng nhiều. Có những chỗ session cookie truyền thống tốt hơn hẳn:

```
✗ Cần ĐĂNG XUẤT / THU HỒI TỨC THÌ là yêu cầu cứng
    JWT đã ký còn hiệu lực tới khi hết hạn. Muốn revoke ngay phải thêm denylist
    (tra store mỗi request) → mất luôn ưu điểm stateless → khi đó session đơn giản hơn.

✗ Phiên web truyền thống, một backend, một server
    không có nhu cầu phân tán → session cookie + store là đủ, đơn giản, revoke dễ.

✗ Cần lưu nhiều state phiên thay đổi liên tục
    JWT là ảnh chụp đông cứng; state hay đổi → phải phát lại token liên tục → bất tiện.

✗ Lưu dữ liệu nhạy cảm trong token
    JWS đọc được; dùng JWE thì phức tạp → tốt hơn là không đặt dữ liệu nhạy cảm vào token.

✗ Token "vĩnh viễn" không hết hạn
    bỏ exp = không thu hồi được + lộ là vĩnh viễn → đừng.
```

Nếu chỉ có một backend và phải thu hồi phiên ngay, bắt đầu với session. Nếu nhiều dịch vụ cần tự xác minh access token, cân nhắc JWT và quyết định rõ cách thu hồi.

> [!IMPORTANT]
> Một "anti-pattern kiến trúc" rất phổ biến: dùng JWT cho phiên web một-server rồi thêm denylist tra Redis mỗi request để "revoke được". Lúc đó bạn đã trả cái giá phức tạp của JWT (đồng bộ khoá, exp, refresh) **lẫn** cái giá của session (tra store mỗi request) — tệ hơn cả hai. Nếu cần revoke tức thì trong hệ đơn giản, dùng session.

---

## 9. JWT so với các loại token khác

| Loại token | Bên nhận kiểm bằng cách nào? | Đặc tính |
| --- | --- | --- |
| JWT dạng JWS | Verify chữ ký bằng khóa tin cậy rồi kiểm claims | Tự chứa; có thể verify cục bộ |
| Session ID | Tra session store | Opaque; dễ vô hiệu phiên tại store |
| Opaque access token | Tra store hoặc gọi introspection endpoint theo thiết kế | Không tự mô tả cho client; hiệu lực do hệ thống cấp quản lý |
| JWT dạng JWE | Giải mã và xác thực tag bằng khóa phù hợp | Giấu nội dung với bên không có khóa giải mã |

```
TRỤC PHÂN BIỆT QUAN TRỌNG NHẤT — verify cục bộ vs tra store:
   JWT (tự chứa)  : nhanh, scale, NHƯNG revoke khó (token tự sống tới exp)
   opaque (con trỏ): mỗi request tra store (chậm hơn), NHƯNG revoke = xoá 1 dòng

   → nhiều hệ dùng LAI: access = JWT (nóng, stateless), refresh = opaque (revoke được).
```

> [!TIP]
> OAuth2 không bắt buộc access token phải là JWT — nó có thể là opaque token và server dùng *introspection endpoint* để verify. Nhiều nhà cung cấp chọn JWT cho access (verify cục bộ nhanh) và opaque cho refresh (revoke được). Hiểu rằng "token" là một phổ lựa chọn, JWT chỉ là một điểm trên đó.

---

## 10. Ba hiểu lầm nền tảng

```
HIỂU LẦM 1: "JWT được mã hoá nên an toàn để chứa dữ liệu nhạy cảm"
   THỰC TẾ: JWT (JWS) chỉ base64url — ai cũng decode đọc payload (jwt.io).
   HỆ QUẢ:  nhét mật khẩu/PII/secret → lộ ngay. Cần bí mật → JWE, hoặc tốt hơn:
            đừng đặt vào token. (xem Encoding vs Encryption)

HIỂU LẦM 2: "Có JWT là đăng xuất được bằng cách xoá token ở client"
   THỰC TẾ: xoá ở client chỉ làm client quên; token đó VẪN HỢP LỆ tới exp nếu
            ai đó còn giữ bản sao. Revoke thật cần TTL ngắn + denylist/rotation.
   HỆ QUẢ:  "logout" của JWT thuần là ảo giác nếu không có cơ chế thu hồi.

HIỂU LẦM 3: "JWT luôn tốt hơn session vì nó hiện đại/stateless"
   THỰC TẾ: stateless là ĐÁNH ĐỔI (mất revoke tức thì), không phải ưu thế tuyệt đối.
   HỆ QUẢ:  dùng JWT sai chỗ (web một-server cần revoke) → phức tạp hơn session.
```

> [!WARNING]
> Cả ba hiểu lầm đều bắt nguồn từ việc không phân biệt **toàn vẹn (integrity)** với **bí mật (confidentiality)**, và không thấy **đánh đổi stateless↔revoke**. Nắm chắc hai cặp khái niệm này thì hầu hết quyết định JWT trở nên hiển nhiên.

---

## 11. Anti-patterns cần tránh

| Anti-pattern | Hậu quả | Thay bằng |
|--------------|---------|-----------|
| Nhét cả profile/PII vào payload | Lộ dữ liệu + token béo đi kèm mọi request | Claims tối thiểu; tra chi tiết từ DB khi cần |
| Token không có `exp` | Không thu hồi được, lộ là vĩnh viễn | Luôn set exp; access TTL ngắn |
| Dùng JWT cho web một-server cần revoke tức thì | Phức tạp hơn session mà vẫn phải tra store | Session cookie |
| "Logout" chỉ xoá token ở client | Token vẫn hợp lệ nếu bị giữ bản sao | TTL ngắn + denylist/rotation |
| Tin `alg` trong header để verify | alg:none / confusion → giả token | Allowlist alg phía verifier |
| Coi base64url là "mã hoá" | Đặt secret vào payload → lộ | Hiểu JWS đọc được; dùng JWE nếu cần |
| TTL access dài cho "đỡ phải refresh" | Token trộm sống lâu, revoke chậm | Access 5–15' + refresh token |
| Dùng JWE "cho chắc" khi chỉ cần ký | Phức tạp vô ích | JWS đủ cho auth; đừng đặt bí mật vào token |

---

## 12. Tóm tắt — Cheat sheet

- **Chọn JWT** khi nhiều bên cần tự xác minh. Scope, audience và TTL phải phù hợp với từng API.
- **Chọn session** khi cần một nguồn trạng thái phiên tập trung và dễ thu hồi.
- **Dù chọn gì:** kiểm quyền theo thao tác, truyền qua TLS và không ghi token vào log.

```
3 NGUYÊN TẮC GHIM:
   ① TOÀN VẸN ≠ BÍ MẬT — JWT (JWS) chống sửa, KHÔNG giấu nội dung.
   ② STATELESS LÀ ĐÁNH ĐỔI — đổi revoke-tức-thì lấy verify-cục-bộ.
   ③ PAYLOAD TỐI THIỂU — mỗi byte đi kèm mọi request tới khi token hết hạn.
```

> [!NOTE]
> Doc này là cửa vào: từ đây rẽ sang [Cấu trúc JWT](/fundamentals/jwt-structure/) (mổ byte), [Claims](/fundamentals/claims/) (đặt gì trong payload), [Encoding vs Encryption](/fundamentals/encoding-vs-encryption/) (vì sao đọc được), [Session vs Token](/fundamentals/session-vs-token/) (đánh đổi), và [AuthN vs AuthZ](/fundamentals/authentication-vs-authorization/) (JWT đứng ở đâu trong bức tranh xác thực).
