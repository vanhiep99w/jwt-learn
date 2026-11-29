---
title: "Authentication vs Authorization — Deep Dive"
description: "Phân biệt rạch ròi xác thực (AuthN — bạn là ai) và phân quyền (AuthZ — bạn được làm gì), JWT đứng ở đâu giữa hai việc này, role vs scope vs permission trong claim, và những lỗ hổng sinh ra khi nhập nhằng hai khái niệm."
---

## Mục lục

- [1. Hai câu hỏi khác nhau: "anh là ai" và "anh được làm gì"](#1-hai-câu-hỏi-khác-nhau-anh-là-ai-và-anh-được-làm-gì)
- [2. AuthN vs AuthZ — định nghĩa & thứ tự](#2-authn-vs-authz--định-nghĩa--thứ-tự)
- [3. JWT đứng ở đâu giữa hai việc này](#3-jwt-đứng-ở-đâu-giữa-hai-việc-này)
- [4. Dòng chảy đầy đủ: từ login tới chặn 403](#4-dòng-chảy-đầy-đủ-từ-login-tới-chặn-403)
- [5. 401 vs 403 — hai mã lỗi của hai việc](#5-401-vs-403--hai-mã-lỗi-của-hai-việc)
- [6. Role vs Scope vs Permission trong claim](#6-role-vs-scope-vs-permission-trong-claim)
- [7. Mô hình phân quyền: RBAC, ABAC, ReBAC](#7-mô-hình-phân-quyền-rbac-abac-rebac)
- [8. OAuth2 & OIDC: AuthZ và AuthN chuẩn hoá](#8-oauth2--oidc-authz-và-authn-chuẩn-hoá)
- [9. Lỗ hổng khi nhập nhằng hai khái niệm](#9-lỗ-hổng-khi-nhập-nhằng-hai-khái-niệm)
- [10. Anti-patterns cần tránh](#10-anti-patterns-cần-tránh)
- [11. Tóm tắt — Cheat sheet](#11-tóm-tắt--cheat-sheet)

---

## 1. Hai câu hỏi khác nhau: "anh là ai" và "anh được làm gì"

Hai từ na ná nhau, viết tắt còn dễ lẫn hơn (AuthN/AuthZ), nhưng là hai việc tách bạch:

|  | Authentication (AuthN) | Authorization (AuthZ) |
| --- | --- | --- |
| Câu hỏi | Bạn là ai? | Bạn có được phép làm việc này? |
| Ví dụ | Xác minh đăng nhập bằng mật khẩu và MFA | Kiểm người dùng có quyền xóa đơn hàng không |

Check-in xác minh bạn đúng là người ghi trên vé (AuthN). Vé có cho vào phòng chờ hay không là một quyết định riêng (AuthZ).

> [!IMPORTANT]
> Lẫn lộn hai khái niệm này là gốc của rất nhiều lỗ hổng nghiêm trọng (broken access control — hạng mục số 1 trong OWASP Top 10). "Đã đăng nhập" (AuthN) **không** đồng nghĩa "được phép làm việc này" (AuthZ). Mọi hành động nhạy cảm phải kiểm AuthZ riêng, kể cả khi user đã xác thực.

---

## 2. AuthN vs AuthZ — định nghĩa & thứ tự

| | Authentication (AuthN) | Authorization (AuthZ) |
|--|------------------------|------------------------|
| Câu hỏi | Bạn là ai? | Bạn được làm gì? |
| Mục đích | Xác minh danh tính | Kiểm soát quyền truy cập |
| Khi nào | Khi login (một lần/phiên) | Mỗi lần truy cập tài nguyên |
| Dựa trên | Bằng chứng (mật khẩu, OTP, khoá) | Quyền/chính sách (role, scope) |
| Kết quả | Danh tính (ai) → cấp token | Cho/chặn (403) |
| Mã lỗi HTTP | 401 Unauthorized | 403 Forbidden |
| Trong JWT | claim `sub` (+ iss) | claim `role`/`scope`/`permissions` |

Xác định danh tính trước, rồi dùng danh tính và dữ liệu của tài nguyên để quyết định quyền.

> [!NOTE]
> Tên HTTP gây nhầm: mã `401` tên là "Unauthorized" nhưng thực ra nói về *authentication* ("chưa/không xác thực được"); còn `403 Forbidden` mới là *authorization* ("biết anh là ai nhưng không cho"). Đây là di sản đặt tên của HTTP — nhớ theo §5.

---

## 3. JWT đứng ở đâu giữa hai việc này

JWT không phải "cơ chế đăng nhập" — nó là **vật mang kết quả AuthN và dữ liệu cho AuthZ**.

Issuer xác minh đăng nhập và cấp JWT. Khi client gửi JWT cho API, API xác minh token và dùng claims đã tin cậy làm đầu vào cho policy; xem luồng đầy đủ bên dưới.

- **AuthN:** issuer xác minh danh tính trước khi cấp token. Claim `sub` là định danh mà issuer gắn vào token.
- **AuthZ:** resource server dùng claims **đã xác minh**, như `role` hay `scope`, cùng chính sách để quyết định cho phép thao tác.

> [!IMPORTANT]
> Hiểu đúng: chữ ký JWT chỉ đảm bảo "claim này do issuer phát và chưa bị sửa" — tức nó làm cho dữ liệu AuthZ *đáng tin*. Nhưng *quyết định* phân quyền vẫn là việc của resource server: đọc `role`/`scope`, đối chiếu chính sách, cho hay chặn. Chữ ký không thay được logic phân quyền. Xem [Chữ ký số — Deep Dive](/internals/signature-deep-dive/).

---

## 4. Dòng chảy đầy đủ: từ login tới chặn 403

```d2 title="Đăng nhập thành công không đồng nghĩa có quyền xóa"
shape: sequence_diagram
client: "Người dùng"
issuer: "Auth Server"
api: "Resource API"
client -> issuer: "Đăng nhập"
issuer."Xác minh danh tính"
issuer -> client: "Access JWT — sub, role và scope" {style.stroke-dash: 4}
client -> api: "DELETE /orders/9 — Bearer JWT"
api."Verify chữ ký và claims theo policy"
api."Kiểm quyền xóa đơn hàng"
api -> client: "403 Forbidden — editor không có quyền xóa" {style.stroke-dash: 4}
```

- **Xác minh token:** chữ ký, issuer, audience và thời hạn theo policy.
- **Định danh:** lấy subject từ claims đã xác thực.
- **Phân quyền:** đối chiếu role/scope với hành động yêu cầu.

> [!TIP]
> Bước ① (verify token) hay bị nhầm là "authorization" nhưng nó chỉ đảm bảo token thật/chưa hết hạn. *Phân quyền thật* là bước ③: so quyền trong token với hành động yêu cầu. Tách rõ ba tầng giúp đặt đúng mã lỗi và không bỏ sót kiểm quyền.

---

## 5. 401 vs 403 — hai mã lỗi của hai việc

| Mã | Ý nghĩa ở resource API |
| --- | --- |
| `401 Unauthorized` | Thiếu hoặc không xác thực được credential. |
| `403 Forbidden` | API hiểu yêu cầu nhưng từ chối; ví dụ access token hợp lệ nhưng thiếu scope. |

Khi xử lý `401`, kiểm xem thông tin xác thực có thiếu hoặc không hợp lệ không. Nếu nhận `403` vì thiếu quyền, gửi lại cùng token hoặc đăng nhập lại với cùng quyền không giải quyết được lỗi.

> [!WARNING]
> Lưu ý bảo mật: đôi khi cố tình trả `404 Not Found` thay vì `403` cho tài nguyên nhạy cảm — để không tiết lộ "tài nguyên này tồn tại nhưng bạn không được xem". Nhưng đừng dùng `200` khi đáng lẽ phải `403`: trả dữ liệu cho người không có quyền là lỗ hổng broken access control.

---

## 6. Role vs Scope vs Permission trong claim

Ba cách biểu diễn quyền trong JWT, hay bị dùng lẫn:

| Khái niệm | Ví dụ | Cách dùng |
| --- | --- | --- |
| Role | `editor` | Nhóm quyền; ánh xạ ở server |
| Scope | `orders:read` | Quyền được ủy cho client/token |
| Permission | `delete_order` | Hành động cụ thể do policy dịch vụ kiểm |

Giữ token gọn: chỉ mang role hoặc scope mà API cần. Chi tiết quyền và ownership vẫn do resource server xác định.

> [!IMPORTANT]
> Nhớ bài học từ [Claims](/fundamentals/claims/): claim là **ảnh chụp đông cứng**. Nếu nhồi permission chi tiết vào token, thu hồi một quyền cụ thể sẽ không có hiệu lực cho tới khi token hết hạn. Giữ quyền ở mức thô trong token; quyết định mịn (và quyền nhạy cảm) kiểm tươi ở resource server.

---

## 7. Mô hình phân quyền: RBAC, ABAC, ReBAC

| Mô hình | Dựa vào đâu? | Vai trò của JWT |
| --- | --- | --- |
| RBAC | Vai trò của chủ thể | Có thể mang `roles`; service ánh xạ vai trò sang quyền |
| ABAC | Thuộc tính của chủ thể, tài nguyên và ngữ cảnh | Mang một phần thuộc tính; service tra thuộc tính động |
| ReBAC | Quan hệ giữa chủ thể và tài nguyên | Mang định danh; service kiểm quan hệ từ dữ liệu có thẩm quyền |

Role ổn định có thể đưa vào claims. Với ABAC hoặc ReBAC, thuộc tính động và quan hệ nên lấy từ nguồn mà service có thể kiểm tra khi nhận request.

> [!TIP]
> Bắt đầu bằng RBAC (đơn giản, đủ cho phần lớn ứng dụng): vài role thô trong token. Chỉ leo lên ABAC/ReBAC khi luật phân quyền thật sự phụ thuộc thuộc tính/quan hệ động. Dù mô hình nào, nguyên tắc chung: token mang *danh tính + tín hiệu thô*, quyết định *chi tiết/động* nằm ở server.

---

## 8. OAuth2 & OIDC: AuthZ và AuthN chuẩn hoá

Hai chuẩn hay bị gọi nhầm lẫn, nhưng phân vai đúng theo AuthN/AuthZ:

```
OAuth2  = framework UỶ QUYỀN (AUTHORIZATION).
   trả lời: "app này được phép truy cập GÌ thay mặt user".
   sản phẩm: ACCESS TOKEN (mang scope) — có thể là JWT hoặc opaque.

OIDC (OpenID Connect) = lớp XÁC THỰC (AUTHENTICATION) ĐẶT TRÊN OAuth2.
   trả lời: "user này LÀ AI" (đăng nhập).
   sản phẩm: ID TOKEN — LUÔN là JWT, mang claim danh tính (sub, name, email...).
```

| Token | Bên nhận | Dùng để làm gì? |
| --- | --- | --- |
| ID token | OIDC client | Xác minh kết quả đăng nhập; không dùng gọi resource API |
| Access token | Resource API | Chứng minh quyền truy cập được cấp cho API đích |

> [!NOTE]
> Gốc nhầm lẫn: "đăng nhập bằng Google" thực ra dùng OIDC (AuthN) chồng trên OAuth2 (AuthZ). id_token chứng minh danh tính cho *app của bạn*; access_token cho phép *gọi API của Google*. Chi tiết tích hợp ở [OAuth2 & OIDC Integration](/implementation/oauth2-oidc-integration/).

---

## 9. Lỗ hổng khi nhập nhằng hai khái niệm

```
LỖ HỔNG 1 — "đã đăng nhập nên cho qua" (thiếu AuthZ):
   chỉ kiểm token hợp lệ (AuthN) rồi cho làm mọi thứ → user thường gọi được
   API admin. → đây chính là Broken Access Control (OWASP #1).
   FIX: mỗi hành động nhạy cảm kiểm quyền riêng (role/scope/policy).

LỖ HỔNG 2 — IDOR (thiếu kiểm "được làm trên TÀI NGUYÊN NÀY"):
   GET /orders/123 chỉ kiểm "đã đăng nhập" mà không kiểm "order 123 thuộc về bạn"
   → đổi id thành 124 đọc đơn người khác. → AuthZ phải gắn với TÀI NGUYÊN, không
   chỉ với endpoint.
   FIX: kiểm chủ sở hữu/quan hệ tài nguyên ở server.

LỖ HỔNG 3 — tin role trong token cho thao tác nhạy cảm (stale claim):
   role hạ ở DB nhưng token cũ vẫn ghi "admin" → vẫn làm được tới khi hết hạn.
   FIX: quyền nhạy cảm kiểm TƯƠI ở server; TTL ngắn.

LỖ HỔNG 4 — phân quyền Ở CLIENT (ẩn nút ≠ chặn):
   frontend ẩn nút "Xoá" cho user thường nhưng API không kiểm → gọi thẳng API xoá được.
   FIX: AuthZ phải ở SERVER; client chỉ là trải nghiệm, không phải hàng rào.
```

> [!WARNING]
> Lỗ hổng 4 cực phổ biến: ẩn/disable nút trên giao diện **không phải** phân quyền — kẻ tấn công gọi thẳng API. Mọi quyết định phân quyền phải thực thi ở **server**; UI chỉ phản ánh quyền cho đẹp. Xem thêm [Common Vulnerabilities](/security/common-vulnerabilities/) và [Threat Model](/security/jwt-threat-model/).

---

## 10. Anti-patterns cần tránh

| Anti-pattern | Hậu quả | Thay bằng |
|--------------|---------|-----------|
| "Đã đăng nhập = được làm mọi thứ" | Broken access control (OWASP #1) | Kiểm AuthZ riêng mỗi hành động nhạy cảm |
| Kiểm endpoint nhưng không kiểm tài nguyên | IDOR (đọc/sửa dữ liệu người khác) | Kiểm chủ sở hữu/quan hệ tài nguyên |
| Phân quyền ở client (ẩn nút) | Gọi thẳng API vẫn làm được | Thực thi AuthZ ở server |
| Trả 200 cho người thiếu quyền | Lộ dữ liệu | 403 (hoặc 404 cho tài nguyên nhạy cảm) |
| Dùng 401 cho lỗi thiếu quyền | Client refresh vô ích, sai ngữ nghĩa | 403 khi danh tính đúng nhưng thiếu quyền |
| Nhồi permission chi tiết vào token | Token phình + stale, khó thu hồi quyền | role thô + ánh xạ ở server |
| Tin role token cho thao tác nhạy cảm | Stale claim giữ quyền đã thu hồi | Kiểm tươi ở server; TTL ngắn |
| Dùng id_token gọi API / access_token lấy danh tính | Sai vai trò token | id_token cho client, access_token cho API |

---

## 11. Tóm tắt — Cheat sheet

- **AuthN:** thư viện xác minh token và API biết danh tính theo `iss` + `sub`.
- **AuthZ:** API xét scope, vai trò và dữ liệu của tài nguyên. Xác thực thành công không tự cấp quyền.

- Đăng nhập thành công không đồng nghĩa có quyền với tài nguyên.
- Kiểm quyền ở server, không chỉ ẩn nút ở client.
- Dùng claims đã xác minh cùng policy nghiệp vụ.

> [!NOTE]
> Đọc tiếp: [Claims](/fundamentals/claims/) (role/scope đặt thế nào), [Token Validation Flow](/internals/token-validation-flow/) (verifier kiểm trước khi phân quyền), [OAuth2 & OIDC](/implementation/oauth2-oidc-integration/) (AuthN/AuthZ chuẩn hoá), và [Security Best Practices](/security/security-best-practices/) (chống broken access control).
