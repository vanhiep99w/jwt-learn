---
title: "Case Study: Web App Login End-to-End"
description: "Thiết kế login flow dùng JWT cho web app thực tế — từ việc chọn kiến trúc SPA + localStorage, SPA + BFF, đến SSR + httpOnly cookie, quyết định giữ access và refresh token ở BFF, chỉ gửi session cookie HttpOnly về trình duyệt, login/logout flow, phòng thủ XSS/CSRF, code BFF pattern và ADR chọn BFF. Văn phong đời thường, kèm diagram và anti-patterns."
---

## Mục lục

- [1. Bối cảnh: token bị ăn cắp, mà không ai biết từ khi nào](#1-bối-cảnh-token-bị-ăn-cắp-mà-không-ai-biết-từ-khi-nào)
- [2. Bài toán phổ biến nhất: user đăng nhập web app, rồi sao nữa?](#2-bài-toán-phổ-biến-nhất-user-đăng-nhập-web-app-rồi-sao-nữa)
- [3. Yêu cầu hệ thống](#3-yêu-cầu-hệ-thống)
- [4. Ba kiến trúc login — và cuộc chiến storage](#4-ba-kiến-trúc-login--và-cuộc-chiến-storage)
- [5. BFF giữ OAuth token ở đâu?](#5-bff-giữ-oauth-token-ở-đâu)
- [6. Login flow — sequence đầy đủ](#6-login-flow--sequence-đầy-đủ)
- [7. Logout flow — xóa client thôi là chưa đủ](#7-logout-flow--xóa-client-thôi-là-chưa-đủ)
- [8. XSS và CSRF — hai họ tấn công đối nghịch](#8-xss-và-csrf--hai-họ-tấn-công-đối-nghịch)
- [9. Code thực chiến — BFF pattern](#9-code-thực-chiến--bff-pattern)
- [10. ADR: chọn BFF thay vì localStorage](#10-adr-chọn-bff-thay-vì-localstorage)
- [11. Anti-patterns cần tránh](#11-anti-patterns-cần-tránh)
- [12. Tóm tắt — Cheat sheet](#12-tóm-tắt--cheat-sheet)

---

## 1. Bối cảnh: token bị ăn cắp, mà không ai biết từ khi nào

Bạn vận hành một web app — một dashboard SaaS, một trang thương mại điện tử, hay một nội bộ tool. Mọi thứ chạy trên trình duyệt: React/Next.js ở frontend, một cụm API REST ở backend. User đăng nhập bằng email + password, server cấp cho một JWT, và từ đó mọi lời gọi API đều kèm cái token ấy.

Giả sử security team nhận được báo cáo minh họa sau:

```text
SEV-2: Phát hiện token bị lạm dụng

- 04:12: log cho thấy có request lạ gọi DELETE /api/projects/prj_8821
         → token dùng trong request thuộc user "linh@company.com"
- nhưng linh@company.com KHÔNG online lúc đó, đang ngủ
- tra lại: token này được cấp lúc 23:50 hôm trước, vẫn còn hạn
- kẻ tấn công đã dùng token này gọi được 17 API trước khi bị rate-limit
```

Vấn đề không nằm ở chữ ký JWT (chữ ký vẫn đúng), không nằm ở expiration (token vẫn còn hạn). Vấn đề nằm ở chỗ: **token được lưu ở `localStorage`, và một con script độc hại (XSS) đã đọc được nó, gửi về server kẻ tấn công**. Từ khoảnh khắc đó, kẻ tấn công có phiên của user — không cần password, không cần login lại.

Một token bị lộ vẫn qua được bước verify nếu chưa hết hạn. Vì vậy, phản ứng tức thời là vô hiệu phiên hoặc token bị ảnh hưởng, còn thay đổi dài hạn là không để token OAuth trong vùng mà script của trang có thể đọc.

<Callout type="error" title="localStorage + access token = mời gọi ăn cắp">
Không đặt access token production trong <code>localStorage</code>. Bất kỳ XSS nào — dù chỉ một widget quảng cáo lỗi — cũng đọc được token và lấy cắp phiên. Doc này mổ xẻ cách thiết kế login flow cho web app sao cho token <strong>không bao giờ chạm nơi mà JavaScript đọc được</strong>.
</Callout>

---

## 2. Bài toán phổ biến nhất: user đăng nhập web app, rồi sao nữa?

Web app login là bài toán **phổ biến nhất** trong mọi hệ thống có auth — phổ biến hơn cả multi-tenant hay service-to-service. Mọi sản phẩm web đều có nó. Nhưng nó cũng là bài toán **rẽ nhánh nhiều nhất**: chưa kịp viết form login đã phải trả lời cả chục câu hỏi kiến trúc.

| Quyết định | Câu hỏi cần trả lời |
|---|---|
| Frontend | SPA gọi API trực tiếp hay đi qua một server cùng origin? SSR server có thể đảm nhiệm vai trò BFF không? |
| Truyền | Trình duyệt gửi Bearer header hay chỉ gửi cookie phiên cho BFF? |
| Lưu | OAuth token nằm ở client hay phiên server? Nếu dùng cookie, xác định rõ cookie chứa gì và cần chống CSRF ở đâu. |

Mỗi lựa chọn có hệ quả riêng: bảo mật, trải nghiệm người dùng (UX), độ phức tạp code, khả năng vận hành. Sai kiến trúc ngay từ đầu = trả nợ suốt vòng đời sản phẩm. Đó là lý do doc này **tập trung vào quyết định kiến trúc**, chứ không phải "cách gọi API với JWT" (việc đó dễ).

> [!IMPORTANT]
> Khác với [multi-tenant SaaS](/case-studies/multi-tenant-saas/) (bài toán ranh giới tenant) hay [zero-trust API](/case-studies/zero-trust-api/) (bài toán verify ở từng hop), web app login tập trung vào **một câu hỏi duy nhất: client giữ token kiểu nào để vừa tiện vừa an toàn?** Đáp án đúng không phải "chọn một nơi lưu" — mà là kết hợp nhiều nơi, mỗi loại token một nơi, bù đổ ưu/nhược cho nhau.

---

## 3. Yêu cầu hệ thống

Trước khi chọn kiến trúc, phải rõ yêu cầu. Một web app auth tốt phải thoả mãn cả functional lẫn non-functional.

### 3.1. Functional Requirements

| Tính năng | Mô tả |
|-----------|-------|
| **Login** | User nhập email + password, xác thực, nhận phiên |
| **Logout** | Xoá phiên client **và** thu hồi token ở server |
| **Remember me** | Đăng nhập một lần, không phải login lại sau reload / ngày hôm sau |
| **Silent refresh** | Khi access token hết hạn, tự gia hạn không gián đoạn UX |
| **Multi-tab sync** | Mở 5 tab — đăng xuất ở tab này thì tab kia cũng ra |
| **Session expiry** | Phiên hết hạn sau thời gian nhất định (ví dụ 8h), không đăng nhập vĩnh viễn |
| **Password reset / OAuth** | Login bằng Google/GitHub, quên mật khẩu |

### 3.2. Non-Functional Requirements

| Requirement | Target | Vì sao quan trọng |
|-------------|--------|-------------------|
| **Bảo mật token** | Token không bị XSS đọc được | Token = phiên, lộ token = lộ tài khoản |
| **Chống CSRF** | Request trái phép từ site khác bị chặn | Cookie-based auth mở cửa CSRF |
| **UX mượt** | Reload không mất phiên, không giật khi refresh | Khách hàng ghét login lại liên tục |
| **Độ trễ login** | Đặt SLO và đo tại hệ thống thật | BFF thêm một hop trong đường đi |
| **Stateless backend** | API không query DB mỗi request | Access token phải verify offline |
| **Khả năng thu hồi** | Logout / lộ token → token chết trong < 5s | Không thể "đợi token hết hạn tự nhiên" |

> [!NOTE]
> Có một mâu thuẫn cốt lõi: <strong>UX muốn token sống lâu</strong> (không login lại), nhưng <strong>bảo mật muốn token sống ngắn</strong> (lộ thì ít thiệt hại). Giải pháp không phải chọn một — mà là tách access token (ngắn) khỏi refresh token (dài), mỗi loại dùng ở endpoint khác nhau. Trong BFF, cả hai vẫn ở phía server. Chi tiết ở [§5](#5-bff-giữ-oauth-token-ở-đâu).

Xem sâu về tradeoff hai loại token: [access-token-vs-refresh-token](/lifecycle/access-token-vs-refresh-token/).

---

## 4. Ba kiến trúc login — và cuộc chiến storage

Có ba cách phổ biến để thiết kế login cho web app. Mỗi cách là một sự đánh đổi khác nhau giữa đơn giản, an toàn, và trải nghiệm người dùng.

### 4.1. Kiến trúc A — SPA + localStorage (cách phổ biến, cách nguy hiểm)

```d2 title="SPA gọi API trực tiếp, token ở phía client"
direction: right
spa: SPA trong trình duyệt
storage: localStorage — script cùng origin đọc được
issuer: Auth Server
api: Resource API
spa -> issuer: Đăng nhập
issuer -> spa: Access token
spa -> storage: Lưu token (không khuyến nghị)
spa -> api: Gọi API với Bearer token
```

Client tự giữ token trong `localStorage`, tự gắn `Authorization: Bearer` vào mỗi request. Script chạy trong cùng origin có thể đọc dữ liệu lưu ở đây, vì vậy không dùng cách này cho token production.

### 4.2. Kiến trúc B — SPA + BFF (cách khuyên dùng)

```d2 title="BFF giữ cả access và refresh token phía server"
direction: right
spa: SPA trong trình duyệt
bff: BFF
store: Session store {shape: cylinder}
issuer: Identity Provider
api: Resource API
spa -> bff: Gửi session cookie HttpOnly
bff -> store: Tra phiên; giữ OAuth token ở đây
bff -> issuer: Đổi code và làm mới token
bff -> api: Gắn Bearer access token
```

**BFF (Backend-For-Frontend)** là một lớp server mỏng đứng giữa trình duyệt và API. BFF nhận token từ auth server, **giữ ở server** (không bao giờ gửi về trình duyệt), và giao tiếp với SPA bằng **cookie HttpOnly**. Script của trang không đọc được token OAuth từ trình duyệt, nhưng nếu có XSS, script vẫn có thể gọi BFF bằng phiên đang hoạt động.

### 4.3. Kiến trúc C — SSR + httpOnly cookie (cách Next.js thuần)

```d2 title="SSR server cũng có thể làm BFF"
direction: right
browser: Trình duyệt
ssr: SSR server (ví dụ Next.js)
issuer: Auth Server
api: Resource API
browser -> ssr: Request có session cookie
ssr -> browser: HTML đã render
ssr -> issuer: Trao đổi hoặc làm mới token
ssr -> api: Gọi API với Bearer token phía server
```

Với SSR (Next.js full-stack, Remix, Nuxt), chính server render là nơi giữ token — cookie HttpOnly chỉ là "chỉ thị phiên" giữa trình duyệt và server render. Không cần BFF riêng vì SSR server **chính là** BFF.

### 4.4. Bảng so sánh ba kiến trúc

| Tiêu chí | A. SPA + localStorage | B. SPA + BFF | C. SSR + httpOnly cookie |
|----------|----------------------|--------------|--------------------------|
| **Độ phức tạp** | Rất thấp | Trung bình | Trung bình |
| **Token chạm JS?** | ✅ Có (nguy hiểm) | ❌ Không | ❌ Không |
| **Chống XSS đọc token** | ❌ Không | ✅ Có | ✅ Có |
| **Rủi ro CSRF** | Thấp (Bearer header) | Có (cookie) — cần chống | Có (cookie) — cần chống |
| **UX sau reload** | Tốt (đọc lại localStorage) | Tốt (cookie còn) | Rất tốt (SSR giữ phiên) |
| **Silent refresh** | Client tự lo | BFF lo, client vô tri | Server lo |
| **CORS** | Phải cấu hình cross-origin | Same-origin hoặc CORS | Same-origin |
| **Mobile app dùng chung** | Khó (localStorage không có) | Khó | Khó |
| **Khi nào dùng** | Prototype, tool nội bộ, không nhạy cảm | Sản phẩm thật, SaaS B2C/B2B | Next.js/Remix full-stack |

> [!IMPORTANT]
> Kiến trúc A chỉ chấp nhận được cho <strong>prototype hoặc tool nội bộ không có dữ liệu nhạy cảm</strong>. Bất kỳ sản phẩm thật nào cũng nên dùng B hoặc C. Phần còn lại của doc đi theo <strong>kiến trúc B (BFF)</strong> — vì nó áp dụng được cho cả SPA thuần lẫn app đã có backend riêng, và là pattern được Auth0, Okta, AWS khuyến nghị cho web app production.

<Callout title="Luật bất thành văn: token không bao giờ chạm trình duyệt">
Dù chọn kiến trúc nào, nguyên tắc north-star là: <strong>JWT không nên tồn tại ở nơi mà JavaScript có thể đọc</strong>. Access token có thể tạm ở memory (JS đọc được nhưng không persist), nhưng refresh token phải ở cookie HttpOnly hoặc server. Nếu bạn thấy <code>localStorage.setItem('token', ...)</code> trong code — đó là mùi (code smell) nghiêm trọng.
</Callout>

Đọc sâu hơn về mỗi nơi lưu và đánh giá của chúng: [secure-storage](/security/secure-storage/) và [http-transport-and-storage](/implementation/http-transport-and-storage/).

---

<span id="5-token-storage-decision-access-ở-memory-refresh-ở-cookie" />

## 5. BFF giữ OAuth token ở đâu?

Trong kiến trúc BFF, trình duyệt chỉ giữ **session ID opaque** trong cookie. Hai token OAuth đều ở phía server. Cookie không chứa refresh token.

### 5.1. Hai loại token, hai vai trò

| | Access token | Refresh token |
|---|---|---|
| Dùng ở đâu? | BFF gọi Resource API | BFF gọi token endpoint |
| Giữ ở đâu? | Session store phía BFF | Cùng phiên phía BFF |
| Nếu lộ? | Có thể dùng quyền của token tới khi hết hạn hoặc bị thu hồi | Có thể kéo dài phiên nếu cơ chế phát hiện/thu hồi không chặn được |

### 5.2. Vì sao không để cả hai ở cookie HttpOnly?

BFF không cần giao cả hai token cho trình duyệt. Session ID cho phép BFF xóa phiên ngay ở server và thay token mà không đổi giao thức với SPA. Với mô hình SPA gọi API trực tiếp, cách lưu token là quyết định khác; xem [HTTP Transport & Storage](/implementation/http-transport-and-storage/).

Cookie `HttpOnly` giảm rủi ro bị script đọc trực tiếp, nhưng trình duyệt vẫn có thể gửi cookie theo cookie policy. Dùng `SameSite` phù hợp và kiểm CSRF trên các thao tác thay đổi dữ liệu. BFF cần xử lý làm mới token đồng thời và lưu refresh token mới nếu provider dùng rotation.

---

## 6. Login flow — sequence đầy đủ

Người dùng đăng nhập tại Identity Provider. BFF xác minh callback, đổi authorization code bằng PKCE và tạo phiên phía server; trình duyệt không nhận token OAuth.

```d2 title="Đăng nhập BFF bằng Authorization Code + PKCE"
shape: sequence_diagram
browser: "Trình duyệt"
bff: "BFF"
issuer: "Identity Provider"
api: "Backend API"
browser -> bff: "GET /auth/login"
bff -> browser: "Redirect sang /authorize — state, nonce, PKCE challenge" {style.stroke-dash: 4}
browser -> issuer: "Đăng nhập trực tiếp tại provider"
issuer -> browser: "Redirect về callback của BFF kèm code và state" {style.stroke-dash: 4}
browser -> bff: "GET /auth/callback"
bff -> issuer: "POST /token — code và PKCE verifier"
issuer -> bff: "Token OAuth/OIDC cho BFF" {style.stroke-dash: 4}
bff."Kiểm callback và ID token; lưu token phía server"
bff -> browser: "Set-Cookie __Host-session và redirect về app" {style.stroke-dash: 4}
browser -> bff: "GET /api/projects — chỉ gửi session cookie"
bff -> api: "GET /projects — Bearer access token"
api -> bff: "200 OK" {style.stroke-dash: 4}
bff -> browser: "Dữ liệu dự án, không có token" {style.stroke-dash: 4}
```

### 6.1. Chọn session store cho BFF

Map trong process đủ để minh họa, nhưng mất khi restart và không chia sẻ giữa instance. Với nhiều instance, dùng session store dùng chung có TTL và kiểm soát quyền truy cập. BFF dùng refresh token của phiên để làm mới access token mà không phải gửi token cho SPA.

`HttpOnly` chặn việc đọc giá trị cookie qua API JavaScript. Nó không chặn script độc gọi endpoint cùng origin bằng cookie đang có, nên BFF vẫn cần phòng XSS, kiểm danh tính và phân quyền cho từng request.

---

## 7. Logout flow — xóa client thôi là chưa đủ

Nhiều app làm logout sai: chỉ `localStorage.removeItem('token')` rồi redirect về trang login. **Token vẫn còn hiệu lực ở server** — nếu nó đã bị đánh cắp trước đó, kẻ tấn công vẫn dùng được cho đến khi hết hạn.

1. Ở BFF, vô hiệu phiên phía server và yêu cầu provider thu hồi refresh token.
2. Ở trình duyệt, xóa cookie phiên và đưa người dùng về màn hình đăng nhập.
3. Nếu cần từ chối access token đã cấp ngay, Resource API phải kiểm thêm trạng thái thu hồi.

### 7.1. Sequence logout đầy đủ

```d2 title="Logout: thu hồi refresh token và xóa phiên BFF"
shape: sequence_diagram
browser: "Trình duyệt"
bff: "BFF"
issuer: "Auth Server"
browser -> bff: "POST /auth/logout — cookie + CSRF protection"
bff."Tìm phiên phía server và vô hiệu hóa phiên cục bộ"
bff -> issuer: "POST /revoke — refresh token của phiên"
issuer -> bff: "200 OK nếu theo RFC 7009" {style.stroke-dash: 4}
bff -> browser: "Xóa __Host-session; về trang đăng nhập" {style.stroke-dash: 4}
issuer."Access token đã cấp có thể còn hiệu lực đến exp"
```

### 7.2. Vấn đề access token đã phát hành

Vì access token **stateless** (server không tra DB khi verify), revoke refresh token **không lập tức giết access token**. Access cũ vẫn dùng được cho đến khi `exp` tới (thường 5-15'). Đây là lý do access token **phải ngắn**.

Ví dụ, nếu TTL access token là 15 phút và logout xảy ra khi token còn 3 phút, token có thể được chấp nhận thêm 3 phút (cộng leeway nếu có) khi API không kiểm trạng thái thu hồi.

<Callout type="warn" title="Cần thu hồi access ngay? Phải dùng denylist">
Nếu yêu cầu non-functional là "logout → token chết trong &lt; 5s" (xem [§3.2](#32-non-functional-requirements)), thì logout không đủ — phải có cơ chế <strong>denylist theo <code>jti</code></strong>: mỗi access token có id (<code>jti</code>), và API gateway check <code>jti</code> có trong denylist không trước khi cho qua. Đây đánh đổi <strong>stateless → stateful</strong> (mỗi request phải tra cache). Chi tiết và 4 chiến lược thu hồi: <a href="/lifecycle/revocation-and-logout/">revocation-and-logout</a>.
</Callout>

### 7.3. "Logout everywhere" — đăng xuất mọi thiết bị

User đăng nhập ở laptop + điện thoại. Muốn logout hết: gọi revoke cho **mọi refresh token** thuộc user đó (không chỉ session hiện tại). Auth server phải lưu refresh token theo user, có thể liệt kê và thu hồi hàng loạt.

Nếu người dùng có ba phiên đang mở, thao tác này phải vô hiệu cả ba phiên BFF và xử lý refresh token tương ứng. Nó không tự thu hồi access token đang còn hạn ở Resource API.

---

## 8. XSS và CSRF — hai họ tấn công đối nghịch

Web app login phải đối mặt **hai họ tấn công đối nghịch**, và cách phòng thủ của chúng **mâu thuẫn trực tiếp**. Hiểu được cặp mâu thuẫn này là chìa khoá chọn kiến trúc đúng.

`HttpOnly` giới hạn việc đọc cookie bằng JavaScript; nó không loại bỏ XSS. Với xác thực dựa trên cookie, kiểm CSRF để từ chối request thay đổi dữ liệu mà người dùng không chủ ý gửi. Hai biện pháp bảo vệ hai ranh giới khác nhau.

### 8.1. Ma trận nơi-lưu × loại-tấn-công

| Nơi lưu token | Chống XSS đọc? | Chống CSRF? | Đánh giá |
|---------------|---------------|-------------|----------|
| `localStorage` | ❌ JS đọc được | ✅ (Bearer header, cookie không liên quan) | ❌ Nguy hiểm XSS |
| Biến JS (memory) | ⚠ JS đọc được nhưng không persist | ✅ | ✅ tốt cho access, mất khi reload |
| Cookie HttpOnly | ✅ JS không đọc | ❌ tự gửi cross-site → cần SameSite + CSRF token | ✅ tốt cho refresh, phải chống CSRF |
| Cookie HttpOnly + SameSite=Strict | ✅ | ✅ (chặn cross-site) | ✅ nhưng phá UX (OAuth redirect) |
| Cookie HttpOnly + SameSite=Lax + CSRF token | ✅ | ✅ | ✅ cân bằng nhất |

> [!IMPORTANT]
> Không có "nơi lưu hoàn hảo" — chỉ có <strong>tổ hợp phòng thủ</strong>. Với BFF, <strong>giữ OAuth token ở server, dùng cookie phiên HttpOnly và bảo vệ CSRF</strong>. CSP là một lớp giảm rủi ro XSS, không thay thế encode/sanitize đúng ngữ cảnh. Mỗi lớp chống một họ tấn công, cộng dồn mới an toàn. Đọc phân tích sâu từng họ: <a href="/security/xss-csrf-token-theft/">xss-csrf-token-theft</a>.

### 8.2. Checklist phòng thủ nhiều lớp

- **Token:** Chỉ lưu ở session store BFF, không ghi log hay đưa token vào URL.
- **Cookie phiên:** Dùng `Secure`, `HttpOnly` và `SameSite` phù hợp với callback OAuth.
- **CSRF:** Với thao tác ghi, kiểm `Origin` và dùng synchronizer token hoặc signed double-submit ràng buộc với phiên.
- **XSS:** Encode/sanitize theo ngữ cảnh; dùng CSP như một lớp bổ sung.
- **Vòng đời:** Giới hạn TTL, xử lý rotation/reuse theo policy của issuer và vô hiệu phiên khi logout.

<Callout title="__Host- prefix — chi tiết nhỏ nhưng quan trọng">
Cookie có tiền tố <code>__Host-</code> ép trình duyệt: cookie phải được đặt từ origin bảo mật, có <code>Secure</code>, <code>Path=/</code> và không có thuộc tính <code>Domain</code>. <code>HttpOnly</code> và <code>SameSite</code> là các thuộc tính riêng cần cấu hình. Điều này chặn tấn công cookie injection từ subdomain bị compromise. Đặt tên cookie phiên là <code>__Host-session</code> thay vì <code>session</code> là một phòng thủ miễn phí mạnh. Xem: <a href="/implementation/http-transport-and-storage/">http-transport-and-storage</a>.
</Callout>

---

## 9. Code thực chiến — BFF pattern

Đoạn minh họa bắt đầu ở callback của BFF; đây không phải app chạy độc lập. `oidc.completeLogin` và `sessions.create` là giao diện của hai thành phần bạn phải cung cấp. Dùng thư viện OIDC để quản lý lượt đăng nhập, đối chiếu `state`, đổi code với PKCE và kiểm ID token; không tự nhận mật khẩu người dùng tại BFF.

```code-walkthrough
title: Callback BFF chỉ trả cookie phiên
language: typescript
snapshots:
  - id: callback
    title: bff-callback.ts
    code: |-
      app.get('/auth/callback', async (req, res) => {
        const login = await oidc.completeLogin(req);
        const sessionId = await sessions.create({
          subject: login.subject,
          accessToken: login.accessToken,
          refreshToken: login.refreshToken,
          accessExpiresAt: login.accessExpiresAt,
        });
        res.cookie('__Host-session', sessionId, {
          secure: true, httpOnly: true, sameSite: 'lax', path: '/',
        });
        res.redirect(303, '/dashboard');
      });
steps:
  - id: validate
    title: Xác minh callback trước khi tạo phiên
    snapshot: callback
    description: Thư viện phải từ chối nếu callback không khớp lượt đăng nhập đã khởi tạo. Chỉ dùng danh tính đã được xác minh.
    ranges: [[1, 2]]
  - id: store
    title: Lưu token ở server
    snapshot: callback
    description: Store sinh ID ngẫu nhiên cho phiên mới, đặt TTL và giữ token phía server. Thời hạn access token lấy từ issuer, không theo một số phút hardcode ở BFF.
    ranges: [[3, 8]]
  - id: cookie
    title: Gửi session ID, không gửi OAuth token
    snapshot: callback
    description: Browser chỉ nhận session ID opaque. BFF tra phiên và thêm Bearer header khi gọi một API upstream đã cấu hình.
    ranges: [[9, 12]]
```

Khi làm thật, cần giới hạn upstream, kiểm quyền theo route, chống CSRF, xử lý refresh đồng thời và thu hồi phiên phía server khi logout. Nếu provider revoke lỗi, vẫn vô hiệu phiên cục bộ và xử lý lỗi revoke theo policy; đừng gọi đó là thu hồi OAuth thành công. Xem [OAuth2 & OIDC](/implementation/oauth2-oidc-integration/) để đối chiếu vai trò của từng thông điệp.

---

## 10. ADR: chọn BFF thay vì localStorage

**Architecture Decision Record** (bản ghi quyết định kiến trúc) cho quyết định lớn nhất của web app login: giữ token ở đâu.

### ADR-001: Token storage — BFF + cookie HttpOnly vs SPA + localStorage

**Status:** Accepted

**Context:**
Web app cần auth. Hai lựa chọn chính: (A) SPA giữ token trong `localStorage`, gọi API trực tiếp; (B) thêm BFF, token ở server, giao tiếp browser qua cookie HttpOnly.

**Decision:** Chọn **B (BFF + cookie HttpOnly)**.

**Alternatives considered:**

| | A. SPA + localStorage | B. SPA + BFF |
|--|----------------------|--------------|
| Phức tạp triển khai | ✅ Thấp | ⚠️ Thêm một lớp server |
| Chống XSS đọc token | ❌ Kém | ✅ Mạnh |
| Chống CSRF | ✅ (Bearer) | ⚠️ Cần CSRF token |
| Silent refresh | Client tự lo | BFF lo, SPA vô tri |
| Secret quản lý | Public client không giữ được client_secret | ✅ BFF giữ secret |
| Mobile app dùng chung | ❌ Phải redesign | ⚠️ Có thể, cần endpoint riêng |

**Consequences:**

- ✅ **Token không bao giờ chạm trình duyệt** — giảm nguy cơ lộ OAuth token, không vô hiệu hóa XSS
- ✅ **Secret ở server** — `client_secret` không lộ cho SPA (SPA localStorage ai cũng đọc được)
- ✅ **Silent refresh trong suốt** — SPA không cần logic refresh phức tạp
- ✅ **Centralized auth logic** — đổi token strategy một chỗ, không phải sửa từng component
- ❌ **Thêm một lớp server** — chi phí vận hành, một điểm cần deploy/monitor
- ❌ **Cần CSRF protection** — cookie mở ra CSRF, phải thêm SameSite + CSRF token
- ❌ **Latency thêm** — thêm một hop (browser → BFF → API); mức tăng cần đo trong hệ thống của bạn
- ❌ **Mobile app không dùng chung trực tiếp** — native app không có cookie, cần endpoint riêng hoặc OAuth trực tiếp

> [!NOTE]
> Đánh đổi cốt lõi: <strong>thêm một lớp BFF để đổi lấy "token không bao giờ chạm JavaScript"</strong>. Cho sản phẩm thật có dữ liệu người dùng, đây là đánh đổi đáng giá — chi phí vận hành BFF rẻ hơn rất nhiều so với chi phí một vụ lộ token (mất niềm tin, GDPR fines, churn khách hàng). Cho prototype / tool nội bộ không nhạy cảm, kiến trúc A chấp nhận được.

### ADR-002: Access token 15 phút, refresh token 8 giờ

**Status:** Accepted

**Context:** Cần chọn tuổi thọ hai loại token. Càng dài càng tiện (ít refresh), càng ngắn càng an toàn (lộ ít thiệt hại).

**Decision:** Access = **15 phút** (stateless), Refresh = **8 giờ** (stateful, rotation), nhớ tôi (remember me) = **30 ngày**.

**Consequences:**

- ✅ Cửa sổ thiệt hại tối đa nếu access lộ = 15'
- ✅ Refresh rotation + reuse detection phát hiện trộm refresh
- ❌ Cần silent refresh (BFF lo, SPA vô tri)
- ❌ User login lại mỗi sáng nếu không "remember me"

---

## 11. Anti-patterns cần tránh

### 11.1. ❌ Lưu access token trong localStorage

```text
SAI:  localStorage.setItem('access_token', jwt)
      → XSS đọc được → ăn trộm phiên
ĐÚNG trong mẫu BFF: giữ cả hai token ở session store phía server
```

### 11.2. ❌ Logout chỉ xóa client-side

```text
SAI:  localStorage.removeItem('token'); redirect('/login')
      → token server vẫn sống, kẻ trộm vẫn dùng

ĐÚNG: gọi POST /revoke {refresh_token} ở server TRƯỚC, rồi mới xóa client
```

### 11.3. ❌ Access token sống lâu "cho tiện"

```text
SAI:  access token exp = 24h (tránh login lại)
      → lộ = 24h cửa sổ thiệt hại

ĐÚNG: access = 15', refresh = 8h. Tiện nhờ silent refresh, không nhờ kéo dài access.
```

### 11.4. ❌ Cookie không có flags

```text
SAI:  Set-Cookie: session=abc123
      → httpOnly? no → XSS đọc được. Secure? no → gửi qua HTTP. SameSite? no → CSRF.

ĐÚNG: Set-Cookie: __Host-session=abc123; HttpOnly; Secure; SameSite=Lax; Path=/
```

### 11.5. ❌ SPA giữ client_secret

```text
SAI:  để client_secret trong env của SPA (browser)
      → ai cũng đọc được qua DevTools → giả mạo BFF gọi auth server

ĐÚNG: client_secret chỉ ở server (BFF). SPA dùng OAuth Authorization Code + PKCE
      (không cần secret), hoặc BFF giữ secret thay SPA.
```

### 11.6. ❌ Token trong URL (query param)

```text
SAI:  GET /api/data?token=eyJhb...   (để dễ test bằng curl/postman)
      → token lọt vào access log, referrer header, browser history, proxy cache

ĐÚNG: Authorization: Bearer header. KHÔNG BAO GIỜ token trên URL.
```

### 11.7. ❌ Một token cho mọi thứ (không tách access/refresh)

```text
SAI:  dùng 1 JWT dài hạn cho cả gọi API lẫn gia hạn
      → lộ 1 cái = mất hết, không có cơ chế rotation

ĐÚNG: access (ngắn, stateless) + refresh (dài, stateful, rotation + reuse detection)
```

---

## 12. Tóm tắt — Cheat sheet

**Web app login = chọn kiến trúc đúng + tách hai loại token + phòng cả XSS lẫn CSRF.**

Trình duyệt giữ cookie phiên, BFF giữ hai token và dùng mỗi token đúng ở endpoint của nó. Logout phải vô hiệu phiên server; access token đã cấp có thể còn hiệu lực đến `exp` nếu API không kiểm trạng thái thu hồi.

**6 nguyên tắc bất di bất dịch:**

| # | Nguyên tắc | Vì sao |
|---|-----------|--------|
| 1 | **Token không bao giờ trong localStorage** | XSS đọc được = ăn trộm phiên |
| 2 | **Tách access (ngắn) khỏi refresh (dài)** | Lộ access ít hại, refresh có rotation |
| 3 | **BFF giữ access và refresh token** | Browser chỉ nhận session ID qua cookie HttpOnly |
| 4 | **Logout = revoke server + xóa client** | Chỉ xóa client để lại token sống cho kẻ trộm |
| 5 | **Cookie đủ flags + CSRF token** | httpOnly chặn XSS, SameSite+CSRF chặn CSRF |
| 6 | **BFF giữ secret, SPA không thấy** | SPA không thể giữ bí mật, mọi secret phải ở server |

**Năm câu hỏi thường gặp:**

- **SPA hay SSR?** — SSR (Next.js/Remix) thì chính server render là BFF, đơn giản hơn. SPA thuần cần BFF riêng (hoặc chấp nhận localStorage chỉ cho prototype).
- **Khi nào dùng localStorage chấp nhận được?** — Chỉ cho prototype / tool nội bộ / dữ liệu công khai không nhạy cảm. Sản phẩm thật có user data → không bao giờ.
- **Remember me thì làm sao?** — Refresh token dài hơn (7-30 ngày), rotation mỗi lần dùng. Không kéo dài access token.
- **Đã có API dùng Bearer, BFF có phá vỡ không?** — Không. BFF chỉ là proxy đính Bearer; API backend không cần đổi.
- **Mobile app dùng chung backend?** — Native app không có cookie, dùng OAuth Authorization Code + PKCE trực tiếp (không qua BFF), lưu token ở Keychain/Keystore. Xem: [spa-and-mobile-auth](/implementation/spa-and-mobile-auth/).

---

## Tài liệu tham khảo

- [RFC 6749 — OAuth 2.0 Authorization Framework](https://datatracker.ietf.org/doc/html/rfc6749) — các grant type (password, authorization code, refresh).
- [RFC 9700 — OAuth 2.0 Security Best Current Practice](https://datatracker.ietf.org/doc/html/rfc9700) — khuyến nghị bảo mật OAuth cho web app (thay thế RFC 6819).
- [OWASP — Cheatsheet Series: JSON Web Token](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html) — checklist token storage và validation.
- [OAuth 2.0 for Browser-Based Apps (BCP)](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-browser-based-apps) — BFF pattern chính thức.
- Trong repo: [spa-and-mobile-auth](/implementation/spa-and-mobile-auth/) (client interceptor, silent refresh, multi-tab), [http-transport-and-storage](/implementation/http-transport-and-storage/) (Bearer vs cookie, cookie flags, __Host- prefix), [access-token-vs-refresh-token](/lifecycle/access-token-vs-refresh-token/) (rotation, reuse detection), [revocation-and-logout](/lifecycle/revocation-and-logout/) (4 chiến lược thu hồi, logout mọi thiết bị), [xss-csrf-token-theft](/security/xss-csrf-token-theft/) (phân tích sâu hai họ tấn công), [secure-storage](/security/secure-storage/) (đánh giá từng nơi lưu token).
