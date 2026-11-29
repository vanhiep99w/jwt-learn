---
title: "Access Token vs Refresh Token — Deep Dive"
description: "Vì sao tách access (ngắn, stateless, gọi API) khỏi refresh (dài, stateful, gia hạn) — mô hình hai token, vòng đời từng loại, refresh token rotation + reuse detection (phát hiện token bị trộm), opaque vs JWT cho refresh, lưu trữ an toàn, và sơ đồ tuần tự đầy đủ. Kèm code, bảng đánh đổi và anti-patterns."
---

# Access Token vs Refresh Token — Deep Dive

## Mục lục

- [Một token không thể vừa ngắn vừa tiện](#1-một-token-không-thể-vừa-ngắn-vừa-tiện)
- [Hai token, hai vai trò tách bạch](#2-hai-token-hai-vai-trò-tách-bạch)
- [Vòng đời: access sống và chết thế nào](#3-vòng-đời-access-sống-và-chết-thế-nào)
- [Vòng đời: refresh và luồng gia hạn](#4-vòng-đời-refresh-và-luồng-gia-hạn)
- [Refresh token rotation — và vì sao nó cứu bạn](#5-refresh-token-rotation--và-vì-sao-nó-cứu-bạn)
- [Reuse detection — bắt token bị trộm](#6-reuse-detection--bắt-token-bị-trộm)
- [Opaque vs JWT cho refresh token](#7-opaque-vs-jwt-cho-refresh-token)
- [Lưu trữ token ở client — chỗ nào an toàn](#8-lưu-trữ-token-ở-client--chỗ-nào-an-toàn)
- [Code thực chiến — refresh có rotation](#9-code-thực-chiến--refresh-có-rotation)
- [Anti-patterns cần tránh](#10-anti-patterns-cần-tránh)
- [Tóm tắt — Cheat sheet](#11-tóm-tắt--cheat-sheet)

---

## 1. Một token không thể vừa ngắn vừa tiện

Đặt một token duy nhất để làm tất cả, bạn rơi vào mâu thuẫn không lối thoát:

TTL ngắn giới hạn thời gian access token có thể bị dùng, nhưng đòi hỏi cơ chế gia hạn phù hợp để người dùng không phải đăng nhập lại sau mỗi lần hết hạn.

> [!IMPORTANT]
> Mô hình **hai token** giải mâu thuẫn này bằng cách *chia vai trò*: **access token ngắn hạn** để gọi API (lộ thì hết hạn nhanh), **refresh token dài hạn** chỉ để xin access mới (sống lâu nhưng được lưu ở server và **thu hồi tức thì** được). Mỗi token tối ưu cho đúng một việc.

---

## 2. Hai token, hai vai trò tách bạch

| Thuộc tính | Access token | Refresh token |
| --- | --- | --- |
| Mục đích | Gọi resource API | Xin access token mới |
| Bên nhận | Resource API đúng audience | Token endpoint |
| Vòng đời | Ngắn, theo rủi ro của quyền được cấp | Có thể dài hơn; quản lý theo phiên và chính sách revoke |
| Nếu bị lộ | Có thể dùng quyền tới khi hết hạn hoặc bị thu hồi | Có thể tiếp tục tạo access token nếu không bị chặn |

| Tiêu chí | Access token | Refresh token |
|----------|--------------|---------------|
| Dùng để | gọi API/resource | xin access mới |
| Gửi tới | mọi resource server | chỉ endpoint `/token` |
| Tần suất gửi | mỗi request | chỉ khi access hết hạn |
| Trạng thái server | stateless (không lưu) | stateful (lưu hash) |
| Revoke tức thì | khó (phải đợi hết hạn / denylist) | dễ (xóa khỏi store) |
| Dạng khuyến nghị | JWT ký | opaque + store |

> [!NOTE]
> Vì refresh chỉ gửi tới **một** endpoint (`/token`) chứ không kèm mọi request, bề mặt lộ của nó nhỏ hơn nhiều access token. Đây là lý do "đặt cược" sống-lâu vào refresh (lưu server, revoke được) chứ không vào access (rải khắp nơi).

---

## 3. Vòng đời: access sống và chết thế nào

Khi tới `exp` (cộng leeway nếu có), API không nhận access token. Client xin access token mới bằng refresh credential nếu phiên vẫn hợp lệ.

Xác minh offline tránh lần tra session trong đường request, nhưng không biết trạng thái thu hồi hiện tại. Nếu cần vô hiệu access token ngay, bổ sung denylist, introspection hoặc trạng thái tương đương.

> [!TIP]
> Nếu bạn thấy mình phải tra DB để verify *access token* mỗi request, thường là thiết kế sai: hoặc đưa thông tin cần thiết vào claim, hoặc chấp nhận độ trễ thu hồi = TTL ngắn. Tra DB mỗi request làm mất luôn lợi thế stateless của JWT.

---

## 4. Vòng đời: refresh và luồng gia hạn

```d2 title="Refresh rotation và xử lý reuse"
direction: down
request: Client gửi RT1 đến token endpoint
store: Auth Server tra hash RT1 trong refresh store
status: RT1 ở trạng thái nào? {shape: diamond}
rotate: Vô hiệu RT1 và tạo RT2 trong cùng giao dịch
issue: Trả access token mới và RT2
revoke: Thu hồi chuỗi refresh token của phiên
reject: "Token endpoint từ chối: invalid_grant"
request -> store -> status
status -> rotate: Đang hoạt động
rotate -> issue
status -> revoke: Phát hiện reuse
revoke -> reject
status -> reject: Không tồn tại, hết hạn hoặc đã thu hồi
```

Silent refresh nghĩa là client xin access token mới mà không hiện màn đăng nhập nếu phiên còn hiệu lực. Nếu refresh thất bại vì phiên hết hạn hoặc bị thu hồi, dừng retry và cho người dùng đăng nhập lại.

---

## 5. Refresh token rotation — và vì sao nó cứu bạn

**Rotation**: mỗi lần dùng refresh để gia hạn, refresh cũ bị **vô hiệu** và cấp refresh **mới**. Refresh không bao giờ dùng được hai lần.

| Chính sách | Khi làm mới | Sau khi một refresh token không còn được dùng |
| --- | --- | --- |
| Không rotate | Cùng refresh token tiếp tục dùng đến khi phiên hết hạn hoặc bị thu hồi | Không có tín hiệu dùng lại token đã xoay |
| Rotation | Mỗi lượt hợp lệ vô hiệu token cũ và cấp token kế nhiệm | Dùng lại token đã xoay có thể kích hoạt thu hồi token family |

RT1, RT2 và RT3 là các thế hệ của cùng một phiên. Token family cho phép issuer vô hiệu mọi token kế nhiệm liên quan thay vì chỉ hủy một token cũ.

> [!IMPORTANT]
> Rotation biến refresh token từ "bí mật tĩnh sống lâu" thành "chuỗi bí mật dùng-một-lần". Lợi ích lớn nhất không phải bản thân việc xoay, mà là nó tạo **tín hiệu phát hiện trộm**: trong hệ có rotation, một refresh token cũ *không bao giờ* được dùng lại một cách hợp lệ — nên nếu thấy nó, chắc chắn có vấn đề.

---

## 6. Reuse detection — bắt token bị trộm

Nếu issuer thấy refresh credential đã xoay xuất hiện lại, nó không biết request nào là hợp lệ chỉ dựa vào credential đó. Hủy token family theo policy và yêu cầu xác thực lại.

Dùng lại token đã xoay có thể là tín hiệu lộ token hoặc lỗi đua giữa các request. Thiết kế một lượt làm mới chung ở client và xử lý reuse nhất quán phía server.

> [!WARNING]
> Reuse detection chỉ hoạt động khi refresh **lưu ở server** và có **rotation** (cần biết token nào đã bị xoay). Đây là một lý do nữa refresh **không nên** là JWT tự-verify: JWT stateless không cho server biết "token này đã dùng rồi". Reuse detection rút thời gian attacker giữ quyền từ "tới khi refresh hết hạn" xuống "tới lần nạn nhân refresh kế tiếp".

---

## 7. Opaque vs JWT cho refresh token

| | Opaque (chuỗi ngẫu nhiên + store) | JWT tự-verify |
|---|-----------------------------------|----------------|
| Revoke tức thì | ✅ (xóa khỏi store) | ❌ (sống tới exp) |
| Reuse detection | ✅ (biết đã dùng) | ❌ (không lưu trạng thái) |
| Cần DB lookup khi refresh | có (1 lần/refresh — rẻ) | không |
| Lộ nội dung | không (chỉ là id) | có (payload đọc được) |
| Phù hợp refresh? | **CÓ** | không nên |

Nếu issuer phải tra store để rotation, revoke và phát hiện reuse, opaque token là lựa chọn đơn giản. Định dạng JWT không tự bỏ được trạng thái cần cho các kiểm soát này.

> [!TIP]
> Ngược lại với access token: access *nên* là JWT vì nó cần verify offline ở nhiều resource server và TTL ngắn nên không cần revoke tức thì. "JWT cho access, opaque cho refresh" là kết hợp chuẩn.

---

## 8. Lưu trữ token ở client — chỗ nào an toàn

| Nơi lưu | Script có đọc giá trị? | Trình duyệt tự gửi? |
| --- | --- | --- |
| `localStorage` | Có; tránh lưu token | Không |
| Memory | Có thể bị sử dụng khi có XSS | Không |
| Cookie `HttpOnly` | Không đọc trực tiếp | Có, tùy cookie policy; phải xử lý CSRF |
| Session store BFF | Browser không nhận OAuth token | Chỉ gửi cookie phiên |

**Khuyến nghị phổ biến (web app)**

- access token  → giữ trong MEMORY (biến JS), gắn vào header Authorization
- refresh token → cookie httpOnly + Secure + SameSite (JS không đọc được) + chống CSRF (SameSite=strict/lax hoặc anti-CSRF token)

> [!WARNING]
> `localStorage` cho token là anti-pattern kinh điển: bất kỳ XSS nào cũng đọc và trộm sạch. Refresh token (sống lâu) trong `localStorage` đặc biệt nguy hiểm. Chi tiết tấn công và phòng thủ ở [XSS/CSRF & Token Theft](/security/xss-csrf-token-theft/) và [Secure Storage](/security/secure-storage/).

---

## 9. Code thực chiến — refresh có rotation

```javascript
import { createHash, randomBytes } from 'crypto';

const sha256 = (s) => createHash('sha256').update(s).digest('hex');

// Cấp refresh mới gắn vào một family (session)
async function mintRefresh(userId, familyId) {
  const raw = randomBytes(32).toString('base64url');
  await db.refresh.insert({
    hash: sha256(raw), userId, familyId,
    used: false, createdAt: Date.now(),
    expiresAt: Date.now() + 7 * 864e5,
  });
  return raw;
}

// Endpoint POST /token (grant_type=refresh_token)
async function handleRefresh(presentedRT) {
  const row = await db.refresh.findByHash(sha256(presentedRT));

  if (!row || row.expiresAt < Date.now()) throw new Unauthorized();

  // REUSE DETECTION: refresh đã dùng rồi mà lại xuất hiện → bị trộm
  if (row.used) {
    await db.refresh.revokeFamily(row.familyId);   // thu hồi CẢ họ
    throw new Unauthorized('refresh reuse detected — family revoked');
  }

  // ROTATION: vô hiệu cái cũ, cấp cái mới cùng family
  await db.refresh.markUsed(row.id);
  const newRT = await mintRefresh(row.userId, row.familyId);
  const accessToken = await issueAccessToken(row.userId);  // xem Issuing Token

  return { accessToken, refreshToken: newRT };
}
```

> [!NOTE]
> `revokeFamily` là chìa khóa: khi phát hiện reuse, không chỉ thu hồi token bị dùng lại mà **toàn bộ chuỗi** phái sinh từ cùng phiên — kể cả token attacker vừa nhận. Lưu `familyId` ngay từ lúc đăng nhập.

---

## 10. Anti-patterns cần tránh

| Anti-pattern | Hậu quả | Làm đúng |
|--------------|---------|----------|
| Dùng một token cho mọi việc | Phải chọn ngắn hoặc dài — đều tệ | Tách access (ngắn) + refresh (dài) |
| Access token TTL dài (giờ/ngày) | Lộ là nguy hiểm lâu, khó revoke | 5–15'; refresh gánh gia hạn |
| Refresh là JWT tự-verify | Không revoke / reuse detect được | Opaque + lưu hash ở store |
| Refresh không rotation | Trộm = dùng suốt tới hết hạn | Rotation: mỗi lần đổi token mới |
| Có rotation nhưng không reuse detection | Bỏ lỡ tín hiệu bị trộm | RT cũ bị dùng lại → thu hồi family |
| Lưu refresh ở `localStorage` | XSS trộm được token sống lâu | Cookie httpOnly + Secure + SameSite |
| Lưu refresh plaintext ở DB | Lộ DB = lộ mọi refresh | Lưu hash (SHA-256), so hash |
| Gửi refresh kèm mọi request | Mở rộng bề mặt lộ | Refresh chỉ gửi tới `/token` |
| Tra DB để verify access mỗi request | Mất lợi thế stateless | Verify access offline; revoke qua TTL ngắn |

---

## 11. Tóm tắt — Cheat sheet

- Access token dành cho API, TTL ngắn, không gửi refresh token cùng API request.
- Refresh token dành cho token endpoint; thiết kế rotation hoặc ràng buộc bên gửi theo policy.
- Logout chặn gia hạn phiên; kiểm riêng trạng thái của access token đã cấp nếu cần chặn ngay.

**3 nguyên tắc xương sống:**

1. **Tách vai trò: access ngắn để gọi API, refresh dài để gia hạn.** Mỗi token tối ưu cho đúng một việc, không cố nhồi cả hai vào một.
2. **Refresh phải stateful: opaque + lưu hash + rotation.** Đó là điều cho phép revoke tức thì và reuse detection — những thứ JWT stateless không làm được.
3. **Reuse detection là lưới an toàn.** RT đã xoay mà bị dùng lại = bằng chứng bị trộm → thu hồi cả token family, buộc đăng nhập lại.

Đọc tiếp: [Expiration & Renewal — Deep Dive](/lifecycle/expiration-and-renewal/) (exp/nbf/iat, clock skew, sliding vs absolute) và [Revocation & Logout — Deep Dive](/lifecycle/revocation-and-logout/).
