---
title: "Revocation & Logout — Deep Dive"
description: "Vì sao thu hồi JWT khó (stateless = không có nút tắt), và bốn chiến lược thực tế: TTL ngắn, denylist theo jti, tokens_valid_after theo iat, và token version/epoch. Mổ xẻ logout một thiết bị vs mọi thiết bị, thu hồi access vs refresh, độ trễ thu hồi, đánh đổi stateless↔stateful, và kịch bản lộ token. Kèm sequence diagram, code và anti-patterns."
---

# Revocation & Logout — Deep Dive

## Mục lục

- [Nghịch lý: token tự chứng minh mình hợp lệ](#1-nghịch-lý-token-tự-chứng-minh-mình-hợp-lệ)
- [Bốn chiến lược thu hồi](#2-bốn-chiến-lược-thu-hồi)
- [Chiến lược 1: TTL ngắn (thu hồi bằng cách chờ)](#3-chiến-lược-1-ttl-ngắn-thu-hồi-bằng-cách-chờ)
- [Chiến lược 2: denylist theo jti](#4-chiến-lược-2-denylist-theo-jti)
- [Chiến lược 3: tokens_valid_after theo iat](#5-chiến-lược-3-tokens_valid_after-theo-iat)
- [Chiến lược 4: token version / epoch](#6-chiến-lược-4-token-version--epoch)
- [Logout: một thiết bị vs mọi thiết bị](#7-logout-một-thiết-bị-vs-mọi-thiết-bị)
- [Thu hồi access vs refresh — gánh nặng đặt ở đâu](#8-thu-hồi-access-vs-refresh--gánh-nặng-đặt-ở-đâu)
- [Code thực chiến — verify có kiểm thu hồi](#9-code-thực-chiến--verify-có-kiểm-thu-hồi)
- [Anti-patterns cần tránh](#10-anti-patterns-cần-tránh)
- [Tóm tắt — Cheat sheet](#11-tóm-tắt--cheat-sheet)

---

## 1. Nghịch lý: token tự chứng minh mình hợp lệ

Cả sức mạnh và điểm yếu của JWT nằm ở một câu: **verifier không hỏi ai cả**. Nó kiểm chữ ký + `exp` bằng toán, rồi tin. Điều đó khiến verify nhanh và phân tán — nhưng cũng nghĩa là **không có chỗ nào để bấm "hủy token này ngay"**.

| Credential | Vô hiệu tại server |
| --- | --- |
| Session ID | Xóa hoặc đánh dấu bản ghi phiên; verifier phải tra trạng thái |
| Access JWT offline | Verifier không thấy việc logout; token có thể được chấp nhận tới hạn nếu không kiểm thông tin thu hồi |

> [!IMPORTANT]
> "Đăng xuất" với session là xóa một dòng trong DB. Với JWT thuần, token vẫn hợp lệ về mặt toán học cho tới khi `exp`, dù user đã bấm logout. Thu hồi JWT *trước* `exp` luôn đòi **thêm trạng thái phía server** — tức hy sinh một phần tính stateless. Doc này là về việc chọn hy sinh *bao nhiêu* và *ở đâu*.

---

## 2. Bốn chiến lược thu hồi

TTL ngắn nhất về phụ thuộc trạng thái vì không cần lookup. Ba lựa chọn còn lại thêm trạng thái theo user (`tokenVersion`, `tokensValidAfter`) hoặc theo token (`jti`).

| Chiến lược | Thu hồi được gì | Độ trễ | Trạng thái thêm | Lookup mỗi verify |
|------------|------------------|--------|------------------|--------------------|
| TTL ngắn | (tự hết hạn) | = TTL | không | không |
| denylist `jti` | từng token cụ thể | tức thì | N entry (tới khi exp) | có |
| `valid_after` (iat) | mọi token của 1 user | tức thì | 1 field/user | có |
| token version/epoch | mọi token của 1 user | tức thì | 1 field/user | có |

> [!NOTE]
> Không có "đúng" tuyệt đối — chỉ có đánh đổi. Thực tế nhiều hệ **kết hợp**: TTL ngắn cho access (giảm nhu cầu revoke), denylist/version cho các sự kiện cần hủy ngay (logout, đổi mật khẩu, lộ token). Việc đặt refresh là opaque + store (xem [Access vs Refresh](/lifecycle/access-token-vs-refresh-token/)) đã giải quyết phần lớn nhu cầu revoke ở tầng refresh.

---

## 3. Chiến lược 1: TTL ngắn (thu hồi bằng cách chờ)

TTL ngắn không phải thu hồi. Nó giới hạn thời gian còn lại của access token; logout cục bộ và thu hồi refresh credential là các thao tác bổ sung.

Giới hạn thời gian còn lại tính từ `exp` và leeway. Nếu TTL là 5 phút, token mới phát có thể còn dùng gần 5 phút sau logout khi API không kiểm revoke.

> [!TIP]
> Đây là chiến lược **mặc định và rẻ nhất** — giữ nguyên stateless hoàn toàn. Nếu TTL access đủ ngắn (vài phút) và bạn revoke refresh khi logout, thì với phần lớn hệ thống "chờ ≤ vài phút" là chấp nhận được, không cần denylist. Chỉ thêm cơ chế nặng hơn khi nghiệp vụ đòi hủy *tức thì* (tài chính, y tế, lộ token).

---

## 4. Chiến lược 2: denylist theo jti

Mỗi token có `jti` duy nhất (xem [Issuing Token §7](/lifecycle/issuing-token/)). Khi cần hủy một token cụ thể, thêm `jti` của nó vào **denylist**; verifier từ chối nếu `jti` có trong đó.

- Khi thu hồi, ghi `jti` vào denylist đến hết cửa sổ chấp nhận (gồm leeway).
- Sau khi verify và trước khi xử lý request, API kiểm denylist và từ chối token đã thu hồi.

Có thể lưu denylist ở Redis. Nếu tra từ xa ở mọi request, đo chi phí và chọn hành vi khi store lỗi; không giả định Redis luôn có độ trễ dưới một mốc cố định.

> [!WARNING]
> Denylist hiện thực sai sẽ phình mãi (nhớ cả token đã hết hạn). Luôn set TTL cho mỗi entry = thời gian còn lại tới `exp`. Khi đó denylist chỉ chứa token "bị hủy nhưng chưa tới hạn tự nhiên" — một tập nhỏ. Đây là dạng [blacklist](/lifecycle/blacklist-whitelist/) ở tầng token.

---

## 5. Chiến lược 3: tokens_valid_after theo iat

Thay vì nhớ từng token, lưu **một mốc thời gian cho mỗi user**: "mọi token cấp trước thời điểm T đều vô hiệu".

Lưu `tokensValidAfter` theo subject. Nếu API tin `iat` sau khi verify và `iat < tokensValidAfter`, từ chối token; quy định rõ cách xử lý token cùng giây hoặc thiếu `iat`.

| Mốc minh họa | Trạng thái |
| --- | --- |
| 10:00–10:02 | Ba thiết bị nhận token trước ranh giới thu hồi |
| 10:30 | Đổi mật khẩu và đặt `tokensValidAfter` theo policy |
| Sau 10:30 | Verifier có trạng thái mới từ chối các token vừa nêu; cấp mới sau xác thực |

> [!TIP]
> Đây là cách **đăng xuất mọi thiết bị** rẻ và sạch nhất: O(1) bộ nhớ mỗi user, không denylist phình. Hợp hoàn hảo cho các sự kiện "hủy toàn bộ phiên": đổi mật khẩu, nghi ngờ tài khoản bị chiếm, user bấm "đăng xuất khắp nơi". Cần tra `tokensValidAfter` của user mỗi verify (1 lookup) — đánh đổi tương tự denylist nhưng O(1)/user.

---

## 6. Chiến lược 4: token version / epoch

Biến thể của valid_after, dùng **số đếm** thay vì thời gian — tránh phụ thuộc đồng hồ.

Issuer đặt claim version khi cấp. API đối chiếu với `tokenVersion` hiện hành; khi cần thu hồi theo user, tăng version và xử lý cache để trạng thái mới đến verifier đúng hạn.

| | valid_after (iat) | token version |
|---|--------------------|----------------|
| Cơ sở so sánh | thời gian (iat vs mốc) | số đếm (ver vs ver) |
| Phụ thuộc đồng hồ | có (skew ảnh hưởng biên) | không |
| Hủy chọn lọc theo thời điểm | được (mốc bất kỳ) | không (chỉ "trước/sau lần bump") |

> [!NOTE]
> `tokenVersion` đặc biệt tiện khi muốn "vô hiệu mọi token cũ" mà không lo lệch đồng hồ: chỉ cần tăng số. Nhược điểm: không diễn đạt được "hủy token cấp trước 10:30" như valid_after. Nhiều hệ dùng cả hai tùy ngữ cảnh.

---

## 7. Logout: một thiết bị vs mọi thiết bị

```d2 title="Phạm vi logout quyết định refresh token nào bị thu hồi"
direction: down
logout: Yêu cầu logout
scope: Phạm vi phiên? {shape: diamond}
one: Xóa phiên và thu hồi refresh của thiết bị này
all: Xóa các phiên và thu hồi mọi refresh của user
revoke: API có kiểm state thu hồi access token? {shape: diamond}
now: Từ chối access token đã bị đánh dấu thu hồi
expiry: Access token cũ có thể còn hiệu lực đến exp
logout -> scope
scope -> one: Một thiết bị
scope -> all: Mọi thiết bị
one -> revoke
all -> revoke
revoke -> now: Có, ví dụ denylist hoặc tokenVersion
revoke -> expiry: Không
```

**MỘT THIẾT BỊ (logout thường)**

- revoke refresh token của session đó (xóa khỏi store)  → không gia hạn được nữa
- client xóa access khỏi memory
- access còn hạn? → tự chết sau ≤ TTL (hoặc denylist jti nếu cần tức thì)

**MỌI THIẾT BỊ (đổi mật khẩu / nghi bị chiếm)**

- tokensValidAfter = now  (hoặc tokenVersion += 1)  → mọi access cũ vô hiệu
- revoke toàn bộ refresh token của user

> [!IMPORTANT]
> Logout một-thiết-bị chủ yếu dựa vào **revoke refresh + TTL access ngắn** — thường không cần denylist nếu TTL đủ ngắn. Logout mọi-thiết-bị mới thật sự cần `valid_after`/`version` (hủy tức thì hàng loạt). Đừng dùng denylist `jti` cho "mọi thiết bị" — sẽ phải liệt kê mọi token; dùng mốc/đếm O(1)/user.

---

## 8. Thu hồi access vs refresh — gánh nặng đặt ở đâu

| Credential | Tác động khi thu hồi |
| --- | --- |
| Refresh token | Chặn cấp access token mới khi token endpoint kiểm trạng thái phiên |
| Access token | Chỉ ngừng trước `exp` nếu verifier biết về việc thu hồi |

- Dùng access TTL phù hợp với mức rủi ro.
- Thu hồi phiên refresh khi logout.
- Chỉ thêm lookup thu hồi sớm cho phạm vi cần thiết; chọn chiến lược theo sự cố token riêng lẻ hay sự cố toàn tài khoản.

> [!TIP]
> Nguyên tắc đặt gánh nặng: **revoke ở tầng refresh (rẻ, stateful sẵn) + TTL access ngắn**, chỉ "leo thang" lên denylist/valid_after khi có yêu cầu hủy access *tức thì*. Đừng mặc định bắt mọi verify access phải tra Redis — đó là đánh mất lợi thế stateless cho một nhu cầu hiếm.

---

## 9. Code thực chiến — verify có kiểm thu hồi

```javascript
import { jwtVerify } from 'jose';

async function verifyAccess(token) {
  // 1. Verify chữ ký + exp/nbf/aud/iss (stateless, không DB)
  const { payload } = await jwtVerify(token, publicKey, {
    issuer: 'https://auth.example.com',
    audience: 'api.payments',
    clockTolerance: '30s',
  });

  // 2. (tùy chọn) denylist theo jti — hủy 1 token cụ thể
  if (await redis.exists(`deny:${payload.jti}`)) {
    throw new Unauthorized('token revoked');
  }

  // 3. valid_after / version — đăng xuất mọi thiết bị
  const user = await cache.getUser(payload.sub);       // cache để rẻ
  if (payload.iat < user.tokensValidAfter) {
    throw new Unauthorized('session invalidated (logout-all / password change)');
  }
  if (payload.ver !== user.tokenVersion) {
    throw new Unauthorized('token version stale');
  }

  return payload;
}

// Hủy 1 token (logout 1 thiết bị, cần tức thì)
async function revokeToken(payload) {
  const ttl = payload.exp - Math.floor(Date.now() / 1000);
  if (ttl > 0) await redis.set(`deny:${payload.jti}`, '1', 'EX', ttl);  // tự hết hạn
}

// Đăng xuất mọi thiết bị
async function logoutEverywhere(userId) {
  await db.users.update(userId, { tokensValidAfter: Math.floor(Date.now() / 1000) });
  await db.refresh.revokeAllForUser(userId);
}
```

> [!WARNING]
> Bước (2) và (3) thêm lookup vào mỗi verify — cân nhắc cache (`user.tokensValidAfter`/`tokenVersion` đổi hiếm nên cache mạnh được). Nếu chỉ cần "logout mọi nơi" mà không cần hủy-1-token tức thì, bỏ hẳn denylist (bước 2) để giữ verify nhẹ.

---

## 10. Anti-patterns cần tránh

| Anti-pattern | Hậu quả | Làm đúng |
|--------------|---------|----------|
| Tin "JWT logout = xóa ở client" | Token vẫn hợp lệ tới exp; refresh vẫn gia hạn được | Revoke refresh + TTL ngắn (+ valid_after nếu cần) |
| Access TTL dài + không revoke | Không cách nào hủy sớm | TTL ngắn hoặc thêm cơ chế revoke |
| Denylist không set TTL entry | Danh sách phình vô hạn | Entry TTL = exp + leeway − now (tự dọn) |
| Dùng denylist jti cho "logout mọi nơi" | Phải liệt kê mọi token | valid_after / version (O(1)/user) |
| Tra DB mỗi verify cho mọi token | Mất stateless, thành điểm nghẽn | Cache valid_after/version; denylist chỉ khi cần |
| Quên revoke refresh khi logout | User "đăng xuất" vẫn gia hạn được | Revoke refresh là bước bắt buộc của logout |
| Đổi mật khẩu không hủy token cũ | Token cũ vẫn sống sau đổi pass | Set tokensValidAfter = now khi đổi mật khẩu |

---

## 11. Tóm tắt — Cheat sheet

- **TTL:** chờ hết cửa sổ, không có thu hồi tức thì.
- **Denylist `jti`:** chặn một token.
- **Version hoặc valid-after:** chặn token cũ theo user.
- **Refresh:** quản lý trạng thái phiên riêng, không giả định access hết hiệu lực cùng lúc.

**3 nguyên tắc xương sống:**

1. **Thu hồi JWT luôn tốn thêm trạng thái server — chọn ít nhất đủ dùng.** TTL ngắn lo phần lớn; chỉ thêm denylist/valid_after khi nghiệp vụ đòi hủy tức thì.
2. **Revoke ở tầng refresh, không ở tầng access.** Refresh đã stateful nên revoke rẻ và tức thì; access để TTL ngắn tự chết.
3. **"Logout mọi nơi" dùng mốc/đếm O(1)/user (valid_after / version), không dùng denylist.** Denylist `jti` chỉ để hủy một token cụ thể ngay.

Đọc tiếp: [Blacklist vs Whitelist — Deep Dive](/lifecycle/blacklist-whitelist/) — hai mô hình lưu trạng thái thu hồi và đánh đổi bộ nhớ/độ trễ.
