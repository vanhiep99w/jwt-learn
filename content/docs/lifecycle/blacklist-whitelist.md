---
title: "Blacklist vs Whitelist — Deep Dive"
description: "Hai mô hình lưu trạng thái token đối lập: denylist (mặc định tin, chặn ngoại lệ) vs allowlist (mặc định nghi, cho phép ngoại lệ). Mổ xẻ chi phí bộ nhớ và độ trễ, vì sao TTL entry quyết định kích thước denylist, allowlist = quay lại stateful session, jti + Redis với EXPIRE tính tay, hybrid thực tế, và khi nào chọn cái nào. Kèm số liệu dung lượng, code và anti-patterns."
---

# Blacklist vs Whitelist — Deep Dive

## Mục lục

- [Hai triết lý đối nghịch về niềm tin](#1-hai-triết-lý-đối-nghịch-về-niềm-tin)
- [Denylist (blacklist): mặc định tin, chặn ngoại lệ](#2-denylist-blacklist-mặc-định-tin-chặn-ngoại-lệ)
- [Allowlist (whitelist): mặc định nghi, cho phép ngoại lệ](#3-allowlist-whitelist-mặc-định-nghi-cho-phép-ngoại-lệ)
- [Chi phí bộ nhớ — tính bằng số thật](#4-chi-phí-bộ-nhớ--tính-bằng-số-thật)
- [Vì sao TTL entry là tất cả với denylist](#5-vì-sao-ttl-entry-là-tất-cả-với-denylist)
- [Chi phí độ trễ — lookup mỗi verify](#6-chi-phí-độ-trễ--lookup-mỗi-verify)
- [Hybrid: denylist access + allowlist refresh](#7-hybrid-denylist-access--allowlist-refresh)
- [Code thực chiến — jti denylist trên Redis](#8-code-thực-chiến--jti-denylist-trên-redis)
- [Chọn cái nào — cây quyết định](#9-chọn-cái-nào--cây-quyết-định)
- [Anti-patterns cần tránh](#10-anti-patterns-cần-tránh)
- [Tóm tắt — Cheat sheet](#11-tóm-tắt--cheat-sheet)

---

## 1. Hai triết lý đối nghịch về niềm tin

Khi JWT stateless cần một lớp trạng thái để thu hồi (xem [Revocation & Logout](/lifecycle/revocation-and-logout/)), có đúng hai cách lưu — và chúng đối lập nhau về **giả định mặc định**:

| Chính sách | Điều kiện qua kiểm trạng thái |
| --- | --- |
| Denylist | Token hợp lệ và không nằm trong danh sách thu hồi |
| Allowlist | Token hoặc phiên vẫn xuất hiện ở store với trạng thái hoạt động |

> [!IMPORTANT]
> Khác biệt cốt lõi không phải kỹ thuật mà là **mặc định**: denylist *fail-open theo thiết kế* (không có trong list → tin), allowlist *fail-closed theo thiết kế* (không có trong list → từ chối). Chọn sai mô hình cho bài toán = hoặc tốn bộ nhớ vô lý, hoặc tạo lỗ hổng "token không bị chặn nên được tin".

---

## 2. Denylist (blacklist): mặc định tin, chặn ngoại lệ

Denylist chỉ phải giữ định danh token thu hồi mà verifier còn có thể chấp nhận. Dung lượng phụ thuộc tốc độ thu hồi và thời gian còn lại của mỗi token.

**Hợp khi**

- Số token bị thu hồi ÍT so với tổng (đa số token sống bình thường)
- Muốn giữ phần lớn lợi thế stateless (chỉ tra list cho ngoại lệ)
- TTL access ngắn → entry tự dọn nhanh → list luôn nhỏ

> [!NOTE]
> Đây là mô hình phổ biến nhất cho **access token**: vì hầu hết token không bị thu hồi, denylist nhỏ và rẻ. Nó "thêm tối thiểu trạng thái" — giữ verify gần như stateless, chỉ phải nhớ một tập nhỏ các ngoại lệ.

---

## 3. Allowlist (whitelist): mặc định nghi, cho phép ngoại lệ

Allowlist giữ trạng thái cho các token hoặc phiên hoạt động. Dung lượng xấp xỉ số phiên hoạt động nhân với số token cần theo dõi mỗi phiên.

Nếu verifier phải đọc allowlist ở mọi request, nó phụ thuộc store dù token có định dạng JWT. So sánh phương án này với opaque token hoặc session ID trước khi giữ cả hai lớp.

> [!WARNING]
> Allowlist **toàn bộ access token** thường là dấu hiệu thiết kế sai: bạn trả chi phí stateful của session mà vẫn gánh độ phức tạp của JWT. Allowlist *hợp lý* ở tầng **refresh token** — vốn đã stateful (lưu hash ở store) và số lượng nhỏ (1–vài/phiên). Nói cách khác: "refresh token = allowlist tự nhiên".

---

## 4. Chi phí bộ nhớ — tính bằng số thật

Giả định 1 triệu user đang hoạt động, mỗi `jti` ~16 byte + overhead Redis.

Ví dụ minh họa: 1 triệu phiên, giả định 100 byte mỗi entry. Nếu chỉ 0,1% có access token bị thu hồi còn hạn, denylist có khoảng 1.000 entry. Theo dõi tất cả phiên thì khoảng 1 triệu entry. Tính lại với store và tốc độ thu hồi thực tế.

| Mô hình | Số entry điển hình (1M user) | Bộ nhớ | Ghi chú |
|---------|------------------------------|--------|---------|
| Denylist access | ~ số bị revoke (nhỏ) | ~100 KB | rẻ, giữ stateless |
| Allowlist access | ~ mọi token sống (1M+) | ~100 MB+ | đắt, mất stateless |
| Allowlist refresh | ~ số phiên (1M) | (đã phải lưu) | tự nhiên, hợp lý |

> [!TIP]
> Con số nói rõ: với **access**, denylist rẻ hơn allowlist ~3 bậc độ lớn vì chỉ lưu *ngoại lệ bị chặn* thay vì *toàn bộ cái còn sống*. Với **refresh**, allowlist là miễn phí vì refresh vốn đã phải nằm trong store.

---

## 5. Vì sao TTL entry là tất cả với denylist

Giữ entry denylist đến hết thời điểm verifier còn có thể chấp nhận token: `exp + leeway - now` nếu thời gian đó còn dương. Nếu verifier dùng leeway mà store gỡ entry đúng `exp`, token có thể được chấp nhận lại trong khoảng đệm.

Ví dụ nếu ghi 10.000 thu hồi mỗi ngày mà không đặt TTL, sau một năm có khoảng 3,65 triệu entry, gồm nhiều token đã hết từ lâu.

> [!IMPORTANT]
> Đây là chi tiết hiện thực quan trọng nhất của denylist. Redis `SET deny:<jti> 1 EX <exp-now>` làm việc này tự động. Quên TTL = bug rò bộ nhớ kinh điển, denylist biến thành bãi rác token chết.

---

## 6. Chi phí độ trễ — lookup mỗi verify

Verify cục bộ không cần I/O tới store. Mỗi lookup từ xa thêm độ trễ và phụ thuộc vào độ sẵn sàng của store, do đó đo dưới tải thật và xác định cách xử lý lỗi store.

**Giảm độ trễ/phụ thuộc**

- Cache cục bộ valid_after/version (đổi hiếm) → tránh tra mỗi request
- Denylist nhỏ → có thể cache/replicate gần verifier
- Bloom filter trước Redis: "chắc chắn KHÔNG bị chặn" → bỏ qua lookup (chỉ tra Redis khi Bloom nói "có thể có") → cắt phần lớn round-trip

> [!WARNING]
> Khi denylist/allowlist nằm trên đường verify, **store trở thành single point of failure**. Phải quyết trước: store sập thì fail-closed (từ chối hết — an toàn nhưng downtime) hay fail-open (cho qua — nguy hiểm). Với access TTL ngắn + denylist, fail-open *tạm thời* đôi khi chấp nhận được (rủi ro giới hạn bởi TTL); với allowlist thì fail-open = mở toang.

---

## 7. Hybrid: denylist access + allowlist refresh

Kết hợp tốt nhất tận dụng đúng bản chất mỗi loại token:

| Token | Cách kiểm trạng thái |
| --- | --- |
| Access | TTL ngắn, thêm denylist nếu phải hủy riêng một token trước hạn |
| Refresh | Theo dõi phiên còn hoạt động trong store để rotation và revoke |

```d2 title="Access denylist và refresh store kiểm hai việc khác nhau"
direction: down
access: Access request — kiểm chữ ký và claims
jti: jti có trong denylist? {shape: diamond}
allow: Tiếp tục kiểm quyền
access_reject: 401 invalid_token
refresh: Refresh request — tra refresh store
active: Token còn hoạt động? {shape: diamond}
rotate: Rotate refresh token và cấp access mới
refresh_reject: Từ chối; nếu reuse thì thu hồi họ token
access -> jti
jti -> allow: Không
jti -> access_reject: Có
refresh -> active
active -> rotate: Có
active -> refresh_reject: Không
```

> [!TIP]
> Đây chính là kiến trúc các doc trước đã dựng tới: access stateless + denylist tùy chọn, refresh opaque + store (= allowlist tự nhiên) + rotation. "Blacklist hay whitelist?" không phải câu hỏi một-chọn-một — câu trả lời đúng là *denylist cho access, allowlist cho refresh*.

---

## 8. Code thực chiến — jti denylist trên Redis

```javascript
import { jwtVerify } from 'jose';

// Thu hồi 1 access token: thêm jti vào denylist với TTL = thời gian còn lại
async function revoke(payload) {
  const ttl = payload.exp - Math.floor(Date.now() / 1000);
  if (ttl > 0) {
    await redis.set(`deny:${payload.jti}`, '1', 'EX', ttl);  // tự hết hạn → list không phình
  }
}

// Verify access: stateless trước, denylist sau
async function verifyAccess(token) {
  const { payload } = await jwtVerify(token, publicKey, {
    issuer: 'https://auth.example.com',
    audience: 'api.payments',
    clockTolerance: '30s',
  });
  if (await redis.exists(`deny:${payload.jti}`)) {
    throw new Unauthorized('token revoked');
  }
  return payload;
}

// REFRESH = allowlist tự nhiên: chỉ token CÓ trong store mới dùng được
async function useRefresh(rawRT) {
  const row = await db.refresh.findByHash(sha256(rawRT));   // không có = không tin (allowlist)
  if (!row || row.used || row.expiresAt < Date.now()) {
    if (row?.used) await db.refresh.revokeFamily(row.familyId);  // reuse → thu hồi cả họ
    throw new Unauthorized();
  }
  await db.refresh.markUsed(row.id);
  return { access: await issueAccessToken(row.userId), refresh: await mintRefresh(row.userId, row.familyId) };
}
```

> [!NOTE]
> Để ý sự đối xứng: denylist hỏi *"có bị chặn không?"* (`exists` → từ chối nếu CÓ), allowlist hỏi *"có được phép không?"* (`findByHash` → từ chối nếu KHÔNG có). Cùng một store Redis/DB, hai logic ngược chiều cho hai loại token.

---

## 9. Chọn cái nào — cây quyết định

Dùng bảng dưới đây để chọn theo **phạm vi thu hồi** thay vì chọn theo tên định dạng. Với access token offline, chỉ thêm tra trạng thái khi có yêu cầu vô hiệu trước hạn.

| Tình huống | Mô hình nên dùng |
|------------|-------------------|
| Access, không cần hủy tức thì | TTL ngắn (không list) |
| Access, cần hủy 1 token ngay | Denylist `jti` |
| Access, logout mọi thiết bị | valid_after / version (không list) |
| Refresh token | Allowlist (store + rotation) |
| Muốn revoke tức thì cho mọi access | Cân nhắc lại TTL trước khi allowlist |

---

## 10. Anti-patterns cần tránh

| Anti-pattern | Hậu quả | Làm đúng |
|--------------|---------|----------|
| Allowlist toàn bộ access token | Mất stateless, tốn ~1000× bộ nhớ | Denylist access; allowlist chỉ refresh |
| Denylist không TTL entry | Phình vô hạn, đầy token chết | TTL entry = exp + leeway − now |
| Quên rằng store là SPOF | Store sập → verify sập / fail-open nguy hiểm | Quyết fail-open/closed; cache; bloom filter |
| Dùng denylist cho "logout mọi nơi" | Phải liệt kê mọi token | valid_after / version O(1)/user |
| Tra store mỗi verify dù không cần | Thêm độ trễ + phụ thuộc vô ích | TTL ngắn lo phần lớn; tra chỉ khi cần |
| Allowlist refresh nhưng lưu plaintext | Lộ store = lộ mọi refresh | Lưu hash (SHA-256) |
| Coi blacklist/whitelist là một-chọn-một | Chọn sai cho từng loại token | Hybrid: denylist access + allowlist refresh |

---

## 11. Tóm tắt — Cheat sheet

- Denylist ghi ngoại lệ bị chặn; allowlist ghi những credential đang hoạt động.
- Giữ entry denylist đến hết cửa sổ có thể chấp nhận, gồm leeway.
- Refresh rotation cần kiểm trạng thái phía issuer; đo cả chi phí lookup và độ sẵn sàng.

**3 nguyên tắc xương sống:**

1. **Khác biệt là ở mặc định: denylist tin-trừ-ngoại-lệ, allowlist nghi-trừ-ngoại-lệ.** Chọn theo "đa số token ở trạng thái nào" để danh sách luôn nhỏ.
2. **Denylist cho access (rẻ, giữ stateless), allowlist cho refresh (vốn đã stateful).** Allowlist toàn bộ access là anti-pattern: đắt và xóa luôn lợi thế JWT.
3. **TTL entry = exp + leeway − now là bắt buộc với denylist.** Đó là điều giữ danh sách bé và ổn định thay vì phình thành bãi rác token chết.

Đọc lại chuỗi vòng đời: [Issuing Token](/lifecycle/issuing-token/) → [Access vs Refresh](/lifecycle/access-token-vs-refresh-token/) → [Expiration & Renewal](/lifecycle/expiration-and-renewal/) → [Revocation & Logout](/lifecycle/revocation-and-logout/) → Blacklist vs Whitelist.
