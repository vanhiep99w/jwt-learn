---
title: "Expiration & Renewal — Deep Dive"
description: "Mổ xẻ ba claim thời gian exp/nbf/iat ở tầng epoch giây, cách verifier so sánh, vì sao cần leeway cho clock skew (và bao nhiêu là đủ), sliding vs absolute expiration, silent refresh và đua refresh (race) cùng cách khử trùng lặp, exp của access vs refresh, và bẫy lệch đồng hồ thật. Kèm timeline tính tay, code và anti-patterns."
---

# Expiration & Renewal — Deep Dive

## Mục lục

- [Hết hạn là tính năng, không phải phiền toái](#1-hết-hạn-là-tính-năng-không-phải-phiền-toái)
- [Ba claim thời gian: exp, nbf, iat ở tầng giây](#2-ba-claim-thời-gian-exp-nbf-iat-ở-tầng-giây)
- [Verifier so sánh thời gian thế nào](#3-verifier-so-sánh-thời-gian-thế-nào)
- [Clock skew & leeway — vì sao và bao nhiêu](#4-clock-skew--leeway--vì-sao-và-bao-nhiêu)
- [Sliding vs absolute expiration](#5-sliding-vs-absolute-expiration)
- [Silent refresh — gia hạn không làm phiền user](#6-silent-refresh--gia-hạn-không-làm-phiền-user)
- [Đua refresh (race) & cách khử trùng lặp](#7-đua-refresh-race--cách-khử-trùng-lặp)
- [Code thực chiến — verify thời gian + refresh có khử đua](#8-code-thực-chiến--verify-thời-gian--refresh-có-khử-đua)
- [Anti-patterns cần tránh](#9-anti-patterns-cần-tránh)
- [Tóm tắt — Cheat sheet](#10-tóm-tắt--cheat-sheet)

---

## 1. Hết hạn là tính năng, không phải phiền toái

Vì JWT **stateless** — verifier không hỏi server "token này còn sống không?" — nên cách duy nhất để một token "chết" mà không cần tra DB là **tự nó mang hạn dùng**. Claim `exp` chính là cơ chế đó: nó biến một chuỗi ký bất biến thành thứ tự hủy theo thời gian.

Nếu verifier không yêu cầu `exp`, có thể không có mốc hết hiệu lực theo thời gian. Với access token, đặt và yêu cầu `exp` theo profile để giới hạn cửa sổ rủi ro.

> [!IMPORTANT]
> `exp` là tuyến phòng thủ chính của JWT trước token bị trộm. Vì revoke tức thì khó với stateless token (xem [Revocation & Logout](/lifecycle/revocation-and-logout/)), thời hạn ngắn là cách rẻ và đáng tin nhất để giới hạn thiệt hại. Hiểu đúng exp/nbf/iat và clock skew là điều kiện để hệ không vừa-không-an-toàn vừa-hay-lỗi-401.

---

## 2. Ba claim thời gian: exp, nbf, iat ở tầng giây

Cả ba là **NumericDate** trong RFC 7519: *số giây* (không phải mili-giây) từ epoch UNIX `1970-01-01T00:00:00Z`.

| Claim | Diễn giải |
| --- | --- |
| `exp` | Không chấp nhận từ thời điểm này trở đi |
| `nbf` | Chưa chấp nhận trước mốc này, nếu có |
| `iat` | Mốc cấp, dùng để kiểm tuổi nếu policy yêu cầu |

Ví dụ cụ thể — token cấp lúc `2024-06-25 10:40:00 UTC`, hạn 15 phút:

Ví dụ `iat = nbf = 1719312000` (2024-06-25 10:40 UTC) và `exp = 1719312900` (10:55 UTC). Đây là cửa sổ 900 giây. NumericDate không dùng mili-giây.

> [!WARNING]
> Bẫy **mili-giây vs giây** kinh điển: `Date.now()` trong JS trả **mili-giây**. Nếu lỡ set `exp = Date.now() + 900000` (không chia 1000), `exp` thành ~ năm 56000 → token "bất tử". Luôn: `exp = Math.floor(Date.now()/1000) + 900`. Thư viện (`jose`, `jsonwebtoken`) xử lý đúng nếu dùng API thời hạn của chúng (`setExpirationTime('15m')`).

---

## 3. Verifier so sánh thời gian thế nào

Lấy `now` từ đồng hồ verifier. Không tính leeway, token phải thỏa `now < exp` và nếu có `nbf` thì `now >= nbf`. `iat` không thay thế hai mốc này.

Khi có cả `nbf` và `exp`, cửa sổ chưa tính leeway là `[nbf, exp)`: lấy đầu trái, không lấy đầu phải.

> [!NOTE]
> `exp` kiểm tra theo *biên mở* (`now < exp`): đúng giây `exp` token đã hết hạn. Trong thực tế khác biệt 1 giây hiếm khi quan trọng, nhưng cần nhất quán giữa các verifier để cùng một token không lúc-pass-lúc-fail ở hai service.

---

## 4. Clock skew & leeway — vì sao và bao nhiêu

Đồng hồ của issuer và verifier **không bao giờ khớp tuyệt đối**. Nếu đồng hồ verifier nhanh hơn issuer vài giây, một token vừa cấp có thể bị coi là "chưa tới nbf" hoặc "đã quá exp" oan.

Ví dụ token hết hạn lúc 10:40:02: một verifier chạy nhanh ba giây có thể nhìn thấy 10:40:03 ngay lúc issuer vừa cấp. Đồng bộ đồng hồ trước khi tăng leeway.

**Leeway (skew tolerance)**: cho phép một khoảng dung sai nhỏ khi so sánh.

| Claim | Điều kiện với leeway `L` |
| --- | --- |
| `exp` | `now < exp + L` |
| `nbf` | `now >= nbf - L`, nếu có claim |

| Leeway | Hệ quả |
|--------|--------|
| 0 giây | An toàn nhất nhưng dễ 401 oan khi đồng hồ lệch vài giây |
| 30–60 giây | Cân bằng phổ biến — phủ skew thực tế, rủi ro thấp |
| Vài phút+ | Nguy hiểm: token coi như "sống thêm" cả phút sau exp → nới blast radius |

> [!IMPORTANT]
> Leeway **không phải** để bù cho TTL chọn sai. Nó chỉ hấp thụ lệch đồng hồ máy (thường < 1 phút nếu chạy NTP). Đặt leeway 5–10 phút để "đỡ phiền" là tự nới hạn token thêm 5–10 phút — phá ý nghĩa của exp. Giải pháp gốc cho lệch đồng hồ là **đồng bộ NTP** trên mọi máy, leeway chỉ là lớp đệm.

---

## 5. Sliding vs absolute expiration

Hai mô hình "phiên sống bao lâu":

| Hạn phiên | Cách tính |
| --- | --- |
| Absolute | Từ lúc tạo phiên; không dời hạn theo hoạt động |
| Sliding | Tính idle window từ hoạt động hợp lệ gần nhất; có thể gia hạn tới absolute cap |

Ví dụ một phiên hết hạn nếu không dùng 30 phút và trong mọi trường hợp không vượt 7 ngày. Đây là tham số minh họa, không phải mặc định cho mọi sản phẩm.

> [!TIP]
> Với mô hình hai token, **sliding** thường được hiện thực ở tầng **refresh** (mỗi lần refresh đẩy hạn refresh lùi, nhưng có absolute cap), còn **access** luôn absolute TTL ngắn cố định. Đừng làm access sliding — nó phá tính stateless (phải cập nhật trạng thái mỗi request).

---

## 6. Silent refresh — gia hạn không làm phiền user

```d2 title="Làm mới access token sau lỗi hết hạn"
shape: sequence_diagram
app: "Client app"
api: "Resource API"
issuer: "Token endpoint"
app -> api: "Gọi API với access token"
api -> app: "401 invalid_token — token hết hạn trong ví dụ này" {style.stroke-dash: 4}
app -> issuer: "Xin token mới bằng refresh token"
issuer -> app: "Access token mới nếu phiên còn hiệu lực" {style.stroke-dash: 4}
app -> api: "Retry một lần khi thao tác có thể thử lại an toàn"
api -> app: "200 OK nếu vẫn có quyền" {style.stroke-dash: 4}
```

| Cách refresh | Kích hoạt | Đánh đổi |
| --- | --- | --- |
| Reactive | Khi API từ chối vì access token không còn hợp lệ | Có request phải thử lại; tránh lặp và không tự retry thao tác không an toàn |
| Proactive | Trước `exp` theo lịch phía client | Giảm lỗi hết hạn, nhưng có thể refresh không cần thiết; server vẫn quyết định hiệu lực |

> [!NOTE]
> Proactive cần đọc `exp` của access (decode payload — không cần verify ở client chỉ để đọc thời gian) rồi đặt timer refresh trước `exp` một khoảng (vd 60 giây). Reactive dựa vào việc bắt 401. Nhiều SDK kết hợp: proactive là chính, reactive là lưới đỡ.

---

## 7. Đua refresh (race) & cách khử trùng lặp

Nếu nhiều request cùng phát hiện token hết hạn, nhiều lượt refresh có thể tranh nhau dùng một credential đang rotate. Lượt đầu đổi token; những lượt khác có thể bị từ chối do dùng lại credential cũ.

**Khử đua (single-flight)**: chỉ cho **một** lần refresh chạy; các request khác *chờ* kết quả đó.

```d2 title="Nhiều request dùng chung một lượt làm mới token"
direction: down
first: Request đầu thấy cần refresh
others: Các request khác cần refresh
shared: Một promise refresh dùng chung
issuer: Token endpoint
result: Phân phối kết quả thành công hoặc lỗi
first -> shared: Khởi tạo
others -> shared: Chờ cùng kết quả
shared -> issuer: Một lượt trao đổi
issuer -> result
```

> [!WARNING]
> Đây là một trong những bug refresh phổ biến và khó chịu nhất: rotation + nhiều tab/nhiều request song song → reuse detection bắn nhầm → user bị đăng xuất ngẫu nhiên. Luôn hiện thực **single-flight refresh** ở client (và cân nhắc "grace period" ngắn cho RT vừa xoay ở server để chịu đua chính đáng).

---

## 8. Code thực chiến — verify thời gian + refresh có khử đua

**Verify với leeway** (server):

```javascript
import { jwtVerify } from 'jose';

const { payload } = await jwtVerify(token, publicKey, {
  issuer: 'https://auth.example.com',
  audience: 'api.payments',
  clockTolerance: '30s',   // leeway cho exp & nbf — phủ lệch đồng hồ máy
});
// jose tự kiểm exp (now < exp + leeway), nbf (now >= nbf - leeway)
```

**Single-flight refresh** (client):

```javascript
let refreshing = null;   // promise dùng chung cho mọi request đang chờ

async function getValidAccessToken() {
  if (tokenStillFresh()) return accessToken;

  // KHỬ ĐUA: nếu đã có refresh đang chạy, chờ chính nó
  if (!refreshing) {
    refreshing = doRefresh().finally(() => { refreshing = null; });
  }
  return refreshing;   // mọi request song song cùng await 1 promise
}

async function doRefresh() {
  const res = await fetch('/token', { method: 'POST', credentials: 'include' });
  if (!res.ok) { redirectToLogin(); throw new Error('refresh failed'); }
  const { accessToken: at } = await res.json();
  accessToken = at;
  return at;
}
```

> [!TIP]
> `tokenStillFresh()` có thể kiểm `exp` đã decode kèm biên proactive (vd coi là hết hạn khi còn < 60s) để refresh sớm, mượt hơn việc đợi 401.

---

## 9. Anti-patterns cần tránh

| Anti-pattern | Hậu quả | Làm đúng |
|--------------|---------|----------|
| Token không có `exp` | Hợp lệ vĩnh viễn, lộ là thảm họa | Luôn set exp; access ngắn |
| `exp` tính bằng mili-giây | Token "bất tử" (exp ở năm 56000) | NumericDate = giây; dùng API thư viện |
| Leeway quá lớn (phút+) | Token sống thêm cả phút sau exp | Leeway 30–60s; sửa skew bằng NTP |
| Leeway = 0 nhưng đồng hồ lệch | 401 oan liên tục | Bật NTP + leeway nhỏ |
| Access sliding expiration | Mất stateless, ghi trạng thái mỗi request | Access absolute ngắn; sliding ở refresh |
| Sliding không có absolute cap | Phiên sống vô hạn nếu cứ hoạt động | Sliding + trần tuyệt đối (vd 7 ngày) |
| Refresh song song không khử đua | Reuse detection bắn nhầm → logout oan | Single-flight refresh (1 lần xoay) |
| Tin `exp` để "chắc chắn revoke" | Token vẫn sống tới exp dù đã muốn hủy | exp giới hạn rủi ro; revoke cần cơ chế riêng |

---

## 10. Tóm tắt — Cheat sheet

- NumericDate dùng giây. Lấy đồng hồ server làm nguồn kiểm.
- `nbf` là mốc bắt đầu, `exp` là mốc kết thúc, leeway chỉ bù sai số nhỏ.
- Dùng một lượt refresh chung và xử lý rõ lỗi hết phiên.

**3 nguyên tắc xương sống:**

1. **exp là công tắc hẹn giờ — tuyến phòng thủ chính của JWT stateless.** Luôn có exp, để access ngắn; nhớ NumericDate tính bằng giây.
2. **Leeway chỉ để bù lệch đồng hồ (30–60s), không để nới hạn.** Sửa lệch đồng hồ tận gốc bằng NTP, đừng lạm dụng leeway.
3. **Gia hạn phải mượt và không tự bắn vào chân.** Silent refresh + single-flight tránh logout oan do đua refresh kích reuse detection.

Đọc tiếp: [Revocation & Logout — Deep Dive](/lifecycle/revocation-and-logout/) — khi exp là chưa đủ và bạn cần hủy token *ngay*.
