---
title: "Dùng JWT kèm Redis rồi thì có nên chuyển sang Session không?"
description: "Câu hỏi phỏng vấn thực chiến về JWT + Redis vs Session: bẫy 'đi một vòng quay về Session' khi xử lý Logout và Logout All, lỗi fail-open khi Redis LRU eviction xóa blacklist, đánh đổi của Access và Refresh Token, thiết kế JWT nhẹ kèm Redis Cache-Aside lấy Role/Permission/Config, và quy tắc chọn đúng kiến trúc."
---

<Callout type="info" title="Phạm vi bài viết">
  Bài này mổ xẻ cuộc tranh luận kinh điển giữa <strong>JWT</strong> và <strong>Session</strong> theo tiến trình câu hỏi thực tế trong phỏng vấn backend/system design. Nếu bạn chưa nắm cấu trúc bên trong của JWT, hãy xem nhanh <a href="/fundamentals/jwt-structure/">Cấu trúc JWT</a> trước khi đọc tiếp.
</Callout>

## Mục lục

- [1. Câu hỏi phỏng vấn](#1-câu-hỏi-phỏng-vấn)
- [2. Câu trả lời 30 giây](#2-câu-trả-lời-30-giây)
- [3. Vì sao nhiều người chọn JWT thuần và cái bẫy "nhanh hơn 20 lần"](#3-vì-sao-nhiều-người-chọn-jwt-thuần-và-cái-bẫy-nhanh-hơn-20-lần)
- [4. Cú sốc đầu tiên: "Logout giả" với JWT thuần](#4-cú-sốc-đầu-tiên-logout-giả-với-jwt-thuần)
- [5. Vòng lặp kinh điển: Vá JWT từng bước rồi tự chế lại Session](#5-vòng-lặp-kinh-điển-vá-jwt-từng-bước-rồi-tự-chế-lại-session)
  - [Cách 1: Blacklist jti kèm TTL](#cách-1-blacklist-jti-kèm-ttl)
  - [Cách 2: Lưu mốc revoked_at để Logout All](#cách-2-lưu-mốc-revoked_at-để-logout-all)
  - [Cách 3: Lưu danh sách sid đang hoạt động (Allowlist)](#cách-3-lưu-danh-sách-sid-đang-hoạt-động-allowlist)
- [6. Điểm ăn tiền: Redis đầy RAM (LRU eviction) — Fail-closed vs Fail-open](#6-điểm-ăn-tiền-redis-đầy-ram-lru-eviction--fail-closed-vs-fail-open)
- [7. Lối thoát đúng của JWT: Access Token ngắn hạn và Refresh Token](#7-lối-thoát-đúng-của-jwt-access-token-ngắn-hạn-và-refresh-token)
- [8. Thiết kế thực chiến: JWT nhẹ kèm Redis lấy Role, Permission và Config](#8-thiết-kế-thực-chiến-jwt-nhẹ-kèm-redis-lấy-role-permission-và-config)
  - [Vì sao nên tách quyền và config khỏi JWT](#vì-sao-nên-tách-quyền-và-config-khỏi-jwt)
  - [Mẹo một công đôi việc: kẹp status và tokenVersion theo Cache-Aside](#mẹo-một-công-đôi-việc-kẹp-status-và-tokenversion-theo-cache-aside)
  - [Khi nào giữ mô hình này và khi nào chuyển hẳn sang Session](#khi-nào-giữ-mô-hình-này-và-khi-nào-chuyển-hẳn-sang-session)
- [9. Khi nào dùng Session, khi nào dùng JWT và kiến trúc lai](#9-khi-nào-dùng-session-khi-nào-dùng-jwt-và-kiến-trúc-lai)
- [10. Câu hỏi đào sâu trong phòng phỏng vấn](#10-câu-hỏi-đào-sâu-trong-phòng-phỏng-vấn)
- [11. Nguyên tắc chốt và bài đọc tiếp](#11-nguyên-tắc-chốt-và-bài-đọc-tiếp)

---

## 1. Câu hỏi phỏng vấn

> *"Khi thiết kế hệ thống đăng nhập mới, em chọn JWT vì nó stateless, verify ngay tại server nên nhanh hơn Session và không phụ thuộc Redis. Nhưng sau đó nghiệp vụ yêu cầu thêm nút Đăng xuất, Đăng xuất tất cả thiết bị và khóa tài khoản ngay lập tức — nên em lưu thêm blacklist JWT vào Redis. Nếu đã dùng JWT kèm Redis như vậy rồi, em có nên chuyển hẳn sang Session không?"*

Câu hỏi này xuất hiện rất nhiều ở vòng phỏng vấn Middle đến Senior vì nó tách biệt rõ hai nhóm kỹ sư. Nhóm đầu tiên chọn công nghệ theo khẩu hiệu ("JWT hiện đại, stateless, scale vô hạn"). Nhóm thứ hai nhìn thẳng vào **vòng đời phiên đăng nhập**, **chi phí thật ở mỗi request** và **cách hệ thống hỏng khi gặp sự cố**.

Mục tiêu của bài này là dẫn bạn đi trọn vòng tư duy của câu hỏi đó: từ lý do chọn JWT ban đầu, từng bước vá lỗi thu hồi token, lỗ hổng bảo mật chết người khi Redis đầy RAM, cho đến hai mô hình thực chiến hoạt động thực sự hiệu quả trên production.

---

## 2. Câu trả lời 30 giây

Nếu người phỏng vấn muốn nghe câu trả lời ngắn gọn trước khi đào sâu, bạn cần tách ngay câu hỏi thành **hai trường hợp hoàn toàn khác nhau**:

1. **Nếu mọi request cầm JWT đều phải gọi Redis chỉ để kiểm tra xem token đã bị thu hồi hay còn sống** (blacklist `jti`, `revoked_at`, hoặc danh sách token đang active) → **Nên chuyển sang Session.** Lúc này bạn đã đánh mất hoàn toàn lợi thế *stateless* (không lưu trạng thái ở server) của JWT, nhưng vẫn phải gánh mọi nhược điểm của nó: token dài, tốn CPU verify chữ ký, phải quản lý và rotate key, thậm chí dính rủi ro bảo mật *fail-open* nếu Redis xóa mất blacklist.
2. **Nếu Access Token (JWT) không tra Redis để kiểm tra thu hồi ở mỗi request** — Redis chỉ được gọi khi **đổi Refresh Token** (mỗi 5–15 phút) hoặc làm **Cache-Aside cho Role/Permission/Config** với nguồn dữ liệu gốc ở database → **Không cần bỏ JWT.** Kiến trúc này hoàn toàn hợp lý, miễn là bạn hiểu rõ cửa sổ trễ thu hồi hoặc kẹp thêm `tokenVersion` vào chính key cache phân quyền đó.

Tóm lại, JWT không hề "phế" — nó chỉ trở thành gánh nặng khi bạn ép nó làm đúng công việc vốn sinh ra cho Session.

---

## 3. Vì sao nhiều người chọn JWT thuần và cái bẫy "nhanh hơn 20 lần"

Lý do phổ biến nhất khiến dev mới chuộng JWT là cảm giác "bỏ hẳn được Redis ra khỏi luồng xác thực". Với **Session** (*stateful* — trạng thái phiên nằm trên server), mỗi request gửi kèm một chuỗi `session_id` vô nghĩa, nên server bắt buộc phải gọi vào Redis hoặc database để hỏi xem phiên đó thuộc về ai. Với **JWT thuần** (*stateless* — thông tin người dùng nằm ngay trong payload đã được ký), server chỉ cần dùng khóa cục bộ để xác minh chữ ký rồi đọc thẳng `userId` ra xử lý.

Sơ đồ dưới đây cho thấy đường đi khác nhau giữa hai kiểu xác thực trên cùng một hạ tầng. Bạn có thể chuyển qua lại hai kịch bản để thấy rõ bước tra Redis xuất hiện ở đâu.

```d2 mode=flow layout=dagre interval=1400 title="Đường đi request: JWT thuần (stateless) vs Session trên Redis (stateful)"
# @flow
# scenarios:
#   - id: jwt-stateless
#     label: JWT thuần (không gọi Redis)
#     steps:
#       - edge: "(client -> api)[0]"
#         description: Client gửi request kèm Authorization Bearer JWT.
#       - edge: "(api -> verifier)[0]"
#         description: API tự verify chữ ký và kiểm tra hạn exp ngay trong bộ nhớ tiến trình.
#       - edge: "(verifier -> api)[0]"
#         description: Chữ ký hợp lệ; API đọc thẳng userId từ payload mà không cần I/O mạng.
#       - edge: "(api -> client)[0]"
#         description: API xử lý nghiệp vụ và trả response 200 OK.
#   - id: session-redis
#     label: Session (gọi Redis mỗi request)
#     steps:
#       - edge: "(client -> api)[0]"
#         description: Client gửi request kèm Cookie session_id.
#       - edge: "(api -> redis)[0]"
#         description: API gửi lệnh GET session:<sid> sang Redis.
#       - edge: "(redis -> api)[0]"
#         description: Redis trả về thông tin phiên đăng nhập (userId, thời điểm tạo).
#       - edge: "(api -> client)[0]"
#         description: API biết danh tính user, xử lý nghiệp vụ và trả response 200 OK.
# @endflow
direction: right
client: Client
api: API Server
verifier: "Local Verify\n(HS256 / RS256)"
redis: Redis {
  shape: cylinder
  icon: ../../assets/d2/redis.svg
}

client -> api: HTTP Request
api -> verifier: Verify chữ ký
verifier -> api: Payload hợp lệ
api -> redis: GET session:<sid>
redis -> api: Dữ liệu phiên
api -> client: HTTP Response
```

Nhìn riêng lớp xác thực, phép so sánh tốc độ nghe rất hấp dẫn: verify một chữ ký JWT cục bộ thường chỉ tốn vài chục micro giây (µs), còn một vòng gọi Redis qua mạng nội bộ tốn khoảng 0.5–1.2 mili giây (tức 500–1.200 µs). Chia hai con số đó ra, người ta dễ kết luận "JWT nhanh hơn Session tới 20 lần".

<Callout type="warn" title="Cái bẫy micro-benchmark: nhanh hơn 20 lần trên giấy, lệch 1 ms ngoài đời">
  Con số chênh lệch ~1 ms chỉ gây ấn tượng khi bạn cô lập riêng bước xác thực. Trong một HTTP request thực tế — nơi mạng từ client mất 20–80 ms và truy vấn database nghiệp vụ mất 5–30 ms — tiết kiệm 1 ms hiếm khi là nút cổ chai đầu tiên. Hơn nữa, tốc độ verify JWT còn phụ thuộc thuật toán ký: <strong>HS256</strong> (đối xứng) tốn vài µs, nhưng <strong>RS256/ES256</strong> (bất đối xứng) chậm hơn đáng kể vì phải làm phép toán khóa công khai.
</Callout>

Nói ngắn gọn: lợi ích thật của JWT thuần không nằm ở việc tiết kiệm 1 ms cho một backend nhỏ, mà nằm ở chỗ **các service phân tán không phải gọi chung về một kho lưu trữ phiên trung tâm**. Còn nếu bạn chỉ bỏ Redis vì nghe "nhanh hơn 20 lần", rắc rối sẽ ập đến ngay khi sản phẩm có yêu cầu đăng xuất đầu tiên.

---

## 4. Cú sốc đầu tiên: "Logout giả" với JWT thuần

Một hệ thống thực tế không cần bị tấn công tinh vi mới làm lộ điểm yếu của JWT thuần. Chỉ cần đúng **3 yêu cầu nghiệp vụ cơ bản** mà hầu như sản phẩm nào cũng có:

1. **Logout (đăng xuất 1 thiết bị):** User bấm đăng xuất trên trình duyệt máy công ty thì token đó phải lập tức hết hiệu lực.
2. **Logout All (đăng xuất tất cả thiết bị):** User vừa đổi mật khẩu hoặc bị mất điện thoại nên muốn đá toàn bộ thiết bị khác ra khỏi tài khoản ngay lập tức.
3. **Chặn tài khoản tức thì:** Một nhân viên nghỉ việc hoặc một tài khoản gian lận bị admin khóa — mọi thiết bị đang đăng nhập phải bị từ chối ở request kế tiếp.

Phản xạ quen thuộc của người dùng JWT thuần là: *"Đăng xuất thì chỉ cần xóa token khỏi trình duyệt hoặc app là xong!"*

Hãy hình dung chuyện gì thực sự diễn ra. User bấm "Đăng xuất tất cả thiết bị", client gửi request lên server, server trả về `200 OK` rồi client xóa token trên máy hiện tại. User yên tâm đi ngủ. Nhưng phía server **không hề lưu trạng thái gì để xóa**, còn chiếc laptop user quên khóa ở công ty — hoặc kẻ tấn công đã kịp sao chép chuỗi JWT trước đó — vẫn gửi đúng token cũ lên server. Server kiểm tra chữ ký thấy hợp lệ, hạn `exp` chưa tới, và vui vẻ cho qua như chưa hề có chuyện gì xảy ra.

Đó gọi là **Logout giả (pseudo-logout)**. Giống như việc bạn làm mất chìa khóa nhà nhưng thay vì thay ổ khóa, bạn chỉ tự ném chiếc chìa trên tay mình vào thùng rác và hy vọng không ai giữ chìa dự phòng. Ẩn dụ này dừng lại ở chỗ token có hạn sử dụng `exp` (coi như ổ khóa tự đổi sau vài phút hoặc vài giờ), còn chìa khóa thật thì không — nhưng trong suốt khoảng thời gian trước khi `exp` đến, cánh cửa vẫn mở toang.

Với **Session**, chuyện này đơn giản hơn nhiều: xóa đúng một dòng trong Redis tương đương việc thay ổ khóa ngay lập tức. Mọi bản sao `session_id` còn nằm đâu đó lập tức vô dụng.

---

## 5. Vòng lặp kinh điển: Vá JWT từng bước rồi tự chế lại Session

Khi nhận ra JWT thuần bị Logout giả, đa số đội ngũ không bỏ JWT ngay mà cố "vá" bằng cách đưa Redis quay trở lại. Hãy bấm qua 4 tab trong sơ đồ dưới đây để thấy quá trình tiến hóa quen thuộc này tự kéo kiến trúc đi một vòng tròn như thế nào.

```d2 mode=tabs title="Tiến hóa vá lỗi Logout trên JWT: đi một vòng quay về Session"
direction: right
client: "Client\n(Laptop + Mobile)"
api: API Server
redis: Redis {
  shape: cylinder
  icon: ../../assets/d2/redis.svg
}
client -> api: Gửi JWT

scenarios: {
  "0 · JWT thuần (Logout giả)": {
    api -> client: "Chỉ verify chữ ký → token cũ vẫn vào được"
    redis.style.opacity: 0.25
  }
  "1 · Blacklist jti": {
    api -> redis: "EXISTS deny:<jti>"
    redis -> api: "Chặn 1 token đã logout"
    note: "Hỏng: không Logout All được,\nvà mọi request lại phải gọi Redis"
  }
  "2 · Mốc revoked_at": {
    api -> redis: "GET user:<uid>:revoked_at"
    redis -> api: "Từ chối mọi JWT có iat < revoked_at"
    note: "Hỏng: không logout riêng 1 thiết bị,\nvà mọi request vẫn gọi Redis"
  }
  "3 · Active list sid": {
    api -> redis: "SISMEMBER user:<uid>:sids <sid>"
    redis -> api: "Chỉ cho qua sid còn trong danh sách"
    note: "Đủ mọi tính năng — nhưng đây chính là\nSession đội lốt JWT"
  }
}
```

### Cách 1: Blacklist `jti` kèm TTL

Ý tưởng đầu tiên rất tự nhiên: khi user bấm Logout, client xóa token, còn server ghi token đó vào một danh sách đen (*denylist/blacklist*) trên Redis. Ở mỗi request mới, server kiểm tra thêm xem token có nằm trong blacklist hay không.

Nhưng nếu lưu **nguyên chuỗi JWT** vào Redis, bộ nhớ sẽ phình rất nhanh vì một JWT thường dài vài trăm byte đến hơn 1 KB. Cách tối ưu là gắn một mã định danh ngắn gọi là `jti` (*JWT ID*, ví dụ UUID 16–36 byte) vào payload, và chỉ lưu `jti` lên Redis.

Vẫn còn một cái bẫy nữa: nếu không đặt thời gian tự hủy (**TTL** — *Time To Live*), danh sách `jti` sẽ tích tụ mãi cho tới khi tràn RAM. Quy tắc chuẩn là đặt `TTL = exp - now` — đúng bằng thời gian sống còn lại của token. Khi token hết hạn tự nhiên, bước verify `exp` đã tự từ chối nó rồi nên Redis có thể xóa key đó đi mà không ảnh hưởng gì.

Thử làm một phép tính minh họa để thấy dung lượng Redis thực ra không đáng sợ như nhiều người nghĩ:

| Tham số minh họa | Giá trị giả định | Ý nghĩa |
| --- | --- | --- |
| Tổng số user hoạt động | 1.000.000 user | Quy mô hệ thống ví dụ |
| Tỷ lệ bấm Logout mỗi ngày | 5% | ~50.000 key mới tạo mỗi ngày |
| Thời gian sống Access Token (`exp`) | 15 phút | Một ngày có 96 khung 15 phút |
| Số key tồn tại đồng thời trong Redis | ~520 key (`50.000 / 96`) | Chiếm vài chục KB RAM, rất nhỏ |

Con số ~520 key đồng thời chứng minh **RAM không phải là điểm chết của cách 1**. Điểm chết thực sự nằm ở hai chỗ khác:

1. **Mọi request bây giờ đều phải gọi Redis** để hỏi `EXISTS deny:<jti>`. Ưu thế "stateless, không đụng Redis" mà bạn chọn JWT ngay từ đầu coi như biến mất hoàn toàn.
2. **Không giải được bài toán Logout All.** Giả sử user đăng nhập trên 5 thiết bị, tức có 5 `jti` khác nhau. Khi user bấm "Đăng xuất tất cả" từ điện thoại, server chỉ nhìn thấy `jti` của chiếc điện thoại đó chứ không hề biết 4 `jti` còn lại là gì để đưa vào blacklist.

### Cách 2: Lưu mốc `revoked_at` để Logout All

Để xử lý Logout All mà không phải nhớ từng token, nhiều kỹ sư chuyển sang lưu **đúng 1 key cho mỗi user** trên Redis: mốc thời gian `revoked_at` (ví dụ `10:30:00`). Khi request gửi JWT lên, server đọc trường `iat` (*Issued At* — thời điểm token được cấp). Nếu `iat < revoked_at`, server từ chối ngay.

Tư duy này rất gọn vì bộ nhớ chỉ là **O(1) cho mỗi user**, thậm chí có thể cộng dồn theo nhiều tầng: một mốc `revoked_at` ở cấp **user** để đá một người, một mốc ở cấp **tổ chức/tenant** để đá cả công ty khi có sự cố rò rỉ, và một mốc ở cấp **toàn hệ thống** cho tình huống khẩn cấp.

Nhưng đánh đổi lại xuất hiện ngay: **cách này không giải được bài toán đăng xuất từng thiết bị riêng lẻ.** Khi user chỉ muốn đăng xuất chiếc máy tính ở công ty mà vẫn giữ phiên trên điện thoại, cập nhật `user:42:revoked_at` sẽ vô hiệu hóa luôn cả điện thoại. Và một lần nữa, mọi request vẫn phải gọi Redis để so `iat` với `revoked_at`. *(Bạn có thể gộp cả Cách 1 lẫn Cách 2 để giải quyết cả hai nút logout, nhưng khi đó mỗi request phải tra hai thông tin trên Redis và càng xa rời mục tiêu stateless.)*

### Cách 3: Lưu danh sách `sid` đang hoạt động (Allowlist)

Đến đây, giải pháp "trọn vẹn" cuối cùng thường nảy ra là: thay vì lưu danh sách token bị chặn, ta gán mỗi phiên đăng nhập một mã `sid` (*Session ID*) trong JWT rồi lưu toàn bộ `sid` đang hoạt động của user thành một danh sách (*allowlist/active list*) trên Redis.

- Đăng xuất 1 thiết bị? Xóa đúng `sid` đó khỏi danh sách.
- Đăng xuất tất cả thiết bị? Xóa cả danh sách của user.
- Hiển thị "Có 3 thiết bị đang đăng nhập"? Đọc thẳng danh sách đó ra.

Giải pháp này hoạt động trơn tru mọi tính năng — chỉ có một điều trớ trêu: **bạn vừa đi một vòng tròn để tự xây lại đúng cơ chế Session.**

Tệ hơn là một Session tự chế bằng JWT lại mang theo **3 gánh nặng thừa** mà Session thuần không có:

1. **Vẫn tốn CPU verify chữ ký** trên mọi request dù sau đó đằng nào cũng phải hỏi Redis.
2. **Kích thước truyền tải lớn hơn nhiều:** một chuỗi `session_id` ngẫu nhiên chỉ khoảng 32–43 byte, trong khi JWT thường nặng 200 byte đến hơn 1 KB và lặp lại trên từng HTTP header.
3. **Vẫn phải vận hành hạ tầng khóa mật mã:** lưu secret/private key an toàn, xử lý key rotation định kỳ và phòng ngừa các lỗi cấu hình thuật toán ký (như `alg: none` hay nhầm lẫn thuật toán).

Nếu bạn nhận ra hệ thống của mình đang đứng ở Cách 1, Cách 2 hoặc Cách 3 cho một web app tập trung, câu trả lời rất thẳng thắn: **chuyển sang Session sẽ đơn giản, nhẹ và sạch hơn nhiều.**

---

## 6. Điểm ăn tiền: Redis đầy RAM (LRU eviction) — Fail-closed vs Fail-open

Giả sử trong buổi phỏng vấn có người phản biện lại bạn:

> *"Nếu dùng chung một con Redis cấu hình LRU cache cho toàn hệ thống, một ngày đẹp trời RAM đầy và Redis tự xóa bớt key cũ thì cả Session lẫn JWT Blacklist đều lỗi. Vậy hai bên hòa nhau chứ?"*

Đây là câu hỏi **ăn điểm nhất** để phân biệt người chỉ thuộc cú pháp với người hiểu sâu về bảo mật hệ thống. Hai bên **không hề hòa nhau** — hậu quả của chúng đối lập hoàn toàn theo hai chế độ lỗi gọi là **fail-closed** (lỗi thì đóng cửa, từ chối truy cập) và **fail-open** (lỗi thì mở cửa, cho phép truy cập).

**LRU eviction** (*Least Recently Used*) là cơ chế Redis tự xóa những key lâu nhất chưa được chạm tới khi bộ nhớ chạm ngưỡng `maxmemory`. Hãy xem điều gì xảy ra với đúng 1 thao tác xóa key này ở hai kiến trúc:

```d2 mode=flow layout=dagre interval=1500 title="Redis đầy RAM và LRU eviction xóa key: Fail-closed vs Fail-open"
# @flow
# scenarios:
#   - id: session-fail-closed
#     label: Session (Fail-closed — an toàn)
#     steps:
#       - edge: "(eviction -> redis)[0]"
#         description: RAM đầy; LRU eviction xóa mất key session:<sid> của user.
#       - edge: "(attacker -> api)[0]"
#         description: Request mang cookie session_id cũ gửi tới API.
#       - edge: "(api -> redis)[0]"
#         description: API tra cứu session:<sid> trong Redis.
#       - edge: "(redis -> api)[0]"
#         description: Redis trả về null (không tìm thấy phiên).
#       - edge: "(api -> denied)[0]"
#         description: API từ chối 401 Unauthorized — user chỉ hơi phiền vì phải đăng nhập lại, không rò rỉ dữ liệu.
#   - id: jwt-fail-open
#     label: JWT Blacklist (Fail-open — rò rỉ dữ liệu)
#     steps:
#       - edge: "(eviction -> redis)[0]"
#         description: RAM đầy; LRU eviction xóa mất key deny:<jti> hoặc revoked_at của user đã bị khóa.
#       - edge: "(attacker -> api)[0]"
#         description: Kẻ tấn công hoặc thiết bị đã logout gửi lại JWT cũ vẫn còn hạn exp.
#       - edge: "(api -> redis)[0]"
#         description: API verify chữ ký OK rồi tra cứu deny:<jti> trong Redis.
#       - edge: "(redis -> api)[0]"
#         description: Redis trả về không có trong blacklist (vì key vừa bị eviction xóa mất).
#       - edge: "(api -> leaked)[0]"
#         description: API tin tưởng cho qua 200 OK — token đã thu hồi bỗng sống lại, gây rò rỉ dữ liệu.
# @endflow
direction: right
eviction: "Redis đầy RAM\n(LRU Eviction)"
attacker: "Request mang\ntoken / cookie cũ"
api: API Server
redis: "Redis\n(allkeys-lru)" {
  shape: cylinder
  icon: ../../assets/d2/redis.svg
}
denied: "401 Unauthorized\n(Fail-closed)"
leaked: "200 OK — Lọt qua!\n(Fail-open)"

eviction -> redis: Xóa bớt key cũ
attacker -> api: Gửi request
api -> redis: Kiểm tra key
redis -> api: Không tìm thấy key
api -> denied: Chặn vì không thấy session
api -> leaked: Cho qua vì không thấy blacklist
```

Sự khác biệt nằm ở **giả định mặc định** của từng mô hình:

- **Session là allowlist (mặc định nghi ngờ):** không thấy key trong Redis đồng nghĩa phiên không tồn tại. Khi key bị xóa, user bị đăng xuất bất ngờ — **khó chịu về trải nghiệm (UX), nhưng an toàn về bảo mật (fail-closed).**
- **JWT Blacklist / `revoked_at` là denylist (mặc định tin tưởng):** không thấy key trong Redis đồng nghĩa token hợp lệ. Khi key bị xóa, một nhân viên vừa bị khóa tài khoản hoặc một token vừa bị thu hồi bỗng nhiên **đăng nhập lại được như bình thường (fail-open).** Đây là sự cố bảo mật thực sự, không chỉ là lỗi UX.

<Callout type="error" title="Anti-pattern cần tránh trên production">
  Dù dùng Session hay JWT Blacklist, <strong>đừng bao giờ đặt dữ liệu xác thực chung một Redis instance với cache thường đang bật <code>allkeys-lru</code></strong>. Hãy tách riêng một Redis instance cho auth với cấu hình <code>maxmemory-policy noeviction</code> (từ chối ghi mới khi đầy thay vì âm thầm xóa dữ liệu đang có) kèm cảnh báo bộ nhớ sớm, hoặc dùng database làm nguồn gốc sự thật.
</Callout>

---

## 7. Lối thoát đúng của JWT: Access Token ngắn hạn và Refresh Token

Vậy chẳng lẽ JWT không có cách nào vừa hỗ trợ đăng xuất, vừa giữ được ưu thế không gọi Redis ở mỗi request?

Có — đó chính là mô hình cặp đôi **Access Token + Refresh Token**. Mấu chốt của mô hình này là tách lưu lượng thành hai tầng có tần suất hoàn toàn khác nhau:

- **Access Token (JWT, stateless):** sống rất ngắn (thường **5–15 phút**), đính kèm vào mọi API call. Server chỉ verify chữ ký cục bộ và **không hề đụng vào Redis**.
- **Refresh Token (chuỗi ngẫu nhiên opaque, stateful):** sống dài hơn (vài ngày đến vài tuần), lưu dạng băm (*hash*) trong Redis hoặc database. Client chỉ gửi Refresh Token khi Access Token hết hạn để xin cấp cặp token mới.

Khi user bấm Logout hoặc Logout All, server chỉ cần **xóa Refresh Token khỏi database/Redis**. Hãy theo dõi hai kịch bản trong sơ đồ sau để thấy Redis thực chất chỉ tham gia ở đường refresh, không nằm trên đường nóng của API.

```d2 mode=flow layout=dagre interval=1400 title="Access Token ngắn hạn + Refresh Token: chỉ gọi store khi làm mới phiên"
# @flow
# scenarios:
#   - id: normal-api
#     label: 99% API call (không gọi Redis)
#     steps:
#       - edge: "(client -> api)[0]"
#         description: Client gọi API kèm Access Token (JWT sống 5–15 phút).
#       - edge: "(api -> client)[0]"
#         description: API tự verify chữ ký cục bộ rồi trả dữ liệu ngay — không gọi Redis hay DB.
#   - id: refresh-flow
#     label: Refresh định kỳ hoặc kiểm tra thu hồi
#     steps:
#       - edge: "(client -> auth)[0]"
#         description: Access Token hết hạn; client gửi Refresh Token lên Auth Service.
#       - edge: "(auth -> store)[0]"
#         description: Auth Service kiểm tra Refresh Token còn tồn tại trong store và chưa bị thu hồi.
#       - edge: "(store -> auth)[0]"
#         description: Nếu đã bị xóa (do Logout / Ban), store báo không hợp lệ; ngược lại xác nhận phiên còn sống.
#       - edge: "(auth -> client)[0]"
#         description: Auth Service cấp Access Token mới (hoặc trả 401 buộc đăng nhập lại).
# @endflow
direction: right
client: Client
api: Resource API
auth: Auth Service
store: "Redis / DB\n(Refresh Store)" {
  shape: cylinder
  icon: ../../assets/d2/redis.svg
}

client -> api: GET /api/orders (Access JWT)
api -> client: 200 OK (verify cục bộ)
client -> auth: POST /auth/refresh (Refresh Token)
auth -> store: Kiểm tra / rotate refresh token
store -> auth: Hợp lệ hoặc đã thu hồi
auth -> client: Access JWT mới hoặc 401
```

Đánh đổi của mô hình này có tên gọi rất cụ thể: **cửa sổ thu hồi (revocation window)**. Nếu Access Token sống 10 phút, thì sau khi admin khóa tài khoản, token cũ vẫn có thể gọi các API thông thường thêm tối đa 10 phút nữa trước khi hết hạn và bị chặn hẳn ở lần refresh kế tiếp.

Nhiều người nghe vậy lập tức đề xuất: *"Vậy mình hạ Access Token xuống còn 10 giây hoặc 30 giây cho hết trễ!"* Đừng làm thế. Hạ TTL quá thấp khiến mọi client đang mở phải gọi `/auth/refresh` liên tục để xin token mới — tổng tải mạng và tải ghi vào store thậm chí còn nặng hơn cả dùng Session truyền thống.

Cách xử lý đúng của một kỹ sư senior là **trao đổi thẳng với nghiệp vụ**:

- Độ trễ tối đa 5–10 phút có chấp nhận được cho các API đọc/thao tác thông thường không? Đa số ứng dụng tiêu dùng, SaaS và mobile app trả lời là **có**.
- Còn với 2–3 endpoint thực sự nhạy cảm (đổi mật khẩu, rút tiền, chuyển quyền quản trị, xóa tài khoản)? Hãy **kiểm tra trực tiếp trạng thái user trong database** riêng ở những endpoint đó — bạn vẫn giữ được 99% lưu lượng còn lại hoàn toàn không chạm Redis.

---

## 8. Thiết kế thực chiến: JWT nhẹ kèm Redis lấy Role, Permission và Config

Trong thực tế đi làm, rất nhiều đội ngũ rơi vào một biến thể thú vị khác mà bài toán lý thuyết ít nhắc tới:

> *"Mình dùng JWT chỉ để lưu thông tin định danh cơ bản (như `userId`), còn mỗi request mình vẫn gọi Redis để lấy `roles`, `permissions` và các `configs` liên quan của user. Thiết kế này có bị coi là sai giống JWT Blacklist không?"*

Câu trả lời là **không sai — thậm chí đây là mô hình rất thực chiến**, miễn là bạn hiểu rõ ranh giới giữa **xác thực danh tính (Authentication)** và **phân quyền / cấu hình động (Authorization & Config)**.

### Vì sao nên tách quyền và config khỏi JWT

Không nhét `roles`, `permissions` và `configs` vào payload của JWT là quyết định đúng vì ba lý do thực tế:

1. **Tránh phình kích thước header:** Một hệ thống phân quyền chi tiết (RBAC/ABAC) dễ có hàng chục đến hàng trăm mã quyền; nhét tất cả vào JWT khiến token phình lên vài KB và có thể chạm giới hạn kích thước HTTP header của proxy/web server (lỗi `431 Request Header Fields Too Large`).
2. **Đổi quyền có hiệu lực tức thì:** Khi admin hạ quyền một nhân viên hoặc bật/tắt một cờ cấu hình, đọc từ Redis giúp thay đổi áp dụng ngay ở request kế tiếp thay vì chờ JWT hết hạn.
3. **Không bị nhân bản theo thiết bị:** Quyền và cấu hình gắn với `userId` (hoặc `roleId`), không gắn với từng phiên đăng nhập trên từng thiết bị.

### Mẹo một công đôi việc: kẹp `status` và `tokenVersion` theo Cache-Aside

Vì mỗi request của bạn **đằng nào cũng đã gọi Redis một lần** để lấy `roles`/`permissions`/`configs`, bạn có thể khắc phục luôn cả hai nhược điểm lớn nhất của JWT (thu hồi tức thì và lỗi fail-open) mà **không tốn thêm một lượt gọi Redis nào**:

1. Trong payload JWT, chỉ lưu tối thiểu `{ "sub": "u_42", "ver": 3, "exp": ... }`.
2. Trong đúng key Redis `user:u_42:auth` mà bạn đang đọc sẵn, lưu kèm `status` và `tokenVersion`:

```json
{
  "status": "ACTIVE",
  "tokenVersion": 3,
  "roles": ["STAFF"],
  "permissions": ["order:read", "order:create"],
  "configs": {
    "maxDiscountPercent": 10
  }
}
```

3. Thiết kế Redis này theo mô hình **Cache-Aside** — tức là database mới là nguồn gốc sự thật (*source of truth*), còn Redis chỉ là lớp cache phía trước.

Điểm cực kỳ lợi hại của Cache-Aside nằm ở kịch bản **Redis đầy RAM hoặc khởi động lại**. Khi key `user:u_42:auth` bị xóa mất, server **không tự suy ra là user hợp lệ** như kiểu blacklist; nó thấy *cache miss*, lập tức đọc lại từ database để lấy đúng `status` và `tokenVersion` mới nhất rồi nạp lại vào Redis. Lỗi **fail-open bị triệt tiêu hoàn toàn**.

```d2 mode=flow layout=dagre interval=1400 title="JWT nhẹ kèm Redis Cache-Aside: Hit nhanh 1 lượt, Miss tự nạp DB (không fail-open)"
# @flow
# scenarios:
#   - id: cache-hit
#     label: Cache hit (1 lần đọc Redis)
#     steps:
#       - edge: "(client -> api)[0]"
#         description: Client gửi JWT gọn chứa sub và ver.
#       - edge: "(api -> redis)[0]"
#         description: API verify chữ ký cục bộ rồi gọi GET user:u_42:auth.
#       - edge: "(redis -> api)[0]"
#         description: Redis trả về status, tokenVersion, roles, permissions và configs trong 1 round-trip.
#       - edge: "(api -> client)[0]"
#         description: API so khớp status ACTIVE và payload.ver === tokenVersion rồi xử lý request.
#   - id: cache-miss
#     label: Cache miss sau LRU eviction (không fail-open)
#     steps:
#       - edge: "(client -> api)[0]"
#         description: Client gửi JWT (kể cả token của user vừa bị khóa).
#       - edge: "(api -> redis)[0]"
#         description: API tra cứu user:u_42:auth trên Redis.
#       - edge: "(redis -> api)[0]"
#         description: Redis báo cache miss vì key vừa bị xóa hoặc hết hạn.
#       - edge: "(api -> db)[0]"
#         description: API không cho qua ngay mà truy vấn lại nguồn gốc sự thật trong Database.
#       - edge: "(db -> api)[0]"
#         description: Database trả về status BANNED hoặc tokenVersion mới nhất.
#       - edge: "(api -> redis)[1]"
#         description: API ghi lại bản ghi mới vào Redis với TTL ngắn (ví dụ 5 phút).
#       - edge: "(api -> client)[0]"
#         description: API từ chối 401 nếu user bị khóa hoặc ver cũ — hoàn toàn không fail-open.
# @endflow
direction: right
client: Client
api: API Server
redis: "Redis\n(Cache-Aside)" {
  shape: cylinder
  icon: ../../assets/d2/redis.svg
}
db: "Database\n(Source of Truth)" {
  shape: cylinder
}

client -> api: Request + JWT (sub, ver)
api -> redis: GET user:u_42:auth
redis -> api: Context hoặc null (miss)
api -> db: SELECT status, token_version, roles...
db -> api: Dữ liệu auth mới nhất
api -> redis: SETEX user:u_42:auth 300 ...
api -> client: 200 OK hoặc 401 Unauthorized
```

Đoạn mã minh họa dưới đây đi từng bước qua luồng xử lý đó trong middleware xác thực. Bấm từng bước để xem cách một lần tra cứu duy nhất xử lý trọn cả phân quyền lẫn thu hồi tức thì.

```code-walkthrough
title: Middleware xác thực JWT kết hợp Redis Cache-Aside (1 round-trip)
language: typescript
snapshots:
  - id: auth-middleware
    title: authenticate-request.ts
    code: |-
      async function authenticateRequest(token: string) {
        // 1. Verify chữ ký & hạn dùng cục bộ (stateless)
        const payload = await verifyJwt(token, publicKey);

        // 2. Đọc context user từ Redis (1 round-trip)
        let ctx = await redis.getJson<UserAuthContext>(`user:${payload.sub}:auth`);

        // 3. Cache miss (hoặc vừa bị eviction) → nạp lại từ DB
        if (!ctx) {
          ctx = await db.loadUserAuthContext(payload.sub);
          if (!ctx) throw new UnauthorizedError('User not found');
          await redis.setJson(`user:${payload.sub}:auth`, ctx, { ex: 300 });
        }

        // 4. Chặn user bị khóa hoặc đã Logout All tức thì
        if (ctx.status !== 'ACTIVE' || payload.ver !== ctx.tokenVersion) {
          throw new UnauthorizedError('Token revoked');
        }

        // 5. Trả đủ danh tính + phân quyền + config mới nhất
        return {
          userId: payload.sub,
          roles: ctx.roles,
          permissions: ctx.permissions,
          configs: ctx.configs,
        };
      }
steps:
  - id: verify-jwt
    snapshot: auth-middleware
    title: Bước 1 · Verify chữ ký cục bộ trước
    description: Token sai chữ ký hoặc hết hạn bị loại ngay tại CPU mà chưa cần chạm vào Redis hay Database.
    ranges: [[2, 3]]
  - id: read-redis
    snapshot: auth-middleware
    title: Bước 2 · Một round-trip Redis cho toàn bộ auth context
    description: Lấy cả status, tokenVersion, roles, permissions và configs trong cùng một key thay vì gọi nhiều lệnh tách rời.
    ranges: [[5, 6]]
  - id: fallback-db
    snapshot: auth-middleware
    title: Bước 3 · Cache miss thì nạp lại từ Database
    description: Khi Redis bị xóa key do LRU eviction hoặc restart, nhánh này đọc lại trạng thái thật từ DB nên không bao giờ xảy ra lỗi fail-open.
    ranges: [[8, 13]]
  - id: check-revocation
    snapshot: auth-middleware
    title: Bước 4 · Khóa tài khoản và Logout All có hiệu lực ngay
    description: Khi đổi mật khẩu hoặc khóa user, chỉ cần tăng tokenVersion hoặc đổi status trong DB rồi xóa key Redis là mọi JWT cũ bị chặn ngay lập tức.
    ranges: [[15, 18]]
  - id: return-context
    snapshot: auth-middleware
    title: Bước 5 · Gắn quyền và config mới nhất vào request
    description: Nghiệp vụ phía sau luôn nhận được permission và config cập nhật tức thì mà không làm phình kích thước JWT.
    ranges: [[20, 26]]
```

<Callout type="idea" title="Mẹo tiết kiệm RAM Redis khi có nhiều user nhưng ít Role">
  Nếu hệ thống có hàng trăm nghìn user nhưng chỉ khoảng 10–20 vai trò (Role), đừng nhân bản nguyên danh sách hàng trăm permission vào từng key <code>user:&lt;id&gt;:auth</code>. Hãy chỉ lưu <code>roleIds</code> ở key của user, còn bảng ánh xạ <code>role -&gt; permissions</code> cache riêng ở mức role (thậm chí giữ cache cục bộ trong RAM ứng dụng 15–30 giây kèm cơ chế invalidate khi sửa role).
</Callout>

### Khi nào giữ mô hình này và khi nào chuyển hẳn sang Session

Mình sẽ chọn theo đúng hoàn cảnh cụ thể của dự án, không máy móc:

- **Nên giữ mô hình JWT nhẹ + Redis Cache-Aside** khi bạn đang dùng **Identity Provider bên ngoài** (như Keycloak, Auth0, Cognito, Firebase Auth, Supabase) vốn chỉ cấp JWT; khi bạn có nhiều service dùng chung danh tính JWT nhưng mỗi domain tự đọc quyền/config riêng; hoặc khi hệ thống hiện tại đang chạy ổn định và chỉ cần khóa tài khoản / Logout All (đập đi viết lại sang Session lúc này chỉ tốn công mà không mang lại giá trị tương xứng).
- **Nên chọn Session ngay từ đầu** khi bạn tự xây auth cho một hệ thống tập trung và nghiệp vụ **cần quản lý phiên chi tiết theo từng thiết bị** (đăng xuất riêng từng máy, xem danh sách thiết bị đang đăng nhập, giới hạn tối đa 3 thiết bị). Khi đó bạn đằng nào cũng lưu `session:<sid>` trên Redis, bỏ luôn JWT đi sẽ gọn hơn.

---

## 9. Khi nào dùng Session, khi nào dùng JWT và kiến trúc lai

Để bạn không bao giờ lúng túng trước câu hỏi *"vậy rốt cuộc dùng cái nào?"*, bảng dưới đây gom toàn bộ quyết định lại theo đúng bài toán thực tế:

| Bối cảnh hệ thống | Lựa chọn khuyến nghị | Lý do cốt lõi |
| --- | --- | --- |
| Web app tập trung (Monolith / 1 backend + Redis), cần logout từng thiết bị, quản lý thiết bị, chặn tức thì | **Session Cookie (`HttpOnly`)** | Xóa 1 key là thu hồi tức thì, fail-closed, chuỗi nhỏ, không phải quản lý key rotation |
| Đang dùng JWT nhưng check Redis blacklist/active list ở 100% request | **Chuyển sang Session** | Trả đủ chi phí I/O của Session nhưng gánh thêm chi phí ký, kích thước lớn và rủi ro fail-open |
| Mobile app / Public API chấp nhận cửa sổ thu hồi 5–15 phút | **Access JWT (ngắn) + Refresh Token (store)** | 99% request verify cục bộ không gọi Redis; endpoint nhạy cảm check thêm DB |
| SSO, OAuth2/OIDC, Federated Auth (Auth0, Keycloak, Google...) | **JWT (ký bất đối xứng + JWKS)** | Bên cấp token và bên tiêu thụ API không dùng chung DB hay Redis; chỉ cần public key để verify |
| Microservices / Multi-region cần xác thực phân tán | **JWT nội bộ hoặc Hybrid BFF** | Downstream service tự verify bằng public key, tránh phụ thuộc vào một Redis auth trung tâm |
| Đã dùng JWT từ IdP ngoài và cần `roles`/`permissions`/`configs` cập nhật tức thì | **JWT nhẹ + Redis Cache-Aside (+ `tokenVersion`)** | Không làm phình JWT, quyền đổi có hiệu lực ngay, miss thì đọc DB nên không fail-open |

Với các hệ thống web lớn có nhiều microservices phía sau, cách làm phổ biến nhất ngoài thực tế không phải chọn một bỏ một, mà là **kết hợp cả hai qua lớp BFF / API Gateway** (*Backend For Frontend* — cổng trung gian chuyên phục vụ trình duyệt):

```d2 title="Kiến trúc Hybrid BFF / API Gateway: ngoài dùng Session, trong dùng JWT ngắn hạn"
direction: right
browser: "Trình duyệt\n(Session Cookie HttpOnly)"
gateway: "API Gateway / BFF"
redis: "Redis Auth\n(noeviction)" {
  shape: cylinder
  icon: ../../assets/d2/redis.svg
}
services: "Microservices nội bộ" {
  order: "Order Service\n(verify bằng JWKS)"
  billing: "Billing Service\n(verify bằng JWKS)"
}

browser -> gateway: Cookie sid=... (HttpOnly, SameSite)
gateway -> redis: Tra phiên & kiểm thu hồi tức thì
gateway -> services.order: Internal JWT (sống rất ngắn)
gateway -> services.billing: Internal JWT (sống rất ngắn)
```

Kiến trúc lai này lấy đúng ưu điểm ở từng ranh giới mạng:

- **Ranh giới ngoài (Trình duyệt ↔ Gateway):** dùng **Session Cookie `HttpOnly`**. User bấm đăng xuất hay bị khóa tài khoản là bị chặn ngay ở cửa ngõ, đồng thời tránh hoàn toàn nguy cơ script độc hại (XSS) đọc token từ `localStorage`.
- **Ranh giới trong (Gateway ↔ Microservices):** Gateway đổi thông tin phiên thành một **JWT nội bộ sống rất ngắn** (ví dụ 1–2 phút) rồi chuyển tiếp xuống các service phía sau. Các service nội bộ chỉ cần dùng public key (**JWKS** — *JSON Web Key Set*) để tự xác minh, không phải mở kết nối về chung một cụm Redis xác thực.

---

## 10. Câu hỏi đào sâu trong phòng phỏng vấn

<Accordions type="single">
  <Accordion title="1. Nếu kết hợp cả Blacklist jti (logout 1 máy) và mốc revoked_at (logout all) thì có giải quyết được hết không?">
    Về mặt tính năng thì <strong>được</strong>: logout 1 thiết bị sẽ ghi <code>deny:&lt;jti&gt;</code> với TTL bằng <code>exp - now</code>, còn logout all sẽ cập nhật <code>user:&lt;uid&gt;:revoked_at</code>. Tuy nhiên về mặt kiến trúc, bạn vẫn không giải quyết được hai vấn đề gốc: mọi request đều phải tra Redis (thậm chí tra hai key bằng pipeline hoặc <code>MGET</code>), và cả hai key này đều là dạng <strong>denylist</strong> nên vẫn dính rủi ro <strong>fail-open</strong> nếu Redis bị eviction xóa mất key. Nếu một web app đơn giản phải đi xa đến mức này, Session vẫn gọn hơn.
  </Accordion>
  <Accordion title="2. Ngoài câu chuyện Redis, Session Cookie và JWT còn khác nhau gì ở phía trình duyệt?">
    Một lỗi cực kỳ phổ biến khi dùng JWT cho web app là lưu Access Token trong <code>localStorage</code> vì tiện gắn vào header <code>Authorization: Bearer</code>. Bất kỳ lỗ hổng <strong>XSS</strong> (Cross-Site Scripting) nào trên trang — kể cả từ một thư viện bên thứ ba — đều có thể đọc sạch <code>localStorage</code> và đánh cắp token. Trong khi đó, Session ID đặt trong cookie có cờ <code>HttpOnly</code>, <code>Secure</code> và <code>SameSite</code> không thể bị JavaScript đọc được (tất nhiên bạn cần cấu hình chống CSRF đi kèm). Dù JWT cũng đặt được vào cookie <code>HttpOnly</code>, trên thực tế quy trình mặc định của Session thường ít khiến dev mắc lỗi storage hơn.
  </Accordion>
  <Accordion title="3. Nếu cụm Redis Auth bị sập hẳn (không phải chỉ eviction), hệ thống nên chọn fail-open hay fail-closed?">
    Với xác thực đăng nhập, câu trả lời mặc định trong bảo mật là <strong>fail-closed</strong> (trả lỗi <code>503 Service Unavailable</code> hoặc từ chối truy cập thay vì cho qua bừa). Nếu dùng mô hình <strong>Cache-Aside</strong> như mục 8 và Redis chết tạm thời, bạn có thể fallback đọc thẳng từ database với circuit breaker / rate limit bảo vệ DB để hệ thống vẫn sống trong trạng thái giảm tải, tuyệt đối không bỏ qua bước kiểm tra <code>status</code> và <code>tokenVersion</code>.
  </Accordion>
  <Accordion title="4. Nếu tôi dùng Access Token 15 phút + Refresh Token, làm sao phát hiện Refresh Token bị đánh cắp?">
    Hãy áp dụng <strong>Refresh Token Rotation kèm Reuse Detection</strong>: mỗi lần client dùng Refresh Token A để đổi lấy Access Token mới, server phát ra Refresh Token B mới và đánh dấu A là đã sử dụng. Nếu sau đó có ai đó tiếp tục gửi lại Refresh Token A (dấu hiệu bị đánh cắp và dùng lại), server lập tức thu hồi toàn bộ chuỗi Refresh Token (token family) của phiên đó và buộc user đăng nhập lại.
  </Accordion>
</Accordions>

---

## 11. Nguyên tắc chốt và bài đọc tiếp

Nếu cần gói gọn toàn bộ chủ đề này thành 4 câu dễ nhớ trước khi bước vào phòng phỏng vấn:

1. **Đừng chọn JWT vì micro-benchmark "nhanh hơn 20 lần":** chênh lệch ~1 ms hiếm khi đáng kể so với chi phí mất khả năng thu hồi tức thì.
2. **Đang check Redis blacklist/active list trên 100% request JWT → chuyển sang Session:** bạn đã mất sạch stateless mà còn gánh thêm độ phức tạp của JWT.
3. **Hiểu rõ Failure Mode:** Session (allowlist) là **fail-closed**, còn JWT Blacklist (denylist) là **fail-open** — đừng bao giờ đặt dữ liệu auth trên Redis đang chạy `allkeys-lru`.
4. **Dùng JWT đúng chỗ:** Access ngắn + Refresh ở store (khi chấp nhận cửa sổ thu hồi), SSO/OAuth2/OIDC xuyên hệ thống, Microservices nội bộ sau BFF, hoặc JWT nhẹ kết hợp **Redis Cache-Aside** kẹp `status` + `tokenVersion` cho quyền và config động.

<Cards>
  <Card
    title="Session vs Token — Deep Dive"
    href="/fundamentals/session-vs-token/"
    description="So sánh chi tiết hai triết lý stateful và stateless ở mức cơ chế và chi phí bộ nhớ."
  />
  <Card
    title="Revocation & Logout"
    href="/lifecycle/revocation-and-logout/"
    description="4 chiến lược thu hồi JWT từ TTL ngắn đến denylist jti, valid_after và tokenVersion."
  />
  <Card
    title="Blacklist vs Whitelist"
    href="/lifecycle/blacklist-whitelist/"
    description="Mổ xẻ chi phí bộ nhớ giữa denylist cho Access Token và allowlist cho Refresh Token."
  />
  <Card
    title="Access Token vs Refresh Token"
    href="/lifecycle/access-token-vs-refresh-token/"
    description="Cơ chế Refresh Token Rotation và Reuse Detection để phát hiện token bị đánh cắp."
  />
</Cards>
