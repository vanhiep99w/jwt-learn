---
title: "Chữ ký số (Digital Signature) — Deep Dive"
description: "Nền tảng của mọi bảo mật JWT: chữ ký số là gì, vì sao KHÔNG phải mã hoá, cách ký/verify từng bước với hash + HMAC/RSA, vì sao đổi 1 bit làm chữ ký bét, tamper-evident vs tamper-proof, non-repudiation, và vì sao chữ ký là thứ duy nhất giữ token không bị giả. Kèm ví dụ tính tay với số nhỏ, code Node.js thuần, và anti-patterns."
---

## Mục lục

- [Chữ ký số bảo vệ điều gì — và không bảo vệ điều gì](#1-chữ-ký-số-bảo-vệ-điều-gì--và-không-bảo-vệ-điều-gì)
- [Chữ ký số giải quyết bài toán nào](#2-chữ-ký-số-giải-quyết-bài-toán-nào)
- [Ba thuộc tính an ninh mà chữ ký phải đảm bảo](#3-ba-thuộc-tính-an-ninh-mà-chữ-ký-phải-đảm-bảo)
- [Hash function — viên gạch đầu tiên](#4-hash-function--viên-gạch-đầu-tiên)
- [Ký bằng HMAC (đối xứng) — bước chốt](#5-ký-bằng-hmac-đối-xứng--bước-chốt)
- [Ký bằng RSA (bất đối xứng) — verify công khai](#6-ký-bằng-rsa-bất-đối-xứng--verify-công-khai)
- [Mổ một token thật byte-cập-byte](#7-mổ-một-token-thật-byte-cập-byte)
- [Vì sao đổi 1 bit làm chữ ký bét — hiệu ứng avalanche](#8-vì-sao-đổi-1-bit-làm-chữ-ký-bét--hiệu-ứng-avalanche)
- [Tamper-evident KHÔNG phải tamper-proof](#9-tamper-evident-không-phải-tamper-proof)
- [Non-repudiation — ai cũng có thể ký, hay chỉ một người?](#10-non-repudiation--ai-cũng-có-thể-ký-hay-chỉ-một-người)
- [Chữ ký vs MAC vs Mã hoá — bảng phân biệt cuối cùng](#11-chữ-ký-vs-mac-vs-mã-hoá--bảng-phân-biệt-cuối-cùng)
- [Code thực chiến — ký/verify với crypto thuần](#12-code-thực-chiến--kýverify-với-crypto-thuần)
- [Anti-patterns cần tránh](#13-anti-patterns-cần-tránh)
- [Tóm tắt — Cheat sheet](#14-tóm-tắt--cheat-sheet)

---

## 1. Chữ ký số bảo vệ điều gì — và không bảo vệ điều gì

Trước khi đi vào hash hay thuật toán, cần gỡ ngay hiểu lầm phổ biến nhất: **chữ ký JWT không mã hoá gì cả.**

Payload của JWT chỉ là JSON được base64url — ai chặn được token cũng đọc được nội dung bằng mắt thường (bỏ vào jwt.io là thấy). Vậy chữ ký — phần thứ ba ở cuối token — tồn tại để làm gì? Chỉ để trả lời đúng **một** câu hỏi: *"token này có đúng do người giữ khóa tạo ra, và chưa bị sửa một bit nào không?"* Nói cách khác, chữ ký bảo vệ hai thứ: **toàn vẹn** (nội dung không bị xáo trộn) và **nguồn gốc** (do đúng server phát). Còn **bí mật** thì nó không đụng tới.

Thử nhanh để thấy ranh giới đó. Lấy một token đang dùng tốt, decode payload ra `{"sub":"user-42","role":"user"}`, đổi `user` thành `admin`, base64url lại rồi gửi lên server:

```text
401 Unauthorized — invalid signature
```

Chỉ đổi **đúng một từ** trong phần ai cũng đọc được, server phát hiện ngay — vì chữ ký được tính từ **chính xác từng byte** của header và payload, đổi 1 bit là hash đổi hoàn toàn → chữ ký không khớp. Bạn *đọc* được payload, nhưng *sửa* thì không qua mặt được ai. Cùng một thí nghiệm mà nếu server quên kiểm chữ ký (hoặc bị lừa nhận `alg: none`) thì token giả lọt — đó là lỗi ở phía server, không phải JWT "không an toàn".

> [!IMPORTANT]
> Chữ ký JWT bảo vệ **toàn vẹn & nguồn gốc**, KHÔNG bảo vệ **bí mật**. Hiểu sai điều này dẫn tới hai lỗi chết người: (1) nhét secret/PII vào payload tưởng được giấu, (2) tin payload mà chưa verify chữ ký. Toàn bộ niềm tin vào một JWT nằm ở đúng chuỗi chữ ký ở cuối token — bỏ qua nó, JWT tụt từ "chống giả" xuống "tệ hơn cả cookie thường", vì payload client đọc được nên client cũng biết đường sửa.

Doc này mổ chữ ký số từ viên gạch (hash) tới chữ ký hoàn chỉnh (HMAC, RSA/ECDSA), để bạn hiểu vì sao đúng vài chục byte cuối của token lại giữ cho cả payload đứng vững.

---

## 2. Chữ ký số giải quyết bài toán nào

Đặt câu hỏi gốc: nếu JWT chỉ là JSON đóng gói, sao không gửi JSON thường đi? Vì JSON thường **bất cứ ai trên đường truyền cũng sửa được** — proxy, gateway, browser extension, kẻ tấn công middling — và server không cách nào biết token đã bị xáo trộn.

Chữ ký số giải đúng ba bài toán mà JSON thường bất lực:

| Câu hỏi | JSON chưa ký | JWS |
| --- | --- | --- |
| Đọc nội dung? | Có | Có; payload chỉ Base64URL |
| Phát hiện sửa? | Không tự phát hiện | Có, nếu verify bằng khóa và policy tin cậy |
| Xác minh bên phát hành? | Không | Theo khóa gắn với issuer và claims được kiểm |

Cột bên phải chính là chữ ký số mang lại. Ba khả năng đó — **toàn vẹn, xác thực nguồn, không thể chối bỏ** — là ba thuộc tính an ninh cốt lõi, mổ ở §3.

```d2 title="Chữ ký bảo vệ tính toàn vẹn, không giấu payload"
direction: right
issuer: Issuer ký JWS bằng khóa ký
token: JWS chứa header, payload và chữ ký
api: API verify bằng khóa đã cấu hình
check: Chữ ký khớp? {shape: diamond}
claims: Tiếp tục kiểm claims
reject: Từ chối token
issuer -> token -> api -> check
check -> claims: Có
check -> reject: Không
```

Hộp công khai `JSON` đi trên đường truyền rõ ràng — chữ ký `sig` không giấu nội dung, nó chỉ **chứng minh nội dung không bị ai đụng và do đúng người phát**. Đây là điểm người mới hay nhầm: chữ ký không che giấu, nó *chống giả*.

> [!NOTE]
> Nếu bạn cần **giấu** nội dung (không cho ai đọc payload), đó là việc của **mã hoá (JWE)**, không phải chữ ký (JWS). JWT hằng ngày là JWS — ký, đọc được. Xem [JWE — Token mã hoá](/cryptography/jwe-encrypted-token/) và [Encoding vs Encryption](/fundamentals/encoding-vs-encryption/) để tránh nhầm hai khái niệm nền tảng này.

---

## 3. Ba thuộc tính an ninh mà chữ ký phải đảm bảo

Một chữ ký số "đúng" phải thoả mãn cả ba. JWT bỏ sót bất kỳ cái nào cũng sập.

| Thuộc tính | Tiếng Anh | Nghĩa | JWT đạt bằng cách nào |
|---|---|---|---|
| **Toàn vẹn** | Integrity | Token không bị sửa trên đường truyền. Sửa 1 bit → phát hiện. | Chữ ký là HMAC/RSA/ECDSA trên `header.payload` |
| **Xác thực nguồn** | Authenticity | Token do đúng server phát, không phải kẻ lạ giả. | Verify cần khóa đúng — kẻ lạ không có khóa để ký khớp |
| **Không thể chối bỏ** | Non-repudiation | Server phát không thể nói "token này không phải tôi ký". | Mới thật sự đạt với **bất đối xứng** (RSA/ECDSA) — xem §10 |

- **Integrity:** dữ liệu còn nguyên không?
- **Authenticity:** khóa xác minh có thuộc issuer tin cậy không?
- **Confidentiality:** người ngoài có đọc được không? Chữ ký không cung cấp thuộc tính này.

> [!IMPORTANT]
> Khi nghe "JWT có chữ ký nên an toàn", hãy hỏi ngược: **an toàn theo thuộc tính nào?** Với HMAC, bạn có toàn vẹn + xác thực (đủ cho phần lớn auth nội bộ), nhưng không có non-repudiation (vì cả hai bên giữ cùng một secret). Với RSA/ECDSA bạn có cả ba — đó là lý do các IdP công khai (Auth0, Google, Keycloak) dùng bất đối xứng cho `id_token`. Chi tiết mô hình tin cậy từng thuật toán ở [HMAC vs RSA vs ECDSA — Deep Dive](/cryptography/hmac-vs-rsa-vs-ecdsa/).

---

## 4. Hash function — viên gạch đầu tiên

Trước khi có chữ ký, cần hiểu **hash** — vì mọi chữ ký đều bắt đầu bằng việc băm nội dung.

Hash function mật mã (SHA-256, SHA-3...) nhận đầu vào **bất kỳ độ dài**, xuất ra một **chuỗi cố định độ dài** (256 bit = 32 byte cho SHA-256), với ba tính chất:

| Đầu vào UTF-8 | SHA-256 (hex) |
| --- | --- |
| `hello` | `2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824` |
| `Hello` | `185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969` |

Ba tính chất mật yếu của hash:

- **Xác định:** cùng đầu vào cho cùng hash.
- **Một chiều:** không khả thi để tìm ngược đầu vào chỉ từ hash.
- **Chống va chạm:** không khả thi để chủ động tìm hai đầu vào khác nhau có cùng hash.

Thay đổi nhỏ ở đầu vào thường làm hash thay đổi nhiều bit (hiệu ứng avalanche). Khi xác minh JWS, verifier phải dùng chính signing input nhận được; xem §8.

> [!NOTE]
> Hash **một mình** chưa phải chữ ký. Bất cứ ai cũng có thể tính `SHA-256(payload)` — nên một hash trần không chứng minh được ai phát hành (kẻ tấn công sửa payload, tự tính hash mới, dán vào — server tưởng nguyên). Hash chỉ trở thành chữ ký khi **kết hợp với một bí mật (key)** — đó là bước kế tiếp.

---

## 5. Ký bằng HMAC (đối xứng) — bước chốt

HMAC (Hash-based Message Authentication Code) = hash **có trộn thêm một bí mật**. Cái bí mật này biến hash thường thành "hash mà chỉ ai có bí mật mới tính được".

HS256 dùng HMAC-SHA256 trên signing input, với shared secret `K`. Kết quả là MAC 32 byte; JWS Base64URL-encode các byte đó thành phần thứ ba. Dùng thư viện JOSE thay vì tự triển khai HMAC hoặc format token.

### Ví dụ tính tay (số nhỏ, để hiểu cơ chế)

Giả sử (đơn giản hoá cực) hash là "cộng ASCII mod 10", và secret `K = 7`:

Ví dụ đồ chơi: tổng mã ASCII của `role=user` là 942; `(7 + 942) mod 10 = 9`. Phép cộng này **không phải HMAC** và không an toàn; chỉ minh họa việc bên gửi và bên nhận cùng dùng một giá trị `K` để tính lại kết quả.

HMAC thực tế dùng cấu trúc hai lớp băm và key pads. Điểm cần nhớ: hash không khóa ai cũng tính được; tạo MAC hợp lệ cần biết khóa bí mật.

### Trong JWT, chữ ký trông thế nào

Một JWS dùng HS256 có phần thứ ba `BASE64URL(HMAC-SHA256(K, header.payload))`. Header và payload trong biểu thức là hai phần đã encode, không phải JSON parse lại.

Chữ ký HMAC-SHA256 luôn dài đúng **43 ký tự** (32 byte → base64url). Đó là "dấu vân tay" của cả header + payload dưới secret K.

> [!IMPORTANT]
> Chữ ký chỉ tính trên `header + "." + payload` — **không bao gồm** dấu chấm thứ hai, không bao gồm chính chữ ký. Sửa bất kỳ byte nào trong phần `header.payload` (kể cả sửa 1 dấu phẩy trong JSON, đổi `alg`, thêm claim) → hash thay đổi → chữ ký cũ không khớp. Đó là toàn bộ cơ chế chống sửa của JWT.

---

## 6. Ký bằng RSA (bất đối xứng) — verify công khai

HMAC có một hạn chế kiến trúc: **người verify cũng cần bí mật K**, nghĩa là cũng có thể ký. Khi nhiều service cùng verify, secret K phải phát khắp nơi → bề mặt bị lộ nhân lên.

RSA tách hai vai trò: **private key** (chỉ để ký, giữ kín) và **public key** (ai cũng có, chỉ để verify). Kẻ có public key **không thể** ký.

```d2 title="Private key ở issuer; resource server chỉ cần public key"
direction: right
issuer: Auth Server giữ private key
jwt: JWS ký bằng RS256
api: Resource Server giữ public key tin cậy
issuer -> jwt: Ký trên signing input
jwt -> api: Nhận và kiểm chữ ký
```

### Cơ chế (đơn giản hoá)

RSA dựa vào toán lũy thừa modulo với số cực lớn. Tinh giản với số nhỏ (chỉ để thấy hình dáng):

```text
Giả sử n = 33 (= 3 × 11), public exponent e = 3, private d = 7.
  Ký:     sig = message^d  mod n  = message^7 mod 33
  Verify: sig^e mod n     == message   (vì (m^d)^e = m^(d·e) = m^1 mod n)
```

Toán thật dùng `n` ~ 2048 bit (RSA-2048), `d`/`e` được sinh từ hai số nguyên tố khổng lồ, bài toán "từ public key suy ra private key" tương đương **phân tích một số 2048-bit ra thừa số nguyên tố** — việc máy tính hiện tại không kham nổi trong thời gian hữu ích. Đó là chỗ niềm tin RSA nằm.

### Kết quả trong JWT

| Thuật toán | Độ dài chữ ký thô | Ký tự Base64URL |
| --- | --- | --- |
| HS256 | 32 byte | 43 |
| RS256 (RSA-2048) | 256 byte | 342 |
| ES256 | 64 byte | 86 |

> [!TIP]
> Khi có nhiều service verify token (microservices), **chọn bất đối xứng**: auth server giữ private key, các service tải public key từ JWKS endpoint để verify (xem [JWK & JWKS — Deep Dive](/cryptography/jwk-and-jwks/)). Một service bị xâm nhập chỉ lộ public key → vô hại, không thể giả token. Với HMAC, một service lộ là cả cụm sập vì secret chia sẻ.

---

## 7. Mổ một token thật byte-cập-byte

Đây là một JWT thật (RS256), tách từng phần để thấy chữ ký nằm đâu:

Trong RS256, protected header có thể chứa `{"typ":"JWT","alg":"RS256","kid":"rot-2024"}`. Decode chỉ đọc metadata. Chữ ký liên kết chính xác hai phần Base64URL với khóa RSA tin cậy; verifier không lấy độ tin cậy từ `kid` hoặc `alg` tự khai.

Quy trình verify ở server (theo đúng chuẩn JWT):

```d2 title="Kiểm chữ ký và claims là hai cửa riêng"
direction: down
request: Request có Bearer token
header: Đọc alg và kid chưa được tin cậy
key: Chọn khóa từ nguồn JWKS đã cấu hình
check: Chữ ký hợp lệ? {shape: diamond}
claims: Claims thỏa policy? {shape: diamond}
authz: Tiếp tục kiểm quyền
reject: 401 Unauthorized
request -> header -> key -> check
check -> claims: Có
claims -> authz: Có
check -> reject: Không
claims -> reject: Không
```

> [!WARNING]
> Bước "đọc `alg` từ header để chọn thuật toán verify" là **điểm nguy hiểm nhất**. Nếu server tin mù `alg` từ header, kẻ tấn công set `alg: none` (không ký) hoặc `alg: HS256` (khi server thực ra dùng RSA → nhầm public key thành HMAC secret) → giả token. Luôn **allowlist `alg` phía server**, xem [Algorithm Confusion — Deep Dive](/security/algorithm-confusion/).

---

## 8. Vì sao đổi 1 bit làm chữ ký bét — hiệu ứng avalanche

Sửa một ký tự trong payload JWT, chữ ký cũ **chắc chắn** không khớp. Hiệu ứng này gọi là **avalanche** — "lở tuyết" — của hàm băm mật mã.

| Đầu vào UTF-8 | SHA-256 (hex) |
| --- | --- |
| `{"role":"user"}` | `6b3061507ef8cc2ca95320f790a9f9ccb3c850ae081df4b6f6e56e40d57203e4` |
| `{"role":"admin"}` | `78f00e6526ea513465c83fdfe6eb9a999a3f405cb023ddfabc26a2f24c8cb148` |

Hệ quả thực tế: **không tồn tại** "sửa token một chút cho chữ ký vẫn khớp". Hai khả năng duy nhất:

Giữ nguyên chữ ký nhưng thay payload thì verifier không còn xác minh được signing input. Nếu verifier không kiểm chữ ký, hash minh họa ở trên không tự bảo vệ token.

Đây là lý do chữ ký số gọi là **tamper-evident** (làm sai thì phát hiện được), chứ không phải tamper-proof (ngăn không cho đụng — trên đường truyền ai cũng đụng được, vấn đề là server sẽ biết).

> [!NOTE]
> Avalanche cũng đúng với HMAC và RSA: HMAC băm hai lần (đều avalanche), RSA lũy thừa modulo trên số 2048-bit cũng khuếch đại mọi thay đổi. Cùng cơ chế: sửa 1 bit → chữ ký khác hoàn toàn → không thể "đụng nhẹ" mà lọt.

---

## 9. Tamper-evident KHÔNG phải tamper-proof

Phân biệt này thường bị nhầm, và nhầm thì thiết kế sai:

| Thuộc tính | Nghĩa trong JWS |
| --- | --- |
| Tamper-evident | Có thể sửa chuỗi; verifier phát hiện chữ ký không khớp nếu không ký lại hợp lệ |
| Không tự chống sửa vật lý | JWS không ngăn ai đó thay bytes trên đường truyền; HTTPS vẫn cần thiết |

Hệ quả cho thiết kế:

- **TLS vẫn bắt buộc** — chữ ký chống sửa token, nhưng không chống *đọc* (ai middling HTTP nếu chưa có TLS vẫn đọc được payload). TLS che giấu, chữ ký chống sửa: hai lớp, bổ sung nhau.
- **Lưu trữ client cũng vậy** — lưu JWT trong localStorage không "tamper-proof" (JS nào cũng sửa được); nhưng client có sửa cũng vô hại vì **server sẽ reject** nếu chữ ký không khớp. Vấn đề thực sự của localStorage là XSS *đánh cắp* token (xem [Secure Storage](/security/secure-storage/)), không phải sửa.

> [!IMPORTANT]
> Đừng nghĩ "JWT có chữ ký nên client không sửa được". Client **sửa được thoải mái** — điều đúng phải nói là "client sửa thì server sẽ phát hiện và reject". Câu nói chính xác hơn, dễ nhớ: **JWT chống giả, không chống đọc và không chống lấy cắp**.

---

## 10. Non-repudiation — ai cũng có thể ký, hay chỉ một người?

Thuộc tính thứ ba (non-repudiation = "không thể chối bỏ") là chỗ HMAC và RSA/ECDSA **khác nhau hẳn** về mô hình tin cậy.

| Họ thuật toán | Ai có thể tạo chữ ký hoặc MAC? |
| --- | --- |
| HMAC | Mọi bên biết shared secret, kể cả verifier |
| RSA/ECDSA | Chỉ bên có private key; bên giữ public key chỉ verify |

Bảng so sánh mô hình tin cậy:

| | HMAC (HS256) | RSA/ECDSA (RS256/ES256) |
|---|---|---|
| Ai có thể ký token hợp lệ? | **Bất kỳ ai giữ K** (thường là nhiều bên) | **Chỉ một bên** giữ private key |
| Bề mặt lộ khóa | Mỗi bản sao K là một điểm lộ | Chỉ 1 nơi giữ private key |
| Non-repudiation | ❌ Không | ✓ Có |
| Phù hợp khi | Một bên vừa ký vừa verify (monolith) | Nhiều bên verify, một bên ký (microservices, IdP) |

> [!TIP]
> Cho auth nội bộ một monolith, **HMAC đủ** (đơn giản, nhanh). Cho IdP công khai (Auth0, Google, Keycloak) hoặc microservices với nhiều verifier, **bất đối xứng là bắt buộc** — vừa giảm bề mặt lộ, vừa có non-repudiation cho audit. Quyết định chọn thuật toán là quyết định kiến trúc, không phải "thích cái nào nhanh hơn" — xem [HMAC vs RSA vs ECDSA — Deep Dive](/cryptography/hmac-vs-rsa-vs-ecdsa/).

---

## 11. Chữ ký vs MAC vs Mã hoá — bảng phân biệt cuối cùng

Ba khái niệm hay bị trộn. Phân biệt một lần cho rõ:

| Kỹ thuật | Giấu nội dung? | Xác minh tính toàn vẹn và nguồn? |
| --- | --- | --- |
| Hash không khóa (SHA-256) | Không | Chỉ so khớp dữ liệu nếu đã có digest tin cậy |
| MAC (HMAC) | Không | Có, trong nhóm giữ cùng bí mật |
| Chữ ký (RSA/ECDSA) | Không | Có, nếu public key đã được tin cậy |
| AEAD (AES-GCM) | Có | Kiểm tính toàn vẹn theo khóa mã hóa; không thay thế mọi vai trò của chữ ký |

- **HS256:** dùng MAC với shared secret.
- **RS256/ES256:** dùng chữ ký bất đối xứng.
- **JWE:** dùng khi cần bảo mật nội dung; đó không phải mục đích của JWS.

> [!IMPORTANT]
> Câu hỏi phổ biến nhất: **"JWT có mã hoá không?"** Đáp: KHÔNG — JWT bạn dùng hằng ngày (JWS) chỉ **ký**, payload đọc được bằng base64url. Muốn **mã hoá** phải dùng JWE (5 phần thay vì 3). Nhầm hai cái này dẫn đến đặt secret vào payload → lộ ngay. Chi tiết ở [JWE — Token mã hoá](/cryptography/jwe-encrypted-token/) và [Encoding vs Encryption](/fundamentals/encoding-vs-encryption/).

---

## 12. Code thực chiến — ký/verify với crypto thuần

Ví dụ Node.js thuần (không thư viện JWT), để thấy cơ chế bên trong rõ ràng. Code production nên dùng `jose` hoặc `jsonwebtoken` — không tự viết crypto.

```javascript
import { createHmac, timingSafeEqual } from 'node:crypto';

// ─── HMAC-SHA256 ký/verify "từ tay" ─────────────────────────────────────
const SECRET = process.env.JWT_SECRET; // 32+ byte ngẫu nhiên, giữ tuyệt mật

function base64url(buf) {
  return Buffer.from(buf).toString('base64url');
}

// KÝ: trả về JWT dạng HS256
function sign(payload, secret = SECRET) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const encHeader = base64url(JSON.stringify(header));
  const encPayload = base64url(JSON.stringify(payload));
  const data = `${encHeader}.${encPayload}`;
  const sig = createHmac('sha256', secret).update(data).digest(); // 32 byte
  return `${data}.${base64url(sig)}`;
}

// VERIFY: kiểm chữ ký + exp
function verify(token, secret = SECRET) {
  const [encHeader, encPayload, sig] = token.split('.');
  if (!encHeader || !encPayload || !sig) throw new Error('malformed');

  // 1) Tính lại chữ ký trên phần header.payload nhận được
  const data = `${encHeader}.${encPayload}`;
  const expected = createHmac('sha256', secret).update(data).digest();

  // 2) So sánh hằng-số-thời-gian (chống timing attack)
  const got = Buffer.from(sig, 'base64url');
  if (got.length !== expected.length || !timingSafeEqual(got, expected)) {
    throw new Error('invalid signature'); // ← token bị sửa hoặc giả
  }

  // 3) Kiểm exp (chữ ký khớp chưa đủ — token có thể đã hết hạn)
  const payload = JSON.parse(Buffer.from(encPayload, 'base64url'));
  if (payload.exp && Date.now() / 1000 > payload.exp) {
    throw new Error('expired');
  }
  return payload;
}

// ─── Dùng thử ────────────────────────────────────────────────────────────
const token = sign({ sub: 'user-42', role: 'user', exp: 1735689600 });
console.log(token);
// → eyJhbGciOi...eyJzdWIi...5LWmsrJQ

console.log(verify(token)); // { sub: 'user-42', role: 'user', exp: 1735689600 }

// ─── Sửa payload rồi ghép lại ─────────────────────────────────────────────
const tampered = token.replace('dXNlcg', 'YWRtaW4'); // 'user' → 'admin' trong base64
try { verify(tampered); }
catch (e) { console.log(e.message); } // → 'invalid signature' ← avalanche đã làm việc
```

```typescript
// Production với thư viện jose (bất đối xứng RS256, recommended)
import { SignJWT, jwtVerify, importPKCS8, importSPKI } from 'jose';

// Auth server: ký bằng private key
const privateKey = await importPKCS8(process.env.JWT_PRIVATE_KEY, 'RS256');
const token = await new SignJWT({ sub: 'user-42', role: 'user' })
  .setProtectedHeader({ alg: 'RS256', kid: 'rot-2024' })
  .setExpirationTime('15m')
  .setIssuer('https://auth.example.com')
  .setAudience('api.example.com')
  .sign(privateKey);

// Resource server: verify bằng public key (lấy từ JWKS)
const publicKey = await importSPKI(process.env.JWT_PUBLIC_KEY, 'RS256');
const { payload } = await jwtVerify(token, publicKey, {
  issuer: 'https://auth.example.com',   // allowlist các claim quan trọng
  audience: 'api.example.com',
});
```

> [!WARNING]
> Ba điểm dễ chết trong code verify:
> 1. **So sánh chữ ký bằng `===`** → timing attack. Dùng `timingSafeEqual` (hoặc thư viện tự làm).
> 2. **Tin `alg` từ header** → cho phép `alg: none`. Allowlist `alg` ở code verify.
> 3. **Quên kiểm `exp`/`aud`/`iss` sau khi chữ ký khớp** → token hợp lệ nhưng sai ngữ cảnh vẫn lọt. Verify chữ ký chỉ là bước đầu — xem [Token Validation Flow](/internals/token-validation-flow/).

---

## 13. Anti-patterns cần tránh

| Anti-pattern | Hậu quả | Thay bằng |
|---|---|---|
| Server không verify chữ ký, tin payload | Giả mạo `role: admin` → chiếm tài khoản | Luôn verify + kiểm exp/aud/iss |
| Chấp nhận `alg: none` (hoặc mù theo header) | Kẻ tấn công bỏ chữ ký, token vẫn lọt | Allowlist `alg` phía verifier |
| So sánh chữ ký bằng `===` / `Buffer.compare` | Timing attack rò thông tin | `timingSafeEqual` hoặc thư viện |
| Đặt secret HMAC ngắn / dễ đoán | Brute-force chữ ký → giả token | Secret ≥ 32 byte ngẫu nhiên; rotate (xem Key Rotation) |
| Dùng HMAC khi nhiều service verify | Secret phát khắp → bề mặt lộ nhân lên | RSA/ECDSA + JWKS cho verifier nhiều |
| Coi payload là "đã mã hoá" | Đặt secret/PII vào → lộ ngay | Hiểu JWS chỉ ký; cần giấu → JWE |
| Verify song song cho mọi request mà không cache JWKS | Mỗi request tải public key → chậm | Cache JWKS theo `kid` + TTL, xem JWK & JWKS |
| Verification pass nhưng bỏ qua `exp` | Token đã hết hạn vẫn dùng được | Verify xong luôn kiểm time-based claims |

---

## 14. Tóm tắt — Cheat sheet

- Ký trên `BASE64URL(header) + "." + BASE64URL(payload)`; không serialize lại khi verify.
- Dùng khóa và allowlist thuật toán từ cấu hình tin cậy.
- Chữ ký đúng vẫn cần kiểm issuer, audience, thời hạn và quyền.

```
5 ĐIỂM GHIM:
   ① Chữ ký = hash + key. Hash trần ai cũng tính → KHÔNG phải chữ ký.
   ② Payload JWT đọc được (base64url). Chữ ký KHÔNG giấu nội dung.
   ③ Sửa 1 ký tự payload → chữ ký bét (avalanche) → không "sửa nhẹ" được.
   ④ Server PHẢI verify chữ ký + allowlist alg + kiểm exp/aud/iss.
   ⑤ HMAC đủ cho monolith; bất đối xứng cho phân tán / IdP công khai.
```

> [!NOTE]
> Doc này là nền: từ đây rẽ sang [HMAC vs RSA vs ECDSA](/cryptography/hmac-vs-rsa-vs-ecdsa/) (mổ số học từng thuật toán), [JWK & JWKS](/cryptography/jwk-and-jwks/) (phát public key), [Key Rotation](/cryptography/key-rotation/) (xoay khóa không downtime), [JWE](/cryptography/jwe-encrypted-token/) (khi cần mã hoá thay vì ký). Thuộc tính toàn vẹn của chữ ký được dùng ở [Token Validation Flow](/internals/token-validation-flow/); lỗ hổng "tin alg" mổ ở [Algorithm Confusion](/security/algorithm-confusion/).
