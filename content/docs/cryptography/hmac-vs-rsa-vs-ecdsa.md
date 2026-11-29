---
title: "HMAC vs RSA vs ECDSA — Deep Dive"
description: "Mổ xẻ ba họ thuật toán ký JWT — HMAC (đối xứng), RSA và ECDSA/EdDSA (bất đối xứng): mô hình tin cậy, ví dụ ký/verify tính TAY bằng số nhỏ, nội tại sinh khóa & vì sao bài toán nền khó, kích thước/hiệu năng (ops/sec), side-channel theo từng thuật toán, và cây quyết định chọn HS256/RS256/ES256/PS256/EdDSA. Kèm code Node.js thuần và anti-patterns."
---

## Mục lục

- [Khi nào HS256 đủ, khi nào nó thành nợ kỹ thuật](#1-khi-nào-hs256-đủ-khi-nào-nó-thành-nợ-kỹ-thuật)
- [Hai thế giới: bí mật chung vs cặp khóa](#2-hai-thế-giới-bí-mật-chung-vs-cặp-khóa)
- [HMAC — một bí mật, cả hai đầu cùng giữ](#3-hmac--một-bí-mật-cả-hai-đầu-cùng-giữ)
- [RSA — mổ ruột bằng số nhỏ tính tay](#4-rsa--mổ-ruột-bằng-số-nhỏ-tính-tay)
- [ECDSA & EdDSA — đường cong elliptic, khóa nhỏ](#5-ecdsa--eddsa--đường-cong-elliptic-khóa-nhỏ)
- [Độ an toàn tương đương — vì sao 256-bit EC ≈ 3072-bit RSA](#6-độ-an-toàn-tương-đương--vì-sao-256-bit-ec--3072-bit-rsa)
- [Kích thước & hiệu năng — số thực tế (ops/sec, byte)](#7-kích-thước--hiệu-năng--số-thực-tế-opssec-byte)
- [Side-channel — cùng thuật toán, rò khóa theo cách khác nhau](#8-side-channel--cùng-thuật-toán-rò-khóa-theo-cách-khác-nhau)
- [Bảng so sánh tổng hợp](#9-bảng-so-sánh-tổng-hợp)
- [Cây quyết định — chọn thuật toán nào](#10-cây-quyết-định--chọn-thuật-toán-nào)
- [Code thực chiến — ký/verify "từ tay" với crypto thuần](#11-code-thực-chiến--kýverify-từ-tay-với-crypto-thuần)
- [Anti-patterns cần tránh](#12-anti-patterns-cần-tránh)
- [Tóm tắt — Cheat sheet](#13-tóm-tắt--cheat-sheet)

---

## 1. Khi nào HS256 đủ, khi nào nó thành nợ kỹ thuật

Một monolith duy nhất phát hành và verify token bằng `HS256` — chạy hoàn hảo nhiều năm. Một biến môi trường `JWT_SECRET`, ký bằng nó, verify bằng nó. Đơn giản, nhanh, không có gì để chê.

Rồi đội tách monolith thành 8 microservice. Giờ cả 8 service đều cần *verify* token. Theo quán tính, secret `JWT_SECRET` được copy vào cả 8 service để chúng tự verify.

Nếu nhiều service dùng chung một `JWT_SECRET`, mỗi service giữ secret đều có khả năng ký token. Với bất đối xứng, tách private key ở issuer và chỉ phân phối public key tới verifier.

Vấn đề lộ ra ngay: với HMAC, **khóa verify == khóa ký**. 8 service giữ secret nghĩa là 8 nơi có thể **giả** token. Service `email-svc` bị xâm nhập → kẻ tấn công lấy secret → tự ký token admin cho *mọi* service. Bề mặt tấn công nhân lên 8 lần, và không thể biết service nào làm lộ.

> [!IMPORTANT]
> Đây chính là ranh giới quyết định giữa HMAC và RSA/ECDSA: **HMAC dùng một bí mật chung cho cả ký lẫn verify; RSA/ECDSA tách private key (chỉ để ký) khỏi public key (ai verify cũng được mà không thể ký).** Chọn sai họ thuật toán không làm token "kém an toàn về toán học" — nó làm **mô hình phân phối khóa** sai, và đó mới là thứ sập trong thực tế.

Doc này mổ xẻ ba họ thuật toán *tới tận số học bên trong* (kèm ví dụ tính tay) để bạn chọn đúng theo *kiến trúc*, không theo quán tính.

---

## 2. Hai thế giới: bí mật chung vs cặp khóa

Mọi thuật toán ký JWT rơi vào đúng một trong hai thế giới:

```d2 title="Bên verify HMAC cũng giữ khóa có thể ký"
direction: down
hmac: Đối xứng — HMAC {
  issuer: Issuer giữ shared secret
  api: API cũng giữ shared secret
  issuer -> api: Token có MAC
}
asymmetric: Bất đối xứng — RSA / EC / EdDSA {
  issuer: Issuer giữ private key
  api: API chỉ cần public key
  issuer -> api: Token có chữ ký
}
```

Khác biệt cốt lõi chỉ nằm ở một câu: **người verify có ký lại được không?**

| | Đối xứng (HMAC) | Bất đối xứng (RSA/EC/EdDSA) |
|---|---|---|
| Khóa ký | secret K | private key (riêng) |
| Khóa verify | **cũng là** secret K | public key (công khai) |
| Verifier có thể giả token? | **CÓ** (có secret) | **KHÔNG** (chỉ có public key) |
| Bài toán nền | hàm băm 1 chiều (PRF) | factoring (RSA) / ECDLP (EC) |
| Hợp với | một bên vừa ký vừa verify | nhiều bên verify, một bên ký |

Toàn bộ phần còn lại của doc là chi tiết bên trong mỗi họ — nhưng nếu chỉ nhớ một điều, hãy nhớ cái bảng này.

---

## 3. HMAC — một bí mật, cả hai đầu cùng giữ

`HS256` = HMAC dùng SHA-256. Cơ chế HMAC (cấu trúc ipad/opad, hai vòng hash) đã mổ xẻ chi tiết trong [Chữ ký số JWT — Deep Dive](/internals/signature-deep-dive/). Ở đây ta nhìn nó dưới góc **vì sao an toàn** và **vận hành & tin cậy**.

```text
tag = HMAC-SHA256(K, SigningInput)
    = SHA256( (K⊕opad) ‖ SHA256( (K⊕ipad) ‖ SigningInput ) )
```

### 3.1. Vì sao phải hai vòng băm — không phải SHA256(K ‖ data)

Cách ngây thơ "băm secret nối message" — `SHA256(K ‖ message)` — **vỡ** trước **length-extension attack**. SHA-256 thuộc họ Merkle–Damgård: trạng thái nội bộ sau khi băm xong chính là output. Biết `SHA256(K ‖ m)` và độ dài, kẻ tấn công **nối thêm** dữ liệu và tính được `SHA256(K ‖ m ‖ padding ‖ m')` mà *không cần biết K*.

Dùng HMAC chuẩn thay cho phép băm tự chế `H(K || m)`. Hai lớp băm và các pad của HMAC là một phần của thiết kế, không bỏ hoặc đổi thứ tự.

Vòng ngoài (với `K⊕opad`) khiến output vòng trong không còn là "trạng thái có thể nối tiếp" → length-extension bị chặn. Đó là toàn bộ lý do HMAC có **hai** vòng.

### 3.2. HMAC là một PRF — nền tảng của an toàn

Về mặt hình thức, HMAC được chứng minh là **PRF (pseudo-random function)**: với ai không biết `K`, output `HMAC(K, ·)` không phân biệt được với ngẫu nhiên. Hệ quả trực tiếp cho JWT:

- Không biết K → không đoán được tag của một SigningInput mới (xác suất đoán đúng tag 256-bit ≈ 1/2²⁵⁶ — bất khả thi)
- Đổi 1 bit trong SigningInput → tag đổi ~50% số bit (avalanche)
- Không có "khóa công khai" để verifier dùng mà không ký được — vì chỉ có MỘT khóa

> [!NOTE]
> Sức mạnh HMAC đến từ **độ ngẫu nhiên của K**, không phải độ phức tạp thuật toán. HS256 với secret 6 ký tự kiểu mật khẩu → brute-force/dictionary ra trong vài giây bằng `hashcat`. HS256 với 32 byte từ CSPRNG → an toàn ngang 256-bit. Khác biệt nằm hoàn toàn ở entropy của K.

### 3.3. Ưu điểm

- **Nhanh nhất** trong cả ba họ — chỉ là hai vòng băm, không có số học modulo lớn. Cả ký lẫn verify đều ở mức micro-giây (xem §7).
- **Khóa gọn**: secret ngẫu nhiên ≥ 256 bit (32 byte) là đủ mạnh cho HS256.
- **Đơn giản**: không cần hạ tầng phân phối public key (JWKS), không quản lý cặp khóa, không lo nonce.

### 3.4. Nhược điểm — đều xoay quanh "bí mật chung"

HMAC phù hợp khi các bên ký và verify có cùng ranh giới tin cậy. Khi chỉ issuer được phép ký mà nhiều bên cần verify, ưu tiên khóa bất đối xứng.

- **Không tách được vai trò**: ai verify được thì cũng ký được.
- **Phân phối secret khó an toàn**: càng nhiều nơi giữ, càng dễ lộ; lộ một nơi là lộ tất cả.
- **Không hợp bên thứ ba**: không thể đưa secret cho đối tác để họ verify token của bạn (đưa = trao quyền giả token).

> [!TIP]
> HS256 là lựa chọn **đúng** khi cùng một dịch vụ (hoặc cùng một ranh giới tin cậy) vừa phát vừa verify token — ví dụ một monolith, hoặc auth service tự verify session của chính nó. Yêu cầu duy nhất: secret phải **ngẫu nhiên mạnh** (≥ 32 byte từ CSPRNG), không phải một câu mật khẩu đoán được.

---

## 4. RSA — mổ ruột bằng số nhỏ tính tay

`RS256` = RSASSA-PKCS1-v1_5 + SHA-256. `PS256` = RSASSA-PSS + SHA-256 (padding ngẫu nhiên, hiện đại hơn). Cả hai dùng chung cặp khóa RSA. Để *thấy* RSA hoạt động, ta dùng số nhỏ tính được bằng tay rồi suy ra trường hợp thật.

### 4.1. Sinh cặp khóa — từng bước với số nhỏ

| Bước (số đồ chơi) | Giá trị |
| --- | --- |
| Chọn số nguyên tố | `p = 61`, `q = 53` |
| Tính modulus | `n = p × q = 3233` |
| Tính totient | `φ(n) = 3120` |
| Chọn public exponent | `e = 17`, nguyên tố cùng nhau với `3120` |
| Tính private exponent | `d = 2753`, nghịch đảo của `17` modulo `3120` |

Bước 5 dùng **thuật toán Euclid mở rộng** để tìm `d`. Trace thật:

```text
modinv(17, 3120):  tìm d sao cho 17·d ≡ 1 (mod 3120)
   Euclid mở rộng chạy gcd(3120, 17) = 1  → tồn tại nghịch đảo
   → d = 2753     (kiểm: 17·2753 = 46801 = 15·3120 + 1 ✓)
```

> [!NOTE]
> Trong thực tế `p, q` mỗi số ~1024 bit (cho RSA-2048), `e = 65537` (số `0x10001`, nhị phân `10000000000000001` — chỉ 2 bit '1' nên verify rất nhanh). `d` là số ~2048 bit. Toàn bộ an toàn dựa vào: **biết `n` công khai, KHÔNG tính lại được `p, q`** (bài toán factoring) → không tính được `φ` → không tính được `d`.

### 4.2. Ký bằng tay — chữ ký là phép lũy thừa modulo

Bỏ qua padding (sẽ nói ở §4.5), bản chất ký RSA là: **chữ ký = (đại diện message)^d mod n**. Lấy message rút gọn `m = 65`:

```text
Ký:     s = mᵈ mod n = 65²⁷⁵³ mod 3233 = 588      ← dùng d (riêng)
Verify: m' = sᵉ mod n = 588¹⁷ mod 3233 = 65       ← dùng e (công khai)
        m' == m (65) ? → ĐÚNG → chữ ký hợp lệ
```

Tính `65²⁷⁵³ mod 3233` không nhân 2753 lần — dùng **bình phương-và-nhân (square-and-multiply)**, đọc `d = 2753 = 101011000001₂` từ trái sang:

```text
 bit  giá trị  thao tác        r (lũy tích mod 3233)
 ───  ───────  ──────────────  ─────────────────────
  1     1      r=r²·65          65
  0     0      r=r²            992
  1     1      r=r²·65        2488
  0     0      r=r²           2182
  1     1      r=r²·65         601
  1     1      r=r²·65          19
  0     0      r=r²            361
  0     0      r=r²           1001
  0     0      r=r²           3004
  0     0      r=r²            713
  0     0      r=r²            788
  1     1      r=r²·65         588   ← chữ ký s = 588
```

Chỉ **12 bước** (= số bit của d) thay vì 2753 phép nhân. Với RSA-2048, `d` có ~2048 bit → ~2048 phép bình phương số 2048-bit — đây chính là lý do **ký RSA chậm**.

### 4.3. Vì sao kẻ tấn công không giả được

Ví dụ modulus nhỏ chỉ để tính tay; với RSA sản xuất, dùng key size phù hợp policy, padding chuẩn và thư viện đã kiểm thử. Verify không chỉ là đối chiếu một phép lũy thừa trên message thô.

Nếu attacker giữ nguyên `s=588` nhưng đổi message thành `m*=66`: verify tính `588¹⁷ mod 3233 = 65 ≠ 66` → **reject**. Không có đường tắt nào ngoài factoring.

### 4.4. Đặc tính bất đối xứng "lệch": verify rẻ, ký đắt

| Thao tác | Số mũ |
| --- | --- |
| Verify | Public exponent thường là `65537`, có biểu diễn nhị phân thưa |
| Ký | Private exponent lớn; implementations có tối ưu như CRT |

Đo cả ký và verify. Nếu mỗi token được verify nhiều lần, công suất verify quan trọng hơn một benchmark chỉ đo tốc độ ký.

### 4.5. Padding — phần "thật sự được ký" không phải hash trần

RSA trần (textbook) **không an toàn** (deterministic, malleable). Chuẩn quy định padding:

```text
EM = 0x00 || 0x01 || 0xFF…FF || 0x00 || DigestInfo(SHA256(SigningInput))
```

> [!WARNING]
> Lỗ hổng Bleichenbacher (và biến thể) khai thác việc verifier **kiểm padding PKCS#1 lỏng lẻo** (không so khớp đầy đủ các byte `0x00 01 FF…`). Verifier RS256 phải dựng lại `EM` kỳ vọng và so **toàn bộ**, không "tìm hash ở đâu đó trong chuỗi". Đây là lý do nên dùng thư viện đã kiểm thử, không tự cài.

### 4.6. Giá phải trả: kích thước

- Khóa RSA-2048 → public key ~270 byte, private key ~1190 byte.
- **Chữ ký RSA luôn dài bằng modulus**: RSA-2048 → chữ ký 256 byte → sau base64url ~342 ký tự. Đây là phần làm token RS256 **phình to** so với ES256/EdDSA.

> [!NOTE]
> RS256 phổ biến nhất trong thực tế (OIDC, hầu hết identity provider) vì tương thích rộng. Nhưng nếu bắt đầu mới và stack hỗ trợ, `PS256` (RSA-PSS) được khuyến nghị hơn nhờ padding ngẫu nhiên — xem [Chữ ký số JWT — Deep Dive §7](/internals/signature-deep-dive/).

---

## 5. ECDSA & EdDSA — đường cong elliptic, khóa nhỏ

`ES256` = ECDSA trên đường cong P-256 + SHA-256. `EdDSA` = Ed25519 (đường cong Curve25519). Cả hai dựa trên bài toán **logarit rời rạc trên đường cong elliptic (ECDLP)**.

### 5.1. Đường cong & "phép cộng điểm" — số học mới

Một đường cong elliptic (dạng Weierstrass) là tập điểm `(x, y)` thỏa `y² = x³ + ax + b` trên một trường hữu hạn `𝔽_p`, cộng thêm "điểm vô cực" `O` làm phần tử trung hòa.

- Với hai điểm khác nhau, dùng đường thẳng đi qua hai điểm để xác định điểm giao thứ ba rồi lấy đối xứng theo quy tắc nhóm.
- Với phép nhân đôi, dùng tiếp tuyến. Trong cài đặt thực, các phép toán được thực hiện trong trường hữu hạn chứ không phải vẽ đường cong số thực.

Phép "nhân vô hướng" `d·G` = cộng `G` với chính nó `d` lần (dùng double-and-add, giống square-and-multiply ở RSA):

Private key `d` tạo public key `Q = d·G` với điểm sinh `G`. Bài toán log rời rạc trên đường cong là tìm `d` từ `Q` và `G`.

> [!IMPORTANT]
> Đây là chìa khóa của "khóa nhỏ mà mạnh": bài toán ECDLP **không có thuật toán dưới-mũ** (sub-exponential) như factoring của RSA. Thuật toán phá tốt nhất (Pollard rho) là **mũ đầy đủ** `O(√n)`, nên 256-bit EC đã mạnh ngang ~3072-bit RSA (xem §6).

### 5.2. Thuật toán ký ECDSA — và vai trò sống còn của `k`

```text
KÝ (message hash z = SHA256(SigningInput), rút gọn còn ≤ bit-length của n):
   1. chọn nonce k NGẪU NHIÊN, bí mật, DUY NHẤT mỗi lần ký
   2. R = k·G ;  r = R.x mod n          (nếu r=0 → chọn k khác)
   3. s = k⁻¹ · (z + r·d) mod n         (nếu s=0 → chọn k khác)
   → chữ ký = (r, s)

VERIFY (chỉ cần public key Q):
   1. w = s⁻¹ mod n
   2. u1 = z·w mod n ;  u2 = r·w mod n
   3. R' = u1·G + u2·Q ;  hợp lệ ⇔ R'.x mod n == r
```

JWS nối `(r, s)` thành `r ‖ s` **cố định độ dài** (ES256 = 32+32 = 64 byte) — **không** phải DER. Chi tiết và bẫy DER ở [Chữ ký số JWT — Deep Dive §6](/internals/signature-deep-dive/).

> [!WARNING]
> `s = k⁻¹(z + r·d)` chứa private key `d`. Nếu `k` **lặp lại** trên hai message khác nhau, hai phương trình hai ẩn cho phép giải ra `d` chỉ bằng đại số (vụ **Sony PS3 2010** dùng `k` cố định). Tệ hơn: chỉ cần `k` **hơi lệch** (vài bit đầu đoán được, RNG yếu) → tấn công lattice (HNP) khôi phục `d` sau vài trăm chữ ký. `k` là điểm chí mạng của ECDSA.

### 5.3. EdDSA — sửa đúng cái bẫy `k`

- Ed25519 sinh nonce tất định từ vật liệu khóa và message; không cần RNG mới cho mỗi lần ký.
- Dùng thư viện chuẩn để thực hiện encode, sign và verify. Tính tất định không loại bỏ các rủi ro cài đặt hoặc kênh phụ.

### 5.4. Ưu điểm tổng hợp

- Khóa & chữ ký **nhỏ** (private ~32B, public ~32–64B, chữ ký 64B) → token gọn, băng thông thấp.
- Ký **nhanh** hơn RSA nhiều; verify cũng nhanh.
- EdDSA: tất định, nhanh, kháng side-channel tốt — lựa chọn hiện đại nếu stack hỗ trợ.

---

## 6. Độ an toàn tương đương — vì sao 256-bit EC ≈ 3072-bit RSA

"Số bit" của RSA và EC **không** so sánh trực tiếp được, vì chúng dựa trên hai bài toán khác nhau với **thuật toán phá tốt nhất khác nhau**:

| Họ | Bài toán nền |
| --- | --- |
| RSA | Phân tích modulus lớn thành thừa số; các thuật toán như GNFS ảnh hưởng cách chọn độ dài modulus |
| EC | Log rời rạc trên đường cong; kích thước bit không so trực tiếp với RSA |

Bảng tương đương (theo NIST SP 800-57):

| Mức an toàn đối xứng | RSA (modulus) | EC (kích thước khóa) | Ví dụ JWT |
|----------------------|---------------|----------------------|-----------|
| 112-bit | 2048 | 224 | RS256 (RSA-2048) |
| 128-bit | 3072 | 256 | ES256 (P-256), EdDSA |
| 192-bit | 7680 | 384 | ES384 (P-384) |
| 256-bit | 15360 | 521 | ES512 (P-521) |

Mức an toàn ước tính khoảng 128 bit thường được đối chiếu với RSA-3072 hoặc ECC P-256. Đây là so sánh mức an toàn, không phải so sánh định dạng serialized key.

> [!NOTE]
> Đây là lý do gốc khiến ES256/EdDSA "đáng giá": đạt độ an toàn cao với khóa và chữ ký nhỏ hơn nhiều → token nhẹ, ký nhanh. Cái giá là khả năng tương thích (một số hệ thống cũ chỉ hỗ trợ RS256). (Cả RSA lẫn ECC đều bị phá bởi máy tính lượng tử đủ lớn — Shor; đó là chuyện hậu-lượng-tử, ngoài phạm vi JWT hiện nay.)

---

## 7. Kích thước & hiệu năng — số thực tế (ops/sec, byte)

Con số dưới đây mang tính **bậc độ lớn** (tùy CPU/thư viện, đo trên một core thường), đủ để ra quyết định:

| Thuật toán | Chữ ký (raw) | Sau base64url | Ký (ops/sec) | Verify (ops/sec) |
|------------|--------------|----------------|--------------|-------------------|
| HS256 | 32 byte | ~43 ký tự | ~1.000.000+ | ~1.000.000+ |
| EdDSA (Ed25519) | 64 byte | ~86 ký tự | ~25.000–70.000 | ~15.000–25.000 |
| ES256 (P-256) | 64 byte | ~86 ký tự | ~10.000–30.000 | ~7.000–20.000 |
| RS256 (2048) | 256 byte | ~342 ký tự | ~1.000–4.000 (chậm) | ~25.000–60.000 (nhanh) |
| RS256 (4096) | 512 byte | ~683 ký tự | ~200–700 (rất chậm) | ~10.000–20.000 |

**Hai quan sát quan trọng**

- RSA: KÝ chậm nhất, VERIFY thuộc nhóm nhanh nhất (vì e nhỏ) → lệch rõ rệt
- EC/EdDSA: cân bằng cả hai chiều, không chiều nào "thảm họa"
- HMAC: nhanh áp đảo cả hai chiều (nhưng không tách được vai trò khóa)

- Tính đủ độ dài chữ ký Base64URL, header/payload và overhead HTTP.
- Kiểm giới hạn `Authorization` ở proxy và kích thước cookie nếu dùng cookie.
- Khi cần token nhỏ, đo kích thước của ES256/EdDSA và khả năng tương thích trước khi đổi thuật toán.

> [!IMPORTANT]
> Điểm hay bị quên khi benchmark: với bất đối xứng, **verify chạy nhiều hơn ký rất nhiều** (mỗi request đều verify, mỗi đăng nhập mới ký một lần). Nếu hệ thống của bạn verify hàng chục nghìn lần/giây, RSA verify nhanh là một lợi thế. Nhưng nếu ký nhiều (token ngắn hạn, refresh liên tục), ký RSA chậm thành nút cổ chai → EC/EdDSA thắng.

---

## 8. Side-channel — cùng thuật toán, rò khóa theo cách khác nhau

An toàn "trên giấy" khác với an toàn khi *cài đặt*. Mỗi họ có lớp rò rỉ riêng:

| Họ | Kênh rò rỉ | Cơ chế | Phòng thủ |
|----|------------|--------|-----------|
| HMAC | **Timing** khi so tag | So sánh chuỗi dừng sớm ở byte khác đầu tiên → đoán dần tag | So sánh **constant-time** (`crypto.timingSafeEqual`) |
| RSA | **Timing/cache** khi mũ-modulo bằng `d` | Thời gian phụ thuộc bit của `d` | **Blinding** (làm mù số mũ); thư viện chuẩn |
| ECDSA | **Nonce `k` lệch** | RNG yếu/biased → lattice (HNP) khôi phục `d` | RFC 6979 (k tất định) hoặc EdDSA |
| ECDSA/EdDSA | **Scalar mult** không hằng thời gian | Nhánh rẽ phụ thuộc bit của `d` | Cài đặt constant-time; đường cong "an toàn" |

Không tự viết primitive mật mã cho production. Dùng thư viện được bảo trì để xử lý so sánh hằng thời gian, padding, blinding và nonce theo thuật toán.

> [!WARNING]
> Side-channel quan trọng nhất *trong tầm kiểm soát của lập trình viên JWT* là **so sánh chữ ký/tag không constant-time** ở phía verifier tự viết. Luôn dùng so sánh hằng thời gian — chi tiết ở [Chữ ký số JWT — Deep Dive §8](/internals/signature-deep-dive/).

---

## 9. Bảng so sánh tổng hợp

| Tiêu chí | HMAC (HS*) | RSA (RS*/PS*) | ECDSA (ES*) | EdDSA |
|----------|-----------|---------------|-------------|-------|
| Loại | Đối xứng | Bất đối xứng | Bất đối xứng | Bất đối xứng |
| Bài toán nền | PRF / hàm băm | factoring | ECDLP | ECDLP |
| Khóa ký = khóa verify? | **Có** | Không | Không | Không |
| Verifier giả được token? | **Có** | Không | Không | Không |
| Kích thước khóa (128-bit sec) | 32 byte | 3072-bit | 256-bit | 256-bit |
| Kích thước chữ ký | nhỏ (32B) | lớn (256B+) | vừa (64B) | vừa (64B) |
| Tốc độ ký | rất nhanh | chậm | nhanh | rất nhanh |
| Tốc độ verify | rất nhanh | nhanh | nhanh | nhanh |
| Rủi ro RNG khi ký | không | không | **có** (k phải unique) | không (tất định) |
| Hợp nhiều verifier / bên thứ ba | ❌ | ✅ | ✅ | ✅ |
| Tương thích rộng | tốt | **tốt nhất** | tốt | đang tăng |
| Cần JWKS để phân phối key | không | nên | nên | nên |

---

## 10. Cây quyết định — chọn thuật toán nào

```d2 title="Chọn họ thuật toán theo ranh giới giữ khóa"
direction: down
trust: Mọi verifier cũng được phép ký? {shape: diamond}
hmac: Cân nhắc HMAC với secret đủ mạnh
asym: Chọn chữ ký bất đối xứng
interop: Hệ thống đã hỗ trợ họ nào? {shape: diamond}
rsa: RS256 hoặc PS256 theo policy
curve: ES256 hoặc EdDSA theo policy và thư viện
trust -> hmac: Có, cùng ranh giới tin cậy
trust -> asym: Không
asym -> interop
interop -> rsa: RSA
interop -> curve: EC hoặc EdDSA
```

> [!IMPORTANT]
> Dù chọn gì, verifier **luôn** phải ghim danh sách thuật toán cho phép (`algorithms: ['RS256']`). Trộn HMAC và bất đối xứng trong cùng một verifier mà không ghim alg → mở cửa đòn **RS256→HS256 confusion**. Xem [Algorithm Confusion — Deep Dive](/security/algorithm-confusion/).

---

## 11. Code thực chiến — ký/verify "từ tay" với crypto thuần

Để thấy JWT không có gì ma thuật, đây là ký/verify **không dùng thư viện JWT**, chỉ `crypto` thuần.

### 11.1. HS256 từ `crypto.createHmac`

```javascript
import { createHmac, timingSafeEqual } from 'crypto';

const b64url = (buf) => Buffer.from(buf).toString('base64url');

function signHS256(headerObj, payloadObj, secret) {
  const header  = b64url(JSON.stringify(headerObj));
  const payload = b64url(JSON.stringify(payloadObj));
  const signingInput = `${header}.${payload}`;
  const sig = createHmac('sha256', secret).update(signingInput).digest('base64url');
  return `${signingInput}.${sig}`;
}

function verifyHS256(token, secret) {
  const [h, p, sig] = token.split('.');
  const expected = createHmac('sha256', secret).update(`${h}.${p}`).digest();
  const got = Buffer.from(sig, 'base64url');
  // constant-time + so độ dài trước (timingSafeEqual ném lỗi nếu khác độ dài)
  return got.length === expected.length && timingSafeEqual(got, expected);
}
```

### 11.2. RS256 / ES256 từ `crypto.sign` / `crypto.verify`

```javascript
import { sign, verify, generateKeyPairSync } from 'crypto';

const b64url = (buf) => Buffer.from(buf).toString('base64url');

// Sinh cặp khóa (ES256 = EC P-256; đổi sang 'rsa' modulusLength:2048 cho RS256)
const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });

function signES256(headerObj, payloadObj, priv) {
  const header  = b64url(JSON.stringify(headerObj));   // { alg:'ES256', typ:'JWT' }
  const payload = b64url(JSON.stringify(payloadObj));
  const signingInput = Buffer.from(`${header}.${payload}`);
  // dsaEncoding:'ieee-p1363' → r‖s cố định 64B (KHÔNG phải DER) — đúng chuẩn JWS
  const sig = sign('sha256', signingInput, { key: priv, dsaEncoding: 'ieee-p1363' });
  return `${header}.${payload}.${b64url(sig)}`;
}

function verifyES256(token, pub) {
  const [h, p, s] = token.split('.');
  return verify(
    'sha256',
    Buffer.from(`${h}.${p}`),
    { key: pub, dsaEncoding: 'ieee-p1363' },
    Buffer.from(s, 'base64url'),
  );
}
```

> [!TIP]
> Với RS256 dùng `sign('sha256', data, privateKey)` (mặc định PKCS#1 v1.5). Với PS256 thêm `{ key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }`. Lưu ý `dsaEncoding: 'ieee-p1363'` cho ES* là bắt buộc để ra `r‖s` đúng chuẩn JWS — quên nó, Node mặc định ra DER và verifier JWT sẽ từ chối.

### 11.3. Sinh khóa cho từng họ (CLI)

```bash
# HMAC: chỉ cần secret ngẫu nhiên mạnh
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"

# RSA-2048
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa-private.pem
openssl pkey -in rsa-private.pem -pubout -out rsa-public.pem

# EC P-256 (ES256)
openssl ecparam -name prime256v1 -genkey -noout -out ec-private.pem
openssl ec -in ec-private.pem -pubout -out ec-public.pem

# Ed25519 (EdDSA)
openssl genpkey -algorithm ed25519 -out ed-private.pem
openssl pkey -in ed-private.pem -pubout -out ed-public.pem
```

---

## 12. Anti-patterns cần tránh

| Anti-pattern | Hậu quả | Làm đúng |
|--------------|---------|----------|
| Dùng HS256 rồi copy secret ra N microservice | N nơi giả được token; lộ 1 = lộ hết | Chuyển sang RS256/ES256; chỉ auth server giữ private key |
| HS256 với secret là câu mật khẩu ngắn | Brute-force/dictionary ra secret (hashcat) | Secret ≥ 32 byte từ CSPRNG |
| Đưa HMAC secret cho bên thứ ba để họ verify | Trao luôn quyền giả token | Đưa public key (RS/ES), giữ private key |
| RSA-4096 cho mọi thứ "cho chắc" | Token phình, ký rất chậm (~200 ops/s) | RSA-2048/3072 đủ; cần gọn thì ES256/EdDSA |
| Tự cài k cho ECDSA / tái dùng / RNG yếu | Lộ private key (đại số/lattice) | Dùng thư viện chuẩn; ưu tiên EdDSA (k tất định) |
| ES* ký ra DER nhưng verifier chờ r‖s | Verify luôn fail | `dsaEncoding: 'ieee-p1363'` cho JWS |
| Verifier tự so chữ ký bằng `==` chuỗi | Timing attack (HMAC) | `timingSafeEqual` constant-time |
| Verify RS256 dò hash "ở đâu đó" trong EM | Bleichenbacher forgery | Dựng lại EM kỳ vọng, so toàn bộ byte |
| Verifier không ghim `algorithms` | alg confusion (RS→HS) | Luôn truyền allowlist alg |
| Coi chữ ký là "mã hóa" | Lộ dữ liệu nhạy cảm trong payload | Ký ≠ mã hóa; cần bí mật thì dùng JWE |

---

## 13. Tóm tắt — Cheat sheet

- Chọn đối xứng khi mọi bên giữ secret đều được phép ký.
- Chọn bất đối xứng khi muốn chỉ issuer ký. Đối chiếu thư viện, chuẩn tích hợp và key storage trước khi chọn thuật toán cụ thể.
- Dù chọn gì, giữ allowlist cố định và dùng khóa đúng mục đích.

**3 nguyên tắc xương sống:**

1. **Chọn theo mô hình tin cậy, không theo quán tính.** Một bên verify → HMAC; nhiều bên verify → bất đối xứng. Đây là quyết định kiến trúc, không phải "thuật toán nào mạnh hơn".
2. **Bất đối xứng để verifier không giả được token.** Public key phát đi thoải mái (qua JWKS); private key chỉ nằm ở nơi phát hành. An toàn RSA = factoring khó; an toàn EC = ECDLP khó.
3. **Cài đặt quan trọng ngang thuật toán.** `k` duy nhất cho ECDSA (hoặc dùng EdDSA), constant-time compare cho HMAC, blinding cho RSA — và luôn ghim `algorithms` ở verifier.

Đọc tiếp: [JWK & JWKS — Deep Dive](/cryptography/jwk-and-jwks/) (phát public key cho nhiều verifier) và [Key Rotation — Deep Dive](/cryptography/key-rotation/) (xoay khóa không downtime).
