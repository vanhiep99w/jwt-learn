# JWT Learn

Tài liệu học JSON Web Token tiếng Việt từ cơ bản đến chuyên sâu, xây dựng bằng Next.js 16 + Fumadocs và deploy lên Cloudflare Pages.

## Development

```bash
npm install
npm run dev
```

Mở http://localhost:3000.

## Build

```bash
npm run build
```

Static output nằm trong `dist/`.

## Viết bài

Sửa trực tiếp `content/docs/` (`prepare-content` không sinh lại bài). Dùng `d2` cho sơ đồ, `protocol-exchange` cho request/response HTTP, `code-walkthrough` để giải thích từng đoạn code và `terminal-session` khi cần đọc lệnh cùng output. Các fence này được docs-kit xử lý khi build; viewer không chạy code hay gửi request. JSON, log và snippet ngắn vẫn để ở fence thường; bảng so sánh dùng Markdown.

Không thêm Mermaid hoặc sơ đồ vẽ bằng ký tự vào bài mới. Khi gặp một fence `diagram` cũ, đọc nội dung trước: chuyển luồng sang D2, còn bảng, checklist và dữ liệu literal thì giữ ở định dạng văn bản phù hợp. Sau khi sửa, chạy `npm run build` để kiểm tra descriptor và static export.

## Deploy Cloudflare Pages

```bash
npm run deploy
```

Cloudflare Pages config:

- Build command: `npm run build`
- Output directory: `dist`
