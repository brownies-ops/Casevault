# ADR 0004: Evidence upload, storage and retrieval

**Decisions**
1. **Allowlist, not denylist.** Only .txt .log .csv .json .pdf .png .jpg/.jpeg. Archives are excluded (zip bombs, nested payloads).
2. **Content must match the extension.** Binary types need the right magic bytes; text types must be strict UTF-8 with no NUL bytes; JSON must parse. The client-supplied Content-Type header is ignored.
3. **The original filename is display-only.** It is cleaned (path parts, control and special characters removed, length capped) and never used to build a path. Storage names are server-generated UUIDs, and the path is derived from ids rather than stored.
4. **Encrypted at rest** with Fernet (authenticated encryption from the `cryptography` library; no custom crypto). Keys come from the environment. Several keys can be listed: the first encrypts, all decrypt, so rotation is "prepend a new key".
5. **Integrity on every download.** Fernet authentication plus a SHA-256 recorded at upload. Failures return a generic 500 and an `evidence.integrity_failure` audit event; nothing internal is disclosed.
6. **Served as an attachment** with `application/octet-stream`, `nosniff`, `Content-Security-Policy: sandbox` and `no-store`, so a browser never renders uploaded content.
7. **Access** follows case scoping: clients (own organisation), assigned analysts and managers can upload and download; **auditors never see evidence content**. Evidence is fetched through the scoped case, so another case's evidence id is a 404.
8. **Abuse limits:** 30 upload attempts per user per hour (successful plus rejected, counted from the audit log), 25 files per case, 10 MB per file. No evidence can be added to a closed case.
9. **Audit log records** reason, size and hash. Never the filename or content.

**Residual risks (state these honestly)**
- **No antivirus or content disarming.** A well-formed PDF can still carry active content, and a polyglot can pass a magic-byte check. Mitigation here is limited to attachment-only delivery and the sandbox CSP. A production system would scan with ClamAV or similar.
- **Magic bytes are not full parsing.** Images are not decoded (that would need Pillow); a truncated or malformed image can pass.
- **Keys live in the same environment as the application.** Someone with host access gets both. Production should use a secrets manager or KMS.
- **Files are processed in memory** (up to 10 MB), which bounds the size limit.
- **Django receives the upload before our size check runs.** A request-body limit in the reverse proxy (Nginx `client_max_body_size`) is a deployment-stage control.
- Evidence cannot currently be deleted; retention and deletion policy is still to be designed.
