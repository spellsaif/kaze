# Kaze

Kaze is an HTTP/1.1 client library for the [Goose](https://github.com/aardappel/goose) programming language, built on top of [`goose-http`](https://github.com/kaitk/goose-http)'s `http.client` and [`goose-tls`](https://github.com/kaitk/goose-tls).

It uses Goose's `attempt` unwinding (`kaze::run`), inline request builder blocks, and compile-time `fields<T>` JSON serialization and parsing, with keep-alive connection reuse on `kaze::Client`, automatic redirects, retries, gzip/deflate decompression, cookies, forms/multipart, and socketless testing via `kaze::exchange_mock`.

## Requirements

- [Goose](https://github.com/aardappel/goose) `v2026.4`
- A C compiler (`gcc` or `clang`) and `cmake` `>= 3.20` (required by `goose-tls`)

## Quickstart

Goose resolves package imports from the program's root file, so declare `http` and `tls` alongside `kaze`:

```goose
import std;
import http from "github.com/kaitk/goose-http@v0.5.20";
import tls from "github.com/kaitk/goose-tls@v0.0.6";
import kaze from "..";

struct CreateUser {
    name: const u8[:] = "",
    age: i64 = 0,
}

struct User {
    id: i64 = 0,
    age: i64 = 0,
    name: u8[>..] = [],
}

fn main() {
    let errs = kaze::run() {
        var client = kaze::client("https://api.example.com/v1");
        defer kaze::free(client);
        let _ = client.bearer("secret-token");

        let res = kaze::post(client, "/users") { req =>
            req.query("role", "member");
            req.json(CreateUser { name: "Shaheen", age: 23 });
        };
        res.ensure_ok();

        var user = User { .. };
        res.json(user);
        print(user.id, user.name);
    };
    for e in errs {
        print("kaze error:", e.call, e.status, e.detail);
    }
}
```

## Public API

### Client and Lifecycle

- `kaze::run() { ... } -> kaze::Error[]`: Captures `kaze::fail` errors from the enclosed block.
- `kaze::client(base_url = "", timeout_ms = 30000) -> kaze::Client`: Creates a keep-alive client session with optional `base_url` and request timeout.
- `kaze::client_trusting(ca_pem, base_url = "", timeout_ms = 30000) -> kaze::Client, bool`: Creates a client trusting custom PEM certificates.
- `kaze::free(client)`: Closes the underlying socket and frees the TLS context.
- `client.header(name, value) -> bool`, `client.bearer(token) -> bool`, `client.basic(user, pass) -> bool`, `client.clear_headers()`: Manage default headers sent with every request on `client` (rejects `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`).
- `client.max_body(bytes)`, `client.deadline(ms)`, `client.via(addr)`, `client.max_redirects(n)`, `client.retries(n, backoff_ms = 100)`, `client.auto_decompress(enabled)`: Configure limits, Unix socket/custom dial target, redirects (default `5`), idempotent retries (default `0`), and automatic `gzip`/`deflate` response decompression (default `true`).

### Cookies

- `kaze::cookie_jar() -> kaze::CookieJar`, `jar.set_cookie(name, value, host = "")`, `jar.clear_cookies()`
- `req.cookies(jar, host = "")` and `res.save_cookies(jar, host = "")`

### Requests

- `kaze::request(client, method, url_or_path) { req => ... } -> kaze::Response`
- `kaze::get`, `kaze::post`, `kaze::put`, `kaze::patch`, `kaze::del`, `kaze::head`, `kaze::options` (both with `{ req => ... }` blocks and without blocks)
- One-shot helpers (open and free a temporary client): `kaze::get(url, timeout_ms = 30000)`, `kaze::head(url, timeout_ms = 30000)`, `kaze::del(url, timeout_ms = 30000)`, `kaze::post(url, media, bytes, timeout_ms = 30000)`, `kaze::post_json(url, value, timeout_ms = 30000)`, `kaze::put_json(url, value, timeout_ms = 30000)`, `kaze::patch_json(url, value, timeout_ms = 30000)`
- Request builder (`req`):
  - `req.header(name, value)`, `req.bearer(token)`, `req.basic(user, pass)`
  - `req.query(key, value)` (RFC 3986 `%20` percent-encoding, fragment-safe)
  - `req.body(media_type, bytes)`
  - `req.json(value)` and `req.json_pretty(value, indent = 2)` (override serialization per type via `fn kaze::to_json(v: const MyType&, out: u8[>..]&)`)
  - `req.form(key, value)` (`application/x-www-form-urlencoded`)
  - `req.part(name, value)` and `req.file(name, filename, media, bytes)` (`multipart/form-data`)

### Responses and JSON

- `res.status: i64`, `res.ok() -> bool` (`200..299`), `res.is_redirect()`, `res.is_client_error()`, `res.is_server_error()`, `res.ensure_ok()` (unwinds `kaze::run` on non-2xx with up to 512 bytes of detail)
- `res.header(name) -> const u8[:], bool`, `res.content_type() -> const u8[:], bool`, `res.each_header() { name, value => ... }`
- `res.text() -> const u8[:]` and `res.bytes() -> const u8[:]`
- `res.json(out)`, `res.json<T>() -> T`, and `res.json_with(scratch, out)` (zero-copy `const u8[:]` parsing; override deserialization per type via `fn kaze::from_json(out: MyType&, text: const u8[:], r: kaze::Reader&, scratch: u8[>..]&)`)
- `kaze::Nullable<T>`, `kaze::some(v)`, `kaze::none<T>()` for nullable JSON fields

### Testing

- `kaze::exchange_mock(client, method, url_or_path, raw_response, out_wire) { req => ... } -> kaze::Response`: Writes the wire request into `out_wire` and parses `raw_response` without opening a socket.

```sh
goose check test/kaze_test.goose
goose build test/kaze_test.goose -o test/kaze_test && ./test/kaze_test
```

## Credits

- [Goose](https://github.com/aardappel/goose) for `fields<T>` compile-time reflection and `attempt` unwinding.
- [`goose-http`](https://github.com/kaitk/goose-http) for `http.client` URL parsing, wire framing, chunked decoding, and socket sessions.
- [`goose-tls`](https://github.com/kaitk/goose-tls) for client TLS support.
