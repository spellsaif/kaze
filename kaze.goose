namespace kaze;

import std;
import os;
import http from "github.com/kaitk/goose-http@v0.5.20";
import tls from "github.com/kaitk/goose-tls@v0.0.6";
import http.client;
import .json;
import .inflate;

struct Error {
    status: i64 = 0,
    call: u8[] = "",
    code: i32 = 0,
    detail: u8[] = "",
}

inline fn run<F>() -> Error[] {
    F();
    return [];
}

fn fail(status: i64, call: const u8[:], code: i32 = 0, detail: const u8[:] = "") {
    return [Error {
        status: status,
        call: str(call),
        code: code,
        detail: str(detail),
    }] from run;
}

struct CookieJar {
    // Packed as "host\tname\tvalue\n" lines.
    data: u8[>..] = [],
}

fn cookie_jar() -> CookieJar {
    return CookieJar { data: [] };
}

fn set_cookie(jar: CookieJar&, name: const u8[:], value: const u8[:], host: const u8[:] = "") {
    var next: u8[>..] = [];
    var pos: i64 = 0;
    while pos < jar.data.len {
        var eol = find(jar.data[pos..], "\n");
        let end = if eol >= 0 { pos + eol } else { jar.data.len };
        let line = jar.data[pos..end];
        let t1 = find(line, "\t");
        if t1 >= 0 {
            let h = line[..t1];
            let rest = line[t1 + 1..];
            let t2 = find(rest, "\t");
            if t2 >= 0 {
                let n = rest[..t2];
                if !(h == host && n == name) {
                    next.append(line);
                    next.push('\n');
                }
            }
        }
        pos = end + 1;
    }
    format(next, host, "\t", name, "\t", value, "\n");
    jar.data.clear();
    jar.data.append(next);
}

fn clear_cookies(jar: CookieJar&) {
    jar.data.clear();
}

struct Client {
    session: http::Session,
    base_url: u8[] = "",
    max_redirects: i64 = 5,
    max_retries: i64 = 0,
    retry_backoff_ms: i64 = 100,
    auto_decompress: bool = true,
    default_headers: u8[>..] = [],
}

fn trimmed_base_url(base_url: const u8[:]) -> u8[] {
    var end = base_url.len;
    while end > 0 && base_url[end - 1] == '/' {
        end--;
    }
    return str(base_url[..end]);
}

fn client(base_url: const u8[:] = "", timeout_ms: i64 = 30000) -> Client {
    return Client {
        session: http::session(timeout_ms),
        base_url: trimmed_base_url(base_url),
    };
}

fn client_trusting(ca_pem: const u8[:], base_url: const u8[:] = "", timeout_ms: i64 = 30000) -> Client, bool {
    let sess, ok = http::session_trusting(ca_pem, timeout_ms);
    return Client {
        session: sess,
        base_url: trimmed_base_url(base_url),
    }, ok;
}

fn free(c: Client&) {
    http::free(c.session);
}

fn max_body(c: Client&, bytes: i64) { c.session.max_body = bytes; }
fn deadline(c: Client&, ms: i64) { c.session.deadline = ms; }
fn via(c: Client&, addr: const u8[:]) {
    c.session.via.clear();
    c.session.via.append(addr);
}
fn max_redirects(c: Client&, n: i64) { c.max_redirects = if n < 0 { 0 } else { n }; }
fn retries(c: Client&, n: i64, backoff_ms: i64 = 100) {
    c.max_retries = if n < 0 { 0 } else { n };
    c.retry_backoff_ms = if backoff_ms < 0 { 0 } else { backoff_ms };
}
fn auto_decompress(c: Client&, enabled: bool) { c.auto_decompress = enabled; }
fn clear_headers(c: Client&) { c.default_headers.clear(); }

fn is_forbidden_user_header(name: const u8[:]) -> bool {
    return http::same_name(name, "Host")
        || http::same_name(name, "Content-Length")
        || http::same_name(name, "Transfer-Encoding")
        || http::same_name(name, "Connection");
}

fn header(c: Client&, name: const u8[:], value: const u8[:]) -> bool {
    let trimmed = http::trim_ows(value);
    guard !is_forbidden_user_header(name) && http::is_field(name, trimmed) else { return false; }
    format(c.default_headers, name, ": ", trimmed, "\r\n");
    return true;
}

fn bearer(c: Client&, token: const u8[:]) -> bool {
    var val: u8[>..] = [];
    val.append("Bearer ");
    val.append(token);
    return header(c, "Authorization", val);
}

fn base64_encode(src: const u8[:], out: u8[>..]&) {
    let alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var i: i64 = 0;
    while i + 3 <= src.len {
        let n = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8) | src[i + 2];
        out.push(alpha[(n >> 18) & 63]);
        out.push(alpha[(n >> 12) & 63]);
        out.push(alpha[(n >> 6) & 63]);
        out.push(alpha[n & 63]);
        i += 3;
    }
    let rem = src.len - i;
    if rem == 1 {
        let n = (src[i] as u32) << 16;
        out.push(alpha[(n >> 18) & 63]);
        out.push(alpha[(n >> 12) & 63]);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((src[i] as u32) << 16) | ((src[i + 1] as u32) << 8);
        out.push(alpha[(n >> 18) & 63]);
        out.push(alpha[(n >> 12) & 63]);
        out.push(alpha[(n >> 6) & 63]);
        out.push('=');
    }
}

fn basic_auth_value(user: const u8[:], pass: const u8[:], out: u8[>..]&) {
    var raw: u8[>..] = [];
    raw.append(user);
    raw.push(':');
    raw.append(pass);
    out.append("Basic ");
    base64_encode(raw, out);
}

fn basic(c: Client&, user: const u8[:], pass: const u8[:]) -> bool {
    var val: u8[>..] = [];
    basic_auth_value(user, pass, val);
    return header(c, "Authorization", val);
}

let MULTIPART_BOUNDARY = "----kaze-boundary-7f3a9c1e";

struct Request {
    lines: u8[>..]&,
    payload: u8[>..]&,
    query_buf: u8[>..]&,
    media: u8[>..]&,
    refused: u8[>..]&,
    is_form: bool = false,
    is_multipart: bool = false,
}

fn header(r: Request&, name: const u8[:], value: const u8[:]) {
    var inner = http::ClientRequest {
        lines: r.lines,
        payload: r.payload,
        media: r.media,
        refused: r.refused,
    };
    http::header(inner, name, value);
    if inner.refused.len > 0 && r.refused.len == 0 {
        r.refused.append(inner.refused);
    }
}

fn bearer(r: Request&, token: const u8[:]) {
    header(r, "Authorization", str("Bearer ", token));
}

fn basic(r: Request&, user: const u8[:], pass: const u8[:]) {
    var val: u8[>..] = [];
    basic_auth_value(user, pass, val);
    header(r, "Authorization", val);
}

fn body(r: Request&, media: const u8[:], bytes: const u8[:]) {
    if r.media.len > 0 || r.payload.len > 0 || r.is_form || r.is_multipart {
        if r.refused.len == 0 { r.refused.append("body"); }
        return;
    }
    r.media.append(media);
    r.payload.append(bytes);
}

fn json<T>(r: Request&, value: T) {
    if r.media.len > 0 || r.payload.len > 0 || r.is_form || r.is_multipart {
        if r.refused.len == 0 { r.refused.append("body"); }
        return;
    }
    r.media.append("application/json");
    write_json(r.payload, value);
}

fn json_pretty<T>(r: Request&, value: T, indent: i64 = 2) {
    if r.media.len > 0 || r.payload.len > 0 || r.is_form || r.is_multipart {
        if r.refused.len == 0 { r.refused.append("body"); }
        return;
    }
    r.media.append("application/json");
    to_json_pretty(value, r.payload, indent);
}

fn push_pct_encoded(out: u8[>..]&, s: const u8[:], space_plus: bool = false) {
    let hex = "0123456789ABCDEF";
    for i in s.len {
        let c = s[i];
        let unreserved = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
        if unreserved {
            out.push(c);
        } else if c == ' ' && space_plus {
            out.push('+');
        } else {
            out.push('%');
            out.push(hex[(c >> 4) & 15]);
            out.push(hex[c & 15]);
        }
    }
}

fn query(r: Request&, key: const u8[:], value: const u8[:]) {
    if r.query_buf.len > 0 { r.query_buf.push('&'); }
    push_pct_encoded(r.query_buf, key, false);
    r.query_buf.push('=');
    push_pct_encoded(r.query_buf, value, false);
}

fn form(r: Request&, key: const u8[:], value: const u8[:]) {
    if !r.is_form && (r.media.len > 0 || r.payload.len > 0 || r.is_multipart) {
        if r.refused.len == 0 { r.refused.append("body"); }
        return;
    }
    if !r.is_form {
        r.is_form = true;
        r.media.append("application/x-www-form-urlencoded");
    }
    if r.payload.len > 0 { r.payload.push('&'); }
    push_pct_encoded(r.payload, key, true);
    r.payload.push('=');
    push_pct_encoded(r.payload, value, true);
}

fn ensure_multipart(r: Request&) -> bool {
    if !r.is_multipart && (r.media.len > 0 || r.payload.len > 0 || r.is_form) {
        if r.refused.len == 0 { r.refused.append("body"); }
        return false;
    }
    if !r.is_multipart {
        r.is_multipart = true;
        format(r.media, "multipart/form-data; boundary=", MULTIPART_BOUNDARY);
    }
    return true;
}

fn part(r: Request&, name: const u8[:], value: const u8[:]) {
    guard ensure_multipart(r) else { return; }
    format(r.payload, "--", MULTIPART_BOUNDARY, "\r\nContent-Disposition: form-data; name=\"", name, "\"\r\n\r\n", value, "\r\n");
}

fn file(r: Request&, name: const u8[:], filename: const u8[:], media: const u8[:], bytes: const u8[:]) {
    guard ensure_multipart(r) else { return; }
    format(r.payload, "--", MULTIPART_BOUNDARY,
           "\r\nContent-Disposition: form-data; name=\"", name, "\"; filename=\"", filename, "\"\r\n",
           "Content-Type: ", media, "\r\n\r\n", bytes, "\r\n");
}

struct Response {
    status: i64 = 0,
    fields: u8[..8192] = [],
    body: u8[>..] = [],
}

fn ok(r: const Response&) -> bool { return r.status >= 200 && r.status < 300; }
fn is_redirect(r: const Response&) -> bool { return r.status >= 300 && r.status < 400; }
fn is_client_error(r: const Response&) -> bool { return r.status >= 400 && r.status < 500; }
fn is_server_error(r: const Response&) -> bool { return r.status >= 500 && r.status < 600; }

fn ensure_ok(r) {
    guard ok(r) else {
        let cap: i64 = 512;
        let snippet = if r.body.len > cap { r.body[..cap] } else { r.body };
        fail(r.status, "http_status", 0, snippet);
    }
}

fn header(r: const Response&, name: const u8[:]) -> const u8[:], bool {
    return http::field_in(r.fields, name);
}

fn content_type(r: const Response&) -> const u8[:], bool {
    return http::field_in(r.fields, "Content-Type");
}

inline fn each_header<F>(r: const Response&) {
    var pos: i64 = 0;
    while pos < r.fields.len {
        let name, value, next = http::field_at(r.fields, pos);
        pos = next;
        if name.len > 0 { F(name, value); }
    }
}

fn text(r: const Response&) -> const u8[:] { return r.body; }
fn bytes(r: const Response&) -> const u8[:] { return r.body; }

inline fn json_with<T>(r: const Response&, scratch: u8[>..]&, out: T&) {
    var rd = reader(r.body);
    read_field(r.body, rd, scratch, out, 0 as i32);
    guard finish(rd) else {
        fail(r.status, "invalid_json", 0, rd.error);
    }
}

fn json<T>(r: const Response&, out: T&) {
    var scratch: u8[>..] = [];
    scratch.resize(r.body.len, 0 as u8);
    scratch.clear();
    var rd = reader(r.body);
    read_field(r.body, rd, scratch, out, 0 as i32);
    guard finish(rd) else {
        fail(r.status, "invalid_json", 0, rd.error);
    }
}

fn json<T>(r: const Response&) -> T {
    var out = T { .. };
    json(r, out);
    return out;
}

fn resolve_url(base: const u8[:], url_or_path: const u8[:], extra_query: const u8[:], out: u8[>..]&) {
    out.clear();
    if starts_with(url_or_path, "http://") || starts_with(url_or_path, "https://") {
        out.append(url_or_path);
    } else {
        let b_hash = find(base, "#");
        let b_clean = if b_hash >= 0 { base[..b_hash] } else { base };
        let b_q = find(b_clean, "?");
        if url_or_path.len > 0 && url_or_path[0] == '?' {
            out.append(b_clean);
            if b_q >= 0 {
                out.push('&');
                out.append(url_or_path[1..]);
            } else {
                out.append(url_or_path);
            }
        } else {
            let b_path = if b_q >= 0 { b_clean[..b_q] } else { b_clean };
            out.append(b_path);
            if url_or_path.len > 0 && url_or_path[0] != '/' && b_path.len > 0 {
                out.push('/');
            }
            out.append(url_or_path);
        }
    }
    if extra_query.len > 0 {
        let hash = find(out, "#");
        var frag: u8[>..] = [];
        if hash >= 0 {
            frag.append(out[hash..]);
            out.resize(hash);
        }
        out.push(if find(out, "?") >= 0 { '&' } else { '?' });
        out.append(extra_query);
        out.append(frag);
    }
}

fn resolve_redirect(current_url: const u8[:], location: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if starts_with(location, "http://") || starts_with(location, "https://") {
        out.append(location);
        return true;
    }
    let u, ok = http::parse_url(current_url);
    guard ok else { return false; }
    let scheme = if u.secure { "https://" } else { "http://" };
    if location.len > 0 && location[0] == '/' {
        format(out, scheme, u.authority, location);
    } else {
        let t_q = find(u.target, "?");
        let path = if t_q >= 0 { u.target[..t_q] } else { u.target };
        var slash = path.len - 1;
        while slash >= 0 && path[slash] != '/' { slash--; }
        let dir = if slash >= 0 { path[..slash + 1] } else { "/" };
        format(out, scheme, u.authority, dir, location);
    }
    return true;
}

fn has_header_line(lines: const u8[:], name: const u8[:]) -> bool {
    var pos: i64 = 0;
    while pos < lines.len {
        let k, _, next = http::field_at(lines, pos);
        pos = next;
        if http::same_name(k, name) { return true; }
    }
    return false;
}

fn strip_header_line(lines: u8[>..]&, name: const u8[:]) {
    var kept: u8[>..] = [];
    var pos: i64 = 0;
    while pos < lines.len {
        let k, v, next = http::field_at(lines, pos);
        if k.len > 0 && !http::same_name(k, name) {
            format(kept, k, ": ", v, "\r\n");
        }
        pos = next;
    }
    lines.clear();
    lines.append(kept);
}

fn cookies(r: Request&, jar: const CookieJar&, host: const u8[:] = "") {
    guard jar.data.len > 0 else { return; }
    var hdr: u8[>..] = [];
    var pos: i64 = 0;
    while pos < jar.data.len {
        let eol = find(jar.data[pos..], "\n");
        let end = if eol >= 0 { pos + eol } else { jar.data.len };
        let line = jar.data[pos..end];
        let t1 = find(line, "\t");
        if t1 >= 0 {
            let h = line[..t1];
            let rest = line[t1 + 1..];
            let t2 = find(rest, "\t");
            if t2 >= 0 {
                let n = rest[..t2];
                let v = rest[t2 + 1..];
                if h.len == 0 || host.len == 0 || h == host {
                    if hdr.len > 0 { hdr.append("; "); }
                    format(hdr, n, "=", v);
                }
            }
        }
        pos = end + 1;
    }
    if hdr.len > 0 {
        header(r, "Cookie", hdr);
    }
}

fn save_cookies(r: const Response&, jar: CookieJar&, host: const u8[:] = "") {
    var pos: i64 = 0;
    while pos < r.fields.len {
        let name, value, next = http::field_at(r.fields, pos);
        pos = next;
        if http::same_name(name, "Set-Cookie") {
            let semi = find(value, ";");
            let pair = if semi >= 0 { value[..semi] } else { value };
            let eq = find(pair, "=");
            if eq > 0 {
                let ck_name = http::trim_ows(pair[..eq]);
                let ck_val = http::trim_ows(pair[eq + 1..]);
                set_cookie(jar, ck_name, ck_val, host);
            }
        }
    }
}

fn maybe_decompress(c: const Client&, fields: const u8[:], body: u8[>..]&) -> bool, const u8[:] {
    guard c.auto_decompress && body.len > 0 else { return true, ""; }
    let enc, has = http::field_in(fields, "Content-Encoding");
    guard has else { return true, ""; }
    let trimmed = http::trim_ows(enc);
    if http::same_name(trimmed, "gzip") || http::same_name(trimmed, "x-gzip") {
        var plain: u8[>..] = [];
        guard gunzip(body, plain, c.session.max_body) else {
            return false, "invalid gzip body";
        }
        body.clear();
        body.append(plain);
    } else if http::same_name(trimmed, "deflate") {
        var plain: u8[>..] = [];
        guard inflate_zlib(body, plain, c.session.max_body) else {
            return false, "invalid deflate body";
        }
        body.clear();
        body.append(plain);
    }
    return true, "";
}

fn is_idempotent_method(method: const u8[:]) -> bool {
    return method == "GET" || method == "HEAD" || method == "PUT"
        || method == "DELETE" || method == "OPTIONS";
}

fn should_retry_status(status: i64) -> bool {
    return status == 429 || status == 502 || status == 503 || status == 504;
}

inline fn build_request<F>(c: Client&, url_or_path: const u8[:],
                           lines: u8[>..]&, payload: u8[>..]&,
                           media: u8[>..]&, full_url: u8[>..]&) {
    lines.append(c.default_headers);
    var query_buf: u8[>..] = [];
    var refused: u8[>..] = [];
    var req = Request {
        lines: lines,
        payload: payload,
        query_buf: query_buf,
        media: media,
        refused: refused,
    };
    F(req);
    if refused.len > 0 {
        fail(0, refused);
    }
    if starts_with(media, "multipart/form-data;") {
        format(payload, "--", MULTIPART_BOUNDARY, "--\r\n");
    }
    if c.auto_decompress && !has_header_line(lines, "Accept-Encoding") {
        lines.append("Accept-Encoding: gzip, deflate\r\n");
    }
    resolve_url(c.base_url, url_or_path, query_buf, full_url);
}

struct ErrBuf {
    status: i64 = 0,
    code: i32 = 0,
    call: u8[..32] = [],
    detail: u8[..256] = [],
}

fn execute_request(c: Client&, method: const u8[:], full_url: u8[>..]&,
                   lines: u8[>..]&, payload: u8[>..]&, media: u8[>..]&,
                   out_err: ErrBuf&) -> Response {
    var force_get = false;
    var redirects: i64 = 0;
    var fields_buf: u8[>..] = [];
    var out_body: u8[>..] = [];
    var final_status: i64 = 0;

    loop {
        var status: i64 = 0;
        var err = http::Error { .. };
        var attempts: i64 = 0;
        loop {
            var req_lines: u8[>..] = [];
            req_lines.append(lines);
            var req_payload: u8[>..] = [];
            req_payload.append(payload);
            let inner = http::ClientRequest {
                lines: req_lines,
                payload: req_payload,
                media: media,
            };
            let active_method: const u8[:] = if force_get { "GET" } else { method };
            let res, e = http::exchange(c.session, active_method, full_url, inner);
            status = res.status;
            fields_buf.clear();
            fields_buf.append(res.fields);
            out_body.clear();
            out_body.append(res.body);
            err = e;
            let retry_err = err.code != 0 && err.call != "url" && err.call != "header" && err.call != "body";
            let retry_st = err.code == 0 && should_retry_status(status);
            let can_retry = if force_get { true } else { is_idempotent_method(method) };
            if (!retry_err && !retry_st) || !can_retry || attempts >= c.max_retries {
                break;
            }
            attempts++;
            if c.retry_backoff_ms > 0 {
                sleep_ms(c.retry_backoff_ms * attempts);
            }
        }

        if err.code != 0 {
            out_err.status = 0;
            out_err.code = err.code as! i32;
            out_err.call.append(err.call);
            if err.call == "tls" {
                let msg = tls::error_text();
                let take = if msg.len > 256 { 256 } else { msg.len };
                out_err.detail.append(msg[..take]);
            }
            return Response { status: 0, fields: [], body: [] };
        }

        let is_redir = status == 301 || status == 302 || status == 303
                    || status == 307 || status == 308;
        if is_redir && redirects < c.max_redirects {
            let loc, has_loc = http::field_in(fields_buf, "Location");
            if has_loc && loc.len > 0 {
                var next_url: u8[>..] = [];
                if resolve_redirect(full_url, http::trim_ows(loc), next_url) {
                    let prev_u, prev_ok = http::parse_url(full_url);
                    let next_u, next_ok = http::parse_url(next_url);
                    if prev_ok && next_ok && (prev_u.authority != next_u.authority || prev_u.secure != next_u.secure) {
                        strip_header_line(lines, "Authorization");
                    }
                    if (status == 301 || status == 302 || status == 303)
                        && !force_get
                        && (method == "POST" || method == "PUT" || method == "PATCH") {
                        force_get = true;
                        payload.clear();
                        media.clear();
                    }
                    full_url.clear();
                    full_url.append(next_url);
                    redirects++;
                    continue;
                }
            }
        }

        final_status = status;
        break;
    }

    if c.auto_decompress && out_body.len > 0 {
        let enc, has = http::field_in(fields_buf, "Content-Encoding");
        if has {
            let trimmed = http::trim_ows(enc);
            if http::same_name(trimmed, "gzip") || http::same_name(trimmed, "x-gzip") {
                var plain: u8[>..] = [];
                if !gunzip(out_body, plain, c.session.max_body) {
                    out_err.status = final_status;
                    out_err.call.append("decompress");
                    out_err.detail.append("invalid gzip body");
                    return Response { status: 0, fields: [], body: [] };
                }
                out_body.clear();
                out_body.append(plain);
            } else if http::same_name(trimmed, "deflate") {
                var plain: u8[>..] = [];
                if !inflate_zlib(out_body, plain, c.session.max_body) {
                    out_err.status = final_status;
                    out_err.call.append("decompress");
                    out_err.detail.append("invalid deflate body");
                    return Response { status: 0, fields: [], body: [] };
                }
                out_body.clear();
                out_body.append(plain);
            }
        }
    }

    var out_fields: u8[..8192] = [];
    out_fields.append(fields_buf);
    return Response {
        status: final_status,
        fields: out_fields,
        body: copy(out_body),
    };
}

inline fn request<F>(c: Client&, method: const u8[:], url_or_path: const u8[:]) -> Response {
    var lines: u8[>..] = [];
    var payload: u8[>..] = [];
    var media: u8[>..] = [];
    var full_url: u8[>..] = [];
    build_request(c, url_or_path, lines, payload, media, full_url) { r => F(r); };
    var err = ErrBuf { .. };
    let res = execute_request(c, method, full_url, lines, payload, media, err);
    if err.call.len > 0 {
        fail(err.status, err.call, err.code, err.detail);
    }
    return res;
}

inline fn get<F>(c: Client&, url: const u8[:]) -> Response { return request(c, "GET", url) { r => F(r); }; }
inline fn post<F>(c: Client&, url: const u8[:]) -> Response { return request(c, "POST", url) { r => F(r); }; }
inline fn put<F>(c: Client&, url: const u8[:]) -> Response { return request(c, "PUT", url) { r => F(r); }; }
inline fn patch<F>(c: Client&, url: const u8[:]) -> Response { return request(c, "PATCH", url) { r => F(r); }; }
inline fn del<F>(c: Client&, url: const u8[:]) -> Response { return request(c, "DELETE", url) { r => F(r); }; }
inline fn head<F>(c: Client&, url: const u8[:]) -> Response { return request(c, "HEAD", url) { r => F(r); }; }
inline fn options<F>(c: Client&, url: const u8[:]) -> Response { return request(c, "OPTIONS", url) { r => F(r); }; }

inline fn get(c, url: const u8[:]) -> Response { return request(c, "GET", url) { _ => }; }
inline fn post(c, url: const u8[:]) -> Response { return request(c, "POST", url) { _ => }; }
inline fn put(c, url: const u8[:]) -> Response { return request(c, "PUT", url) { _ => }; }
inline fn patch(c, url: const u8[:]) -> Response { return request(c, "PATCH", url) { _ => }; }
inline fn del(c, url: const u8[:]) -> Response { return request(c, "DELETE", url) { _ => }; }
inline fn head(c, url: const u8[:]) -> Response { return request(c, "HEAD", url) { _ => }; }
inline fn options(c, url: const u8[:]) -> Response { return request(c, "OPTIONS", url) { _ => }; }

fn get(url, timeout_ms: i64 = 30000) -> Response {
    var c = client("", timeout_ms);
    defer free(c);
    return get(c, url);
}

fn head(url, timeout_ms: i64 = 30000) -> Response {
    var c = client("", timeout_ms);
    defer free(c);
    return head(c, url);
}

fn del(url, timeout_ms: i64 = 30000) -> Response {
    var c = client("", timeout_ms);
    defer free(c);
    return del(c, url);
}

fn post(url, media: const u8[:], bytes: const u8[:], timeout_ms: i64 = 30000) -> Response {
    var c = client("", timeout_ms);
    defer free(c);
    return post(c, url) { r => r.body(media, bytes); };
}

fn post_json<T>(url: const u8[:], value: T, timeout_ms: i64 = 30000) -> Response {
    var c = client("", timeout_ms);
    defer free(c);
    return post(c, url) { r => r.json(value); };
}

fn put_json<T>(url: const u8[:], value: T, timeout_ms: i64 = 30000) -> Response {
    var c = client("", timeout_ms);
    defer free(c);
    return put(c, url) { r => r.json(value); };
}

fn patch_json<T>(url: const u8[:], value: T, timeout_ms: i64 = 30000) -> Response {
    var c = client("", timeout_ms);
    defer free(c);
    return patch(c, url) { r => r.json(value); };
}

// Socketless mock exchange for testing request serialization and response parsing offline.
inline fn exchange_mock<F>(c: Client&, method: const u8[:], url_or_path: const u8[:],
                           raw_res: const u8[:], out_wire: u8[>..]&) -> Response {
    var lines: u8[>..] = [];
    var payload: u8[>..] = [];
    var media: u8[>..] = [];
    var full_url: u8[>..] = [];
    build_request(c, url_or_path, lines, payload, media, full_url) { r => F(r); };

    let u, uok = http::parse_url(full_url);
    guard uok else {
        fail(0, "url");
    }
    let inner = http::ClientRequest {
        lines: lines,
        payload: payload,
        media: media,
    };
    out_wire.clear();
    http::write_request(out_wire, method, u, inner);

    var cr = http::ClientResponse { .. };
    let status = http::read_response(raw_res, true, method == "HEAD", c.session.max_body, cr);
    if status != http::READ_COMPLETE && status != http::READ_AT_CLOSE {
        fail(0, "response");
    }
    var out_body = copy(cr.body);
    let dok, derr = maybe_decompress(c, cr.fields, out_body);
    if !dok {
        fail(cr.status, "decompress", 0, derr);
    }
    return Response {
        status: cr.status,
        fields: cr.fields,
        body: out_body,
    };
}
