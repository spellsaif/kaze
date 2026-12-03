namespace kaze;

import std;
import http from "github.com/kaitk/goose-http@v0.5.20";
import tls from "github.com/kaitk/goose-tls@v0.0.6";
import http.client;
import .json;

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

struct Client {
    session: http::Session,
    base_url: u8[..256],
    default_headers: u8[>..] = [],
}

fn client(base_url: const u8[:] = "", timeout_ms: i64 = 30000) -> Client {
    var base: u8[..256] = [];
    base.append(base_url);
    while base.len > 0 && base[base.len - 1] == '/' {
        base.resize(base.len - 1);
    }
    return Client {
        session: http::session(timeout_ms),
        base_url: base,
        default_headers: [],
    };
}

fn free(c: Client&) {
    http::free(c.session);
}

fn header(c: Client&, name: const u8[:], value: const u8[:]) -> bool {
    let trimmed = http::trim_ows(value);
    guard http::is_field(name, trimmed) else { return false; }
    format(c.default_headers, name, ": ", trimmed, "\r\n");
    return true;
}

fn bearer(c: Client&, token: const u8[:]) -> bool {
    var val: u8[>..] = [];
    val.append("Bearer ");
    val.append(token);
    return header(c, "Authorization", val);
}

struct Request {
    lines: u8[>..]&,
    payload: u8[>..]&,
    query_buf: u8[>..]&,
    media: u8[>..]&,
    refused: u8[>..]&,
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

fn body(r: Request&, media: const u8[:], bytes: const u8[:]) {
    if r.media.len > 0 || r.payload.len > 0 {
        if r.refused.len == 0 { r.refused.append("body"); }
        return;
    }
    r.media.append(media);
    r.payload.append(bytes);
}

fn json<T>(r: Request&, value: T) {
    if r.media.len > 0 || r.payload.len > 0 {
        if r.refused.len == 0 { r.refused.append("body"); }
        return;
    }
    r.media.append("application/json");
    value.to_json(r.payload);
}

fn push_pct_encoded(out: u8[>..]&, s: const u8[:]) {
    let hex = "0123456789ABCDEF";
    for i in s.len {
        let c = s[i];
        let unreserved = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
        if unreserved {
            out.push(c);
        } else if c == ' ' {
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
    push_pct_encoded(r.query_buf, key);
    r.query_buf.push('=');
    push_pct_encoded(r.query_buf, value);
}

struct Response {
    status: i64 = 0,
    fields: u8[..8192],
    body: u8[>..],
}

fn ok(r: const Response&) -> bool {
    return r.status >= 200 && r.status < 300;
}

fn ensure_ok(r) {
    guard ok(r) else {
        fail(r.status, "http_status", 0, r.body);
    }
}

fn header(r: const Response&, name: const u8[:]) -> const u8[:], bool {
    return http::field_in(r.fields, name);
}

fn text(r: const Response&) -> const u8[:] {
    return r.body;
}

fn json<T>(r: const Response&, out: T&) {
    var scratch: u8[>..] = [];
    scratch.resize(r.body.len, 0 as u8);
    scratch.clear();
    var rd = reader(r.body);
    parse_struct(r.body, rd, scratch, out);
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
        out.append(base);
        if url_or_path.len > 0 && url_or_path[0] != '/' { out.push('/'); }
        out.append(url_or_path);
    }
    if extra_query.len > 0 {
        out.push(if find(out, "?") >= 0 { '&' } else { '?' });
        out.append(extra_query);
    }
}

inline fn request<F>(c: Client&, method: const u8[:], url_or_path: const u8[:]) -> Response {
    var lines: u8[>..] = [];
    lines.append(c.default_headers);
    var payload: u8[>..] = [];
    var query_buf: u8[>..] = [];
    var media: u8[>..] = [];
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
    var full_url: u8[>..] = [];
    resolve_url(c.base_url, url_or_path, query_buf, full_url);
    let inner = http::ClientRequest {
        lines: lines,
        payload: payload,
        media: media,
        refused: refused,
    };
    let res, err = http::exchange(c.session, method, full_url, inner);
    if err.code != 0 {
        fail(0, err.call, err.code);
    }
    return Response {
        status: res.status,
        fields: res.fields,
        body: copy(res.body),
    };
}

inline fn get<F>(c: Client&, url: const u8[:]) -> Response { return request(c, "GET", url) { r => F(r); }; }
inline fn post<F>(c: Client&, url: const u8[:]) -> Response { return request(c, "POST", url) { r => F(r); }; }
inline fn put<F>(c: Client&, url: const u8[:]) -> Response { return request(c, "PUT", url) { r => F(r); }; }
inline fn patch<F>(c: Client&, url: const u8[:]) -> Response { return request(c, "PATCH", url) { r => F(r); }; }
inline fn del<F>(c: Client&, url: const u8[:]) -> Response { return request(c, "DELETE", url) { r => F(r); }; }

fn get(c, url: const u8[:]) -> Response { return request(c, "GET", url) { _ => }; }
fn del(c, url: const u8[:]) -> Response { return request(c, "DELETE", url) { _ => }; }

fn get(url, timeout_ms: i64 = 30000) -> Response {
    var c = client("", timeout_ms);
    defer free(c);
    return get(c, url);
}

fn post_json<T>(url: const u8[:], value: T, timeout_ms: i64 = 30000) -> Response {
    var c = client("", timeout_ms);
    defer free(c);
    return post(c, url) { r => r.json(value); };
}

fn del(url, timeout_ms: i64 = 30000) -> Response {
    var c = client("", timeout_ms);
    defer free(c);
    return del(c, url);
}

// Socketless mock exchange for testing request serialization and response parsing offline.
inline fn exchange_mock<F>(c: Client&, method: const u8[:], url_or_path: const u8[:],
                           raw_res: const u8[:], out_wire: u8[>..]&) -> Response {
    var lines: u8[>..] = [];
    lines.append(c.default_headers);
    var payload: u8[>..] = [];
    var query_buf: u8[>..] = [];
    var media: u8[>..] = [];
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
    var full_url: u8[>..] = [];
    resolve_url(c.base_url, url_or_path, query_buf, full_url);
    let u, uok = http::parse_url(full_url);
    guard uok else {
        fail(0, "url");
        return Response { .. };
    }
    let inner = http::ClientRequest {
        lines: lines,
        payload: payload,
        media: media,
        refused: refused,
    };
    out_wire.clear();
    http::write_request(out_wire, method, u, inner);

    var cr = http::ClientResponse { .. };
    let status = http::read_response(raw_res, true, method == "HEAD", c.session.max_body, cr);
    if status != http::READ_COMPLETE && status != http::READ_AT_CLOSE {
        fail(0, "response");
    }
    return Response {
        status: cr.status,
        fields: cr.fields,
        body: copy(cr.body),
    };
}
