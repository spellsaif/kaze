import std;
import os;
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

struct ZeroCopyUser {
    id: i64 = 0,
    name: const u8[:] = "",
}

struct Profile {
    id: i64 = 0,
    score: kaze::Nullable<i64>,
    bio: kaze::Nullable<u8[>..]>,
}

struct CustomTag {
    raw: u8[>..] = [],
}

fn kaze::to_json(v: const CustomTag&, out: u8[>..]&) {
    out.push('"');
    out.append("tag:");
    out.append(v.raw);
    out.push('"');
}

fn kaze::from_json(out: CustomTag&, text: const u8[:], r: kaze::Reader&, scratch: u8[>..]&) {
    let s = kaze::read_string_from(text, r, scratch);
    out.raw.clear();
    if starts_with(s, "tag:") {
        out.raw.append(s[4..]);
    } else {
        out.raw.append(s);
    }
}

struct TaggedItem {
    tag: CustomTag,
}

fn test_mock_requests_and_json() {
    let errs = kaze::run() {
        var c = kaze::client("https://api.example.com/v1/");
        defer kaze::free(c);
        assert(c.bearer("top-secret"));
        assert(!c.header("Bad\r\nName", "val"));
        assert(!c.header("Host", "evil.com"));
        assert(!c.header("Content-Length", "999"));
        assert(!c.header("Transfer-Encoding", "chunked"));
        assert(!c.header("Connection", "close"));

        var wire: u8[>..] = [];
        let body_str = "{\"id\":7,\"age\":23,\"name\":\"Shaheen\"}";
        var raw_res: u8[>..] = [];
        format(raw_res, "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nX-Req-Id: abc\r\nX-Multi: 1\r\nX-Multi: 2\r\nContent-Length: ", body_str.len, "\r\n\r\n", body_str);

        let res = kaze::exchange_mock(c, "POST", "/users", raw_res, wire) { req =>
            req.query("role", "admin user");
            req.header("X-Trace", "trace-1");
            req.json(CreateUser { name: "Shaheen", age: 23 });
        };

        assert(find(wire, "POST /v1/users?role=admin%20user HTTP/1.1\r\n") >= 0);
        assert(find(wire, "Host: api.example.com\r\n") >= 0);
        assert(find(wire, "Authorization: Bearer top-secret\r\n") >= 0);
        assert(find(wire, "X-Trace: trace-1\r\n") >= 0);
        assert(find(wire, "Content-Type: application/json\r\n") >= 0);
        assert(find(wire, "{\"name\":\"Shaheen\",\"age\":23}") >= 0);

        assert(res.status == 201);
        assert(res.ok());
        assert(!res.is_redirect() && !res.is_client_error() && !res.is_server_error());
        res.ensure_ok();
        let ct, has_ct = res.content_type();
        assert(has_ct && ct == "application/json");
        assert(res.bytes() == body_str);

        let req_id, has_id = res.header("x-req-id");
        assert(has_id && req_id == "abc");

        var multi_count: i64 = 0;
        res.each_header() { k, _ =>
            if http::same_name(k, "X-Multi") { multi_count++; }
        };
        assert(multi_count == 2);

        var u = User { .. };
        res.json(u);
        assert(u.id == 7 && u.age == 23 && u.name == "Shaheen");
    };
    for e in errs {
        print("unexpected error:", e.call, e.detail);
        assert(false);
    }
}

fn test_url_auth_forms_multipart_cookies() {
    let errs = kaze::run() {
        // Long base_url (> 256 bytes) is supported.
        var long_path: u8[>..] = [];
        long_path.append("https://example.com/");
        for _ in 300 { long_path.push('a'); }
        var c_long = kaze::client(long_path);
        defer kaze::free(c_long);
        var wire: u8[>..] = [];
        let _ = kaze::exchange_mock(c_long, "GET", "/ping", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", wire) { _ => };
        assert(find(wire, "GET /") >= 0);

        var c = kaze::client("https://api.example.com/v1");
        defer kaze::free(c);

        // Fragment preserved after query insertion.
        let _ = kaze::exchange_mock(c, "GET", "/users#section", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", wire) { req =>
            req.query("a", "1");
        };
        assert(find(wire, "GET /v1/users?a=1 HTTP/1.1\r\n") >= 0);

        // Basic auth and form encoding (+ for space).
        assert(c.basic("alice", "s3cr3t"));
        let _ = kaze::exchange_mock(c, "POST", "/login", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", wire) { req =>
            req.form("user", "alice smith");
            req.form("pin", "42");
        };
        assert(find(wire, "Authorization: Basic YWxpY2U6czNjcjN0\r\n") >= 0);
        assert(find(wire, "Content-Type: application/x-www-form-urlencoded\r\n") >= 0);
        assert(find(wire, "user=alice+smith&pin=42") >= 0);

        // Multipart form-data.
        c.clear_headers();
        let _ = kaze::exchange_mock(c, "POST", "/upload", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", wire) { req =>
            req.part("title", "hello");
            req.file("doc", "a.txt", "text/plain", "file-bytes");
        };
        assert(find(wire, "Content-Type: multipart/form-data; boundary=----kaze-boundary-7f3a9c1e\r\n") >= 0);
        assert(find(wire, "filename=\"a.txt\"") >= 0);
        assert(find(wire, "file-bytes\r\n------kaze-boundary-7f3a9c1e--\r\n") >= 0);

        // CookieJar round-trip.
        var jar = kaze::cookie_jar();
        let set_res = kaze::exchange_mock(c, "GET", "/set", "HTTP/1.1 200 OK\r\nSet-Cookie: sid=xyz123; Path=/; HttpOnly\r\nContent-Length: 0\r\n\r\n", wire) { _ => };
        set_res.save_cookies(jar, "api.example.com");
        let _ = kaze::exchange_mock(c, "GET", "/me", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", wire) { req =>
            req.cookies(jar, "api.example.com");
        };
        assert(find(wire, "Cookie: sid=xyz123\r\n") >= 0);
        jar.clear_cookies();
    };
    assert(errs.len == 0);
}

fn test_compression() {
    let errs = kaze::run() {
        var c = kaze::client("http://example.com");
        defer kaze::free(c);
        var wire: u8[>..] = [];

        let gz_bytes: u8[36] = [31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 203, 72, 205, 201, 201, 87, 72, 175, 202, 44, 80, 40, 207, 47, 202, 73, 1, 0, 107, 125, 232, 183, 16, 0, 0, 0];
        var gz_res: u8[>..] = [];
        format(gz_res, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ", gz_bytes.len, "\r\n\r\n", gz_bytes);
        let r1 = kaze::exchange_mock(c, "GET", "/gz", gz_res, wire) { _ => };
        assert(find(wire, "Accept-Encoding: gzip, deflate\r\n") >= 0);
        assert(r1.text() == "hello gzip world");

        let zl_bytes: u8[27] = [120, 156, 203, 72, 205, 201, 201, 87, 72, 73, 77, 203, 73, 44, 73, 85, 40, 207, 47, 202, 73, 1, 0, 72, 169, 7, 82];
        var zl_res: u8[>..] = [];
        format(zl_res, "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: ", zl_bytes.len, "\r\n\r\n", zl_bytes);
        let r2 = kaze::exchange_mock(c, "GET", "/zl", zl_res, wire) { _ => };
        assert(r2.text() == "hello deflate world");
    };
    assert(errs.len == 0);
}

fn test_json_features_and_edge_cases() {
    let errs = kaze::run() {
        var c = kaze::client("http://example.com");
        defer kaze::free(c);
        var wire: u8[>..] = [];

        // Top-level array send and receive.
        let nums: i64[>..] = [10, 20, 30];
        let r_arr = kaze::exchange_mock(c, "POST", "/nums", "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n[1,2,3]", wire) { req =>
            req.json(nums);
        };
        assert(find(wire, "[10,20,30]") >= 0);
        var parsed_arr: i64[>..] = [];
        r_arr.json(parsed_arr);
        assert(parsed_arr.len == 3 && parsed_arr[0] == 1 && parsed_arr[2] == 3);

        // Top-level primitive and scientific notation integer.
        let r_int = kaze::exchange_mock(c, "GET", "/sci", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n1e2", wire) { _ => };
        var sci: i64 = 0;
        r_int.json(sci);
        assert(sci == 100);

        // Nullable<T> fields and zero-copy const u8[:] with json_with.
        let prof_body = "{\"id\":5,\"bio\":null,\"score\":42}";
        var prof_raw: u8[>..] = [];
        format(prof_raw, "HTTP/1.1 200 OK\r\nContent-Length: ", prof_body.len, "\r\n\r\n", prof_body);
        let r_prof = kaze::exchange_mock(c, "GET", "/p", prof_raw, wire) { _ => };
        let prof = r_prof.json<Profile>();
        assert(prof.id == 5 && !prof.bio.has && prof.score.has && prof.score.value == 42);

        var scratch: u8[>..] = [];
        let zc_body = "{\"id\":9,\"name\":\"hi\\n\\uD83D\\uDE00\"}";
        var zc_raw: u8[>..] = [];
        format(zc_raw, "HTTP/1.1 200 OK\r\nContent-Length: ", zc_body.len, "\r\n\r\n", zc_body);
        let r_zc = kaze::exchange_mock(c, "GET", "/zc", zc_raw, wire) { _ => };
        var zc = ZeroCopyUser { .. };
        r_zc.json_with(scratch, zc);
        assert(zc.id == 9 && zc.name == "hi\n\xF0\x9F\x98\x80");

        // Custom to_json / from_json and pretty printing.
        let tag_body = "{\"tag\":\"tag:ok\"}";
        var tag_raw: u8[>..] = [];
        format(tag_raw, "HTTP/1.1 200 OK\r\nContent-Length: ", tag_body.len, "\r\n\r\n", tag_body);
        let r_tag = kaze::exchange_mock(c, "POST", "/tag", tag_raw, wire) { req =>
            var t: u8[>..] = [];
            t.append("v1");
            req.json_pretty(TaggedItem { tag: CustomTag { raw: copy(t) } });
        };
        assert(find(wire, "{\n  \"tag\": \"tag:v1\"\n}") >= 0);
        let ti = r_tag.json<TaggedItem>();
        assert(ti.tag.raw == "ok");
    };
    assert(errs.len == 0);
}

fn test_errors_and_chunked() {
    let errs = kaze::run() {
        var c = kaze::client("http://example.com");
        defer kaze::free(c);

        // Chunked response decoding.
        var wire: u8[>..] = [];
        let chunked_res = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let res = kaze::exchange_mock(c, "GET", "/ping", chunked_res, wire) { _ => };
        assert(res.ok() && res.text() == "hello world");

        // ensure_ok unwinds on 404 and caps detail at 512 bytes.
        var big_body: u8[>..] = [];
        for _ in 700 { big_body.push('x'); }
        var raw_404: u8[>..] = [];
        format(raw_404, "HTTP/1.1 404 Not Found\r\nContent-Length: ", big_body.len, "\r\n\r\n", big_body);
        let err_404 = kaze::run() {
            let r404 = kaze::exchange_mock(c, "GET", "/missing", raw_404, wire) { _ => };
            assert(!r404.ok() && r404.is_client_error());
            r404.ensure_ok();
        };
        assert(err_404.len == 1);
        for e in err_404 {
            assert(e.status == 404 && e.call == "http_status" && e.detail.len == 512);
        }

        // Invalid JSON unwinds in res.json().
        let err_json = kaze::run() {
            let rbad = kaze::exchange_mock(c, "GET", "/bad", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{", wire) { _ => };
            var u = User { .. };
            rbad.json(u);
        };
        assert(err_json.len == 1);
        for e in err_json {
            assert(e.call == "invalid_json");
        }

        // Refused header unwinds inside kaze::run().
        let err_hdr = kaze::run() {
            let _ = kaze::exchange_mock(c, "GET", "/bad", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", wire) { req =>
                req.header("X-Bad", "val\r\nInject: evil");
            };
        };
        assert(err_hdr.len == 1);
        for e in err_hdr {
            assert(e.call == "header");
        }
    };
    assert(errs.len == 0);
}

var retry_hits: i64 = 0;

fn handle_loopback(req: const http::Request&, body: const u8[:], out: http::Reply) {
    let path = http::path_of(req.target);
    if path == "/hello" {
        http::respond(out, 200, "application/json", str("{\"id\":1,\"age\":30,\"name\":\"", req.method, "\"}"));
    } else if path == "/echo" {
        http::respond(out, 200, "text/plain", str(req.method, ":", body));
    } else if path == "/redir302" {
        http::start(out, 302);
        http::field(out, "Location", "/hello");
        http::finish(out, http::NO_TYPE, "");
    } else if path == "/redir307" {
        http::start(out, 307);
        http::field(out, "Location", "/echo");
        http::finish(out, http::NO_TYPE, "");
    } else if path == "/flaky" {
        retry_hits++;
        if retry_hits == 1 {
            http::respond(out, 503, "text/plain", "busy");
        } else {
            http::respond(out, 200, "text/plain", "recovered");
        }
    } else {
        http::respond(out, 404, "text/plain", "nope");
    }
}

thread_fn loopback_worker(cfg: http::Config) {
    let _ = http::serve(cfg) { req, body, out => handle_loopback(req, body, out); };
}

fn unix_socket_addr(name: const u8[:]) -> u8[>..] {
    var dir: u8[>..] = [];
    var a: u8[>..] = [];
    if env("TMPDIR", dir) && dir.len > 0 { format(a, "unix:", dir, "/", name); }
    else { format(a, "unix:/tmp/", name); }
    return a;
}

fn run_loopback_1(addr: const u8[:]) {
    let errs1 = kaze::run() {
        var c = kaze::client("http://localhost");
        defer kaze::free(c);
        c.via(addr);
        c.max_body(1 << 20);

        let r1 = kaze::get(c, "/hello");
        assert(r1.ok());
        let u1 = r1.json<User>();
        assert(u1.name == "GET");

        let r_head = kaze::head(c, "/hello");
        assert(r_head.status == 200 && r_head.text().len == 0);

        let r_opt = kaze::options(c, "/hello");
        assert(r_opt.status == 200);
    };
    assert(errs1.len == 0);
}

fn run_loopback_2(addr: const u8[:]) {
    let errs2 = kaze::run() {
        var c = kaze::client("http://localhost");
        defer kaze::free(c);
        c.via(addr);

        let r_put = kaze::put(c, "/echo") { req => req.body("text/plain", "p"); };
        assert(r_put.text() == "PUT:p");

        let r_patch = kaze::patch(c, "/echo") { req => req.body("text/plain", "q"); };
        assert(r_patch.text() == "PATCH:q");

        let r_del = kaze::del(c, "/echo");
        assert(r_del.text() == "DELETE:");
    };
    assert(errs2.len == 0);
}

fn run_loopback_3(addr: const u8[:]) {
    let errs3 = kaze::run() {
        var c2 = kaze::client("http://localhost");
        defer kaze::free(c2);
        c2.via(addr);
        c2.max_body(1 << 20);
        c2.retries(2, 5);

        // 302 switches POST -> GET.
        let r_302 = kaze::post(c2, "/redir302") { req => req.body("text/plain", "drop"); };
        assert(r_302.status == 200);
        assert(r_302.json<User>().name == "GET");

        // 307 preserves POST and body.
        let r_307 = kaze::post(c2, "/redir307") { req => req.body("text/plain", "keep"); };
        assert(r_307.text() == "POST:keep");

        // Retry on 503.
        let r_flaky = kaze::get(c2, "/flaky");
        assert(r_flaky.status == 200 && r_flaky.text() == "recovered");
    };
    for e in errs3 {
        print("errs3:", e.status, e.call, e.code, e.detail);
    }
    assert(errs3.len == 0);
}

fn test_loopback_http() {
    let addr = unix_socket_addr("kaze_test_loopback.sock");
    let cfg = http::Config { address: addr, workers: 1, .. };
    let worker = thread_spawn(loopback_worker, cfg);
    for _ in 200 {
        var s, e = http::connect(addr, 0, 500);
        if e.code == 0 {
            http::hangup(s);
            break;
        }
        sleep_ms(10);
    }

    run_loopback_1(addr);
    run_loopback_2(addr);
    run_loopback_3(addr);
    http::stop();
    thread_wait(worker);

    var tc, tok = kaze::client_trusting("", "https://example.com");
    defer kaze::free(tc);
    assert(!tok);
}

fn main() {
    test_loopback_http();
    test_mock_requests_and_json();
    test_url_auth_forms_multipart_cookies();
    test_compression();
    test_json_features_and_edge_cases();
    test_errors_and_chunked();
    print("kaze_test: ok");
}
