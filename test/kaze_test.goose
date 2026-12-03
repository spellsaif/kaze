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

fn test_mock_requests_and_json() {
    let errs = kaze::run() {
        var c = kaze::client("https://api.example.com/v1/");
        defer kaze::free(c);
        assert(c.bearer("top-secret"));
        assert(!c.header("Bad\r\nName", "val"));

        var wire: u8[>..] = [];
        let body_str = "{\"id\":7,\"age\":23,\"name\":\"Shaheen\"}";
        var raw_res: u8[>..] = [];
        format(raw_res, "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nX-Req-Id: abc\r\nContent-Length: ", body_str.len, "\r\n\r\n", body_str);

        let res = kaze::exchange_mock(c, "POST", "/users", raw_res, wire) { req =>
            req.query("role", "admin user");
            req.header("X-Trace", "trace-1");
            req.json(CreateUser { name: "Shaheen", age: 23 });
        };

        assert(find(wire, "POST /v1/users?role=admin+user HTTP/1.1\r\n") >= 0);
        assert(find(wire, "Host: api.example.com\r\n") >= 0);
        assert(find(wire, "Authorization: Bearer top-secret\r\n") >= 0);
        assert(find(wire, "X-Trace: trace-1\r\n") >= 0);
        assert(find(wire, "Content-Type: application/json\r\n") >= 0);
        assert(find(wire, "{\"name\":\"Shaheen\",\"age\":23}") >= 0);

        assert(res.status == 201);
        assert(res.ok());
        res.ensure_ok();
        let req_id, has_id = res.header("x-req-id");
        assert(has_id && req_id == "abc");

        var u = User { .. };
        res.json(u);
        assert(u.id == 7 && u.age == 23 && u.name == "Shaheen");
    };
    for e in errs {
        print("unexpected error:", e.call, e.detail);
        assert(false);
    }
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

        // ensure_ok unwinds on 404.
        let err_404 = kaze::run() {
            let r404 = kaze::exchange_mock(c, "GET", "/missing", "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found", wire) { _ => };
            assert(!r404.ok());
            r404.ensure_ok();
        };
        assert(err_404.len == 1);
        for e in err_404 {
            assert(e.status == 404 && e.call == "http_status");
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

fn main() {
    test_mock_requests_and_json();
    test_errors_and_chunked();
    print("kaze_test: ok");
}
