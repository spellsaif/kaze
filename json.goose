namespace kaze;

import std;
import http from "github.com/kaitk/goose-http@v0.5.20";

let MAX_I64: u64 = 9223372036854775807;

fn field_json(out: u8[>..]&, v: i8, rank: i32) { format(out, v); }
fn field_json(out: u8[>..]&, v: i16, rank: i32) { format(out, v); }
fn field_json(out: u8[>..]&, v: i32, rank: i32) { format(out, v); }
fn field_json(out: u8[>..]&, v: i64, rank: i32) { format(out, v); }
fn field_json(out: u8[>..]&, v: u8, rank: i32) { format(out, v); }
fn field_json(out: u8[>..]&, v: u16, rank: i32) { format(out, v); }
fn field_json(out: u8[>..]&, v: u32, rank: i32) { format(out, v); }
fn field_json(out: u8[>..]&, v: u64, rank: i32) { format(out, v); }
fn field_json(out: u8[>..]&, v: f32, rank: i32) { format_json_f64(out, v); }
fn field_json(out: u8[>..]&, v: f64, rank: i32) { format_json_f64(out, v); }
fn field_json(out: u8[>..]&, v: bool, rank: i32) { out.append(if v { "true" } else { "false" }); }

// Handles const u8[:], fixed/limited u8 arrays, and non-u8 arrays uniformly so
// u8[..N] does not tie between a concrete const u8[:] overload and const T[:].
fn field_json<T>(out: u8[>..]&, xs: const T[:], rank: i32) {
    const if same<T, u8> {
        http::json_string(out, xs);
    } else {
        out.push('[');
        var first = true;
        for x in xs {
            if !first { out.push(','); }
            first = false;
            field_json(out, x, 0 as i32);
        }
        out.push(']');
    }
}

struct Nullable<T> {
    has: bool = false,
    value: T,
}

fn some<T>(value: T) -> Nullable<T> {
    return Nullable<T> { has: true, value: value };
}

fn none<T>() -> Nullable<T> {
    return Nullable<T> { has: false, value: default<T>() };
}

fn field_json<T>(out: u8[>..]&, v: const Nullable<T>&, rank: i32) {
    if !v.has {
        out.append("null");
        return;
    }
    field_json(out, v.value, 0 as i32);
}

// Integer-to-float widening ranks last in Goose, so nested structs match here
// only when no primitive or slice/array overload applies.
fn field_json<T>(out: u8[>..]&, v: const T&, rank: f64) {
    v.to_json(out);
}

fn write_json<T>(out: u8[>..]&, v: const T&) {
    field_json(out, v, 0 as i32);
}

fn format_json_pretty(compact: const u8[:], out: u8[>..]&, indent: i64 = 2) {
    var depth: i64 = 0;
    var i: i64 = 0;
    var in_str = false;
    while i < compact.len {
        let c = compact[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < compact.len {
                i++;
                out.push(compact[i]);
            } else if c == '"' {
                in_str = false;
            }
            i++;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
        } else if c == '{' || c == '[' {
            out.push(c);
            if i + 1 < compact.len && compact[i + 1] == (if c == '{' { '}' } else { ']' }) {
                out.push(compact[i + 1]);
                i += 2;
                continue;
            }
            depth++;
            out.push('\n');
            for _ in depth * indent { out.push(' '); }
        } else if c == '}' || c == ']' {
            depth--;
            out.push('\n');
            for _ in depth * indent { out.push(' '); }
            out.push(c);
        } else if c == ',' {
            out.push(',');
            out.push('\n');
            for _ in depth * indent { out.push(' '); }
        } else if c == ':' {
            out.append(": ");
        } else if !is_space(c) {
            out.push(c);
        }
        i++;
    }
}

fn to_json_pretty<T>(v: const T&, out: u8[>..]&, indent: i64 = 2) {
    var compact: u8[>..] = [];
    write_json(compact, v);
    format_json_pretty(compact, out, indent);
}

fn format_json_f64(out: u8[>..]&, v: f64) {
    if v != v || v - v != 0.0 {
        out.append("null");
        return;
    }
    if v == 0.0 {
        out.append(if 1.0 / v < 0.0 { "-0.0" } else { "0.0" });
        return;
    }
    format(out, v);
}

fn format_fields<T>(out: u8[>..]&, v: const T&) {
    out.push('{');
    var first = true;
    const for <N, A> in fields<T> {
        if !first { out.push(','); }
        first = false;
        http::json_string(out, N);
        out.push(':');
        field_json(out, v.A, 0 as i32);
    }
    out.push('}');
}

fn to_json<T>(v: const T&, out: u8[>..]&) {
    format_fields(out, v);
}

struct Reader {
    text: const u8[:],
    pos: i64 = 0,
    error: const u8[:] = "",
    error_at: i64 = 0,
}

fn reader(text: const u8[:]) -> Reader {
    Reader { text: text, .. }
}

fn json_fail(r: Reader&, what: const u8[:]) {
    if r.error.len == 0 {
        r.error = what;
        r.error_at = r.pos;
    }
    r.pos = r.text.len;
}

fn finish(r: Reader&) -> bool {
    if r.error.len > 0 { return false; }
    peek(r);
    if r.pos < r.text.len {
        json_fail(r, "trailing input");
        return false;
    }
    return true;
}

fn is_space(c: u8) -> bool {
    c <= ' ' && (c == ' ' || c == '\n' || c == '\r' || c == '\t')
}

fn skip_space(text: const u8[:], pos: i64) -> i64 {
    var p = pos;
    while p < text.len && is_space(text[p]) { p++; }
    return p;
}

fn peek(r: Reader&) -> u8 {
    r.pos = skip_space(r.text, r.pos);
    return if r.pos < r.text.len { r.text[r.pos] } else { 0 };
}

fn scan_string(text: const u8[:], at: i64) -> i64, bool {
    guard at >= 0 else { return -1, false; }
    var pos = at;
    var escaped = false;
    while pos < text.len {
        let c = text[pos];
        if c == '"' { return pos, escaped; }
        if c == '\\' { escaped = true; pos += 2; continue; }
        if c < 0x20 { return -1, false; }
        pos++;
    }
    return -1, false;
}

fn hex4(text: const u8[:], at: i64) -> i32, bool {
    var cp = 0;
    for i in 4 {
        let d = ascii::hex_value(text[at + i]);
        if d < 0 { return 0, false; }
        cp = cp * 16 + d;
    }
    return cp as i32, true;
}

fn valid_escapes(text: const u8[:], from: i64, to: i64) -> bool {
    var pos = from;
    while pos < to {
        if text[pos] != '\\' { pos++; continue; }
        guard pos + 1 < to else { return false; }
        let e = text[pos + 1];
        if e == 'u' {
            guard pos + 6 <= to else { return false; }
            let cp, ok = hex4(text, pos + 2);
            guard ok else { return false; }
            pos += 6;
            if cp >= 0xDC00 && cp <= 0xDFFF { return false; }
            if cp >= 0xD800 && cp <= 0xDBFF {
                guard pos + 6 <= to && text[pos] == '\\' && text[pos + 1] == 'u' else { return false; }
                let lo, lo_ok = hex4(text, pos + 2);
                guard lo_ok && lo >= 0xDC00 && lo <= 0xDFFF else { return false; }
                pos += 6;
            }
        } else if e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't' {
            pos += 2;
        } else {
            return false;
        }
    }
    return true;
}

fn decode_string(text: const u8[:], at: i64, end: i64, out: u8[>..]&) -> const u8[:], bool {
    let first = out.len;
    var pos = at;
    while pos < end {
        let c = text[pos];
        pos++;
        if c != '\\' { out.push(c); continue; }
        let e = text[pos];
        pos++;
        if e == '"' || e == '\\' || e == '/' { out.push(e); }
        else if e == 'n' { out.push('\n'); }
        else if e == 't' { out.push('\t'); }
        else if e == 'r' { out.push('\r'); }
        else if e == 'b' { out.push(8); }
        else if e == 'f' { out.push(12); }
        else if e == 'u' {
            guard pos + 4 <= end else { return out[first..], false; }
            var cp, ok = hex4(text, pos);
            guard ok else { return out[first..], false; }
            pos += 4;
            if cp >= 0xDC00 && cp <= 0xDFFF { return out[first..], false; }
            if cp >= 0xD800 && cp <= 0xDBFF {
                guard pos + 6 <= end && text[pos] == '\\' && text[pos + 1] == 'u' else {
                    return out[first..], false;
                }
                let lo, lo_ok = hex4(text, pos + 2);
                guard lo_ok && lo >= 0xDC00 && lo <= 0xDFFF else {
                    return out[first..], false;
                }
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                pos += 6;
            }
            push_utf8(out, cp);
        }
        else { return out[first..], false; }
    }
    return out[first..], true;
}

struct JsonNumber {
    value: f64,
    int: i64,
    uint: u64,
    is_int: bool,
    is_uint: bool,
    end: i64,
}

fn scan_exponent(text: const u8[:], at: i64) -> i64, i64 {
    var pos = at;
    var neg = false;
    if pos < text.len && (text[pos] == '-' || text[pos] == '+') {
        neg = text[pos] == '-';
        pos++;
    }
    let start = pos;
    var e = 0;
    while pos < text.len && ascii::is_digit(text[pos]) {
        if e < 100000 { e = e * 10 + (text[pos] - '0'); }
        pos++;
    }
    if pos == start { return 0, at; }
    if neg { e = -e; }
    return e, pos;
}

fn scan_number_general(text: const u8[:], at: i64) -> JsonNumber {
    let none = JsonNumber { value: 0.0, int: 0, uint: 0, is_int: false, is_uint: false, end: at };
    guard at >= 0 else { return none; }
    var pos = at;
    var neg = false;
    if pos < text.len && text[pos] == '-' { neg = true; pos++; }
    let int_start = pos;
    while pos < text.len && ascii::is_digit(text[pos]) { pos++; }
    let int_digits = pos - int_start;
    guard int_digits > 0 && (int_digits == 1 || text[int_start] != '0') else { return none; }
    var frac_digits = 0;
    if pos < text.len && text[pos] == '.' {
        pos++;
        let frac_start = pos;
        while pos < text.len && ascii::is_digit(text[pos]) { pos++; }
        frac_digits = pos - frac_start;
        guard frac_digits > 0 else { return none; }
    }
    var end = pos;
    var exp10 = -frac_digits;
    if pos < text.len && (text[pos] == 'e' || text[pos] == 'E') {
        let e, exp_end = scan_exponent(text, pos + 1);
        guard exp_end > pos + 1 else { return none; }
        exp10 += e;
        end = exp_end;
    }
    let mant, taken, dropped = float_text::significant(text, int_start, pos);
    var v = float_text::nearest(text, int_start, pos, exp10, mant, taken, dropped);
    if neg { v = -v; }
    let is_int = frac_digits == 0 && end == pos && dropped == 0
                 && (mant <= MAX_I64 || (neg && mant == MAX_I64 + 1));
    let is_uint = !neg && frac_digits == 0 && end == pos && dropped == 0;
    let i = if neg { (0 - mant) as! i64 } else { mant as! i64 };
    return JsonNumber { value: v, int: i, uint: mant, is_int: is_int, is_uint: is_uint, end: end };
}

fn scan_number(text: const u8[:], at: i64) -> JsonNumber {
    guard at >= 0 else { return JsonNumber { value: 0.0, int: 0, uint: 0, is_int: false, is_uint: false, end: at }; }
    var pos = at;
    var neg = false;
    if pos < text.len && text[pos] == '-' { neg = true; pos++; }
    let int_start = pos;
    var mant: u64 = 0;
    var overflow = false;
    while pos < text.len && ascii::is_digit(text[pos]) {
        let d: u64 = text[pos] - '0';
        if !overflow && (mant > 1844674407370955161 || (mant == 1844674407370955161 && d > 5)) {
            overflow = true;
        }
        if !overflow { mant = mant * 10 + d; }
        pos++;
    }
    let int_end = pos;
    let whole = mant;
    var frac_digits = 0;
    if pos < text.len && text[pos] == '.' {
        pos++;
        let frac_start = pos;
        while pos < text.len && ascii::is_digit(text[pos]) {
            let d: u64 = text[pos] - '0';
            if !overflow && (mant > 1844674407370955161 || (mant == 1844674407370955161 && d > 5)) {
                overflow = true;
            }
            if !overflow { mant = mant * 10 + d; }
            pos++;
        }
        frac_digits = pos - frac_start;
        guard frac_digits > 0 else { return scan_number_general(text, at); }
    }
    let int_digits = int_end - int_start;
    guard int_digits > 0 && (int_digits == 1 || text[int_start] != '0') else {
        return scan_number_general(text, at);
    }
    var exp10 = -frac_digits;
    var end = pos;
    if pos < text.len && (text[pos] == 'e' || text[pos] == 'E') {
        let e, exp_end = scan_exponent(text, pos + 1);
        guard exp_end > pos + 1 else { return scan_number_general(text, at); }
        exp10 += e;
        end = exp_end;
    }
    if !neg && frac_digits == 0 && end == pos && !overflow && int_digits > 19 {
        let g = scan_number_general(text, at);
        return JsonNumber { value: g.value, int: 0, uint: mant, is_int: false, is_uint: true, end: end };
    }
    guard !overflow && int_digits + frac_digits <= 19 else {
        return scan_number_general(text, at);
    }
    var v, ok = float_text::quick(mant, exp10, whole, frac_digits, end == pos);
    guard ok else { return scan_number_general(text, at); }
    if neg { v = -v; }
    var int_mant = mant;
    var int_exact = frac_digits == 0 && end == pos;
    if !int_exact && frac_digits == 0 && exp10 >= 0 && exp10 <= 18 {
        var scaled = mant;
        var scale_ok = true;
        for _ in exp10 {
            if scaled > 1844674407370955161 { scale_ok = false; break; }
            scaled *= 10;
        }
        if scale_ok {
            int_mant = scaled;
            int_exact = true;
        }
    }
    let is_int = int_exact && (int_mant <= MAX_I64 || (neg && int_mant == MAX_I64 + 1));
    let is_uint = !neg && int_exact;
    let i = if neg { (0 - int_mant) as! i64 } else { int_mant as! i64 };
    return JsonNumber { value: v, int: i, uint: int_mant, is_int: is_int, is_uint: is_uint, end: end };
}

fn read_number(r: Reader&) -> f64 {
    let at = skip_space(r.text, r.pos);
    let n = scan_number(r.text, at);
    r.pos = at;
    if n.end == at { json_fail(r, "expected a number"); return 0.0; }
    r.pos = n.end;
    return n.value;
}

fn read_int(r: Reader&) -> i64 {
    let at = skip_space(r.text, r.pos);
    let n = scan_number(r.text, at);
    r.pos = at;
    if n.end == at || !n.is_int { json_fail(r, "expected an integer"); return 0; }
    r.pos = n.end;
    return n.int;
}

fn read_uint(r: Reader&) -> u64 {
    let at = skip_space(r.text, r.pos);
    let n = scan_number(r.text, at);
    r.pos = at;
    if n.end == at || !n.is_uint { json_fail(r, "expected an unsigned integer"); return 0; }
    r.pos = n.end;
    return n.uint;
}

fn word(r: Reader&, w: const u8[:]) {
    if r.pos + w.len <= r.text.len && r.text[r.pos..r.pos + w.len] == w { r.pos += w.len; }
    else { json_fail(r, "expected a value"); }
}

fn read_bool(r: Reader&) -> bool {
    let c = peek(r);
    if c == 't' { word(r, "true"); return r.error.len == 0; }
    if c == 'f' { word(r, "false"); return false; }
    json_fail(r, "expected true or false");
    return false;
}

fn read_string_from(text: const u8[:], r: Reader&, scratch: u8[>..]&) -> const u8[:] {
    if peek(r) != '"' { json_fail(r, "expected a string"); return ""; }
    let start = r.pos + 1;
    let end, escaped = scan_string(text, start);
    if end < 0 { json_fail(r, "bad string"); return ""; }
    r.pos = end + 1;
    if !escaped { return text[start..end]; }
    let s, ok = decode_string(text, start, end, scratch);
    if !ok {
        r.pos = start - 1;
        json_fail(r, "bad escape");
    }
    return s;
}

fn read_string(r: Reader&, scratch: u8[>..]&) -> const u8[:] {
    return read_string_from(r.text, r, scratch);
}

fn each_member<F>(r: Reader&) {
    if peek(r) != '{' { json_fail(r, "expected '{'"); return; }
    r.pos++;
    if peek(r) == '}' { r.pos++; return; }
    loop {
        if peek(r) != '"' { json_fail(r, "expected a key"); return; }
        let start = r.pos + 1;
        let end, escaped = scan_string(r.text, start);
        if end < 0 { json_fail(r, "bad string"); return; }
        r.pos = end + 1;
        if peek(r) != ':' { json_fail(r, "expected ':'"); return; }
        r.pos++;
        if escaped {
            var key_buf: u8[>..] = [];
            let decoded, ok = decode_string(r.text, start, end, key_buf);
            if !ok { json_fail(r, "bad escape"); return; }
            F(decoded);
        } else {
            F(r.text[start..end]);
        }
        let c = peek(r);
        if c == ',' { r.pos++; continue; }
        if c == '}' { r.pos++; } else { json_fail(r, "expected ',' or '}'"); }
        return;
    }
}

fn each_element<F>(r: Reader&) {
    if peek(r) != '[' { json_fail(r, "expected '['"); return; }
    r.pos++;
    if peek(r) == ']' { r.pos++; return; }
    loop {
        F();
        let c = peek(r);
        if c == ',' { r.pos++; continue; }
        if c == ']' { r.pos++; } else { json_fail(r, "expected ',' or ']'"); }
        return;
    }
}

fn skip(r: Reader&) {
    if peek(r) != '"' { skip_value(r); return; }
    let end, escaped = scan_string(r.text, r.pos + 1);
    if end < 0 || (escaped && !valid_escapes(r.text, r.pos + 1, end)) { json_fail(r, "bad string"); return; }
    r.pos = end + 1;
}

fn skip_value(r: Reader&) {
    var open: bool[>..<] = [];
    var member = false;
    loop {
        if member {
            if peek(r) != '"' { json_fail(r, "expected a key"); return; }
            let end, escaped = scan_string(r.text, r.pos + 1);
            if end < 0 || (escaped && !valid_escapes(r.text, r.pos + 1, end)) { json_fail(r, "bad string"); return; }
            r.pos = end + 1;
            if peek(r) != ':' { json_fail(r, "expected ':'"); return; }
            r.pos++;
        }
        let c = peek(r);
        if c == '{' || c == '[' {
            r.pos++;
            open.push(c == '{');
            if peek(r) != (if c == '{' { '}' } else { ']' }) {
                member = c == '{';
                continue;
            }
            r.pos++;
            open.pop();
        } else if c == '"' {
            let end, escaped = scan_string(r.text, r.pos + 1);
            if end < 0 || (escaped && !valid_escapes(r.text, r.pos + 1, end)) { json_fail(r, "bad string"); return; }
            r.pos = end + 1;
        } else if c == 't' {
            word(r, "true");
        } else if c == 'f' {
            word(r, "false");
        } else if c == 'n' {
            word(r, "null");
        } else if c == '-' || ascii::is_digit(c) {
            read_number(r);
        } else {
            json_fail(r, "expected a value");
            return;
        }
        member = false;
        loop {
            if open.len == 0 { return; }
            let in_obj = open[open.len - 1];
            let d = peek(r);
            if d == ',' {
                r.pos++;
                member = in_obj;
                break;
            }
            if d != (if in_obj { '}' } else { ']' }) {
                json_fail(r, if in_obj { "expected ',' or '}'" } else { "expected ',' or ']'" });
                return;
            }
            r.pos++;
            open.pop();
        }
    }
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: i8&, rank: i32) {
    let v = r.read_int();
    if v < -128 || v > 127 { json_fail(r, "i8 out of range"); return; }
    out = v as! i8;
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: i16&, rank: i32) {
    let v = r.read_int();
    if v < -32768 || v > 32767 { json_fail(r, "i16 out of range"); return; }
    out = v as! i16;
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: i32&, rank: i32) {
    let v = r.read_int();
    if v < -2147483648 || v > 2147483647 { json_fail(r, "i32 out of range"); return; }
    out = v as! i32;
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: i64&, rank: i32) {
    out = r.read_int();
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: u8&, rank: i32) {
    let v = r.read_uint();
    if v > 255 { json_fail(r, "u8 out of range"); return; }
    out = v as! u8;
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: u16&, rank: i32) {
    let v = r.read_uint();
    if v > 65535 { json_fail(r, "u16 out of range"); return; }
    out = v as! u16;
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: u32&, rank: i32) {
    let v = r.read_uint();
    if v > 4294967295 { json_fail(r, "u32 out of range"); return; }
    out = v as! u32;
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: u64&, rank: i32) {
    out = r.read_uint();
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: f32&, rank: i32) {
    out = r.read_number() as f32;
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: f64&, rank: i32) {
    out = r.read_number();
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: bool&, rank: i32) {
    out = r.read_bool();
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: const u8[:]&, rank: i32) {
    out = read_string_from(text, r, scratch);
}

fn read_field(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: u8[>..]&, rank: i32) {
    out.clear();
    out.append(read_string_from(text, r, scratch));
}

fn read_field<E>(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: E[>..]&, rank: i32) {
    out.clear();
    r.each_element() {
        const if same<E, const u8[:]> {
            out.push(read_string_from(text, r, scratch));
        } else {
            var item = default<E>();
            read_field(text, r, scratch, &item, 0 as i32);
            out.push(item);
        }
    };
}

fn read_field<E>(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: Nullable<E>&, rank: i32) {
    if peek(r) == 'n' {
        word(r, "null");
        out.has = false;
        return;
    }
    out.has = true;
    read_field(text, r, scratch, &out.value, 0 as i32);
}

fn from_json<T>(out: T&, text: const u8[:], r: Reader&, scratch: u8[>..]&) {
    parse_struct(text, r, scratch, out);
}

fn read_field<K>(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: K&, rank: f64) {
    out.from_json(text, r, scratch);
}

// Parses JSON object members into `out` while sourcing unescaped string slices directly from `text` so `out` borrows `text` and `scratch` rather than `r`.
fn parse_struct<T>(text: const u8[:], r: Reader&, scratch: u8[>..]&, out: T&) {
    r.each_member() { key =>
        var matched = false;
        const for <N, A> in fields<T> {
            if !matched && key == N {
                matched = true;
                read_field(text, r, scratch, &out.A, 0 as i32);
            }
        }
        if !matched { r.skip(); }
    };
}

fn read_struct<T>(r: Reader&, scratch: u8[>..]&, out: T&) {
    parse_struct(r.text, r, scratch, out);
}
