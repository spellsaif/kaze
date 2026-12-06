namespace kaze;

import std;

struct BitReader {
    data: const u8[:],
    byte_pos: i64 = 0,
    bit_buf: u64 = 0,
    bit_cnt: i32 = 0,
    error: bool = false,
}

fn fill_bits(br: BitReader&, need: i32) {
    while br.bit_cnt < need && br.byte_pos < br.data.len {
        br.bit_buf = br.bit_buf | ((br.data[br.byte_pos] as u64) << br.bit_cnt);
        br.byte_pos++;
        br.bit_cnt += 8;
    }
}

fn read_bits(br: BitReader&, n: i32) -> u32 {
    if n == 0 { return 0; }
    fill_bits(br, n);
    if br.bit_cnt < n {
        br.error = true;
        return 0;
    }
    let val = (br.bit_buf & ((1 as u64 << n) - 1)) as u32;
    br.bit_buf = br.bit_buf >> n;
    br.bit_cnt -= n;
    return val;
}

fn align_byte(br: BitReader&) {
    let drop = br.bit_cnt & 7;
    br.bit_buf = br.bit_buf >> drop;
    br.bit_cnt -= drop;
}

fn read_u16_le(br: BitReader&) -> u16 {
    let lo = read_bits(br, 8) as u16;
    let hi = read_bits(br, 8) as u16;
    return lo | (hi << 8);
}

struct HuffTree {
    counts: i32[16] = [0; 16],
    symbols: i32[320] = [0; 320],
}

fn build_huff(lengths: const i32[:], num_syms: i32, tree: HuffTree&) -> bool {
    for i in 16 { tree.counts[i] = 0; }
    for i in num_syms {
        let len = lengths[i];
        if len < 0 || len > 15 { return false; }
        tree.counts[len]++;
    }
    tree.counts[0] = 0;
    var left = 1;
    for bits in 1..16 {
        left = (left << 1) - tree.counts[bits];
        if left < 0 { return false; }
    }
    var offs: i32[16] = [0; 16];
    var sum: i32 = 0;
    for bits in 1..16 {
        offs[bits] = sum;
        sum += tree.counts[bits];
    }
    for sym in num_syms {
        let len = lengths[sym];
        if len != 0 {
            tree.symbols[offs[len]] = sym;
            offs[len]++;
        }
    }
    return true;
}

fn decode_sym(br: BitReader&, tree: const HuffTree&) -> i32 {
    var code = 0;
    var first = 0;
    var index = 0;
    for len in 1..16 {
        code = code | (read_bits(br, 1) as i32);
        if br.error { return -1; }
        let count = tree.counts[len];
        if code - count < first {
            return tree.symbols[index + (code - first)];
        }
        index += count;
        first += count;
        first = first << 1;
        code = code << 1;
    }
    br.error = true;
    return -1;
}

let LEN_BASE: i32[29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
];
let LEN_EXTRA: i32[29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
];
let DIST_BASE: i32[30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
];
let DIST_EXTRA: i32[30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
];
let CL_ORDER: i32[19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

fn decode_huff_block(br: BitReader&, lit_tree: const HuffTree&, dist_tree: const HuffTree&,
                     out: u8[>..]&, max_out: i64) -> bool {
    loop {
        let sym = decode_sym(br, lit_tree);
        if sym < 0 || br.error { return false; }
        if sym < 256 {
            if out.len >= max_out { return false; }
            out.push(sym as u8);
        } else if sym == 256 {
            return true;
        } else {
            let lidx = sym - 257;
            if lidx < 0 || lidx >= 29 { return false; }
            let length = LEN_BASE[lidx] + (read_bits(br, LEN_EXTRA[lidx]) as i32);
            if br.error { return false; }
            let dsym = decode_sym(br, dist_tree);
            if dsym < 0 || dsym >= 30 || br.error { return false; }
            let dist = DIST_BASE[dsym] + (read_bits(br, DIST_EXTRA[dsym]) as i32);
            if br.error || dist <= 0 || dist > out.len { return false; }
            if out.len + length > max_out { return false; }
            for _ in length {
                let b = out[out.len - dist];
                out.push(b);
            }
        }
    }
}

fn inflate_raw_br(br: BitReader&, out: u8[>..]&, max_out: i64) -> bool {
    var bfinal: u32 = 0;
    while bfinal == 0 {
        bfinal = read_bits(br, 1);
        let btype = read_bits(br, 2);
        if br.error { return false; }
        if btype == 0 {
            align_byte(br);
            let len = read_u16_le(br) as i64;
            let nlen = read_u16_le(br) as i64;
            if br.error || ((len ^ 0xFFFF) & 0xFFFF) != nlen { return false; }
            if out.len + len > max_out { return false; }
            for _ in len {
                let b = read_bits(br, 8) as u8;
                if br.error { return false; }
                out.push(b);
            }
        } else if btype == 1 {
            var lit_lens: i32[288] = [0; 288];
            for i in 0..144 { lit_lens[i] = 8; }
            for i in 144..256 { lit_lens[i] = 9; }
            for i in 256..280 { lit_lens[i] = 7; }
            for i in 280..288 { lit_lens[i] = 8; }
            var dist_lens: i32[32] = [5; 32];
            var lit_tree = HuffTree { .. };
            var dist_tree = HuffTree { .. };
            guard build_huff(lit_lens, 288, lit_tree) && build_huff(dist_lens, 32, dist_tree) else { return false; }
            guard decode_huff_block(br, lit_tree, dist_tree, out, max_out) else { return false; }
        } else if btype == 2 {
            let hlit = (read_bits(br, 5) as i32) + 257;
            let hdist = (read_bits(br, 5) as i32) + 1;
            let hclen = (read_bits(br, 4) as i32) + 4;
            if br.error || hlit > 286 || hdist > 30 { return false; }
            var cl_lens: i32[19] = [0; 19];
            for i in hclen {
                cl_lens[CL_ORDER[i]] = read_bits(br, 3) as i32;
            }
            if br.error { return false; }
            var cl_tree = HuffTree { .. };
            guard build_huff(cl_lens, 19, cl_tree) else { return false; }
            var all_lens: i32[320] = [0; 320];
            var idx = 0;
            let total = hlit + hdist;
            while idx < total {
                let sym = decode_sym(br, cl_tree);
                if sym < 0 || br.error { return false; }
                if sym < 16 {
                    all_lens[idx] = sym;
                    idx++;
                } else if sym == 16 {
                    if idx == 0 { return false; }
                    let rep = (read_bits(br, 2) as i32) + 3;
                    if br.error || idx + rep > total { return false; }
                    let prev = all_lens[idx - 1];
                    for _ in rep { all_lens[idx] = prev; idx++; }
                } else if sym == 17 {
                    let rep = (read_bits(br, 3) as i32) + 3;
                    if br.error || idx + rep > total { return false; }
                    for _ in rep { all_lens[idx] = 0; idx++; }
                } else if sym == 18 {
                    let rep = (read_bits(br, 7) as i32) + 11;
                    if br.error || idx + rep > total { return false; }
                    for _ in rep { all_lens[idx] = 0; idx++; }
                } else {
                    return false;
                }
            }
            var lit_tree = HuffTree { .. };
            var dist_tree = HuffTree { .. };
            guard build_huff(all_lens[..hlit], hlit, lit_tree) else { return false; }
            guard build_huff(all_lens[hlit..total], hdist, dist_tree) else { return false; }
            guard decode_huff_block(br, lit_tree, dist_tree, out, max_out) else { return false; }
        } else {
            return false;
        }
    }
    return true;
}

fn inflate_raw(src: const u8[:], out: u8[>..]&, max_out: i64 = 16 << 20) -> bool {
    var br = BitReader { data: src };
    return inflate_raw_br(br, out, max_out);
}

fn inflate_zlib(src: const u8[:], out: u8[>..]&, max_out: i64 = 16 << 20) -> bool {
    guard src.len >= 6 else { return false; }
    let cmf = src[0];
    let flg = src[1];
    guard (cmf & 0x0F) == 8 && (((cmf as u32) * 256 + flg) % 31) == 0 else { return false; }
    var pos: i64 = 2;
    if (flg & 0x20) != 0 {
        guard src.len >= 10 else { return false; }
        pos += 4;
    }
    guard pos + 4 <= src.len else { return false; }
    var br = BitReader { data: src[pos..src.len - 4] };
    return inflate_raw_br(br, out, max_out);
}

fn gunzip(src: const u8[:], out: u8[>..]&, max_out: i64 = 16 << 20) -> bool {
    guard src.len >= 18 && src[0] == 0x1F && src[1] == 0x8B && src[2] == 8 else { return false; }
    let flg = src[3];
    var pos: i64 = 10;
    if (flg & 0x04) != 0 {
        guard pos + 2 <= src.len else { return false; }
        let xlen = src[pos] | ((src[pos + 1] as i64) << 8);
        pos += 2 + xlen;
    }
    if (flg & 0x08) != 0 {
        while pos < src.len && src[pos] != 0 { pos++; }
        pos++;
    }
    if (flg & 0x10) != 0 {
        while pos < src.len && src[pos] != 0 { pos++; }
        pos++;
    }
    if (flg & 0x02) != 0 {
        pos += 2;
    }
    guard pos + 8 <= src.len else { return false; }
    var br = BitReader { data: src[pos..src.len - 8] };
    return inflate_raw_br(br, out, max_out);
}
