// 小鹿快看 - Quick琉芸JS 独立版
// 协议: 固定 AES-256-CBC 密钥/IV 解密响应, HMAC-SHA256 签名启动配置, GET 请求
// 启动时拉取 /app-config/launch/json 获取真实 base_url 与远程 VOD 规则

// ==================== 固化配置 (小鹿快看) ====================
const CFG = {
    host: "https://jar.td866181.com:5010",
    appName: "小鹿快看",
    version: "11000",
    channel: "selfOperated",
    sign: "a12f56de370c3882757939710bfc153a157353f27f5799f2d45f4e927f609823",
    aesKey: "AD42F8897B035B7580E4FEF999857481",
    aesIv: "8866668865741258",
    ua: "okhttp/4.12.0"
};
const INTRO_PREFIX = "尤东风友情提醒🔺勿信广告，避免受骗🔺:";
const AES_KEY_BYTES = [];
const AES_IV_BYTES = [];

// ==================== 基础编码 ====================
const B64C = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function b64enc(bytes) {
    let out = "", i = 0;
    for (; i + 3 <= bytes.length; i += 3) {
        const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
        out += B64C[(n >> 18) & 63] + B64C[(n >> 12) & 63] + B64C[(n >> 6) & 63] + B64C[n & 63];
    }
    if (i < bytes.length) {
        const n = (bytes[i] << 16) | (i + 1 < bytes.length ? bytes[i + 1] << 8 : 0);
        out += B64C[(n >> 18) & 63] + B64C[(n >> 12) & 63];
        out += i + 1 < bytes.length ? B64C[(n >> 6) & 63] : "=";
        out += "=";
    }
    return out;
}
function b64dec(s) {
    const rev = {};
    for (let i = 0; i < 64; i++) rev[B64C[i]] = i;
    s = String(s).replace(/[^A-Za-z0-9+/]/g, "");
    const out = [];
    let acc = 0, bits = 0;
    for (let i = 0; i < s.length; i++) {
        acc = (acc << 6) | rev[s[i]];
        bits += 6;
        if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 255); }
    }
    return out;
}
function utf8enc(str) {
    const out = [];
    for (let i = 0; i < str.length; i++) {
        let c = str.charCodeAt(i);
        if (c < 0x80) out.push(c);
        else if (c < 0x800) { out.push(0xC0 | (c >> 6), 0x80 | (c & 63)); }
        else if (c >= 0xD800 && c < 0xDC00 && i + 1 < str.length) {
            c = 0x10000 + ((c & 0x3FF) << 10) + (str.charCodeAt(++i) & 0x3FF);
            out.push(0xF0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
        } else out.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return out;
}
function utf8dec(bytes) {
    let out = "", i = 0;
    while (i < bytes.length) {
        const c = bytes[i++];
        if (c < 0x80) out += String.fromCharCode(c);
        else if (c < 0xE0) out += String.fromCharCode(((c & 31) << 6) | (bytes[i++] & 63));
        else if (c < 0xF0) out += String.fromCharCode(((c & 15) << 12) | ((bytes[i++] & 63) << 6) | (bytes[i++] & 63));
        else { i += 3; out += " "; }
    }
    return out;
}
function hexenc(bytes) { let s = ""; for (const b of bytes) s += (b < 16 ? "0" : "") + b.toString(16); return s; }
function randBytes(n) { const a = new Array(n); for (let i = 0; i < n; i++) a[i] = Math.floor(Math.random() * 256); return a; }

// 初始化固定密钥/IV 字节
(function initKeyIv() {
    const k = utf8enc(CFG.aesKey);
    for (const b of k) AES_KEY_BYTES.push(b);
    const v = utf8enc(CFG.aesIv);
    for (const b of v) AES_IV_BYTES.push(b);
})();

// ==================== AES (纯JS, CBC 解密, 支持128/192/256) ====================
const SBOX = [99,124,119,123,242,107,111,197,48,1,103,43,254,215,171,118,202,130,201,125,250,89,71,240,173,212,162,175,156,164,114,192,183,253,147,38,54,63,247,204,52,165,229,241,113,216,49,21,4,199,35,195,24,150,5,154,7,18,128,226,235,39,178,117,9,131,44,26,27,110,90,160,82,59,214,179,41,227,47,132,83,209,0,237,32,252,177,91,106,203,190,57,74,76,88,207,208,239,170,251,67,77,51,133,69,249,2,127,80,60,159,168,81,163,64,143,146,157,56,245,188,182,218,33,16,255,243,210,205,12,19,236,95,151,68,23,196,167,126,61,100,93,25,115,96,129,79,220,34,42,144,136,70,238,184,20,222,94,11,219,224,50,58,10,73,6,36,92,194,211,172,98,145,149,228,121,231,200,55,109,141,213,78,169,108,86,244,234,101,122,174,8,186,120,37,46,28,166,180,198,232,221,116,31,75,189,139,138,112,62,181,102,72,3,246,14,97,53,87,185,134,193,29,158,225,248,152,17,105,217,142,148,155,30,135,233,206,85,40,223,140,161,137,13,191,230,66,104,65,153,45,15,176,84,187,22];
const INV_SBOX = [82,9,106,213,48,54,165,56,191,64,163,158,129,243,215,251,124,227,57,130,155,47,255,135,52,142,67,68,196,222,233,203,84,123,148,50,166,194,35,61,238,76,149,11,66,250,195,78,8,46,161,102,40,217,36,178,118,91,162,73,109,139,209,37,114,248,246,100,134,104,152,22,212,164,92,204,93,101,182,146,108,112,72,80,253,237,185,218,94,21,70,87,167,141,157,132,144,216,171,0,140,188,211,10,247,228,88,5,184,179,69,6,208,44,30,143,202,63,15,2,193,175,189,3,1,19,138,107,58,145,17,65,79,103,220,234,151,242,207,206,240,180,230,115,150,172,116,34,231,173,53,133,226,249,55,232,28,117,223,110,71,241,26,113,29,41,197,137,111,183,98,14,170,24,190,27,252,86,62,75,198,210,121,32,154,219,192,254,120,205,90,244,31,221,168,51,136,7,199,49,177,18,16,89,39,128,236,95,96,81,127,169,25,181,74,13,45,229,122,159,147,201,156,239,160,224,59,77,174,42,245,176,200,235,187,60,131,83,153,97,23,43,4,126,186,119,214,38,225,105,20,99,85,33,12,125];
const RCON = [0,1,2,4,8,16,32,64,128,27,54,108,216,171,77,154];
function xtime(x) { x <<= 1; return x & 256 ? (x ^ 0x11b) & 255 : x; }
function aesKeyExp(key) {
    const Nk = key.length / 4, Nr = Nk + 6, w = [];
    for (let i = 0; i < Nk; i++) w.push([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    for (let i = Nk; i < 4 * (Nr + 1); i++) {
        let t = w[i - 1].slice();
        if (i % Nk === 0) { t = [SBOX[t[1]], SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]; t[0] ^= RCON[i / Nk]; }
        else if (Nk > 6 && i % Nk === 4) { t = [SBOX[t[0]], SBOX[t[1]], SBOX[t[2]], SBOX[t[3]]]; }
        w.push([w[i - Nk][0] ^ t[0], w[i - Nk][1] ^ t[1], w[i - Nk][2] ^ t[2], w[i - Nk][3] ^ t[3]]);
    }
    return { w: w, Nr: Nr };
}
function aesAddRK(s, w, r) { for (let c = 0; c < 4; c++) for (let i = 0; i < 4; i++) s[i + 4 * c] ^= w[4 * r + c][i]; }
function aesInvSub(s) { for (let i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]]; }
function aesInvShift(s) {
    for (let r = 1; r < 4; r++) {
        const t = [];
        for (let c = 0; c < 4; c++) t.push(s[r + 4 * ((c - r + 4) % 4)]);
        for (let c = 0; c < 4; c++) s[r + 4 * c] = t[c];
    }
}
function aesInvMix(s) {
    for (let c = 0; c < 4; c++) {
        const a = [s[4 * c], s[1 + 4 * c], s[2 + 4 * c], s[3 + 4 * c]];
        const m9 = (x) => xtime(xtime(xtime(x))) ^ x;
        const m11 = (x) => xtime(xtime(xtime(x))) ^ xtime(x) ^ x;
        const m13 = (x) => xtime(xtime(xtime(x))) ^ xtime(xtime(x)) ^ x;
        const m14 = (x) => xtime(xtime(xtime(x))) ^ xtime(xtime(x)) ^ xtime(x);
        s[4 * c] = m14(a[0]) ^ m11(a[1]) ^ m13(a[2]) ^ m9(a[3]);
        s[1 + 4 * c] = m9(a[0]) ^ m14(a[1]) ^ m11(a[2]) ^ m13(a[3]);
        s[2 + 4 * c] = m13(a[0]) ^ m9(a[1]) ^ m14(a[2]) ^ m11(a[3]);
        s[3 + 4 * c] = m11(a[0]) ^ m13(a[1]) ^ m9(a[2]) ^ m14(a[3]);
    }
}
function pkcs7unpad(bytes) {
    if (!bytes.length) return bytes;
    const n = bytes[bytes.length - 1];
    if (n < 1 || n > 16 || n > bytes.length) return bytes;
    return bytes.slice(0, bytes.length - n);
}
function aesDecBlock(ek, block) {
    const s = block.slice();
    aesAddRK(s, ek.w, ek.Nr);
    for (let r = ek.Nr - 1; r >= 1; r--) { aesInvShift(s); aesInvSub(s); aesAddRK(s, ek.w, r); aesInvMix(s); }
    aesInvShift(s); aesInvSub(s); aesAddRK(s, ek.w, 0);
    return s;
}
function aesCbcDec(key, iv, bytes) {
    const ek = aesKeyExp(key), out = [];
    let prev = iv.slice();
    for (let i = 0; i + 16 <= bytes.length; i += 16) {
        const block = bytes.slice(i, i + 16);
        const dec = aesDecBlock(ek, block);
        for (let j = 0; j < 16; j++) out.push(dec[j] ^ prev[j]);
        prev = block;
    }
    return pkcs7unpad(out);
}

// ==================== SHA-256 + HMAC (纯JS) ====================
const SHA256K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
function rotr32(x, n) { return (x >>> n) | (x << (32 - n)); }
function sha256Bytes(bytes) {
    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a,
        h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const lenLo = (bytes.length * 8) >>> 0;
    const lenHi = Math.floor(bytes.length / 0x20000000) >>> 0;
    const msg = bytes.slice();
    msg.push(0x80);
    while (msg.length % 64 !== 56) msg.push(0);
    for (let i = 3; i >= 0; i--) msg.push((lenHi >>> (8 * i)) & 255);
    for (let i = 3; i >= 0; i--) msg.push((lenLo >>> (8 * i)) & 255);
    const w = new Array(64);
    for (let off = 0; off < msg.length; off += 64) {
        for (let i = 0; i < 16; i++) w[i] = ((msg[off + 4 * i] << 24) | (msg[off + 4 * i + 1] << 16) | (msg[off + 4 * i + 2] << 8) | msg[off + 4 * i + 3]) | 0;
        for (let i = 16; i < 64; i++) {
            const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
            const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
        }
        let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
        for (let i = 0; i < 64; i++) {
            const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const ch = (e & f) ^ (~e & g);
            const t1 = (h + S1 + ch + SHA256K[i] + w[i]) | 0;
            const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const t2 = (S0 + maj) | 0;
            h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
        }
        h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
        h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }
    const out = [];
    const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
    for (const x of hs) { const u = x >>> 0; out.push((u >>> 24) & 255, (u >>> 16) & 255, (u >>> 8) & 255, u & 255); }
    return out;
}
function hmacSha256Hex(keyBytes, msgBytes) {
    const blockSize = 64;
    let k = keyBytes.slice();
    if (k.length > blockSize) k = sha256Bytes(k);
    while (k.length < blockSize) k.push(0);
    const ipad = [], opad = [];
    for (let i = 0; i < blockSize; i++) { ipad.push(k[i] ^ 0x36); opad.push(k[i] ^ 0x5c); }
    const inner = sha256Bytes(ipad.concat(msgBytes));
    return hexenc(sha256Bytes(opad.concat(inner)));
}

// ==================== 全局状态 ====================
let apiBases = [CFG.host];
let vodBases = [CFG.host];
let ruleUrls = [];
let CONFIG = {};
let configExpires = 0;
const CACHE = {};
// 线路解析速度记录 (运行时自适应, key=线路名): { total, count, min } 单位 ms
const LINE_SPEED = {};

// ==================== 公共工具 ====================
function S(x) { return x === null || x === undefined ? "" : String(x); }
function toInt(value, def) { const n = parseInt(value, 10); return isNaN(n) ? (def === undefined ? 0 : def) : n; }
function pyQuote(s) {
    return encodeURIComponent(s).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}
function sleep(ms) { return new Promise((resolve) => { try { setTimeout(resolve, ms); } catch (e) { resolve(); } }); }
function uniqueArr(values) {
    const out = [];
    for (let i = 0; i < values.length; i++) {
        let v = S(values[i]).trim().replace(/\/+$/, "");
        if (v && (v.indexOf("http://") === 0 || v.indexOf("https://") === 0) && out.indexOf(v) < 0) out.push(v);
    }
    return out;
}
function clean(value) {
    return S(value).replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim();
}
function picture(value) {
    value = S(value).trim();
    return value.indexOf("//") === 0 ? "https:" + value : value;
}
function addPrefix(s) {
    s = S(s);
    return s.indexOf(INTRO_PREFIX) === 0 ? s : INTRO_PREFIX + "\n" + s;
}
function parseExtend(extend) {
    if (extend && typeof extend === "object" && !Array.isArray(extend)) return extend;
    const text = S(extend).trim();
    if (!text) return {};
    try { const v = JSON.parse(text); if (v && typeof v === "object" && !Array.isArray(v)) return v; } catch (e) {}
    const out = {};
    for (const part of text.split("&")) {
        if (part.indexOf("=") >= 0) {
            const di = part.indexOf("=");
            try { out[decodeURIComponent(part.substring(0, di))] = decodeURIComponent(part.substring(di + 1)); } catch (e) {}
        }
    }
    return out;
}
function shortVod(item) {
    if (!item || typeof item !== "object") return null;
    const remarks = item.vod_remarks || item.overlay_2 || item.overlay_3 || "";
    const r = {
        vod_id: S(item.vod_id || item.id),
        vod_name: clean(item.vod_name || item.title),
        vod_pic: picture(item.vod_pic || item.vod_pic_thumb || item.pic),
        vod_remarks: clean(remarks)
    };
    if (item.type_id !== undefined && item.type_id !== null && item.type_id !== "") r.type_id = item.type_id;
    if (item.type_name) r.type_name = S(item.type_name);
    return r;
}

// ==================== AES 解密响应 ====================
function aesDecB64(b64) {
    const raw = b64dec(S(b64).trim());
    if (!raw.length || raw.length % 16 !== 0) return "";
    try { return utf8dec(aesCbcDec(AES_KEY_BYTES, AES_IV_BYTES, raw)); } catch (e) { return ""; }
}
function decodePayload(text) {
    text = S(text).trim();
    if (!text) return null;
    try { return JSON.parse(text); } catch (e) {}
    try { return JSON.parse(aesDecB64(text)); } catch (e) { return null; }
}
function unpackArray(raw) {
    if (Array.isArray(raw)) return raw;
    if (raw && typeof raw === "object") {
        for (const key of ["list", "data", "records"]) if (Array.isArray(raw[key])) return raw[key];
        return [];
    }
    if (!raw) return [];
    const text = S(raw).trim();
    try {
        const value = text.indexOf("[") === 0 ? JSON.parse(text) : JSON.parse(aesDecB64(text));
        return Array.isArray(value) ? value : [];
    } catch (e) { return []; }
}

// ==================== HTTP ====================
async function httpGet(url, headers, timeout) {
    const h = { "User-Agent": CFG.ua, "Accept": "application/json, text/plain, */*", "Connection": "close" };
    if (headers) for (const k in headers) h[k] = headers[k];
    try {
        const r = await req(url, { headers: h, timeout: timeout || 15000 });
        return (r && r.content) || "";
    } catch (e) { return ""; }
}

// ==================== 缓存 ====================
function cacheGet(key) {
    const item = CACHE[key];
    if (!item) return null;
    if (item[0] < Date.now()) { delete CACHE[key]; return null; }
    return item[1];
}
function cacheSet(key, value, ttl) { CACHE[key] = [Date.now() + (ttl || 300) * 1000, value]; }

// ==================== 启动配置与远程规则 ====================
function launchQuery() {
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = hexenc(randBytes(16));
    const raw = "v1|" + CFG.version + "|" + CFG.channel + "|" + CFG.sign + "|" + ts + "|" + nonce;
    const sig = hmacSha256Hex(AES_KEY_BYTES, utf8enc(raw));
    return "version=" + pyQuote(CFG.version) + "&channel=" + pyQuote(CFG.channel) + "&sign=" + pyQuote(CFG.sign) + "&ts=" + ts + "&nonce=" + nonce + "&sig=" + sig;
}
async function loadRemoteRule() {
    for (const ruleUrl of ruleUrls) {
        if (!ruleUrl) continue;
        try {
            const root = decodePayload(await httpGet(ruleUrl, null, 5000));
            const data = (root && root.data) || [];
            for (const item of data) {
                if (S(item.ruleType) !== "1") continue;
                const code = S(item.jsCode || item.code);
                const m = code.match(/\bHOST\s*=\s*['"]([^'"]+)/);
                if (m) vodBases = uniqueArr([m[1]].concat(vodBases));
                return;
            }
        } catch (e) { continue; }
    }
}
async function refreshConfig() {
    let succeeded = false;
    const bases = uniqueArr(apiBases.concat([CFG.host]));
    for (const base of bases) {
        try {
            const url = base + "/app-config/launch/json?" + launchQuery();
            const text = await httpGet(url, null, 6000);
            const root = JSON.parse(text || "{}");
            const data = root.data || {};
            if (root.code !== 0 || !data.access_granted) continue;
            CONFIG = data;
            const apiBase = data.base_url || base;
            apiBases = uniqueArr([apiBase, base].concat(apiBases));
            vodBases = uniqueArr([apiBase, base].concat(vodBases));
            ruleUrls = uniqueArr([data.rule_url || "", data.rule_url_backup || ""]);
            try { await loadRemoteRule(); } catch (e) {}
            succeeded = true;
            break;
        } catch (e) { continue; }
    }
    configExpires = Date.now() + (succeeded ? 21600 : 600) * 1000;
}
async function ensureConfig() {
    if (Date.now() < configExpires) return;
    await refreshConfig();
}
async function cachedApi(key, path, params, ttl) {
    const c = cacheGet(key);
    if (c !== null) return c;
    const r = await apiGet(path, params);
    if (r) cacheSet(key, r, ttl);
    return r;
}

// ==================== API 请求 (多 base 容错) ====================
function buildQuery(params) {
    const parts = [];
    for (const k in params) parts.push(pyQuote(k) + "=" + pyQuote(S(params[k])));
    return parts.join("&");
}
async function apiGet(path, params, timeout) {
    await ensureConfig();
    const isVod = path.indexOf("/vod/") === 0;
    const bases = uniqueArr((isVod ? vodBases : apiBases).concat([CFG.host]));
    const okCodes = [0, 1, "0", "1", null, undefined];
    for (const base of bases) {
        try {
            let url = base + path;
            if (params) url += "?" + buildQuery(params);
            const result = decodePayload(await httpGet(url, null, timeout || 15000));
            if (result && typeof result === "object" && !Array.isArray(result)) {
                if (okCodes.indexOf(result.code) < 0 && !result.data && !result.list) continue;
            }
            if (isVod) vodBases = uniqueArr([base].concat(vodBases));
            else apiBases = uniqueArr([base].concat(apiBases));
            return result;
        } catch (e) { continue; }
    }
    throw new Error("API request failed");
}

// ==================== 搜索关键词处理 ====================
const SPACE_RE = /[\s\u3000]+/g;
const PUNCT_RE = /[《》〈〉“”‘’"'·•,，、.。!！?？:：;；()（）\[\]【】<>《》\-—_/\\|~～]+/g;
const NOISE_RE = /(第[一二三四五六七八九十\d]+[季部集期]|在线观看|免费观看|完整版|未删减|无删减|高清版|高清|超清|蓝光|国语版|粤语版|国语|粤语|中字版|电影版|电视剧|全集|更新中|抢先版|枪版|\b(?:HD|BD|4K|8K|1080P|720P|2160P)\b)/gi;
const CJK_RE = /^[\u4e00-\u9fa5]+$/;
function normalizeKeyword(value) {
    let text = S(value);
    const out = [];
    for (let i = 0; i < text.length; i++) {
        const code = text.charCodeAt(i);
        if (code === 0x3000) out.push(" ");
        else if (code >= 0xFF01 && code <= 0xFF5E) out.push(String.fromCharCode(code - 0xFEE0));
        else out.push(text[i]);
    }
    text = out.join("").replace(SPACE_RE, " ").trim();
    text = text.replace(/^[《》"'“”‘’ ]+|[《》"'“”‘’ ]+$/g, "");
    return text;
}
function searchVariants(keyword) {
    const base = normalizeKeyword(keyword);
    const variants = [];
    const add = (v) => { v = S(v).replace(SPACE_RE, " ").trim(); if (v.length >= 1 && variants.indexOf(v) < 0) variants.push(v); };
    add(base);
    const noPunct = base.replace(PUNCT_RE, " ").replace(SPACE_RE, " ").trim();
    add(noPunct);
    const noNoise = noPunct.replace(NOISE_RE, " ").replace(SPACE_RE, " ").trim();
    add(noNoise);
    if (noNoise.indexOf(" ") >= 0) {
        const tokens = noNoise.split(" ").filter((x) => x).sort((a, b) => b.length - a.length).slice(0, 2);
        for (const t of tokens) if (t.length >= 2) add(t);
    }
    if (noNoise.length >= 5 && CJK_RE.test(noNoise)) add(noNoise.substring(0, 4));
    return variants.slice(0, 6);
}
function weightOf(name, target) {
    if (name === target) return 0;
    if (name.indexOf(target) === 0) return 1;
    if (name.indexOf(target) >= 0) return 2;
    return 3;
}
function rankSearch(rows, keyword) {
    const items = [];
    const seen = {};
    for (const row of rows) {
        const item = shortVod(row);
        if (!item) continue;
        const vid = S(item.vod_id), name = S(item.vod_name);
        if (!vid || !name || seen[vid]) continue;
        seen[vid] = 1;
        items.push(item);
    }
    const target = normalizeKeyword(keyword).replace(SPACE_RE, "");
    if (target) {
        items.sort((a, b) => weightOf(S(a.vod_name).replace(SPACE_RE, ""), target) - weightOf(S(b.vod_name).replace(SPACE_RE, ""), target));
    }
    return items;
}
async function searchBases(keyword, bases, timeout) {
    let answered = false;
    const okCodes = [0, 1, "0", "1", null, undefined];
    for (const base of bases) {
        try {
            const url = base + "/vod/search?wd=" + pyQuote(keyword);
            const root = decodePayload(await httpGet(url, null, timeout));
            let rows = [];
            if (root && typeof root === "object" && !Array.isArray(root)) {
                rows = unpackArray(root.data !== undefined ? root.data : root.list);
                rows = rows.filter((x) => x && typeof x === "object");
                if (!rows.length && okCodes.indexOf(root.code) < 0) continue;
            } else if (Array.isArray(root)) {
                rows = root.filter((x) => x && typeof x === "object");
            } else continue;
            answered = true;
            apiBases = uniqueArr([base].concat(apiBases));
            vodBases = uniqueArr([base].concat(vodBases));
            if (rows.length) return [rows, true];
        } catch (e) { continue; }
    }
    return [[], answered];
}
async function searchRequest(keyword, timeout) {
    let bases = uniqueArr(apiBases.concat(vodBases).concat([CFG.host]));
    let res = await searchBases(keyword, bases, timeout);
    if (res[0].length || res[1]) return res[0];
    try { await refreshConfig(); } catch (e) {}
    bases = uniqueArr(apiBases.concat(vodBases).concat([CFG.host]));
    res = await searchBases(keyword, bases, timeout);
    return res[0];
}

// ==================== 详情与播放解析 ====================
async function detailInfo(vodId) {
    const cacheKey = "detail:" + vodId;
    const c = cacheGet(cacheKey);
    if (c !== null) return c;
    let root;
    if (vodId.indexOf("://") >= 0) root = decodePayload(await httpGet(vodId, null, 20000));
    else root = await apiGet("/vod/play", { id: vodId }, 20000);
    const rows = unpackArray(root && (root.list || root.data));
    if (!rows.length || typeof rows[0] !== "object") throw new Error("empty detail");
    const info = rows[0];
    cacheSet(cacheKey, info, 1800);
    return info;
}
function splitPlayId(rawId) {
    rawId = S(rawId);
    if (rawId.indexOf("@") >= 0) {
        const di = rawId.indexOf("@");
        const vodId = rawId.substring(0, di), playUrl = rawId.substring(di + 1);
        if (/^\d+$/.test(vodId) && playUrl) return [vodId, playUrl];
    }
    return ["", rawId];
}
function routeParsers(info, flag) {
    const fromList = S(info.vod_play_from).split("$$$");
    let groups = info.play_from_parsers || [];
    if (!Array.isArray(groups)) groups = unpackArray(groups);
    for (let i = 0; i < fromList.length; i++) {
        if (clean(fromList[i]) === clean(flag) && i < groups.length) {
            const g = groups[i];
            return Array.isArray(g) ? g : [];
        }
    }
    return [];
}
function jsonPath(root, path) {
    let current = root;
    for (const part of S(path || "url").split(".")) {
        if (current && typeof current === "object") current = current[part];
        else return "";
    }
    return S(current).trim();
}
function directVideo(url) {
    const lower = String(url).toLowerCase();
    return /\.m3u8(?:$|\?)/.test(lower) || /\.mp4(?:$|\?)/.test(lower) || lower.indexOf("mime_type=video_mp4") >= 0;
}
function absUrl(finalUrl, baseUrl) {
    if (!finalUrl) return "";
    if (finalUrl.indexOf("//") === 0) return "https:" + finalUrl;
    if (finalUrl.indexOf("http://") === 0 || finalUrl.indexOf("https://") === 0) return finalUrl;
    try { return new URL(finalUrl, baseUrl).href; } catch (e) { return finalUrl; }
}

// ==================== TVBox 接口 ====================
function init(ext) {
    try {
        const options = parseExtend(ext);
        for (const key of ["host", "api", "base_url", "api_base", "site"]) {
            const v = S(options[key]).trim().replace(/\/+$/, "");
            if (v.indexOf("http://") === 0 || v.indexOf("https://") === 0) {
                apiBases = uniqueArr([v].concat(apiBases));
                vodBases = uniqueArr([v].concat(vodBases));
                configExpires = Date.now() + 21600 * 1000;
                break;
            }
        }
    } catch (e) {}
}

async function home(filter) {
    await ensureConfig();
    const classes = [];
    const filters = {};
    let filterRows = [];
    try {
        const fr = await cachedApi("home:filters", "/filter/nav", null, 1800);
        filterRows = ((fr && (fr.list || fr.data)) || []).filter((x) => x && typeof x === "object");
    } catch (e) { filterRows = []; }
    let navigation = [];
    try {
        const nav = await cachedApi("home:nav", "/tb-home-tag-model/select", null, 1800);
        navigation = ((nav && (nav.list || nav.data)) || []).filter((x) => x && typeof x === "object" && (x.enabled === undefined || x.enabled == 1));
        navigation.sort((a, b) => toInt(a.position, 999) - toInt(b.position, 999));
    } catch (e) { navigation = []; }
    const byTid = {};
    for (const x of filterRows) byTid[S(x.type_id)] = x;
    const added = {};
    for (const item of navigation) {
        const tid = S(item.type_id), name = clean(item.type_name);
        if (!tid || !name || name.indexOf("主页") >= 0 || item.embed_web == 1 || added[tid] || (filterRows.length && !byTid[tid])) continue;
        const fn = (byTid[tid] && byTid[tid].type_name) || name;
        classes.push({ type_id: tid, type_name: fn });
        added[tid] = 1;
    }
    for (const item of filterRows) {
        const tid = S(item.type_id), name = clean(item.type_name);
        if (tid && name && !added[tid]) { classes.push({ type_id: tid, type_name: name }); added[tid] = 1; }
        const extend = (item.type_extend && typeof item.type_extend === "object") ? item.type_extend : parseExtend(item.type_extend);
        const defs = [];
        const labels = [["class", "类型"], ["area", "地区"], ["lang", "语言"], ["year", "年份"]];
        for (const lb of labels) {
            const vals = S(extend[lb[0]] || "").split(",").map((x) => x.trim()).filter((x) => x);
            if (vals.length) defs.push({ key: lb[0], name: lb[1], value: [{ n: "全部", v: "" }].concat(vals.map((x) => ({ n: x, v: x }))) });
        }
        if (tid && defs.length) filters[tid] = defs;
    }
    let videos = [];
    try {
        const root = await cachedApi("home:recommend", "/film-recommend-model/select", null, 600);
        let rows = (root && (root.data || root.list)) || [];
        if (!Array.isArray(rows)) rows = unpackArray(rows);
        videos = rows.filter((x) => x && typeof x === "object").map(shortVod).filter((x) => x);
    } catch (e) { videos = []; }
    return JSON.stringify({ class: classes, list: videos.slice(0, 20), filters: filter ? filters : {} });
}

async function homeVod() {
    return home(false);
}

async function category(tid, pg, filter, extend) {
    await ensureConfig();
    const page = Math.max(1, toInt(pg, 1));
    const params = { tid: S(tid), pg: String(page) };
    const selected = parseExtend(extend);
    for (const key of ["class", "area", "lang", "year"]) {
        const v = S(selected[key]).trim();
        if (v && v !== "全部") params[key] = v;
    }
    try {
        const root = await apiGet("/filter/qjvideo", params);
        let rows = (root && root.list) || [];
        if (!Array.isArray(rows)) rows = unpackArray(rows);
        const list = rows.filter((x) => x && typeof x === "object").map(shortVod).filter((x) => x);
        return JSON.stringify({ list: list, page: toInt(root.page, page), pagecount: toInt(root.pagecount, page), limit: toInt(root.limit, 24), total: toInt(root.total, 0) });
    } catch (e) {
        return JSON.stringify({ list: [], page: page, pagecount: page, limit: 24, total: 0 });
    }
}

// ==================== 线路按解析速度排序 ====================
// 记录某条线路解析到真实地址的耗时(ms), 播放越多排序越准
function recordLineSpeed(name, ms) {
    name = clean(name); // 归一化 key, 与 detail 读取端保持一致
    if (!name || ms < 0) return;
    let s = LINE_SPEED[name];
    if (!s) { s = { total: 0, count: 0, min: Infinity }; LINE_SPEED[name] = s; }
    s.total += ms; s.count += 1;
    if (ms < s.min) s.min = ms;
}
function lineAvgMs(name) {
    const s = LINE_SPEED[clean(name)];
    return s && s.count ? s.total / s.count : null;
}
// 该线路是否含直链视频 (无需解析, 速度最快)
function lineHasDirect(lineUrl) {
    for (const ep of String(lineUrl || "").split("#")) {
        if (!ep) continue;
        const di = ep.indexOf("$");
        const u = di >= 0 ? ep.substring(di + 1) : ep;
        if (!u) continue;
        if ((u.indexOf("http://") === 0 || u.indexOf("https://") === 0) && directVideo(u)) return true;
    }
    return false;
}
// 无历史记录时的启发式估算耗时(ms): 直链 < json解析 < 网页嗅探 < 令牌/无解析器
function lineHeuristicMs(info, lineName, lineUrl) {
    if (lineHasDirect(lineUrl)) return 10;
    let hasJson = false, hasMixed = false;
    for (const p of routeParsers(info, lineName)) {
        const t = String((p && p.type) || "json").toLowerCase();
        if (t === "json") hasJson = true; else hasMixed = true;
    }
    if (hasJson) return 800;
    if (hasMixed) return 2500;
    return 5000;
}
function lineSpeedKey(info, lineName, lineUrl) {
    const known = lineAvgMs(lineName);
    return known !== null ? known : lineHeuristicMs(info, lineName, lineUrl);
}

async function detail(ids) {
    try {
        const vodId = S(Array.isArray(ids) ? ids[0] : ids).trim();
        const info = await detailInfo(vodId);
        const fromList = S(info.vod_play_from).split("$$$");
        const urlList = S(info.vod_play_url).split("$$$");
        const lines = []; // { name, rawName, rawUrl, playlist } —— rawName/rawUrl 与原始 fromList/urlList 对齐, 用于速度判定
        for (let i = 0; i < fromList.length; i++) {
            const routeName = clean(fromList[i]) || ("线路" + (i + 1));
            const line = i < urlList.length ? urlList[i] : "";
            const episodes = [];
            for (const part of line.split("#")) {
                if (!part) continue;
                let title, playUrl;
                const di = part.indexOf("$");
                if (di >= 0) { title = clean(part.substring(0, di)) || "播放"; playUrl = part.substring(di + 1); }
                else { title = "播放"; playUrl = part; }
                if (!playUrl) continue;
                episodes.push(title + "$" + vodId + "@" + playUrl);
            }
            if (episodes.length) {
                lines.push({ name: routeName, rawName: fromList[i], rawUrl: line, playlist: episodes.join("#"), idx: i });
            }
        }
        // 按解析速度升序排序 (快的在前): 有实测耗时用实测, 无则用启发式估算; 同速保持原顺序
        lines.sort((a, b) => {
            const ka = lineSpeedKey(info, a.rawName, a.rawUrl);
            const kb = lineSpeedKey(info, b.rawName, b.rawUrl);
            if (ka !== kb) return ka - kb;
            return a.idx - b.idx;
        });
        const names = lines.map((l) => l.name);
        const playlists = lines.map((l) => l.playlist);
        const vod = {
            vod_id: vodId,
            vod_name: clean(info.vod_name),
            vod_pic: picture(info.vod_pic || info.vod_pic_thumb),
            vod_remarks: clean(info.vod_remarks),
            vod_year: S(info.vod_year),
            vod_area: S(info.vod_area),
            vod_class: S(info.vod_class || info.vod_type),
            vod_actor: S(info.vod_actor),
            vod_director: S(info.vod_director),
            vod_content: addPrefix(info.vod_content || info.vod_blurb),
            type_name: S(info.type_name),
            vod_play_from: names.join("$$$"),
            vod_play_url: playlists.join("$$$")
        };
        return JSON.stringify({ list: [vod] });
    } catch (e) {
        return JSON.stringify({ list: [] });
    }
}

async function search(key, quick, pg) {
    const page = Math.max(1, toInt(pg, 1));
    const keyword = normalizeKeyword(key);
    if (!keyword) return JSON.stringify({ list: [], page: 1, pagecount: 0, limit: 0, total: 0 });
    if (page > 1) return JSON.stringify({ list: [], page: page, pagecount: 1, limit: 0, total: 0 });
    const cacheKey = "search:" + keyword;
    const cached = cacheGet(cacheKey);
    if (cached !== null) return JSON.stringify(cached);
    await ensureConfig();
    let rows = [], matched = keyword;
    const deadline = Date.now() + 20000;
    const variants = searchVariants(keyword);
    for (let i = 0; i < variants.length; i++) {
        if (i > 0 && Date.now() >= deadline) break;
        const attempts = i === 0 ? 2 : 1;
        for (let a = 0; a < attempts; a++) {
            try { rows = await searchRequest(variants[i], 9000); } catch (e) { rows = []; }
            if (rows.length) { matched = variants[i]; break; }
            if (Date.now() >= deadline) break;
            await sleep(250 * (a + 1));
        }
        if (rows.length) break;
    }
    const items = rankSearch(rows, matched);
    const result = { list: items, page: 1, pagecount: items.length ? 1 : 0, limit: items.length, total: items.length };
    if (items.length) cacheSet(cacheKey, result, 300);
    return JSON.stringify(result);
}

async function play(flag, id, vipFlags) {
    const sp = splitPlayId(id);
    let vodId = sp[0], playUrl = S(sp[1]).trim();
    const uaHdr = { "User-Agent": CFG.ua };
    const t0 = Date.now();
    let res;
    if (!playUrl) {
        res = { parse: 0, url: "" };
    } else if ((playUrl.indexOf("http://") === 0 || playUrl.indexOf("https://") === 0) && directVideo(playUrl)) {
        res = { parse: 0, url: playUrl, header: uaHdr };
    } else {
        let parsers = [];
        try {
            const info = vodId ? await detailInfo(vodId) : {};
            parsers = routeParsers(info, flag);
        } catch (e) { parsers = []; }
        if (!parsers.length) {
            const isWeb = (playUrl.indexOf("http://") === 0 || playUrl.indexOf("https://") === 0) && !directVideo(playUrl);
            res = { parse: isWeb ? 1 : 0, url: playUrl, header: uaHdr };
        } else {
            res = null;
            for (const parser of parsers) {
                if (!parser || typeof parser !== "object" || !parser.url) continue;
                try {
                    const template = S(parser.url);
                    const encoded = pyQuote(playUrl);
                    const parserUrl = template.indexOf("{url}") >= 0 ? template.split("{url}").join(encoded) : template + encoded;
                    const parserType = S(parser.type || "json").toLowerCase();
                    if (parserType !== "json") { res = { parse: 1, url: parserUrl, header: uaHdr }; break; }
                    const headers = parser.header || parser.headers || {};
                    let root = null;
                    for (let attempt = 0; attempt < 2; attempt++) {
                        try { root = JSON.parse((await httpGet(parserUrl, headers, 20000)) || ""); break; }
                        catch (e) { if (attempt === 0) await sleep(200); }
                    }
                    if (!root || typeof root !== "object") continue;
                    const finalUrl = absUrl(jsonPath(root, parser.jsonPlayUrl || "url"), parserUrl);
                    if (finalUrl.indexOf("http://") === 0 || finalUrl.indexOf("https://") === 0) {
                        res = { parse: 0, url: finalUrl, header: uaHdr }; break;
                    }
                } catch (e) { continue; }
            }
            if (!res) {
                const isWeb = playUrl.indexOf("http://") === 0 || playUrl.indexOf("https://") === 0;
                res = { parse: isWeb ? 1 : 0, url: playUrl, header: uaHdr };
            }
        }
    }
    // 记录线路解析速度: 直出(parse 0 有 url)记真实耗时; 走嗅探(parse 1)记较慢惩罚, 使其排序下沉
    if (res.url) {
        if (res.parse === 0) recordLineSpeed(flag, Date.now() - t0);
        else recordLineSpeed(flag, Math.max(3000, Date.now() - t0));
    }
    return JSON.stringify(res);
}

const __api = { init: init, home: home, homeVod: homeVod, category: category, detail: detail, play: play, search: search };
export function __jsEvalReturn() { return __api; }
export default __api;