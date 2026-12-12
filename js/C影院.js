const HOST = "https://www.c-tv6.cc";
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";
const DESC_PREFIX = "尤东风友情提醒🔺勿信广告，避免受骗🔺:";

// 顶级分类（路径段作 type_id，显示名取自各分类页 <title>）
const CATEGORIES = [
    { type_id: "dianying", type_name: "电影" },
    { type_id: "lianxuju", type_name: "连续剧" },
    { type_id: "zongyi", type_name: "综艺" },
    { type_id: "dongman", type_name: "动漫" },
    { type_id: "shuangwenduanju", type_name: "短剧" }
];

function withPrefix(s) {
    s = s || "";
    if (!s || s.indexOf(DESC_PREFIX) === 0) return s;
    return DESC_PREFIX + s;
}

function defHeaders() {
    return {
        "User-Agent": UA,
        "Referer": HOST + "/",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9"
    };
}

function ajaxHeaders() {
    const h = defHeaders();
    h["Accept"] = "application/json, text/javascript, */*; q=0.01";
    h["X-Requested-With"] = "XMLHttpRequest";
    return h;
}

async function fetchText(url, headers, timeout) {
    try {
        const res = await req(url, { method: "GET", headers: headers || defHeaders(), timeout: timeout || 10000 });
        if (!res || res.code !== 200) return "";
        return String(res.content || "");
    } catch (e) {
        return "";
    }
}

function parseJSON(str) {
    if (!str) return null;
    let s = String(str);
    if (s.charCodeAt(0) === 0xFEFF) s = s.slice(1);
    try { return JSON.parse(s); } catch (e) { return null; }
}

function cleanText(s) {
    if (!s) return "";
    return String(s)
        .replace(/<[^>]+>/g, "")
        .replace(/&nbsp;/g, " ")
        .replace(/&amp;/g, "&")
        .replace(/&lt;/g, "<")
        .replace(/&gt;/g, ">")
        .replace(/&quot;/g, "\"")
        .replace(/&#39;/g, "'")
        .replace(/\s+/g, " ")
        .trim();
}

// 字段提取：<span class="text-muted">标签：</span> 值（到下一个 <span 或 </p>）
function pickField(html, label) {
    const re = new RegExp(label + "：</span>([\\s\\S]*?)(?=<span|</p>)");
    const m = re.exec(html);
    return m ? cleanText(m[1]) : "";
}

// 通用列表解析：STUI 图片卡片 <li class="col-md-6 col-sm-4 col-xs-3">
function parseVodList(html) {
    const list = [], seen = {};
    if (!html) return list;
    const re = /<li[^>]*class="[^"]*col-md-6 col-sm-4 col-xs-3[^"]*"[\s\S]*?<\/li>/g;
    let m;
    while ((m = re.exec(html))) {
        const b = m[0];
        const idM = /href="\/dy\/(\d+)\/"/.exec(b);
        if (!idM) continue;
        const id = idM[1];
        if (seen[id]) continue;
        seen[id] = 1;
        const titleM = /title="([^"]+)"/.exec(b);
        const picM = /data-original="([^"]+)"/.exec(b);
        const remM = /pic-text[^>]*>([^<]*)</.exec(b);
        list.push({
            vod_id: id,
            vod_name: titleM ? cleanText(titleM[1]) : "",
            vod_pic: picM ? picM[1] : "",
            vod_remarks: remM ? cleanText(remM[1]) : ""
        });
    }
    // 兜底：直接按 /dy/{id}/ + title + data-original 提取
    if (list.length === 0) {
        const re2 = /<a[^>]*href="\/dy\/(\d+)\/"[^>]*title="([^"]+)"[^>]*data-original="([^"]+)"/g;
        let m2;
        while ((m2 = re2.exec(html))) {
            const id = m2[1];
            if (seen[id]) continue;
            seen[id] = 1;
            list.push({ vod_id: id, vod_name: cleanText(m2[2]), vod_pic: m2[3], vod_remarks: "" });
        }
    }
    return list;
}

// base64 解码（兼容 URL-safe，QuickJS 无 Buffer 时用纯实现）
function b64decode(s) {
    s = String(s || "").replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    try {
        if (typeof atob === "function") return atob(s);
    } catch (e) { /* fallthrough */ }
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let out = "", i = 0;
    while (i < s.length) {
        const e1 = chars.indexOf(s[i++]), e2 = chars.indexOf(s[i++]), e3 = chars.indexOf(s[i++]), e4 = chars.indexOf(s[i++]);
        if (e1 < 0 || e2 < 0) break;
        out += String.fromCharCode((e1 << 2) | (e2 >> 4));
        if (e3 !== 64 && e3 >= 0) out += String.fromCharCode(((e2 & 15) << 4) | (e3 >> 2));
        if (e4 !== 64 && e4 >= 0) out += String.fromCharCode(((e3 & 3) << 6) | e4);
    }
    return out;
}

async function init(ext) { /* 域名内置，无需初始化 */ }

async function home(filter) {
    const html = await fetchText(HOST + "/");
    return JSON.stringify({ class: CATEGORIES, filters: {}, list: parseVodList(html) });
}

async function homeVod() {
    const html = await fetchText(HOST + "/");
    return JSON.stringify({ list: parseVodList(html) });
}

async function category(tid, pg, filter, extend) {
    pg = parseInt(pg || 1, 10) || 1;
    tid = String(tid || "dianying");
    const url = HOST + "/video/" + tid + "/page/" + pg + "/";
    const html = await fetchText(url);
    const list = parseVodList(html);
    // 总页数：尾页链接 /video/{tid}/page/(\d+)/
    let pagecount = pg;
    const safeTid = tid.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const tail = new RegExp('/video/' + safeTid + '/page/(\\d+)/[^<]*尾页').exec(html)
        || new RegExp('/video/' + safeTid + '/page/(\\d+)/').exec(html);
    if (tail) {
        // 取页面里出现的最大页码
        let max = 0;
        const pgRe = new RegExp('/video/' + safeTid + '/page/(\\d+)/', 'g');
        let pm;
        while ((pm = pgRe.exec(html))) { const n = parseInt(pm[1], 10); if (n > max) max = n; }
        if (max > 0) pagecount = max;
    }
    if (pagecount < pg && list.length) pagecount = pg + 1;
    return JSON.stringify({ list: list, page: pg, pagecount: pagecount, total: 0 });
}

async function detail(id) {
    const vid = String(Array.isArray(id) ? id[0] : id);
    const html = await fetchText(HOST + "/dy/" + vid + "/");
    if (!html) return JSON.stringify({ list: [] });

    const nameM = /<h1 class="title">([\s\S]*?)<\/h1>/.exec(html);
    const picM = /<div class="stui-content__thumb[\s\S]*?data-original="([^"]+)"/.exec(html);
    const year = pickField(html, "年份");
    const area = pickField(html, "地区");
    const actor = pickField(html, "主演");
    const director = pickField(html, "导演");
    const typeName = pickField(html, "类型");

    // 简介：优先 id="desc" 面板全文，回退内联 p.desc
    let content = "";
    const descM = /id="desc"[\s\S]*?<\/div>\s*<\/div>\s*<\/div>/.exec(html);
    if (descM) {
        content = cleanText(descM[0]).replace(/^.*?剧情简介/, "").replace(/详情\s*$/, "").trim();
    }
    if (!content) {
        const inlineM = /<p class="desc[^"]*"[\s\S]*?<\/p>/.exec(html);
        if (inlineM) content = cleanText(inlineM[0]).replace(/^简介：/, "").replace(/详情.*$/, "").trim();
    }

    // 线路+剧集：每个 <h3 class="title"> 后紧随一个 <ul class="stui-content__playlist"> 为一对
    const playFrom = [], playUrl = [];
    const pairRe = /<h3 class="title">[\s\S]*?<\/h3>[\s\S]*?<ul class="stui-content__playlist[\s\S]*?<\/ul>/g;
    let pm;
    while ((pm = pairRe.exec(html))) {
        const block = pm[0];
        const nameInner = /<h3 class="title">([\s\S]*?)<\/h3>/.exec(block);
        const lineName = nameInner ? cleanText(nameInner[1]) : "";
        const eps = [];
        const aRe = /<a href="(\/dyplay\/\d+-\d+-\d+\/)"[^>]*>([\s\S]*?)<\/a>/g;
        let am;
        while ((am = aRe.exec(block))) {
            const epName = cleanText(am[2]);
            if (epName) eps.push(epName + "$" + am[1]);
        }
        if (eps.length) {
            playFrom.push(lineName || ("线路" + (playFrom.length + 1)));
            playUrl.push(eps.join("#"));
        }
    }

    const vod = {
        vod_id: vid,
        vod_name: nameM ? cleanText(nameM[1]) : "",
        vod_pic: picM ? picM[1] : "",
        vod_remarks: "",
        type_name: typeName,
        vod_year: year,
        vod_area: area,
        vod_actor: actor,
        vod_director: director,
        vod_content: withPrefix(content),
        vod_play_from: playFrom.join("$$$"),
        vod_play_url: playUrl.join("$$$")
    };
    return JSON.stringify({ list: [vod] });
}

async function search(key, quick, pg) {
    pg = parseInt(pg || 1, 10) || 1;
    const url = HOST + "/index.php/ajax/suggest?mid=1&wd=" + encodeURIComponent(key) + "&page=" + pg;
    const txt = await fetchText(url, ajaxHeaders());
    const j = parseJSON(txt);
    const list = [];
    let pagecount = pg;
    if (j && j.list) {
        for (let i = 0; i < j.list.length; i++) {
            const it = j.list[i];
            list.push({
                vod_id: String(it.id || ""),
                vod_name: String(it.name || ""),
                vod_pic: String(it.pic || ""),
                vod_remarks: ""
            });
        }
        pagecount = parseInt(j.pagecount, 10) || pg;
    }
    if (pagecount < pg && list.length) pagecount = pg + 1;
    return JSON.stringify({ list: list, page: pg, pagecount: pagecount, total: list.length });
}

function isVideoUrl(u) {
    return /^https?:\/\/.+\.(m3u8|mp4|flv|mkv)(\?|$)/i.test(u);
}

async function play(flag, id, flags) {
    let url = String(id || "");
    if (url.indexOf("http") !== 0) url = HOST + url;
    const html = await fetchText(url);

    let playUrl = "";
    const m = /var player_aaaa=(\{[\s\S]*?\})\s*<\/script>/.exec(html);
    if (m) {
        try {
            const obj = JSON.parse(m[1]);
            let u = String(obj.url || "");
            const enc = parseInt(obj.encrypt, 10) || 0;
            if (enc === 2 || enc === 1) {
                try { u = decodeURIComponent(b64decode(u)); } catch (e) { /* keep */ }
            }
            if (u.indexOf("http") === 0) playUrl = u;
        } catch (e) { /* fallthrough */ }
    }
    if (!playUrl) {
        const um = /"url":"((?:[^"\\]|\\.)*)"/.exec(html);
        if (um) {
            let raw = um[1].replace(/\\\//g, "/").replace(/\\"/g, '"');
            try { playUrl = decodeURIComponent(b64decode(raw)); } catch (e) { playUrl = raw; }
            if (playUrl.indexOf("http") !== 0) playUrl = "";
        }
    }

    if (isVideoUrl(playUrl)) {
        return JSON.stringify({ jx: 0, parse: 0, url: playUrl, header: { "User-Agent": UA } });
    }
    return JSON.stringify({ jx: 1, parse: 0, url: playUrl, header: { "User-Agent": UA } });
}

export default {
    init: init,
    home: home,
    homeVod: homeVod,
    category: category,
    search: search,
    detail: detail,
    play: play
};