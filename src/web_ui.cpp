#include "web_ui.h"
#include "config.h"
#include "device_quirks.h"
#include "printer_cfg.h"
#include "printer_identity.h"
#include "sysmon.h"
#include "wifi_manager.h"
#include "usb_printer.h"
#include "net_print.h"
#include "snmp_agent.h"
#include "auth_manager.h"
#include "net_cfg.h"
#include "test_page.h"
#include "wsd_discovery.h"
#include "supply_monitor.h"

#include <Arduino.h>
#include <WebServer.h>
#include <WiFi.h>
#include <Update.h>
#include <stdarg.h>

namespace {
WebServer web(80);

bool rejectWhilePrinting() {
  if (!netPrintBusy()) return false;
  web.send(409, "text/plain; charset=utf-8", "打印中，暂不修改配置");
  return true;
}

// /api/status 每 5 秒被前端拉一次。原来用 String 反复 `+=` 拼接，一次请求要做
// 几十次 malloc/free —— 这是长期运行下内部 RAM 碎片（进而 OOM）的主要来源之一。
// 改成「固定缓冲 + 追加写入」：零堆分配、长度可控、失败也只是截断不会崩。
struct JsonOut {
  char  *buf;
  size_t cap;
  size_t len = 0;
  bool   over = false;
};

void jAppend(JsonOut &o, const char *fmt, ...) {
  if (o.len + 1 >= o.cap) { o.over = true; return; }
  va_list ap;
  va_start(ap, fmt);
  const int n = vsnprintf(o.buf + o.len, o.cap - o.len, fmt, ap);
  va_end(ap);
  if (n < 0 || (size_t)n >= o.cap - o.len) {
    o.over = true;
    o.len = o.cap - 1;
    return;
  }
  o.len += (size_t)n;
}

// 转义后的 JSON 字符串（含引号）
void jStr(JsonOut &o, const char *s) {
  // 1284 Device ID 最长 512 B，缓冲太小会被截断成半截字符串
  char tmp[640];
  size_t k = 0;
  if (!s) s = "";
  for (; *s && k + 7 < sizeof(tmp); ++s) {
    const unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') { tmp[k++] = '\\'; tmp[k++] = (char)c; }
    else if (c < 0x20) { k += (size_t)snprintf(tmp + k, sizeof(tmp) - k, "\\u%04x", c); }
    else tmp[k++] = (char)c;
  }
  tmp[k] = '\0';
  jAppend(o, "\"%s\"", tmp);
}

const char *b2s(bool v) { return v ? "true" : "false"; }

void noCache() { web.sendHeader("Cache-Control", "no-store"); }

// ---- 管理鉴权：Cookie 会话 + 首次配网强制设密码 -----------------------------
const char *extractSession() {
  const String h = web.header("Cookie");
  const char *p = h.length() ? strstr(h.c_str(), "PSSESS=") : nullptr;
  if (!p) return "";
  p += 7;
  static char token[65];
  size_t k = 0;
  for (; *p && *p != ';' && *p != ' ' && k < sizeof(token) - 1; ++p) token[k++] = *p;
  token[k] = '\0';
  return token;
}

bool isAuthed() { return authVerifyToken(extractSession()); }

void setSessionCookie(const char *token) {
  char c[180];
  snprintf(c, sizeof(c), "PSSESS=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400", token);
  web.sendHeader("Set-Cookie", c);
}

void clearSessionCookie() {
  web.sendHeader("Set-Cookie", "PSSESS=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
}

bool requireAuth() {
  if (!authConfigured()) {
    noCache();
    web.send(403, "text/plain; charset=utf-8", "请先完成首次配网并设置管理密码");
    return false;
  }
  if (isAuthed()) return true;
  noCache();
  web.send(401, "text/plain; charset=utf-8", "未登录或会话已过期，请重新登录");
  return false;
}

// 内联 SVG 插画：无需外网或文件系统，随固件一起发布
#define PRINTER_ICON R"SVG(<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M7 8V3h10v5"/><rect x="3" y="8" width="18" height="8" rx="2"/><path d="M6 16v5h12v-5"/><circle cx="17.5" cy="11.5" r="1" fill="currentColor" stroke="none"/></svg>)SVG"

#define PRINTER_ART R"SVG(<svg viewBox="0 0 280 168" width="100%" height="100%" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="USB 网络打印机">
<defs>
 <linearGradient id="pbg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#eff6ff"/><stop offset="1" stop-color="#eef2ff"/></linearGradient>
 <linearGradient id="pbody" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffffff"/><stop offset="1" stop-color="#e2e8f0"/></linearGradient>
 <linearGradient id="ptrim" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#2563eb"/><stop offset="1" stop-color="#6366f1"/></linearGradient>
 <filter id="psh" x="-20%" y="-20%" width="140%" height="150%"><feDropShadow dx="0" dy="6" stdDeviation="6" flood-color="#1e3a8a" flood-opacity=".14"/></filter>
</defs>
<rect x="0" y="0" width="280" height="168" rx="14" fill="url(#pbg)"/>
<g fill="none" stroke="#6366f1" stroke-width="2.4" stroke-linecap="round" opacity=".8"><path d="M216 40a28 28 0 0 1 39 0"/><path d="M223 49a18 18 0 0 1 25 0"/><path d="M230 58a8 8 0 0 1 11 0"/></g><circle cx="235.5" cy="65" r="2.6" fill="#6366f1"/>
<rect x="82" y="16" width="106" height="40" rx="4" fill="#fff" stroke="#cbd5e1" stroke-width="1.5"/>
<g stroke="#cbd5e1" stroke-width="2" stroke-linecap="round"><path d="M94 28h60"/><path d="M94 36h78"/><path d="M94 44h46"/></g>
<g filter="url(#psh)">
 <rect x="38" y="52" width="196" height="66" rx="12" fill="url(#pbody)" stroke="#cbd5e1" stroke-width="1.5"/>
 <rect x="38" y="52" width="196" height="12" rx="6" fill="url(#ptrim)"/>
 <rect x="56" y="76" width="160" height="10" rx="5" fill="#1e293b" opacity=".82"/>
 <rect x="184" y="96" width="36" height="14" rx="4" fill="#0f172a"/>
 <text x="202" y="106" font-size="8" fill="#38bdf8" font-family="monospace" text-anchor="middle">READY</text>
 <circle cx="60" cy="103" r="3.6" fill="#16a34a"/><circle cx="73" cy="103" r="3.6" fill="#94a3b8"/>
 <rect x="90" y="100" width="72" height="6" rx="3" fill="#cbd5e1"/>
</g>
<path d="M70 118h132l-6 32H76z" fill="#fff" stroke="#cbd5e1" stroke-width="1.5"/>
<g stroke="#cbd5e1" stroke-width="2" stroke-linecap="round"><path d="M86 130h84"/><path d="M86 138h56"/></g>
<ellipse cx="136" cy="156" rx="96" ry="5" fill="#94a3b8" opacity=".18"/>
</svg>)SVG"

#define AUTH_CSS R"CSS(
:root{--bg:#f5f7fa;--card:#fff;--line:#e4e9f0;--txt:#111827;--sub:#6b7280;--brand:#2563eb;--bad:#dc2626}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(900px 500px at 10% -10%,#dbeafe 0%,transparent 60%),radial-gradient(800px 500px at 100% 110%,#ede9fe 0%,transparent 55%),#f4f7fb;color:var(--txt);font:14px/1.6 system-ui,-apple-system,"Microsoft YaHei",sans-serif;padding:20px}
.box{width:100%;max-width:440px;background:var(--card);border:1px solid var(--line);border-radius:18px;padding:28px 30px;box-shadow:0 10px 36px rgba(30,58,138,.08)}
.logo{width:48px;height:48px;border-radius:14px;background:linear-gradient(135deg,#2563eb,#6366f1);color:#fff;display:grid;place-items:center;box-shadow:0 6px 14px rgba(37,99,235,.25);margin-bottom:14px}
h1{font-size:19px;margin:0 0 6px}p{color:var(--sub);font-size:12px;margin:0 0 18px}
label{display:block;font-size:12px;color:var(--sub);margin-top:12px}input,select{width:100%;font:inherit;font-size:14px;padding:9px 11px;border:1px solid var(--line);border-radius:9px;margin-top:5px;background:#fff;color:var(--txt)}
button{width:100%;margin-top:20px;font:inherit;font-size:14px;font-weight:700;border:0;border-radius:9px;padding:11px;background:linear-gradient(135deg,#2563eb,#4f46e5);color:#fff;cursor:pointer}
.msg{margin-top:12px;font-size:12px;color:var(--bad);min-height:18px}
)CSS"

const char SETUP_PAGE[] PROGMEM = R"HTML(<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>首次配网 · USB 打印服务器</title><style>)HTML" AUTH_CSS R"HTML(</style></head><body>
<div class="box"><div class="logo">)HTML" PRINTER_ICON R"HTML(</div><h1>首次配网</h1><p>连上本设备热点后会自动弹出此页。为保障局域网管理安全，请先设置管理员密码，再连接 Wi-Fi；也可以<b>不配网先打印测试页</b>，确认打印机已接好（或短按设备 BOOT 键）。</p>
<label>Wi-Fi 名称（2.4GHz）<select id="netlist"><option value="">— 手动填写 —</option></select></label>
<input id="ssid" placeholder="Wi-Fi 名称" autocomplete="off">
<label>Wi-Fi 密码（开放网络留空）</label><input id="wifipass" type="password" autocomplete="new-password">
<label>管理员密码（至少 8 位，用于登录管理页）</label><input id="adminpass" type="password" autocomplete="new-password">
<label>确认管理员密码</label><input id="adminpass2" type="password" autocomplete="new-password">
<div style="display:flex;gap:10px">
<button onclick="go()" style="flex:2;margin-top:20px">保存并连接</button>
<button onclick="test()" style="flex:1;margin-top:20px;background:#eff6ff;border:1px solid #bfdbfe;color:#1d4ed8;box-shadow:none">打印测试页</button>
</div><div class="msg" id="msg"></div><div class="msg" id="testmsg"></div></div>
<script>
const $=i=>document.getElementById(i);let bssid='';
fetch('/api/scan').then(r=>r.json()).then(r=>{(r.nets||[]).forEach(n=>{const o=document.createElement('option');o.value=n.s+'|'+(n.b||'');o.textContent=n.s+' ('+n.r+' dBm)';$('netlist').appendChild(o);});
if(r.saved_ssid){$('ssid').value=r.saved_ssid;$('msg').style.color='#2563eb';$('msg').textContent='已读取到原有 Wi-Fi：'+r.saved_ssid+'。Wi-Fi 密码留空即沿用已保存的密码，只需设置管理员密码即可。';}}).catch(()=>{});
$('netlist').onchange=e=>{const v=e.target.value,i=v.lastIndexOf('|');$('ssid').value=i>=0?v.slice(0,i):v;bssid=i>=0?v.slice(i+1):'';};
$('ssid').oninput=()=>{bssid='';};
async function go(){const p=$('adminpass').value;if(p.length<8){$('msg').textContent='管理员密码至少 8 位';return;}
 if(p!==$('adminpass2').value){$('msg').textContent='两次输入的管理员密码不一致';return;}
 if(!$('ssid').value.trim()){$('msg').textContent='请填写 Wi-Fi 名称';return;}
 const r=await post('/api/setup','admin_pass='+encodeURIComponent(p)+'&admin_pass2='+encodeURIComponent($('adminpass2').value)+'&ssid='+encodeURIComponent($('ssid').value.trim())+'&password='+encodeURIComponent($('wifipass').value)+'&bssid='+encodeURIComponent(bssid));
 if(r.ok)location.href='/';else $('msg').textContent=await r.text();}
async function test(){const r=await post('/api/testprint','');$('testmsg').style.color=r.ok?'#16a34a':'#dc2626';$('testmsg').textContent=r.ok?'测试页已提交，请检查打印机出纸':'测试页提交失败：'+await r.text();}
function post(u,b){return fetch(u,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:b});}
</script></body></html>
)HTML";

const char LOGIN_PAGE[] PROGMEM = R"HTML(<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 · USB 打印服务器</title><style>)HTML" AUTH_CSS R"HTML(</style></head><body>
<div class="box"><div class="logo">)HTML" PRINTER_ICON R"HTML(</div><h1>管理登录</h1><p>USB 打印服务器管理控制台。打印服务（9100 / 631）无需登录即可正常使用。</p>
<label>管理员密码</label><input id="p" type="password" autocomplete="current-password" onkeydown="if(event.key==='Enter')go()">
<button onclick="go()">登录</button><div class="msg" id="msg"></div></div>
<script>
async function go(){const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'password='+encodeURIComponent(document.getElementById('p').value)});
 if(r.ok)location.href='/';else document.getElementById('msg').textContent=await r.text();}
</script></body></html>
)HTML";

const char PAGE[] PROGMEM = R"HTML(<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>USB 打印服务器</title>
<style>
:root{--bg:#f4f7fb;--card:#fff;--line:#e4e9f2;--txt:#111827;--sub:#64748b;--muted:#94a3b8;--ok:#16a34a;--bad:#dc2626;--warn:#d97706;--brand:#2563eb;--soft:#eff6ff}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:radial-gradient(1100px 560px at 6% -12%,#dbeafe 0%,transparent 58%),radial-gradient(900px 520px at 100% 0%,#ede9fe 0%,transparent 52%),var(--bg);color:var(--txt);font:14px/1.55 system-ui,-apple-system,"Segoe UI","Microsoft YaHei",sans-serif}
header{position:sticky;top:0;z-index:5;background:linear-gradient(120deg,#1d4ed8 0%,#2563eb 55%,#4f46e5 100%);color:#fff;border:0;padding:14px 22px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;box-shadow:0 8px 24px rgba(37,99,235,.22)}
.brand{display:flex;align-items:center;gap:13px;min-width:0}
.mark{width:44px;height:44px;border-radius:13px;background:rgba(255,255,255,.16);border:1px solid rgba(255,255,255,.3);display:grid;place-items:center;flex:none;color:#fff}
h1{font-size:17px;margin:0;font-weight:700}
.sub{color:rgba(255,255,255,.8);font-size:12px;margin-top:2px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:56vw}
.badge{display:inline-flex;align-items:center;gap:7px;border:1px solid rgba(255,255,255,.28);background:rgba(255,255,255,.14);border-radius:999px;padding:6px 12px;font-size:12px;font-weight:600;white-space:nowrap;color:#fff}
header button{background:rgba(255,255,255,.14);border-color:rgba(255,255,255,.28);color:#fff}
header button:hover{background:rgba(255,255,255,.26);color:#fff}
.dot{width:8px;height:8px;border-radius:50%;background:var(--muted);display:inline-block;flex:none}
.dot.on{background:var(--ok)}.dot.bad{background:var(--bad)}.dot.warn{background:var(--warn)}.dot.blue{background:var(--brand)}
main{max-width:1160px;margin:0 auto;padding:20px 20px 44px}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
.span2{grid-column:1/-1}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px 20px;box-shadow:0 4px 18px rgba(15,23,42,.04);transition:box-shadow .2s,transform .2s}
.card:hover{box-shadow:0 8px 26px rgba(30,58,138,.08)}
.card h2{font-size:12px;margin:0 0 14px;color:var(--sub);font-weight:700;letter-spacing:.6px;text-transform:uppercase;display:flex;justify-content:space-between;align-items:center;gap:10px;position:relative;padding-left:11px}
.card h2::before{content:"";position:absolute;left:0;top:2px;bottom:2px;width:3px;border-radius:3px;background:linear-gradient(#3b82f6,#6366f1)}
.hint{font-size:11px;font-weight:500;color:var(--muted);text-transform:none;letter-spacing:0}
.hero{display:flex;align-items:center;gap:18px;flex-wrap:wrap;margin:-2px 0 16px;padding:14px 16px;border-radius:14px;background:linear-gradient(120deg,#f8faff,#f2f6ff);border:1px solid #e6edf8}
.hero-art{width:210px;max-width:100%;aspect-ratio:280/168;flex:none;border-radius:12px;overflow:hidden;box-shadow:0 4px 14px rgba(37,99,235,.1)}
.hero-info{flex:1;min-width:200px}
.hero-eyebrow{font-size:11px;font-weight:700;color:var(--brand);letter-spacing:1px;text-transform:uppercase}
.hero-title{font-size:20px;font-weight:700;margin:4px 0 10px;line-height:1.3}
.pills{display:flex;gap:6px;flex-wrap:wrap}
.pill{font-size:11px;padding:4px 9px;border-radius:999px;background:#fff;border:1px solid var(--line);color:var(--sub);font-family:ui-monospace,Consolas,monospace}
.pill.brand{background:#eff6ff;border-color:#bfdbfe;color:#1d4ed8}
.kv{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:9px 22px}
.kv>div{display:flex;justify-content:space-between;gap:12px;border-bottom:1px dashed var(--line);padding-bottom:6px;min-width:0}
.k{color:var(--sub);flex:none}
.v{text-align:right;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.kv .wide{grid-column:1/-1}
.kv .wide .v{white-space:normal;overflow-wrap:anywhere;word-break:break-all;text-align:right;line-height:1.45}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}.muted{color:var(--muted)}
.meter{height:10px;background:#eef2f7;border-radius:999px;overflow:hidden;margin:2px 0 16px}
.meter i{display:block;height:100%;width:0;background:linear-gradient(90deg,#3b82f6,#6366f1);transition:width .4s,background .3s}
.meter i.hi{background:linear-gradient(90deg,#f59e0b,#ef4444)}
.inkrow{display:flex;align-items:center;gap:10px;margin:8px 0;font-size:12px}
.inkrow>span{width:44px;flex:none;color:var(--sub);font-weight:600}
.inkrow>b{width:54px;flex:none;text-align:right;font-family:ui-monospace,Consolas,monospace}
.inkbar{flex:1;height:10px;background:#eef2f7;border-radius:999px;overflow:hidden}
.inkbar i{display:block;height:100%;width:100%;border-radius:999px;transition:width .4s}
.ports{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}
.port{border:1px solid var(--line);border-radius:10px;padding:8px 11px;font-size:12px;display:flex;align-items:center;gap:7px;background:#f8fafc}
.port b{font-weight:700}
.port.off{opacity:.45}
.bar{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}
button{font:inherit;font-size:13px;font-weight:600;border:1px solid var(--line);background:#fff;color:var(--txt);border-radius:9px;padding:8px 13px;cursor:pointer;transition:all .15s}
button:hover{border-color:var(--brand);color:var(--brand)}
button.primary{background:linear-gradient(135deg,#2563eb,#4f46e5);border-color:transparent;color:#fff;box-shadow:0 3px 10px rgba(37,99,235,.22)}
button.primary:hover{filter:brightness(1.08);color:#fff}
button.danger:hover{border-color:var(--bad);color:var(--bad)}
input,select{font:inherit;font-size:13px;width:100%;padding:8px 10px;border:1px solid var(--line);border-radius:9px;background:#fff;color:var(--txt);margin-top:6px}
label{display:block;color:var(--sub);font-size:12px;margin-top:10px}
.msg{margin-top:12px;min-height:18px;color:var(--sub);font-size:12px;overflow-wrap:anywhere;word-break:break-all}
.note{background:var(--soft);border-left:3px solid var(--brand);border-radius:0 9px 9px 0;padding:10px 12px;color:#1e40af;font-size:12px;margin-top:14px}
pre{background:#0f172a;color:#e2e8f0;border-radius:9px;padding:11px 13px;overflow:auto;font-size:12px;margin:8px 0 0}
details{margin-top:12px;font-size:12px;color:var(--sub)}
summary{cursor:pointer;user-select:none}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}
.chip{font-size:11px;padding:3px 8px;border-radius:6px;background:#f1f5f9;color:#475569;font-family:ui-monospace,monospace}
.steps{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin-top:12px}
.step{background:#f8fafc;border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.step .n{display:inline-grid;place-items:center;width:22px;height:22px;border-radius:7px;background:linear-gradient(135deg,#2563eb,#6366f1);color:#fff;font-size:11px;font-weight:700;margin-right:6px}
.step b{font-size:12px}
.step p{margin:8px 0 0;font-size:12px;color:var(--sub);line-height:1.6}
.step code{background:#eef2ff;color:#3730a3;padding:1px 5px;border-radius:4px;font-family:ui-monospace,Consolas,monospace;font-size:11px}
.ipgrid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}
footer{text-align:center;color:var(--muted);font-size:11px;margin-top:24px;line-height:1.9}
@media(max-width:840px){.grid{grid-template-columns:1fr}.hero-art{width:170px}}
@media(max-width:560px){header{padding:12px 14px}.sub{max-width:70vw}main{padding:14px 12px 32px}.kv{grid-template-columns:1fr}.hero{flex-direction:column;align-items:stretch}.hero-art{width:100%;max-width:240px;margin:0 auto}.ipgrid{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style></head>
<body>
<header>
  <div class="brand"><div class="mark">)HTML" PRINTER_ICON R"HTML(</div><div><h1>USB 打印服务器</h1><div class="sub" id="model">正在识别打印机…</div></div></div>
  <div style="display:flex;align-items:center;gap:8px">
    <div class="badge"><span class="dot" id="bdot"></span><span id="btxt">读取中…</span></div>
    <button onclick="logout()" style="padding:6px 10px;font-size:12px">退出</button>
  </div>
</header>
<main>
<div class="grid">

  <section class="card span2">
    <h2>这台打印机 <span class="hint" id="idstate">识别中…</span></h2>
    <div class="hero">
      <div class="hero-art">)HTML" PRINTER_ART R"HTML(</div>
      <div class="hero-info">
        <div class="hero-eyebrow">USB HOST · 网络打印</div>
        <div class="hero-title" id="hero_model">正在识别打印机…</div>
        <div class="pills"><span class="pill brand" id="hero_vid">VID/PID -</span><span class="pill" id="hero_quirk">通用模式</span><span class="pill brand">WSD 自动发现已开启</span><span class="pill" id="hero_fw">v-</span></div>
      </div>
    </div>
    <div class="kv">
      <div><span class="k">品牌</span><span class="v" id="p_make">-</span></div>
      <div class="wide"><span class="k">型号</span><span class="v" id="p_model">-</span></div>
      <div class="wide"><span class="k">完整型号</span><span class="v" id="p_des">-</span></div>
      <div class="wide" id="p_serial_row" style="display:none"><span class="k">序列号</span><span class="v mono" id="p_serial">-</span></div>
      <div><span class="k">USB 编号</span><span class="v mono" id="p_vid">-</span></div>
      <div><span class="k">USB 接口</span><span class="v" id="p_iface">-</span></div>
      <div><span class="k">数据通道</span><span class="v mono" id="p_ep">-</span></div>
      <div><span class="k">纸张</span><span class="v" id="p_paper">-</span></div>
      <div><span class="k">iPhone / Mac 免驱</span><span class="v" id="p_urf">-</span></div>
      <div><span class="k">彩色打印</span><span class="v" id="p_color">-</span></div>
    </div>
    <div class="chips" id="cmds"></div>
    <div class="chips" id="pdls"></div>
    <details><summary>打印机自报的身份信息（原始数据，排错时用）</summary><pre id="devid">-</pre></details>
  </section>

  <section class="card">
    <h2>网络 <span class="hint" id="apstate">-</span></h2>
    <div class="kv">
      <div><span class="k">联网状态</span><span class="v" id="wstate">-</span></div>
      <div><span class="k">信号强度</span><span class="v" id="rssi">-</span></div>
      <div><span class="k">已连节点 BSSID</span><span class="v mono" id="bssid">-</span></div>
      <div><span class="k">信道 / 节点选择</span><span class="v" id="chan">-</span></div>
      <div><span class="k">路由器分配的地址</span><span class="v mono" id="staip">-</span></div>
      <div><span class="k">本机热点地址</span><span class="v mono" id="apip">-</span></div>
      <div class="wide"><span class="k">已连的 Wi-Fi</span><span class="v mono" id="ssid">-</span></div>
      <div><span class="k">本机热点名</span><span class="v mono" id="apssid">-</span></div>
      <div><span class="k">mDNS 主机名</span><span class="v mono" id="mdnsname">-</span></div>
    </div>
    <label>附近搜到的 Wi-Fi<select id="netlist"><option value="">— 也可以手动填写 —</option></select></label>
    <label>Wi-Fi 名称<input id="ssid_in" autocomplete="off" placeholder="只支持 2.4GHz"></label>
    <label>密码<input id="pass_in" type="password" placeholder="留空表示不加密"></label>
    <div class="bar"><button onclick="scan()">扫描</button><button class="primary" onclick="save()">保存并连接</button><button class="danger" onclick="forget()">清除配置</button></div>
    <div class="msg" id="msg"></div>
  </section>

  <section class="card">
    <h2>打印服务 <span class="hint">一次只打一份，第二份会被直接拒绝</span></h2>
    <div class="ports">
      <div class="port" id="port_raw"><span class="dot"></span><b>RAW 9100</b><span class="muted" style="font-size:11px">通用直连</span></div>
      <div class="port" id="port_ipp"><span class="dot"></span><b>IPP 631</b><span class="muted" style="font-size:11px">免驱</span></div>
      <div class="port" id="port_snmp"><span class="dot"></span><b>SNMP 161</b><span class="muted" style="font-size:11px">查状态</span></div>
    </div>
    <div class="kv">
      <div class="wide"><span class="k">打印地址（IPP）</span><span class="v mono" id="ippurl">-</span></div>
      <div><span class="k">正在打印</span><span class="v" id="busy">-</span></div>
      <div><span class="k">成功 / 失败次数</span><span class="v" id="jobs">-</span></div>
      <div><span class="k">两种方式的作业数</span><span class="v" id="jobsplit">-</span></div>
      <div><span class="k">已发给打印机</span><span class="v" id="ubytes">-</span></div>
      <div class="wide"><span class="k">最近状态</span><span class="v" id="pmsg">-</span></div>
    </div>
    <div class="bar"><button class="primary" onclick="testPage()">打印测试页</button><button class="danger" onclick="abortJob()">中止当前作业</button></div>
    <div class="msg" id="lastjob">-</div>
  </section>

  <section class="card">
    <h2>耗材与用量 <span class="hint" id="supkind">按机型识别中…</span></h2>
    <div id="inklist"></div>
    <div class="kv" style="margin-top:12px">
      <div><span class="k">累计折算页数（估）</span><span class="v" id="sup_pages">-</span></div>
      <div><span class="k">累计成功作业</span><span class="v" id="sup_jobs">-</span></div>
      <div><span class="k">累计打印字节</span><span class="v" id="sup_bytes">-</span></div>
      <div><span class="k">耗材基线</span><span class="v" id="sup_cal">-</span></div>
    </div>
    <div id="inkcal">
      <label>按目视刻度 / 面板手动校准（%）</label>
      <div class="ipgrid">
        <input id="ink_bk" type="number" min="0" max="100" placeholder="黑 K">
        <input id="ink_c" type="number" min="0" max="100" placeholder="青 C">
        <input id="ink_m" type="number" min="0" max="100" placeholder="洋红 M">
        <input id="ink_y" type="number" min="0" max="100" placeholder="黄 Y">
      </div>
      <div class="bar"><button class="primary" onclick="saveInk()">保存校准</button><button onclick="refillInk()">刚加满墨</button><button class="danger" onclick="resetStats()">清零统计</button></div>
    </div>
    <div class="bar" id="statbar" style="display:none"><button class="danger" onclick="resetStats()">清零统计</button></div>
    <div class="msg" id="supmsg"></div>
    <div class="note" id="supnote">正在识别机型耗材口径…</div>
  </section>

  <section class="card span2">
    <h2>数据缓冲区 <span class="hint" id="spstate">-</span></h2>
    <div class="meter"><i id="meterfill"></i></div>
    <div class="kv">
      <div><span class="k">已用 / 总量</span><span class="v" id="spused">-</span></div>
      <div><span class="k">最高占用</span><span class="v" id="sppeak">-</span></div>
      <div><span class="k">因来不及处理而暂停接收</span><span class="v" id="spbp">-</span></div>
      <div><span class="k">暂停 / 恢复阈值</span><span class="v mono">75% / 25%</span></div>
      <div><span class="k">剩余扩展内存</span><span class="v" id="psram">-</span></div>
      <div><span class="k">内存分配失败</span><span class="v" id="alloc">-</span></div>
    </div>
  </section>

  <section class="card">
    <h2>双面打印 <span class="hint" id="dpxhint">自动</span></h2>
    <div class="kv">
      <div><span class="k">打印机是否支持</span><span class="v" id="dpxdetected">-</span></div>
      <div><span class="k">当前设置</span><span class="v" id="dpxstate">-</span></div>
      <div class="wide"><span class="k">判断依据</span><span class="v" id="dpxevidence">-</span></div>
      <div><span class="k">自动补发双面指令</span><span class="v" id="pjlstate">-</span></div>
      <div><span class="k">作业结束标记</span><span class="v">只收尾，不多吐白纸</span></div>
      <div><span class="k">默认发送格式</span><span class="v mono" id="deffmt">-</span></div>
    </div>
    <div class="bar">
      <button id="dm_auto" onclick="setDuplexMode('auto')">自动</button>
      <button id="dm_on" onclick="setDuplexMode('on')">总是双面</button>
      <button id="dm_off" onclick="setDuplexMode('off')">总是单面</button>
      <button id="pjlbtn" onclick="togglePjl()">自动补发双面指令</button>
    </div>
    <div class="msg" id="optmsg"></div>
    <div class="note"><b>自动</b>：打印机支持双面就打开，不支持就关闭；也可以手动强制成「总是双面 / 总是单面」。<br>
      <b>为什么还要「自动补发双面指令」</b>：电脑选了双面之后，只是把「我要双面」这个要求告诉了本机，并不会写进打印内容里。本机得额外给打印机补一条它认得的双面命令，双面才会真的生效。<br>
      用 <b>9100 端口</b>打印时不会补：这种作业由电脑上的原厂驱动自己发指令，本机只负责原样转发。</div>
  </section>

  <section class="card">
    <h2>设备状态</h2>
    <div class="kv">
      <div><span class="k">固件版本</span><span class="v mono" id="fw">-</span></div>
      <div><span class="k">已连续运行</span><span class="v" id="uptime">-</span></div>
      <div><span class="k">剩余内存</span><span class="v" id="heap">-</span></div>
      <div><span class="k">开机次数 / 本次原因</span><span class="v mono" id="boot">-</span></div>
      <div class="wide"><span class="k">上次异常记录</span><span class="v" id="lastfault">-</span></div>
      <div><span class="k">看门狗超时</span><span class="v" id="wdt">-</span></div>
    </div>
    <div class="bar"><button class="danger" onclick="reboot()">重启设备</button></div>
  </section>

  <section class="card span2">
    <h2>网络与管理 <span class="hint">管理接口已启用密码鉴权 · 打印端口不受影响</span></h2>
    <div class="kv">
      <div><span class="k">mDNS 主动广播</span><span class="v" id="announce">-</span></div>
      <div><span class="k">静态 IP</span><span class="v" id="staticstate">-</span></div>
    </div>
    <label>自定义主机名（.local 前缀）<input id="host_in" placeholder="printserver"></label>
    <label>静态 IP 参数（留空 IP 即恢复 DHCP）</label>
    <div class="ipgrid">
      <input id="ip_in" placeholder="IP 地址"><input id="mask_in" placeholder="255.255.255.0"><input id="gw_in" placeholder="网关"><input id="dns_in" placeholder="DNS">
    </div>
    <div class="bar"><button class="primary" onclick="saveNet()">保存网络配置</button></div>
    <label>状态 LED 模式<select id="led_in"><option value="0">关闭</option><option value="1">普通 GPIO（GPIO48）</option><option value="2">WS2812 RGB（需驱动）</option></select></label>
    <div class="bar"><button onclick="saveLed()">保存 LED 模式</button></div>
    <div class="msg" id="netmsg"></div>
    <hr style="border:0;border-top:1px solid var(--line);margin:18px 0">
    <h2 style="margin-bottom:10px">固件升级（WebOTA）<span class="hint">保留 Wi-Fi 与管理配置</span></h2>
    <label>选择 .bin 固件<input id="ota_file" type="file" accept=".bin"></label>
    <div class="bar"><button class="primary" id="otabtn" onclick="doOta()">上传并升级</button></div>
    <div class="meter" style="margin:10px 0 0"><i id="otafill"></i></div>
    <div class="msg" id="otamsg"></div>
    <hr style="border:0;border-top:1px solid var(--line);margin:18px 0">
    <h2 style="margin-bottom:10px">管理员密码与恢复出厂</h2>
    <label>当前密码<input id="oldpass" type="password" autocomplete="current-password"></label>
    <label>新密码（至少 8 位）<input id="newpass" type="password" autocomplete="new-password"></label>
    <div class="bar"><button onclick="changePass()">修改管理密码</button><button class="danger" onclick="factoryReset()">恢复出厂设置</button></div>
    <div class="note">恢复出厂：清空 Wi-Fi、管理员密码、静态 IP、主机名与双面策略并重启，进入首次配网向导。也可<b>长按 BOOT 键 5 秒</b>执行（无需登录）。</div>
    <div class="msg" id="admsg"></div>
  </section>

  <section class="card span2">
    <h2>怎么在电脑上添加 <span class="hint">已开启 WSD 自动发现（UDP 3702）· 也支持手动添加</span></h2>
    <div class="note">本机只做「搬运工」：把电脑发来的打印数据原样转给 USB 打印机，<b>不改格式、不渲染、不压缩</b>。所以电脑上必须装这台打印机对应的驱动，否则发过来的内容打印机看不懂。</div>
    <div class="steps">
      <div class="step"><span class="n">1</span><b>RAW 9100（推荐，最稳）</b><p>Windows 现在能通过 WSD 自动看到本机；但要稳定出纸，仍建议在「添加打印机」→ 使用 TCP/IP 地址 → 协议选 <code>RAW</code>、端口填 <code>9100</code>，设备类型选 <b>Generic Network Card</b>，驱动选原厂 PCL / PS / ESC-P-R 驱动。WSD 只负责被发现与身份描述，不参与打印数据渲染。</p></div>
      <div class="step"><span class="n">2</span><b>IPP 631（标准 IPP）</b><p>适合原生支持 IPP 的系统与免驱机型；Windows 可先用下方命令建端口再装 <code>Microsoft IPP Class Driver</code>。能否正常出纸仍取决于打印机自己声明支持的格式。</p></div>
      <div class="step"><span class="n">3</span><b>SNMP 161（只读）</b><p>供监控软件查询缺纸、忙闲状态，community 为 <code>public</code>。这些端口只适合在内网使用，不要映射到公网。</p></div>
    </div>
    <pre id="pscmd">-</pre>
  </section>

  <section class="card span2">
    <h2>手机 / 平板打印 <span class="hint">能力如实声明，不谎报 AirPrint</span></h2>
    <div class="steps">
      <div class="step"><span class="n">A</span><b>iPhone / iPad / Mac</b><p>原生 AirPrint 要求打印机能接收 <code>image/urf</code> 或 PWG Raster。若本机识别到的是 ESC/P-R 专用机（如 L1110），不会假报 URF，因此不会出现在系统的 AirPrint 列表里。解决办法：在局域网常开的 Linux 主机（树莓派 / NAS / WSL2）上运行 <code>CUPS + 爱普生 ESC/P-R 驱动 + Avahi</code> 渲染桥，由它把 PDF/URF 转成 ESC/P-R 再经 <code>9100</code> 送给本机，手机即可免驱直打。</p></div>
      <div class="step"><span class="n">B</span><b>Android 手机</b><p>可安装支持 <code>RAW 9100</code> 的第三方打印应用，直接连 <code id="mobile_port">-</code> 发送打印机原厂格式的字节流；若要直接打印 PDF / 照片，同样建议使用上面的渲染桥（Mopria 也能自动发现）。</p></div>
      <div class="step"><span class="n">C</span><b>手机打开管理页</b><p>手机浏览器访问本机 IP 或 <code id="mobile_host">-</code>，登录后即可查看状态、打印测试页、修改配置。管理页已做移动端自适应。</p></div>
    </div>
  </section>
</div>
<footer>USB 打印服务器 · RAW 9100 + IPP 631 + SNMP 161 · WSD 3702 自动发现 · 60 s mDNS 主动广播<br>本机只负责搬运数据，打印语言由打印机自己解释</footer>
</main>
<script>
const $=i=>document.getElementById(i);
let curInk=[100,100,100,100];
function fmtBytes(n){n=Number(n)||0;if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(1)+' KB';if(n<1073741824)return (n/1048576).toFixed(1)+' MB';return (n/1073741824).toFixed(2)+' GB';}
function dur(s){s=Number(s)||0;const h=Math.floor(s/3600),m=Math.floor(s%3600/60);return h?h+'h '+m+'m':(m?m+'m '+(s%60)+'s':s+'s');}
function chips(el,arr){el.textContent='';if(!arr.length){const s=document.createElement('span');s.className='muted';s.textContent='未报告';el.appendChild(s);return;}arr.slice(0,20).forEach(x=>{const s=document.createElement('span');s.className='chip';s.textContent=x;el.appendChild(s);});}
function mark(id,on){const e=$(id);e.classList.toggle('off',!on);const d=e.querySelector('.dot');if(d)d.className='dot '+(on?'on':'');}
async function post(path,body){return fetch(path,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:body||''});}
function badge(d){const u=d.usb||{},p=d.print||{};let c='',t='读取中…';
 if(!u.connected){t='未连接打印机';}else if(u.fault){c='bad';t='打印机故障';}
 else if(u.paper_empty){c='bad';t='缺纸';}else if(p.busy){c='blue';t='打印中';}
 else{c='on';t='就绪';}
 $('bdot').className='dot '+c;$('btxt').textContent=t;}
async function status(){
 try{
  const d=await (await fetch('/api/status')).json();
  const u=d.usb||{},p=d.print||{},w=d.wifi||{},sp=d.spool||{},pr=d.printer||{},lj=d.last_job||{},cfg=d.cfg||{},su=d.supply||{};
  badge(d);
  $('model').textContent=(pr.ready?pr.make_model:'正在识别打印机…')+(pr.guessed?'  ·  能力为推定值':'');
  $('hero_model').textContent=$('model').textContent;
  $('hero_vid').textContent=u.vid_pid?('VID/PID '+u.vid_pid):'VID/PID -';
  $('hero_quirk').textContent=(d.quirk&&d.quirk.label)?d.quirk.label:'通用模式';
  $('hero_fw').textContent='v'+d.version;
  $('idstate').textContent=pr.ready?(pr.guessed?'没读到身份信息，按 USB 编号推断':'已自动识别'):'识别中…';
  $('p_make').textContent=pr.make||'-';$('p_model').textContent=pr.model||'-';
  $('p_des').textContent=pr.description||'-';
  $('p_serial_row').style.display=pr.serial?'':'none';
  if(pr.serial)$('p_serial').textContent=pr.serial;
  $('p_vid').textContent=u.vid_pid||'-';$('p_iface').textContent=u.iface||'-';$('p_ep').textContent=u.out_ep||'-';
  $('p_paper').textContent=!u.connected?'-':(u.paper_empty?'缺纸':'正常');
  $('p_paper').className='v '+(u.paper_empty?'bad':(u.connected?'ok':''));
  $('p_urf').textContent=pr.urf?'支持':'不支持';$('p_color').textContent=pr.color?'彩色':'单色';
  $('deffmt').textContent=pr.default_format||'-';
  $('devid').textContent=pr.device_id||'-';
  chips($('cmds'),(pr.commands||'').split(',').filter(Boolean));
  chips($('pdls'),(pr.pdl||'').split(',').filter(Boolean));
  $('wstate').textContent=w.connected?'已连接':'未连接';
  $('rssi').textContent=w.connected?w.rssi+' dBm':'-';
  $('bssid').textContent=w.bssid||'-';
  $('chan').textContent=(w.channel?('ch '+w.channel):'-')+(w.lock_bssid?(' · 锁定节点'):' · 自动选信号最强');
  $('staip').textContent=w.sta_ip||'-';$('apip').textContent=w.ap_ip||'-';
  $('ssid').textContent=w.ssid||'-';$('apssid').textContent=w.ap_ssid||'-';
  $('mdnsname').textContent=(d.net&&d.net.hostname?d.net.hostname+'.local':'-');
  $('apstate').textContent=w.ap_on?'热点：开':'热点：已关（省电）';
  if(d.net){const n=d.net;
    $('announce').textContent='每 '+(n.announce_ms/1000)+' s 主动广播';
    $('staticstate').textContent=n.static_on?(n.static_ip+' / '+n.static_mask):'DHCP 自动获取';
    $('led_in').value=String(n.led_mode);
    if(document.activeElement!=$('host_in'))$('host_in').value=n.hostname||'';
    ['ip_in','mask_in','gw_in','dns_in'].forEach((id,i)=>{
      const v=[n.static_ip,n.static_mask,n.static_gw,n.static_dns][i]||'';
      if(document.activeElement!==$(id))$(id).value=v;
    });
  }
  mark('port_raw',p.raw);mark('port_ipp',p.ipp);mark('port_snmp',!!(d.snmp&&d.snmp.listening));
  $('ippurl').textContent=p.ipp_url||'-';
  $('busy').textContent=p.busy?'正在打印':'空闲';
  $('jobs').textContent=(p.ok||0)+' / '+(p.failed||0);
  $('jobsplit').textContent=(p.jobs_raw||0)+' / '+(p.jobs_ipp||0);
  $('ubytes').textContent=fmtBytes(p.bytes);
  $('pmsg').textContent=p.message||'-';
  $('lastjob').textContent=lj.tag?((lj.src?lj.src+' · ':'')+lj.tag+' · '+fmtBytes(lj.bytes)+' · '+(lj.ms/1000).toFixed(1)+'s · '+(lj.ok?'成功':('中止'+(lj.why?'：'+lj.why:'')))):'暂无作业';
  const cap=Number(sp.capacity)||1,used=Number(sp.used)||0;
  const pct=Math.min(100,Math.round(used*100/cap));
  $('meterfill').style.width=pct+'%';$('meterfill').classList.toggle('hi',pct>=75);
  $('spused').textContent=fmtBytes(used)+' / '+fmtBytes(cap);
  $('sppeak').textContent=fmtBytes(sp.peak);
  $('spbp').textContent=sp.backpressure+' 次';
  $('spstate').textContent=sp.forced?'内存紧张，已暂停接收':sp.paused?'处理不过来，已暂停接收':'正常';
  $('psram').textContent=fmtBytes(sp.psram_free);
  $('alloc').textContent=(d.alloc_fails||0)+' 次';
  const cm=cfg.duplex_mode||0;
  $('dpxhint').textContent=cm===0?'自动':(cm===1?'总是双面':'总是单面');
  $('dpxdetected').textContent=cfg.duplex_detected?'支持':'不支持或没识别出来';
  $('dpxstate').textContent=cfg.duplex?'双面':'单面';
  $('dpxevidence').textContent=cfg.duplex_evidence||'-';
  // 开关只是「允许」，能否真正注入还取决于打印机是否懂 PJL，这里如实显示
  $('pjlstate').textContent=cfg.pjl_duplex?(pr.pjl?'开启':'已开，但本机不支持 PJL（不生效）'):'关闭';
  ['auto','on','off'].forEach((k,i)=>{$('dm_'+k).classList.toggle('primary',cm===i);});
  $('pjlbtn').textContent=cfg.pjl_duplex?'关闭「自动补发双面指令」':'开启「自动补发双面指令」';
  window.__pjl=!!cfg.pjl_duplex;
  $('fw').textContent='v'+d.version;$('uptime').textContent=dur(d.uptime);
  $('heap').textContent=fmtBytes(d.heap);
  $('boot').textContent='#'+d.boots+' / '+d.reset;
  $('lastfault').textContent=d.last_fault||'无';
  $('wdt').textContent=d.wdt+' s';
  const allInk=[['黑 K','#1f2937'],['青 C','#06b6d4'],['洋红 M','#ec4899'],['黄 Y','#eab308']],lv=su.level||[1000,1000,1000,1000];
  const kind=su.kind||0;
  const cols=kind===2?[allInk[0]]:(kind===3||kind===4?allInk:(kind===1?allInk:[]));
  curInk=allInk.map((c,i)=>Math.max(0,Math.min(100,Math.round((Number(lv[i])||0)/10))));
  $('inklist').innerHTML=cols.length?cols.map((c,i)=>{const idx=kind===2?0:i;const pct=Math.max(0,Math.min(100,(Number(lv[idx])||0)/10));return '<div class="inkrow"><span>'+c[0]+'</span><div class="inkbar"><i style="width:'+pct+'%;background:'+c[1]+'"></i></div><b>'+pct.toFixed(1)+'%</b></div>';}).join('')
    :'<div class="muted" style="font-size:12px">该机型未建立通用耗材估算模型，仅统计真实用量。</div>';
  $('inkcal').style.display=kind?'':'none';
  $('statbar').style.display=kind?'none':'';
  $('supkind').textContent=kind===0?'仅用量统计 · 非硬件读数':'估算值 · 非硬件读数';
  $('sup_pages').textContent=(su.pages||0)+' 页（估）';
  $('sup_jobs').textContent=(su.jobs||0)+' 次';
  $('sup_bytes').textContent=fmtBytes(su.bytes||0);
  $('sup_cal').textContent=kind?(su.calibrated?'已手动校准':'默认 100%（未校准）'):'不适用';
  $('supnote').textContent=kind===0
    ?'标准 USB 打印类不回报真实耗材余量；此机型只统计实际成功作业数、字节与折算页数，不虚构墨量百分比。'
    :'标准 USB 打印类不回报真实耗材余量；此处按成功打印字节数估算（约 '+Math.round((su.bpp||45000)/1024)+' KB/页），请以目视墨仓或打印机面板为准，随时用「保存校准」修正。';
  const ip=(w.sta_ip||w.ap_ip||'192.168.4.1');
  $('mobile_port').textContent=ip+':9100';
  $('mobile_host').textContent=(d.net&&d.net.hostname)?(d.net.hostname+'.local'):ip;
  const ippPort='http://'+ip+':631/ipp/print';
  $('pscmd').textContent='Add-PrinterPort -Name "'+ippPort+'"\nAdd-Printer -Name "'+(pr.name||'USB Printer')+'" -DriverName "Microsoft IPP Class Driver" -PortName "'+ippPort+'"';
 }catch(e){$('msg').textContent='状态读取失败：'+e;}
}
async function saveInk(){const r=await post('/api/supply','mode=set&bk='+encodeURIComponent($('ink_bk').value||curInk[0])+'&c='+encodeURIComponent($('ink_c').value||curInk[1])+'&m='+encodeURIComponent($('ink_m').value||curInk[2])+'&y='+encodeURIComponent($('ink_y').value||curInk[3]));$('supmsg').textContent=r.ok?'已按目视刻度保存墨量基线':'保存失败：'+await r.text();if(r.ok){$('ink_bk').value=$('ink_c').value=$('ink_m').value=$('ink_y').value='';status();}}
async function refillInk(){const r=await post('/api/supply','mode=refill');$('supmsg').textContent=r.ok?'已将耗材估算重置为 100%（请先目视核对已加满/已换粉）':'操作失败：'+await r.text();if(r.ok)status();}
async function resetStats(){const r=await post('/api/supply','mode=reset');$('supmsg').textContent=r.ok?'已清零用量统计':'操作失败：'+await r.text();if(r.ok)status();}
async function scan(){$('msg').textContent='正在扫描…';try{
 let r={nets:[],pending:true};
 for(let i=0;i<15;i++){
  const x=await fetch('/api/scan');if(x.status===409){$('msg').textContent='打印中，暂不扫描';return;}
  r=await x.json();if(!r.pending)break;await new Promise(ok=>setTimeout(ok,700));
 }
 const sel=$('netlist');sel.textContent='';
 const o=document.createElement('option');o.value='';o.textContent='— 手动填写 SSID —';sel.appendChild(o);
 (r.nets||[]).forEach(n=>{const q=document.createElement('option');q.value=n.s+'|'+(n.b||'');q.textContent=n.s+'  ('+n.r+' dBm'+(n.c?', ch '+n.c:'')+(n.e?', 加密':'')+')';sel.appendChild(q);});
 $('msg').textContent=r.error?('扫描失败：'+r.error):'找到 '+(r.nets||[]).length+' 个网络';
}catch(e){$('msg').textContent='扫描失败：'+e;}}
$('netlist').addEventListener('change',e=>{const v=e.target.value;if(v){const i=v.lastIndexOf('|');$('ssid_in').value=i>=0?v.slice(0,i):v;window.__bssid=i>=0?v.slice(i+1):'';}else{window.__bssid='';}});
$('ssid_in').addEventListener('input',()=>{window.__bssid='';});
async function save(){const s=$('ssid_in').value.trim();if(!s){$('msg').textContent='请填写 Wi-Fi 名称';return;}
 const r=await post('/api/wifi','ssid='+encodeURIComponent(s)+'&password='+encodeURIComponent($('pass_in').value)+'&bssid='+encodeURIComponent(window.__bssid||''));
 $('msg').textContent=r.ok?'已保存，正在连接（可继续用 AP 访问本页面）':(r.status===409?'打印中，暂不修改配置':'保存失败：'+await r.text());}
async function forget(){const r=await post('/api/forget');$('msg').textContent=r.ok?'已清除，AP 会立刻重开供配网':'清除失败：'+await r.text();}
async function setDuplexMode(m){const r=await post('/api/duplex','mode='+m);
 $('optmsg').textContent=r.ok?'双面策略已更新':'保存失败：'+await r.text();status();}
async function togglePjl(){const on=!window.__pjl;
 const r=await post('/api/duplex','pjl='+(on?'1':'0'));
 $('optmsg').textContent=r.ok?('sides→PJL 注入已'+(on?'开启':'关闭')):'保存失败：'+await r.text();status();}
async function abortJob(){const r=await post('/api/abort');$('msg').textContent=r.ok?'已发送中止请求':'中止失败：'+await r.text();setTimeout(status,1200);}
async function reboot(){const r=await post('/api/reboot');$('msg').textContent=r.ok?'正在重启…':'重启失败：'+await r.text();}
async function testPage(){const r=await post('/api/testprint');$('lastjob').textContent=r.ok?'测试页已提交，等待出纸…':('测试页提交失败：'+await r.text());setTimeout(status,2500);}
async function saveNet(){const q='hostname='+encodeURIComponent($('host_in').value.trim())+'&static_on='+($('ip_in').value.trim()?'1':'0')+'&ip='+encodeURIComponent($('ip_in').value.trim())+'&mask='+encodeURIComponent($('mask_in').value.trim())+'&gw='+encodeURIComponent($('gw_in').value.trim())+'&dns='+encodeURIComponent($('dns_in').value.trim());
 const r=await post('/api/net',q);$('netmsg').textContent=r.ok?'网络配置已保存（静态 IP 变更会短暂断线，请用新地址访问）':('保存失败：'+await r.text());status();}
async function saveLed(){const r=await post('/api/net','led_mode='+$('led_in').value);$('netmsg').textContent=r.ok?'LED 模式已保存':'保存失败：'+await r.text();status();}
async function doOta(){const f=$('ota_file').files[0];if(!f){$('otamsg').textContent='请先选择 .bin 固件';return;}
 if(!confirm('确认升级固件？升级期间请勿断电，完成后自动重启。'))return;
 const x=new XMLHttpRequest();x.open('POST','/api/ota');$('otabtn').disabled=true;$('otafill').style.width='0%';
 x.upload.onprogress=e=>{if(e.lengthComputable)$('otafill').style.width=Math.round(e.loaded*100/e.total)+'%';};
 x.onload=()=>{$('otabtn').disabled=false;$('otamsg').textContent=x.status===200?'升级成功，设备正在重启…':('升级失败('+x.status+')：'+x.responseText);if(x.status===200)setTimeout(()=>location.reload(),8000);};
 x.onerror=()=>{$('otabtn').disabled=false;$('otamsg').textContent='上传中断，请检查网络';};
 x.send(f);}
async function changePass(){const o=$('oldpass').value,p=$('newpass').value;
 if(p.length<8){$('admsg').textContent='新密码至少 8 位';return;}
 const r=await post('/api/admin/pass','old='+encodeURIComponent(o)+'&new='+encodeURIComponent(p));
 $('admsg').textContent=r.ok?'管理密码已更新，请重新登录':('修改失败：'+await r.text());
 if(r.ok){$('oldpass').value='';$('newpass').value='';setTimeout(()=>location.href='/',1500);}}
async function factoryReset(){if(!confirm('确认恢复出厂？Wi-Fi、管理密码和全部配置将被清除！'))return;
 const r=await post('/api/factory','confirm=RESET');
 $('admsg').textContent=r.ok?'已恢复出厂，设备正在重启…':('操作失败：'+await r.text());}
async function logout(){await post('/api/logout','');location.href='/';}
status();setInterval(status,5000);
</script></body></html>
)HTML";

void handleStatus() {
  if (!requireAuth()) return;
  const WifiStatus w = wifiManagerStatus();
  const UsbPrinterStatus u = usbPrinterStatus();
  const NetPrintStatus p = netPrintStatus();
  char vidpid[16], iface[16], ep[8], ippUrl[96];
  const char *host = w.staIp[0] ? w.staIp : w.apIp;
  snprintf(ippUrl, sizeof(ippUrl), "http://%s:%d%s", host, IPP_PORT, IPP_URI_PATH);
  snprintf(vidpid, sizeof(vidpid), "%04X:%04X", u.vid, u.pid);
  snprintf(iface, sizeof(iface), "%u / %s", u.iface,
           u.protocol == 2 ? "双向" : (u.protocol == 1 ? "单向" : "-"));
  snprintf(ep, sizeof(ep), "0x%02X", u.outEp);

  // 静态缓冲：Web 请求在 loopTask 里串行处理，不需要加锁，也不会产生堆分配。
  // 加入 printer 对象（含 512 B 的 1284 Device ID）后留足余量。
  static char json[5120];
  JsonOut o = {json, sizeof(json)};

  jAppend(o, "{\"version\":");
  jStr(o, FW_VERSION);
  jAppend(o, ",\"uptime\":%lu", (unsigned long)(millis() / 1000));
  jAppend(o, ",\"heap\":%u", (unsigned)ESP.getFreeHeap());
  jAppend(o, ",\"boots\":%lu", (unsigned long)sysMonBootCount());
  jAppend(o, ",\"reset\":");
  jStr(o, sysMonResetReason());
  jAppend(o, ",\"wdt\":%d", (int)WDT_TIMEOUT_S);
  jAppend(o, ",\"cfg\":{\"duplex\":%s", b2s(cfgDuplexEnabled()));
  jAppend(o, ",\"duplex_mode\":%d", cfgDuplexMode());
  jAppend(o, ",\"duplex_detected\":%s", b2s(cfgDuplexDetected()));
  jAppend(o, ",\"duplex_evidence\":");
  jStr(o, cfgDuplexEvidence());
  jAppend(o, ",\"pjl_duplex\":%s}", b2s(cfgPjlDuplexEnabled()));

  // 自动识别出来的打印机身份：型号、命令集、能力，全部来自 1284 Device ID
  jAppend(o, ",\"printer\":{\"ready\":%s", b2s(printerIdReady()));
  jAppend(o, ",\"make\":");        jStr(o, printerIdMake());
  jAppend(o, ",\"model\":");       jStr(o, printerIdMdl());
  jAppend(o, ",\"description\":"); jStr(o, printerIdDescription());
  jAppend(o, ",\"name\":");        jStr(o, printerIdName());
  jAppend(o, ",\"make_model\":");  jStr(o, printerIdMakeModel());
  jAppend(o, ",\"serial\":");      jStr(o, printerIdSerial());
  jAppend(o, ",\"device_id\":");   jStr(o, printerIdDeviceId());
  jAppend(o, ",\"commands\":");    jStr(o, printerIdCommands());
  jAppend(o, ",\"pdl\":");         jStr(o, printerIdPdl());
  jAppend(o, ",\"default_format\":"); jStr(o, printerIdDefaultFormat());
  jAppend(o, ",\"urf\":%s", b2s(printerIdSupportsUrf()));
  jAppend(o, ",\"color\":%s", b2s(printerIdSupportsColor()));
  jAppend(o, ",\"pjl\":%s", b2s(printerIdSupportsPjl()));
  jAppend(o, ",\"guessed\":%s}", b2s(printerIdGuessed()));

  // 当前生效的机型策略（quirk）：用来验证 B 类样机是否命中机型表
  jAppend(o, ",\"quirk\":{\"label\":"); jStr(o, deviceQuirksLabel());
  jAppend(o, ",\"class\":%u", (unsigned)deviceQuirksCurrent().devClass);
  jAppend(o, ",\"tail_uel\":%s", b2s(deviceQuirksTailUel()));
  jAppend(o, ",\"pdl_gate\":%s", b2s(deviceQuirksPdlGate()));
  jAppend(o, ",\"pdl\":");
  if (deviceQuirksCurrent().pdlOverride) jStr(o, deviceQuirksCurrent().pdl);
  else jAppend(o, "null");
  jAppend(o, "}");

  jAppend(o, ",\"wsd\":{\"enabled\":true,\"port\":3702,\"uuid\":");
  jStr(o, wsdEndpointUuid());
  jAppend(o, "}");

  jAppend(o, ",\"wifi\":{\"connected\":%s", b2s(w.staConnected));
  jAppend(o, ",\"ap_on\":%s", b2s(w.apOn));
  jAppend(o, ",\"ssid\":");
  jStr(o, w.ssid);
  jAppend(o, ",\"sta_ip\":");
  jStr(o, w.staIp);
  jAppend(o, ",\"ap_ip\":");
  jStr(o, w.apIp);
  jAppend(o, ",\"ap_ssid\":");
  jStr(o, w.apSsid);
  jAppend(o, ",\"rssi\":%d", (int)w.rssi);
  jAppend(o, ",\"bssid\":");      jStr(o, w.bssid);
  jAppend(o, ",\"channel\":%u", (unsigned)w.channel);
  jAppend(o, ",\"lock_bssid\":"); jStr(o, w.lockBssid);
  jAppend(o, ",\"retries\":%u", (unsigned)w.reconnectFails);
  jAppend(o, ",\"message\":");
  jStr(o, w.message);
  jAppend(o, "}");

  jAppend(o, ",\"usb\":{\"connected\":%s", b2s(u.connected));
  jAppend(o, ",\"fault\":%s", b2s(u.fault));
  jAppend(o, ",\"paper_empty\":%s", b2s(u.paperEmpty));
  jAppend(o, ",\"selected\":%s", b2s(u.selected));
  jAppend(o, ",\"vid_pid\":");
  jStr(o, vidpid);
  jAppend(o, ",\"iface\":");
  jStr(o, iface);
  jAppend(o, ",\"protocol\":%u", (unsigned)u.protocol);
  jAppend(o, ",\"out_ep\":");
  jStr(o, ep);
  jAppend(o, ",\"bytes\":%llu", (unsigned long long)u.bytesTotal);
  jAppend(o, ",\"errors\":%u", (unsigned)u.usbErrors);
  jAppend(o, ",\"message\":");
  jStr(o, u.message);
  jAppend(o, ",\"buf_corrupt\":%lu", (unsigned long)usbPrinterBufCorrupt());
  jAppend(o, "}");

  // SNMP 是独立服务，指示灯必须读真实 bind 状态，不能拿打印服务状态代替
  jAppend(o, ",\"snmp\":{\"listening\":%s,\"port\":%d}",
          b2s(snmpAgentListening()), SNMP_PORT);

  jAppend(o, ",\"print\":{\"listening\":%s", b2s(p.listening));
  jAppend(o, ",\"raw\":%s", b2s(p.rawListening));
  jAppend(o, ",\"ipp\":%s", b2s(p.ippListening));
  jAppend(o, ",\"ipp_url\":");
  jStr(o, ippUrl);
  jAppend(o, ",\"busy\":%s", b2s(p.busy));
  jAppend(o, ",\"ok\":%lu", (unsigned long)p.jobsOk);
  jAppend(o, ",\"failed\":%lu", (unsigned long)p.jobsFailed);
  jAppend(o, ",\"jobs_raw\":%lu", (unsigned long)p.jobsRaw);
  jAppend(o, ",\"jobs_ipp\":%lu", (unsigned long)p.jobsIpp);
  jAppend(o, ",\"bytes\":%llu", (unsigned long long)p.bytesTotal);
  jAppend(o, ",\"received\":%llu", (unsigned long long)p.bytesReceived);
  jAppend(o, ",\"sent\":%llu", (unsigned long long)p.bytesSent);
  jAppend(o, ",\"message\":");
  jStr(o, p.message);
  jAppend(o, "}");

  jAppend(o, ",\"spool\":{\"capacity\":%lu", (unsigned long)p.spoolCapacity);
  jAppend(o, ",\"used\":%lu", (unsigned long)p.spoolUsed);
  jAppend(o, ",\"peak\":%lu", (unsigned long)p.spoolPeak);
  jAppend(o, ",\"backpressure\":%lu", (unsigned long)p.backpressure);
  jAppend(o, ",\"paused\":%s", b2s(p.spoolPaused));
  jAppend(o, ",\"forced\":%s", b2s(p.spoolForced));
  jAppend(o, ",\"psram\":%s", b2s(p.spoolPsram));
  jAppend(o, ",\"psram_total\":%lu", (unsigned long)p.psramTotal);
  jAppend(o, ",\"psram_free\":%lu", (unsigned long)p.psramFree);
  jAppend(o, ",\"psram_largest\":%lu", (unsigned long)p.psramLargest);
  jAppend(o, ",\"psram_reserve\":%lu", (unsigned long)p.psramReserve);
  jAppend(o, "}");
  jAppend(o, ",\"alloc_fails\":%lu", (unsigned long)sysMonAllocFails());

  // 最近一次作业：通路、字节、耗时、结果、中止原因
  const LastJobInfo lj = netPrintLastJob();
  jAppend(o, ",\"last_job\":{\"tag\":");
  jStr(o, lj.tag);
  jAppend(o, ",\"bytes\":%lu,\"ms\":%lu,\"ok\":%s,\"aborted\":%s,\"why\":",
          (unsigned long)lj.bytes, (unsigned long)lj.ms, b2s(lj.ok), b2s(lj.aborted));
  jStr(o, lj.why);
  jAppend(o, ",\"src\":");
  jStr(o, lj.src);
  jAppend(o, ",\"at\":%lu", (unsigned long)lj.atSec);
  // 内容完整性：MATCH = 本机逐字节透传（问题在驱动流或打印机侧）；MISMATCH = 本机动过数据
  jAppend(o, ",\"crc_set\":%s,\"crc_match\":%s,\"crc_in\":\"%08lx\",\"crc_out\":\"%08lx\"",
          b2s(lj.crcSet), b2s(lj.crcMatch),
          (unsigned long)lj.crcIn, (unsigned long)lj.crcOut);
  jAppend(o, ",\"crc_in_bytes\":%lu,\"crc_out_bytes\":%lu}",
          (unsigned long)lj.crcInBytes, (unsigned long)lj.crcOutBytes);

  char hostBuf[48], ipB[16], maskB[16], gwB[16], dnsB[16];
  netCfgStaticGet(ipB, maskB, gwB, dnsB);
  snprintf(hostBuf, sizeof(hostBuf), "%s.local", netCfgHostname());
  // 耗材估算：按当前机型 quirk 的口径折算，level 单位为 0.1%（1000 = 100.0%）
  SupplyInfo sup;
  supplyGet(sup);
  const DeviceQuirk &sq = deviceQuirksCurrent();
  jAppend(o, ",\"supply\":{\"kind\":%u,\"bpp\":%lu,\"source\":",
          (unsigned)sq.supplyKind,
          (unsigned long)(sq.bytesPerPage ? sq.bytesPerPage : 60000));
  jStr(o, sq.supplyKind == SUPPLY_NONE ? "stats_only" : "estimate");
  jAppend(o, ",\"jobs\":%lu,\"pages\":%lu,\"bytes\":%llu,\"calibrated\":%s,\"level\":[%u,%u,%u,%u]}",
          (unsigned long)sup.jobs, (unsigned long)sup.pages,
          (unsigned long long)sup.bytes, b2s(sup.calibrated),
          (unsigned)(sup.level[0] / 10), (unsigned)(sup.level[1] / 10),
          (unsigned)(sup.level[2] / 10), (unsigned)(sup.level[3] / 10));

  jAppend(o, ",\"auth\":{\"configured\":%s}", b2s(authConfigured()));
  jAppend(o, ",\"net\":{\"hostname\":"); jStr(o, netCfgHostname());
  jAppend(o, ",\"mdns_name\":"); jStr(o, hostBuf);
  jAppend(o, ",\"announce_ms\":%lu", (unsigned long)MDNS_ANNOUNCE_MS);
  jAppend(o, ",\"static_on\":%s", b2s(netCfgStaticEnabled()));
  jAppend(o, ",\"static_ip\":"); jStr(o, ipB);
  jAppend(o, ",\"static_mask\":"); jStr(o, maskB);
  jAppend(o, ",\"static_gw\":"); jStr(o, gwB);
  jAppend(o, ",\"static_dns\":"); jStr(o, dnsB);
  jAppend(o, ",\"led_mode\":%d}", netCfgLedMode());

  jAppend(o, ",\"pending_restart\":");
  jStr(o, sysMonRestartReason());
  jAppend(o, ",\"last_fault\":");
  jStr(o, sysMonLastFault());
  jAppend(o, "}");
  if (o.over) {                    // 缓冲不够会截断成坏 JSON，宁可吵一句也别静默
    static bool warned = false;
    if (!warned) {
      warned = true;
      FWLOGE("[web] /api/status 超过 %u B，JSON 被截断（请调大缓冲）\n",
                    (unsigned)sizeof(json));
    }
  }
  noCache();
  web.send(200, "application/json; charset=utf-8", json);
}

// 双面：三态策略（auto / on / off）+ IPP sides→PJL 注入开关。
// 兼容旧前端的 on=1|0，映射为强制开 / 强制关。
void handleDuplex() {
  if (!requireAuth()) return;
  noCache();
  bool changed = false;
  if (web.hasArg("mode")) {
    const String v = web.arg("mode");
    int m = DUPLEX_AUTO;
    if (v == "on") m = DUPLEX_ON;
    else if (v == "off") m = DUPLEX_OFF;
    else if (v != "auto") {
      web.send(400, "text/plain; charset=utf-8", "mode 只能是 auto / on / off");
      return;
    }
    cfgSetDuplexMode(m);
    changed = true;
  } else if (web.hasArg("on")) {
    const String v = web.arg("on");
    cfgSetDuplexEnabled(v == "1" || v == "true" || v == "on");
    changed = true;
  }
  if (web.hasArg("pjl")) {
    const String v = web.arg("pjl");
    cfgSetPjlDuplexEnabled(v == "1" || v == "true" || v == "on");
    changed = true;
  }
  if (!changed) {
    web.send(400, "text/plain; charset=utf-8", "缺少 mode / on / pjl");
    return;
  }
  char out[96];
  snprintf(out, sizeof(out), "{\"mode\":%d,\"effective\":%s,\"pjl\":%s}",
           cfgDuplexMode(), b2s(cfgDuplexEnabled()), b2s(cfgPjlDuplexEnabled()));
  web.send(200, "application/json; charset=utf-8", out);
}

void handleWifi() {
  if (!requireAuth()) return;
  noCache();
  if (rejectWhilePrinting()) return;
  if (!web.hasArg("ssid")) { web.send(400, "text/plain; charset=utf-8", "缺少 ssid"); return; }
  if (!wifiManagerSetCredentials(web.arg("ssid").c_str(), web.arg("password").c_str(),
                                 web.arg("bssid").c_str())) {
    web.send(400, "text/plain; charset=utf-8", "SSID 或密码长度不合法");
    return;
  }
  web.send(200, "text/plain; charset=utf-8", "ok");
}

// 手机 / Windows / iOS 的联网探测：302 到本机配网页，触发系统自动弹出门户。
// 已设置管理员密码后直接 404，不干扰正常使用。
void captiveProbe() {
  noCache();
  if (authConfigured() || !(WiFi.getMode() & WIFI_MODE_AP)) {
    web.send(404, "text/plain; charset=utf-8", "404");
    return;
  }
  char loc[64];
  snprintf(loc, sizeof(loc), "http://%s/", WiFi.softAPIP().toString().c_str());
  web.sendHeader("Location", loc);
  web.send(302, "text/plain; charset=utf-8", "redirect to setup");
}

void handleScan() {
  if (authConfigured() && !requireAuth()) return;  // 首次配网向导允许扫描 Wi-Fi
  noCache();
  if (rejectWhilePrinting()) return;

  // 扫描全部交给 monitorTask（WiFi API 单点收敛），这里只投递请求 / 取结果。
  char result[2048];
  if (wifiManagerScanReady()) {
    if (wifiManagerScanCopy(result, sizeof(result))) {
      web.send(200, "application/json; charset=utf-8", result);
    } else {
      web.send(200, "application/json; charset=utf-8", "{\"nets\":[],\"pending\":true}");
    }
    return;
  }
  wifiManagerRequestScan();
  web.send(200, "application/json; charset=utf-8", "{\"nets\":[],\"pending\":true}");
}
}  // namespace

void handleRoot() {
  noCache();
  if (!authConfigured()) {
    web.send_P(200, "text/html; charset=utf-8", SETUP_PAGE);
  } else if (!isAuthed()) {
    web.send_P(200, "text/html; charset=utf-8", LOGIN_PAGE);
  } else {
    web.send_P(200, "text/html; charset=utf-8", PAGE);
  }
}

// 首次配网向导：强制设置管理员密码后才允许写入 Wi-Fi 配置
void handleSetup() {
  if (authConfigured()) {
    web.send(403, "text/plain; charset=utf-8", "已设置管理密码，请走登录流程");
    return;
  }
  noCache();
  if (rejectWhilePrinting()) return;
  const String pass1 = web.arg("admin_pass");
  const String pass2 = web.arg("admin_pass2");
  if (pass1.length() < ADMIN_PASS_MIN_LEN) {
    web.send(400, "text/plain; charset=utf-8", "管理员密码至少 8 位");
    return;
  }
  if (pass1 != pass2) {
    web.send(400, "text/plain; charset=utf-8", "两次输入的管理员密码不一致");
    return;
  }
  if (!web.hasArg("ssid") || !web.arg("ssid").length()) {
    web.send(400, "text/plain; charset=utf-8", "请填写 Wi-Fi 名称");
    return;
  }
  // 首次配网只设管理密码时：Wi-Fi 密码留空且 SSID 未变 → 沿用 NVS 已保存的密码
  const String ssid = web.arg("ssid");
  const String wifiPass = web.arg("password");
  const char *passPtr = wifiPass.c_str();
  const WifiStatus cur = wifiManagerStatus();
  if (!wifiPass.length() && !strcmp(ssid.c_str(), cur.ssid) && wifiManagerSavedPass()[0]) {
    passPtr = wifiManagerSavedPass();
  }
  if (!wifiManagerSetCredentials(ssid.c_str(), passPtr, web.arg("bssid").c_str())) {
    web.send(400, "text/plain; charset=utf-8", "Wi-Fi 名称或密码长度不合法");
    return;
  }
  if (!authSetPassword(pass1.c_str())) {
    web.send(500, "text/plain; charset=utf-8", "保存管理密码失败");
    return;
  }
  char tok[65] = "";
  if (authLogin(pass1.c_str(), tok, sizeof(tok))) setSessionCookie(tok);
  web.send(200, "text/plain; charset=utf-8", "ok");
}

void handleLogin() {
  noCache();
  if (!authConfigured()) { web.send(403, "text/plain; charset=utf-8", "请先完成首次配网"); return; }
  char tok[65] = "";
  if (authLogin(web.arg("password").c_str(), tok, sizeof(tok))) {
    setSessionCookie(tok);
    web.send(200, "text/plain; charset=utf-8", "ok");
  } else {
    const int left = authFailuresLeft();
    web.send(401, "text/plain; charset=utf-8",
             left > 0 ? "失败次数过多，请稍后再试" : "密码错误");
  }
}

void handleLogout() {
  authLogout(extractSession());
  clearSessionCookie();
  noCache();
  web.send(200, "text/plain; charset=utf-8", "ok");
}

void handleAdminPass() {
  if (!requireAuth()) return;
  noCache();
  const String oldP = web.arg("old"), newP = web.arg("new");
  if (newP.length() < ADMIN_PASS_MIN_LEN || newP.length() > 63) {
    web.send(400, "text/plain; charset=utf-8", "新密码需 8~63 位");
    return;
  }
  if (!authCheckPassword(oldP.c_str())) {
    web.send(401, "text/plain; charset=utf-8", "当前密码不正确");
    return;
  }
  if (!authSetPassword(newP.c_str())) {
    web.send(500, "text/plain; charset=utf-8", "保存失败");
    return;
  }
  web.send(200, "text/plain; charset=utf-8", "ok");
}

void handleNet() {
  if (!requireAuth()) return;
  noCache();
  bool changed = false;
  if (web.hasArg("led_mode")) {
    netCfgSetLedMode(web.arg("led_mode").toInt());
    changed = true;
  }
  if (web.hasArg("hostname")) {
    netCfgSetHostname(web.arg("hostname").c_str());
    changed = true;
  }
  if (web.hasArg("static_on")) {
    const bool on = (web.arg("static_on") == "1" || web.arg("static_on") == "true");
    if (!netCfgSetStatic(on, web.arg("ip").c_str(), web.arg("mask").c_str(),
                         web.arg("gw").c_str(), web.arg("dns").c_str())) {
      web.send(400, "text/plain; charset=utf-8", "静态 IP / 掩码 / 网关 / DNS 格式不合法");
      return;
    }
    changed = true;
  }
  if (!changed) { web.send(400, "text/plain; charset=utf-8", "缺少配置参数"); return; }
  web.send(200, "text/plain; charset=utf-8", "ok");
}

void handleTestPrint() {
  noCache();
  if (authConfigured()) {
    // 已设管理员密码：必须登录
    if (!requireAuth()) return;
  } else {
    // 首次配网阶段免登录：仅允许从本机配网热点（AP 网段）发起，
    // 这样不填 Wi-Fi、不设密码也能先验证打印机与 USB 链路。
    const IPAddress ap = WiFi.softAPIP();
    const IPAddress cli = web.client().remoteIP();
    const bool fromAp = (WiFi.getMode() & WIFI_MODE_AP) &&
                        cli[0] == ap[0] && cli[1] == ap[1] && cli[2] == ap[2];
    if (!fromAp) {
      web.send(403, "text/plain; charset=utf-8", "配网完成前仅允许从本机热点打印测试页");
      return;
    }
  }
  if (rejectWhilePrinting()) return;
  if (!testPageRequest()) {
    web.send(409, "text/plain; charset=utf-8", "测试页请求队列满或打印机未就绪");
    return;
  }
  web.send(200, "text/plain; charset=utf-8", "ok");
}

// WebOTA：直接流式读原始 POST body（不要调用 web.arg()，否则会先消耗 body）。
// 双 app 分区各 1.25MB，Update 写入非运行中的那个分区，失败不影响当前固件。
void handleOta() {
  if (!requireAuth()) return;
  if (rejectWhilePrinting()) return;
  const size_t len = (size_t)web.header("Content-Length").toInt();
  if (len < 1024 || len > OTA_MAX_BYTES) {
    web.send(400, "text/plain; charset=utf-8", "固件大小不合法（1KB ~ 1.2MB）");
    return;
  }
  WiFiClient &c = web.client();
  static uint8_t buf[2048];
  size_t got = 0;
  bool first = true;
  uint32_t lastRead = millis();
  if (!Update.begin(len)) {
    web.send(500, "text/plain; charset=utf-8", Update.errorString());
    return;
  }
  FWLOGI("[ota] 开始写入 %u 字节\n", (unsigned)len);
  while (got < len) {
    const int n = c.read(buf, sizeof(buf));
    if (n > 0) {
      if (first) {
        if (buf[0] != 0xE9) {
          Update.abort();
          web.send(400, "text/plain; charset=utf-8", "不是 ESP32 固件镜像（缺少 0xE9 头）");
          return;
        }
        first = false;
      }
      if (Update.write(buf, (size_t)n) != (size_t)n) {
        Update.abort();
        web.send(500, "text/plain; charset=utf-8", Update.errorString());
        return;
      }
      got += (size_t)n;
      lastRead = millis();
    } else if (!c.connected() || millis() - lastRead > 30000) {
      break;
    } else {
      delay(1);
    }
    sysMonFeed();
  }
  if (got != len || !Update.end(got == len)) {
    web.send(500, "text/plain; charset=utf-8",
             got != len ? "上传不完整" : Update.errorString());
    return;
  }
  noCache();
  web.send(200, "text/plain; charset=utf-8", "ok");
  FWLOGI_LN("[ota] 写入成功，即将重启到新分区");
  sysMonRequestRestart("web ota");
}

void handleFactory() {
  if (!requireAuth()) return;
  noCache();
  if (web.arg("confirm") != "RESET") {
    web.send(400, "text/plain; charset=utf-8", "缺少确认标记");
    return;
  }
  if (rejectWhilePrinting()) return;
  netPrintAbort();
  authFactoryReset();
  netCfgFactoryReset();
  cfgFactoryReset();
  wifiManagerForget();
  web.send(200, "text/plain; charset=utf-8", "ok");
  sysMonRequestRestart("web factory reset");
}

// 耗材估算的手动校准 / 加满 / 统计清零
static void handleSupply() {
  if (!requireAuth()) return;
  noCache();
  if (rejectWhilePrinting()) return;
  const String mode = web.arg("mode");
  if (mode == "set") {
    if (!supplySetLevels((uint8_t)constrain(web.arg("bk").toInt(), 0, 100),
                         (uint8_t)constrain(web.arg("c").toInt(), 0, 100),
                         (uint8_t)constrain(web.arg("m").toInt(), 0, 100),
                         (uint8_t)constrain(web.arg("y").toInt(), 0, 100))) {
      web.send(400, "text/plain; charset=utf-8", "该机型未启用耗材估算，仅支持用量统计");
      return;
    }
  } else if (mode == "refill") {
    if (deviceQuirksCurrent().supplyKind == SUPPLY_NONE) {
      web.send(400, "text/plain; charset=utf-8", "该机型未启用耗材估算");
      return;
    }
    supplyRefill();
  } else if (mode == "reset") {
    supplyResetStats();
  } else {
    web.send(400, "text/plain; charset=utf-8", "unknown mode");
    return;
  }
  web.send(200, "text/plain; charset=utf-8", "ok");
}

// WSD XAddrs 指向 /wsd/<uuid>；Windows 通过 HTTP POST 发 SOAP Get / GetPrinterElements
static void handleWsd() {
  const String body = web.arg("plain");
  String bodyAction;
  {
    const int a0 = body.indexOf("Action>");
    if (a0 >= 0) {
      const int a1 = body.indexOf("</", a0);
      if (a1 > a0 + 7) bodyAction = body.substring(a0 + 7, a1);
    }
  }
  FWLOGI("[wsd] HTTP %s %s body=%u clen=%u ct=[%s] action=[%s]\n",
         web.method() == HTTP_POST ? "POST" : "OTHER", web.uri().c_str(),
         (unsigned)body.length(), (unsigned)web.header("Content-Length").toInt(),
         web.header("Content-Type").c_str(), bodyAction.c_str());
  if (body.length() < 40 || body.length() > 262144) {
    FWLOGI("[wsd] HTTP bad body size %u -> 400\n", (unsigned)body.length());
    web.send(400, "text/plain; charset=utf-8", "bad soap size");
    return;
  }
  String xml;
  if (!wsdHandleSoap(body.c_str(), body.length(), xml)) {
    FWLOGI("[wsd] HTTP unsupported soap action=[%s] head=[%.300s]\n",
           bodyAction.c_str(), body.c_str());
    web.send(400, "text/plain; charset=utf-8", "unsupported soap action");
    return;
  }
  noCache();
  web.sendHeader("Connection", "close");
  web.send(200, "application/soap+xml; charset=utf-8", xml);
  FWLOGI("[wsd] HTTP -> 200 %u B\n", (unsigned)xml.length());
}

void webUiBegin() {
  web.on("/", HTTP_GET, handleRoot);
  // Captive Portal 探测路径：连上配网热点即自动弹出 / 配网页
  web.on("/generate_204", HTTP_GET, captiveProbe);
  web.on("/connecttest.txt", HTTP_GET, captiveProbe);
  web.on("/ncsi.txt", HTTP_GET, captiveProbe);
  web.on("/hotspot-detect.html", HTTP_GET, captiveProbe);
  web.on("/fwlink", HTTP_GET, captiveProbe);
  web.on("/api/setup", HTTP_POST, handleSetup);
  web.on("/api/login", HTTP_POST, handleLogin);
  web.on("/api/logout", HTTP_POST, handleLogout);
  web.on("/api/admin/pass", HTTP_POST, handleAdminPass);
  web.on("/api/status", HTTP_GET, handleStatus);
  web.on("/api/wifi", HTTP_POST, handleWifi);
  web.on("/api/duplex", HTTP_POST, handleDuplex);
  web.on("/api/net", HTTP_POST, handleNet);
  web.on("/api/testprint", HTTP_POST, handleTestPrint);
  web.on("/api/supply", HTTP_POST, handleSupply);
  web.on("/api/ota", HTTP_POST, handleOta);
  web.on("/api/factory", HTTP_POST, handleFactory);
  // 卡死逃生口：中止当前作业并复位 busy，不必断电
  web.on("/api/abort", HTTP_POST, []() {
    if (!requireAuth()) return;
    noCache();
    netPrintAbort();
    web.send(200, "text/plain; charset=utf-8", "ok");
  });
  web.on("/api/scan", HTTP_GET, handleScan);
  web.on("/api/forget", HTTP_POST, []() {
    if (!requireAuth()) return;
    noCache();
    if (rejectWhilePrinting()) return;
    wifiManagerForget();
    web.send(200, "text/plain; charset=utf-8", "ok");
  });
  web.on("/api/reboot", HTTP_POST, []() {
    if (!requireAuth()) return;
    noCache();
    if (rejectWhilePrinting()) return;
    web.send(200, "text/plain; charset=utf-8", "ok");
    sysMonRequestRestart("web ui");
  });
  web.onNotFound([]() {
    noCache();
    if (web.uri().startsWith("/wsd")) { handleWsd(); return; }
    web.send(404, "text/plain; charset=utf-8", "404");
  });
  // WebServer 默认不采集任何请求头；必须在 begin() 前启用 Cookie 采集，
  // 否则 web.header("Cookie") 恒为空，登录成功后仍会被判为未登录。
  static const char *kCollectHeaders[] = {"Cookie", "Content-Length", "SOAPAction", "Content-Type"};
  web.collectHeaders(kCollectHeaders, 4);
  web.begin();
  FWLOGI_LN("[web] UI ready on port 80 (AP + LAN, 管理鉴权已启用)");
}

void webUiLoop() { web.handleClient(); }
