#include <ESP8266WiFi.h>
#include <ESPAsyncWebServer.h>

// ============ কনফিগ ============
const char* AP_SSID = "AxionScanner";
const char* AP_PASS = "axion1234";

AsyncWebServer server(80);

// ============ স্টেট ============
bool     scanning    = false;
uint32_t scanCount   = 0;
unsigned long lastScanStart = 0;
const unsigned long RESCAN_MS = 15000;

// শেষ স্ক্যানের ফলাফল JSON আকারে ক্যাশ করা
String lastScanJson = "{\"networks\":[],\"count\":0}";

// ============ Embedded Web UI ============
const char INDEX_HTML[] PROGMEM = R"rawliteral(
<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AXION WiFi Scanner</title>
<style>
 body{font-family:monospace;background:#0b0f14;color:#e6edf3;margin:20px}
 h1{color:#58a6ff;font-size:22px}
 h2{color:#58a6ff;font-size:16px;margin-top:26px}
 button{background:#21262d;color:#e6edf3;border:1px solid #30363d;padding:8px 14px;
        margin:3px;border-radius:6px;cursor:pointer;font-family:inherit}
 button:hover{background:#30363d}
 table{border-collapse:collapse;width:100%;margin-top:10px;font-size:13px}
 th,td{border:1px solid #30363d;padding:6px 8px;text-align:left}
 th{background:#161b22;color:#58a6ff}
 .bar{display:inline-block;height:10px;background:#3fb950;vertical-align:middle}
 .muted{color:#8b949e}
 .chan{display:flex;gap:4px;align-items:flex-end;height:80px;margin-top:10px}
 .col{flex:1;text-align:center}
 .colbar{background:#1f6feb;margin:0 auto;width:70%}
</style></head>
<body>
<h1>AXION WiFi Scanner</h1>
<div class="muted" id="info">loading...</div>
<button onclick="rescan()">Rescan now</button>
<span class="muted" id="status"></span>

<h2>Networks</h2>
<table>
<thead><tr><th>#</th><th>SSID</th><th>BSSID</th><th>Ch</th><th>RSSI</th><th>Signal</th><th>Security</th></tr></thead>
<tbody id="rows"></tbody>
</table>

<h2>Channel congestion (APs per channel)</h2>
<div class="chan" id="chan"></div>
<div class="muted" id="best"></div>

<script>
function bars(rssi){
  let pct = Math.max(0, Math.min(100, 2*(rssi+100)));
  return '<span class="bar" style="width:'+Math.round(pct*0.6)+'px"></span> '+pct+'%';
}
async function load(){
  try{
    let r = await fetch('/scan'); let d = await r.json();
    document.getElementById('info').textContent =
      'APs found: '+d.count+' | scans done: '+d.scans+' | uptime: '+d.uptime+'s | free heap: '+d.heap+' B | clients: '+d.clients;
    document.getElementById('status').textContent = d.scanning ? 'scanning...' : '';
    let tb = document.getElementById('rows'); tb.innerHTML='';
    d.networks.forEach((n,i)=>{
      let tr=document.createElement('tr');
      tr.innerHTML='<td>'+(i+1)+'</td><td>'+(n.ssid||'<i class="muted">(hidden)</i>')+'</td><td>'+n.bssid+
        '</td><td>'+n.channel+'</td><td>'+n.rssi+' dBm</td><td>'+bars(n.rssi)+'</td><td>'+n.enc+'</td>';
      tb.appendChild(tr);
    });
    // channel chart 1..13
    let counts = new Array(14).fill(0);
    d.networks.forEach(n=>{ if(n.channel>=1&&n.channel<=13) counts[n.channel]++; });
    let max = Math.max(1,...counts.slice(1));
    let ch = document.getElementById('chan'); ch.innerHTML='';
    for(let c=1;c<=13;c++){
      let div=document.createElement('div'); div.className='col';
      div.innerHTML='<div>'+counts[c]+'</div><div class="colbar" style="height:'+
        Math.round(counts[c]/max*50+2)+'px"></div><div class="muted">'+c+'</div>';
      ch.appendChild(div);
    }
    let best=[1,6,11].sort((a,b)=>counts[a]-counts[b])[0];
    document.getElementById('best').textContent =
      'Least crowded of 1/6/11: channel '+best+' ('+counts[best]+' APs)';
  }catch(e){}
}
async function rescan(){ await fetch('/rescan'); load(); }
load(); setInterval(load, 3000);
</script>
</body></html>
)rawliteral";

// ============ হেল্পার ============
String encName(uint8_t enc) {
  switch (enc) {
    case ENC_TYPE_NONE: return "Open";
    case ENC_TYPE_WEP:  return "WEP";
    case ENC_TYPE_TKIP: return "WPA/TKIP";
    case ENC_TYPE_CCMP: return "WPA2/CCMP";
    case ENC_TYPE_AUTO: return "WPA/WPA2";
    default:            return "Unknown";
  }
}

String jsonEscape(const String& s) {
  String out;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"' || c == '\\') { out += '\\'; out += c; }
    else if ((uint8_t)c < 0x20) { /* skip control chars */ }
    else out += c;
  }
  return out;
}

void startScan() {
  if (scanning) return;
  WiFi.scanDelete();
  WiFi.scanNetworks(true /* async */, true /* show hidden */);
  scanning = true;
  lastScanStart = millis();
}

void collectScan() {
  int n = WiFi.scanComplete();
  if (n == WIFI_SCAN_RUNNING) return;
  scanning = false;
  if (n < 0) { n = 0; }
  scanCount++;

  // RSSI অনুযায়ী সাজানো (শক্তিশালী আগে) — simple selection sort on indices
  int idx[64];
  int m = n > 64 ? 64 : n;
  for (int i = 0; i < m; i++) idx[i] = i;
  for (int i = 0; i < m; i++)
    for (int j = i + 1; j < m; j++)
      if (WiFi.RSSI(idx[j]) > WiFi.RSSI(idx[i])) {
        int t = idx[i]; idx[i] = idx[j]; idx[j] = t;
      }

  String json = "{\"count\":";
  json += m;
  json += ",\"networks\":[";
  for (int i = 0; i < m; i++) {
    int k = idx[i];
    if (i) json += ",";
    json += "{\"ssid\":\"" + jsonEscape(WiFi.SSID(k)) + "\"";
    json += ",\"bssid\":\"" + WiFi.BSSIDstr(k) + "\"";
    json += ",\"channel\":" + String(WiFi.channel(k));
    json += ",\"rssi\":" + String(WiFi.RSSI(k));
    json += ",\"enc\":\"" + encName(WiFi.encryptionType(k)) + "\"}";
  }
  json += "]}";
  lastScanJson = json;
  WiFi.scanDelete();
}

// ============ সেটআপ ============
void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(AP_SSID, AP_PASS);
  Serial.print("AP IP: ");
  Serial.println(WiFi.softAPIP());

  server.on("/", HTTP_GET, [](AsyncWebServerRequest* req) {
    req->send_P(200, "text/html", INDEX_HTML);
  });

  server.on("/scan", HTTP_GET, [](AsyncWebServerRequest* req) {
    // ক্যাশ করা ফলাফলের সাথে লাইভ স্ট্যাটাস জুড়ে দেওয়া
    String body = lastScanJson;
    body.remove(body.length() - 1);  // শেষের } বাদ
    body += ",\"scans\":" + String(scanCount);
    body += ",\"scanning\":" + String(scanning ? "true" : "false");
    body += ",\"uptime\":" + String(millis() / 1000);
    body += ",\"heap\":" + String(ESP.getFreeHeap());
    body += ",\"clients\":" + String(WiFi.softAPgetStationNum());
    body += "}";
    req->send(200, "application/json", body);
  });

  server.on("/rescan", HTTP_GET, [](AsyncWebServerRequest* req) {
    startScan();
    req->send(200, "text/plain", "ok");
  });

  server.begin();
  startScan();
}

void loop() {
  if (scanning) {
    collectScan();
  } else if (millis() - lastScanStart > RESCAN_MS) {
    startScan();
  }
  delay(10);
}
