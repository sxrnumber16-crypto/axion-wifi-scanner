#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>
#include <EEPROM.h>

ESP8266WebServer server(80);

struct Config {
  char ssid[32];
  char pass[32];
  int sensitivity;
} settings;

long lastRSSI = 0;
String motionStatus = "Calibrating...";
int motionLevel = 0;

// ড্যাশবোর্ড পেজ ফাংশন
void handleRoot() {
  String html = "<!DOCTYPE html><html><head><title>Advanced Human Radar</title>";
  html += "<meta name='viewport' content='width=device-width, initial-scale=1.0'>";
  html += "<style>body{background:#0b0f19;color:#e2e8f0;font-family:sans-serif;text-align:center;margin:0;}";
  html += ".container{padding:20px;max-width:500px;margin:auto;}";
  html += ".radar-circle{width:180px;height:180px;border:2px solid #38bdf8;border-radius:50%;margin:20px auto;position:relative;background:radial-gradient(circle,#1e293b 0%,#0f172a 100%);}";
  html += ".pulse{width:100%;height:100%;border-radius:50%;border:2px solid #38bdf8;position:absolute;animation:ping 2s infinite;opacity:0.5;}";
  html += "@keyframes ping{0%{transform:scale(0.5);opacity:1;}100%{transform:scale(1.5);opacity:0;}}";
  html += ".status-box{background:#1e293b;padding:15px;border-radius:15px;}";
  html += ".detected{color:#ff4444;font-weight:bold;}</style>";
  html += "<script>setInterval(function(){fetch('/data').then(r=>r.json()).then(d=>{";
  html += "document.getElementById('rssi').innerText=d.rssi;";
  html += "document.getElementById('status').innerText=d.status;";
  html += "if(d.status=='MOTION DETECTED') document.getElementById('status').classList.add('detected');";
  html += "else document.getElementById('status').classList.remove('detected');";
  html += "});},800);</script></head><body><div class='container'>";
  html += "<h2>Advanced Human Radar</h2><div class='radar-circle'><div class='pulse'></div></div>";
  html += "<div class='status-box'><h3>Status: <span id='status'>-</span></h3>";
  html += "<p>RSSI: <span id='rssi'>0</span> dBm</p></div><br>";
  html += "<div class='status-box'><h4>Configuration</h4><form action='/save' method='POST'>";
  html += "<input name='s' placeholder='WiFi Name'><br><input name='p' type='password' placeholder='Password'><br>";
  html += "<input name='v' type='number' placeholder='Sensitivity (8)'><br>";
  html += "<button type='submit' style='background:#38bdf8;color:white;padding:10px;width:90%;border-radius:8px;border:none;'>Save Settings</button></form></div></div></body></html>";
  server.send(200, "text/html", html);
}

// JSON ডেটা পাঠানোর ফাংশন
void handleData() {
  String json = "{\"rssi\":" + String(lastRSSI) + ",\"status\":\"" + motionStatus + "\"}";
  server.send(200, "application/json", json);
}

// সেটিংস সেভ করার ফাংশন
void handleSave() {
  strncpy(settings.ssid, server.arg("s").c_str(), sizeof(settings.ssid));
  strncpy(settings.pass, server.arg("p").c_str(), sizeof(settings.pass));
  settings.sensitivity = server.arg("v").toInt();
  EEPROM.put(0, settings);
  EEPROM.commit();
  server.send(200, "text/html", "<h1>Settings Saved! Restarting...</h1>");
  delay(2000);
  ESP.restart();
}

void setup() {
  Serial.begin(115200);
  EEPROM.begin(512);
  EEPROM.get(0, settings);

  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP("Advanced_Radar_Setup", "12345678");

  if(String(settings.ssid).length() > 1) {
    WiFi.begin(settings.ssid, settings.pass);
  }

  // এখানে ফাংশনগুলো আলাদা করে রেফারেন্স দেওয়া হয়েছে
  server.on("/", handleRoot);
  server.on("/data", handleData);
  server.on("/save", handleSave);

  server.begin();
  Serial.println("Server Started");
}

void loop() {
  server.handleClient();
  
  if (WiFi.status() == WL_CONNECTED) {
    long currentRSSI = WiFi.RSSI();
    int diff = abs(currentRSSI - lastRSSI);
    int threshold = (settings.sensitivity > 0) ? settings.sensitivity : 8;

    if (diff > threshold && lastRSSI != 0) {
      motionStatus = "MOTION DETECTED";
      motionLevel = 10;
    } else {
      if(motionLevel > 0) motionLevel--;
      else motionStatus = "SCANNING...";
    }
    lastRSSI = currentRSSI;
  } else {
    motionStatus = "WAITING FOR WIFI...";
  }
  delay(300);
}
