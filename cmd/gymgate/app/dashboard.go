package app

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type dashboardServer struct {
	db     *sql.DB
	serial *SerialManager
}

type dashboardStatus struct {
	Service     string       `json:"service"`
	Serial      SerialStatus `json:"serial"`
	InsideCount int          `json:"insideCount"`
	Recent      []RecentUser `json:"recent"`
	Now         string       `json:"now"`
}

// StartDashboard starts the dependency-free local control panel. The listener
// is loopback-only and does not expose gate controls to the gym LAN.
func StartDashboard(db *sql.DB, serial *SerialManager) error {
	dashboard := &dashboardServer{db: db, serial: serial}
	mux := http.NewServeMux()
	mux.HandleFunc("/", dashboard.page)
	mux.HandleFunc("/api/status", dashboard.status)
	mux.HandleFunc("/api/action", dashboard.action)

	listener, err := net.Listen("tcp", DashboardAddress)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", DashboardAddress, err)
	}

	server := &http.Server{
		Handler:           localOnly(mux),
		ReadHeaderTimeout: 3 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			fmt.Println("Dashboard stopped:", err)
		}
	}()
	return nil
}

func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			http.Error(w, "local access only", http.StatusForbidden)
			return
		}
		requestHost, _, err := net.SplitHostPort(r.Host)
		if err != nil || (requestHost != "127.0.0.1" && requestHost != "localhost") {
			http.Error(w, "invalid host", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (d *dashboardServer) page(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(dashboardHTML))
}

func (d *dashboardServer) status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	insideCount, recent, err := DashboardSummary(d.db)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "database unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, dashboardStatus{
		Service:     "online",
		Serial:      d.serial.Status(),
		InsideCount: insideCount,
		Recent:      recent,
		Now:         time.Now().Format("2006-01-02 15:04:05"),
	})
}

func (d *dashboardServer) action(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-GymGate-UI") != "1" || !sameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	var request struct {
		Action string `json:"action"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	if err := decoder.Decode(&request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}

	action := strings.ToUpper(strings.TrimSpace(request.Action))
	switch action {
	case "ENTER", "CLOSE":
		if !d.serial.SendAndWaitOK(action) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "STM32 did not acknowledge the command"})
			return
		}
	case "AUTO", "MANUAL":
		if !d.serial.SetMode(action) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "STM32 did not acknowledge the mode"})
			return
		}
	case "DISCOVER":
		d.serial.RequestRediscover()
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown action"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	return origin == "http://"+r.Host
}

func writeJSON(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

const dashboardHTML = `<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta http-equiv="X-UA-Compatible" content="IE=edge">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>کنترل گیت باشگاه</title>
<style>
*{box-sizing:border-box}html,body{min-height:100%;margin:0}body{font-family:Tahoma,"Segoe UI",Arial,sans-serif;background:#eef2f7;color:#172033;padding:28px}.shell{max-width:1000px;margin:0 auto}.top{background:#172033;color:#fff;border-radius:18px;padding:24px 26px;box-shadow:0 14px 36px rgba(23,32,51,.18);overflow:hidden}.title{font-size:27px;font-weight:bold;margin:0 0 7px}.subtitle{color:#b8c4d9;font-size:14px}.live{float:left;background:#26334d;border-radius:40px;padding:8px 13px;font-size:13px}.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:#ef4444;margin-left:7px}.dot.ok{background:#34d399;box-shadow:0 0 0 4px rgba(52,211,153,.15)}.grid{display:flex;flex-wrap:wrap;margin:16px -8px}.card{background:#fff;border:1px solid #dfe6ef;border-radius:16px;padding:19px;margin:8px;box-shadow:0 5px 18px rgba(23,32,51,.05)}.status-card{width:calc(33.333% - 16px)}.label{font-size:13px;color:#7a879c;margin-bottom:9px}.value{font-size:22px;font-weight:bold;direction:ltr;text-align:right}.value.mode{direction:rtl}.controls{display:flex;flex-wrap:wrap;margin:0 -6px}.btn{border:0;border-radius:12px;padding:14px 18px;margin:6px;font-family:inherit;font-size:16px;font-weight:bold;cursor:pointer;min-width:130px;color:#fff;background:#334155;box-shadow:0 4px 10px rgba(23,32,51,.12)}.btn:hover{filter:brightness(1.06)}.btn:active{transform:translateY(1px)}.btn:disabled{opacity:.5;cursor:wait}.enter{background:#059669}.exit{background:#dc2626}.auto{background:#2563eb}.manual{background:#7c3aed}.discover{background:#475569}.section-title{font-size:18px;font-weight:bold;margin-bottom:14px}.hint{font-size:13px;color:#76849a;margin-top:12px;line-height:1.8}.wide{width:calc(100% - 16px)}.table{width:100%;border-collapse:collapse;font-size:14px}.table th,.table td{text-align:right;padding:11px;border-bottom:1px solid #edf0f4}.table th{color:#77849a;font-weight:normal}.table td:first-child{direction:ltr;text-align:right;font-weight:bold}.badge{display:inline-block;border-radius:20px;padding:4px 10px;font-size:12px;background:#fee2e2;color:#991b1b}.badge.in{background:#d1fae5;color:#065f46}.empty{text-align:center;color:#8995a8;padding:25px}.toast{position:fixed;left:24px;bottom:24px;max-width:360px;background:#172033;color:#fff;border-radius:12px;padding:13px 17px;box-shadow:0 8px 28px rgba(0,0,0,.24);display:none;direction:rtl}.toast.error{background:#991b1b}@media(max-width:720px){body{padding:14px}.status-card{width:calc(100% - 16px)}.btn{width:calc(50% - 12px);min-width:0}.live{float:none;display:inline-block;margin-top:15px}.title{font-size:23px}.table th:nth-child(3),.table td:nth-child(3){display:none}}
</style>
</head>
<body>
<div class="shell">
  <div class="top">
    <div class="live"><span id="serviceDot" class="dot"></span><span id="serviceText">در حال اتصال...</span></div>
    <h1 class="title">کنترل گیت باشگاه</h1>
    <div class="subtitle">پنل ساده مدیریت ورود و خروج</div>
  </div>
  <div class="grid">
    <div class="card status-card"><div class="label">وضعیت دستگاه</div><div id="device" class="value mode">در حال بررسی</div></div>
    <div class="card status-card"><div class="label">حالت گیت</div><div id="mode" class="value mode">نامشخص</div></div>
    <div class="card status-card"><div class="label">افراد داخل باشگاه</div><div id="inside" class="value">۰</div></div>
    <div class="card wide">
      <div class="section-title">کنترل سریع</div>
      <div class="controls">
        <button class="btn enter" data-action="ENTER">باز کردن ورودی</button>
        <button class="btn exit" data-action="CLOSE">باز کردن خروجی</button>
        <button class="btn auto" data-action="AUTO">حالت خودکار</button>
        <button class="btn manual" data-action="MANUAL">حالت دستی</button>
        <button class="btn discover" data-action="DISCOVER">جستجوی دوباره دستگاه</button>
      </div>
      <div class="hint">در حالت خودکار، سیستم با ثبت حضور اعضا گیت را کنترل می‌کند. برای کنترل مستقیم از حالت دستی استفاده کنید.</div>
    </div>
    <div class="card wide">
      <div class="section-title">آخرین ترددها</div>
      <table class="table"><thead><tr><th>شماره عضو</th><th>وضعیت</th><th>زمان</th></tr></thead><tbody id="recent"><tr><td colspan="3" class="empty">هنوز ترددی ثبت نشده است</td></tr></tbody></table>
    </div>
  </div>
</div>
<div id="toast" class="toast"></div>
<script>
(function(){
var busy=false;
function text(id,value){document.getElementById(id).innerText=value}
function faNumber(value){return String(value).replace(/[0-9]/g,function(n){return '۰۱۲۳۴۵۶۷۸۹'.charAt(parseInt(n,10))})}
function modeName(mode){if(mode==='AUTO')return 'خودکار';if(mode==='MANUAL')return 'دستی';return 'نامشخص'}
function toast(message,error){var box=document.getElementById('toast');box.className=error?'toast error':'toast';box.innerText=message;box.style.display='block';setTimeout(function(){box.style.display='none'},3200)}
function request(method,url,data,done){var xhr=new XMLHttpRequest();xhr.open(method,url,true);xhr.setRequestHeader('X-GymGate-UI','1');if(data)xhr.setRequestHeader('Content-Type','application/json');xhr.onreadystatechange=function(){if(xhr.readyState!==4)return;var body={};try{body=JSON.parse(xhr.responseText)}catch(e){}done(xhr.status,body)};xhr.send(data?JSON.stringify(data):null)}
function update(){request('GET','/api/status',null,function(status,data){var dot=document.getElementById('serviceDot');if(status!==200){dot.className='dot';text('serviceText','ارتباط با نرم‌افزار قطع است');return}dot.className='dot ok';text('serviceText','نرم‌افزار فعال است');var serial=data.serial||{};if(serial.simulated){text('device','شبیه‌سازی')}else if(serial.discovering){text('device','در حال جستجو...')}else if(serial.connected){text('device','متصل - '+serial.port)}else{text('device','قطع')}text('mode',modeName(serial.mode));text('inside',faNumber(data.insideCount||0));renderRecent(data.recent||[])})}
function renderRecent(items){var body=document.getElementById('recent');if(!items.length){body.innerHTML='<tr><td colspan="3" class="empty">هنوز ترددی ثبت نشده است</td></tr>';return}var html='';for(var i=0;i<items.length;i++){var item=items[i];html+='<tr><td>'+escapeHTML(item.id)+'</td><td><span class="badge '+(item.inside?'in':'')+'">'+(item.inside?'داخل':'خارج')+'</span></td><td>'+faNumber(escapeHTML(item.lastEvent))+'</td></tr>'}body.innerHTML=html}
function escapeHTML(value){var node=document.createElement('div');node.appendChild(document.createTextNode(value||''));return node.innerHTML}
function act(action){if(busy)return;busy=true;var buttons=document.getElementsByTagName('button');for(var i=0;i<buttons.length;i++)buttons[i].disabled=true;request('POST','/api/action',{action:action},function(status,data){busy=false;for(var i=0;i<buttons.length;i++)buttons[i].disabled=false;if(status===200){toast(action==='DISCOVER'?'جستجوی دستگاه آغاز شد':'دستور با موفقیت انجام شد',false);setTimeout(update,300)}else{toast(data.error||'اجرای دستور ناموفق بود',true);update()}})}
var buttons=document.getElementsByTagName('button');for(var i=0;i<buttons.length;i++){buttons[i].onclick=function(){act(this.getAttribute('data-action'))}}
update();setInterval(update,3000);
})();
</script>
</body>
</html>`
