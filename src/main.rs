// PCRemote — лёгкий сервер для управления ПК с телефона через Tailscale.
//
// Запуск:
//   pcremote.exe                        — обычный режим (на ПК, которым управляем)
//   pcremote.exe --bind 100.67.92.1:8787
//   pcremote.exe --reset-password       — сгенерировать новый пароль
//   pcremote.exe --autostart / --autostart-off — добавить / убрать из автозагрузки
//   pcremote.exe --relay                — режим «будильника» для Wake-on-LAN
//                                         (запускается на Raspberry Pi / вечно включённом устройстве)

use axum::{
    body::Body,
    extract::{Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rand::{distributions::Alphanumeric, Rng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    net::UdpSocket,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use sysinfo::{Networks, System};

const INDEX: &str = include_str!("index.html");
const DEFAULT_BIND: &str = "100.67.92.1:8787";

// ───────────────────────── конфиг и пароль ─────────────────────────

#[derive(Serialize, Deserialize)]
struct Config {
    salt: String,
    hash: String,
}

fn cfg_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("pcremote.json")))
        .unwrap_or_else(|| PathBuf::from("pcremote.json"))
}

fn norm(pw: &str) -> String {
    pw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_uppercase()
}

fn hash_pw(salt: &str, pw: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(pw.as_bytes());
    hex::encode(h.finalize())
}

fn rand_str(n: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(n)
        .map(char::from)
        .collect()
}

fn gen_password() -> String {
    // без похожих символов (0/O, 1/I)
    const A: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut r = rand::thread_rng();
    let p: Vec<char> = (0..12).map(|_| A[r.gen_range(0..A.len())] as char).collect();
    p.chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

fn load_config(reset: bool) -> (Config, bool) {
    let path = cfg_path();
    if !reset {
        if let Ok(s) = std::fs::read_to_string(&path) {
            if let Ok(c) = serde_json::from_str::<Config>(&s) {
                return (c, false);
            }
        }
    }
    let pw = gen_password();
    let salt = rand_str(16);
    let cfg = Config { hash: hash_pw(&salt, &norm(&pw)), salt };
    std::fs::write(&path, serde_json::to_string_pretty(&cfg).unwrap())
        .expect("не могу записать pcremote.json рядом с exe");

    println!();
    println!("  ╔════════════════════════════════════════╗");
    println!("  ║   ПЕРВЫЙ ЗАПУСК — ТВОЙ ПАРОЛЬ          ║");
    println!("  ║                                        ║");
    println!("  ║          {:<20}          ║", pw);
    println!("  ║                                        ║");
    println!("  ║   Введи его на телефоне. Больше он     ║");
    println!("  ║   показан не будет — запиши сейчас.    ║");
    println!("  ╚════════════════════════════════════════╝");
    println!();
    (cfg, true)
}

// ───────────────────────── состояние ─────────────────────────

struct App {
    cfg: Config,
    tokens: Mutex<HashSet<String>>,
    fails: Mutex<(u32, Option<Instant>)>,
    sys: Mutex<System>,
    relay: bool,
}
type S = Arc<App>;

async fn auth(State(s): State<S>, req: Request, next: Next) -> Response {
    let tok: Option<String> = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string)
        .or_else(|| {
            // скачивание файла открывается ссылкой, поэтому токен можно передать в ?t=
            if req.uri().path() == "/api/download" {
                req.uri()
                    .query()
                    .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("t=")))
                    .map(str::to_string)
            } else {
                None
            }
        });
    let ok = tok.map(|t| s.tokens.lock().unwrap().contains(&t)).unwrap_or(false);
    if ok {
        next.run(req).await
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

#[derive(Deserialize)]
struct Login {
    password: String,
}

async fn login(State(s): State<S>, Json(b): Json<Login>) -> Response {
    {
        let f = s.fails.lock().unwrap();
        if let Some(t) = f.1 {
            if Instant::now() < t {
                return (StatusCode::TOO_MANY_REQUESTS, "Слишком много попыток. Подожди минуту.")
                    .into_response();
            }
        }
    }
    if hash_pw(&s.cfg.salt, &norm(&b.password)) == s.cfg.hash {
        *s.fails.lock().unwrap() = (0, None);
        let t = rand_str(40);
        s.tokens.lock().unwrap().insert(t.clone());
        Json(json!({ "token": t })).into_response()
    } else {
        let mut f = s.fails.lock().unwrap();
        f.0 += 1;
        if f.0 >= 5 {
            f.0 = 0;
            f.1 = Some(Instant::now() + Duration::from_secs(60));
        }
        (StatusCode::UNAUTHORIZED, "Неверный пароль").into_response()
    }
}

// ───────────────────────── информация ─────────────────────────

async fn info(State(s): State<S>) -> Json<serde_json::Value> {
    let mut sys = s.sys.lock().unwrap();
    sys.refresh_cpu();
    sys.refresh_memory();
    let nets = Networks::new_with_refreshed_list();
    let macs: Vec<_> = nets
        .iter()
        .map(|(n, d)| (n.clone(), d.mac_address().to_string()))
        .filter(|(_, m)| m != "00:00:00:00:00:00")
        .map(|(n, m)| json!({ "name": n, "mac": m }))
        .collect();
    let monitors = if s.relay { 0 } else { xcap::Monitor::all().map(|m| m.len()).unwrap_or(0) };
    Json(json!({
        "relay": s.relay,
        "host": System::host_name().unwrap_or_default(),
        "os": System::name().unwrap_or_default(),
        "cpu": sys.global_cpu_info().cpu_usage(),
        "ram_used": sys.used_memory(),
        "ram_total": sys.total_memory(),
        "uptime": System::uptime(),
        "monitors": monitors,
        "macs": macs,
    }))
}

// ───────────────────────── экран ─────────────────────────

#[derive(Deserialize)]
struct ScreenQ {
    m: Option<usize>,
    w: Option<u32>,
    q: Option<u8>,
}

async fn screen(Query(q): Query<ScreenQ>) -> Response {
    let res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let mons = xcap::Monitor::all().map_err(|e| e.to_string())?;
        let mon = mons.get(q.m.unwrap_or(0)).ok_or("нет такого монитора")?;
        let img = mon.capture_image().map_err(|e| e.to_string())?;
        let max_w = q.w.unwrap_or(1280).clamp(320, 3840);
        let (iw, ih) = (img.width(), img.height());
        let rgb = if iw > max_w {
            let h = ((ih as u64 * max_w as u64) / iw as u64).max(1) as u32;
            let small = xcap::image::imageops::resize(&img, max_w, h, xcap::image::imageops::FilterType::Triangle);
            xcap::image::DynamicImage::ImageRgba8(small).to_rgb8()
        } else {
            xcap::image::DynamicImage::ImageRgba8(img).to_rgb8()
        };
        let mut buf = Vec::new();
        xcap::image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, q.q.unwrap_or(50).clamp(10, 95))
            .encode_image(&rgb)
            .map_err(|e| e.to_string())?;
        Ok(buf)
    })
    .await;

    match res {
        Ok(Ok(b)) => (
            [(header::CONTENT_TYPE, "image/jpeg"), (header::CACHE_CONTROL, "no-store")],
            b,
        )
            .into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

// ───────────────────────── мышь и клавиатура ─────────────────────────

#[derive(Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
enum Input {
    Move { x: f64, y: f64, m: Option<usize> }, // абсолютно, координаты 0..1
    Rel { dx: i32, dy: i32 },                  // тачпад
    Click { b: String },                       // left | right | double | middle
    Scroll { d: i32 },
    Text { s: String },
    Key { k: String },
}

async fn input(Json(i): Json<Input>) -> StatusCode {
    match tokio::task::spawn_blocking(move || do_input(i)).await {
        Ok(Ok(())) => StatusCode::OK,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn do_input(i: Input) -> Result<(), String> {
    use enigo::{Axis, Button, Coordinate, Direction, Enigo, Key, Keyboard, Mouse, Settings};
    let er = |x: enigo::InputError| x.to_string();
    let mut e = Enigo::new(&Settings::default()).map_err(|x| x.to_string())?;

    match i {
        Input::Move { x, y, m } => {
            let mons = xcap::Monitor::all().map_err(|e| e.to_string())?;
            let mon = mons.get(m.unwrap_or(0)).ok_or("нет такого монитора")?;
            let px = mon.x() as f64 + x.clamp(0.0, 1.0) * mon.width() as f64;
            let py = mon.y() as f64 + y.clamp(0.0, 1.0) * mon.height() as f64;
            e.move_mouse(px as i32, py as i32, Coordinate::Abs).map_err(er)?;
        }
        Input::Rel { dx, dy } => e.move_mouse(dx, dy, Coordinate::Rel).map_err(er)?,
        Input::Click { b } => match b.as_str() {
            "right" => e.button(Button::Right, Direction::Click).map_err(er)?,
            "middle" => e.button(Button::Middle, Direction::Click).map_err(er)?,
            "double" => {
                e.button(Button::Left, Direction::Click).map_err(er)?;
                e.button(Button::Left, Direction::Click).map_err(er)?;
            }
            _ => e.button(Button::Left, Direction::Click).map_err(er)?,
        },
        Input::Scroll { d } => e.scroll(d, Axis::Vertical).map_err(er)?,
        Input::Text { s } => e.text(&s).map_err(er)?,
        Input::Key { k } => {
            let key = match k.as_str() {
                "enter" => Key::Return,
                "esc" => Key::Escape,
                "backspace" => Key::Backspace,
                "delete" => Key::Delete,
                "tab" => Key::Tab,
                "space" => Key::Space,
                "up" => Key::UpArrow,
                "down" => Key::DownArrow,
                "left" => Key::LeftArrow,
                "right" => Key::RightArrow,
                "home" => Key::Home,
                "end" => Key::End,
                "win" => Key::Meta,
                "f11" => Key::F11,
                "playpause" => Key::MediaPlayPause,
                "next" => Key::MediaNextTrack,
                "prev" => Key::MediaPrevTrack,
                "volup" => Key::VolumeUp,
                "voldown" => Key::VolumeDown,
                "mute" => Key::VolumeMute,
                "alttab" => {
                    e.key(Key::Alt, Direction::Press).map_err(er)?;
                    e.key(Key::Tab, Direction::Click).map_err(er)?;
                    e.key(Key::Alt, Direction::Release).map_err(er)?;
                    return Ok(());
                }
                _ => return Err("неизвестная клавиша".into()),
            };
            e.key(key, Direction::Click).map_err(er)?;
        }
    }
    Ok(())
}

// ───────────────────────── питание ─────────────────────────

#[derive(Deserialize)]
struct Power {
    a: String,
}

async fn power(Json(p): Json<Power>) -> StatusCode {
    let (cmd, args): (&str, Vec<&str>) = match (cfg!(windows), p.a.as_str()) {
        (true, "lock") => ("rundll32.exe", vec!["user32.dll,LockWorkStation"]),
        (true, "sleep") => ("rundll32.exe", vec!["powrprof.dll,SetSuspendState", "0,1,0"]),
        (true, "restart") => ("shutdown", vec!["/r", "/t", "5"]),
        (true, "shutdown") => ("shutdown", vec!["/s", "/t", "5"]),
        (true, "cancel") => ("shutdown", vec!["/a"]),
        (false, "lock") => ("loginctl", vec!["lock-session"]),
        (false, "sleep") => ("systemctl", vec!["suspend"]),
        (false, "restart") => ("systemctl", vec!["reboot"]),
        (false, "shutdown") => ("systemctl", vec!["poweroff"]),
        _ => return StatusCode::BAD_REQUEST,
    };
    match Command::new(cmd).args(args).spawn() {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

// ───────────────────────── Wake-on-LAN ─────────────────────────

#[derive(Deserialize)]
struct Wol {
    mac: String,
    broadcast: Option<String>,
}

async fn wol(Json(w): Json<Wol>) -> Response {
    let hexs: String = w.mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hexs.len() != 12 {
        return (StatusCode::BAD_REQUEST, "MAC-адрес должен быть вида AA:BB:CC:DD:EE:FF").into_response();
    }
    let mac: Vec<u8> = (0..6)
        .map(|i| u8::from_str_radix(&hexs[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    let mut pkt = vec![0xFFu8; 6];
    for _ in 0..16 {
        pkt.extend_from_slice(&mac);
    }
    let bc = w
        .broadcast
        .filter(|b| !b.trim().is_empty())
        .unwrap_or_else(|| "255.255.255.255".to_string());

    let r = (|| -> std::io::Result<()> {
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        sock.set_broadcast(true)?;
        for port in [9u16, 7] {
            sock.send_to(&pkt, (bc.trim(), port))?;
        }
        Ok(())
    })();

    match r {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}



// ───────────────────────── буфер обмена ─────────────────────────

async fn clip_get() -> Json<serde_json::Value> {
    let t = tokio::task::spawn_blocking(|| arboard::Clipboard::new().and_then(|mut c| c.get_text()))
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    Json(json!({ "text": t }))
}

#[derive(Deserialize)]
struct ClipSet {
    text: String,
}

async fn clip_set(Json(b): Json<ClipSet>) -> StatusCode {
    match tokio::task::spawn_blocking(move || arboard::Clipboard::new().and_then(|mut c| c.set_text(b.text))).await {
        Ok(Ok(())) => StatusCode::OK,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

// ───────────────────────── процессы ─────────────────────────

#[derive(Deserialize)]
struct ProcQ {
    q: Option<String>,
}

async fn procs(State(s): State<S>, Query(q): Query<ProcQ>) -> Json<serde_json::Value> {
    let mut sys = s.sys.lock().unwrap();
    sys.refresh_processes();
    let needle = q.q.unwrap_or_default().to_lowercase();
    let mut v: Vec<(u32, String, u64, f32)> = sys
        .processes()
        .iter()
        .filter(|(_, p)| needle.is_empty() || p.name().to_lowercase().contains(&needle))
        .map(|(pid, p)| (pid.as_u32(), p.name().to_string(), p.memory(), p.cpu_usage()))
        .collect();
    v.sort_by(|a, b| b.2.cmp(&a.2));
    v.truncate(60);
    Json(json!(v
        .into_iter()
        .map(|(pid, name, mem, cpu)| json!({ "pid": pid, "name": name, "mem": mem, "cpu": cpu }))
        .collect::<Vec<_>>()))
}

#[derive(Deserialize)]
struct Kill {
    pid: u32,
}

async fn kill(State(s): State<S>, Json(k): Json<Kill>) -> StatusCode {
    let sys = s.sys.lock().unwrap();
    match sys.process(sysinfo::Pid::from_u32(k.pid)) {
        Some(p) if p.kill() => StatusCode::OK,
        Some(_) => StatusCode::INTERNAL_SERVER_ERROR,
        None => StatusCode::NOT_FOUND,
    }
}

// ───────────────────────── файлы ─────────────────────────

#[derive(Deserialize)]
struct PathQ {
    path: Option<String>,
}

async fn fs_list(Query(q): Query<PathQ>) -> Response {
    let path = q.path.unwrap_or_default();
    let res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        if path.is_empty() {
            let roots: Vec<String> = if cfg!(windows) {
                ('A'..='Z').map(|c| format!("{c}:\\")).filter(|p| Path::new(p).exists()).collect()
            } else {
                vec!["/".to_string()]
            };
            let entries: Vec<_> = roots
                .into_iter()
                .map(|r| json!({ "name": r, "path": r, "dir": true, "size": 0 }))
                .collect();
            return Ok(json!({ "path": "", "parent": null, "entries": entries }));
        }
        let p = Path::new(&path);
        let mut es: Vec<(String, bool, u64)> = std::fs::read_dir(p)
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let m = e.metadata().ok()?;
                Some((e.file_name().to_string_lossy().to_string(), m.is_dir(), m.len()))
            })
            .collect();
        es.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.to_lowercase().cmp(&b.0.to_lowercase())));
        es.truncate(3000);
        let entries: Vec<_> = es
            .into_iter()
            .map(|(n, d, sz)| json!({ "name": n, "path": p.join(&n).to_string_lossy(), "dir": d, "size": sz }))
            .collect();
        let parent = p.parent().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
        Ok(json!({ "path": path, "parent": parent, "entries": entries }))
    })
    .await;
    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, e).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{:02X}", b)
            }
        })
        .collect()
}

async fn download(Query(q): Query<PathQ>) -> Response {
    let Some(path) = q.path else {
        return (StatusCode::BAD_REQUEST, "нет path").into_response();
    };
    let p = PathBuf::from(&path);
    let f = match tokio::fs::File::open(&p).await {
        Ok(f) => f,
        Err(e) => return (StatusCode::NOT_FOUND, e.to_string()).into_response(),
    };
    let meta = match f.metadata().await {
        Ok(m) if m.is_file() => m,
        _ => return (StatusCode::BAD_REQUEST, "это не файл").into_response(),
    };
    let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "file".into());
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, meta.len().to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"download\"; filename*=UTF-8''{}", pct(&name)),
            ),
        ],
        Body::from_stream(tokio_util::io::ReaderStream::new(f)),
    )
        .into_response()
}

#[derive(Deserialize)]
struct UpQ {
    path: String,
    name: String,
}

// тело запроса — сам файл (потоком, без загрузки в память)
async fn upload(Query(q): Query<UpQ>, req: Request) -> Response {
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;

    if q.path.is_empty() {
        return (StatusCode::BAD_REQUEST, "Сначала открой папку").into_response();
    }
    let Some(name) = Path::new(&q.name).file_name().map(|n| n.to_owned()) else {
        return (StatusCode::BAD_REQUEST, "плохое имя файла").into_response();
    };
    let dest = Path::new(&q.path).join(name);
    if dest.exists() {
        return (StatusCode::CONFLICT, "Файл с таким именем уже есть").into_response();
    }
    let mut f = match tokio::fs::File::create(&dest).await {
        Ok(f) => f,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let mut stream = req.into_body().into_data_stream();
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(b) => {
                if let Err(e) = f.write_all(&b).await {
                    return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
                }
            }
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        }
    }
    f.flush().await.ok();
    Json(json!({ "saved": dest.to_string_lossy() })).into_response()
}

// ───────────────────────── автозагрузка ─────────────────────────

fn set_autostart(enable: bool, relay: bool, bind: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?.display().to_string();
    let mut extra = format!("--bind {bind}");
    if relay {
        extra.push_str(" --relay");
    }

    if cfg!(windows) {
        // HKCU\...\Run — без прав администратора. Окно запускается свёрнутым.
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let out = if enable {
            let value = format!("cmd /c start \"\" /min \"{exe}\" {extra}");
            Command::new("reg")
                .args(["add", key, "/v", "PCRemote", "/t", "REG_SZ", "/d", value.as_str(), "/f"])
                .output()
        } else {
            Command::new("reg").args(["delete", key, "/v", "PCRemote", "/f"]).output()
        }
        .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    } else {
        let home = std::env::var("HOME").map_err(|e| e.to_string())?;
        let dir = PathBuf::from(home).join(".config/autostart");
        let file = dir.join("pcremote.desktop");
        if enable {
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let body = format!("[Desktop Entry]\nType=Application\nName=PCRemote\nExec=\"{exe}\" {extra}\n");
            std::fs::write(&file, body).map_err(|e| e.to_string())?;
        } else {
            let _ = std::fs::remove_file(&file);
        }
        Ok(())
    }
}

fn report_autostart(enable: bool, r: Result<(), String>) {
    match (enable, r) {
        (true, Ok(())) => println!("✔ Добавлено в автозагрузку. Отключить: pcremote.exe --autostart-off"),
        (false, Ok(())) => println!("✔ Убрано из автозагрузки."),
        (_, Err(e)) => eprintln!("✘ Не удалось изменить автозагрузку: {e}"),
    }
}

// ───────────────────────── статика и запуск ─────────────────────────

const MANIFEST: &str = r##"{"name":"PCRemote","short_name":"PCRemote","start_url":"/","display":"standalone","background_color":"#0b1620","theme_color":"#0b1620","icons":[{"src":"/icon.svg","sizes":"any","type":"image/svg+xml","purpose":"any maskable"}]}"##;
const ICON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" fill="#0b1620"/><circle cx="256" cy="256" r="150" fill="none" stroke="#4cc9f0" stroke-width="18"/><circle cx="256" cy="256" r="84" fill="none" stroke="#4cc9f0" stroke-width="18" opacity=".55"/><circle cx="256" cy="256" r="26" fill="#4cc9f0"/></svg>"##;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let relay = args.iter().any(|a| a == "--relay");
    let reset = args.iter().any(|a| a == "--reset-password");
    let bind = args
        .iter()
        .position(|a| a == "--bind")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| DEFAULT_BIND.to_string());

    // отдельные команды: pcremote --autostart / --autostart-off
    if args.iter().any(|a| a == "--autostart-off") {
        report_autostart(false, set_autostart(false, relay, &bind));
        return;
    }
    if args.iter().any(|a| a == "--autostart") {
        report_autostart(true, set_autostart(true, relay, &bind));
        return;
    }

    let (cfg, first_run) = load_config(reset);

    // при первой настройке предлагаем автозагрузку
    if first_run {
        use std::io::{self, Write};
        print!("Добавить PCRemote в автозагрузку? [Y/n]: ");
        io::stdout().flush().ok();
        let mut ans = String::new();
        io::stdin().read_line(&mut ans).ok();
        if !matches!(ans.trim().to_lowercase().as_str(), "n" | "no" | "н" | "нет") {
            report_autostart(true, set_autostart(true, relay, &bind));
        }
        println!();
    }
    let st: S = Arc::new(App {
        cfg,
        tokens: Mutex::new(HashSet::new()),
        fails: Mutex::new((0, None)),
        sys: Mutex::new(System::new_all()),
        relay,
    });

    let mut protected = Router::new()
        .route("/api/info", get(info))
        .route("/api/wol", post(wol));
    if !relay {
        protected = protected
            .route("/api/screen", get(screen))
            .route("/api/input", post(input))
            .route("/api/power", post(power))
            .route("/api/clipboard", get(clip_get).post(clip_set))
            .route("/api/procs", get(procs))
            .route("/api/kill", post(kill))
            .route("/api/fs", get(fs_list))
            .route("/api/download", get(download))
            .route("/api/upload", post(upload));
    }
    let protected = protected.layer(middleware::from_fn_with_state(st.clone(), auth));

    let app = Router::new()
        .route("/", get(|| async { Html(INDEX) }))
        .route(
            "/manifest.json",
            get(|| async { ([(header::CONTENT_TYPE, "application/manifest+json")], MANIFEST) }),
        )
        .route("/icon.svg", get(|| async { ([(header::CONTENT_TYPE, "image/svg+xml")], ICON) }))
        .route("/api/login", post(login))
        .merge(protected)
        .with_state(st);

    let listener = match tokio::net::TcpListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Не удалось занять {bind}: {e}");
            eprintln!("Проверь, что Tailscale запущен и у этого ПК адрес из --bind.");
            eprintln!("Узнать адрес: tailscale ip -4   (потом: pcremote.exe --bind АДРЕС:8787)");
            std::process::exit(1);
        }
    };
    println!(
        "PCRemote {}работает на http://{bind}",
        if relay { "(режим relay для WoL) " } else { "" }
    );
    axum::serve(listener, app).await.unwrap();
}
