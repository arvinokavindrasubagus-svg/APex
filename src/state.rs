

use std::collections::BTreeMap;
use std::fs;
use std::fmt;
use std::path::PathBuf;

use crate::crypto;
use crate::json::Json;
use crate::util;





#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Access {
    User = 0,
    Admin = 1,
    Kernel = 2,
}

impl Access {
    pub fn as_str(&self) -> &'static str {
        match self {
            Access::User => "user",
            Access::Admin => "admin",
            Access::Kernel => "kernel",
        }
    }

    pub fn parse(s: &str) -> Option<Access> {
        match s.trim().to_ascii_lowercase().as_str() {
            "user" => Some(Access::User),
            "admin" => Some(Access::Admin),
            "kernel" => Some(Access::Kernel),
            _ => None,
        }
    }
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}





pub const BUILTIN_USER: &str = "APex";
pub const BUILTIN_PASSWORD: &str = "APexAdministrator789753987951";
pub const PASSWORD_ITERATIONS: u32 = 4096;
pub const MIN_PASSWORD_LEN: usize = 6;

#[derive(Clone, Debug)]
pub struct UserRecord {
    pub username: String,
    pub salt: String,
    pub hash: String,
    pub iterations: u32,
    pub role: Access,
    pub created: u64,
    pub builtin: bool,
}

impl UserRecord {
    fn to_json(&self) -> Json {
        Json::obj(vec![
            ("username", Json::str(&self.username)),
            ("salt", Json::str(&self.salt)),
            ("hash", Json::str(&self.hash)),
            ("iterations", Json::Num(self.iterations.to_string())),
            ("role", Json::str(self.role.as_str())),
            ("created", Json::Num(self.created.to_string())),
            ("builtin", Json::Bool(self.builtin)),
        ])
    }

    fn from_json(j: &Json) -> Option<UserRecord> {
        let username = j.get("username")?.as_str()?.to_string();
        let salt = j.get("salt")?.as_str()?.to_string();
        let hash = j.get("hash")?.as_str()?.to_string();
        let iterations = j.get("iterations").and_then(|v| v.as_u64()).unwrap_or(PASSWORD_ITERATIONS as u64) as u32;
        let role = j
            .get("role")
            .and_then(|v| v.as_str())
            .and_then(Access::parse)
            .unwrap_or(Access::User);
        let created = j.get("created").and_then(|v| v.as_u64()).unwrap_or(0);
        let builtin = j.get("builtin").and_then(|v| v.as_bool()).unwrap_or(false);
        Some(UserRecord {
            username,
            salt,
            hash,
            iterations: iterations.max(1),
            role,
            created,
            builtin,
        })
    }
}

#[derive(Clone, Debug)]
pub struct UserDb {
    pub users: Vec<UserRecord>,
}

pub fn user_db_path() -> PathBuf {
    util::data_dir().join("user.json")
}

fn make_builtin() -> UserRecord {
    let salt = crypto::random_salt();
    let hash = crypto::password_hash(BUILTIN_PASSWORD, &salt, PASSWORD_ITERATIONS);
    UserRecord {
        username: BUILTIN_USER.to_string(),
        salt,
        hash,
        iterations: PASSWORD_ITERATIONS,
        role: Access::Kernel,
        created: util::now_unix(),
        builtin: true,
    }
}

fn builtin_valid(u: &UserRecord) -> bool {
    u.builtin
        && u.username == BUILTIN_USER
        && u.role == Access::Kernel
        && u.iterations > 0
        && crypto::password_hash(BUILTIN_PASSWORD, &u.salt, u.iterations) == u.hash
}



pub fn ensure_builtin(db: &mut UserDb) -> bool {
    let mut changed = false;
    let mut found: Option<UserRecord> = None;
    let mut kept: Vec<UserRecord> = Vec::new();
    for u in db.users.drain(..) {
        if u.builtin || u.username.eq_ignore_ascii_case(BUILTIN_USER) {
            if found.is_none() && builtin_valid(&u) {
                found = Some(u);
            } else {
                changed = true;
            }
        } else {
            kept.push(u);
        }
    }
    let builtin = match found {
        Some(u) => u,
        None => {
            changed = true;
            make_builtin()
        }
    };
    kept.insert(0, builtin);
    db.users = kept;
    changed
}

pub fn load_users() -> UserDb {
    let path = user_db_path();
    let mut db = UserDb { users: Vec::new() };
    if let Ok(text) = fs::read_to_string(&path) {
        match Json::parse(&text) {
            Ok(json) => {
                if let Some(arr) = json.get("users").and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(u) = UserRecord::from_json(item) {
                            db.users.push(u);
                        }
                    }
                }
            }
            Err(_) => {
                let backup = path.with_extension(format!("json.corrupt-{}", util::compact_timestamp()));
                let _ = fs::rename(&path, &backup);
            }
        }
    }
    let changed = ensure_builtin(&mut db);
    if changed || !path.exists() {
        let _ = save_users(&db);
    }
    db
}

pub fn save_users(db: &UserDb) -> Result<(), String> {
    let arr = Json::Arr(db.users.iter().map(|u| u.to_json()).collect());
    let root = Json::obj(vec![("users", arr)]);
    util::write_atomic(&user_db_path(), &root.pretty())
}

pub fn visible_users(db: &UserDb) -> Vec<&UserRecord> {
    db.users.iter().filter(|u| !u.builtin).collect()
}

pub fn find_user<'a>(db: &'a UserDb, username: &str) -> Option<&'a UserRecord> {
    let name = username.trim();
    db.users
        .iter()
        .find(|u| u.username.eq_ignore_ascii_case(name))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn authenticate(db: &UserDb, username: &str, password: &str) -> Option<UserRecord> {
    let name = username.trim();
    if name.is_empty() {
        return None;
    }
    let user = db.users.iter().find(|u| u.username.eq_ignore_ascii_case(name))?;
    let candidate = crypto::password_hash(password, &user.salt, user.iterations);
    if constant_time_eq(&candidate, &user.hash) {
        Some(user.clone())
    } else {
        None
    }
}

fn valid_username(name: &str) -> Result<(), String> {
    if name.len() < 2 || name.len() > 32 {
        return Err("Username must be between 2 and 32 characters.".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("Username may only contain letters, digits, '.', '-' and '_'.".into());
    }
    if name.eq_ignore_ascii_case(BUILTIN_USER) {
        return Err("That username is reserved.".into());
    }
    Ok(())
}

pub fn create_user(db: &mut UserDb, username: &str, password: &str) -> Result<(), String> {
    let name = username.trim();
    valid_username(name)?;
    if find_user(db, name).is_some() {
        return Err("Username already exists.".into());
    }
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(format!(
            "Password must be at least {} characters.",
            MIN_PASSWORD_LEN
        ));
    }
    if password.eq_ignore_ascii_case(name) {
        return Err("Password must not match the username.".into());
    }
    let salt = crypto::random_salt();
    let hash = crypto::password_hash(password, &salt, PASSWORD_ITERATIONS);
    db.users.push(UserRecord {
        username: name.to_string(),
        salt,
        hash,
        iterations: PASSWORD_ITERATIONS,
        role: Access::User,
        created: util::now_unix(),
        builtin: false,
    });
    save_users(db)
}





pub fn locks_path() -> PathBuf {
    util::data_dir().join("locks.json")
}

pub fn load_locked() -> Vec<String> {
    let Ok(text) = fs::read_to_string(locks_path()) else {
        return Vec::new();
    };
    let Ok(json) = Json::parse(&text) else {
        return Vec::new();
    };
    json.get("locked")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_ascii_lowercase()))
                .collect()
        })
        .unwrap_or_default()
}

pub fn save_locked(list: &[String]) -> Result<(), String> {
    let arr = list.iter().map(|s| Json::str(s)).collect();
    let root = Json::obj(vec![("locked", Json::Arr(arr))]);
    util::write_atomic(&locks_path(), &root.pretty())
}

pub fn is_locked(username: &str) -> bool {
    let lower = username.trim().to_ascii_lowercase();
    load_locked().iter().any(|l| *l == lower)
}

pub fn set_locked(username: &str, locked: bool) -> Result<(), String> {
    let lower = username.trim().to_ascii_lowercase();
    let mut list = load_locked();
    let present = list.iter().any(|l| *l == lower);
    if locked && !present {
        list.push(lower);
    } else if !locked && present {
        list.retain(|l| *l != lower);
    }
    save_locked(&list)
}





#[derive(Clone, Debug)]
pub struct Config {
    pub completion: bool,
    pub log_commands: bool,
    pub default_port: u16,
    pub seclists_dir: String,
    pub aliases: BTreeMap<String, String>,
    pub last_workspace: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            completion: true,
            log_commands: true,
            default_port: 4444,
            seclists_dir: String::new(),
            aliases: BTreeMap::new(),
            last_workspace: String::new(),
        }
    }
}

pub fn config_path() -> PathBuf {
    util::data_dir().join("config.json")
}

impl Config {
    pub fn load_result() -> Result<Config, String> {
        let path = config_path();
        if !path.exists() {
            return Ok(Config::default());
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read config: {}", e))?;
        let json = Json::parse(&text)?;
        let mut cfg = Config::default();
        if let Some(v) = json.get("completion").and_then(|v| v.as_bool()) {
            cfg.completion = v;
        }
        if let Some(v) = json.get("log_commands").and_then(|v| v.as_bool()) {
            cfg.log_commands = v;
        }
        if let Some(v) = json.get("default_port").and_then(|v| v.as_u64()) {
            if (1..=65535).contains(&v) {
                cfg.default_port = v as u16;
            }
        }
        if let Some(v) = json.get("seclists_dir").and_then(|v| v.as_str()) {
            cfg.seclists_dir = v.to_string();
        }
        if let Some(v) = json.get("last_workspace").and_then(|v| v.as_str()) {
            cfg.last_workspace = v.to_string();
        }
        if let Some(Json::Obj(entries)) = json.get("aliases") {
            for (k, v) in entries {
                if let Some(s) = v.as_str() {
                    cfg.aliases.insert(k.to_ascii_lowercase(), s.to_string());
                }
            }
        }
        Ok(cfg)
    }

    pub fn load() -> Config {
        Config::load_result().unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        let mut aliases = Vec::new();
        for (k, v) in &self.aliases {
            aliases.push((k.clone(), Json::str(v)));
        }
        let root = Json::obj(vec![
            ("completion", Json::Bool(self.completion)),
            ("log_commands", Json::Bool(self.log_commands)),
            ("default_port", Json::Num(self.default_port.to_string())),
            ("seclists_dir", Json::str(&self.seclists_dir)),
            ("last_workspace", Json::str(&self.last_workspace)),
            ("aliases", Json::Obj(aliases)),
        ]);
        util::write_atomic(&config_path(), &root.pretty())
    }

    pub fn keys() -> &'static [&'static str] {
        &["completion", "log_commands", "default_port", "seclists_dir"]
    }

    pub fn get_value(&self, key: &str) -> Option<String> {
        match key.to_ascii_lowercase().as_str() {
            "completion" => Some(self.completion.to_string()),
            "log_commands" => Some(self.log_commands.to_string()),
            "default_port" => Some(self.default_port.to_string()),
            "seclists_dir" => Some(if self.seclists_dir.is_empty() {
                "(auto)".to_string()
            } else {
                self.seclists_dir.clone()
            }),
            _ => None,
        }
    }

    pub fn set_value(&mut self, key: &str, value: &str) -> Result<(), String> {
        let key = key.to_ascii_lowercase();
        let value = value.trim();
        match key.as_str() {
            "completion" => {
                self.completion = parse_toggle(value)
                    .ok_or_else(|| "Expected on/off or true/false.".to_string())?;
            }
            "log_commands" => {
                self.log_commands = parse_toggle(value)
                    .ok_or_else(|| "Expected on/off or true/false.".to_string())?;
            }
            "default_port" => {
                let port: u16 = value
                    .parse()
                    .map_err(|_| "Port must be a number between 1 and 65535.".to_string())?;
                if port == 0 {
                    return Err("Port must be between 1 and 65535.".to_string());
                }
                self.default_port = port;
            }
            "seclists_dir" => {
                if value.is_empty() || value.eq_ignore_ascii_case("auto") || value.eq_ignore_ascii_case("default") {
                    self.seclists_dir.clear();
                } else {
                    let p = std::path::Path::new(value);
                    if !p.is_dir() {
                        return Err(format!("Directory does not exist: {}", value));
                    }
                    self.seclists_dir = value.to_string();
                }
            }
            _ => {
                return Err(format!(
                    "Unknown config key '{}'. Valid keys: {}.",
                    key,
                    Config::keys().join(", ")
                ));
            }
        }
        Ok(())
    }
}

pub fn parse_toggle(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" | "enabled" => Some(true),
        "off" | "false" | "0" | "no" | "disabled" => Some(false),
        _ => None,
    }
}





pub fn history_path() -> PathBuf {
    util::data_dir().join("history.txt")
}

pub fn load_history() -> Vec<String> {
    fs::read_to_string(history_path())
        .map(|t| t.lines().map(|l| l.to_string()).collect())
        .unwrap_or_default()
}

pub fn append_history(line: &str) {
    use std::io::Write;
    let path = history_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let single = line.replace('\r', "").replace('\n', " \\n ");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{}", single);
    }
}

pub fn clear_history() -> Result<(), String> {
    let path = history_path();
    if path.exists() {
        fs::write(&path, "").map_err(|e| format!("Failed to clear history: {}", e))?;
    }
    Ok(())
}





#[derive(Clone, Debug)]
pub struct SessionRec {
    pub id: String,
    pub user: String,
    pub access: Access,
    pub started: u64,
    pub ended: Option<u64>,
    pub cwd: String,
    pub note: String,
}

pub fn sessions_path() -> PathBuf {
    util::data_dir().join("sessions.json")
}

pub fn new_session_id() -> String {
    format!("s{:x}-{:x}", util::now_unix_ms(), std::process::id())
}

pub fn load_sessions() -> Vec<SessionRec> {
    let Ok(text) = fs::read_to_string(sessions_path()) else {
        return Vec::new();
    };
    let Ok(json) = Json::parse(&text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(arr) = json.get("sessions").and_then(|v| v.as_array()) {
        for item in arr {
            let Some(id) = item.get("id").and_then(|v| v.as_str()) else { continue };
            let Some(user) = item.get("user").and_then(|v| v.as_str()) else { continue };
            out.push(SessionRec {
                id: id.to_string(),
                user: user.to_string(),
                access: item
                    .get("access")
                    .and_then(|v| v.as_str())
                    .and_then(Access::parse)
                    .unwrap_or(Access::User),
                started: item.get("started").and_then(|v| v.as_u64()).unwrap_or(0),
                ended: item.get("ended").and_then(|v| v.as_u64()),
                cwd: item
                    .get("cwd")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                note: item
                    .get("note")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            });
        }
    }
    out
}

pub fn save_sessions(sessions: &[SessionRec]) -> Result<(), String> {
    let arr: Vec<Json> = sessions
        .iter()
        .map(|s| {
            let mut fields = vec![
                ("id", Json::str(&s.id)),
                ("user", Json::str(&s.user)),
                ("access", Json::str(s.access.as_str())),
                ("started", Json::Num(s.started.to_string())),
                ("cwd", Json::str(&s.cwd)),
                ("note", Json::str(&s.note)),
            ];
            if let Some(end) = s.ended {
                fields.push(("ended", Json::Num(end.to_string())));
            }
            Json::obj(fields)
        })
        .collect();
    let root = Json::obj(vec![("sessions", Json::Arr(arr))]);
    util::write_atomic(&sessions_path(), &root.pretty())
}

pub fn start_session(user: &UserRecord, cwd: &std::path::Path) -> SessionRec {
    let rec = SessionRec {
        id: new_session_id(),
        user: user.username.clone(),
        access: user.role,
        started: util::now_unix(),
        ended: None,
        cwd: cwd.to_string_lossy().into_owned(),
        note: String::new(),
    };
    let mut sessions = load_sessions();
    sessions.push(rec.clone());
    if sessions.len() > 100 {
        let drain = sessions.len() - 100;
        sessions.drain(0..drain);
    }
    let _ = save_sessions(&sessions);
    rec
}

pub fn end_session(id: &str) {
    let mut sessions = load_sessions();
    if let Some(s) = sessions.iter_mut().find(|s| s.id == id) {
        s.ended = Some(util::now_unix());
        let _ = save_sessions(&sessions);
    }
}

pub fn update_session<F: FnOnce(&mut SessionRec)>(id: &str, f: F) {
    let mut sessions = load_sessions();
    if let Some(s) = sessions.iter_mut().find(|s| s.id == id) {
        f(s);
        let _ = save_sessions(&sessions);
    }
}
