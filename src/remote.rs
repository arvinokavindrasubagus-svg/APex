






use std::io::{self, BufRead, BufReader, Read, Write};
#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::commands::{cmd, first_positional, flag_value, has_flag};
use crate::crypto;
use crate::shell::{CommandSpec, Shell};
use crate::state::Access;
use crate::util;

const DEFAULT_PORT: u16 = 47823;
const MAX_ATTEMPTS: u32 = 5;
const DEFAULT_SECONDS: u64 = 300;
const MAX_SECONDS: u64 = 1800;
const FRAME_INTERVAL_MS: u64 = 250;
const KEEPALIVE_SECS: u64 = 5;

#[cfg(windows)]
type Handle = *mut c_void;

const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6;
const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;

const KEY_EVENT: u16 = 0x0001;
const LEFT_CTRL_PRESSED: u32 = 0x0008;
const RIGHT_CTRL_PRESSED: u32 = 0x0004;
const VK_ESCAPE: u16 = 0x1B;
const VK_C: u16 = 0x43;

const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
const ENABLE_LINE_INPUT: u32 = 0x0002;
const ENABLE_ECHO_INPUT: u32 = 0x0004;
const ENABLE_QUICK_EDIT_MODE: u32 = 0x0040;
const ENABLE_EXTENDED_FLAGS: u32 = 0x0080;

#[repr(C)]
#[derive(Clone, Copy)]
struct Coord {
    x: i16,
    y: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SmallRect {
    left: i16,
    top: i16,
    right: i16,
    bottom: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ConsoleScreenBufferInfo {
    size: Coord,
    cursor_position: Coord,
    attributes: u16,
    window: SmallRect,
    maximum_window_size: Coord,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KeyEventRecord {
    key_down: i32,
    repeat_count: u16,
    virtual_key_code: u16,
    virtual_scan_code: u16,
    unicode_char: u16,
    control_key_state: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
union EventUnion {
    key: KeyEventRecord,
    _pad: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct InputRecord {
    event_type: u16,
    event: EventUnion,
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(std_handle: u32) -> Handle;
    fn GetConsoleMode(console: Handle, mode: *mut u32) -> i32;
    fn SetConsoleMode(console: Handle, mode: u32) -> i32;
    fn GetConsoleScreenBufferInfo(
        console: Handle,
        info: *mut ConsoleScreenBufferInfo,
    ) -> i32;
    fn ReadConsoleOutputCharacterW(
        console: Handle,
        buffer: *mut u16,
        length: u32,
        coord: Coord,
        read: *mut u32,
    ) -> i32;
    fn WriteConsoleOutputCharacterW(
        console: Handle,
        buffer: *const u16,
        length: u32,
        coord: Coord,
        written: *mut u32,
    ) -> i32;
    fn FillConsoleOutputCharacterW(
        console: Handle,
        character: u16,
        length: u32,
        coord: Coord,
        written: *mut u32,
    ) -> i32;
    fn SetConsoleCursorPosition(console: Handle, position: Coord) -> i32;
    fn GetNumberOfConsoleInputEvents(input: Handle, count: *mut u32) -> i32;
    fn ReadConsoleInputW(
        input: Handle,
        buffer: *mut InputRecord,
        length: u32,
        read: *mut u32,
    ) -> i32;
}

pub fn commands() -> Vec<CommandSpec> {
    vec![cmd(
        "remotehost",
        "remotehost --host [--bind <ip>] [--port <n>] [--seconds <n>] | remotehost <host> --session <code> [--port <n>]",
        "Consent-based view-only remote support",
        "APex Extensions",
        Access::User,
        c_remotehost,
    )]
}

pub fn c_remotehost(_shell: &mut Shell, args: &[String]) -> Result<(), String> {
    if has_flag(args, "--help") || has_flag(args, "-h") {
        print_help();
        return Ok(());
    }
    if has_flag(args, "--host") {
        return run_host(args);
    }
    run_viewer(args)
}

fn print_help() {
    println!("APex remote support (view-only, consent required)");
    println!();
    println!("Host:");
    println!("  remotehost --host [--bind 0.0.0.0] [--port 47823] [--seconds 300]");
    println!("  Generates a six-digit code. The viewer sees this console only after");
    println!("  the host types ALLOW locally. The viewer cannot send input.");
    println!("  --bind limits the listener to one interface (for example 127.0.0.1).");
    println!();
    println!("Viewer:");
    println!("  remotehost <host> --session <code> [--port 47823]");
    println!("  Connects, proves knowledge of the code, then renders the host screen.");
    println!("  Press ESC to end the session.");
    println!();
    println!("The session ends on ESC, after --seconds, or when either side disconnects.");
    println!("Traffic is not encrypted. Use a trusted network or a VPN, never the open internet.");
    println!("Use it only with someone who has explicitly asked for help.");
}

fn parse_port(args: &[String]) -> Result<u16, String> {
    match flag_value(args, "--port") {
        Some(value) => {
            let port: u16 = value
                .trim()
                .parse()
                .map_err(|_| format!("Invalid port '{}'.", value))?;
            if port == 0 {
                return Err("Port must be between 1 and 65535.".into());
            }
            Ok(port)
        }
        None => Ok(DEFAULT_PORT),
    }
}

fn parse_seconds(args: &[String]) -> Result<u64, String> {
    match flag_value(args, "--seconds") {
        Some(value) => {
            let seconds: u64 = value
                .trim()
                .parse()
                .map_err(|_| format!("Invalid seconds value '{}'.", value))?;
            Ok(seconds.clamp(30, MAX_SECONDS))
        }
        None => Ok(DEFAULT_SECONDS),
    }
}

fn make_session_code() -> String {
    let hex = crypto::random_salt();
    let value = u32::from_str_radix(&hex[..8.min(hex.len())], 16).unwrap_or(0);
    format!("{:06}", value % 1_000_000)
}

fn auth_hash(code: &str, nonce: &str) -> String {
    crypto::sha256_hex(format!("APEX-RS/1|{}|{}", code, nonce).as_bytes())
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn run_host(args: &[String]) -> Result<(), String> {
    if !crate::elevate::is_console() {
        return Err(
            "Remote host mode requires an interactive console for the local consent prompt."
                .into(),
        );
    }
    let port = parse_port(args)?;
    let seconds = parse_seconds(args)?;
    let bind: IpAddr = flag_value(args, "--bind")
        .unwrap_or_else(|| "0.0.0.0".to_string())
        .parse()
        .map_err(|_| "Invalid --bind address. Use an IPv4 or IPv6 address.".to_string())?;
    let listener = TcpListener::bind((bind, port))
        .map_err(|e| format!("Failed to listen on {}:{}: {}", bind, port, e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to configure the listener: {}", e))?;

    let code = make_session_code();
    println!("APex remote support host");
    println!("Session code: {}  (share only with the person you are helping)", code);
    println!("Bind: {}  |  Port: {}  |  Timeout: {} seconds", bind, port, seconds);
    println!("Traffic is not encrypted. Use a trusted network or a VPN.");
    println!("Addresses:");
    for ip in local_addresses() {
        println!("  {}:{}", ip, port);
    }
    println!();
    println!("Waiting for one viewer. Press ESC to cancel.");
    println!("The viewer gets no keyboard or command access.");

    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut attempts = 0u32;
    loop {
        if Instant::now() >= deadline {
            println!("No viewer connected before the timeout.");
            return Ok(());
        }
        if escape_pressed() {
            println!("Cancelled.");
            return Ok(());
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                attempts += 1;
                if attempts > MAX_ATTEMPTS {
                    println!("Too many connection attempts. Session closed.");
                    return Ok(());
                }
                let mut stream = stream;
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                match host_handshake(&mut stream, &code, peer) {
                    Ok(true) => {
                        println!("Viewer connected. Streaming until ESC, timeout, or disconnect.");
                        util::log_activity(
                            "remotehost",
                            "user",
                            &format!("remote support session with {}", peer.ip()),
                        );
                        let reason = stream_frames(&mut stream, deadline);
                        println!("Remote session ended: {}.", reason);
                        return Ok(());
                    }
                    Ok(false) => {
                        println!(
                            "Connection from {} was not authorized (attempt {} of {}).",
                            peer, attempts, MAX_ATTEMPTS
                        );
                        util::sleep_ms(1000);
                    }
                    Err(e) => {
                        println!("Connection from {} failed: {}", peer, e);
                        util::sleep_ms(500);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => util::sleep_ms(50),
            Err(e) => return Err(format!("Accept failed: {}", e)),
        }
    }
}

fn host_handshake(stream: &mut TcpStream, code: &str, peer: SocketAddr) -> Result<bool, String> {
    host_handshake_with(stream, code, peer, || {
        println!();
        println!("Remote support request from {}.", peer);
        println!("The viewer will see this console but cannot send input or run commands.");
        println!("Clear this window first if it contains passwords, tokens, or private data.");
        print!("Type ALLOW to share this console, or press Enter to deny: ");
        let _ = io::stdout().flush();
        read_console_line()
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case("allow")
    })
}

fn host_handshake_with<F>(
    stream: &mut TcpStream,
    code: &str,
    _peer: SocketAddr,
    consent: F,
) -> Result<bool, String>
where
    F: FnOnce() -> bool,
{
    let nonce = crypto::random_salt();
    stream
        .write_all(format!("APEX-RS/1 CHALLENGE {}\n", nonce).as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("Failed to send the challenge: {}", e))?;

    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| format!("Failed to read the handshake: {}", e))?,
    );
    let line = read_protocol_line(&mut reader)?;
    let presented = line
        .strip_prefix("APEX-RS/1 HELLO ")
        .ok_or_else(|| "The viewer sent an unexpected handshake.".to_string())?;
    let expected = auth_hash(code, &nonce);
    if !constant_time_eq(presented.trim(), &expected) {
        let _ = stream.write_all(b"DENY authentication failed\n");
        let _ = stream.flush();
        return Ok(false);
    }

    if consent() {
        stream
            .write_all(b"ALLOW\n")
            .and_then(|_| stream.flush())
            .map_err(|e| format!("Failed to start the session: {}", e))?;
        Ok(true)
    } else {
        let _ = stream.write_all(b"DENY host declined\n");
        let _ = stream.flush();
        Ok(false)
    }
}

fn stream_frames(stream: &mut TcpStream, deadline: Instant) -> String {
    let _input_guard = InputModeGuard::enable();
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1)));
    let mut last_text = String::new();
    let mut last_sent = Instant::now() - Duration::from_secs(KEEPALIVE_SECS + 1);
    let mut last_capture = Instant::now() - Duration::from_millis(FRAME_INTERVAL_MS);
    let mut read_buf = [0u8; 64];

    loop {
        if Instant::now() >= deadline {
            let _ = stream.write_all(b"END timeout\n");
            let _ = stream.flush();
            return "timeout".into();
        }
        if escape_pressed() {
            let _ = stream.write_all(b"END host ended\n");
            let _ = stream.flush();
            return "ended by host".into();
        }
        match stream.read(&mut read_buf) {
            Ok(0) => return "viewer disconnected".into(),
            Ok(n) => {
                let text = String::from_utf8_lossy(&read_buf[..n]);
                if text.contains("BYE") {
                    return "ended by viewer".into();
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => return "viewer disconnected".into(),
        }
        if last_capture.elapsed() >= Duration::from_millis(FRAME_INTERVAL_MS) {
            last_capture = Instant::now();
            if let Some(frame) = capture_frame() {
                let text = frame.rows.join("\n");
                if text != last_text
                    || last_sent.elapsed() >= Duration::from_secs(KEEPALIVE_SECS)
                {
                    let header = format!(
                        "FRAME {} {} {} {} {}\n",
                        frame.cursor_row,
                        frame.cursor_col,
                        frame.width,
                        frame.height,
                        text.len()
                    );
                    if stream
                        .write_all(header.as_bytes())
                        .and_then(|_| stream.write_all(text.as_bytes()))
                        .and_then(|_| stream.flush())
                        .is_err()
                    {
                        return "viewer disconnected".into();
                    }
                    last_text = text;
                    last_sent = Instant::now();
                }
            }
        }
        util::sleep_ms(100);
    }
}

fn run_viewer(args: &[String]) -> Result<(), String> {
    if !crate::elevate::is_console() {
        return Err("Remote view mode requires an interactive console to render the screen.".into());
    }
    let host = first_positional(args, &["--session", "--port"])
        .ok_or_else(|| {
            "Missing host. Usage: remotehost <host> --session <code> [--port <n>]".to_string()
        })?;
    let code = flag_value(args, "--session")
        .ok_or_else(|| "Missing --session <code> from the host.".to_string())?;
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err("The session code must be exactly six digits.".into());
    }
    let port = parse_port(args)?;
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("Could not resolve '{}': {}", host, e))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("'{}' did not resolve to an address.", host));
    }
    let mut stream = None;
    let mut last_error = String::new();
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, Duration::from_secs(10)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_error = format!("{}: {}", addr, e),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        format!(
            "Could not connect to {}:{} ({}).",
            host,
            port,
            if last_error.is_empty() {
                "no address accepted the connection"
            } else {
                &last_error
            }
        )
    })?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| format!("Failed to read the session: {}", e))?,
    );

    let challenge = read_protocol_line(&mut reader)?;
    let nonce = challenge
        .strip_prefix("APEX-RS/1 CHALLENGE ")
        .ok_or_else(|| "The host did not send an APex remote support challenge.".to_string())?;
    let hash = auth_hash(&code, nonce.trim());
    stream
        .write_all(format!("APEX-RS/1 HELLO {}\n", hash).as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("Failed to send the session proof: {}", e))?;

    let response = read_protocol_line(&mut reader)?;
    if response.trim() == "ALLOW" {
        
    } else if let Some(reason) = response.trim().strip_prefix("DENY ") {
        return Err(format!("The host denied the session: {}", reason));
    } else {
        return Err("The host sent an unexpected response.".into());
    }

    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    println!("Connected. View-only session. Press ESC to end.");
    println!("Traffic is not encrypted. Use a trusted network or a VPN.");
    util::sleep_ms(250);
    clear_screen();
    let reason = render_frames(&mut reader, &mut stream);
    clear_screen();
    println!("Remote session ended: {}.", reason);
    Ok(())
}

fn render_frames(reader: &mut BufReader<TcpStream>, stream: &mut TcpStream) -> String {
    let _input_guard = InputModeGuard::enable();
    loop {
        if escape_pressed() {
            let _ = stream.write_all(b"BYE\n");
            let _ = stream.flush();
            return "ended by viewer".into();
        }
        match read_frame(reader) {
            Ok(Some(frame)) => draw_frame(&frame),
            Ok(None) => return "host ended the session".into(),
            Err(e) => return e,
        }
    }
}

fn read_protocol_line(reader: &mut BufReader<TcpStream>) -> Result<String, String> {
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .map_err(|e| format!("Connection read failed: {}", e))?;
    if read == 0 {
        return Err("The connection closed.".into());
    }
    if line.len() > 4096 {
        return Err("Protocol line too long.".into());
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScreenFrame {
    rows: Vec<String>,
    cursor_row: usize,
    cursor_col: usize,
    width: usize,
    height: usize,
}

fn read_frame(reader: &mut BufReader<TcpStream>) -> Result<Option<ScreenFrame>, String> {
    let header = read_protocol_line(reader)?;
    if header == "END" || header.starts_with("END ") {
        return Ok(None);
    }
    let (cursor_row, cursor_col, width, height, length) = parse_frame_header(&header)?;
    if length > 2_000_000 {
        return Err("The host sent an oversized frame.".into());
    }
    let mut buffer = vec![0u8; length];
    reader
        .read_exact(&mut buffer)
        .map_err(|e| format!("Frame read failed: {}", e))?;
    let text = String::from_utf8_lossy(&buffer);
    let mut rows: Vec<String> = text.split('\n').map(|row| row.to_string()).collect();
    rows.resize(height, String::new());
    Ok(Some(ScreenFrame {
        rows,
        cursor_row: cursor_row.min(height.saturating_sub(1)),
        cursor_col: cursor_col.min(width.saturating_sub(1)),
        width,
        height,
    }))
}

fn parse_frame_header(header: &str) -> Result<(usize, usize, usize, usize, usize), String> {
    let parts: Vec<&str> = header.split_whitespace().collect();
    if parts.len() != 6 || parts[0] != "FRAME" {
        return Err("Malformed frame header.".into());
    }
    let parse = |value: &str, name: &str| -> Result<usize, String> {
        value
            .parse::<usize>()
            .map_err(|_| format!("Malformed {} in the frame header.", name))
    };
    let cursor_row = parse(parts[1], "cursor row")?;
    let cursor_col = parse(parts[2], "cursor column")?;
    let width = parse(parts[3], "width")?;
    let height = parse(parts[4], "height")?;
    let length = parse(parts[5], "length")?;
    if width == 0 || height == 0 {
        return Err("The frame has an empty size.".into());
    }
    Ok((cursor_row, cursor_col, width, height, length))
}

#[cfg(windows)]
fn capture_frame() -> Option<ScreenFrame> {
    unsafe {
        let output = GetStdHandle(STD_OUTPUT_HANDLE);
        if !valid_handle(output) {
            return None;
        }
        let mut info = MaybeUninit::<ConsoleScreenBufferInfo>::zeroed();
        if GetConsoleScreenBufferInfo(output, info.as_mut_ptr()) == 0 {
            return None;
        }
        let info = info.assume_init();
        let width = (info.window.right - info.window.left + 1).max(1) as usize;
        let height = (info.window.bottom - info.window.top + 1).max(1) as usize;
        let mut rows = Vec::with_capacity(height);
        for row in 0..height {
            let coord = Coord {
                x: info.window.left,
                y: info.window.top + row as i16,
            };
            let mut buffer = vec![0u16; width];
            let mut read = 0u32;
            if ReadConsoleOutputCharacterW(
                output,
                buffer.as_mut_ptr(),
                width as u32,
                coord,
                &mut read,
            ) == 0
            {
                return None;
            }
            let text = String::from_utf16_lossy(&buffer[..read as usize]);
            rows.push(text.trim_end().to_string());
        }
        let cursor_row = (info.cursor_position.y - info.window.top).max(0) as usize;
        let cursor_col = (info.cursor_position.x - info.window.left).max(0) as usize;
        Some(ScreenFrame {
            rows,
            cursor_row: cursor_row.min(height.saturating_sub(1)),
            cursor_col: cursor_col.min(width.saturating_sub(1)),
            width,
            height,
        })
    }
}

#[cfg(not(windows))]
fn capture_frame() -> Option<ScreenFrame> {
    None
}

#[cfg(windows)]
fn draw_frame(frame: &ScreenFrame) {
    unsafe {
        let output = GetStdHandle(STD_OUTPUT_HANDLE);
        if !valid_handle(output) {
            return;
        }
        let mut info = MaybeUninit::<ConsoleScreenBufferInfo>::zeroed();
        if GetConsoleScreenBufferInfo(output, info.as_mut_ptr()) == 0 {
            return;
        }
        let info = info.assume_init();
        let width = (info.window.right - info.window.left + 1).max(1) as usize;
        let height = (info.window.bottom - info.window.top + 1).max(1) as usize;
        let top = info.window.top;
        let left = info.window.left;
        let status = format!(
            " APex remote view | {}x{} | ESC to end ",
            frame.width, frame.height
        );
        write_row(output, top, &status, width);
        for row in 1..height {
            let source = frame.rows.get(row - 1).map(String::as_str).unwrap_or("");
            write_row(output, top + row as i16, source, width);
        }
        let cursor_row = (frame.cursor_row + 1).min(height.saturating_sub(1));
        let cursor_col = frame.cursor_col.min(width.saturating_sub(1));
        SetConsoleCursorPosition(
            output,
            Coord {
                x: left + cursor_col as i16,
                y: top + cursor_row as i16,
            },
        );
    }
}

#[cfg(not(windows))]
fn draw_frame(_frame: &ScreenFrame) {}

#[cfg(windows)]
fn write_row(output: Handle, row: i16, text: &str, width: usize) {
    let mut line: String = text.chars().take(width).collect();
    let length = line.chars().count();
    if length < width {
        line.extend(std::iter::repeat(' ').take(width - length));
    }
    let utf16: Vec<u16> = line.encode_utf16().collect();
    let mut written = 0u32;
    unsafe {
        WriteConsoleOutputCharacterW(
            output,
            utf16.as_ptr(),
            utf16.len() as u32,
            Coord { x: 0, y: row },
            &mut written,
        );
    }
}

#[cfg(windows)]
fn clear_screen() {
    unsafe {
        let output = GetStdHandle(STD_OUTPUT_HANDLE);
        if !valid_handle(output) {
            return;
        }
        let mut info = MaybeUninit::<ConsoleScreenBufferInfo>::zeroed();
        if GetConsoleScreenBufferInfo(output, info.as_mut_ptr()) == 0 {
            return;
        }
        let info = info.assume_init();
        let width = (info.window.right - info.window.left + 1).max(1) as usize;
        let height = (info.window.bottom - info.window.top + 1).max(1) as usize;
        let mut written = 0u32;
        FillConsoleOutputCharacterW(
            output,
            ' ' as u16,
            (width * height) as u32,
            Coord {
                x: info.window.left,
                y: info.window.top,
            },
            &mut written,
        );
        SetConsoleCursorPosition(
            output,
            Coord {
                x: info.window.left,
                y: info.window.top,
            },
        );
    }
}

#[cfg(not(windows))]
fn clear_screen() {}

#[cfg(windows)]
fn escape_pressed() -> bool {
    unsafe {
        let input = GetStdHandle(STD_INPUT_HANDLE);
        if !valid_handle(input) {
            return false;
        }
        let mut count = 0u32;
        if GetNumberOfConsoleInputEvents(input, &mut count) == 0 || count == 0 {
            return false;
        }
        let mut records = [InputRecord {
            event_type: 0,
            event: EventUnion { _pad: [0u8; 16] },
        }; 64];
        let mut found = false;
        
        
        for _ in 0..4 {
            let mut read = 0u32;
            if ReadConsoleInputW(
                input,
                records.as_mut_ptr(),
                records.len() as u32,
                &mut read,
            ) == 0
                || read == 0
            {
                break;
            }
            for record in records.iter().take(read as usize) {
                if record.event_type != KEY_EVENT {
                    continue;
                }
                let key = record.event.key;
                if key.key_down == 0 {
                    continue;
                }
                let ctrl = key.control_key_state & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED) != 0;
                if key.virtual_key_code == VK_ESCAPE || (ctrl && key.virtual_key_code == VK_C) {
                    found = true;
                }
            }
            if read < records.len() as u32 {
                break;
            }
        }
        found
    }
}

#[cfg(not(windows))]
fn escape_pressed() -> bool {
    false
}

#[cfg(windows)]
struct InputModeGuard {
    input: Handle,
    original: u32,
}

#[cfg(windows)]
impl InputModeGuard {
    fn enable() -> Option<InputModeGuard> {
        unsafe {
            let input = GetStdHandle(STD_INPUT_HANDLE);
            if !valid_handle(input) {
                return None;
            }
            let mut mode = 0u32;
            if GetConsoleMode(input, &mut mode) == 0 {
                return None;
            }
            let raw = (mode
                & !(ENABLE_LINE_INPUT
                    | ENABLE_ECHO_INPUT
                    | ENABLE_PROCESSED_INPUT
                    | ENABLE_QUICK_EDIT_MODE))
                | ENABLE_EXTENDED_FLAGS;
            if SetConsoleMode(input, raw) == 0 {
                return None;
            }
            Some(InputModeGuard {
                input,
                original: mode,
            })
        }
    }
}

#[cfg(windows)]
impl Drop for InputModeGuard {
    fn drop(&mut self) {
        unsafe {
            SetConsoleMode(self.input, self.original);
        }
    }
}

#[cfg(not(windows))]
struct InputModeGuard;

#[cfg(not(windows))]
impl InputModeGuard {
    fn enable() -> Option<InputModeGuard> {
        None
    }
}

#[cfg(windows)]
fn valid_handle(handle: Handle) -> bool {
    !handle.is_null() && handle as isize != -1
}

fn read_console_line() -> Option<String> {
    let mut buffer = String::new();
    match io::stdin().read_line(&mut buffer) {
        Ok(0) | Err(_) => None,
        Ok(_) => {
            while buffer.ends_with('\n') || buffer.ends_with('\r') {
                buffer.pop();
            }
            Some(buffer)
        }
    }
}

fn local_addresses() -> Vec<IpAddr> {
    let mut addresses = vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    for target in ["8.8.8.8:80", "1.1.1.1:80"] {
        if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if socket.connect(target).is_ok() {
                if let Ok(addr) = socket.local_addr() {
                    if !addresses.contains(&addr.ip()) {
                        addresses.push(addr.ip());
                    }
                }
            }
        }
    }
    addresses
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn start_host(
        code: &'static str,
        consent: bool,
    ) -> (SocketAddr, std::thread::JoinHandle<Result<bool, String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, peer) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            host_handshake_with(&mut stream, code, peer, || consent)
        });
        (addr, handle)
    }

    fn client_auth(addr: SocketAddr, code: &str) -> (TcpStream, BufReader<TcpStream>) {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut challenge = String::new();
        reader.read_line(&mut challenge).unwrap();
        let nonce = challenge
            .trim()
            .strip_prefix("APEX-RS/1 CHALLENGE ")
            .unwrap();
        let mut writer = stream.try_clone().unwrap();
        writer
            .write_all(format!("APEX-RS/1 HELLO {}\n", auth_hash(code, nonce)).as_bytes())
            .unwrap();
        writer.flush().unwrap();
        (stream, reader)
    }

    fn read_response(reader: &mut BufReader<TcpStream>) -> String {
        let mut response = String::new();
        reader.read_line(&mut response).unwrap();
        response.trim().to_string()
    }

    #[test]
    fn session_code_is_six_digits() {
        for _ in 0..32 {
            let code = make_session_code();
            assert_eq!(code.len(), 6);
            assert!(code.chars().all(|c| c.is_ascii_digit()));
        }
    }

    #[test]
    fn auth_hash_is_deterministic_and_nonce_bound() {
        let a = auth_hash("123456", "nonce-a");
        let b = auth_hash("123456", "nonce-a");
        let c = auth_hash("123456", "nonce-b");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn constant_time_eq_rejects_mismatches() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
    }

    #[test]
    fn frame_header_parses() {
        assert_eq!(
            parse_frame_header("FRAME 2 7 120 40 4800").unwrap(),
            (2, 7, 120, 40, 4800)
        );
        assert!(parse_frame_header("FRAME 2 7 120 40").is_err());
        assert!(parse_frame_header("END").is_err());
        assert!(parse_frame_header("FRAME 2 7 0 40 0").is_err());
    }

    #[test]
    fn handshake_allows_with_correct_code_and_consent() {
        let (addr, host) = start_host("123456", true);
        let (_stream, mut reader) = client_auth(addr, "123456");
        assert_eq!(read_response(&mut reader), "ALLOW");
        assert!(host.join().unwrap().unwrap());
    }

    #[test]
    fn handshake_denies_wrong_code_without_consent() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let consent = Arc::new(AtomicBool::new(false));
        let flag = consent.clone();
        let host = std::thread::spawn(move || {
            let (mut stream, peer) = listener.accept().unwrap();
            host_handshake_with(&mut stream, "123456", peer, || {
                flag.store(true, Ordering::SeqCst);
                true
            })
        });
        let (_stream, mut reader) = client_auth(addr, "654321");
        assert_eq!(read_response(&mut reader), "DENY authentication failed");
        assert!(!consent.load(Ordering::SeqCst));
        assert!(!host.join().unwrap().unwrap());
    }

    #[test]
    fn handshake_denies_when_host_declines() {
        let (addr, host) = start_host("123456", false);
        let (_stream, mut reader) = client_auth(addr, "123456");
        assert_eq!(read_response(&mut reader), "DENY host declined");
        assert!(!host.join().unwrap().unwrap());
    }

    #[test]
    fn read_frame_accepts_a_framed_screen() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .write_all(b"FRAME 1 2 10 3 12\nhello\nworld!")
                .unwrap();
            stream.flush().unwrap();
        });
        let stream = TcpStream::connect(addr).unwrap();
        let mut reader = BufReader::new(stream);
        let frame = read_frame(&mut reader).unwrap().unwrap();
        server.join().unwrap();
        assert_eq!(frame.width, 10);
        assert_eq!(frame.height, 3);
        assert_eq!(frame.cursor_row, 1);
        assert_eq!(frame.cursor_col, 2);
        assert_eq!(frame.rows[0], "hello");
        assert_eq!(frame.rows[1], "world!");
        assert_eq!(frame.rows[2], "");
    }

    #[test]
    fn read_frame_returns_none_on_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"END host ended\n").unwrap();
            stream.flush().unwrap();
        });
        let stream = TcpStream::connect(addr).unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_frame(&mut reader).unwrap().is_none());
        server.join().unwrap();
    }
}
