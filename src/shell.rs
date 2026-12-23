

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Instant;

use crate::state::{self, Access, Config, UserRecord};
use crate::util;

pub type Handler = fn(&mut Shell, &[String]) -> Result<(), String>;

#[derive(Clone, Copy)]
pub struct CommandSpec {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub usage: &'static str,
    pub description: &'static str,
    pub category: &'static str,
    pub access: Access,
    pub handler: Handler,
}

impl CommandSpec {
    pub fn matches(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
            || self.aliases.iter().any(|a| a.eq_ignore_ascii_case(name))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flow {
    Continue,
    Exit,
    Logout,
}

pub struct Shell {
    pub user: String,
    pub access: Access,
    pub session_id: String,
    pub cwd: PathBuf,
    pub root_cwd: PathBuf,
    pub started: Instant,
    pub started_unix: u64,
    pub history: Vec<String>,
    pub config: Config,
    pub flow: Flow,
    pub workspace: Option<String>,
}

impl Shell {
    pub fn new(user: &UserRecord, session_id: String) -> Shell {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Shell {
            user: user.username.clone(),
            access: user.role,
            session_id,
            root_cwd: cwd.clone(),
            cwd,
            started: Instant::now(),
            started_unix: util::now_unix(),
            history: state::load_history(),
            config: Config::load(),
            flow: Flow::Continue,
            workspace: None,
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }
}





pub fn tokenize(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    in_token = true;
                } else if ch.is_whitespace() {
                    if in_token {
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                } else {
                    cur.push(ch);
                    in_token = true;
                }
            }
        }
    }
    if in_token {
        tokens.push(cur);
    }
    tokens
}

fn unclosed_quote(text: &str) -> bool {
    let mut quote: Option<char> = None;
    for ch in text.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None => {}
        }
    }
    quote.is_some()
}

fn quote_token(tok: &str) -> String {
    if tok.is_empty() {
        return "\"\"".to_string();
    }
    if tok.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'') {
        if !tok.contains('"') {
            format!("\"{}\"", tok)
        } else if !tok.contains('\'') {
            format!("'{}'", tok)
        } else {
            tok.to_string()
        }
    } else {
        tok.to_string()
    }
}

pub fn expand_aliases(aliases: &BTreeMap<String, String>, input: &str) -> String {
    let mut current = input.trim().to_string();
    for _ in 0..8 {
        let tokens = tokenize(&current);
        if tokens.is_empty() {
            break;
        }
        let key = tokens[0].to_ascii_lowercase();
        if crate::commands::lookup(&key).is_some() {
            break;
        }
        let Some(exp) = aliases.get(&key) else { break };
        let mut next = exp.clone();
        for t in &tokens[1..] {
            next.push(' ');
            next.push_str(&quote_token(t));
        }
        if next == current {
            break;
        }
        current = next;
    }
    current
}





fn read_stdin_line() -> Option<String> {
    let mut buf = String::new();
    match io::stdin().read_line(&mut buf) {
        Ok(0) | Err(_) => None,
        Ok(_) => {
            while buf.ends_with('\n') || buf.ends_with('\r') {
                buf.pop();
            }
            Some(buf)
        }
    }
}

fn prompt_top(cwd: &std::path::Path) -> String {
    format!("┌───{}───┤", cwd.display())
}

fn prompt_bottom() -> String {
    format!("╰── v{} ──┤", util::version())
}


fn fit_top_line(cwd: &std::path::Path, width: usize) -> String {
    let full = prompt_top(cwd);
    let max_len = width.saturating_sub(1).max(12);
    if full.chars().count() <= max_len {
        return full;
    }
    let path = cwd.display().to_string();
    let fixed = 8usize; 
    let avail = max_len.saturating_sub(fixed + 1);
    if avail == 0 {
        return "┌───┤".to_string();
    }
    let chars: Vec<char> = path.chars().collect();
    let take = avail.min(chars.len());
    let tail: String = chars[chars.len() - take..].iter().collect();
    format!("┌───…{}───┤", tail)
}

fn write_console(text: &str) {
    let mut out = io::stdout();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}


fn read_command_piped(cwd: &std::path::Path) -> Option<String> {
    println!("{}", prompt_top(cwd));
    let _ = io::stdout().flush();
    let mut lines: Vec<String> = Vec::new();
    loop {
        print!("├");
        let _ = io::stdout().flush();
        let Some(raw) = read_stdin_line() else {
            println!();
            if lines.is_empty() {
                println!("{}", prompt_bottom());
                return None;
            }
            break;
        };
        println!("{}", raw);
        let mut line = raw;
        if lines.is_empty() && line.trim().is_empty() {
            println!("{}", prompt_bottom());
            return Some(String::new());
        }
        let continuation = line.ends_with('\\');
        if continuation {
            line.pop();
        }
        lines.push(line);
        let joined = lines.join("\n");
        if !continuation && !unclosed_quote(&joined) {
            break;
        }
    }
    println!("{}", prompt_bottom());
    Some(lines.join("\n"))
}



struct PromptBuffer {
    lines: Vec<Vec<char>>,
    row: usize,
    col: usize,
}

impl PromptBuffer {
    fn new() -> Self {
        PromptBuffer {
            lines: vec![Vec::new()],
            row: 0,
            col: 0,
        }
    }

    fn joined(&self) -> String {
        self.lines
            .iter()
            .map(|l| l.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    
    
    fn insert_newline(&mut self) {
        let col = self.col.min(self.lines[self.row].len());
        let tail = self.lines[self.row].split_off(col);
        self.lines.insert(self.row + 1, tail);
        self.row += 1;
        self.col = 0;
    }
}

struct PromptView {
    frame_top: i16,
    frame_height: i16,
}

struct FrameLayout {
    rows: Vec<String>,
    cursor_row: usize,
    cursor_col: usize,
}







fn build_frame(
    cwd: &std::path::Path,
    lines: &[Vec<char>],
    row: usize,
    col: usize,
    width: usize,
) -> FrameLayout {
    let width = width.max(12);
    let max_content = width.saturating_sub(2).max(8);
    let mut rows: Vec<String> = Vec::new();
    rows.push(fit_top_line(cwd, width));

    let mut cursor_row = 1usize;
    let mut cursor_col = 1usize;
    for (i, line) in lines.iter().enumerate() {
        let len = line.len();
        let row_count = if len == 0 {
            1
        } else {
            (len + max_content - 1) / max_content
        };
        for r in 0..row_count {
            let start = r * max_content;
            let end = (start + max_content).min(len);
            let chunk: String = line[start..end].iter().collect();
            
            let prefix = if r == 0 { '├' } else { '│' };
            rows.push(format!("{}{}", prefix, chunk));
        }
        if i == row.min(lines.len().saturating_sub(1)) {
            let c = col.min(len);
            let (r_off, col_in) = if c > 0 && c == len && c % max_content == 0 {
                
                (row_count - 1, max_content)
            } else {
                (c / max_content, c % max_content)
            };
            cursor_row = rows.len() - row_count + r_off;
            cursor_col = 1 + col_in;
        }
    }
    rows.push(prompt_bottom());
    FrameLayout {
        rows,
        cursor_row,
        cursor_col,
    }
}



fn render_prompt(
    con: &crate::console::RawConsole,
    buf: &PromptBuffer,
    cwd: &std::path::Path,
    view: &mut PromptView,
) {
    let width = con.width().max(20);
    let frame = build_frame(cwd, &buf.lines, buf.row, buf.col, width);
    let new_height = frame.rows.len() as i16;

    if view.frame_height > 0 {
        con.clear_rows(view.frame_top, view.frame_height, width);
    }
    con.set_cursor(0, view.frame_top);

    let mut text = frame.rows.join("\n");
    write_console(&text);
    text.clear();

    
    
    let (_, cur_y) = con
        .cursor_position()
        .unwrap_or((0, view.frame_top + new_height - 1));
    let new_top = (cur_y - (new_height - 1)).max(0);
    view.frame_top = new_top;
    view.frame_height = new_height;

    con.set_cursor(frame.cursor_col as i16, new_top + frame.cursor_row as i16);
}



fn finish_prompt(con: &crate::console::RawConsole, view: &PromptView) {
    let bottom_len = prompt_bottom().chars().count() as i16;
    con.set_cursor(bottom_len, view.frame_top + view.frame_height - 1);
    write_console("\n");
}




fn read_command_console(
    cwd: &std::path::Path,
    mut con: crate::console::RawConsole,
) -> Option<String> {
    use crate::console::Key;
    let _ = io::stdout().flush();
    if let Some((x, _)) = con.cursor_position() {
        if x != 0 {
            write_console("\n");
        }
    }
    let mut view = PromptView {
        frame_top: con.cursor_position().map(|(_, y)| y).unwrap_or(0),
        frame_height: 0,
    };
    let mut buf = PromptBuffer::new();
    render_prompt(&con, &buf, cwd, &mut view);

    loop {
        let Some(key) = con.read_key() else {
            finish_prompt(&con, &view);
            return None;
        };
        match key {
            Key::Char(c) => {
                let col = buf.col.min(buf.lines[buf.row].len());
                buf.lines[buf.row].insert(col, c);
                buf.col = col + 1;
            }
            Key::Backspace => {
                if buf.col > 0 {
                    buf.col -= 1;
                    buf.lines[buf.row].remove(buf.col);
                } else if buf.row > 0 {
                    let cur = buf.lines.remove(buf.row);
                    buf.row -= 1;
                    buf.col = buf.lines[buf.row].len();
                    buf.lines[buf.row].extend(cur);
                }
            }
            Key::Delete => {
                if buf.col < buf.lines[buf.row].len() {
                    buf.lines[buf.row].remove(buf.col);
                } else if buf.row + 1 < buf.lines.len() {
                    let next = buf.lines.remove(buf.row + 1);
                    buf.lines[buf.row].extend(next);
                }
            }
            Key::Left => {
                if buf.col > 0 {
                    buf.col -= 1;
                } else if buf.row > 0 {
                    buf.row -= 1;
                    buf.col = buf.lines[buf.row].len();
                }
            }
            Key::Right => {
                if buf.col < buf.lines[buf.row].len() {
                    buf.col += 1;
                } else if buf.row + 1 < buf.lines.len() {
                    buf.row += 1;
                    buf.col = 0;
                }
            }
            Key::Up => {
                if buf.row > 0 {
                    buf.row -= 1;
                    buf.col = buf.col.min(buf.lines[buf.row].len());
                }
            }
            Key::Down => {
                if buf.row + 1 < buf.lines.len() {
                    buf.row += 1;
                    buf.col = buf.col.min(buf.lines[buf.row].len());
                }
            }
            Key::Home => buf.col = 0,
            Key::End => buf.col = buf.lines[buf.row].len(),
            Key::Escape => {
                buf = PromptBuffer::new();
            }
            Key::CtrlC => {
                finish_prompt(&con, &view);
                return Some(String::new());
            }
            Key::Eof => {
                finish_prompt(&con, &view);
                return None;
            }
            Key::Newline => {
                buf.insert_newline();
            }
            Key::Enter => {
                if buf.lines.len() == 1 && buf.lines[0].is_empty() {
                    finish_prompt(&con, &view);
                    return Some(String::new());
                }
                let ends_bs = buf.lines[buf.row].last().copied() == Some('\\');
                if ends_bs {
                    buf.lines[buf.row].pop();
                    if buf.col > buf.lines[buf.row].len() {
                        buf.col = buf.lines[buf.row].len();
                    }
                }
                let joined = buf.joined();
                let cont = ends_bs || unclosed_quote(&joined);
                if cont {
                    buf.lines.push(Vec::new());
                    buf.row = buf.lines.len() - 1;
                    buf.col = 0;
                } else {
                    finish_prompt(&con, &view);
                    return Some(joined);
                }
            }
        }
        render_prompt(&con, &buf, cwd, &mut view);
    }
}


pub fn read_command(cwd: &std::path::Path) -> Option<String> {
    if let Some(con) = crate::console::RawConsole::new() {
        read_command_console(cwd, con)
    } else {
        read_command_piped(cwd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(cwd: &str, lines: &[&str], row: usize, col: usize, width: usize) -> FrameLayout {
        let buf: Vec<Vec<char>> = lines.iter().map(|l| l.chars().collect()).collect();
        build_frame(std::path::Path::new(cwd), &buf, row, col, width)
    }

    #[test]
    fn frame_empty_prompt_is_complete() {
        let f = frame(r"C:\APex", &[""], 0, 0, 80);
        assert_eq!(f.rows.len(), 3);
        assert_eq!(f.rows[0], "┌───C:\\APex───┤");
        assert_eq!(f.rows[1], "├");
        assert!(f.rows[2].starts_with('╰') && f.rows[2].ends_with('┤'));
        assert!(f.rows[2].contains("v0.0.1"));
        assert_eq!((f.cursor_row, f.cursor_col), (1, 1));
    }

    #[test]
    fn frame_typing_moves_cursor_after_text() {
        let f = frame(r"C:\APex", &["pwd"], 0, 3, 80);
        assert_eq!(f.rows[1], "├pwd");
        assert_eq!(f.rows[2], prompt_bottom());
        assert_eq!((f.cursor_row, f.cursor_col), (1, 4));
    }

    #[test]
    fn frame_long_path_never_wraps_top_border() {
        for width in [20usize, 24, 40, 90] {
            let f = frame(r"C:\Users\dev\VeryLongFolderName\SubFolder\Project", &[""], 0, 0, width);
            let top_len = f.rows[0].chars().count();
            assert!(top_len <= width.max(12), "width {} top {} {:?}", width, top_len, f.rows[0]);
            assert!(f.rows[0].starts_with('┌') && f.rows[0].ends_with('┤'));
            if top_len < 30 {
                assert!(f.rows[0].contains('…'));
            }
        }
    }

    #[test]
    fn frame_wraps_long_input_in_place() {
        
        let text = "abcdefghijklmnopqrstuvwxyz012345"; 
        let f = frame(r"C:\APex", &[text], 0, 32, 20);
        assert_eq!(f.rows.len(), 4); 
        assert_eq!(f.rows[1], "├abcdefghijklmnopqr");
        assert_eq!(f.rows[2], "│stuvwxyz012345");
        assert!(f.rows[3].starts_with('╰'));
        assert_eq!((f.cursor_row, f.cursor_col), (2, 15));
    }

    #[test]
    fn frame_multiline_keeps_bottom_border_below_input() {
        let f = frame(r"C:\APex", &["echo hi", "second line"], 1, 11, 80);
        assert_eq!(f.rows[0], "┌───C:\\APex───┤");
        assert_eq!(f.rows[1], "├echo hi");
        assert_eq!(f.rows[2], "├second line");
        assert_eq!(f.rows[3], prompt_bottom());
        assert_eq!(f.rows.len(), 4);
        assert_eq!((f.cursor_row, f.cursor_col), (2, 12));
    }

    #[test]
    fn frame_three_input_lines_use_single_frame() {
        let f = frame(
            r"C:\APex",
            &["Test", "Multi lines command", "even more multi lines command"],
            2,
            28,
            80,
        );
        assert_eq!(f.rows[0], "┌───C:\\APex───┤");
        assert_eq!(f.rows[1], "├Test");
        assert_eq!(f.rows[2], "├Multi lines command");
        assert_eq!(f.rows[3], "├even more multi lines command");
        assert_eq!(f.rows[4], prompt_bottom());
        assert_eq!(f.rows.len(), 5);
        assert_eq!((f.cursor_row, f.cursor_col), (3, 29));
        let all = f.rows.join("\n");
        assert!(!all.contains('\u{2588}'));
        assert_eq!(all.matches('┌').count(), 1);
        assert_eq!(all.matches('╰').count(), 1);
    }

    #[test]
    fn frame_matches_requested_multiline_layout() {
        let mut buf = PromptBuffer::new();
        for c in "Test".chars() {
            buf.lines[0].push(c);
        }
        buf.col = buf.lines[0].len();
        buf.insert_newline();
        for c in "Multi lines command".chars() {
            buf.lines[buf.row].push(c);
        }
        buf.col = buf.lines[buf.row].len();
        buf.insert_newline();
        for c in "even more multi lines command".chars() {
            buf.lines[buf.row].push(c);
        }
        buf.col = buf.lines[buf.row].len();
        let f = build_frame(
            std::path::Path::new(r"C:\APex"),
            &buf.lines,
            buf.row,
            buf.col,
            80,
        );
        assert_eq!(
            f.rows,
            vec![
                "┌───C:\\APex───┤".to_string(),
                "├Test".to_string(),
                "├Multi lines command".to_string(),
                "├even more multi lines command".to_string(),
                "╰── v0.0.1 ──┤".to_string(),
            ]
        );
        
        assert_eq!((f.cursor_row, f.cursor_col), (3, 30));
    }

    #[test]
    fn insert_newline_splits_at_cursor() {
        let mut buf = PromptBuffer::new();
        buf.lines[0] = "hello world".chars().collect();
        buf.col = 5;
        buf.insert_newline();
        assert_eq!(buf.lines.len(), 2);
        assert_eq!(buf.lines[0].iter().collect::<String>(), "hello");
        assert_eq!(buf.lines[1].iter().collect::<String>(), " world");
        assert_eq!((buf.row, buf.col), (1, 0));
    }

    #[test]
    fn prompt_buffer_edits() {
        let mut buf = PromptBuffer::new();
        for c in "abc".chars() {
            buf.lines[0].insert(buf.col, c);
            buf.col += 1;
        }
        buf.lines[0].insert(buf.col, 'X');
        buf.col += 1;
        buf.lines[0].remove(1);
        buf.col -= 1;
        assert_eq!(buf.joined(), "acX");
    }

    #[test]
    fn unclosed_quote_continues_input() {
        assert!(unclosed_quote("echo \"hello"));
        assert!(!unclosed_quote("echo \"hello\""));
    }
}





fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

pub fn suggest_commands(input: &str, limit: usize) -> Vec<String> {
    let lower = input.to_ascii_lowercase();
    let mut scored: Vec<(usize, String)> = Vec::new();
    for cmd in crate::commands::registry() {
        let name = cmd.name.to_ascii_lowercase();
        if name == lower {
            continue;
        }
        let prefix_match = lower.len() >= 2 && name.starts_with(&lower);
        let dist = levenshtein(&lower, &name);
        if prefix_match || (dist <= 2 && lower.len() >= 3) {
            scored.push((if prefix_match { 0 } else { dist + 1 }, cmd.name.to_string()));
        }
        for alias in cmd.aliases {
            let al = alias.to_ascii_lowercase();
            if al != lower && (al.starts_with(&lower) && lower.len() >= 2) {
                scored.push((1, format!("{} (alias for {})", alias, cmd.name)));
            }
        }
    }
    scored.sort();
    scored.dedup_by(|a, b| a.1 == b.1);
    scored.into_iter().take(limit).map(|(_, s)| s).collect()
}

pub fn execute_line(shell: &mut Shell, input: &str) {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return;
    }
    shell.history.push(trimmed.to_string());
    state::append_history(trimmed);

    let expanded = expand_aliases(&shell.config.aliases, trimmed);
    let tokens = tokenize(&expanded);
    if tokens.is_empty() {
        return;
    }
    let name = tokens[0].to_ascii_lowercase();
    let Some(cmd) = crate::commands::lookup(&name).copied() else {
        let blocked = ["sudo", "su", "runas", "elevate", "doas"];
        if blocked.contains(&name.as_str()) {
            println!(
                "Unknown command: {}. Privilege escalation commands are not available.",
                name
            );
        } else {
            println!("Unknown command: {}.", name);
            if shell.config.completion {
                let suggestions = suggest_commands(&name, 3);
                if !suggestions.is_empty() {
                    println!("Did you mean: {}?", suggestions.join(", "));
                }
            }
        }
        util::log_trace(&shell.user, trimmed, "unknown command");
        return;
    };

    if shell.access < cmd.access {
        let msg = format!(
            "Access denied. '{}' requires {} access (current: {}).",
            cmd.name, cmd.access, shell.access
        );
        println!("{}", msg);
        util::log_trace(&shell.user, trimmed, &msg);
        return;
    }

    let single_line = trimmed.replace('\n', " ");
    match (cmd.handler)(shell, &tokens[1..]) {
        Ok(()) => {}
        Err(err) => {
            println!("Error: {}", err);
            util::log_trace(&shell.user, &single_line, &err);
        }
    }
    if shell.config.log_commands {
        let shown = util::truncate_chars(&single_line, 300);
        util::log_activity(&shell.user, shell.access.as_str(), &format!("command: {}", shown));
    }
}

pub fn run_shell(user: &UserRecord, session: &state::SessionRec) -> Flow {
    let mut shell = Shell::new(user, session.id.clone());
    util::log_activity(
        &shell.user,
        shell.access.as_str(),
        &format!("session started ({})", shell.session_id),
    );

    println!("APex shell v{}", util::version());
    let os_rights = if crate::elevate::is_elevated() { " | OS: administrator" } else { "" };
    println!(
        "User: {} | Access: {} | Session: {}{}",
        shell.user, shell.access, shell.session_id, os_rights
    );
    println!("Type 'help' for commands. Authorized testing and diagnostics only.");

    loop {
        let Some(line) = read_command(&shell.cwd) else {
            shell.flow = Flow::Exit;
            break;
        };
        execute_line(&mut shell, &line);
        if shell.flow != Flow::Continue {
            break;
        }
    }

    state::end_session(&shell.session_id);
    util::log_activity(
        &shell.user,
        shell.access.as_str(),
        &format!(
            "session ended ({}) after {}s",
            shell.session_id,
            shell.uptime_secs()
        ),
    );
    shell.flow
}
