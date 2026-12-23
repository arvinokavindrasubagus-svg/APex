

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::commands::{cmd, first_positional, flag_value, has_flag, positional};
use crate::crypto;
use crate::regex::Regex;
use crate::shell::{CommandSpec, Shell};
use crate::state::Access;
use crate::util;

pub fn commands() -> Vec<CommandSpec> {
    vec![
        cmd("fileinfo", "fileinfo <path>", "Display file or directory information", "File Operations", Access::User, c_fileinfo),
        cmd("findfile", "findfile <pattern> [path]", "Search for files by name", "File Operations", Access::User, c_findfile),
        cmd("bigfiles", "bigfiles [path] [--min <size>] [--count <N>]", "Find the largest files under a path", "File Operations", Access::User, c_bigfiles),
        cmd("textsearch", "textsearch <pattern> [path] [--regex] [--ignore-case]", "Search text inside files", "File Operations", Access::User, c_textsearch),
        cmd("diffview", "diffview <file1> <file2>", "Show a line-by-line file difference", "File Operations", Access::User, c_diffview),
        cmd("filesplit", "filesplit <file> [--size <size> | --parts <N>]", "Split a file into parts", "File Operations", Access::User, c_filesplit),
        cmd("filemerge", "filemerge <output> <part1> <part2> ...", "Merge file parts", "File Operations", Access::User, c_filemerge),
        cmd("organize", "organize <directory> [--apply]", "Sort files into type folders (preview by default)", "File Operations", Access::User, c_organize),
        cmd("filewipe", "filewipe <file> [--passes N]", "Overwrite and remove a file", "File Operations", Access::Admin, c_filewipe),
        cmd("filetype", "filetype <file>", "Identify a file's type from its content", "File Operations", Access::User, c_filetype),
        
        cmd("filetree", "filetree [path] [--depth N]", "Display directory trees", "File Management", Access::User, c_filetree),
        cmd("filehash", "filehash [--algo sha256|sha1|md5] <file> [file...]", "Calculate file hashes", "File Management", Access::User, crate::commands::security::c_hashfile),
        cmd("filecompare", "filecompare <file1> <file2>", "Compare files", "File Management", Access::User, c_filecompare),
        cmd("filewatch", "filewatch <path> [--seconds N] [--interval ms]", "Monitor file changes", "File Management", Access::User, c_filewatch),
        cmd("filemeta", "filemeta <path>", "Display file metadata", "File Management", Access::User, c_fileinfo),
        cmd("dirsize", "dirsize [path] [--depth N]", "Calculate directory sizes", "File Management", Access::User, c_dirsize),
        cmd("findlarge", "findlarge [path] [--min <size>] [--count <N>]", "Find large files", "File Management", Access::User, c_bigfiles),
        cmd("findempty", "findempty [path]", "Find empty files", "File Management", Access::User, c_findempty),
        cmd("dupecheck", "dupecheck [path] [--min <size>]", "Identify duplicate files", "File Management", Access::User, c_dupecheck),
        cmd("fileverify", "fileverify <file> <expected-hash>", "Verify file integrity", "File Management", Access::User, c_fileverify),
    ]
}

pub(crate) fn c_fileinfo(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &[]).ok_or_else(|| "Missing path. Usage: fileinfo <path>".to_string())?;
    let path = util::resolve_path(&shell.cwd, &raw);
    if !path.exists() {
        return Err(format!("Path not found: {}", path.display()));
    }
    let script = format!(
        r##"
$p = {}
$i = Get-Item -LiteralPath $p -Force
if ($i.PSIsContainer) {{
  "Type: Directory"
  "FullName: " + $i.FullName
  "Children: " + @(Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue).Count
}} else {{
  "Type: File"
  "FullName: " + $i.FullName
  "Size: " + $i.Length + " bytes (" + [math]::Round($i.Length / 1MB, 3) + " MB)"
}}
"Created:  " + $i.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')
"Modified: " + $i.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
"Accessed: " + $i.LastAccessTime.ToString('yyyy-MM-dd HH:mm:ss')
"Attributes: " + $i.Attributes
"ReadOnly: " + $i.IsReadOnly + " | Hidden: " + (($i.Attributes -band [IO.FileAttributes]::Hidden) -ne 0) + " | System: " + (($i.Attributes -band [IO.FileAttributes]::System) -ne 0)
try {{ "Owner: " + (Get-Acl -LiteralPath $p).Owner }} catch {{ "Owner: unknown" }}
"##,
        util::ps_quote(&path.to_string_lossy())
    );
    util::ps_print(&script)
}

fn c_findfile(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let pos = positional(args, &[]);
    let pattern = pos.first().ok_or_else(|| "Missing pattern. Usage: findfile <pattern> [path]".to_string())?;
    let root = pos
        .get(1)
        .map(|p| util::resolve_path(&shell.cwd, p))
        .unwrap_or_else(|| shell.cwd.clone());
    if !root.is_dir() {
        return Err(format!("Search path is not a directory: {}", root.display()));
    }
    let script = format!(
        r##"
$root = {}
$pat = {}
$r = @(Get-ChildItem -LiteralPath $root -Recurse -Force -Filter $pat -ErrorAction SilentlyContinue | Select-Object -First 81)
$more = $r.Count -gt 80
$r = @($r | Select-Object -First 80)
"Matches shown: " + $r.Count + $(if ($more) {{ ' (more matches exist)' }} else {{ '' }})
$r | ForEach-Object {{
  $len = if ($_.PSIsContainer) {{ '<DIR>' }} else {{ $_.Length }}
  "{{0:yyyy-MM-dd HH:mm}} {{1,12}} {{2}}" -f $_.LastWriteTime, $len, $_.FullName
}}
"##,
        util::ps_quote(&root.to_string_lossy()),
        util::ps_quote(pattern)
    );
    util::ps_print(&script)
}

fn c_bigfiles(shell: &mut Shell, args: &[String]) -> Result<(), String> { 

    let root_arg = first_positional(args, &["--min", "--count"]);
    let root = root_arg
        .map(|p| util::resolve_path(&shell.cwd, &p))
        .unwrap_or_else(|| shell.cwd.clone());
    if !root.is_dir() {
        return Err(format!("Path is not a directory: {}", root.display()));
    }
    let min = flag_value(args, "--min")
        .map(|v| util::parse_size(&v).ok_or_else(|| format!("Invalid --min size '{}'.", v)))
        .transpose()?
        .unwrap_or(0);
    let count: usize = flag_value(args, "--count")
        .map(|v| v.parse().map_err(|_| "Invalid --count value.".to_string()))
        .transpose()?
        .unwrap_or(20)
        .clamp(1, 200);
    let files = util::walk_files(&root, 100_000);
    let mut sized: Vec<(u64, PathBuf)> = Vec::new();
    for f in &files {
        if let Ok(m) = fs::metadata(f) {
            if m.len() >= min {
                sized.push((m.len(), f.clone()));
            }
        }
    }
    sized.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let total: u64 = sized.iter().map(|(s, _)| *s).sum();
    println!("Path: {}", root.display());
    println!(
        "Files scanned: {} | Matching >= {}: {} | Total size: {}",
        files.len(),
        util::human_size(min),
        sized.len(),
        util::human_size(total)
    );
    for (size, path) in sized.iter().take(count) {
        println!("  {:>10}  {}", util::human_size(*size), path.display());
    }
    if sized.len() > count {
        println!("  ... ({} more; use --count to show more)", sized.len() - count);
    }
    Ok(())
}

fn looks_binary(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(2048)];
    head.contains(&0)
}

fn c_textsearch(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let use_regex = has_flag(args, "--regex") || has_flag(args, "-r");
    let ignore_case = has_flag(args, "--ignore-case") || has_flag(args, "-i");
    let pos = positional(args, &[]);
    let pattern = pos.first().cloned().ok_or_else(|| "Missing pattern. Usage: textsearch <pattern> [path] [--regex] [--ignore-case]".to_string())?;
    let root = pos
        .get(1)
        .map(|p| util::resolve_path(&shell.cwd, p))
        .unwrap_or_else(|| shell.cwd.clone());
    if !root.exists() {
        return Err(format!("Path not found: {}", root.display()));
    }
    let needle = if ignore_case { pattern.to_lowercase() } else { pattern.clone() };
    let re = if use_regex {
        Some(Regex::new(&pattern).map_err(|e| format!("Invalid regex: {}", e))?)
    } else {
        None
    };
    let files: Vec<PathBuf> = if root.is_file() {
        vec![root.clone()]
    } else {
        util::walk_files(&root, 3000)
    };
    let mut scanned = 0usize;
    let mut matched_files = 0usize;
    let mut matches = 0usize;
    let max_matches = 100usize;
    let mut truncated = false;
    for file in &files {
        if matches >= max_matches {
            truncated = true;
            break;
        }
        let Ok(meta) = fs::metadata(file) else { continue };
        if meta.len() > 4 * 1024 * 1024 {
            continue;
        }
        let Ok(bytes) = fs::read(file) else { continue };
        if looks_binary(&bytes) {
            continue;
        }
        scanned += 1;
        let text = String::from_utf8_lossy(&bytes);
        let mut file_hit = false;
        for (idx, line) in text.lines().enumerate() {
            let hit = if let Some(re) = &re {
                re.find(line).is_some()
            } else if ignore_case {
                line.to_lowercase().contains(&needle)
            } else {
                line.contains(&needle)
            };
            if hit {
                if !file_hit {
                    file_hit = true;
                    matched_files += 1;
                }
                matches += 1;
                println!(
                    "{}:{}: {}",
                    file.display(),
                    idx + 1,
                    util::truncate_chars(line.trim(), 200)
                );
                if matches >= max_matches {
                    truncated = true;
                    break;
                }
            }
        }
    }
    println!();
    println!(
        "Matches: {}{} in {} file(s) | Files scanned: {} of {} attempted.",
        matches,
        if truncated { "+ (limit reached)" } else { "" },
        matched_files,
        scanned,
        files.len()
    );
    Ok(())
}

fn c_diffview(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let pos = positional(args, &[]);
    if pos.len() < 2 {
        return Err("Missing files. Usage: diffview <file1> <file2>".into());
    }
    let a = util::resolve_path(&shell.cwd, &pos[0]);
    let b = util::resolve_path(&shell.cwd, &pos[1]);
    for p in [&a, &b] {
        if !p.is_file() {
            return Err(format!("File not found: {}", p.display()));
        }
    }
    let a_lines: Vec<String> = util::read_text_lossy(&a)?.lines().map(|l| l.to_string()).collect();
    let b_lines: Vec<String> = util::read_text_lossy(&b)?.lines().map(|l| l.to_string()).collect();
    if a_lines.len() * b_lines.len() > 4_000_000 {
        return Err("Files are too large to diff (limit about 4,000,000 line pairs).".into());
    }
    let (n, m) = (a_lines.len(), b_lines.len());
    
    let mut dp = vec![0u32; (n + 1) * (m + 1)];
    let w = m + 1;
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * w + j] = if a_lines[i] == b_lines[j] {
                dp[(i + 1) * w + j + 1] + 1
            } else {
                dp[(i + 1) * w + j].max(dp[i * w + j + 1])
            };
        }
    }
    enum Op<'x> {
        Same(&'x str),
        Del(&'x str),
        Add(&'x str),
    }
    let mut ops: Vec<Op> = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if a_lines[i] == b_lines[j] {
            ops.push(Op::Same(&a_lines[i]));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * w + j] >= dp[i * w + j + 1] {
            ops.push(Op::Del(&a_lines[i]));
            i += 1;
        } else {
            ops.push(Op::Add(&b_lines[j]));
            j += 1;
        }
    }
    while i < n {
        ops.push(Op::Del(&a_lines[i]));
        i += 1;
    }
    while j < m {
        ops.push(Op::Add(&b_lines[j]));
        j += 1;
    }
    let added = ops.iter().filter(|o| matches!(o, Op::Add(_))).count();
    let removed = ops.iter().filter(|o| matches!(o, Op::Del(_))).count();
    println!("--- {}", a.display());
    println!("+++ {}", b.display());
    let limit = 800usize;
    for op in ops.iter().take(limit) {
        match op {
            Op::Same(l) => println!("  {}", l),
            Op::Del(l) => println!("- {}", l),
            Op::Add(l) => println!("+ {}", l),
        }
    }
    if ops.len() > limit {
        println!("... ({} more lines; total {} diff lines)", ops.len() - limit, ops.len());
    }
    println!();
    println!("Changes: +{} added, -{} removed.", added, removed);
    if added == 0 && removed == 0 {
        println!("Files are identical.");
    }
    Ok(())
}

fn c_filesplit(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let src_arg = first_positional(args, &["--size", "--parts"])
        .ok_or_else(|| "Missing file. Usage: filesplit <file> [--size <size> | --parts <N>]".to_string())?;
    let src = util::resolve_path(&shell.cwd, &src_arg);
    if !src.is_file() {
        return Err(format!("File not found: {}", src.display()));
    }
    let data = fs::read(&src).map_err(|e| format!("Failed to read '{}': {}", src.display(), e))?;
    if data.is_empty() {
        return Err("Cannot split an empty file.".into());
    }
    let chunk_size = if let Some(parts_str) = flag_value(args, "--parts") {
        let parts: usize = parts_str.parse().map_err(|_| "Invalid --parts value.".to_string())?;
        if parts == 0 || parts > 10_000 {
            return Err("--parts must be between 1 and 10000.".into());
        }
        data.len().div_ceil(parts).max(1)
    } else if let Some(size_str) = flag_value(args, "--size") {
        let size = util::parse_size(&size_str).ok_or_else(|| format!("Invalid --size value '{}'.", size_str))?;
        if size == 0 {
            return Err("--size must be greater than zero.".into());
        }
        size as usize
    } else {
        10 * 1024 * 1024
    };
    let base_name = src.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let parent = src.parent().unwrap_or_else(|| Path::new("."));
    let chunks: Vec<&[u8]> = data.chunks(chunk_size).collect();
    if chunks.len() > 10_000 {
        return Err("Splitting would produce more than 10000 parts. Use a larger size.".into());
    }
    println!("Splitting {} ({} bytes) into {} part(s).", src.display(), data.len(), chunks.len());
    for (idx, chunk) in chunks.iter().enumerate() {
        let dest = parent.join(format!("{}.part{:03}", base_name, idx + 1));
        fs::write(&dest, chunk).map_err(|e| format!("Failed to write '{}': {}", dest.display(), e))?;
        println!("  {} ({} bytes)", dest.display(), chunk.len());
    }
    println!("Split complete.");
    Ok(())
}

fn c_filemerge(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let pos = positional(args, &[]);
    if pos.len() < 2 {
        return Err("Missing arguments. Usage: filemerge <output> <part1> <part2> ...".into());
    }
    let out = util::resolve_path(&shell.cwd, &pos[0]);
    if let Some(parent) = out.parent() {
        util::ensure_dir(parent)?;
    }
    let mut file = fs::File::create(&out).map_err(|e| format!("Failed to create '{}': {}", out.display(), e))?;
    use std::io::Write;
    let mut total = 0u64;
    for part in &pos[1..] {
        let p = util::resolve_path(&shell.cwd, part);
        let data = fs::read(&p).map_err(|e| format!("Failed to read part '{}': {}", p.display(), e))?;
        file.write_all(&data).map_err(|e| format!("Failed to write '{}': {}", out.display(), e))?;
        total += data.len() as u64;
        println!("  + {} ({} bytes)", p.display(), data.len());
    }
    file.flush().map_err(|e| format!("Failed to flush '{}': {}", out.display(), e))?;
    println!("Merged {} part(s) into {} ({} bytes).", pos.len() - 1, out.display(), total);
    Ok(())
}

fn category(ext: &str) -> &'static str {
    match ext.to_ascii_lowercase().as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "tif" | "tiff" | "webp" | "svg" | "ico" | "heic" => "Images",
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "rtf" | "odt" | "ods" | "csv" | "md" => "Documents",
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "iso" | "cab" => "Archives",
        "mp3" | "wav" | "flac" | "aac" | "ogg" | "m4a" | "wma" => "Audio",
        "mp4" | "mkv" | "avi" | "mov" | "wmv" | "flv" | "webm" | "m4v" => "Video",
        "rs" | "py" | "js" | "ts" | "c" | "h" | "cpp" | "hpp" | "cs" | "java" | "go" | "rb" | "php" | "html" | "htm" | "css" | "json" | "xml" | "yml" | "yaml" | "sh" | "bat" | "ps1" | "sql" => "Code",
        "exe" | "msi" | "dll" | "sys" | "com" | "scr" | "apk" => "Executables",
        _ => "Other",
    }
}

fn c_organize(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let dir_arg = first_positional(args, &[])
        .ok_or_else(|| "Missing directory. Usage: organize <directory> [--apply]".to_string())?;
    let apply = has_flag(args, "--apply");
    let dir = util::resolve_path(&shell.cwd, &dir_arg);
    if !dir.is_dir() {
        return Err(format!("Not a directory: {}", dir.display()));
    }
    let mut groups: BTreeMap<&'static str, Vec<(PathBuf, PathBuf, String)>> = BTreeMap::new();
    let mut skipped = 0usize;
    for entry in fs::read_dir(&dir).map_err(|e| format!("Failed to read directory: {}", e))?.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name.eq_ignore_ascii_case("desktop.ini") {
            skipped += 1;
            continue;
        }
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_string();
        let cat = category(&ext);
        let dest_dir = dir.join(cat);
        let dest = dest_dir.join(&name);
        groups.entry(cat).or_default().push((path, dest, ext));
    }
    if groups.is_empty() {
        println!("Nothing to organize in {}.", dir.display());
        return Ok(());
    }
    let mut moved = 0usize;
    let mut failed = 0usize;
    for (cat, items) in &groups {
        println!("{} ({}):", cat, items.len());
        for (src, dest, _ext) in items {
            let name = src.file_name().and_then(|s| s.to_str()).unwrap_or("?");
            if apply {
                let ok = (|| -> Result<(), String> {
                    let parent = dest.parent().unwrap();
                    util::ensure_dir(parent)?;
                    let mut final_dest = dest.clone();
                    if final_dest.exists() {
                        let stem = dest.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
                        let ext = dest.extension().and_then(|s| s.to_str()).map(|e| format!(".{}", e)).unwrap_or_default();
                        final_dest = parent.join(format!("{}-{}{}", stem, util::compact_timestamp(), ext));
                    }
                    match fs::rename(src, &final_dest) {
                        Ok(()) => Ok(()),
                        Err(_) => {
                            fs::copy(src, &final_dest).map_err(|e| format!("copy failed: {}", e))?;
                            fs::remove_file(src).map_err(|e| format!("remove failed: {}", e))?;
                            Ok(())
                        }
                    }
                })();
                match ok {
                    Ok(()) => {
                        moved += 1;
                        println!("  {} -> {}/", name, cat);
                    }
                    Err(e) => {
                        failed += 1;
                        println!("  FAILED {}: {}", name, e);
                    }
                }
            } else {
                println!("  {} -> {}/", name, cat);
            }
        }
    }
    if skipped > 0 {
        println!("Skipped hidden/system entries: {}.", skipped);
    }
    if apply {
        println!("Organized: {} moved, {} failed.", moved, failed);
    } else {
        println!("Preview only. Re-run with --apply to move these files.");
    }
    Ok(())
}

fn random_fill(buf: &mut [u8], seed: &[u8]) {
    let mut counter: u64 = 0;
    let mut offset = 0usize;
    while offset < buf.len() {
        let mut material = Vec::with_capacity(seed.len() + 16);
        material.extend_from_slice(seed);
        material.extend_from_slice(&counter.to_le_bytes());
        material.extend_from_slice(&(std::process::id() as u32).to_le_bytes());
        material.extend_from_slice(&util::now_unix_ms().to_le_bytes());
        let digest = crypto::sha256(&material);
        let n = (buf.len() - offset).min(32);
        buf[offset..offset + n].copy_from_slice(&digest[..n]);
        offset += n;
        counter += 1;
    }
}

fn c_filewipe(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &["--passes"]).ok_or_else(|| "Missing file. Usage: filewipe <file> [--passes N]".to_string())?;
    let passes: u32 = flag_value(args, "--passes")
        .map(|v| v.parse().map_err(|_| "Invalid --passes value.".to_string()))
        .transpose()?
        .unwrap_or(1)
        .clamp(1, 7);
    let path = util::resolve_path(&shell.cwd, &raw);
    if !path.is_file() {
        return Err(format!("File not found: {}", path.display()));
    }
    let meta = fs::metadata(&path).map_err(|e| format!("Failed to stat file: {}", e))?;
    let len = meta.len() as usize;
    if len > 256 * 1024 * 1024 {
        return Err("File is larger than 256 MB; filewipe refuses to overwrite it.".into());
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| format!("Failed to open '{}' for overwrite: {}", path.display(), e))?;
    use std::io::{Seek, SeekFrom, Write};
    let mut buf = vec![0u8; len.min(1024 * 1024)];
    let mut seed = crypto::random_salt().into_bytes();
    seed.extend_from_slice(&util::now_unix_ms().to_le_bytes());
    for pass in 0..passes {
        file.seek(SeekFrom::Start(0)).map_err(|e| format!("Seek failed: {}", e))?;
        let mut written = 0usize;
        seed.extend_from_slice(&pass.to_le_bytes());
        while written < len {
            let n = (len - written).min(buf.len());
            random_fill(&mut buf[..n], &seed);
            file.write_all(&buf[..n]).map_err(|e| format!("Overwrite failed: {}", e))?;
            written += n;
        }
        file.flush().map_err(|e| format!("Flush failed: {}", e))?;
        file.sync_all().map_err(|e| format!("Sync failed: {}", e))?;
    }
    file.set_len(0).map_err(|e| format!("Truncate failed: {}", e))?;
    drop(file);
    fs::remove_file(&path).map_err(|e| format!("Failed to remove '{}': {}", path.display(), e))?;
    util::log_activity(&shell.user, shell.access.as_str(), &format!("filewipe {}", path.display()));
    println!("File wiped: {} ({} pass(es), {} bytes overwritten).", path.display(), passes, len);
    Ok(())
}

pub(crate) fn c_filetype(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &[]).ok_or_else(|| "Missing file. Usage: filetype <file>".to_string())?;
    let path = util::resolve_path(&shell.cwd, &raw);
    if !path.is_file() {
        return Err(format!("File not found: {}", path.display()));
    }
    let data = fs::read(&path).map_err(|e| format!("Failed to read '{}': {}", path.display(), e))?;
    let kind = util::detect_magic(&data);
    let entropy = util::shannon_entropy(&data);
    let nul = data.iter().filter(|&&b| b == 0).count();
    let nonprint = data
        .iter()
        .filter(|&&b| b < 0x09 || (b > 0x0d && b < 0x20) || b == 0x7f)
        .count();
    let printable_pct = if data.is_empty() {
        100.0
    } else {
        100.0 * (data.len() - nonprint - nul) as f64 / data.len() as f64
    };
    println!("File: {}", path.display());
    println!("Size: {} bytes", data.len());
    println!("Detected type: {}", kind);
    println!("Entropy: {:.3} bits/byte (max 8.0)", entropy);
    println!("Printable: {:.1}% | NUL bytes: {}", printable_pct, nul);
    Ok(())
}





fn c_filetree(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let root_arg = first_positional(args, &["--depth"]);
    let root = root_arg
        .map(|p| util::resolve_path(&shell.cwd, &p))
        .unwrap_or_else(|| shell.cwd.clone());
    if !root.is_dir() {
        return Err(format!("Not a directory: {}", root.display()));
    }
    let max_depth: usize = flag_value(args, "--depth")
        .map(|v| v.parse().map_err(|_| "Invalid --depth value.".to_string()))
        .transpose()?
        .unwrap_or(3)
        .clamp(0, 12);
    let max_entries = 400usize;
    let mut shown = 0usize;
    let mut truncated = false;
    println!("{}", root.display());
    fn recurse(dir: &Path, prefix: &str, depth: usize, max_depth: usize, shown: &mut usize, max_entries: usize, truncated: &mut bool) {
        if depth > max_depth || *truncated {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else { return };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort_by(|a, b| {
            let ad = a.is_dir();
            let bd = b.is_dir();
            bd.cmp(&ad).then_with(|| a.file_name().cmp(&b.file_name()))
        });
        let count = entries.len();
        for (i, path) in entries.into_iter().enumerate() {
            if *shown >= max_entries {
                *truncated = true;
                return;
            }
            let last = i + 1 == count;
            let is_dir = fs::symlink_metadata(&path).map(|m| m.is_dir()).unwrap_or(false);
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("?");
            let label = if is_dir { format!("{}/", name) } else { name.to_string() };
            println!("{}{}{}", prefix, if last { "└── " } else { "├── " }, label);
            *shown += 1;
            if is_dir {
                if depth == max_depth {
                    if let Ok(n) = fs::read_dir(&path) {
                        if n.count() > 0 {
                            println!("{}{}... (depth limit)", prefix, if last { "    " } else { "│   " });
                        }
                    }
                } else {
                    let child = format!("{}{}", prefix, if last { "    " } else { "│   " });
                    recurse(&path, &child, depth + 1, max_depth, shown, max_entries, truncated);
                }
            }
        }
    }
    recurse(&root, "", 0, max_depth, &mut shown, max_entries, &mut truncated);
    if truncated {
        println!("... (entry limit {} reached; narrow the path or --depth)", max_entries);
    }
    println!("Entries shown: {}.", shown);
    Ok(())
}

fn first_diff_offset(a: &Path, b: &Path) -> Result<Option<u64>, String> {
    let mut fa = fs::File::open(a).map_err(|e| format!("Failed to open '{}': {}", a.display(), e))?;
    let mut fb = fs::File::open(b).map_err(|e| format!("Failed to open '{}': {}", b.display(), e))?;
    let mut ba = [0u8; 64 * 1024];
    let mut bb = [0u8; 64 * 1024];
    let mut offset = 0u64;
    loop {
        let na = fa.read(&mut ba).map_err(|e| format!("Read failed: {}", e))?;
        let nb = fb.read(&mut bb).map_err(|e| format!("Read failed: {}", e))?;
        if na != nb {
            let n = na.min(nb);
            if let Some(i) = ba[..n].iter().zip(bb[..n].iter()).position(|(x, y)| x != y) {
                return Ok(Some(offset + i as u64));
            }
            return Ok(Some(offset + n as u64));
        }
        if na == 0 {
            return Ok(None);
        }
        if let Some(i) = ba[..na].iter().zip(bb[..na].iter()).position(|(x, y)| x != y) {
            return Ok(Some(offset + i as u64));
        }
        offset += na as u64;
    }
}

fn c_filecompare(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let pos = positional(args, &[]);
    if pos.len() < 2 {
        return Err("Missing files. Usage: filecompare <file1> <file2>".into());
    }
    let a = util::resolve_path(&shell.cwd, &pos[0]);
    let b = util::resolve_path(&shell.cwd, &pos[1]);
    for (p, label) in [(&a, "File 1"), (&b, "File 2")] {
        if !p.is_file() {
            return Err(format!("{} not found: {}", label, p.display()));
        }
    }
    let (ma, mb) = (
        fs::metadata(&a).map_err(|e| format!("Failed to stat file 1: {}", e))?,
        fs::metadata(&b).map_err(|e| format!("Failed to stat file 2: {}", e))?,
    );
    let ha = util::hash_file(&a, "sha256")?;
    let hb = util::hash_file(&b, "sha256")?;
    println!("File 1: {} ({} bytes, sha256 {})", a.display(), ma.len(), ha);
    println!("File 2: {} ({} bytes, sha256 {})", b.display(), mb.len(), hb);
    if ma.len() == mb.len() && ha == hb {
        println!("Result: files are identical.");
        return Ok(());
    }
    if ma.len() != mb.len() {
        println!("Result: files differ in size ({} bytes difference).", ma.len().abs_diff(mb.len()));
    }
    if let Some(off) = first_diff_offset(&a, &b)? {
        println!("First difference at byte offset {}.", off);
    }
    println!("Result: files differ.");
    Ok(())
}

fn path_fingerprint(path: &Path) -> Option<(bool, u64, u128, u64)> {
    let meta = fs::metadata(path).ok()?;
    let is_dir = meta.is_dir();
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    if !is_dir {
        return Some((false, meta.len(), modified, 1));
    }
    let files = util::walk_files(path, 50_000);
    let total: u64 = files.iter().filter_map(|f| fs::metadata(f).ok()).map(|m| m.len()).sum();
    Some((true, total, modified, files.len() as u64))
}

fn c_filewatch(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let raw = first_positional(args, &["--seconds", "--interval"])
        .ok_or_else(|| "Missing path. Usage: filewatch <path> [--seconds N] [--interval ms]".to_string())?;
    let path = util::resolve_path(&shell.cwd, &raw);
    let seconds: u64 = flag_value(args, "--seconds")
        .map(|v| v.parse().map_err(|_| "Invalid --seconds value.".to_string()))
        .transpose()?
        .unwrap_or(5)
        .clamp(1, 300);
    let interval: u64 = flag_value(args, "--interval")
        .map(|v| v.parse().map_err(|_| "Invalid --interval value.".to_string()))
        .transpose()?
        .unwrap_or(500)
        .clamp(100, 10_000);
    let mut previous = path_fingerprint(&path);
    match &previous {
        Some((is_dir, size, _, count)) => println!(
            "Watching {} ({}, {} bytes{}) for {}s every {} ms.",
            path.display(),
            if *is_dir { "directory" } else { "file" },
            size,
            if *is_dir { format!(", {} files", count) } else { String::new() },
            seconds,
            interval
        ),
        None => println!("Watching {} (does not exist yet) for {}s every {} ms.", path.display(), seconds, interval),
    }
    let deadline = util::now_unix_ms() + seconds as u128 * 1000;
    let mut changes = 0u64;
    while util::now_unix_ms() < deadline {
        util::sleep_ms(interval);
        let current = path_fingerprint(&path);
        if current != previous {
            changes += 1;
            let stamp = util::format_time(util::now_unix());
            match (&previous, &current) {
                (None, Some(_)) => println!("[{}] created", stamp),
                (Some(_), None) => println!("[{}] removed", stamp),
                (Some((_, sa, ma, ca)), Some((_, sb, mb, cb))) => {
                    if sa != sb {
                        println!("[{}] size changed: {} -> {} bytes", stamp, sa, sb);
                    }
                    if ma != mb {
                        println!("[{}] modified timestamp changed", stamp);
                    }
                    if ca != cb {
                        println!("[{}] file count changed: {} -> {}", stamp, ca, cb);
                    }
                    if sa == sb && ma == mb && ca == cb {
                        println!("[{}] change detected", stamp);
                    }
                }
                _ => {}
            }
            previous = current;
        }
    }
    println!("Watch finished: {} change(s) detected.", changes);
    Ok(())
}

fn c_dirsize(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let root_arg = first_positional(args, &["--depth"]);
    let root = root_arg
        .map(|p| util::resolve_path(&shell.cwd, &p))
        .unwrap_or_else(|| shell.cwd.clone());
    if root.is_file() {
        let size = fs::metadata(&root).map(|m| m.len()).unwrap_or(0);
        println!("{}: {}", root.display(), util::human_size(size));
        return Ok(());
    }
    if !root.is_dir() {
        return Err(format!("Path not found: {}", root.display()));
    }
    let files = util::walk_files(&root, 200_000);
    let total: u64 = files.iter().filter_map(|f| fs::metadata(f).ok()).map(|m| m.len()).sum();
    println!("Directory: {}", root.display());
    println!("Files: {} | Total size: {} ({} bytes)", files.len(), util::human_size(total), total);
    let mut groups: Vec<(u64, String)> = Vec::new();
    if let Ok(rd) = fs::read_dir(&root) {
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                let sub = util::walk_files(&p, 200_000);
                let size: u64 = sub.iter().filter_map(|f| fs::metadata(f).ok()).map(|m| m.len()).sum();
                groups.push((size, format!("{}/ ({} files)", name, sub.len())));
            } else if p.is_file() {
                let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                groups.push((size, name));
            }
        }
    }
    groups.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    println!();
    println!("{}", "-".repeat(64));
    for (size, name) in groups.iter().take(30) {
        let pct = if total > 0 { *size as f64 * 100.0 / total as f64 } else { 0.0 };
        println!("{:>10}  {:>5.1}%  {}", util::human_size(*size), pct, name);
    }
    if groups.len() > 30 {
        println!("... ({} more entries)", groups.len() - 30);
    }
    Ok(())
}

fn c_findempty(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let root = first_positional(args, &[])
        .map(|p| util::resolve_path(&shell.cwd, &p))
        .unwrap_or_else(|| shell.cwd.clone());
    if root.is_file() {
        let size = fs::metadata(&root).map(|m| m.len()).unwrap_or(0);
        println!("{}: {}", root.display(), if size == 0 { "empty file" } else { "not empty" });
        return Ok(());
    }
    if !root.is_dir() {
        return Err(format!("Path not found: {}", root.display()));
    }
    let files = util::walk_files(&root, 200_000);
    let mut empty_files: Vec<PathBuf> = Vec::new();
    let mut empty_dirs: Vec<PathBuf> = Vec::new();
    for f in &files {
        if fs::metadata(f).map(|m| m.len() == 0).unwrap_or(false) {
            empty_files.push(f.clone());
        }
    }
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut has_entries = false;
        for e in rd.flatten() {
            has_entries = true;
            let p = e.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                if m.is_dir() {
                    stack.push(p);
                }
            }
        }
        if !has_entries && dir != root {
            empty_dirs.push(dir);
        }
    }
    empty_files.sort();
    empty_dirs.sort();
    println!("Path: {}", root.display());
    println!("Empty files: {}", empty_files.len());
    for f in empty_files.iter().take(80) {
        println!("  {} (0 bytes)", f.display());
    }
    if empty_files.len() > 80 {
        println!("  ... ({} more)", empty_files.len() - 80);
    }
    println!("Empty directories: {}", empty_dirs.len());
    for d in empty_dirs.iter().take(80) {
        println!("  {} (empty)", d.display());
    }
    if empty_dirs.len() > 80 {
        println!("  ... ({} more)", empty_dirs.len() - 80);
    }
    Ok(())
}

fn c_dupecheck(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let root_arg = first_positional(args, &["--min"]);
    let root = root_arg
        .map(|p| util::resolve_path(&shell.cwd, &p))
        .unwrap_or_else(|| shell.cwd.clone());
    if !root.is_dir() {
        return Err(format!("Not a directory: {}", root.display()));
    }
    let min = flag_value(args, "--min")
        .map(|v| util::parse_size(&v).ok_or_else(|| format!("Invalid --min size '{}'.", v)))
        .transpose()?
        .unwrap_or(1);
    let files = util::walk_files(&root, 50_000);
    let mut by_size: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();
    for f in files {
        if let Ok(m) = fs::metadata(&f) {
            if m.len() >= min.max(1) {
                by_size.entry(m.len()).or_default().push(f);
            }
        }
    }
    let mut groups: Vec<(u64, String, Vec<PathBuf>)> = Vec::new();
    for (size, candidates) in by_size {
        if candidates.len() < 2 {
            continue;
        }
        let mut by_hash: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for f in candidates {
            if let Ok(h) = util::hash_file(&f, "sha256") {
                by_hash.entry(h).or_default().push(f);
            }
        }
        for (hash, dupes) in by_hash {
            if dupes.len() > 1 {
                groups.push((size, hash, dupes));
            }
        }
    }
    groups.sort_by(|a, b| (b.0 * (b.2.len() as u64 - 1)).cmp(&(a.0 * (a.2.len() as u64 - 1))));
    let total_files: usize = groups.iter().map(|g| g.2.len()).sum();
    let reclaimable: u64 = groups.iter().map(|g| g.0 * (g.2.len() as u64 - 1)).sum();
    println!("Path: {} | Minimum size: {}", root.display(), util::human_size(min));
    if groups.is_empty() {
        println!("No duplicate files found.");
        return Ok(());
    }
    for (size, hash, files) in groups.iter().take(40) {
        println!();
        println!("{} each | {} copies | sha256 {}...", util::human_size(*size), files.len(), &hash[..16]);
        for f in files {
            println!("  {}", f.display());
        }
    }
    if groups.len() > 40 {
        println!();
        println!("... ({} more duplicate groups)", groups.len() - 40);
    }
    println!();
    println!(
        "Duplicate groups: {} | Duplicate files: {} | Space reclaimable: {}",
        groups.len(),
        total_files,
        util::human_size(reclaimable)
    );
    Ok(())
}

fn c_fileverify(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let pos = positional(args, &[]);
    let (file_arg, expected) = match pos.as_slice() {
        [f, e, ..] => (f, e),
        _ => return Err("Usage: fileverify <file> <expected-hash>".into()),
    };
    let path = util::resolve_path(&shell.cwd, file_arg);
    if !path.is_file() {
        return Err(format!("File not found: {}", path.display()));
    }
    let expected = expected.trim().to_ascii_lowercase();
    if !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Expected hash must be hexadecimal.".into());
    }
    let algo = match expected.len() {
        32 => "md5",
        40 => "sha1",
        64 => "sha256",
        n => return Err(format!("Unsupported hash length {} (expected 32, 40 or 64 hex characters).", n)),
    };
    let actual = util::hash_file(&path, algo)?;
    println!("File:     {}", path.display());
    println!("Algorithm: {}", algo);
    println!("Expected: {}", expected);
    println!("Actual:   {}", actual);
    if actual == expected {
        println!("Result: verified.");
        Ok(())
    } else {
        Err("File verification failed: hash mismatch.".into())
    }
}
