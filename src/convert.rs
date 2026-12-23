

use std::fs;
use std::path::{Path, PathBuf};

use crate::commands::cmd;
use crate::shell::{CommandSpec, Shell};
use crate::state::Access;
use crate::util;

const IMAGE_EXTS: &[&str] = &["png", "jpg", "jpeg", "bmp", "gif", "tif", "tiff"];

pub fn commands() -> Vec<CommandSpec> {
    vec![cmd(
        "Convert",
        "Convert <FILE>.<ext> --new <FILE>.<ext> [--force] [--quality 1-100]",
        "Recreate a file in the same directory with a new file type",
        "Conversion",
        Access::User,
        c_convert,
    )]
}

fn c_convert(shell: &mut Shell, args: &[String]) -> Result<(), String> {
    let src_arg = crate::commands::first_positional(args, &["--new", "--quality"])
        .ok_or_else(|| "Missing source file. Usage: Convert <FILE>.png --new <FILE>.jpg".to_string())?;
    let new_arg = crate::commands::flag_value(args, "--new")
        .ok_or_else(|| "Missing --new <FILE>.<ext>.".to_string())?;
    let force = crate::commands::has_flag(args, "--force");
    let quality: u32 = crate::commands::flag_value(args, "--quality")
        .map(|q| q.parse::<u32>().map_err(|_| "Invalid --quality value.".to_string()))
        .transpose()?
        .unwrap_or(90)
        .clamp(1, 100);

    let src = util::resolve_path(&shell.cwd, &src_arg);
    if !src.is_file() {
        return Err(format!("Source file not found: {}", src.display()));
    }
    let new_path = Path::new(new_arg.trim());
    if new_arg.trim().is_empty() {
        return Err("Missing --new <FILE>.<ext>.".to_string());
    }
    let dst = if new_path.is_absolute() {
        new_path.to_path_buf()
    } else if new_path.parent().map(|p| p.as_os_str().is_empty()).unwrap_or(true) {
        
        src.parent().unwrap_or_else(|| Path::new(".")).join(new_path)
    } else {
        util::resolve_path(&shell.cwd, new_arg.trim())
    };
    let src_ext = src
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let dst_ext = dst
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if dst_ext.is_empty() {
        return Err("Destination must include a file extension (for example --new output.jpg).".into());
    }
    if util::normalize_path(&src).to_string_lossy().to_ascii_lowercase()
        == util::normalize_path(&dst).to_string_lossy().to_ascii_lowercase()
    {
        return Err("Destination is the same as the source.".into());
    }
    if dst.exists() && !force {
        return Err(format!(
            "Destination already exists: {}. Use --force to overwrite.",
            dst.display()
        ));
    }
    if let Some(parent) = dst.parent() {
        util::ensure_dir(parent)?;
    }

    let src_abs = absolutize(&src);
    let dst_abs = absolutize(&dst);

    if IMAGE_EXTS.contains(&src_ext.as_str()) {
        if !IMAGE_EXTS.contains(&dst_ext.as_str()) {
            return Err(format!(
                "Unsupported target image format '.{}' (supported: png, jpg, jpeg, bmp, gif, tif, tiff).",
                dst_ext
            ));
        }
        convert_image(&src_abs, &dst_abs, &dst_ext, quality)?;
        let size = fs::metadata(&dst).map(|m| m.len()).unwrap_or(0);
        println!("Converted: {} -> {} ({} bytes).", src.display(), dst.display(), size);
    } else {
        fs::copy(&src, &dst).map_err(|e| {
            format!("Failed to recreate '{}' as '{}': {}", src.display(), dst.display(), e)
        })?;
        let size = fs::metadata(&dst).map(|m| m.len()).unwrap_or(0);
        println!(
            "Recreated: {} -> {} ({} bytes, content copied to new file type).",
            src.display(),
            dst.display(),
            size
        );
    }
    util::log_activity(
        &shell.user,
        shell.access.as_str(),
        &format!("Convert {} -> {}", src.display(), dst.display()),
    );
    Ok(())
}

fn absolutize(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return util::strip_verbatim(&c);
    }
    if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
        if let Ok(cp) = fs::canonicalize(parent) {
            return util::strip_verbatim(&cp.join(name));
        }
    }
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    }
}

fn convert_image(src: &Path, dst: &Path, dst_ext: &str, quality: u32) -> Result<(), String> {
    let fill_white = matches!(dst_ext, "jpg" | "jpeg" | "bmp");
    let script = format!(
        r##"
Add-Type -AssemblyName System.Drawing
$src = {}
$dst = {}
$quality = {}
$fillWhite = {}
$img = $null; $bmp = $null; $g = $null
try {{
  $img = [System.Drawing.Image]::FromFile($src)
  $bmp = New-Object System.Drawing.Bitmap($img.Width, $img.Height)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  if ($fillWhite) {{ $g.Clear([System.Drawing.Color]::White) }}
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $g.DrawImage($img, 0, 0, $img.Width, $img.Height)
  $ext = [IO.Path]::GetExtension($dst).ToLower()
  if ($ext -eq '.jpg' -or $ext -eq '.jpeg') {{
    $codec = [System.Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object {{ $_.MimeType -eq 'image/jpeg' }}
    $ep = New-Object System.Drawing.Imaging.EncoderParameters(1)
    $ep.Param[0] = New-Object System.Drawing.Imaging.EncoderParameter([System.Drawing.Imaging.Encoder]::Quality, [long]$quality)
    $bmp.Save($dst, $codec, $ep)
  }} elseif ($ext -eq '.png') {{
    $bmp.Save($dst, [System.Drawing.Imaging.ImageFormat]::Png)
  }} elseif ($ext -eq '.bmp') {{
    $bmp.Save($dst, [System.Drawing.Imaging.ImageFormat]::Bmp)
  }} elseif ($ext -eq '.gif') {{
    $bmp.Save($dst, [System.Drawing.Imaging.ImageFormat]::Gif)
  }} elseif ($ext -eq '.tif' -or $ext -eq '.tiff') {{
    $bmp.Save($dst, [System.Drawing.Imaging.ImageFormat]::Tiff)
  }} else {{
    throw "Unsupported target image format: $ext"
  }}
  "OK"
}} catch {{
  "FAILED: " + $_.Exception.Message
}} finally {{
  if ($g) {{ $g.Dispose() }}
  if ($bmp) {{ $bmp.Dispose() }}
  if ($img) {{ $img.Dispose() }}
}}
"##,
        util::ps_quote(&src.to_string_lossy()),
        util::ps_quote(&dst.to_string_lossy()),
        quality,
        if fill_white { "$true" } else { "$false" }
    );
    let out = util::powershell(&script)?;
    if out.lines().any(|l| l.trim() == "OK") && dst.is_file() {
        Ok(())
    } else {
        let _ = fs::remove_file(dst);
        let msg = out
            .lines()
            .find(|l| l.starts_with("FAILED:"))
            .map(|l| l.trim_start_matches("FAILED:").trim().to_string())
            .unwrap_or_else(|| "Image conversion failed.".to_string());
        Err(msg)
    }
}
