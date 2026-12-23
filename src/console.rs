




use std::collections::VecDeque;
use std::ffi::c_void;
use std::mem::MaybeUninit;

type Handle = *mut c_void;

const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6;
const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;

const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
const ENABLE_LINE_INPUT: u32 = 0x0002;
const ENABLE_ECHO_INPUT: u32 = 0x0004;
const ENABLE_WINDOW_INPUT: u32 = 0x0008;
const ENABLE_MOUSE_INPUT: u32 = 0x0010;
const ENABLE_QUICK_EDIT_MODE: u32 = 0x0040;
const ENABLE_EXTENDED_FLAGS: u32 = 0x0080;

const KEY_EVENT: u16 = 0x0001;

const RIGHT_ALT_PRESSED: u32 = 0x0001;
const LEFT_ALT_PRESSED: u32 = 0x0002;
const RIGHT_CTRL_PRESSED: u32 = 0x0004;
const LEFT_CTRL_PRESSED: u32 = 0x0008;
const SHIFT_PRESSED: u32 = 0x0010;

const VK_BACK: u16 = 0x08;
const VK_TAB: u16 = 0x09;
const VK_RETURN: u16 = 0x0D;
const VK_ESCAPE: u16 = 0x1B;
const VK_END: u16 = 0x23;
const VK_HOME: u16 = 0x24;
const VK_LEFT: u16 = 0x25;
const VK_UP: u16 = 0x26;
const VK_RIGHT: u16 = 0x27;
const VK_DOWN: u16 = 0x28;
const VK_DELETE: u16 = 0x2E;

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

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(std_handle: u32) -> Handle;
    fn GetConsoleMode(handle: Handle, mode: *mut u32) -> i32;
    fn SetConsoleMode(handle: Handle, mode: u32) -> i32;
    fn ReadConsoleInputW(
        handle: Handle,
        buffer: *mut InputRecord,
        length: u32,
        read: *mut u32,
    ) -> i32;
    fn GetConsoleScreenBufferInfo(
        handle: Handle,
        info: *mut ConsoleScreenBufferInfo,
    ) -> i32;
    fn SetConsoleCursorPosition(handle: Handle, position: Coord) -> i32;
    fn FillConsoleOutputCharacterW(
        handle: Handle,
        character: u16,
        length: u32,
        position: Coord,
        written: *mut u32,
    ) -> i32;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    
    Newline,
    Backspace,
    Delete,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    Escape,
    CtrlC,
    Eof,
}


pub struct KeyDecoder {
    pending_high: Option<u16>,
}

impl KeyDecoder {
    pub fn new() -> KeyDecoder {
        KeyDecoder { pending_high: None }
    }

    fn translate(&mut self, ev: &KeyEventRecord) -> Option<Key> {
        let ch = ev.unicode_char;
        let vk = ev.virtual_key_code;
        let state = ev.control_key_state;
        let right_alt = state & RIGHT_ALT_PRESSED != 0;
        let left_alt = state & LEFT_ALT_PRESSED != 0;
        let right_ctrl = state & RIGHT_CTRL_PRESSED != 0;
        let left_ctrl = state & LEFT_CTRL_PRESSED != 0;
        let alt_gr = right_alt && left_ctrl;
        let ctrl = (right_ctrl || left_ctrl) && !alt_gr;
        let alt = (left_alt || right_alt) && !alt_gr;
        let shift = state & SHIFT_PRESSED != 0;

        if ch == 3 {
            return Some(Key::CtrlC);
        }
        if ch == 26 {
            return Some(Key::Eof);
        }
        if vk == VK_RETURN {
            return Some(if shift || ctrl || alt {
                Key::Newline
            } else {
                Key::Enter
            });
        }
        if alt {
            return None;
        }
        match vk {
            VK_BACK => return Some(Key::Backspace),
            VK_DELETE => return Some(Key::Delete),
            VK_LEFT => return Some(Key::Left),
            VK_RIGHT => return Some(Key::Right),
            VK_UP => return Some(Key::Up),
            VK_DOWN => return Some(Key::Down),
            VK_HOME => return Some(Key::Home),
            VK_END => return Some(Key::End),
            VK_ESCAPE => return Some(Key::Escape),
            _ => {}
        }
        if ctrl || ch == 0 || ch == VK_TAB || ch == 0x7F {
            return None;
        }
        if (0xD800..=0xDBFF).contains(&ch) {
            self.pending_high = Some(ch);
            return None;
        }
        if (0xDC00..=0xDFFF).contains(&ch) {
            if let Some(hi) = self.pending_high.take() {
                let cp = 0x10000 + (((hi as u32 - 0xD800) << 10) | (ch as u32 - 0xDC00));
                if let Some(c) = char::from_u32(cp) {
                    return Some(Key::Char(c));
                }
            }
            return None;
        }
        self.pending_high = None;
        if ch >= 0x20 {
            if let Some(c) = char::from_u32(ch as u32) {
                return Some(Key::Char(c));
            }
        }
        None
    }
}

pub struct RawConsole {
    input: Handle,
    output: Handle,
    original_input_mode: u32,
    decoder: KeyDecoder,
    queue: VecDeque<Key>,
}

impl RawConsole {
    
    
    pub fn new() -> Option<RawConsole> {
        unsafe {
            let input = GetStdHandle(STD_INPUT_HANDLE);
            let output = GetStdHandle(STD_OUTPUT_HANDLE);
            if input.is_null() || output.is_null() {
                return None;
            }
            let mut in_mode = 0u32;
            let mut out_mode = 0u32;
            if GetConsoleMode(input, &mut in_mode) == 0 {
                return None;
            }
            if GetConsoleMode(output, &mut out_mode) == 0 {
                return None;
            }
            let raw = (in_mode
                & !(ENABLE_LINE_INPUT
                    | ENABLE_ECHO_INPUT
                    | ENABLE_PROCESSED_INPUT
                    | ENABLE_WINDOW_INPUT
                    | ENABLE_MOUSE_INPUT
                    | ENABLE_QUICK_EDIT_MODE))
                | ENABLE_EXTENDED_FLAGS;
            if SetConsoleMode(input, raw) == 0 {
                return None;
            }
            Some(RawConsole {
                input,
                output,
                original_input_mode: in_mode,
                decoder: KeyDecoder::new(),
                queue: VecDeque::new(),
            })
        }
    }

    pub fn width(&self) -> usize {
        self.info()
            .map(|i| (i.window.right - i.window.left + 1) as i32)
            .filter(|w| *w > 0)
            .map(|w| w as usize)
            .unwrap_or(80)
    }

    fn info(&self) -> Option<ConsoleScreenBufferInfo> {
        unsafe {
            let mut info = MaybeUninit::<ConsoleScreenBufferInfo>::zeroed();
            if GetConsoleScreenBufferInfo(self.output, info.as_mut_ptr()) == 0 {
                None
            } else {
                Some(info.assume_init())
            }
        }
    }

    pub fn cursor_position(&self) -> Option<(i16, i16)> {
        self.info().map(|i| (i.cursor_position.x, i.cursor_position.y))
    }

    pub fn set_cursor(&self, x: i16, y: i16) {
        unsafe {
            SetConsoleCursorPosition(self.output, Coord { x, y });
        }
    }

    
    pub fn clear_rows(&self, top: i16, count: i16, width: usize) {
        if count <= 0 || width == 0 {
            return;
        }
        let mut written = 0u32;
        for row in 0..count {
            unsafe {
                FillConsoleOutputCharacterW(
                    self.output,
                    b' ' as u16,
                    width as u32,
                    Coord { x: 0, y: top + row },
                    &mut written,
                );
            }
        }
    }

    pub fn read_key(&mut self) -> Option<Key> {
        loop {
            if let Some(k) = self.queue.pop_front() {
                return Some(k);
            }
            let mut rec = MaybeUninit::<InputRecord>::zeroed();
            let mut read = 0u32;
            let ok = unsafe { ReadConsoleInputW(self.input, rec.as_mut_ptr(), 1, &mut read) };
            if ok == 0 || read == 0 {
                return None;
            }
            let rec = unsafe { rec.assume_init() };
            if rec.event_type != KEY_EVENT {
                continue;
            }
            let ev = unsafe { rec.event.key };
            if ev.key_down == 0 {
                continue;
            }
            let repeat = (ev.repeat_count as usize).clamp(1, 64);
            if let Some(key) = self.decoder.translate(&ev) {
                for _ in 0..repeat {
                    self.queue.push_back(key);
                }
            }
        }
    }
}

impl Drop for RawConsole {
    fn drop(&mut self) {
        unsafe {
            SetConsoleMode(self.input, self.original_input_mode);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(vk: u16, ch: u16, state: u32) -> KeyEventRecord {
        KeyEventRecord {
            key_down: 1,
            repeat_count: 1,
            virtual_key_code: vk,
            virtual_scan_code: 0,
            unicode_char: ch,
            control_key_state: state,
        }
    }

    #[test]
    fn decodes_printable_ascii() {
        let mut d = KeyDecoder::new();
        assert_eq!(d.translate(&ev(b'A' as u16, b'A' as u16, 0)), Some(Key::Char('A')));
        assert_eq!(d.translate(&ev(b' ' as u16, b' ' as u16, 0)), Some(Key::Char(' ')));
        
        assert_eq!(d.translate(&ev(b'2' as u16, b'@' as u16, SHIFT_PRESSED)), Some(Key::Char('@')));
    }

    #[test]
    fn modified_enter_adds_line_inside_same_frame() {
        let mut d = KeyDecoder::new();
        assert_eq!(d.translate(&ev(VK_RETURN, b'\r' as u16, 0)), Some(Key::Enter));
        assert_eq!(d.translate(&ev(VK_RETURN, b'\r' as u16, SHIFT_PRESSED)), Some(Key::Newline));
        assert_eq!(d.translate(&ev(VK_RETURN, b'\r' as u16, LEFT_CTRL_PRESSED)), Some(Key::Newline));
        assert_eq!(d.translate(&ev(VK_RETURN, b'\r' as u16, LEFT_ALT_PRESSED)), Some(Key::Newline));
    }

    #[test]
    fn decodes_navigation_and_editing_keys() {
        let mut d = KeyDecoder::new();
        assert_eq!(d.translate(&ev(VK_RETURN, b'\r' as u16, 0)), Some(Key::Enter));
        assert_eq!(d.translate(&ev(VK_BACK, 0x08, 0)), Some(Key::Backspace));
        assert_eq!(d.translate(&ev(VK_DELETE, 0, 0)), Some(Key::Delete));
        assert_eq!(d.translate(&ev(VK_LEFT, 0, 0)), Some(Key::Left));
        assert_eq!(d.translate(&ev(VK_RIGHT, 0, 0)), Some(Key::Right));
        assert_eq!(d.translate(&ev(VK_UP, 0, 0)), Some(Key::Up));
        assert_eq!(d.translate(&ev(VK_DOWN, 0, 0)), Some(Key::Down));
        assert_eq!(d.translate(&ev(VK_HOME, 0, 0)), Some(Key::Home));
        assert_eq!(d.translate(&ev(VK_END, 0, 0)), Some(Key::End));
        assert_eq!(d.translate(&ev(VK_ESCAPE, 0x1B, 0)), Some(Key::Escape));
    }

    #[test]
    fn ctrl_and_alt_combinations() {
        let mut d = KeyDecoder::new();
        assert_eq!(d.translate(&ev(b'C' as u16, 3, LEFT_CTRL_PRESSED)), Some(Key::CtrlC));
        assert_eq!(d.translate(&ev(b'Z' as u16, 26, LEFT_CTRL_PRESSED)), Some(Key::Eof));
        assert_eq!(d.translate(&ev(b'A' as u16, 1, LEFT_CTRL_PRESSED)), None);
        assert_eq!(d.translate(&ev(b'V' as u16, 22, LEFT_CTRL_PRESSED)), None);
        assert_eq!(d.translate(&ev(0x12, 0, LEFT_ALT_PRESSED)), None);
        assert_eq!(d.translate(&ev(VK_TAB, b'\t' as u16, 0)), None);
        
        assert_eq!(
            d.translate(&ev(b'Q' as u16, b'@' as u16, RIGHT_ALT_PRESSED | LEFT_CTRL_PRESSED)),
            Some(Key::Char('@'))
        );
    }

    #[test]
    fn decodes_utf16_surrogate_pair() {
        let mut d = KeyDecoder::new();
        assert_eq!(d.translate(&ev(0, 0xD83D, 0)), None);
        assert_eq!(d.translate(&ev(0, 0xDE00, 0)), Some(Key::Char('\u{1F600}')));
        
        assert_eq!(d.translate(&ev(0, 0x00E9, 0)), Some(Key::Char('é')));
    }
}
