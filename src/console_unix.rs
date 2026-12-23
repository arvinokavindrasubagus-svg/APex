




use std::collections::VecDeque;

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

pub struct RawConsole {
    queue: VecDeque<Key>,
}

impl RawConsole {
    
    pub fn new() -> Option<RawConsole> {
        None
    }

    pub fn width(&self) -> usize {
        80
    }

    pub fn cursor_position(&self) -> Option<(i16, i16)> {
        None
    }

    pub fn set_cursor(&self, _x: i16, _y: i16) {}

    pub fn clear_rows(&self, _top: i16, _count: i16, _width: usize) {}

    pub fn read_key(&mut self) -> Option<Key> {
        self.queue.pop_front()
    }
}
