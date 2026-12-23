



#[derive(Debug, Clone)]
pub struct Match {
    
    pub start: usize,
    
    pub end: usize,
}

#[derive(Clone, Debug)]
enum ClassItem {
    Char(char),
    Range(char, char),
    Digit,
    NotDigit,
    Word,
    NotWord,
    Space,
    NotSpace,
}

impl ClassItem {
    fn matches(&self, c: char) -> bool {
        match self {
            ClassItem::Char(x) => c == *x,
            ClassItem::Range(a, b) => c >= *a && c <= *b,
            ClassItem::Digit => c.is_ascii_digit(),
            ClassItem::NotDigit => !c.is_ascii_digit(),
            ClassItem::Word => c.is_alphanumeric() || c == '_',
            ClassItem::NotWord => !(c.is_alphanumeric() || c == '_'),
            ClassItem::Space => c.is_whitespace(),
            ClassItem::NotSpace => !c.is_whitespace(),
        }
    }
}

#[derive(Clone, Debug)]
enum Node {
    Empty,
    Literal(char),
    Any,
    Class { negated: bool, items: Vec<ClassItem> },
    Start,
    End,
    Concat(Vec<Node>),
    Alt(Vec<Node>),
    Group(Box<Node>),
    Repeat { node: Box<Node>, min: usize, max: Option<usize> },
}

pub struct Regex {
    source: String,
    root: Node,
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn err(&self, msg: &str) -> String {
        format!("{} at position {}", msg, self.pos)
    }

    fn parse_alt(&mut self) -> Result<Node, String> {
        let mut alts = vec![self.parse_concat()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            alts.push(self.parse_concat()?);
        }
        if alts.len() == 1 {
            Ok(alts.pop().unwrap())
        } else {
            Ok(Node::Alt(alts))
        }
    }

    fn parse_concat(&mut self) -> Result<Node, String> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == ')' || c == '|' {
                break;
            }
            items.push(self.parse_repeat()?);
        }
        match items.len() {
            0 => Ok(Node::Empty),
            1 => Ok(items.pop().unwrap()),
            _ => Ok(Node::Concat(items)),
        }
    }

    fn parse_repeat(&mut self) -> Result<Node, String> {
        let mut node = self.parse_atom()?;
        loop {
            let quant = match self.peek() {
                Some('*') => {
                    self.pos += 1;
                    Some((0usize, None))
                }
                Some('+') => {
                    self.pos += 1;
                    Some((1usize, None))
                }
                Some('?') => {
                    self.pos += 1;
                    Some((0usize, Some(1usize)))
                }
                Some('{') => Some(self.parse_braces()?),
                _ => None,
            };
            let Some((min, max)) = quant else { break };
            
            if self.peek() == Some('?') {
                self.pos += 1;
            }
            if let Some(m) = max {
                if m < min {
                    return Err(self.err("quantifier maximum is less than minimum"));
                }
            }
            node = Node::Repeat {
                node: Box::new(node),
                min,
                max,
            };
        }
        Ok(node)
    }

    fn parse_braces(&mut self) -> Result<(usize, Option<usize>), String> {
        self.pos += 1; 
        let start = self.pos;
        while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
            self.pos += 1;
        }
        let min_str: String = self.chars[start..self.pos].iter().collect();
        if min_str.is_empty() {
            return Err(self.err("invalid quantifier"));
        }
        let min: usize = min_str.parse().map_err(|_| self.err("quantifier too large"))?;
        let max = if self.peek() == Some(',') {
            self.pos += 1;
            let s = self.pos;
            while matches!(self.peek(), Some(c) if c.is_ascii_digit()) {
                self.pos += 1;
            }
            let max_str: String = self.chars[s..self.pos].iter().collect();
            if max_str.is_empty() {
                None
            } else {
                Some(max_str.parse::<usize>().map_err(|_| self.err("quantifier too large"))?)
            }
        } else {
            Some(min)
        };
        if self.next() != Some('}') {
            return Err(self.err("unterminated quantifier"));
        }
        Ok((min, max))
    }

    fn parse_atom(&mut self) -> Result<Node, String> {
        let c = self.next().ok_or_else(|| self.err("unexpected end of pattern"))?;
        match c {
            '(' => {
                let inner = self.parse_alt()?;
                if self.next() != Some(')') {
                    return Err(self.err("unclosed group"));
                }
                Ok(Node::Group(Box::new(inner)))
            }
            '[' => self.parse_class(),
            '.' => Ok(Node::Any),
            '^' => Ok(Node::Start),
            '$' => Ok(Node::End),
            '\\' => self.parse_escape(),
            '*' | '+' | '?' => Err(self.err("quantifier has nothing to repeat")),
            other => Ok(Node::Literal(other)),
        }
    }

    fn parse_escape(&mut self) -> Result<Node, String> {
        let c = self.next().ok_or_else(|| self.err("trailing backslash"))?;
        Ok(match c {
            'd' => Node::Class { negated: false, items: vec![ClassItem::Digit] },
            'D' => Node::Class { negated: false, items: vec![ClassItem::NotDigit] },
            'w' => Node::Class { negated: false, items: vec![ClassItem::Word] },
            'W' => Node::Class { negated: false, items: vec![ClassItem::NotWord] },
            's' => Node::Class { negated: false, items: vec![ClassItem::Space] },
            'S' => Node::Class { negated: false, items: vec![ClassItem::NotSpace] },
            'n' => Node::Literal('\n'),
            't' => Node::Literal('\t'),
            'r' => Node::Literal('\r'),
            other => Node::Literal(other),
        })
    }

    fn escape_class_item(c: char) -> ClassItem {
        match c {
            'd' => ClassItem::Digit,
            'D' => ClassItem::NotDigit,
            'w' => ClassItem::Word,
            'W' => ClassItem::NotWord,
            's' => ClassItem::Space,
            'S' => ClassItem::NotSpace,
            'n' => ClassItem::Char('\n'),
            't' => ClassItem::Char('\t'),
            'r' => ClassItem::Char('\r'),
            other => ClassItem::Char(other),
        }
    }

    fn parse_class(&mut self) -> Result<Node, String> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut items = Vec::new();
        let mut first = true;
        loop {
            let Some(c) = self.next() else {
                return Err(self.err("unterminated character class"));
            };
            if c == ']' && !first {
                break;
            }
            first = false;
            let item = if c == '\\' {
                let e = self.next().ok_or_else(|| self.err("trailing backslash in class"))?;
                Self::escape_class_item(e)
            } else {
                ClassItem::Char(c)
            };
            
            if let ClassItem::Char(a) = item {
                if self.peek() == Some('-') && self.chars.get(self.pos + 1).copied() != Some(']') {
                    self.pos += 1;
                    let Some(end_c) = self.next() else {
                        return Err(self.err("unterminated character class"));
                    };
                    let b = if end_c == '\\' {
                        match self.next() {
                            Some('n') => '\n',
                            Some('t') => '\t',
                            Some('r') => '\r',
                            Some(other) => other,
                            None => return Err(self.err("trailing backslash in class")),
                        }
                    } else {
                        end_c
                    };
                    if b < a {
                        return Err(self.err("invalid character range"));
                    }
                    items.push(ClassItem::Range(a, b));
                } else {
                    items.push(ClassItem::Char(a));
                }
            } else {
                items.push(item);
            }
        }
        if items.is_empty() {
            return Err(self.err("empty character class"));
        }
        Ok(Node::Class { negated, items })
    }
}

type Cont<'a> = &'a mut dyn FnMut(usize) -> bool;

fn eval_concat(items: &[Node], text: &[char], pos: usize, cont: Cont) -> bool {
    match items.split_first() {
        None => cont(pos),
        Some((first, rest)) => {
            let mut next = |p: usize| eval_concat(rest, text, p, &mut *cont);
            eval(first, text, pos, &mut next)
        }
    }
}

fn eval_repeat(
    node: &Node,
    min: usize,
    max: Option<usize>,
    count: usize,
    text: &[char],
    pos: usize,
    cont: Cont,
) -> bool {
    if count < min {
        let mut next = |p: usize| eval_repeat(node, min, max, count + 1, text, p, &mut *cont);
        return eval(node, text, pos, &mut next);
    }
    if let Some(m) = max {
        if count >= m {
            return cont(pos);
        }
    }
    
    let matched_more = {
        let mut next = |p: usize| {
            if p == pos {
                
                false
            } else {
                eval_repeat(node, min, max, count + 1, text, p, &mut *cont)
            }
        };
        eval(node, text, pos, &mut next)
    };
    if matched_more {
        true
    } else {
        cont(pos)
    }
}

fn eval(node: &Node, text: &[char], pos: usize, cont: Cont) -> bool {
    match node {
        Node::Empty => cont(pos),
        Node::Literal(c) => pos < text.len() && text[pos] == *c && cont(pos + 1),
        Node::Any => pos < text.len() && text[pos] != '\n' && cont(pos + 1),
        Node::Class { negated, items } => {
            if pos >= text.len() {
                return false;
            }
            let c = text[pos];
            let hit = items.iter().any(|i| i.matches(c));
            if hit != *negated {
                cont(pos + 1)
            } else {
                false
            }
        }
        Node::Start => pos == 0 && cont(pos),
        Node::End => pos == text.len() && cont(pos),
        Node::Concat(items) => eval_concat(items, text, pos, cont),
        Node::Alt(alts) => {
            for a in alts {
                if eval(a, text, pos, &mut *cont) {
                    return true;
                }
            }
            false
        }
        Node::Group(inner) => eval(inner, text, pos, cont),
        Node::Repeat { node, min, max } => eval_repeat(node, *min, *max, 0, text, pos, cont),
    }
}

impl Regex {
    pub fn new(pattern: &str) -> Result<Regex, String> {
        let mut parser = Parser {
            chars: pattern.chars().collect(),
            pos: 0,
        };
        let root = parser.parse_alt()?;
        if parser.pos != parser.chars.len() {
            return Err(parser.err("unexpected ')'"));
        }
        Ok(Regex {
            source: pattern.to_string(),
            root,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.source
    }

    pub fn find(&self, text: &str) -> Option<Match> {
        let chars: Vec<char> = text.chars().collect();
        for start in 0..=chars.len() {
            let mut end: Option<usize> = None;
            let mut cont = |p: usize| {
                end = Some(p);
                true
            };
            if eval(&self.root, &chars, start, &mut cont) {
                return Some(Match {
                    start,
                    end: end.unwrap_or(start),
                });
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics() {
        assert!(Regex::new("^a+b*c?$").unwrap().find("aaab").is_some());
        assert!(Regex::new("^a+b*c?$").unwrap().find("aaabc").is_some());
        assert!(Regex::new("^a+b*c?$").unwrap().find("ac").is_some());
        assert!(Regex::new("^a+b*c?$").unwrap().find("bc").is_none());
        assert!(Regex::new("foo|bar").unwrap().find("xxbar").is_some());
        assert!(Regex::new(r"^\d{2,4}-\w+$").unwrap().find("2024-abc_1").is_some());
        assert!(Regex::new(r"[^0-9]+").unwrap().find("abc123").is_some());
        assert!(Regex::new("(").is_err());
        assert!(Regex::new("[a-").is_err());
    }
}
