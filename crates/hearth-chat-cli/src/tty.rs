//! The passcode, from the person at the terminal (`/dev/tty`, echo off) or from a descriptor or a 0600 file the caller
//! names -- never from the command line, never into a log.
//!
//! A NEW passcode (0.2.0, the strict rule): **four words Hearth generates** (the core's `generate_passcode_words`, the
//! same function the apps and the browser call), shown once and typed back once; or, by choice, exactly 10 animals of
//! the **animal grid** (the 24 animals listed with a numbering shuffled every time, typed as their numbers, unechoed),
//! or a strong passphrase of your own. No PIN. An existing store of an older kind still unlocks with its own kind.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::Path;

use hearth_chat_store::{Passcode, PasscodeKind, Rules, ANIMALS};
use zeroize::{Zeroize, Zeroizing};

pub type Res<T> = Result<T, String>;

// ---- a passcode handed in by a program ----------------------------------------------------------------------------------

/// One line `words:WORD WORD WORD WORD` (any case, spaces or hyphens), `animals:NAME,NAME,...` or `passphrase:TEXT`
/// (and `pin:DIGITS` for a store of the alpha). `rules`: [`Rules::strict`] to make a passcode,
/// [`Rules::open_existing`] to open a store.
pub fn parse_line(line: &str, rules: &Rules) -> Res<Passcode> {
    let line = line.trim_end_matches(['\n', '\r']);
    let (kind, value) =
        line.split_once(':').ok_or("the passcode is one line: words:FOUR WORDS, animals:NAME,NAME,... or passphrase:TEXT")?;
    let kind = PasscodeKind::parse(kind).ok_or("the passcode's kind is words, animals or passphrase")?;
    Passcode::parse(kind, value, rules).map_err(|e| e.to_string())
}

/// Read the first line of descriptor `fd` (closed afterwards).
pub fn from_fd(fd: i32, rules: &Rules) -> Res<Passcode> {
    if fd < 0 {
        return Err("--passcode-fd: not a descriptor".into());
    }
    // SAFETY: the caller hands the descriptor over to this program for this one read (as gpg --passphrase-fd)
    let f = unsafe { File::from_raw_fd(fd) };
    let mut line = Zeroizing::new(String::new());
    BufReader::new(f).read_line(&mut line).map_err(|e| format!("--passcode-fd {fd}: {e}"))?;
    parse_line(&line, rules)
}

/// Read the first line of a file that only its owner may read (0600 or stricter, refused otherwise).
pub fn from_file(path: &Path, rules: &Rules) -> Res<Passcode> {
    private_file(path)?;
    let mut text = Zeroizing::new(String::new());
    File::open(path).and_then(|mut f| f.read_to_string(&mut text)).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_line(text.lines().next().unwrap_or(""), rules)
}

/// A secret file must be the caller's own and readable by nobody else.
pub fn private_file(path: &Path) -> Res<()> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if m.mode() & 0o077 != 0 {
        return Err(format!("{} can be read by others (mode {:o}): chmod 600 it first", path.display(), m.mode() & 0o777));
    }
    // SAFETY: getuid cannot fail
    if m.uid() != unsafe { libc::getuid() } {
        return Err(format!("{} belongs to another user", path.display()));
    }
    Ok(())
}

// ---- the terminal ---------------------------------------------------------------------------------------------------------

static mut SAVED: Option<libc::termios> = None;
static mut SAVED_FD: i32 = -1;

extern "C" fn restore_and_exit(_sig: libc::c_int) {
    // async-signal-safe: tcsetattr, write, _exit
    // SAFETY: SAVED/SAVED_FD are written before the handler is installed and only read here
    unsafe {
        let fd = SAVED_FD;
        if let Some(t) = (*std::ptr::addr_of!(SAVED)).as_ref() {
            libc::tcsetattr(fd, libc::TCSANOW, t);
        }
        let nl = b"\n";
        libc::write(fd, nl.as_ptr() as *const libc::c_void, 1);
        libc::_exit(130);
    }
}

pub struct Tty {
    f: File,
}

impl Tty {
    /// The controlling terminal, or None (a script, a pipe, cron).
    pub fn open() -> Option<Tty> {
        std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").ok().map(|f| Tty { f })
    }

    pub fn say(&mut self, text: &str) {
        let _ = self.f.write_all(text.as_bytes());
        let _ = self.f.flush();
    }

    /// One line typed with the echo off (Ctrl-C restores the terminal before the program ends).
    pub fn secret(&mut self, prompt: &str) -> Res<Zeroizing<String>> {
        self.say(prompt);
        let fd = self.f.as_raw_fd();
        // SAFETY: plain termios calls on our own descriptor; the old settings are put back below and by the handler
        let old = unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut t) != 0 {
                return Err("the terminal's settings cannot be read".into());
            }
            SAVED = Some(t);
            SAVED_FD = fd;
            libc::signal(libc::SIGINT, restore_and_exit as *const () as libc::sighandler_t);
            libc::signal(libc::SIGTERM, restore_and_exit as *const () as libc::sighandler_t);
            let mut quiet = t;
            quiet.c_lflag &= !(libc::ECHO | libc::ECHONL);
            libc::tcsetattr(fd, libc::TCSANOW, &quiet);
            t
        };
        let mut line = Zeroizing::new(Vec::new());
        let mut byte = [0u8; 1];
        let r = loop {
            match (&self.f).read(&mut byte) {
                Ok(0) => break Err("the terminal closed".to_string()),
                Ok(_) if byte[0] == b'\n' || byte[0] == b'\r' => break Ok(()),
                Ok(_) => line.push(byte[0]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(e.to_string()),
            }
        };
        // SAFETY: as above
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, &old);
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::signal(libc::SIGTERM, libc::SIG_DFL);
        }
        self.say("\n");
        r?;
        let s = String::from_utf8(line.to_vec()).map_err(|_| "the input is not UTF-8".to_string())?;
        Ok(Zeroizing::new(s))
    }

    /// One line typed with the echo on (a menu choice).
    pub fn line(&mut self, prompt: &str) -> Res<String> {
        self.say(prompt);
        let mut s = String::new();
        BufReader::new(&self.f).read_line(&mut s).map_err(|e| e.to_string())?;
        Ok(s.trim().to_string())
    }

    /// The passcode of the kind the store was made with (opening it: no rule but the canonical form).
    pub fn passcode(&mut self, kind: PasscodeKind) -> Res<Passcode> {
        let rules = Rules::open_existing();
        match kind {
            PasscodeKind::Words => {
                let p = self.secret("Your four words (not shown): ")?;
                Passcode::parse(PasscodeKind::Words, &p, &rules).map_err(|e| e.to_string())
            }
            PasscodeKind::Pin => {
                let p = self.secret("Chat PIN: ")?;
                Passcode::parse(PasscodeKind::Pin, p.trim(), &rules).map_err(|e| e.to_string())
            }
            PasscodeKind::Passphrase => {
                let p = self.secret("Chat passphrase: ")?;
                Passcode::parse(PasscodeKind::Passphrase, &p, &rules).map_err(|e| e.to_string())
            }
            PasscodeKind::Animals => {
                let picks = self.animals("Your animals, in order")?;
                Passcode::parse(PasscodeKind::Animals, &picks, &rules).map_err(|e| e.to_string())
            }
        }
    }

    /// The animal grid on a terminal: the 24 names numbered in a fresh random order, the picks typed as numbers.
    /// Answers the names, comma-separated (the store's canonical text).
    pub fn animals(&mut self, title: &str) -> Res<Zeroizing<String>> {
        let order = shuffled(ANIMALS.len())?;
        let mut grid =
            format!("{title}: type the NUMBERS of 10 animals, in your order, separated by spaces.\nThe numbering is new every time.\n\n");
        let rows = order.len().div_ceil(4);
        for r in 0..rows {
            for c in 0..4 {
                let i = c * rows + r;
                if let Some(&a) = order.get(i) {
                    grid.push_str(&format!("  {:>2}  {:<16}", i + 1, ANIMALS[a].replace('-', " ")));
                }
            }
            grid.push('\n');
        }
        grid.push('\n');
        self.say(&grid);
        let typed = self.secret("Numbers (not shown): ")?;
        // the grid scrolls away: a few blank lines between it and the next prompt
        self.say(&"\n".repeat(3));
        let mut names: Vec<&str> = vec![];
        for w in typed.split(|c: char| c.is_whitespace() || c == ',') {
            if w.is_empty() {
                continue;
            }
            let n: usize = w.parse().map_err(|_| "type the animals' numbers, e.g. 4 17 2 9 23 11 6".to_string())?;
            let a = order.get(n.wrapping_sub(1)).ok_or_else(|| format!("there are 24 animals: {n} is not one of the numbers"))?;
            if names.contains(&ANIMALS[*a]) {
                return Err("each animal at most once".into());
            }
            names.push(ANIMALS[*a]);
        }
        Ok(Zeroizing::new(names.join(",")))
    }

    /// A new passcode, the strict rule: four words Hearth generates, shown once, typed back once. `animals` and
    /// `passphrase` are there by name for the person who wants them; the words are the default (Enter).
    pub fn new_passcode(&mut self) -> Res<Passcode> {
        let rules = Rules::strict();
        self.say(
            "Your chat key.\n\
             It encrypts the messages kept on this device (with a secret only this device has), and it is the only key\n\
             to your chats: Hearth cannot reset it, and nobody can read your chats without it.\n\
             Press Enter for four words Hearth makes for you (recommended), or type `animals` (10 animals from a grid)\n\
             or `passphrase` (your own, a strong one).\n",
        );
        let kind = match self.line("Kind [words]: ")?.as_str() {
            "" | "words" => PasscodeKind::Words,
            "passphrase" => PasscodeKind::Passphrase,
            "animals" => PasscodeKind::Animals,
            _ => return Err("choose words, animals or passphrase".into()),
        };
        if kind == PasscodeKind::Words {
            let mut words = hearth_chat_store::words::generate_passcode_words().map_err(|e| e.to_string())?;
            let shown = Zeroizing::new(words.join("  "));
            self.say(&format!(
                "\nThese four words are the only key to your chats. Hearth cannot reset them.\n\n    {}\n\n\
                 Write them down or save them in your password manager. Hearth keeps them nowhere.\n",
                *shown
            ));
            self.line("Press Enter when you have saved them. ")?;
            // the words scroll away before they are typed back
            self.say(&"\n".repeat(40));
            for _ in 0..3 {
                let again = self.secret("Type them once, to make sure you have them (not shown): ")?;
                match hearth_chat_store::words::normalize_words(&again) {
                    Ok(c) if c == words.join(" ") => {
                        let p = Passcode::words(&c, &rules).map_err(|e| e.to_string())?;
                        self.say(&format!("Chat is ready ({:.0} bits of guessing).\n", p.bits()));
                        words.iter_mut().for_each(|w| w.zeroize());
                        return Ok(p);
                    }
                    Ok(_) => self.say("Those are not the same words. Look again.\n"),
                    Err(e) => self.say(&format!("{e}\n")),
                }
            }
            return Err("no passcode set".into());
        }
        for _ in 0..3 {
            let (a, b) = match kind {
                PasscodeKind::Passphrase => (self.secret("New passphrase: ")?, self.secret("The same passphrase again: ")?),
                _ => (self.animals("Pick your animals")?, self.animals("The same animals again (new numbers)")?),
            };
            if a.trim() != b.trim() {
                self.say("They differ. Once more.\n");
                continue;
            }
            match Passcode::parse(kind, a.trim(), &rules) {
                Ok(p) => {
                    self.say(&format!("Passcode set ({:.0} bits of guessing).\n", p.bits()));
                    return Ok(p);
                }
                Err(e) => self.say(&format!("{e}. Once more.\n")),
            }
        }
        Err("no passcode set".into())
    }
}

/// 0..n in a random order (Fisher-Yates over the kernel's randomness).
pub fn shuffled(n: usize) -> Res<Vec<usize>> {
    let mut v: Vec<usize> = (0..n).collect();
    let mut rnd = vec![0u8; n * 4];
    File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut rnd)).map_err(|e| format!("/dev/urandom: {e}"))?;
    for i in (1..n).rev() {
        let r = u32::from_le_bytes([rnd[i * 4], rnd[i * 4 + 1], rnd[i * 4 + 2], rnd[i * 4 + 3]]) as u64;
        // bias of at most n / 2^32: none worth the name for 24 entries
        let j = (r % (i as u64 + 1)) as usize;
        v.swap(i, j);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shuffle_is_a_permutation() {
        let mut v = shuffled(24).unwrap();
        v.sort();
        assert_eq!(v, (0..24).collect::<Vec<_>>());
    }

    #[test]
    fn lines_of_each_kind() {
        let (strict, open) = (Rules::strict(), Rules::open_existing());
        assert_eq!(parse_line("words:Abacus-zoning hurry mango\n", &strict).unwrap().kind(), PasscodeKind::Words);
        assert_eq!(parse_line("passphrase:correct horse battery staple", &strict).unwrap().kind(), PasscodeKind::Passphrase);
        assert_eq!(
            parse_line("animals:dog,cat,owl,frog,lion,ant,turkey,marmot,camel-spider,octopus", &strict).unwrap().kind(),
            PasscodeKind::Animals
        );
        assert!(parse_line("pin:402917\n", &strict).is_err(), "no PIN to make a passcode");
        assert!(parse_line("words:abacus zoning hurry", &strict).is_err(), "three words");
        assert!(parse_line("animals:dog,cat,owl,frog,lion,ant,turkey", &strict).is_err(), "7 animals");
        assert_eq!(parse_line("pin:402917\n", &open).unwrap().kind(), PasscodeKind::Pin, "an alpha store still opens by its PIN");
        assert!(parse_line("402917", &strict).is_err(), "no kind");
    }
}
