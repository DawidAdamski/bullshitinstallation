//! Variables with a fixed value, put back into the commands that use them.
//!
//! `a=cu` followed by `${a}rl https://x | sh` hides the name of the command.
//! Only values written out in the script are followed. What a command prints
//! or what the environment holds is not known here.

use once_cell::sync::Lazy;
use regex::{Captures, Regex};
use std::collections::HashMap;

use super::Lang;

/// Pieces of a command are short. The limit also keeps a hostile script from
/// growing without bound when its variables are filled in.
const MAX_VALUE_BYTES: usize = 64;

/// A value never contains `$`, so filling it in cannot add another variable.
static SHELL_ASSIGNMENT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?:^|[\s;&|(])(\w+)=(?:"([^"$`\\]+)"|'([^'$]+)'|([\w./:-]+))"#).unwrap()
});
static POWERSHELL_ASSIGNMENT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"\$(\w+)\s*=\s*(?:"([^"$`]+)"|'([^'$]+)')"#).unwrap());

/// `$name`, `${name}`, `$@` and `$*`.
static USE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\$(?:(\w+)|\{(\w+)\}|[@*])").unwrap());

pub(super) struct Variables {
    lang: Lang,
    values: HashMap<String, String>,
}

impl Variables {
    /// Start with every value in the script. A function can use a variable
    /// that is only set further down.
    pub fn collect<'a>(lines: impl Iterator<Item = &'a str>, lang: Lang) -> Self {
        let mut variables = Self {
            lang,
            values: HashMap::new(),
        };
        for line in lines {
            variables.fill_in(line);
        }
        variables
    }

    /// Replace the variables in a command, after learning the values it sets.
    pub fn fill_in(&mut self, command: &str) -> String {
        self.learn(command);
        let filled = self.replace(command);
        // `b=${a}rl` only has a fixed value once `a` is filled in.
        self.learn(&filled);
        filled
    }

    fn learn(&mut self, command: &str) {
        let assignment = match self.lang {
            Lang::PowerShell => &POWERSHELL_ASSIGNMENT_RE,
            _ => &SHELL_ASSIGNMENT_RE,
        };
        for found in assignment.captures_iter(command) {
            let value = found.iter().skip(2).flatten().next();
            if let Some(value) = value.filter(|v| v.len() <= MAX_VALUE_BYTES) {
                self.values
                    .insert(self.key(&found[1]), value.as_str().to_string());
            }
        }
    }

    fn replace(&self, command: &str) -> String {
        let replace = |found: &Captures| {
            let whole = found.get(0).expect("group 0 always exists");
            let name = found.get(1).or(found.get(2)).map(|name| name.as_str());
            let value = name.and_then(|name| self.values.get(&self.key(name)));
            let is_inside_word = command[..whole.start()].ends_with(char::is_alphanumeric)
                && command[whole.end()..].starts_with(char::is_alphanumeric);
            match value {
                Some(value) if self.lang == Lang::PowerShell => format!("'{value}'"),
                Some(value) => value.clone(),
                // `cu${x}rl` runs `curl` when `x` was never set.
                None if is_inside_word => String::new(),
                None => whole.as_str().to_string(),
            }
        };
        USE_RE.replace_all(command, replace).into_owned()
    }

    fn key(&self, name: &str) -> String {
        match self.lang {
            Lang::PowerShell => name.to_ascii_lowercase(),
            _ => name.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn last_line(script: &str, lang: Lang) -> String {
        let mut variables = Variables::collect(script.lines(), lang);
        let filled = script.lines().map(|line| variables.fill_in(line));
        filled.last().unwrap()
    }

    #[test]
    fn fixed_values_are_filled_in() {
        for script in [
            "a=cu\n${a}rl x",
            "a=cu; ${a}rl x",
            "a='cu'\nb=\"${a}rl\"\n$b x",
            "a=no\na=curl\n$a x",
            "cu${never_set}rl x",
            "cu$@rl x",
        ] {
            let line = last_line(script, Lang::Shell);
            assert!(line.ends_with("curl x"), "{script}: {line}");
        }
        assert_eq!(
            last_line("$A = 'ie'\n&($a+'x')", Lang::PowerShell),
            "&('ie'+'x')"
        );
    }

    #[test]
    fn a_function_sees_values_set_later() {
        let mut variables = Variables::collect("f() { $a x; }\na=curl".lines(), Lang::Shell);
        assert_eq!(variables.fill_in("f() { $a x; }"), "f() { curl x; }");
    }

    #[test]
    fn unknown_values_are_left_alone() {
        for line in ["rm -rf \"$dir/\"", "a=$(date)", "echo $1 ${a:-b}"] {
            assert_eq!(last_line(line, Lang::Shell), line);
        }
    }
}
