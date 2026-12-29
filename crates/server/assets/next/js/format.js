// Formatted command display (#844): display-only layout of the
// exact argv (#849). Copy never reads this — copy is the
// shell-quoted argv from shell.js (#850), and the raw view is
// that same text. Formatting must not lose or reorder any part
// of the command; when a shape is not recognised exactly, this
// returns null and the caller renders the raw quoted line.

import { shellQuoteCommand } from "./shell.js";

/**
 * @typedef {Object} FormattedCommand
 * @property {string | null} preamble deemphasised wrapper text
 *   (shell-quoted argv prefix), null for a plain command
 * @property {string} body script or quoted command, laid out
 *   over lines; every character of the original is present,
 *   only whitespace at statement breaks is re-laid-out
 * @property {{text: string, preamble: boolean}[]} [lines]
 *   full rendering including the outer preamble, present when
 *   nested wrappers (#869) were recognised inside the script:
 *   each wrapper layer's preamble is its own deemphasised
 *   line, bodies indented by nesting depth, one level of
 *   quoting unescaped per layer for display
 */

const SHELLS = new Set(["bash", "sh", "zsh", "dash"]);

/** @param {string} arg @returns {string} */
function basename(arg) {
  const slash = arg.lastIndexOf("/");
  return slash >= 0 ? arg.slice(slash + 1) : arg;
}

/**
 * Recognise a shell wrapper at the head of argv:
 * `[shell, -<flags>c<flags>, script]` with nothing after the
 * script (trailing words would be $0/$1…, whose meaning the
 * layout must not guess at). Exact from argv, never heuristic.
 * @param {string[]} argv
 * @returns {{preamble: string, script: string} | null}
 */
function shellWrapper(argv) {
  // Optional bare `nohup` prefix (#869): `nohup sh -c script`
  // is the same wrapper with a noise word in front.
  const offset = basename(/** @type {string} */ (argv[0])) === "nohup" ? 1 : 0;
  if (argv.length !== offset + 3) return null;
  const shell = /** @type {string} */ (argv[offset]);
  const flags = /** @type {string} */ (argv[offset + 1]);
  const script = /** @type {string} */ (argv[offset + 2]);
  if (!SHELLS.has(basename(shell))) return null;
  if (!/^-[a-z]*c[a-z]*$/.test(flags)) return null;
  return {
    preamble: shellQuoteCommand(argv.slice(0, offset + 2)),
    script,
  };
}

// `docker exec` options this formatter understands exactly.
// Anything else is an unrecognised shape: rendering unformatted
// beats deemphasising the wrong tokens as the container.
const DOCKER_BOOL_SHORT = new Set(["d", "i", "t"]);
const DOCKER_BOOL_LONG = new Set(["--detach", "--interactive", "--tty", "--privileged"]);
const DOCKER_VALUE_SHORT = new Set(["e", "u", "w"]);
const DOCKER_VALUE_LONG = new Set([
  "--env",
  "--user",
  "--workdir",
  "--env-file",
  "--detach-keys",
]);

/**
 * Recognise `docker exec [options] container <inner argv>`.
 * @param {string[]} argv
 * @returns {FormattedCommand | null}
 */
function dockerExec(argv) {
  if (basename(/** @type {string} */ (argv[0])) !== "docker" || argv[1] !== "exec") return null;
  let i = 2;
  for (;;) {
    const arg = argv[i];
    if (arg === undefined) return null;
    if (arg === "--") {
      i += 1;
      break;
    }
    if (!arg.startsWith("-") || arg === "-") break;
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const name = eq >= 0 ? arg.slice(0, eq) : arg;
      if (DOCKER_BOOL_LONG.has(name) && eq < 0) {
        i += 1;
      } else if (DOCKER_VALUE_LONG.has(name)) {
        i += eq >= 0 ? 1 : 2;
      } else {
        return null;
      }
    } else {
      // Short cluster: booleans may combine (-it); a value
      // flag ends the cluster, taking the rest of the token
      // or the next argv element as its value.
      let consumedNext = false;
      let ok = true;
      for (let j = 1; j < arg.length; j += 1) {
        const flag = /** @type {string} */ (arg[j]);
        if (DOCKER_BOOL_SHORT.has(flag)) continue;
        if (DOCKER_VALUE_SHORT.has(flag)) {
          consumedNext = j === arg.length - 1;
          break;
        }
        ok = false;
        break;
      }
      if (!ok) return null;
      i += consumedNext ? 2 : 1;
    }
  }
  const container = argv[i];
  const inner = argv.slice(i + 1);
  if (!container || container.startsWith("-") || inner.length === 0) return null;
  const preamble = shellQuoteCommand(argv.slice(0, i + 1));
  const wrapped = shellWrapper(inner);
  if (wrapped) {
    const fullPreamble = `${preamble} ${wrapped.preamble}`;
    const nested = renderNested(wrapped.script, 1);
    if (nested) {
      return {
        preamble: fullPreamble,
        body: nested.map((l) => l.text).join("\n"),
        lines: [{ text: fullPreamble, preamble: true }, ...nested],
      };
    }
    return {
      preamble: fullPreamble,
      body: formatScript(wrapped.script) ?? wrapped.script,
    };
  }
  // Inner plain command: the docker preamble is still noise,
  // the command itself is exact argv, quoted as copy quotes it.
  return { preamble, body: shellQuoteCommand(inner) };
}

const OPENERS = new Set(["then", "do", "{"]);
const CLOSERS = new Set(["fi", "done", "}"]);

/**
 * Lay a shell script out over lines: breaks after top-level
 * `;`, `&&`, `||`, `|` and background `&`, continuation lines
 * indented, and a block keyword standing alone as a statement
 * (`then`, `do`, `{`, `else`, `fi`, `done`, `}`) indenting
 * what it encloses. Never breaks inside quotes, `$(...)`,
 * `${...}`, backticks or subshells. Returns null — render the
 * script verbatim — for heredocs, `case`, `;;`, or unbalanced
 * quotes/brackets.
 * @param {string} script
 * @returns {string | null}
 */
export function formatScript(script) {
  if (script.includes("\r")) return null;
  /** @type {{text: string, indent: number}[]} */
  const lines = [];
  let current = "";
  let indent = 0;
  let continuation = false;
  // Frames suppressing breaks: ' " ` ( {. A quote frame is
  // pushed wherever the quote starts, so quotes inside $()
  // nest correctly.
  /** @type {string[]} */
  const stack = [];
  let word = ""; // current bare word at top level
  let wordStart = true; // next char begins a word
  let statementStart = true;

  const pushLine = () => {
    const text = current.trim();
    current = "";
    if (text === "") return;
    const bare = text.replace(/;$/, "");
    if (CLOSERS.has(bare) || bare === "else" || bare === "elif") {
      indent = Math.max(0, indent - 1);
    }
    lines.push({ text, indent: indent + (continuation ? 1 : 0) });
    if (OPENERS.has(bare) || bare === "else" || bare === "elif") indent += 1;
  };
  const endWord = () => {
    // `case` bodies use ;; and pattern | — not modelled.
    if (statementStart && word === "case") return false;
    if (word !== "") statementStart = false;
    word = "";
    return true;
  };

  for (let i = 0; i < script.length; i += 1) {
    const ch = /** @type {string} */ (script[i]);
    const next = script[i + 1] ?? "";
    const top = stack[stack.length - 1];

    if (top === "'") {
      current += ch;
      if (ch === "'") stack.pop();
      continue;
    }
    if (ch === "\\" && top !== "'") {
      // Escaped char (or line continuation) is never syntax.
      current += ch + next;
      i += 1;
      wordStart = false;
      continue;
    }
    if (top === '"') {
      current += ch;
      if (ch === '"') stack.pop();
      else if (ch === "$" && (next === "(" || next === "{")) {
        stack.push(next);
        current += next;
        i += 1;
      } else if (ch === "`") stack.push("`");
      continue;
    }
    if (top === "`") {
      current += ch;
      if (ch === "`") stack.pop();
      continue;
    }
    if (top === "(" || top === "{") {
      current += ch;
      if (ch === "'" || ch === '"' || ch === "`") stack.push(ch);
      else if (ch === "$" && (next === "(" || next === "{")) {
        stack.push(next);
        current += next;
        i += 1;
      } else if (ch === "(") stack.push("(");
      else if (ch === ")" && top === "(") stack.pop();
      else if (ch === "}" && top === "{") stack.pop();
      wordStart = false;
      continue;
    }

    // Top level, unquoted.
    if (ch === "'" || ch === '"' || ch === "`") {
      if (!endWord()) return null;
      stack.push(ch);
      current += ch;
      wordStart = false;
      statementStart = false;
      continue;
    }
    if (ch === "$" && (next === "(" || next === "{")) {
      if (!endWord()) return null;
      stack.push(next);
      current += ch + next;
      i += 1;
      wordStart = false;
      statementStart = false;
      continue;
    }
    if (ch === "(") {
      if (!endWord()) return null;
      stack.push("(");
      current += ch;
      wordStart = false;
      statementStart = false;
      continue;
    }
    if (ch === ")") return null; // unbalanced subshell close
    if (ch === "#" && wordStart) {
      // Comment to end of line; keep it verbatim on its line.
      const eol = script.indexOf("\n", i);
      const end = eol < 0 ? script.length : eol;
      current += script.slice(i, end);
      i = end - 1;
      word = "";
      continue;
    }
    if (ch === "<" && next === "<") return null; // heredoc / herestring
    if (ch === "\n") {
      if (!endWord()) return null;
      pushLine();
      continuation = false;
      statementStart = true;
      wordStart = true;
      continue;
    }
    if (ch === ";" || ch === "&" || ch === "|") {
      if (ch === ";" && next === ";") return null; // case terminator
      if (ch === "&" && (script[i - 1] === ">" || script[i - 1] === "<")) {
        current += ch; // >&1 / <&0 redirection, not background
        wordStart = false;
        continue;
      }
      if (ch === "&" && next === ">") {
        if (!endWord()) return null;
        current += "&>"; // redirection, not background
        i += 1;
        wordStart = false;
        statementStart = false;
        continue;
      }
      if (!endWord()) return null;
      let op = ch;
      if ((ch === "&" || ch === "|") && next === ch) {
        op = ch + ch;
        i += 1;
      } else if (ch === "|" && next === "&") {
        op = "|&";
        i += 1;
      }
      current += op;
      pushLine();
      continuation = op !== ";" && op !== "&";
      statementStart = true;
      wordStart = true;
      // Swallow layout whitespace after the break; the
      // separator itself stays at the end of its line.
      while (script[i + 1] === " " || script[i + 1] === "\t") i += 1;
      continue;
    }
    if (ch === " " || ch === "\t") {
      if (!endWord()) return null;
      current += ch;
      wordStart = true;
      continue;
    }
    current += ch;
    if (/[A-Za-z0-9_-]/.test(ch)) word += ch;
    else {
      if (!endWord()) return null;
    }
    wordStart = false;
  }
  if (stack.length > 0) return null;
  if (!endWord()) return null;
  pushLine();
  if (lines.length === 0) return script;
  return lines.map((l) => "  ".repeat(l.indent) + l.text).join("\n");
}

/**
 * Split a script at top-level separators (`;`, `&`, `&&`,
 * `||`, `|`, `|&`, newline), respecting quotes, `$(...)`,
 * `${...}`, backticks and subshells. Returns null for
 * heredocs, `;;`, or unbalanced quoting — the same shapes
 * formatScript refuses.
 * @param {string} script
 * @returns {{text: string, sep: string}[] | null}
 */
function splitTopLevel(script) {
  if (script.includes("\r")) return null;
  /** @type {{text: string, sep: string}[]} */
  const segments = [];
  /** @type {string[]} */
  const stack = [];
  let current = "";
  let wordStart = true;
  for (let i = 0; i < script.length; i += 1) {
    const ch = /** @type {string} */ (script[i]);
    const next = script[i + 1] ?? "";
    const top = stack[stack.length - 1];
    if (top === "'") {
      current += ch;
      if (ch === "'") stack.pop();
      continue;
    }
    if (ch === "\\" && top !== "'") {
      current += ch + next;
      i += 1;
      wordStart = false;
      continue;
    }
    if (top === '"' || top === "`") {
      current += ch;
      if (ch === top) stack.pop();
      else if (top === '"' && ch === "$" && (next === "(" || next === "{")) {
        stack.push(next);
        current += next;
        i += 1;
      } else if (top === '"' && ch === "`") stack.push("`");
      continue;
    }
    if (top === "(" || top === "{") {
      current += ch;
      if (ch === "'" || ch === '"' || ch === "`") stack.push(ch);
      else if (ch === "$" && (next === "(" || next === "{")) {
        stack.push(next);
        current += next;
        i += 1;
      } else if (ch === "(") stack.push("(");
      else if (ch === ")" && top === "(") stack.pop();
      else if (ch === "}" && top === "{") stack.pop();
      wordStart = false;
      continue;
    }
    // Top level, unquoted.
    if (ch === "'" || ch === '"' || ch === "`") {
      stack.push(ch);
      current += ch;
      wordStart = false;
      continue;
    }
    if (ch === "$" && (next === "(" || next === "{")) {
      stack.push(next);
      current += ch + next;
      i += 1;
      wordStart = false;
      continue;
    }
    if (ch === "(") {
      stack.push("(");
      current += ch;
      wordStart = false;
      continue;
    }
    if (ch === ")") return null;
    if (ch === "#" && wordStart) {
      const eol = script.indexOf("\n", i);
      const end = eol < 0 ? script.length : eol;
      current += script.slice(i, end);
      i = end - 1;
      continue;
    }
    if (ch === "<" && next === "<") return null; // heredoc
    if (ch === "\n" || ch === ";" || ch === "&" || ch === "|") {
      if (ch === ";" && next === ";") return null; // case terminator
      if (ch === "&" && next === ">") {
        current += "&>"; // redirection, not background
        i += 1;
        wordStart = false;
        continue;
      }
      if (ch === "&" && (script[i - 1] === ">" || script[i - 1] === "<")) {
        current += ch; // >&1 / <&0
        wordStart = false;
        continue;
      }
      let sep = ch;
      if ((ch === "&" || ch === "|") && next === ch) {
        sep = ch + ch;
        i += 1;
      } else if (ch === "|" && next === "&") {
        sep = "|&";
        i += 1;
      }
      segments.push({ text: current, sep });
      current = "";
      wordStart = true;
      continue;
    }
    current += ch;
    wordStart = ch === " " || ch === "\t";
  }
  if (stack.length > 0) return null;
  segments.push({ text: current, sep: "" });
  return segments;
}

/**
 * Tokenise one statement into shell words plus a trailing
 * redirection suffix. Word values have one level of quoting
 * removed (display only); `literal` is false when a word
 * carries an expansion or glob the layout must not treat as
 * a fixed token. Returns null on unterminated quoting.
 * @param {string} text
 * @returns {{words: {raw: string, value: string, literal: boolean}[],
 *   suffix: string} | null}
 */
function tokenizeStatement(text) {
  /** @type {{raw: string, value: string, literal: boolean}[]} */
  const words = [];
  let i = 0;
  while (i < text.length) {
    while (text[i] === " " || text[i] === "\t") i += 1;
    if (i >= text.length) break;
    const rest = text.slice(i);
    // Redirection or operator: everything from here is suffix.
    if (/^(?:[0-9]*[<>]|&>>?|[&|;()])/.test(rest)) {
      return { words, suffix: rest.trim() };
    }
    let raw = "";
    let value = "";
    let literal = true;
    while (i < text.length) {
      const ch = /** @type {string} */ (text[i]);
      if (" \t<>&|;()".includes(ch)) break;
      if (ch === "'") {
        const end = text.indexOf("'", i + 1);
        if (end < 0) return null;
        raw += text.slice(i, end + 1);
        value += text.slice(i + 1, end);
        i = end + 1;
        continue;
      }
      if (ch === '"') {
        raw += ch;
        i += 1;
        let closed = false;
        while (i < text.length) {
          const c = /** @type {string} */ (text[i]);
          if (c === '"') {
            raw += c;
            i += 1;
            closed = true;
            break;
          }
          if (c === "\\" && i + 1 < text.length) {
            const n = /** @type {string} */ (text[i + 1]);
            raw += c + n;
            // Inside double quotes, backslash only escapes
            // $ ` " \ and newline; before anything else it
            // is a literal backslash.
            value += '"$`\\'.includes(n) ? n : c + n;
            i += 2;
            continue;
          }
          if (c === "$" || c === "`") literal = false;
          raw += c;
          value += c;
          i += 1;
        }
        if (!closed) return null;
        continue;
      }
      if (ch === "\\") {
        if (i + 1 >= text.length) return null;
        raw += text.slice(i, i + 2);
        value += text[i + 1];
        i += 2;
        continue;
      }
      if ("$`*?[".includes(ch)) literal = false;
      raw += ch;
      value += ch;
      i += 1;
    }
    if (raw === "") return null;
    words.push({ raw, value, literal });
  }
  return { words, suffix: "" };
}

/**
 * A suffix after a recognised wrapper must be redirections
 * only (`> log 2>&1`); anything else means the statement is
 * not the shape it looks like.
 * @param {string} suffix
 * @returns {boolean}
 */
function isRedirectionSuffix(suffix) {
  let rest = suffix;
  while (rest !== "") {
    const m =
      /^(?:[0-9]*>&[0-9-]+|[0-9]*<&[0-9-]+|(?:[0-9]*>>?|&>>?|[0-9]*<)\s*(?:'[^']*'|"[^"]*"|[^\s<>&|;]+))\s*/.exec(
        rest,
      );
    if (!m) return false;
    rest = rest.slice(m[0].length);
  }
  return true;
}

/** @param {string} script @param {number} indent
 *  @returns {{text: string, preamble: boolean}[]} */
function plainLines(script, indent) {
  const laid = formatScript(script) ?? script;
  return laid
    .split("\n")
    .map((line) => ({ text: "  ".repeat(indent) + line, preamble: false }));
}

/**
 * Recognise one statement as a nested wrapper — `[nohup]
 * shell -…c… script` or `docker exec [known options]
 * container <wrapper>` — and render it with its preamble
 * deemphasised and its script indented one level, recursing
 * into the script. Null when the statement is not exactly
 * that shape; the caller renders it plainly.
 * @param {string} text statement text, separator removed
 * @param {number} indent
 * @returns {{text: string, preamble: boolean}[] | null}
 */
function wrapperStatement(text, indent) {
  if (indent > 6) return null;
  const tok = tokenizeStatement(text);
  if (!tok || tok.words.length === 0) return null;
  if (!isRedirectionSuffix(tok.suffix)) return null;
  const { words } = tok;
  const values = words.map((w) => w.value);
  /** @type {{text: string, preamble: boolean}[]} */
  let lines;
  const offset = basename(/** @type {string} */ (values[0])) === "nohup" ? 1 : 0;
  if (
    words.length === offset + 3 &&
    SHELLS.has(basename(/** @type {string} */ (values[offset]))) &&
    /^-[a-z]*c[a-z]*$/.test(/** @type {string} */ (values[offset + 1])) &&
    words.slice(0, offset + 2).every((w) => w.literal)
  ) {
    const preamble = words
      .slice(0, offset + 2)
      .map((w) => w.raw)
      .join(" ");
    const script = /** @type {string} */ (values[offset + 2]);
    lines = [
      { text: "  ".repeat(indent) + preamble, preamble: true },
      ...(renderNested(script, indent + 1) ?? plainLines(script, indent + 1)),
    ];
  } else if (basename(/** @type {string} */ (values[0])) === "docker" && values[1] === "exec") {
    // Same known-option contract as dockerExec, over the
    // tokenised statement words.
    let i = 2;
    for (;;) {
      const arg = values[i];
      if (arg === undefined) return null;
      if (arg === "--") {
        i += 1;
        break;
      }
      if (!arg.startsWith("-") || arg === "-") break;
      if (arg.startsWith("--")) {
        const eq = arg.indexOf("=");
        const name = eq >= 0 ? arg.slice(0, eq) : arg;
        if (DOCKER_BOOL_LONG.has(name) && eq < 0) i += 1;
        else if (DOCKER_VALUE_LONG.has(name)) i += eq >= 0 ? 1 : 2;
        else return null;
      } else {
        let consumedNext = false;
        let ok = true;
        for (let j = 1; j < arg.length; j += 1) {
          const flag = /** @type {string} */ (arg[j]);
          if (DOCKER_BOOL_SHORT.has(flag)) continue;
          if (DOCKER_VALUE_SHORT.has(flag)) {
            consumedNext = j === arg.length - 1;
            break;
          }
          ok = false;
          break;
        }
        if (!ok) return null;
        i += consumedNext ? 2 : 1;
      }
    }
    const container = values[i];
    const inner = words.slice(i + 1);
    if (!container || container.startsWith("-") || inner.length === 0) return null;
    if (!words.slice(0, i + 1).every((w) => w.literal)) return null;
    const innerLines = wrapperStatement(inner.map((w) => w.raw).join(" "), indent);
    if (!innerLines) return null; // plain inner command: leave plain
    const dockerPreamble = words
      .slice(0, i + 1)
      .map((w) => w.raw)
      .join(" ");
    const first = /** @type {{text: string, preamble: boolean}} */ (innerLines[0]);
    lines = [
      {
        text: "  ".repeat(indent) + dockerPreamble + " " + first.text.trim(),
        preamble: true,
      },
      ...innerLines.slice(1),
    ];
  } else {
    return null;
  }
  if (tok.suffix !== "") {
    lines.push({ text: "  ".repeat(indent) + tok.suffix, preamble: false });
  }
  return lines;
}

/**
 * Render a script with nested wrappers (#869) expanded:
 * statements split at top-level separators, wrapper
 * statements rendered recursively with indented bodies,
 * plain statements laid out as formatScript lays them out.
 * Returns null when no nested wrapper is present (caller
 * uses the plain layout) or the script is a shape neither
 * layout models (heredoc, case, unbalanced quoting).
 * @param {string} script
 * @param {number} indent base indent for statements
 * @returns {{text: string, preamble: boolean}[] | null}
 */
function renderNested(script, indent) {
  const segments = splitTopLevel(script);
  if (!segments) return null;
  /** @type {{text: string, preamble: boolean}[]} */
  const lines = [];
  let found = false;
  let blockIndent = 0;
  let prevSep = "";
  for (const seg of segments) {
    const text = seg.text.trim();
    if (text === "") {
      prevSep = seg.sep;
      continue;
    }
    if (text === "case" || text.startsWith("case ")) return null;
    const bare = text;
    if (CLOSERS.has(bare) || bare === "else" || bare === "elif") {
      blockIndent = Math.max(0, blockIndent - 1);
    }
    const base = indent + blockIndent;
    const nested = wrapperStatement(text, base);
    /** @type {{text: string, preamble: boolean}[]} */
    let segLines;
    if (nested) {
      found = true;
      segLines = nested;
    } else {
      const laid = formatScript(text);
      if (laid === null) return null;
      const cont = prevSep === "&&" || prevSep === "||" || prevSep === "|" || prevSep === "|&";
      segLines = laid.split("\n").map((line) => ({
        text: "  ".repeat(base + (cont ? 1 : 0)) + line,
        preamble: false,
      }));
    }
    if (seg.sep !== "" && seg.sep !== "\n") {
      const last = /** @type {{text: string, preamble: boolean}} */ (
        segLines[segLines.length - 1]
      );
      last.text += seg.sep === ";" ? ";" : ` ${seg.sep}`;
    }
    lines.push(...segLines);
    if (OPENERS.has(bare) || bare === "else" || bare === "elif") blockIndent += 1;
    prevSep = seg.sep;
  }
  return found ? lines : null;
}

/**
 * Format exact argv for display, or null to render raw.
 * @param {string[]} argv non-empty exact argv
 * @returns {FormattedCommand | null}
 */
export function formatCommand(argv) {
  if (argv.length === 0) return null;
  const docker = dockerExec(argv);
  if (docker) return docker;
  if (basename(/** @type {string} */ (argv[0])) === "docker") return null;
  const wrapped = shellWrapper(argv);
  if (wrapped) {
    const nested = renderNested(wrapped.script, 1);
    if (nested) {
      return {
        preamble: wrapped.preamble,
        body: nested.map((l) => l.text).join("\n"),
        lines: [{ text: wrapped.preamble, preamble: true }, ...nested],
      };
    }
    return {
      preamble: wrapped.preamble,
      body: formatScript(wrapped.script) ?? wrapped.script,
    };
  }
  // A shell-looking argv that is not the exact wrapper shape
  // (extra words after the script, unknown flags) stays raw
  // rather than guessing where the script ends.
  if (SHELLS.has(basename(/** @type {string} */ (argv[0])))) return null;
  if (
    basename(/** @type {string} */ (argv[0])) === "nohup" &&
    argv[1] !== undefined &&
    SHELLS.has(basename(argv[1]))
  ) {
    return null;
  }
  return { preamble: null, body: shellQuoteCommand(argv) };
}
