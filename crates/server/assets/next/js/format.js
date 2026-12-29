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
  if (argv.length !== 3) return null;
  const shell = /** @type {string} */ (argv[0]);
  const flags = /** @type {string} */ (argv[1]);
  const script = /** @type {string} */ (argv[2]);
  if (!SHELLS.has(basename(shell))) return null;
  if (!/^-[a-z]*c[a-z]*$/.test(flags)) return null;
  return { preamble: shellQuoteCommand([shell, flags]), script };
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
    return {
      preamble: `${preamble} ${wrapped.preamble}`,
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
    return {
      preamble: wrapped.preamble,
      body: formatScript(wrapped.script) ?? wrapped.script,
    };
  }
  // A shell-looking argv that is not the exact wrapper shape
  // (extra words after the script, unknown flags) stays raw
  // rather than guessing where the script ends.
  if (SHELLS.has(basename(/** @type {string} */ (argv[0])))) return null;
  return { preamble: null, body: shellQuoteCommand(argv) };
}
