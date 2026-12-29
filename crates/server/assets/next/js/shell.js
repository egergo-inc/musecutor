// POSIX shell quoting for copy-command (#850): the copied text
// must reconstruct the exact argv the executor ran, element for
// element, when pasted into bash/sh/zsh. The promise is
// argv-faithful only: cwd, env and elevation are never part of
// the copied text.

/**
 * Elements made only of these characters need no quoting in a
 * POSIX shell: no whitespace, glob, expansion, comment, tilde,
 * or operator characters. Everything else is single-quoted.
 */
const SAFE = /^[A-Za-z0-9_@%+=:,./-]+$/;

/**
 * Quote one argv element. The empty element is `''`; an element
 * containing a single quote closes the quote, escapes the quote,
 * and reopens (`'\''`), the one POSIX-safe spelling.
 * @param {string} arg
 * @returns {string}
 */
export function shellQuoteArg(arg) {
  if (arg === "") return "''";
  if (SAFE.test(arg)) return arg;
  return `'${arg.replaceAll("'", "'\\''")}'`;
}

/**
 * Quote a whole argv as one command line. The first element is
 * quoted when it contains `=`, because a bare `name=value` word
 * in command position is an assignment, not a command name.
 * @param {string[]} argv non-empty exact argv
 * @returns {string}
 */
export function shellQuoteCommand(argv) {
  return argv
    .map((arg, i) =>
      i === 0 && arg.includes("=")
        ? `'${arg.replaceAll("'", "'\\''")}'`
        : shellQuoteArg(arg),
    )
    .join(" ");
}
