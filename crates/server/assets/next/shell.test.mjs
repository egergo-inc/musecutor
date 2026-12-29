// Quoting unit tests + POSIX round-trip for copy-command
// (#850). Run by scripts/check-next-ui.sh; not served (only the
// registered asset names in next_ui.rs are).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";

import { shellQuoteArg, shellQuoteCommand } from "./js/shell.js";

test("safe elements stay bare", () => {
  for (const arg of ["bash", "-lc", "/usr/bin/env", "a=b", "x,y:z", "100%", "a+b", "..", "-"]) {
    assert.equal(shellQuoteArg(arg), arg, arg);
  }
});

test("unsafe elements are single-quoted", () => {
  const cases = new Map([
    ["", "''"],
    ["a b", "'a b'"],
    ["it's", "'it'\\''s'"],
    ['say "hi"', "'say \"hi\"'"],
    ["$HOME", "'$HOME'"],
    ["a;b", "'a;b'"],
    ["*", "'*'"],
    ["~user", "'~user'"],
    ["#comment", "'#comment'"],
    ["a\nb", "'a\nb'"],
    ["a\\b", "'a\\b'"],
    ["a|b&c>d", "'a|b&c>d'"],
    ["$(id)", "'$(id)'"],
    ["`id`", "'`id`'"],
  ]);
  for (const [arg, quoted] of cases) {
    assert.equal(shellQuoteArg(arg), quoted, JSON.stringify(arg));
  }
});

test("command line joins quoted elements; argv[0] with = is quoted", () => {
  assert.equal(
    shellQuoteCommand(["bash", "-lc", "cd /srv && docker compose ps; echo done"]),
    "bash -lc 'cd /srv && docker compose ps; echo done'",
  );
  assert.equal(shellQuoteCommand(["A=1", "x"]), "'A=1' x");
  assert.equal(shellQuoteCommand(["echo", ""]), "echo ''");
});

test("round-trip through a POSIX shell yields the identical argv", () => {
  const argvs = [
    ["bash", "-lc", "cd /srv && docker compose ps; echo done"],
    ["echo", "a b", "it's", 'say "hi"', "$HOME", ";", "*", "~user", "#x", "", "a\nb", "a\\b"],
    ["printf", "%s", "$(id)", "`id`", "a|b", "x>y", "a&&b", "a||b", "(sub)", "{a,b}", "a?b", "[abc]"],
    ["A=1", "plain"],
    ["echo", "tab\there", " trailing ", " leading", "'quoted'", "''"],
  ];
  for (const argv of argvs) {
    const line = shellQuoteCommand(argv);
    const run = spawnSync("/bin/sh", ["-c", `set -- ${line}; printf '%s\\0' "$@"`], {
      encoding: "buffer",
    });
    assert.equal(run.status, 0, `${line}: ${run.stderr}`);
    const got = run.stdout.toString("utf8").split("\0");
    assert.equal(got.pop(), "", "trailing NUL");
    assert.deepEqual(got, argv, line);
  }
});
