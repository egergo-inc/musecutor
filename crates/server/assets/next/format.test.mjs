// Formatter unit tests (#844). Run by scripts/check-next-ui.sh;
// not served (only the registered asset names in next_ui.rs are).
import assert from "node:assert/strict";
import { test } from "node:test";

import { formatCommand, formatScript } from "./js/format.js";

test("plain command has no preamble and is quoted like copy", () => {
  assert.deepEqual(formatCommand(["ls", "-la", "/srv/my dir"]), {
    preamble: null,
    body: "ls -la '/srv/my dir'",
  });
  assert.deepEqual(formatCommand(["echo", "a;b"]), {
    preamble: null,
    body: "echo 'a;b'",
  });
});

test("bash -lc wrapper deemphasises preamble, breaks statements", () => {
  assert.deepEqual(
    formatCommand(["bash", "-lc", "cd /srv; docker compose ps; echo done"]),
    {
      preamble: "bash -lc",
      body: "cd /srv;\ndocker compose ps;\necho done",
    },
  );
  assert.equal(formatCommand(["/bin/sh", "-c", "id"])?.preamble, "/bin/sh -c");
  assert.equal(formatCommand(["bash", "-ec", "id"])?.preamble, "bash -ec");
});

test("shell shapes that are not the exact wrapper stay raw", () => {
  // Trailing words after the script are $0/$1…: do not guess.
  assert.equal(formatCommand(["bash", "-lc", "echo $0", "name"]), null);
  assert.equal(formatCommand(["bash", "script.sh"]), null);
  assert.equal(formatCommand(["bash", "-l"]), null);
  assert.equal(formatCommand([]), null);
});

test("docker exec with value-taking flags finds the container", () => {
  assert.deepEqual(
    formatCommand([
      "docker", "exec", "-it", "-e", "A=1", "--user=root", "-w", "/srv",
      "web", "bash", "-lc", "ps aux; ss -tlnp",
    ]),
    {
      preamble: "docker exec -it -e A=1 --user=root -w /srv web bash -lc",
      body: "ps aux;\nss -tlnp",
    },
  );
  // Value glued to a short flag, and -- separator.
  assert.equal(
    formatCommand(["docker", "exec", "-eA=1", "--", "web", "id"])?.preamble,
    "docker exec -eA=1 -- web",
  );
  // Inner plain command: preamble deemphasised, body quoted.
  assert.deepEqual(formatCommand(["docker", "exec", "web", "cat", "/etc/host name"]), {
    preamble: "docker exec web",
    body: "cat '/etc/host name'",
  });
});

test("unrecognised docker shapes fall back to raw", () => {
  assert.equal(formatCommand(["docker", "exec", "--bogus", "web", "id"]), null);
  assert.equal(formatCommand(["docker", "exec", "-x", "web", "id"]), null);
  assert.equal(formatCommand(["docker", "exec", "-e"]), null);
  assert.equal(formatCommand(["docker", "exec", "web"]), null);
  assert.equal(formatCommand(["docker", "ps"]), null);
  assert.equal(formatCommand(["docker", "compose", "exec", "web", "id"]), null);
});

test("separators inside quotes and substitutions never break", () => {
  assert.equal(
    formatScript(`echo "a;b" 'c;d'; echo $(printf 'x;y'); echo \${V:-a;b}`),
    `echo "a;b" 'c;d';\necho $(printf 'x;y');\necho \${V:-a;b}`,
  );
  assert.equal(formatScript("echo `a;b`; id"), "echo `a;b`;\nid");
  assert.equal(formatScript("(cd /srv; ls); id"), "(cd /srv; ls);\nid");
  assert.equal(formatScript("echo a\\;b; id"), "echo a\\;b;\nid");
});

test("&&, || and pipelines break with indented continuations", () => {
  assert.equal(
    formatScript("cd /srv && docker compose up -d || echo failed; ps aux | grep web | head"),
    "cd /srv &&\n  docker compose up -d ||\n  echo failed;\nps aux |\n  grep web |\n  head",
  );
});

test("block keywords standing alone indent their body", () => {
  assert.equal(
    formatScript("if test -f x; then; echo yes; else; echo no; fi"),
    "if test -f x;\nthen;\n  echo yes;\nelse;\n  echo no;\nfi",
  );
  assert.equal(
    formatScript("for f in *.log; do; echo \"$f\"; done"),
    "for f in *.log;\ndo;\n  echo \"$f\";\ndone",
  );
});

test("heredoc, case and malformed scripts fall back verbatim", () => {
  assert.equal(formatScript("cat <<EOF\na;b\nEOF"), null);
  assert.equal(formatScript("cat <<< 'a;b'"), null);
  assert.equal(formatScript("case $x in a) echo a;; esac"), null);
  assert.equal(formatScript("echo 'unterminated; id"), null);
  assert.equal(formatScript("echo $(unterminated; id"), null);
  assert.equal(formatScript("echo )"), null);
  // Wrapper still recognised; only the script is verbatim.
  assert.deepEqual(formatCommand(["bash", "-lc", "cat <<EOF\nhi;there\nEOF"]), {
    preamble: "bash -lc",
    body: "cat <<EOF\nhi;there\nEOF",
  });
});

test("comments and redirections are not separators", () => {
  assert.equal(
    formatScript("make all &>build.log; echo done # a;b"),
    "make all &>build.log;\necho done # a;b",
  );
  assert.equal(formatScript("sleep 1 & wait"), "sleep 1 &\nwait");
});

test("formatting loses no characters beyond break whitespace", () => {
  const script = "cd /srv;  echo \"a;b\" && ls -la | head -5; echo done";
  const formatted = formatScript(script);
  assert.ok(formatted !== null);
  const squash = (/** @type {string} */ s) => s.replace(/\s+/g, "");
  assert.equal(squash(formatted), squash(script));
});
