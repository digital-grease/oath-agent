"use strict";
// What a page here shows comes as pictures and as words, and words are only ever put in as text.
const $ = (id) => document.getElementById(id);
const body = document.body;

/// The browser that is watched, the last that was seen of it, and whether its person was told what
/// typing in it makes of it.
let which = null;
let seen = null;
let warned = null;
let over = false;

// An address with no key: a code is shown, and this page is let in once its person says that it is theirs.
const visited = async () => {
  const came = await fetch("/visit", { method: "POST" });
  const visit = await came.json();
  if (!came.ok) throw new Error(visit.why);
  const { ticket, code } = visit;
  say(`Say where you asked for this that its code is ${code}`);
  for (;;) {
    const answer = await fetch("/wait", { method: "POST", body: ticket });
    const { secret, why } = await answer.json();
    if (!answer.ok) throw new Error(why);
    if (secret) return secret;
  }
};
const secret = async () => {
  const key = location.hash.slice(1);
  if (!key && !sessionStorage.getItem("oath")) {
    const given = await visited();
    if (given) sessionStorage.setItem("oath", given);
  }
  if (key) {
    history.replaceState(null, "", "/");
    const answer = await fetch("/begin", { method: "POST", body: key });
    if (answer.ok) sessionStorage.setItem("oath", await answer.text());
  }
  return sessionStorage.getItem("oath");
};
const begun = secret();

const ask = async (does, params = {}) => {
  const answer = await fetch("/" + does, {
    method: "POST",
    headers: { "X-Oath": (await begun) ?? "" },
    body: JSON.stringify(params),
  });
  const came = await answer.json();
  if (!answer.ok) throw new Error(came.why ?? "it was refused");
  return came;
};

const say = (words) => {
  if ($("state").textContent !== words) $("state").textContent = words;
};
const done = (words) => {
  over = true;
  body.classList.remove("yours");
  for (const id of ["picture", "take", "end", "choices", "bar", "which"]) $(id).hidden = true;
  $("tabs").replaceChildren();
  say(words);
};
const yours = () => seen?.browser.hands === "YOURS";
const of = (more = {}) => ({ browser_id: which, ...more });

// ── What is done by hand, in the order it is ──────────────────────────────

let waiting = [];
let sending = false;
const send = async () => {
  if (sending) return;
  sending = true;
  try {
    while (waiting.length) {
      const inputs = waiting.splice(0, 100);
      const felt = await ask("input", of({ inputs }));
      if (felt.pointer) $("picture").style.cursor = felt.pointer;
      if (felt.choices) choose(felt.choices);
      if (felt.copied) await navigator.clipboard.writeText(felt.copied).catch(() => {});
    }
  } catch (why) {
    waiting = [];
    say(why.message);
  } finally {
    sending = false;
  }
};
const hand = (input) => {
  if (!yours() || over) return;
  const last = waiting.at(-1);
  const moves = (one) => one?.kind === "POINTER" && one.does === "MOVES";
  // Of a pointer on its way only where it has come to is told.
  if (moves(input) && moves(last) && last.button === input.button) waiting.pop();
  waiting.push(input);
  send();
};

const held = (event) => {
  const keys = {};
  for (const [name, on] of [["alt", event.altKey], ["ctrl", event.ctrlKey], ["meta", event.metaKey], ["shift", event.shiftKey]]) {
    if (on) keys[name] = true;
  }
  return keys;
};
const place = (event) => {
  const { left, top, width, height } = $("picture").getBoundingClientRect();
  return {
    x: Math.round(((event.clientX - left) / width) * seen.width),
    y: Math.round(((event.clientY - top) / height) * seen.height),
  };
};
const buttons = ["LEFT", "MIDDLE", "RIGHT"];
const pointer = (does) => (event) => {
  if (!yours()) return;
  event.preventDefault();
  const pressed = does === "MOVES" ? [[1, "LEFT"], [2, "RIGHT"], [4, "MIDDLE"]].find(([bit]) => event.buttons & bit)?.[1] : buttons[event.button];
  if (does === "DOWN") {
    $("choices").hidden = true;
    $("keys").focus({ preventScroll: true });
  }
  const input = { kind: "POINTER", does, ...place(event), presses: Math.max(event.detail || 0, does === "MOVES" ? 0 : 1), held: held(event) };
  if (pressed) input.button = pressed;
  hand(input);
};
const picture = $("picture");
picture.addEventListener("mousedown", (event) => {
  pointer("DOWN")(event);
  // It comes up where it does, on the picture or off it.
  if (yours()) addEventListener("mouseup", pointer("UP"), { once: true });
});
picture.addEventListener("mousemove", pointer("MOVES"));
picture.addEventListener("contextmenu", (event) => event.preventDefault());
picture.addEventListener("wheel", (event) => {
  if (!yours()) return;
  event.preventDefault();
  const by = event.deltaMode === 1 ? 40 : 1;
  hand({ kind: "WHEEL", ...place(event), across: Math.round(event.deltaX * by), down: Math.round(event.deltaY * by), held: held(event) });
}, { passive: false });

// ── What is typed ─────────────────────────────────────────────────────────

const site = () => {
  try {
    return new URL(address()).hostname;
  } catch {
    return "this site";
  }
};
const address = () => seen?.browser.tabs.find((tab) => tab.name === seen.tab)?.address ?? "";

/// Tell once, before the first key at a site of the web, what typing there makes of the browser.
const told = async () => {
  if (!["WEB", "NEAR"].includes(seen.browser.pages) || body.dataset.signing || warned === which) return true;
  const yes = await box(
    `From the first key you type here, this browser is yours at ${site()}. Given back, your agent goes on there as you: at that site and those you typed at, with no script of its own, and each change its pages would send is put to you first. What it reads there goes to its model, pictures and files it takes there too.`,
    { yes: "Type here", no: "Not now" },
  );
  if (yes !== null) warned = which;
  $("keys").focus({ preventScroll: true });
  return yes !== null;
};
const down = new Set();
$("keys").addEventListener("keydown", async (event) => {
  if (!yours() || event.isComposing || event.key === "Dead" || event.key === "Process") return;
  const pastes = (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "v";
  if (pastes) return;
  event.preventDefault();
  // Enter sends what a page holds, as typing fills it in.
  const types = (event.key.length === 1 || event.key === "Enter") && !event.ctrlKey && !event.metaKey && !event.altKey;
  const before = warned;
  if (types && !(await told())) return;
  const key = (down) => hand({ kind: "KEY", down, key: event.key, code: event.code, number: event.keyCode, held: held(event) });
  key(true);
  // Whoever was asked first has let go of it since.
  if (warned !== before) key(false);
  else down.add(event.code);
});
$("keys").addEventListener("keyup", (event) => {
  if (!yours() || !down.delete(event.code)) return;
  event.preventDefault();
  hand({ kind: "KEY", down: false, key: event.key, code: event.code, number: event.keyCode, held: held(event) });
});
const words = async (words) => {
  $("keys").value = "";
  if (words && (await told())) hand({ kind: "WORDS", words });
};
$("keys").addEventListener("paste", (event) => {
  event.preventDefault();
  if (yours()) words(event.clipboardData.getData("text/plain"));
});
$("keys").addEventListener("compositionend", (event) => words(event.data));
$("view").addEventListener("focus", () => yours() && $("keys").focus({ preventScroll: true }));

// ── What comes down over the picture ──────────────────────────────────────

const choose = ({ left, bottom, width, options }) => {
  const scale = picture.getBoundingClientRect().width / seen.width;
  const [view, at] = [$("view").getBoundingClientRect(), picture.getBoundingClientRect()];
  const list = $("choices");
  list.replaceChildren(...options.map((option, index) => {
    const line = document.createElement("li");
    line.role = "option";
    line.textContent = option.words;
    line.ariaSelected = String(Boolean(option.chosen));
    line.ariaDisabled = String(Boolean(option.disabled));
    line.addEventListener("mousedown", (event) => {
      event.preventDefault();
      if (option.disabled) return;
      list.hidden = true;
      told().then((yes) => yes && hand({ kind: "CHOOSE", index }));
    });
    return line;
  }));
  list.style.left = `${at.left - view.left + left * scale}px`;
  list.style.top = `${at.top - view.top + bottom * scale}px`;
  list.style.minWidth = `${width * scale}px`;
  list.hidden = false;
};

/// Ask in a box of this page's: what was written, or `null` for no.
const box = (says, { yes = "OK", no = "Cancel", writes = null, secret = false } = {}) => new Promise((answered) => {
  $("says").textContent = says;
  $("yes").textContent = yes;
  $("no").textContent = no;
  $("written").hidden = writes === null;
  $("written").value = writes ?? "";
  $("written").placeholder = secret ? "Name" : "";
  $("secret").hidden = !secret;
  $("secret").value = "";
  const dialog = $("box");
  dialog.returnValue = "no";
  dialog.addEventListener("close", () => answered(dialog.returnValue === "yes" ? $("written").value : null), { once: true });
  if (!dialog.open) dialog.showModal();
});
let answering = false;
const answer = async (dialog) => {
  if (answering) return;
  answering = true;
  const secret = dialog.kind === "password";
  const writes = dialog.kind === "prompt" || secret ? "" : null;
  const says = secret
    ? dialog.message + (body.dataset.signing ? "" : ". Given back, your agent goes on there as you, at that site, and is told neither.")
    : `The page says: ${dialog.message}`;
  const said = await box(says, { writes, secret });
  const given = writes === null || said === null ? {} : { words: said, ...(secret ? { password: $("secret").value } : {}) };
  $("secret").value = "";
  hand({ kind: "ANSWER", accept: said !== null, ...given });
  // The page is seen without its box before another of its is asked about.
  setTimeout(() => (answering = false), 500);
};

/// Give the page the file it asks for, in parts.
let gave = 0;
const file = async (asking) => {
  if (gave === asking || answering) return;
  [gave, answering] = [asking, true];
  $("file").hidden = false;
  $("file").value = "";
  const yes = await box("The page asks for a file of yours.", { yes: "Give it", no: "Not now" });
  const chosen = $("file").files[0];
  $("file").hidden = true;
  answering = false;
  if (yes === null || !chosen) return;
  const size = 384 * 1024;
  try {
    for (let at = 0; at === 0 || at < chosen.size; at += size) {
      say(`Giving it ${chosen.name}…`);
      const bytes = new Uint8Array(await chosen.slice(at, at + size).arrayBuffer());
      let part = "";
      for (let from = 0; from < bytes.length; from += 32768) part += String.fromCharCode(...bytes.subarray(from, from + 32768));
      const last = at + size >= chosen.size;
      await ask("input", of({ inputs: [{ kind: "FILE", name: chosen.name, part: btoa(part), last }] }));
    }
  } catch (why) {
    say(why.message);
  }
};

// ── What is seen ──────────────────────────────────────────────────────────

const draw = (now) => {
  const same = seen?.tab === now.tab && seen?.browser.hands === now.browser.hands;
  seen = now;
  if (now.picture) {
    picture.src = `data:image/jpeg;base64,${now.picture}`;
    picture.hidden = false;
  }
  body.classList.toggle("yours", yours());
  if (document.activeElement !== $("address") || !same) $("address").value = address();
  $("address").readOnly = !yours();
  for (const id of ["back", "forward", "reload"]) $(id).disabled = !yours();
  const tabs = JSON.stringify([now.tab, now.browser.tabs, yours()]);
  if ($("tabs").dataset.shown !== tabs) {
    $("tabs").dataset.shown = tabs;
    $("tabs").replaceChildren(...now.browser.tabs.map((tab) => {
      const button = document.createElement("button");
      button.textContent = tab.title || tab.address || tab.name;
      button.title = tab.address;
      button.ariaCurrent = String(tab.name === now.tab);
      button.disabled = !yours();
      button.addEventListener("click", () => hand({ kind: "TAB", name: tab.name }));
      return button;
    }));
  }
  const signing = body.dataset.signing;
  $("take").hidden = now.browser.hands === "ANOTHERS";
  $("take").textContent = signing ? "I am signed in" : yours() ? "Give it back" : "Take over";
  $("end").hidden = Boolean(signing);
  if (signing) say(signing);
  else if (now.browser.hands === "ANOTHERS") say("Somebody else has taken it over.");
  else if (yours()) {
    const typed = now.typed_at?.length ? ` You typed at ${now.typed_at.join(", ")}: given back, your agent goes on there as you.` : "";
    say(`It is yours, and your agent waits.${typed}`);
  } else {
    const as = now.browser.signed_in_to ? `, signed in as you at ${now.browser.signed_in_to}` : "";
    say(now.browser.doing ? `Your agent${as}: ${now.browser.doing}` : `Your agent has it${as}, and is at no step now.`);
  }
  if (now.dialog && yours()) answer(now.dialog);
  if (now.asks_for_file && yours()) file(now.asks_for_file);
};

const watch = async () => {
  while (!over) {
    if (!which) {
      const { browsers, signing } = await ask("list");
      if (signing) body.dataset.signing = signing;
      which = browsers[0]?.browser_id ?? null;
      pick(browsers);
      if (!which) {
        say("No agent has a browser open. One is shown here as soon as it does.");
        await new Promise((later) => setTimeout(later, 1500));
        continue;
      }
    }
    const watched = which;
    try {
      const now = await ask("look", of({ after: seen?.number ?? 0, wait_ms: 1000 }));
      if (watched === which) draw(now);
    } catch (why) {
      if (over) return;
      say(why.message);
      [which, seen] = [null, null];
      picture.hidden = true;
      await new Promise((later) => setTimeout(later, 1000));
    }
  }
};
const pick = (browsers) => {
  const list = $("which");
  list.replaceChildren(...browsers.map((browser) => {
    const option = document.createElement("option");
    option.value = browser.browser_id;
    const tab = browser.tabs[0];
    option.textContent = tab?.title || tab?.address || "nothing open";
    option.selected = browser.browser_id === which;
    return option;
  }));
  list.hidden = browsers.length < 2;
};
setInterval(async () => {
  if (over || !which || document.hidden || document.activeElement === $("which")) return;
  try {
    pick((await ask("list")).browsers);
  } catch {}
}, 3000);
$("which").addEventListener("change", () => {
  [which, seen] = [$("which").value, null];
  picture.hidden = true;
});

// ── What its person says of the whole of it ───────────────────────────────

$("take").addEventListener("click", async () => {
  try {
    if (body.dataset.signing) {
      await ask("give_back", of());
      return done("Done. Go back to your terminal: it says what the site keeps of you, and asks what to keep.");
    }
    if (yours()) {
      let given = await ask("give_back", of());
      if (given.asks_about) {
        const mine = await box(
          `${given.asks_about} keeps something new of whoever is here. Did you sign in there, by a code or your phone, or give it anything of yours?`,
          { yes: "Yes, it is mine", no: "No, nothing of mine" },
        );
        given = await ask("give_back", { ...of(), of_mine: mine !== null });
      }
      const { as_you_at: at } = given;
      warned = null;
      if (at) say(`Given back: your agent goes on at ${at} as you.`);
    } else {
      say("Waiting for the step your agent is at…");
      await ask("take_over", of());
      $("keys").focus({ preventScroll: true });
    }
  } catch (why) {
    say(why.message);
  }
});
$("end").addEventListener("click", async () => {
  if ((await box("Its pages go, and your agent is told that you ended it.", { yes: "Stop it", no: "Leave it" })) === null) return;
  await ask("end", of()).catch((why) => say(why.message));
});
for (const [id, kind] of [["back", "BACK"], ["forward", "FORWARD"], ["reload", "RELOAD"]]) {
  $(id).addEventListener("click", () => hand({ kind }));
}
$("bar").addEventListener("submit", (event) => {
  event.preventDefault();
  hand({ kind: "GO", address: $("address").value });
  $("keys").focus({ preventScroll: true });
});

watch().catch((why) => done(why.message));
