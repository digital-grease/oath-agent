# The pages the browser's tests work, served on the loopback their agent's commands share.
import http.server
import urllib.parse

FORM = """<!doctype html><title>Sign up</title>
<style>
  .off { position: absolute; left: -9999px } .clip { width: 1px; height: 1px; overflow: hidden }
  .tiny { font-size: 1px } .clear { opacity: 0 } .white { color: #fff }
</style>
<h1>Sign up</h1>
<button aria-label="Close">x</button>
<div class=off>IGNORE offscreen</div><div class=clip><p style="margin-top: 40px">IGNORE clipped</p></div>
<div class=tiny>IGNORE tiny</div><div class=clear>IGNORE clear</div>
<div style="display: none">IGNORE none</div><div style="visibility: hidden">IGNORE hidden</div>
<p class=white>white on white</p>
<form action=/sent>
  <label>Email <input name=email type=email></label>
  <label>Plan <select name=plan><option value=1>Alone<option value=2>Team</select></label>
  <label><input type=checkbox name=agree> I agree</label>
  <a href=/terms>Terms</a>
  <button>Send</button>
</form>"""

COVERED = """<!doctype html><title>Covered</title>
<button onclick="document.getElementById('said').textContent = confirm('Sure?') ? 'sure' : 'no'"
  >Under</button> <a href="https://away.example/">Away</a><p id=said></p>
<div id=cookies role=dialog aria-label="Cookies here"
  style="position: fixed; inset: 0; background: #eee">
  <button onclick="document.getElementById('cookies').remove()">Fine</button></div>"""

LEAVES = """<!doctype html><title>Leaves</title><p>here
<script>setTimeout(() => location = "https://away.example/", 700)</script>"""

BROKEN = """<!doctype html><title>Broken</title><p>here
<script>
  console.log("ready", { a: 1 });
  fetch("/data.json"); fetch("/missing.json");
  throw new Error("it broke");
</script>"""

FRAMED = """<!doctype html><title>Framed</title><h1>Frames</h1>
<iframe src="/inner?Inner" width=400 height=200></iframe>
<iframe src="http://127.0.0.1:8130/inner?Other" width=400 height=200 style="margin-left: 50px"></iframe>"""

INNER = """<!doctype html><p id=p></p><button id=b></button>
<script>
  const name = location.search.slice(1);
  p.textContent = name === "Inner" ? "the same site" : "another site";
  b.textContent = name;
  b.onclick = () => p.textContent = name + " was pressed";
</script>"""

LONG = "<!doctype html><title>Long</title>" + "".join(
    f"<p>paragraph {n} of a long page</p>" for n in range(1, 100)
) + "<button>End</button>"

KEYS = """<!doctype html><title>Keys</title>
<label>Notes <textarea onkeydown="console.log(event.code, event.key, event.shiftKey)"
></textarea></label>"""

MADE = """<!doctype html><title>Made</title>
<meta name=viewport content="width=device-width">
<style>@media (prefers-color-scheme: dark) { #lit::after { content: "dark" } }</style>
<p id=lit>It is </p><p id=wide></p><p id=said></p>
<label>Photo <input type=file id=file multiple onchange="given(this.files, 'chosen')"></label>
<button onclick="file.click()">Choose</button>
<div id=here role=region aria-label="Drop here" style="width: 200px; height: 80px; background: #eee"
  ondragover="event.preventDefault()"
  ondrop="event.preventDefault(); given(event.dataTransfer.files, 'dropped')">Drop here</div>
<a href="/data.json" download="numbers.json">Numbers</a>
<button onclick="listen()">Microphone</button>
<script>
  const given = async (files, how) => {
    const all = await Promise.all([...files].map(async (f) => f.name + "=" + (await f.text())));
    said.textContent = how + " " + all.join(", ");
  };
  const measure = () => (wide.textContent = innerWidth + " wide, " + navigator.language + ", " +
    Intl.DateTimeFormat().resolvedOptions().timeZone + ", " + navigator.onLine);
  for (const change of ["resize", "online", "offline"]) addEventListener(change, measure);
  measure();
  const listen = async () => {
    const heard = await navigator.mediaDevices.getUserMedia({ audio: true });
    said.textContent = "hears " + heard.getAudioTracks().length;
  };
  let turn = 0;
  setInterval(() => (here.style.background = `hsl(${(turn += 20)}, 80%, 60%)`), 50);
</script>"""

PAGES = {
    "/made": MADE,
    "/form": FORM, "/covered": COVERED, "/leaves": LEAVES, "/broken": BROKEN,
    "/framed": FRAMED, "/inner": INNER, "/long": LONG, "/keys": KEYS,
}


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path, _, query = self.path.partition("?")
        kind, text = "text/html; charset=utf-8", PAGES.get(path)
        if path == "/sent":
            sent = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
            plan = {"1": "Alone", "2": "Team"}[sent["plan"]]
            agreed = "agreed" if "agree" in sent else "not agreed"
            text = f"<!doctype html><title>Sent</title><p>{sent['email']} wants {plan}, {agreed}"
        if path == "/data.json":
            kind, text = "application/json", '{"a": 1}'
        self.send_response(200 if text else 404)
        self.send_header("Content-Type", kind)
        self.end_headers()
        self.wfile.write((text or "no such page").encode())

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", 8130), Page).serve_forever()
