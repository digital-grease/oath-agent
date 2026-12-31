# The pages the browser's tests work, served on the loopback their agent's commands share.
import base64
import hashlib
import http.server
import ssl
import tempfile
import threading
import time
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
<script>setTimeout(() => location = "https://away.example/", 4000)</script>"""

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

# As the pages of the web are written: in any script, with links in cells and headings, pictures from
# a font of icons, a sign drawn in colour, and one thing asked for or said again and again.
WRITTEN = """<!doctype html><title>हिन्दी में खोजें</title><body onclick="void 0">
<h2><a href=/form?ที่>ค้นหาที่นี่</a></h2>
<table><tr><td><a href=/form>WebKit</a></td><td><a href=/form>W3C</a>, <a href=/long>INRIA</a></td></tr></table>
<button>&#xf658;</button> <button>हिन्दी में खोजें</button> <p>Made with \u2665\ufe0f in Donau&shy;stadt</p>
<div onclick="void 0"><p>This card is pressed as a whole, and has far more words in it than are wanted for
a name, so that it is called by the first of them and by an ellipsis where they were cut off.</div>
<script>
  for (let i = 0; i < 40; i++) { console.log("again"); fetch("/missing.json").catch(() => {}); }
</script>"""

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

# Where its person is signed in, for the browser: every way a page has to send something.
SIGNED = """<!doctype html><title>Signed in</title>
<form action=/post method=post><label>Title <input name=title></label>
  <input type=hidden name=token value=hush><button>Publish</button></form>
<button onclick="many()">Many</button><button onclick="elsewhere()">Elsewhere</button>
<button onclick="navigator.sendBeacon('/beacon', 'x')">Report</button>
<button onclick="setTimeout(() => post('/later'), 4000)">Later</button>
<button onclick="gives_up()">Gives up</button>
<button onclick="setTimeout(() => post('/soon').then((r) => r === 200 && say('saved')), 4000)">Soon</button>
<button onclick="open_line(WebSocket)">Line</button>
<button onclick="open_line(WebSocket.prototype.constructor)">Line again</button>
<button onclick="blank()">Line of an empty frame</button>
<button onclick="worker()">Line of a worker</button>
<button onclick="navigator.serviceWorker.register('/work.js').then(() => say('it runs'), (e) => say(e.name))">
  Background</button>
<button onclick="worker('/nest.js')">Nested</button>
<button onclick="open_line(WebSocket, 'ws://127.0.0.1:8130/other-line')">Another host</button>
<button onclick="try { new RTCPeerConnection(); say('it calls') } catch (e) { say('call: ' + e.name) }">Call</button>
<p id=said>nothing yet</p>
<script>
  const say = (what) => (said.textContent = what);
  const post = (to) => fetch(to, { method: "POST", body: JSON.stringify({ words: "hush", id: 1 }) })
    .then((r) => r.status, () => "refused");
  const many = async () => say("came to " + (await Promise.all(["/a", "/b", "/c"].map(post))).join(" "));
  const elsewhere = () => fetch("http://127.0.0.1:8130/other",
    { method: "POST", mode: "no-cors", body: "x=1" }).then(() => say("went"), () => say("did not go"));
  const gives_up = () => fetch("/given-up", { method: "POST", signal: AbortSignal.timeout(1000) })
    .catch(() => say("it gave up"));
  const open_line = (Line, to = "ws://localhost:8130/line") => {
    const line = new Line(to);
    line.onopen = () => say("open");
    line.onerror = () => say("no line");
  };
  const blank = () => {
    const frame = document.body.appendChild(document.createElement("iframe"));
    open_line(frame.contentWindow.WebSocket);
  };
  const worker = (of = "/work.js") => {
    const made = new Worker(of);
    made.onmessage = (told) => say(told.data);
  };
</script>"""

PAYS = """<!doctype html><title>Pays</title><iframe src="http://127.0.0.1:8130/card"></iframe>
<button onclick="fetch('/pay', { method: 'POST' })">Pay</button>"""

CARD = """<!doctype html><div id=host></div><script>
  host.attachShadow({ mode: "open" }).innerHTML =
    "<label>Card <input autocomplete='billing cc-number'></label>";
</script>"""

# A password asked for beneath a component that shows nobody what it holds.
CLOSED = """<!doctype html><title>Closed</title><div id=host></div>
<button onclick="fetch('/pay', { method: 'POST' })">Pay</button><script>
  host.attachShadow({ mode: "closed" }).innerHTML = "<label>Password <input type=password value=hush></label>";
</script>"""

# One that goes elsewhere by itself after a while.
DEPARTS = """<!doctype html><title>Departs</title><p>wait for it</p>
<script>setTimeout(() => location.href = "http://127.0.0.1:8130/inner?Inner", 4000)</script>"""

# One whose script goes on in the background, begun once, whatever becomes of the page.
BUSY = """<!doctype html><title>Busy</title><input aria-label=Name autofocus>
<script>if (!sessionStorage.began) { sessionStorage.began = 1; new SharedWorker("/ticks.js") }</script>"""

# Ways a page has to send what was done on it by no request of its own at the time.
WAYS = """<!doctype html><title>Ways</title><p id=said></p>
<button onclick="navigator.sendBeacon('/order-by-beacon', 'x=1')">Report</button>
<button onclick="location.hash = 'done'; setTimeout(() => post('/order-later'), 4000)">Hash</button>
<form action=/order-in-another target=_blank method=post><button>In another</button></form>
<a href="https://localhost:8131/form">Secure</a>
<label>Card <input autocomplete=cc-number></label>
<button onclick="setTimeout(() => post('/order-from-here'), 4000)">Soon</button>
<script>
  const post = (to) => fetch(to, { method: "POST", body: "x=1" });
</script>"""

# Pages that ask for one thing after another, or by way of another page.
CHAIN = """<!doctype html><title>Chain</title><p id=said></p>
<button onclick="both(() => ask('http://one.example/a'), () => ask('http://two.example/b'))">Others</button>
<button onclick="both(() => post('/first'), () => post('/second'))">Twice</button>
<button onclick="globalThis.w = window.open('/form')">Help</button>
<button onclick="w.fetch('/order-through-another', { method: 'POST', body: note.value })">Through</button>
<label>Note <input id=note></label>
<button onclick="setTimeout(() => location.href = 'https://localhost:8131/form', 4000)">Turns</button>
<button onclick="location.href = 'http://pay.example/'">Payment</button>
<button onclick="ask('http://nas.local/states')">States</button>
<button onclick="ask('http://pay.example/here')">Sent on here</button>
<button onclick="ask('http://pay.example/near')">Sent on near</button>
<button onclick="setTimeout(() => post('/order-later'), 4000)">Later</button>
<button onclick="new WebSocket('ws://nas.local/live')">Live</button>
<button onclick="setTimeout(() => ask('http://one.example/later'), 4000)">Asks later</button>
<button onclick="post('/order-and-goes'); location.href = '/slowly'">Orders and goes</button>
<button onclick="location.href = '/slowly'; setTimeout(() => post('/order-as-it-goes'), 500)">Goes and orders</button>
<button onclick="setTimeout(() => { post('/order-and-leaves'); location.href = '/slowly' }, 4000)">Leaves later</button>
<button onclick="for (const at of ['beforeunload', 'pagehide', 'visibilitychange']) window.addEventListener(at, () =>
  fetch('/order-at-' + at, { method: 'POST', keepalive: true, body: 'x=1' }))">Sends at the end</button>
<form action=/order-by-form method=post><button>By form</button>
  <button onclick="post('/order-slowly')">By form and more</button></form>
<button onclick="post('http://pay.example/slow'); location.href = '/form'">Asks and goes</button>
<button onclick="location.href = '/round'">To one that orders</button>
<button onclick="const again = () => post('/order-again').catch(again); again()">Tries again</button>
<button onclick="setInterval(() => post('/order-on-and-on'), 400)">On and on</button>
<button onclick="post('/order-round'); location.href = '/round'">Round</button>
<button onclick="setTimeout(() => { post('/order-and-away'); location.href = 'http://127.0.0.1:8130/inner' }, 4000)">Away later</button>
<button onclick="location.href = '/slowly'; setTimeout(() => framed.submit(), 500)">Goes and frames</button>
<form name=framed action=/order-in-a-frame method=post target=inside></form><iframe name=inside></iframe>
<button onclick="location.href = '/given.bin'; setTimeout(() => post('/order-after-a-file'), 2000)">Takes a file</button>
<button onclick="new WebSocket('ws://localhost:8130/line').onopen = () => said.textContent = 'it opened'">Line here</button>
<script>
  const ask = (to) => fetch(to, { mode: "no-cors" }).catch(() => 0);
  const post = (to) => fetch(to, { method: "POST", body: "x=1" });
  const both = (one, two) => one().then(two).then(() => said.textContent = "both");
</script>"""

# One that sends something and goes on to itself, again and again.
ROUND = """<!doctype html><title>Round</title><script>
  fetch("/order-round/" + Math.random(), { method: "POST", body: "x=1" });
  location.href = "/round?" + Math.random();
</script>"""

# One that counts who reads it, elsewhere and for a while.
COUNTS = """<!doctype html><title>Counts</title><script>setInterval(() =>
  fetch("http://127.0.0.1:8130/counted", { method: "POST", mode: "no-cors", body: "e=read" }), 300);
</script>"""

# A search that sends each word as it is written, and says what was looked for.
SEARCH = """<!doctype html><title>Search</title><p id=said></p>
<form onsubmit="said.textContent = 'looked for ' + q.value; return false">
<label>Search <input id=q oninput="fetch('/suggests', { method: 'POST', body: this.value }).catch(() => 0)"></label>
</form>"""

# A page with a frame of its own words, which has scripts and nothing else of it.
BOXED = """<!doctype html><title>Boxed</title><p id=said></p><script>
  fetch("/seen");
  const frame = document.createElement("iframe");
  frame.sandbox = "allow-scripts";
  frame.srcdoc = "<script>new WebSocket('ws://localhost:8130/line')</scr" + "ipt>";
  document.body.append(frame);
</script>"""

TICKS = "setInterval(() => fetch('/tick', { method: 'POST' }), 100)"

NEST = "const w = new Worker('/work.js'); w.onmessage = (told) => postMessage(told.data);"

ENTERS = """<!doctype html><title>Enters</title><form action=/post method=post>
<label>Password <input type=password name=password></label></form>"""

HANDS = """<!doctype html><title>Hands</title><style>
  body > * { position: absolute; left: 100px; width: 200px; height: 40px }
</style>
<input style="top: 100px" aria-label="Name" oninput="console.log('typed ' + value)">
<select style="top: 200px" onchange="say('chose ' + value)"><option>One<option>Two</select>
<button style="top: 300px" onclick="fetch('/by-hand', { method: 'POST' }).then(() => say('sent'))">Send</button>
<a style="top: 400px" href="http://127.0.0.1:8130/inner?Inner">Away</a>
<p style="top: 500px" id=said>nothing yet</p>
<script>const say = (what) => (said.textContent = what);</script>"""

ENTER = """<!doctype html><title>Enter</title><p id=said>...</p><script>
  localStorage.setItem("token", "abc");
  const answered = (r) => new Promise((d, f) => { r.onsuccess = () => d(r.result); r.onerror = f; });
  const opening = indexedDB.open("auth", 3);
  opening.onupgradeneeded = () => {
    opening.result.createObjectStore("people", { keyPath: "id" }).createIndex("name", "name");
    opening.result.createObjectStore("loose", { autoIncrement: true });
  };
  answered(opening).then(async (base) => {
    const all = { id: 1, name: "Ada", when: new Date(5), of: new Uint8Array([1, 2, 3]), none: undefined,
      map: new Map([["a", [1, null]]]), large: 12345678901234567890n };
    await answered(base.transaction("people", "readwrite").objectStore("people").put(all));
    for (const out of [true, false]) {
      const key = await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, out, ["sign"]);
      await answered(base.transaction("loose", "readwrite").objectStore("loose").put(key));
    }
    said.textContent = "stored";
  });
</script>"""

ENTERED = """<!doctype html><title>Entered</title><p>cookies: COOKIES</p><p id=said>...</p><script>
  const answered = (r) => new Promise((d, f) => { r.onsuccess = () => d(r.result); r.onerror = f; });
  answered(indexedDB.open("auth")).then(async (base) => {
    const of = base.transaction(["people", "loose"]);
    const it = await answered(of.objectStore("people").index("name").get("Ada"));
    const keys = await answered(of.objectStore("loose").getAll());
    const is = [localStorage.token === "abc", base.version === 3, it.when.getTime() === 5,
      it.of instanceof Uint8Array && it.of.join() === "1,2,3", "none" in it,
      it.map.get("a")[1] === null, it.large === 12345678901234567890n,
      keys.length === 1 && keys[0] instanceof CryptoKey];
    said.textContent = is.every(Boolean) ? "all there" : "not all: " + is;
  }).catch((e) => (said.textContent = String(e)));
</script>"""

WORK = """const line = new WebSocket("ws://localhost:8130/worker-line");
line.onopen = () => postMessage("open"); line.onerror = () => postMessage("no line");"""

# A button that is there only after a while, two of one name, and what a press brings up in its place.
LATE = """<!doctype html><title>Late</title><p id=said></p><script>
  setTimeout(() => { const b = document.createElement("button"); b.textContent = "Go on";
    b.onclick = () => said.textContent = "went on"; document.body.append(b) }, 1200);
</script>"""

TWINS = """<!doctype html><title>Twins</title><p id=said></p>
<fieldset aria-label=First><button onclick="said.textContent = 'first'">Save</button></fieldset>
<fieldset aria-label=Second><button onclick="said.textContent = 'second'">Save</button></fieldset>
<button onclick="said.textContent = 'copy'">Save a copy</button>
<label>Name <input onkeydown="if (event.key === 'Enter') said.textContent = 'entered ' + value"></label>
<a href="/form?""" + "long-" * 60 + """end">The form</a>"""

MENU = """<!doctype html><title>Menu</title><button onclick="box.hidden = !box.hidden">Delete</button>
<div id=box role=dialog aria-label=Sure hidden>This cannot be undone. <button>Yes, delete it</button></div>"""

# A page that puts up boxes of its own as it is filled in.
BOXES = """<!doctype html><title>Boxes</title>
<label>Size <select onchange="alert('large ones cost more')"><option>Small<option>Large</select></label>
<label>Name <input oninput="if (value.length === 3) alert('too long')"></label>
<label>Year <select><option value=1>2<option value=2>3<option value="">None</select></label>"""

# Words over several texts, as a page made of parts writes them.
SPLIT = """<!doctype html><title>Split</title><p id=p></p><p>Total: $<b>5</b>.00</p>
<label><input type=checkbox> Agree</label> <label>City <input value=Paris></label><script>
  p.append("Payment failed for ", "Bob", "!");
</script>"""

# A frame under something of the page it is in, one of another process drawn at half its size, and a
# drawer that is mostly out of view.
LAID = """<!doctype html><title>Laid</title><style>body { margin: 0; height: 2000px } iframe { border: 0; position: absolute }</style>
<iframe src="/pay?Under" width=300 height=100 style="left: 20px; top: 20px"></iframe>
<iframe src="http://127.0.0.1:8130/pay?Away" width=300 height=100 style="left: 20px; top: 160px"></iframe>
<iframe src="http://127.0.0.1:8130/pay?Half" width=300 height=100 style="left: 500px; top: 20px; transform: scale(.5); transform-origin: 0 0"></iframe>
<iframe src="/pay?Plain" width=300 height=100 style="left: 500px; top: 160px"></iframe>
<div id=cookies role=dialog aria-label=Cookies style="position: absolute; left: 0; top: 0; width: 400px; height: 300px"></div>
<button style="position: fixed; right: -180px; top: 300px; width: 200px" onclick="textContent = 'Opened'">Drawer</button>"""

PAY = """<!doctype html><body style="margin: 0"><button style="position: absolute; left: 100px; top: 50px"
  onclick="textContent = 'Paid ' + location.search.slice(1)">Pay</button>"""

# As many are laid out: the window scrolls, whatever its page's own elements say of what is too much.
WINDOW = """<!doctype html><title>Window</title><style>html, body { height: 100%; margin: 0 } body { overflow-x: hidden }</style>
<div style="height: 1800px">Top</div><button>Down here</button><div style="height: 600px"></div>"""

WORKS = """<!doctype html><title>Works</title><script>
  new Worker(URL.createObjectURL(new Blob([
    "fetch('http://localhost:8130/missing-in-a-worker.json').catch(() => 0); console.log('from a worker')"])));
</script>"""

OUTSIDE = """<!doctype html><title>Outside</title><p id=said>here</p>
<script src="http://cdn.example/a.js"></script><img src="http://pictures.example/b.png" alt=b>
<a href="http://away.example/">Away</a>"""

TALKS = """<!doctype html><title>Talks</title><script>
  for (let i = 0; i < 1500; i++) console.log("line " + i + " " + "x".repeat(80));
  console.error("the last of them");
</script>"""

KEPT_BY = """<!doctype html><title>Kept</title><p id=said></p><button onclick="localStorage.who = document.cookie = 'who=Ada'; show()">Sign in</button>
<script>const show = () => said.textContent = "cookie: " + document.cookie + "; stored: " + (localStorage.who ?? "none"); show()</script>"""

FAULTY = """<!doctype html><title></title><h1>Shop</h1><h3>Shoes</h3><img src=/data.json width=20 height=20>
<input placeholder=Search><button><svg width=30 height=30></svg></button><p style="color: #bbb">barely there</p>
<label>Fine <input></label>"""

ASKS = """<!doctype html><title>Asks</title><p id=said>asking</p><script>
  said.textContent = window.before ?? "nothing before";
  fetch("/api/users").then(async (r) => said.textContent += ", " + r.status + " " + JSON.stringify(await r.json()));
</script>"""

# A page of the web's: it reports that it was opened, and changes something when it is pressed.
ACTS = """<!doctype html><title>Acts</title><p id=said></p>
<button onclick="post('http://localhost:8130/order?item=shoes', 'size=42&note=gift+wrapped')">Buy</button>
<button onclick="post('http://127.0.0.1:8130/telemetry', 'e=click'); said.textContent = 'pressed'">Look</button>
<button onclick="post('http://pay.localhost:8130/charge', 'n=1')">Pay</button>
<button onclick="setTimeout(() => fetch('/after', { method: 'POST', keepalive: true, body: 'x' }), 4000)">Later</button>
<button onclick="setTimeout(() => { fetch('/after', { method: 'POST', keepalive: true, body: 'x' }); setTimeout(() => window.close(), 500) }, 4000)">Then closes</button>
<button onclick="window.open('/acts')">Another</button>
<script>
  const post = (to, body) => fetch(to, { method: "POST", mode: "no-cors", body,
    headers: { "Content-Type": "application/x-www-form-urlencoded" } })
    .then(() => said.textContent += " sent", () => said.textContent += " not sent");
  post("http://127.0.0.1:8130/telemetry", "e=open");
</script>"""

# What was sent here that is no reading.
SENT = []

PAGES = {
    "/signed": SIGNED, "/pays": PAYS, "/card": CARD, "/enters": ENTERS, "/hands": HANDS, "/enter": ENTER,
    "/made": MADE, "/closed": CLOSED, "/departs": DEPARTS, "/busy": BUSY, "/ways": WAYS, "/chain": CHAIN, "/round": ROUND, "/search": SEARCH, "/counts": COUNTS, "/boxed": BOXED,
    "/form": FORM, "/covered": COVERED, "/leaves": LEAVES, "/broken": BROKEN,
    "/late": LATE, "/twins": TWINS, "/menu": MENU, "/boxes": BOXES, "/split": SPLIT, "/laid": LAID,
    "/pay": PAY, "/window": WINDOW, "/works": WORKS, "/outside": OUTSIDE, "/talks": TALKS,
    "/kept": KEPT_BY, "/faulty": FAULTY, "/asks": ASKS, "/acts": ACTS,
    "/written": WRITTEN, "/framed": FRAMED, "/inner": INNER, "/long": LONG, "/keys": KEYS,
}
SCRIPTS = {"/work.js": WORK, "/nest.js": NEST, "/ticks.js": TICKS}


class Page(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        SENT.append(self.path)
        if self.path == "/order-slowly":
            time.sleep(2)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<!doctype html><title>Done</title><p>it was sent")

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if self.headers.get("Upgrade", "").lower() == "websocket":
            SENT.append(path)
            key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept",
                             base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
            self.end_headers()
            self.wfile.flush()
            self.rfile.read(1)
            return
        kind, text = "text/html; charset=utf-8", PAGES.get(path)
        if path == "/slow":
            time.sleep(20)
        if path == "/slowly":
            time.sleep(2)
            text = "<!doctype html><title>Slowly</title><p>it came"
        if path == "/nothing-new":
            self.send_response(204)
            self.end_headers()
            return
        if path == "/broken-itself":
            self.send_response(500)
            self.send_header("Content-Type", kind)
            self.end_headers()
            self.wfile.write(b"<!doctype html><title>Oops</title><p>Something went wrong")
            return
        if path == "/basic":
            if self.headers.get("Authorization") != "Basic YWRhOnNlY3JldA==":
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="here"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            text = "<!doctype html><title>In</title><p>let in"
        if path == "/who":
            text = "<!doctype html><title>Who</title><p>" + self.headers.get("User-Agent", "") \
                + "; mobile " + self.headers.get("Sec-CH-UA-Mobile", "?") + "; dev " + self.headers.get("X-Dev", "none")
        if path == "/sent":
            sent = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
            plan = {"1": "Alone", "2": "Team"}[sent["plan"]]
            agreed = "agreed" if "agree" in sent else "not agreed"
            text = f"<!doctype html><title>Sent</title><p>{sent['email']} wants {plan}, {agreed}"
        if path == "/seen":
            text = "<!doctype html><title>Seen</title><p>sent: " + (" ".join(SENT) or "nothing")
        if path == "/entered":
            sent = "; ".join(sorted((self.headers.get("Cookie") or "").split("; ")))
            text = ENTERED.replace("COOKIES", sent)
        if path == "/given.bin":
            kind, text = "application/octet-stream", "given"
        if path in SCRIPTS:
            kind, text = "text/javascript", SCRIPTS[path]
        if path == "/data.json":
            kind, text = "application/json", '{"a": 1}'
        self.send_response(200 if text else 404)
        self.send_header("Content-Type", kind)
        if path == "/enter":
            self.send_header("Set-Cookie", "for_now=a; Path=/; HttpOnly")
            self.send_header("Set-Cookie", "lasting=b; Path=/; Max-Age=9999; SameSite=Lax")
        self.end_headers()
        self.wfile.write((text or "no such page").encode())

    def log_message(self, *a):
        pass


# The same by a certificate that nobody but this server vouches for, where one was given.
CERTIFICATE = """THE CERTIFICATE"""
if "BEGIN" in CERTIFICATE:
    with tempfile.NamedTemporaryFile("w", suffix=".pem") as pem:
        pem.write(CERTIFICATE)
        pem.flush()
        by = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        by.load_cert_chain(pem.name)
    secure = http.server.ThreadingHTTPServer(("0.0.0.0", 8131), Page)
    secure.socket = by.wrap_socket(secure.socket, server_side=True)
    threading.Thread(target=secure.serve_forever, daemon=True).start()

http.server.ThreadingHTTPServer(("0.0.0.0", 8130), Page).serve_forever()
