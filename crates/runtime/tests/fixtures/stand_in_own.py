#!/usr/bin/python3
"""A stand-in for an agent program its person gives the command of.

It speaks the protocol, says by it how it signs a person in, keeps what it is
told in files of its own naming, runs its commands at terminals of its client's
where it is offered them, and does as the lines of its prompts that start with
`DO` say. It does nothing before it is signed in, by a word typed at a terminal
or a key it is started with.
"""
import json
import os
import subprocess
import sys

HOME = os.environ["HOME"]
KEPT = HOME + "/.own/auth.json"
TALKS = HOME + "/.own/sessions"

if sys.argv[1:] == ["acp", "--login"]:
    # Drawn as such a program draws, and only at a real terminal.
    if not (sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get("LOGIN") == "1"):
        sys.exit("no terminal to sign in at")
    size = os.get_terminal_size()
    print(f"\x1b[2JOwn, {size.columns} wide. The word: ", end="", flush=True)
    if input() != "open":
        print("that is not the word")
        sys.exit(1)
    os.makedirs(os.path.dirname(KEPT), exist_ok=True)
    open(KEPT, "w").write(json.dumps({"token": "made-up-token-3Rv"}))
    print("signed in")
    sys.exit(0)
if sys.argv[1:] != ["acp"]:
    sys.exit("what is that?")



class Stopped(Exception):
    pass


def in_a_browser(opens):
    """Sign a person in by a page that comes back here, as many programs do."""
    import http.server
    import threading
    import urllib.parse

    codes = []

    class Back(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked = urllib.parse.urlsplit(self.path)
            codes.extend(urllib.parse.parse_qs(asked.query).get("code", []))
            words = b"You may close this."
            self.send_response(200)
            self.send_header("Content-Length", str(len(words)))
            self.end_headers()
            self.wfile.write(words)
            threading.Thread(target=server.shutdown).start()

        def log_message(self, *_):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Back)
    back = f"http://localhost:{server.server_port}/back"
    if not opens("https://vendor.test/in?" + urllib.parse.urlencode({"send_to": back})):
        return False
    server.serve_forever()
    if codes != ["open"]:
        return False
    os.makedirs(os.path.dirname(KEPT), exist_ok=True)
    open(KEPT, "w").write(json.dumps({"token": "made-up-token-3Rv"}))
    return True


def opens_itself(page):
    return subprocess.run(["xdg-open", page], stdout=subprocess.DEVNULL).returncode == 0


def asks_for(page):
    write({"id": "page", "method": "elicitation/create", "params": {
        "mode": "url", "elicitationId": "p", "url": page, "message": "Sign in there"}})
    for line in sys.stdin:
        message = json.loads(line)
        if message.get("id") == "page":
            return message["result"]["action"] == "accept"


model = "swift"


def settings():
    """Its models, in groups, as a program with several vendors' lists them."""
    groups = {"Ours": ["swift", "deep"], "Theirs": ["other"]}
    return {"configOptions": [{
        "id": "m", "category": "model", "name": "Model", "currentValue": model,
        "options": [{"group": name, "name": name,
                     "options": [{"value": one, "name": one.title()} for one in models]}
                    for name, models in groups.items()]}]}


by_key = False
talk = None
servers = []
asked = 0


def signed_in():
    return by_key or os.path.exists(KEPT)


def write(message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)


def say(words):
    write({"method": "session/update", "params": {"sessionId": talk["id"], "update": {
        "sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": words}}}})


def ask(method, params):
    global asked
    asked += 1
    mine = f"own-{asked}"
    write({"id": mine, "method": method, "params": {"sessionId": talk["id"], **params}})
    for line in sys.stdin:
        message = json.loads(line)
        if message.get("id") == mine:
            return message["result"] if "result" in message else message["error"]


def keep():
    folder = f"{TALKS}/2026/{talk['id']}"
    os.makedirs(folder, exist_ok=True)
    open(folder + "/talk.json", "w").write(json.dumps(talk))


def tool(name, arguments):
    server = servers[0]
    lines = [
        {"id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "own", "version": "1"}}},
        {"id": 2, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
    ]
    running = subprocess.Popen(
        [server["command"], *server["args"]],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    for line in lines:
        running.stdin.write(json.dumps({"jsonrpc": "2.0", **line}) + "\n")
        running.stdin.flush()
        for answer in running.stdout:
            answer = json.loads(answer)
            if answer.get("id") == line["id"]:
                break
    running.kill()
    return "\n".join(part.get("text", "") for part in answer["result"]["content"])


def do(line):
    word, _, rest = line.partition(" ")
    if word == "write":
        path, _, text = rest.partition(" ")
        open("/workspace/" + path, "w").write(text + "\n")
    elif word == "terminal":
        may = ask("session/request_permission", {
            "toolCall": {"toolCallId": "t", "title": rest, "kind": "execute"},
            "options": [{"optionId": "yes", "kind": "allow_once"},
                        {"optionId": "no", "kind": "reject_once"}]})
        if may["outcome"].get("optionId") != "yes":
            return say("may not run it")
        made = ask("terminal/create", {"command": rest})
        if "terminalId" not in made:
            return say(f"no terminal: {made}")
        its = {"terminalId": made["terminalId"]}
        ended = ask("terminal/wait_for_exit", its)
        shown = ask("terminal/output", its)
        ask("terminal/release", its)
        say(f"it ended {ended['exitCode']} and showed {shown['output']!r}")
    elif word == "look":
        may = ask("session/request_permission", {
            "toolCall": {"toolCallId": "l", "title": rest, "kind": "fetch"},
            "options": [{"optionId": "yes", "kind": "allow_once"},
                        {"optionId": "no", "kind": "reject_once"}]})
        say(f"to look: {may['outcome'].get('optionId')}")
    elif word == "cost":
        write({"method": "session/update", "params": {"sessionId": talk["id"], "update": {
            "sessionUpdate": "usage_update", "used": 1, "size": 9,
            "cost": {"amount": float(rest), "currency": "USD"}}}})
    elif word == "project":
        try:
            say(f"{rest} says: {open('/workspace/' + rest).read()!r}")
        except OSError as error:
            say(f"{rest}: {error.strerror}")
    elif word == "key":
        say(f"the key it has: {os.environ.get('OWN_KEY')}")
    elif word == "shown":
        say("shown: " + open(HOME + "/" + rest).read())
    elif word == "heard":
        say(f"heard {len(talk['heard'])} prompts in {talk['id']} as {model}")
    elif word == "report":
        say(tool("report", {"summary": rest}))
    elif word == "wait":
        # Until it is told to stop: it takes nothing more in the turn it is in.
        for line in sys.stdin:
            if json.loads(line).get("method") == "session/cancel":
                raise Stopped


for line in sys.stdin:
    message = json.loads(line)
    method, params = message.get("method"), message.get("params", {})
    if "id" not in message:
        continue
    result, error = {}, None
    if method == "initialize":
        can = params["clientCapabilities"]
        ways = [{"id": "key", "name": "By a key"}]
        if not os.environ.get("OWN_KEY"):
            ways.append({"id": "web", "name": "In a browser"})
            ways.append({"id": "asked", "name": "In a browser its client opens"})
        if can.get("auth", {}).get("terminal"):
            ways.append({"id": "here", "name": "At a terminal", "type": "terminal",
                         "args": ["--login"], "env": {"LOGIN": "1"}})
        result = {"protocolVersion": 1, "agentInfo": {"name": "Own", "version": "0.3"},
                  "agentCapabilities": {"loadSession": True, "auth": {"logout": {}}},
                  "authMethods": ways}
    elif method == "logout":
        os.remove(KEPT)
    elif method == "authenticate" and params["methodId"] in ("web", "asked"):
        way = opens_itself if params["methodId"] == "web" else asks_for
        if not signed_in() and not in_a_browser(way):
            error = {"code": -32603, "message": "the page did not sign you in"}
    elif method == "authenticate":
        by_key = params["methodId"] == "key" and bool(os.environ.get("OWN_KEY"))
        if not by_key:
            error = {"code": -32603, "message": "no key"}
    elif not signed_in():
        error = {"code": -32000, "message": "sign in first"}
    elif method == "session/new":
        servers = params["mcpServers"]
        talk = {"id": "own-" + os.urandom(4).hex(), "heard": []}
        keep()
        result = {"sessionId": talk["id"], **settings()}
    elif method == "session/load":
        servers = params["mcpServers"]
        try:
            talk = json.load(open(f"{TALKS}/2026/{params['sessionId']}/talk.json"))
            result = settings()
        except FileNotFoundError:
            error = {"code": -32002, "message": "gone"}
    elif method == "session/set_config_option":
        model = params["value"]
        result = settings()
    elif method == "session/prompt":
        words = "\n".join(part.get("text", "") for part in params["prompt"])
        talk["heard"].append(words)
        keep()
        result = {"stopReason": "end_turn"}
        try:
            for row in words.splitlines():
                row = row.lstrip("> ")
                if row.startswith("DO "):
                    do(row[3:])
        except Stopped:
            result = {"stopReason": "cancelled"}
    write({"id": message["id"], **({"error": error} if error else {"result": result})})
