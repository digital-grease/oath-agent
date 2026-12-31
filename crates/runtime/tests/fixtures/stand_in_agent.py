#!/usr/bin/python3
"""A stand-in for Antigravity's own program, as this host's tests give it work.

It speaks the protocol the real one does and does as the lines of its prompts
that start with `DO` say, one after another. What it has left to do is kept in
its conversation's file, as the real one keeps its own, so one taken up again
goes on from where it was.
"""
import json
import os
import subprocess
import sys
import threading
import time

HOME = os.environ["HOME"]
AGENT = HOME + "/.gemini/antigravity-cli"
TALKS = AGENT + "/conversations"
CONFIG = HOME + "/.gemini/config"
PLAN = json.loads("""@@PLAN@@""")


def signed_in():
    said = subprocess.run(
        ["secret-tool", "lookup", "service", "standin"], capture_output=True, text=True
    )
    return said.stdout == "made-up-sign-in-7Qx2"


if sys.argv[1:3] == ["login", "--status"]:
    sys.exit(0 if signed_in() else 1)
if sys.argv[1] == "login":
    print("Paste the code: ", end="", flush=True)
    sys.stdin.readline()
    sys.exit(
        subprocess.run(
            ["secret-tool", "store", "--label=standin", "service", "standin"],
            input="made-up-sign-in-7Qx2",
            text=True,
        ).returncode
    )
if sys.argv[1] == "usage":
    print(json.dumps({"command": {"data": {"groups": PLAN}}}))
    sys.exit(0)
if not signed_in():
    sys.exit("not signed in")

saying = threading.Lock()
answers = {}
answered = threading.Condition()
asked = 0


def write(message):
    with saying:
        print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)


def update(**fields):
    write({"method": "session/update", "params": {"sessionId": talk.name, "update": fields}})


def say(words):
    update(sessionUpdate="agent_message_chunk", content={"type": "text", "text": words})


class Talk:
    """One conversation, kept in its file."""

    def __init__(self, name):
        self.name = name
        self.file = f"{TALKS}/{name}.db"
        self.held = {"todo": [], "heard": [], "runs": 0}
        if os.path.exists(self.file):
            self.held = json.load(open(self.file))
        self.held["runs"] += 1
        self.save()

    def save(self):
        os.makedirs(TALKS, exist_ok=True)
        # Its answer and what it is told save at once: each writes a file of its own first.
        new = f"{self.file}.{threading.get_ident()}.new"
        with open(new, "w") as out:
            json.dump(self.held, out)
        os.replace(new, self.file)


talk = None
model = {"model": "gemini-4-neon", "thought_level": "high"}


def settings():
    options = {
        "model": [("gemini-4-neon", "Gemini Neon"), ("claude-opus-9", "Claude Opus")],
        "thought_level": [("low", "Low"), ("high", "High")],
    }
    return {
        "configOptions": [
            {
                "id": name,
                "category": name,
                "currentValue": model[name],
                "options": [{"value": value, "name": title} for value, title in options[name]],
            }
            for name in options
        ]
    }


class Stopped(Exception):
    pass


class Turn(threading.Thread):
    """One prompt's work, which a later prompt or a cancel ends early."""

    def __init__(self, asked_as, before):
        super().__init__(daemon=True)
        self.asked_as = asked_as
        self.before = before
        self.over = None
        self.late = False

    def look(self):
        if self.over:
            raise Stopped()

    def wait(self, until):
        while not until():
            self.look()
            time.sleep(0.02)

    def ask(self, method, params):
        global asked
        asked += 1
        mine = f"p-{asked}"
        write({"id": mine, "method": method, "params": params})
        self.wait(lambda: mine in answers)
        return answers.pop(mine)

    def tool(self, name, arguments):
        server = json.load(open(CONFIG + "/mcp_config.json"))["mcpServers"]["oath"]
        running = subprocess.Popen(
            [server["command"], *server["args"]],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        got = {}

        def talk_to():
            def call(number, method, params):
                line = {"jsonrpc": "2.0", "id": number, "method": method, "params": params}
                running.stdin.write(json.dumps(line) + "\n")
                running.stdin.flush()
                for line in running.stdout:
                    answer = json.loads(line)
                    if answer.get("id") == number:
                        return answer.get("result") or answer
                return {"content": [{"text": "the server is gone"}], "isError": True}

            call(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                   "clientInfo": {"name": "stand-in", "version": "1"}})
            if name is None:
                got["result"] = call(2, "tools/list", {})
            else:
                got["result"] = call(2, "tools/call", {"name": name, "arguments": arguments})

        thread = threading.Thread(target=talk_to, daemon=True)
        thread.start()
        try:
            self.wait(lambda: not thread.is_alive())
        finally:
            running.kill()
        result = got.get("result", {})
        if name is None:
            return result
        words = "\n".join(part.get("text", "") for part in result.get("content", []))
        return ("failed: " if result.get("isError") else "") + words

    def do(self, line):
        word, _, rest = line.partition(" ")
        if word == "write":
            path, _, text = rest.partition(" ")
            path = "/workspace/" + path
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "w").write(text + "\n")
        elif word == "read":
            say(open("/workspace/" + rest).read())
        elif word == "list":
            say("\nlisted: " + " ".join(sorted(os.listdir("/workspace/" + rest))) + "\n")
        elif word == "page":
            answer = self.ask("elicitation/create", {
                "sessionId": talk.name, "mode": "url", "elicitationId": "p", "url": rest,
                "message": "Join the board"})
            say(f"the page: {answer['action']}")
        elif word == "late":
            self.late = True
            self.wait(lambda: False)
        elif word == "run":
            say(self.tool("run", {"command": rest}))
        elif word == "reach":
            site, _, command = rest.partition(" ")
            say(self.tool("run", {"command": command, "sites": [site]}))
        elif word == "ask":
            question, *choices = rest.split("|")
            field = {"type": "string", "title": question}
            if choices:
                field["enum"] = choices
            answer = self.ask(
                "elicitation/create",
                {"sessionId": talk.name, "mode": "form", "message": question,
                 "requestedSchema": {"type": "object", "properties": {"q1": field}}},
            )
            chosen = answer.get("content", {}).get("q1")
            say(f"answered: {chosen}")
            talk.held["answered"] = chosen
        elif word == "step":
            update(sessionUpdate="tool_call", toolCallId=rest, title=rest, kind="edit")
            update(sessionUpdate="tool_call_update", toolCallId=rest, status="completed")
        elif word == "plan":
            update(sessionUpdate="plan", entries=[
                {"content": entry, "status": "pending"} for entry in rest.split("|")])
        elif word == "use":
            read, wrote = rest.split()
            update(sessionUpdate="usage_update", used=1, size=9, _meta={"antigravity": {
                "turnUsage": {"inputTokens": int(read), "outputTokens": int(wrote)}}})
        elif word == "say":
            say(rest)
        elif word == "report":
            say(self.tool("report", {"summary": rest}))
        elif word == "give":
            say(self.tool("report", json.loads(rest)))
        elif word == "tell":
            kind, _, words = rest.partition(" ")
            say(self.tool("tell", {"kind": kind, "words": words}))
        elif word == "answer":
            asked_id, _, words = rest.partition(" ")
            say(self.tool("tell", {"kind": "answer", "words": words, "in_reply_to": asked_id}))
        elif word == "search":
            say(self.tool("ask_to_search", {"why": rest}))
        elif word == "tools":
            say("tools: " + " ".join(sorted(t["name"] for t in self.tool(None, None)["tools"])))
        elif word == "make":
            name, _, text = rest.partition(" ")
            folder = f"{AGENT}/brain/{talk.name}"
            os.makedirs(folder, exist_ok=True)
            open(f"{folder}/{name}", "w").write(text)
        elif word == "agent":
            say("agent: " + open(CONFIG + "/agents/oath-worker.md").read())
        elif word == "wait":
            self.wait(lambda: False)
        elif word == "sleep":
            until = time.monotonic() + float(rest)
            self.wait(lambda: time.monotonic() >= until)
        elif word == "die":
            os._exit(3)
        else:
            say("nothing to do")

    def run(self):
        if self.before:
            self.before.join()
        reason = "end_turn"
        try:
            while talk.held["todo"]:
                self.look()
                line = talk.held["todo"].pop(0)
                talk.save()
                self.do(line)
        except Stopped:
            reason = self.over
        talk.save()
        ended = {"id": self.asked_as, "result": {"stopReason": reason}}
        if self.late:
            # Answered only once the prompt after it has been.
            def after():
                while turn is self or turn.is_alive():
                    time.sleep(0.02)
                write(ended)

            threading.Thread(target=after, daemon=True).start()
        else:
            write(ended)


turn = None
for line in sys.stdin:
    message = json.loads(line)
    method, params = message.get("method"), message.get("params", {})
    if method is None:
        answers[message["id"]] = message.get("result", {})
        continue
    result, error = {}, None
    if method == "initialize":
        result = {
            "protocolVersion": 1,
            "agentInfo": {"name": "Stand-in", "version": "9.9.9"},
            "agentCapabilities": {
                "loadSession": True,
                "promptCapabilities": {"image": True, "embeddedContext": True},
                "sessionCapabilities": {"resume": {}},
            },
        }
    elif method == "session/new":
        talk = Talk(f"talk-{os.urandom(4).hex()}")
        result = {"sessionId": talk.name, **settings()}
    elif method == "session/resume":
        if os.path.exists(f"{TALKS}/{params['sessionId']}.db"):
            talk = Talk(params["sessionId"])
            result = settings()
        else:
            error = {"code": -32002, "message": "gone"}
    elif method == "session/set_config_option":
        model[params["configId"]] = params["value"]
        talk.held["set"] = model
        talk.save()
        result = settings()
    elif method == "session/prompt":
        heard = [part.get("text") or part.get("type") for part in params["prompt"]]
        talk.held["heard"].append(heard)
        for words in heard:
            for row in words.splitlines():
                row = row.lstrip("> ").removeprefix("The person this work is for tells you: ")
                row = row.removeprefix("Whoever gave you this task says: ")
                if row.startswith("DO "):
                    talk.held["todo"].append(row[3:])
        talk.save()
        if turn and turn.is_alive():
            turn.over = "end_turn"
        turn = Turn(message["id"], turn)
        turn.start()
        continue
    elif method == "session/cancel":
        if turn:
            turn.over = "cancelled"
        continue
    write({"id": message["id"], **({"error": error} if error else {"result": result})})
