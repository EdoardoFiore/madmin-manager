"""
Agent compatibility check: plays a manager NEWER than the agent and checks
that the agent follows the compatibility rules of docs/PROTOCOL.md.

It stands in for the backend behind nginx (127.0.0.1:8000), so stop
madmin-manager first and start it again afterwards:

    systemctl stop madmin-manager
    cd /opt/madmin-manager/backend && ../venv/bin/python <path>/scripts/agent-compat-check.py
    systemctl start madmin-manager

(or any path to this file). It waits for a report (nginx checks the
certificate), then:

1. an answer with unknown fields, an unknown config key and a known one, an
   unknown `want` and the known ones (capabilities, facts)
2. the next report carries the capability map and the facts
3. a command unknown to the agent (result: error code "unsupported")
4. a command with an unknown field in its payload (agent.ping still answers)
5. a command with an unknown argument (result: "invalid_args")
6. results come in the reports until acknowledged, once acknowledged never again
7. an answer with a status from the future (503): the agent comes back
8. open_session: the agent opens WSS /agent/session, ignores an unknown frame
   type and answers agent.ping on it

Exit status 0 when every check passed. Uses only the manager's venv
(starlette, uvicorn) and backend/manager/agents/protocol.py.
"""
import asyncio
import json
import os
import sys
import time

sys.path.insert(0, os.getcwd())   # run from the manager's backend/
from manager.agents import protocol  # noqa: E402

import uvicorn  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402
from starlette.routing import Route, WebSocketRoute  # noqa: E402
from starlette.websockets import WebSocket  # noqa: E402

TIMEOUT = 120
results = []
done = asyncio.Event()
reports: asyncio.Queue = asyncio.Queue()
answers: asyncio.Queue = asyncio.Queue()
session_done = asyncio.Event()


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append(ok)
    print(f"{'OK  ' if ok else 'FAIL'} {name}{f': {detail}' if detail and not ok else ''}", flush=True)


def answer(**extra) -> dict:
    return {"v": protocol.PROTOCOL_VERSION, "revision": protocol.PROTOCOL_REVISION,
            "server_time": int(time.time()), "manager_version": "99.0.0", "features": [],
            "config": {}, "ack": {"results": []}, "commands": [], "next_in": 5, **extra}


def command(cmd_id: str, name: str, args: dict, **extra) -> dict:
    return {"id": cmd_id, "name": name, "args": args, "operator": "compat-check",
            "exp": int(time.time()) + 120, **extra}


async def report(request: Request):
    if request.headers.get("x-ssl-client-verify") != "SUCCESS":
        return JSONResponse({"code": protocol.REFUSED_REVOKED}, status_code=403)
    body = protocol.parse_report(await request.body())
    await reports.put(body)
    status, content = await answers.get()
    return JSONResponse(content, status_code=status)


async def next_report() -> dict:
    return await asyncio.wait_for(reports.get(), TIMEOUT)


async def session(ws: WebSocket) -> None:
    if ws.headers.get("x-ssl-client-verify") != "SUCCESS":
        await ws.close(code=protocol.CLOSE_REVOKED)
        return
    await ws.accept()
    await ws.send_text(protocol.frame("frame_from_the_future", {"anything": True}))
    await ws.send_text(protocol.frame(protocol.CMD, {
        "name": protocol.CMD_PING, "args": {}, "operator": "compat-check", "exp": int(time.time()) + 60},
        "compat-session"))
    try:
        while True:
            msg = protocol.parse(await asyncio.wait_for(ws.receive_text(), 30))
            if msg["type"] == protocol.CMD_RESULT and msg["id"] == "compat-session":
                check("8. session opened on request, unknown frame ignored, ping answered",
                      msg["payload"].get("ok") is True, json.dumps(msg["payload"]))
                break
    except asyncio.TimeoutError:
        check("8. ping answered on the session", False, "no result within 30 s")
    session_done.set()
    await ws.close(code=protocol.CLOSE_DONE)


async def scenario() -> None:
    first = await next_report()
    print(f"     agent {first.get('instance_id')} revisions {first.get('revision_min')}-{first.get('revision_max')}")
    await answers.put((200, answer(
        config={"report_interval": 30, "setting.from.the.future": 1},
        want={protocol.WANT_CAPABILITIES: True, protocol.WANT_FACTS: True, "want.from.the.future": {"x": 1}},
        field_from_the_future={"x": [1, 2]},
        commands=[command("compat-1", "command.from.the.future", {}),
                  command("compat-2", protocol.CMD_PING, {}, field_from_the_future=1),
                  command("compat-3", protocol.CMD_PING, {"argument_from_the_future": 1})])))

    second = await next_report()
    check("1. unknown answer fields, config key and want ignored", True)
    check("2. capability map sent when wanted", isinstance(second.get("capabilities"), dict),
          str(second.get("capabilities"))[:80])
    check("2. facts sent when wanted", isinstance(second.get("facts"), dict))
    got = {}
    rep = second
    deadline = time.monotonic() + 60
    while True:
        for r in rep.get("results") or []:
            got[r.get("id")] = r.get("result")
        if all(k in got for k in ("compat-1", "compat-2", "compat-3")) or time.monotonic() > deadline:
            break
        await answers.put((200, answer()))   # nothing acknowledged: they must come again
        rep = await next_report()
    check("3. unknown command -> unsupported",
          protocol.error_parts(got.get("compat-1") or {})[0] == protocol.ERR_UNSUPPORTED, json.dumps(got.get("compat-1")))
    check("4. unknown payload field ignored", (got.get("compat-2") or {}).get("ok") is True, json.dumps(got.get("compat-2")))
    check("5. unknown argument -> invalid_args",
          protocol.error_parts(got.get("compat-3") or {})[0] == protocol.ERR_INVALID_ARGS, json.dumps(got.get("compat-3")))
    await answers.put((200, answer(ack={"results": ["compat-1", "compat-2", "compat-3"]})))

    after = await next_report()
    again = {r.get("id") for r in after.get("results") or []} & {"compat-1", "compat-2", "compat-3"}
    check("6. acknowledged results not sent again", not again, str(again))
    await answers.put((503, {"detail": "status from the future"}))

    back = await next_report()
    check("7. comes back after a failed report", back.get("instance_id") == first.get("instance_id"))
    await answers.put((200, answer(open_session=True)))
    try:
        await asyncio.wait_for(session_done.wait(), 60)
    except asyncio.TimeoutError:
        check("8. session opened on request", False, "no session within 60 s")
    # Whatever comes next gets a plain answer until the check ends
    done.set()


async def drain() -> None:
    while True:
        await reports.get()
        await answers.put((200, answer(next_in=60)))


async def main() -> int:
    app = Starlette(routes=[Route("/agent/report", report, methods=["POST"]),
                            WebSocketRoute("/agent/session", session)])
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8000, log_level="warning"))
    serve = asyncio.create_task(server.serve())
    print("Waiting for a report (within the agent's report interval)...", flush=True)
    run = asyncio.create_task(scenario())
    try:
        await asyncio.wait_for(done.wait(), 600)
    except asyncio.TimeoutError:
        check("scenario finished within 10 minutes", False)
    run.cancel()
    asyncio.create_task(drain())
    server.should_exit = True
    await serve
    ok = bool(results) and all(results)
    print("PASSED" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
