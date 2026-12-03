"""Devops family: the cases the lab recordings do not cover."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

from sussus.plugins.replay import ReplayContext
from sussus.plugins_builtin.docker_registry_open import repositories
from sussus.plugins_builtin.jenkins_anonymous_read import PLUGIN as JENKINS
from sussus.plugins_builtin.jenkins_anonymous_read import UNSECURED, root_info
from sussus.plugins_builtin.kubernetes_anonymous_access import list_names

FIXTURES = Path(__file__).parents[1] / "fixtures" / "plugins"


def test_parsers_refuse_lookalikes() -> None:
    assert repositories(b'{"repositories": ["a", "b"]}') == ["a", "b"]
    assert repositories(b'{"repositories": [1]}') is None
    assert repositories(b"[]") is None
    assert root_info(b'{"jobs": "x"}') is None
    assert root_info(b"not json") is None
    assert list_names(b'{"kind": "PodList", "items": []}', "NamespaceList") is None
    assert list_names(b'{"kind": "Status", "code": 403}', "PodList") is None
    pods = b'{"kind": "PodList", "items": [{"metadata": {"name": "p", "namespace": "n"}}, 3]}'
    assert list_names(pods, "PodList") == ["n/p"]


async def test_jenkins_with_security_off_is_critical() -> None:
    path = FIXTURES / "jenkins-anonymous-read" / "172.28.0.122_8080.json"
    data = copy.deepcopy(json.loads(path.read_text(encoding="utf-8")))
    response = data["events"][0]["response"]
    body = json.loads(base64.b64decode(response["body"]))
    body["useSecurity"] = False
    response["body"] = base64.b64encode(json.dumps(body).encode()).decode()
    ctx = ReplayContext(data)
    [observation] = await JENKINS.run(ctx)
    ctx.finish()
    assert observation.cvss_v31 == UNSECURED
    assert "security is switched off" in observation.summary
