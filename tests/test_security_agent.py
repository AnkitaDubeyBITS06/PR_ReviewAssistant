"""Checks for the security agent's code scanner (no server needed)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from security_agent.server import analyse


def rules(code):
    lines = set(range(1, code.count("\n") + 2))      # treat every line as newly added
    return [(f["rule"], f["line"]) for f in analyse("app/x.py", code, lines)]


def test_os_popen_with_input_is_reported():
    assert ("SEC-003", 2) in rules("import os\nos.popen('ls ' + folder)")


def test_os_popen_with_fixed_text_is_fine():
    assert rules("import os\nos.popen('ls -l')") == []


def test_path_built_from_input_is_reported():
    code = "import os\ndef read(name):\n    return open('uploads/' + name).read()\n" \
           "def read2(name):\n    return open(os.path.join('uploads', name)).read()"
    found = rules(code)
    assert ("SEC-009", 3) in found and ("SEC-009", 5) in found


def test_fixed_path_is_fine():
    assert rules("def read():\n    return open('config.ini').read()") == []


def test_random_token_is_reported():
    code = "import random\ndef make_reset_token():\n    return str(random.randint(0, 999999))\n" \
           "session_id = random.random()"
    found = rules(code)
    assert ("SEC-010", 3) in found and ("SEC-010", 4) in found


def test_random_for_non_secrets_is_fine():
    assert rules("import random\ndef pick_colour():\n    return random.choice(['red', 'blue'])") == []
