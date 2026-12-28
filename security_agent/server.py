"""Security review agent (A2A 1.0), 'owned by another team': it imports nothing from reviewbot."""
import ast, os, re
import uvicorn
from starlette.applications import Starlette
from a2a.helpers import get_data_parts, new_data_part, new_task_from_user_message
from a2a.server.agent_execution import AgentExecutor
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill

PORT = int(os.getenv("SECURITY_PORT", "9100"))


def analyse(path, source, added):
    if not path.endswith(".py"):
        return []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    found = []

    def hit(node, rule, severity, message):
        if node.lineno in added:
            found.append(dict(file=path, line=node.lineno, rule=rule, severity=severity, message=message))

    dynamic = {}  # names assigned from a string built at runtime
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and _built(n.value):
            dynamic.update({t.id: True for t in n.targets if isinstance(t, ast.Name)})
    secret_lines = _secret_lines(tree)
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        name = ast.unparse(n.func)
        kw = {k.arg: k.value for k in n.keywords}
        first = n.args[0] if n.args else None
        if name.endswith(("execute", "executemany")) and first is not None and (
                _built(first) or (isinstance(first, ast.Name) and first.id in dynamic)):
            hit(n, "SEC-002", "critical", "SQL query is built from strings (injection).")
        shell = isinstance(kw.get("shell"), ast.Constant) and kw["shell"].value is True
        if (shell or name in ("os.system", "os.popen")) and not isinstance(first, ast.Constant):
            hit(n, "SEC-003", "critical", "Shell command built from variable input.")
        if name in ("eval", "exec") and not isinstance(first, ast.Constant):
            hit(n, "SEC-004", "critical", "eval/exec on a non-constant value.")
        if name in ("pickle.loads", "pickle.load") or (name == "yaml.load" and "SafeLoader" not in ast.unparse(n)):
            hit(n, "SEC-005", "high", "Unsafe deserialisation of data.")
        if isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False:
            hit(n, "SEC-006", "high", "TLS certificate verification is disabled.")
        if name in ("hashlib.md5", "hashlib.sha1") and re.search(r"(?i)passw|pwd", ast.unparse(n)):
            hit(n, "SEC-007", "high", "Weak hash used for a password.")
        if name in ("open", "send_file", "os.remove") and first is not None and _path_from_input(first):
            hit(n, "SEC-009", "high", "File path is built from input; check it cannot escape the folder (../).")
        if name.startswith("random.") and n.lineno in secret_lines:
            hit(n, "SEC-010", "high", "The random module is guessable; use the secrets module for tokens.")
    return found


SECRET_NAME = re.compile(r"(?i)token|passw|secret|otp|nonce|salt|session|api_?key")


def _secret_lines(tree):
    """Line numbers of code that makes a secret: inside a function or assignment with a secret-sounding name."""
    lines = set()
    for n in ast.walk(tree):
        named = (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and SECRET_NAME.search(n.name)) or (
            isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and SECRET_NAME.search(t.id) for t in n.targets))
        if named:
            lines |= {c.lineno for c in ast.walk(n) if hasattr(c, "lineno")}
    return lines


def _path_from_input(node):
    """A path made by joining text with a variable, e.g. "uploads/" + name or os.path.join(BASE, name)."""
    if _built(node):
        return True
    return (isinstance(node, ast.Call) and ast.unparse(node.func) == "os.path.join"
            and any(not isinstance(a, ast.Constant) for a in node.args[1:]))


def _built(node):
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not all(isinstance(x, ast.Constant) for x in (node.left, node.right))
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"


class SecurityExecutor(AgentExecutor):
    async def execute(self, context, event_queue):
        task = context.current_task
        if task is None:
            task = new_task_from_user_message(context.message)
            await event_queue.enqueue_event(task)
        updater = TaskUpdater(event_queue, task.id, task.context_id)
        findings = []
        for payload in get_data_parts(context.message.parts):
            for f in payload.get("files", [])[:100]:
                findings += analyse(f["path"], f["content"], {int(x) for x in f["added"]})
        await updater.add_artifact([new_data_part({"findings": findings})], name="findings")
        await updater.complete()

    async def cancel(self, context, event_queue):
        await TaskUpdater(event_queue, context.task_id, context.context_id).cancel()


def build_app():
    card = AgentCard(
        name="Security Review Agent", description="Finds security defects in changed code.", version="1.0.0",
        supported_interfaces=[AgentInterface(url=f"http://127.0.0.1:{PORT}/", protocol_binding="JSONRPC", protocol_version="1.0")],
        capabilities=AgentCapabilities(streaming=False),
        default_input_modes=["application/json"], default_output_modes=["application/json"],
        skills=[AgentSkill(id="security-review", name="Security review", tags=["security", "python"],
                           description="Returns findings with file, line, rule and severity.")])
    handler = DefaultRequestHandler(SecurityExecutor(), InMemoryTaskStore(), card)
    return Starlette(routes=create_agent_card_routes(card) + create_jsonrpc_routes(handler, "/"))


if __name__ == "__main__":
    uvicorn.run(build_app(), host="127.0.0.1", port=PORT, log_level="error")
