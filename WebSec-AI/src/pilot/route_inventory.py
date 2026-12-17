"""Bounded, source-only inventory of literal HTTP route registrations.

Paths are framework route templates, not example URLs. ``None`` means the
effective template could not be established; see ``registration.declared_path``
for a locally declared literal. Methods and auth references are syntactic
evidence only (no implicit methods or guarantees about enforcement).
Only recognized registration forms and local literal mounts are followed.
Standalone Django ``urls.py`` and Laravel ``routes/web.php`` use their
conventional root paths unless explicit configuration is detected.
"""

from __future__ import annotations

import ast
from collections import defaultdict
from dataclasses import dataclass, field
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import stat
import tokenize


_SUFFIXES = {".py", ".js", ".cjs", ".mjs", ".php"}
_EXCLUDED = {
    "__pycache__", "__pypackages__", "bower_components", "build", "dist", "env",
    "node_modules", "site-packages", "vendor", "venv", "virtualenv",
}
_FILE_BYTES = 256 * 1024
_TOTAL_BYTES = 20 * 1024 * 1024
_ENTRIES = 20_000
_FILES = 2_000
_DEPTH = 32
_TOKENS = 40_000
_ROUTES = 20_000
_MOUNT_CONTEXTS = 64
_MOUNT_WORK = 50_000
_TEMPLATE_CHARS = 4_096
_HTTP = {"get", "post", "put", "patch", "delete", "head", "options", "trace", "connect"}


class _Warnings:
    def __init__(self):
        self.messages: dict[str, None] = {}
        self.overflow = False

    def add(self, message):
        if len(self.messages) < 200:
            self.messages[message] = None
        elif message not in self.messages:
            self.overflow = True

    def result(self):
        return [*self.messages, *(["Additional inventory warnings omitted"] if self.overflow else [])]


def _is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _read_sources(root, warnings):
    # Do not resolve(): doing so before checking would hide linked ancestors.
    root = root.absolute()
    if root.anchor.startswith("\\\\"):
        warnings.add("Source root must be local; UNC and Windows device paths are not inventoried")
        return
    try:
        for parent in (*reversed(root.parents), root):
            info = parent.lstat()
            if _is_link(info) or not stat.S_ISDIR(info.st_mode):
                warnings.add("Source root must be a directory without symlink or reparse ancestors")
                return
    except OSError:
        warnings.add("Source root is not an accessible directory")
        return

    stack = [(root, 0)]
    entries = files = total = 0
    while stack:
        directory, depth = stack.pop()
        try:
            if _is_link(directory.lstat()):
                continue
            with os.scandir(directory) as listing:
                children = []
                for entry in listing:
                    entries += 1
                    if entries > _ENTRIES:
                        warnings.add("Source directory entry limit reached; inventory is partial")
                        return
                    children.append(entry)
        except OSError:
            warnings.add(f"{directory.relative_to(root).as_posix()}: could not list directory")
            continue
        subdirs = []
        for entry in sorted(children, key=lambda item: item.name):
            path = Path(entry.path)
            rel = path.relative_to(root).as_posix()
            if entry.name.startswith(".") or entry.name.lower() in _EXCLUDED:
                continue
            try:
                info = entry.stat(follow_symlinks=False)
                if _is_link(info):
                    continue
                if stat.S_ISDIR(info.st_mode):
                    if depth < _DEPTH:
                        subdirs.append((path, depth + 1))
                    else:
                        warnings.add(f"{rel}: source directory depth limit reached")
                    continue
                if not stat.S_ISREG(info.st_mode) or path.suffix.lower() not in _SUFFIXES:
                    continue
                # Windows DirEntry.stat() can omit inode/device identity.
                info = path.lstat()
                if _is_link(info) or not stat.S_ISREG(info.st_mode):
                    continue
                files += 1
                if files > _FILES or total + min(info.st_size, _FILE_BYTES + 1) > _TOTAL_BYTES:
                    warnings.add("Source file or total byte limit reached; inventory is partial")
                    return
                if info.st_size > _FILE_BYTES:
                    warnings.add(f"{rel}: source file exceeds byte limit")
                    continue
                flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
                flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                with os.fdopen(os.open(path, flags), "rb") as source:
                    opened = os.fstat(source.fileno())
                    if _is_link(opened) or not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
                        continue
                    data = source.read(min(_FILE_BYTES, _TOTAL_BYTES - total) + 1)
                total += len(data)
                if total > _TOTAL_BYTES:
                    warnings.add("Source total byte limit reached; inventory is partial")
                    return
                if len(data) > _FILE_BYTES:
                    warnings.add(f"{rel}: source file exceeds byte limit")
                    continue
                if path.suffix.lower() == ".py":
                    encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
                else:
                    encoding = "utf-8-sig"
                yield rel, data.decode(encoding)
            except (OSError, UnicodeError, SyntaxError):
                warnings.add(f"{rel}: could not read source")
        stack.extend(reversed(subdirs))


_Key = tuple[str, str]


@dataclass
class _Owner:
    framework: str
    kind: str
    prefix: str | None = ""
    refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Mount:
    parent: _Key
    file: str
    line: int
    prefix: str | None
    refs: tuple[str, ...] = ()
    replace: bool = False


@dataclass
class _Route:
    owner: _Key
    line: int
    style: str
    path: str | None
    methods: list[str]
    controller: str | None
    refs: tuple[str, ...] = ()
    params: tuple[str, ...] = ()
    literal_template: bool = True


def _join(*parts):
    """Join template boundaries without normalizing internal or trailing slashes."""
    if any(part is None for part in parts):
        return None
    result = ""
    for part in parts:
        if part:
            result = result.removesuffix("/") + (part if part.startswith("/") else "/" + part)
    return (result or "/") if len(result) <= _TEMPLATE_CHARS else None


def _compose(framework, *parts, final=False):
    if framework != "django":
        return _join(*parts)
    if any(part is None for part in parts):
        return None
    # Django's RoutePattern consumes text, not slash-delimited mount segments.
    result = ("/" if final else "") + "".join(parts)
    return result if len(result) <= _TEMPLATE_CHARS else None


def _auth(refs):
    authn, authz = [], []
    for ref in dict.fromkeys(refs):
        name = " ".join(
            re.findall(r"[A-Za-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", ref))
        ).lower()
        if re.search(r"\b(auth|authn|authenticate|authenticated|authentication|login|jwt|passport|sanctum|"
                     r"oauth2?|token)\b|\b(current|active) user\b", name):
            authn.append(ref)
        if re.search(r"\b(authz|authorize|authorization|authorise|permission|permissions|role|roles|"
                     r"admin|staff|policy|policies|scope|scopes|can|ability|abilities)\b", name):
            authz.append(ref)
    return authn, authz


def _path_parameters(framework, path):
    patterns = {
        "express": r'(?<!\\):(?:"([^"]+)"|([A-Za-z_][A-Za-z_0-9]*))',
        "flask": r"<(?:[^<>]+:)?([A-Za-z_][A-Za-z_0-9]*)>",
        "django": r"<(?:[^<>]+:)?([A-Za-z_][A-Za-z_0-9]*)>",
        "fastapi": r"\{([A-Za-z_][A-Za-z_0-9]*)(?::[^}]+)?\}",
        "laravel": r"\{([A-Za-z_][A-Za-z_0-9]*)\??\}",
    }
    return [
        next(group for group in match.groups() if group is not None)
        for match in re.finditer(patterns[framework], path or "")
    ]


@dataclass
class _Inventory:
    warnings: _Warnings
    owners: dict[_Key, _Owner] = field(default_factory=dict)
    parents: dict[_Key, list[_Mount]] = field(default_factory=lambda: defaultdict(list))
    routes: list[_Route] = field(default_factory=list)
    mount_work: int = 0

    def mount(self, child, edge):
        if child in self.owners and edge.parent in self.owners:
            self.parents[child].append(edge)

    def add(self, route):
        if route.path is not None and len(route.path) > _TEMPLATE_CHARS:
            route.path = None
        if len(self.routes) < _ROUTES:
            self.routes.append(route)
        else:
            self.warnings.add("Route record limit reached; inventory is partial")

    def contexts(self, key):
        # Walk reverse mount edges without recursively combining large mount graphs.
        contexts = []
        stack = [(key, (), frozenset())]
        while stack and len(contexts) < _MOUNT_CONTEXTS:
            current, trail, seen = stack.pop()
            self.mount_work += 1
            if self.mount_work > _MOUNT_WORK:
                self.warnings.add("Mount resolution work limit reached; inventory is partial")
                break
            if current in seen or len(trail) >= _DEPTH:
                self.warnings.add(f"{key[0]}: cyclic or over-deep mount chain for {key[1]}")
                contexts.append((None, (), ()))
                continue
            owner = self.owners[current]
            edges = self.parents.get(current, ())
            if owner.kind == "root" or (owner.kind == "app" and not edges):
                prefix, refs, mounts = owner.prefix, owner.refs, []
                for child, edge in reversed(trail):
                    child_owner = self.owners[child]
                    child_prefix = "" if edge.replace else child_owner.prefix
                    prefix = _compose(owner.framework, prefix, edge.prefix, child_prefix)
                    refs += edge.refs + child_owner.refs
                    mounts.append(edge)
                contexts.append((prefix, refs, tuple(mounts)))
            if edges:
                remaining = _MOUNT_CONTEXTS - len(contexts) - len(stack)
                if len(edges) > remaining:
                    self.warnings.add(f"{key[0]}: mount context limit reached for {key[1]}")
                for edge in reversed(edges[:max(0, remaining)]):
                    stack.append((edge.parent, (*trail, (current, edge)), seen | {current}))
            elif owner.kind not in {"app", "root"}:
                refs = owner.refs
                for child, edge in reversed(trail):
                    refs += edge.refs + self.owners[child].refs
                contexts.append((None, refs, tuple(edge for _, edge in reversed(trail))))
        if not contexts:
            contexts.append((None, self.owners[key].refs, ()))
        return contexts

    def result(self):
        records, contexts, ids = [], {}, set()
        for route in sorted(self.routes, key=lambda item: (item.owner[0], item.line)):
            file, receiver = route.owner
            framework = self.owners[route.owner].framework
            if route.owner not in contexts:
                contexts[route.owner] = self.contexts(route.owner)
            if route.path is None or not route.literal_template:
                self.warnings.add(f"{file}:{route.line}: route pattern is not a literal template")
            if framework != "django" and not route.methods:
                self.warnings.add(f"{file}:{route.line}: HTTP methods could not be resolved")
            for prefix, inherited, mounts in contexts[route.owner]:
                path = _compose(framework, prefix, route.path, final=True) if route.literal_template else None
                if prefix is None or path is None and route.path is not None and route.literal_template:
                    self.warnings.add(f"{file}:{route.line}: effective mount path could not be resolved")
                signature = (
                    framework, file, route.line, receiver, route.style, route.path, path,
                    tuple(route.methods), route.controller, mounts,
                )
                route_id = hashlib.sha256(repr(signature).encode("utf-8")).hexdigest()
                if route_id in ids:
                    continue
                ids.add(route_id)
                authn, authz = _auth((*inherited, *route.refs))
                params = _path_parameters(framework, path or route.path)
                if framework == "django" and not route.literal_template:
                    params[:0] = _path_parameters(framework, prefix)
                    params.extend(re.findall(r"\(\?P<([A-Za-z_][A-Za-z_0-9]*)>", route.path or ""))
                records.append({
                    "id": route_id, "framework": framework, "methods": route.methods, "path": path,
                    "file": file, "line": route.line, "controller": route.controller,
                    "authn_refs": authn, "authz_refs": authz,
                    "parameters": list(dict.fromkeys((*params, *route.params))),
                    "registration": {
                        "style": route.style, "receiver": receiver, "declared_path": route.path,
                        "resolved": path is not None,
                        "mounts": [{"file": edge.file, "line": edge.line, "prefix": edge.prefix} for edge in mounts],
                    },
                    "resolved": path is not None,
                })
                if len(records) >= _ROUTES:
                    self.warnings.add("Route record limit reached; inventory is partial")
                    return {"routes": records, "warnings": self.warnings.result()}
        return {"routes": records, "warnings": self.warnings.result()}


def _py_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _py_name(node.value)
        return f"{parent}.{node.attr}" if parent else None
    if isinstance(node, ast.Call):
        return _py_name(node.func)
    return None


def _py_string(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _py_list(node):
    return node.elts if isinstance(node, (ast.List, ast.Tuple, ast.Set)) else ()


def _py_kw(call, name):
    return next((item.value for item in call.keywords if item.arg == name), None)


def _py_arg(call, index, *names):
    if index < len(call.args):
        return call.args[index]
    return next((item.value for item in call.keywords if item.arg in names), None)


def _py_methods(node, default=()):
    if node is None or isinstance(node, ast.Constant) and node.value is None:
        return list(default)
    values = [_py_string(item) for item in _py_list(node)]
    return list(dict.fromkeys(item.upper() for item in values)) if all(values) else []


def _py_refs(nodes, qualify=lambda name: name):
    refs = []
    for item in nodes:
        ref = _py_name(item)
        if ref:
            refs.append(ref)
            if isinstance(item, ast.Call):
                marker = qualify(ref).rsplit(".", 1)[-1]
                if marker in {"Depends", "Security"}:
                    value = _py_name(item.args[0]) if item.args else _py_name(_py_kw(item, "dependency"))
                else:
                    value = None
                if value:
                    refs.append(value)
                if _py_kw(item, "scopes") is not None:
                    refs.append(f"{ref}(scopes)")
    return tuple(refs)


_PY_CTORS = {
    ("fastapi", "FastAPI"): ("fastapi", "app"),
    ("fastapi", "APIRouter"): ("fastapi", "router"),
    ("flask", "Flask"): ("flask", "app"),
    ("flask", "Blueprint"): ("flask", "blueprint"),
}


class _Python:
    def __init__(self, file, tree):
        self.file = file
        self.body = tree.body
        self.module = file.removesuffix(".py").replace("/", ".").removesuffix(".__init__")
        self.package = self.module if file.endswith("/__init__.py") else self.module.rpartition(".")[0]
        self.imports = {}
        self.functions = {}
        for stmt in self.body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    self.imports[alias.asname or alias.name.split(".")[0]] = (
                        alias.name if alias.asname else alias.name.split(".")[0]
                    )
            elif isinstance(stmt, ast.ImportFrom):
                if stmt.level:
                    parts = self.package.split(".") if self.package else []
                    if stmt.level > len(parts):
                        continue
                    parts = parts[:len(parts) - stmt.level + 1]
                else:
                    parts = []
                prefix = ".".join([*parts, *([stmt.module] if stmt.module else [])])
                for alias in stmt.names:
                    if alias.name != "*":
                        self.imports[alias.asname or alias.name] = f"{prefix}.{alias.name}".lstrip(".")
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.functions[stmt.name] = stmt

    def qualified(self, name):
        if not name:
            return ""
        head, sep, tail = name.partition(".")
        return self.imports.get(head, head) + sep + tail

    def lookup(self, name, modules):
        if not name:
            return None
        if "." not in name and name not in self.imports:
            return self.file, name
        module, _, symbol = self.qualified(name).rpartition(".")
        target = modules.get(module)
        return (target.file, symbol) if target else None

    def declare(self, inv):
        for stmt in self.body:
            if isinstance(stmt, ast.Assign):
                targets, value = stmt.targets, stmt.value
            elif isinstance(stmt, ast.AnnAssign):
                targets, value = [stmt.target], stmt.value
            else:
                continue
            for target in targets:
                if not isinstance(target, ast.Name):
                    continue
                key = self.file, target.id
                if target.id == "urlpatterns":
                    inv.owners[key] = _Owner("django", "urlconf")
                if not isinstance(value, ast.Call):
                    continue
                origin, _, cls = self.qualified(_py_name(value.func)).rpartition(".")
                ctor = _PY_CTORS.get((origin.split(".")[0], cls))
                if ctor:
                    framework, kind = ctor
                    prefix_node = None
                    if kind == "blueprint":
                        prefix_node = _py_arg(value, 5, "url_prefix")
                    elif kind == "router":
                        prefix_node = _py_kw(value, "prefix")
                    unpacked = kind != "app" and (
                        any(kw.arg is None for kw in value.keywords)
                        or any(isinstance(arg, ast.Starred) for arg in value.args)
                    )
                    if prefix_node is not None:
                        prefix = _py_string(prefix_node)
                    else:
                        prefix = None if unpacked else ""
                    if kind == "blueprint" and isinstance(prefix_node, ast.Constant) and prefix_node.value is None:
                        prefix = ""
                    refs = _py_refs(_py_list(_py_kw(value, "dependencies")), self.qualified)
                    inv.owners[key] = _Owner(framework, kind, prefix, refs)

    def view_info(self, node, modules):
        key = self.lookup(_py_name(node), modules)
        module = modules.get(key[0].removesuffix(".py").replace("/", ".").removesuffix(".__init__")) if key else None
        function = module.functions.get(key[1]) if module else None
        if function is None:
            return [], _py_refs([node])
        methods = []
        for decorator in function.decorator_list:
            name = module.qualified(_py_name(decorator)).rsplit(".", 1)[-1]
            if name in {"require_GET", "require_POST"}:
                methods = [name.split("_")[1]]
            elif name == "require_safe":
                methods = ["GET", "HEAD"]
            elif name == "require_http_methods" and isinstance(decorator, ast.Call):
                methods = _py_methods(_py_arg(decorator, 0))
        return methods, _py_refs(function.decorator_list, module.qualified)

    def web_call(self, inv, modules, call, function=None):
        if not isinstance(call.func, ast.Attribute):
            return
        key = self.lookup(_py_name(call.func.value), modules)
        owner = inv.owners.get(key)
        if not owner or owner.framework not in {"fastapi", "flask"}:
            return
        method, framework = call.func.attr, owner.framework
        if not function and (
            framework == "fastapi" and method in {"include_router", "mount"}
            or framework == "flask" and method == "register_blueprint"
        ):
            mounted = method == "mount"
            argument = "app" if mounted else ("router" if framework == "fastapi" else "blueprint")
            child = self.lookup(_py_name(_py_arg(call, int(mounted), argument)), modules)
            if child not in inv.owners or inv.owners[child].framework != framework:
                return
            prefix_arg = _py_arg(call, 0, "path") if mounted else _py_kw(
                call, "prefix" if framework == "fastapi" else "url_prefix"
            )
            unpacked = any(kw.arg is None for kw in call.keywords)
            replace = framework == "flask" and prefix_arg is not None
            if replace and isinstance(prefix_arg, ast.Constant) and prefix_arg.value is None:
                replace, prefix_arg = False, None
            prefix = _py_string(prefix_arg) if prefix_arg is not None else (None if unpacked else "")
            refs = _py_refs(_py_list(_py_kw(call, "dependencies")), self.qualified)
            inv.mount(child, _Mount(key, self.file, call.lineno, prefix, refs, replace))
            return
        decorators = {"route"} if framework == "flask" else {"api_route", "route"}
        imperative = "add_url_rule" if framework == "flask" else "add_api_route"
        if function and method in _HTTP | decorators:
            methods = [method.upper()] if method in _HTTP else _py_methods(_py_kw(call, "methods"), ("GET",))
            if method in decorators and any(kw.arg is None for kw in call.keywords):
                methods = _py_methods(_py_kw(call, "methods"))
            refs = _py_refs(
                (item for item in function.decorator_list if not (
                    isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute)
                    and item.func.attr in _HTTP | decorators
                    and self.lookup(_py_name(item.func.value), modules) in inv.owners
                )),
                self.qualified,
            )
            controller = function.name
        elif not function and method == imperative:
            endpoint = _py_arg(call, 2, "view_func") if framework == "flask" else _py_arg(call, 1, "endpoint")
            controller = _py_name(endpoint)
            _, refs = self.view_info(endpoint, modules)
            methods = _py_methods(_py_kw(call, "methods"), ("GET",))
            if any(kw.arg is None for kw in call.keywords):
                methods = _py_methods(_py_kw(call, "methods"))
        else:
            return
        params = ()
        if function and framework == "fastapi":
            params, dependencies = self.fastapi_inputs(function)
            refs += dependencies
        declared = _py_string(_py_arg(call, 0, "path", "rule"))
        refs += _py_refs(_py_list(_py_kw(call, "dependencies")), self.qualified)
        inv.add(_Route(key, call.lineno, method, declared, methods, controller, refs, params))

    def fastapi_inputs(self, function):
        args = function.args
        positional = [*args.posonlyargs, *args.args]
        defaults = [None] * (len(positional) - len(args.defaults)) + args.defaults
        params, refs = [], ()
        for arg, default in zip([*positional, *args.kwonlyargs], [*defaults, *args.kw_defaults]):
            markers = [default]
            annotation = arg.annotation
            if isinstance(annotation, ast.Subscript) and self.qualified(_py_name(annotation.value)).endswith("Annotated"):
                markers.extend(_py_list(annotation.slice)[1:])
            for marker in markers:
                if not isinstance(marker, ast.Call):
                    continue
                name = self.qualified(_py_name(marker)).rsplit(".", 1)[-1]
                if name in {"Query", "Path", "Body", "Header", "Cookie", "Form", "File"}:
                    params.append(_py_string(_py_kw(marker, "alias")) or arg.arg)
                elif name in {"Depends", "Security"}:
                    refs += _py_refs([marker], self.qualified)
        return tuple(params), refs

    def django_pattern(self, inv, modules, pattern):
        if not isinstance(pattern, ast.Call):
            return
        origin, _, style = self.qualified(_py_name(pattern.func)).rpartition(".")
        if origin not in {"django.urls", "django.conf.urls"} or style not in {"path", "re_path", "url"}:
            return
        key = self.file, "urlpatterns"
        declared = _py_string(_py_arg(pattern, 0, "route", "regex"))
        view = _py_arg(pattern, 1, "view")
        if isinstance(view, ast.Call) and self.qualified(_py_name(view.func)) in {
            "django.urls.include", "django.conf.urls.include"
        }:
            includes = _py_arg(view, 0, "arg")
            if isinstance(includes, ast.Tuple) and includes.elts:
                includes = includes.elts[0]
            module = modules.get(_py_string(includes))
            child = (module.file, "urlpatterns") if module else self.lookup(_py_name(includes), modules)
            if child in inv.owners and inv.owners[child].framework == "django":
                inv.mount(child, _Mount(key, self.file, pattern.lineno, declared if style == "path" else None))
            else:
                inv.warnings.add(f"{self.file}:{pattern.lineno}: Django include could not be resolved")
            return
        methods, refs = self.view_info(view, modules)
        inv.add(_Route(key, pattern.lineno, style, declared, methods, _py_name(view), refs,
                       literal_template=style == "path"))

    def collect(self, inv, modules):
        for stmt in self.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in stmt.decorator_list:
                    if isinstance(dec, ast.Call):
                        self.web_call(inv, modules, dec, stmt)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                self.web_call(inv, modules, stmt.value)
            if (self.file, "urlpatterns") not in inv.owners:
                continue
            patterns = ()
            if isinstance(stmt, ast.Assign) and any(_py_name(target) == "urlpatterns" for target in stmt.targets):
                patterns = _py_list(stmt.value)
            elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)) and _py_name(stmt.target) == "urlpatterns":
                patterns = _py_list(stmt.value)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                name = _py_name(stmt.value.func)
                if name == "urlpatterns.append":
                    patterns = [_py_arg(stmt.value, 0)]
                elif name == "urlpatterns.extend":
                    patterns = _py_list(_py_arg(stmt.value, 0))
            for pattern in patterns:
                self.django_pattern(inv, modules, pattern)


@dataclass(frozen=True)
class _Token:
    value: str
    line: int
    kind: str = "code"


_LEX = re.compile(
    r"""(?P<space>\s+)|(?P<comment>//[^\n]*|/\*[\s\S]*?(?:\*/|\Z))|"""
    r"""(?P<quoted>'(?:\\[\s\S]|[^'\\])*'|"(?:\\[\s\S]|[^"\\])*")|"""
    r"""(?P<word>[$A-Za-z_][$A-Za-z_0-9]*)|(?P<op>=>|->|::|\?\.|\?>|\.\.\.|&&|\|\|)|"""
    r"""(?P<other>[\s\S])"""
)
_PHP_OPEN = re.compile(r"<\?(?:php\b|=)", re.IGNORECASE)
_PHP_COMMENT_END = re.compile(r"\n|\?>")
_PHP_HEREDOC = re.compile(r"""<<<[ \t]*(['"]?)([A-Za-z_]\w*)\1[ \t]*\r?\n""")
_JS_REGEX_START = {"(", "[", "{", "=", ":", ",", ";", "return", "=>", "!", "&&", "||", "?"}
_JS_REGEX = re.compile(r"/(?:\\[^\n]|\[(?:\\[^\n]|[^\]\\\n])*\]|[^/[\n\\])+/[A-Za-z]*")


def _template_end(text, start, depth=0):
    if depth >= _DEPTH:
        raise ValueError("template nesting limit")
    i = start + 1
    while i < len(text):
        if text[i] == "`":
            return i + 1
        if text[i] == "\\":
            i += 2
        elif text.startswith("${", i):
            i += 2
            braces = 1
            while braces and i < len(text):
                if text[i] == "`":
                    i = _template_end(text, i, depth + 1)
                    continue
                match = _LEX.match(text, i)
                braces += (match[0] == "{") - (match[0] == "}")
                i = match.end()
        else:
            i += 1
    raise ValueError("unterminated JavaScript template")


def _tokens(text, php=False):
    tokens = []
    i, line, in_php = 0, 1, False
    while i < len(text):
        if php and not in_php:
            opening = _PHP_OPEN.search(text, i)
            if not opening:
                break
            line += text.count("\n", i, opening.end())
            i, in_php = opening.end(), True
            continue
        match = _LEX.match(text, i)
        value, end, kind = match[0], match.end(), match.lastgroup
        if php and (value == "#" or kind == "comment" and value.startswith("//")):
            # PHP line comments stop at a closing PHP tag as well as a newline.
            stop = _PHP_COMMENT_END.search(text, i)
            end = stop.start() if stop else len(text)
            kind = "comment"
        elif php and value == "?>":
            in_php = False
            kind = "space"
        elif php and text.startswith("<<<", i):
            opening = _PHP_HEREDOC.match(text, i)
            if not opening:
                raise ValueError("unsupported PHP heredoc")
            closing = re.compile(r"^[ \t]*" + opening[2] + r"(?=\b)", re.MULTILINE).search(
                text, opening.end()
            )
            if not closing:
                raise ValueError("unterminated PHP heredoc")
            end, kind = closing.end(), "opaque"
            value = text[i:end]
        elif not php and value == "`":
            end = _template_end(text, i)
            value, kind = text[i:end], "quoted"
        elif not php and value == "/" and (not tokens or tokens[-1].value in _JS_REGEX_START):
            regexp = _JS_REGEX.match(text, i)
            if regexp:
                value, end, kind = regexp[0], regexp.end(), "opaque"
        elif kind == "other" and value in {"'", '"'}:
            raise ValueError("unterminated string")
        if kind not in {"space", "comment"}:
            tokens.append(_Token(value, line, kind))
            if len(tokens) > _TOKENS:
                raise ValueError("syntax token limit")
        line += text.count("\n", i, end)
        i = end
    return tokens


_Span = tuple[int, int]
_REF = re.compile(r"[$A-Za-z_]\w*(?:(?:\.|::|\\|->)[$A-Za-z_]\w*)*")


class _Syntax:
    def __init__(self, text, php=False):
        self.php = php
        self.tokens = _tokens(text, php)
        self.pairs = {}
        stack = []
        closing = {")": "(", "]": "[", "}": "{"}
        for i, token in enumerate(self.tokens):
            if token.kind in {"quoted", "opaque"}:
                continue
            if token.value in closing.values():
                stack.append(i)
                if len(stack) > 160:
                    raise ValueError("syntax nesting limit")
            elif token.value in closing:
                if not stack or self.at(stack[-1]) != closing[token.value]:
                    raise ValueError("unbalanced delimiters")
                self.pairs[stack.pop()] = i
        if stack:
            raise ValueError("unbalanced delimiters")

    def at(self, i):
        return self.tokens[i].value if 0 <= i < len(self.tokens) else ""

    def top(self, start=0, end=None):
        end = len(self.tokens) if end is None else end
        while start < end:
            yield start
            start = self.pairs.get(start, start) + 1

    def args(self, opening):
        end = self.pairs.get(opening, opening)
        start = opening + 1
        result = []
        for i in self.top(start, end):
            if self.at(i) == ",":
                result.append((start, i))
                start = i + 1
        if start < end:
            result.append((start, end))
        return result

    def literal(self, span):
        start, end = span
        if start + 1 != end or self.tokens[start].kind != "quoted":
            return None
        raw = self.at(start)
        if raw[0] == "`" and "${" in raw or self.php and raw[0] == '"' and "$" in raw:
            return None
        body = raw[1:-1]
        escapes = re.findall(r"\\([\s\S])", body)
        if any(char not in {"\\", raw[0], "/"} for char in escapes):
            # A single-quoted PHP string preserves backslashes other than \\\\ and \\'.
            if not (self.php and raw[0] == "'"):
                return None
        allowed = {raw[0], "\\"} | ({"/"} if not self.php else set())
        return re.sub(r"\\([\s\S])", lambda m: m[1] if m[1] in allowed else m[0], body)

    def items(self, span, brackets="["):
        start, end = span
        if self.at(start) == brackets and self.pairs.get(start) == end - 1:
            return self.args(start)
        return None

    def ref(self, span):
        start, end = span
        name = "".join(self.at(i) for i in range(start, end))
        if _REF.fullmatch(name) and all(t.kind not in {"quoted", "opaque"} for t in self.tokens[start:end]):
            return name
        return None

    def refs(self, spans):
        refs = []
        for span in spans:
            items = self.items(span)
            if items is not None:
                refs.extend(self.refs(items))
                continue
            start, end = span
            call = next((i for i in self.top(start, end) if self.at(i) == "("), end)
            target = (start, call) if self.pairs.get(call) == end - 1 else span
            ref = self.literal(target) or self.ref(target)
            if ref:
                refs.append(ref)
        return tuple(refs)

    def chain(self, start, separators):
        calls = []
        while self.at(start) in separators and self.at(start + 2) == "(":
            calls.append((self.at(start + 1), self.args(start + 2)))
            start = self.pairs[start + 2] + 1
        return calls


class _Express:
    def __init__(self, file, syn):
        self.file = file
        self.syn = syn
        self.imports: dict[str, tuple[str, str]] = {}
        self.exports: dict[str, str] = {}
        self.bindings = []
        self.top = list(syn.top())
        at = syn.at
        for i in self.top:
            if at(i) in {"const", "let", "var"}:
                name = i + 1
                after = syn.pairs.get(name, name) + 1
                if at(after) != "=":
                    continue
                start = after + 1
                required = self.require(start)
                if at(name) == "{" and required:
                    for a, b in syn.args(name):
                        if b - a == 1 or b - a == 3 and at(a + 1) == ":":
                            self.imports[at(b - 1)] = required[0], at(a)
                elif syn.tokens[name].kind == "word":
                    self.bindings.append((at(name), start))
                    if required:
                        spec, member, end = required
                        if at(end) not in {"(", ".", "[", "?."}:
                            self.imports[at(name)] = spec, member
                    if at(i - 1) == "export":
                        self.exports[at(name)] = at(name)
            elif at(i) == "import":
                self.es_import(i)
            elif [at(i + n) for n in range(4)] == ["module", ".", "exports", "="]:
                if at(i + 4) == "{":
                    for a, b in syn.args(i + 4):
                        if b - a == 1 or b - a == 3 and at(a + 1) == ":":
                            self.exports[at(a)] = at(b - 1)
                else:
                    self.exports["default"] = at(i + 4)
            elif [at(i + n) for n in range(4)] == ["module", ".", "exports", "."] and at(i + 5) == "=":
                self.exports[at(i + 4)] = at(i + 6)
            elif at(i) == "exports" and at(i - 1) != "." and at(i + 1) == "." and at(i + 3) == "=":
                self.exports[at(i + 2)] = at(i + 4)
            elif at(i) == "export" and at(i + 1) == "default":
                self.exports["default"] = at(i + 2)
            elif at(i) == "export" and at(i + 1) == "{":
                for a, b in syn.args(i + 1):
                    if b - a == 1 or b - a == 3 and at(a + 1) == "as":
                        self.exports[at(b - 1)] = at(a)

    def require(self, start):
        syn = self.syn
        if syn.at(start) != "require" or syn.at(start + 1) != "(":
            return None
        args = syn.args(start + 1)
        spec = syn.literal(args[0]) if len(args) == 1 else None
        if spec is None:
            return None
        end = syn.pairs[start + 1] + 1
        if syn.at(end) == ".":
            return spec, syn.at(end + 1), end + 2
        return spec, "default", end

    def es_import(self, i):
        syn, at = self.syn, self.syn.at
        start = i + 1
        if start >= len(syn.tokens) or syn.tokens[start].kind not in {"word", "code", "other"}:
            return
        # A default import optionally followed by a named/namespace import.
        if at(start) in {"(", "."}:
            return
        names = {}
        if syn.tokens[start].kind == "word":
            names[at(start)] = "default"
            start += 1
            if at(start) == ",":
                start += 1
        if at(start) == "{":
            for a, b in syn.args(start):
                if b - a == 1 or b - a == 3 and at(a + 1) == "as":
                    names[at(b - 1)] = at(a)
            start = syn.pairs[start] + 1
        elif at(start) == "*" and at(start + 1) == "as":
            names[at(start + 2)] = "default"
            start += 3
        if at(start) == "from" and start + 1 < len(syn.tokens):
            spec = syn.literal((start + 1, start + 2))
            if spec is not None:
                self.imports.update({name: (spec, member) for name, member in names.items()})

    def declare(self, inv):
        at = self.syn.at
        for name, start in self.bindings:
            required = self.require(start)
            if required:
                spec, member, end = required
            else:
                spec, member = self.imports.get(at(start), ("", ""))
                end = start + 1
                if at(end) == "." and member == "default":
                    member, end = at(end + 1), end + 2
            if spec == "express" and member in {"Router", "default"} and at(end) == "(":
                inv.owners[self.file, name] = _Owner("express", "router" if member == "Router" else "app")

    def resolve(self, inv, modules, span):
        start, end = span
        own = self.file, self.syn.at(start)
        if start + 1 == end and own in inv.owners:
            return own
        required = self.require(start)
        if required and required[2] == end:
            spec, member, _ = required
        elif start + 1 == end:
            spec, member = self.imports.get(own[1], ("", ""))
        elif end == start + 3 and self.syn.at(start + 1) == ".":
            spec, _ = self.imports.get(own[1], ("", ""))
            member = self.syn.at(start + 2)
        else:
            return None
        if spec.startswith(("./", "../")):
            dest = posixpath.normpath(posixpath.join(posixpath.dirname(self.file), spec))
            for choice in (dest, *(dest + ext for ext in (".js", ".cjs", ".mjs")),
                           *(dest + "/index" + ext for ext in (".js", ".cjs", ".mjs"))):
                if choice in modules:
                    key = choice, modules[choice].exports.get(member)
                    return key if key in inv.owners else None
        return None

    def paths(self, span):
        items = self.syn.items(span)
        return [self.syn.literal(item) for item in items] if items else [self.syn.literal(span)]

    def collect(self, inv, modules):
        syn, at = self.syn, self.syn.at
        for i in self.top:
            if at(i + 1) != "." or at(i - 1) in {".", "?."}:
                continue
            key = self.file, at(i)
            if key not in inv.owners:
                continue
            calls = syn.chain(i + 1, {"."})
            if not calls:
                continue
            line = syn.tokens[i].line
            method, args = calls[0]
            if method == "use" and args:
                first_targets = [
                    self.resolve(inv, modules, item) for item in (syn.items(args[0]) or [args[0]])
                ]
                has_first_router = any(first_targets)
                for index, span in enumerate(args):
                    for item in syn.items(span) or [span]:
                        child = self.resolve(inv, modules, item)
                        if child is None:
                            continue
                        paths = [""] if index == 0 or has_first_router else self.paths(args[0])
                        start = 0 if index == 0 or has_first_router else 1
                        for prefix in paths:
                            inv.mount(child, _Mount(key, self.file, line, prefix, syn.refs(args[start:index])))
            elif method == "route" and args:
                paths = self.paths(args[0])
                for action, handlers in calls[1:]:
                    self.route(inv, key, line, action, paths, handlers, "route.")
            elif args and method in _HTTP | {"all"}:
                self.route(inv, key, line, method, self.paths(args[0]), args[1:])

    def route(self, inv, key, line, method, paths, handlers, style=""):
        if method not in _HTTP | {"all"} or not handlers:
            return
        # Express permits arrays of handlers; keep their original sequence.
        handlers = [item for span in handlers for item in (self.syn.items(span) or [span])]
        controller = self.syn.ref(handlers[-1])
        refs = self.syn.refs(handlers[:-1])
        for path in paths:
            inv.add(_Route(key, line, style + method, path, ["*" if method == "all" else method.upper()],
                           controller, refs))


def _php_options(syn, entries, separator):
    values = {}
    for start, end in entries:
        if start + 2 < end and syn.at(start + 1) == separator:
            option = syn.literal((start, start + 1)) if separator == "=>" else syn.at(start)
            if option:
                values[option] = (start + 2, end)
    return values


def _php_file_ref(syn, span):
    if span is None:
        return None
    a, b = span
    if b - a == 3 and syn.at(a) == "__DIR__" and syn.at(a + 1) == ".":
        value = syn.literal((a + 2, b))
        if value and value.startswith("/"):
            return posixpath.normpath("bootstrap" + value)
    return None


def _laravel_roots(php, warnings):
    roots = {"routes/web.php": "", "app/Http/routes.php": ""}
    syn = php.get("bootstrap/app.php")
    if syn is None:
        return roots
    for i in syn.top():
        if syn.at(i) != "->" or syn.at(i + 1) != "withRouting" or syn.at(i + 2) != "(":
            continue
        roots = {}
        args = syn.args(i + 2)
        options = _php_options(syn, args, ":")
        if len(options) != len(args) or "using" in options:
            warnings.add("bootstrap/app.php: custom Laravel route loading is unresolved")
            continue
        for kind in ("web", "api"):
            if kind not in options:
                continue
            filename = _php_file_ref(syn, options[kind])
            if filename:
                roots[filename] = (
                    (syn.literal(options["apiPrefix"]) if "apiPrefix" in options else "api")
                    if kind == "api" else ""
                )
            else:
                warnings.add(f"bootstrap/app.php: Laravel {kind} route file is unresolved")
    return roots


class _Laravel:
    def __init__(self, file, syn, inv, roots):
        self.file, self.syn, self.inv = file, syn, inv
        self.root = file, "Route"
        self.aliases = {"Route"}
        at = syn.at
        for i in syn.top():
            if at(i) != "use":
                continue
            name = "".join(at(i + j) for j in range(1, 8))
            if name.lstrip("\\") == r"Illuminate\Support\Facades\Route" and at(i + 8) == "as":
                self.aliases.add(at(i + 9))
        inv.owners[self.root] = _Owner("laravel", "root" if file in roots else "router", roots.get(file))

    def collect(self, owner=None, start=0, end=None, controller=None, depth=0):
        syn, at = self.syn, self.syn.at
        owner = owner or self.root
        if depth >= _DEPTH:
            self.inv.warnings.add(f"{self.file}: Laravel route group nesting limit reached")
            return
        for i in syn.top(start, end):
            if at(i) not in self.aliases or at(i + 1) != "::":
                continue
            calls = syn.chain(i + 1, {"::", "->"})
            if not calls:
                continue
            methods = [method for method, _ in calls]
            line = syn.tokens[i].line
            if "group" in methods:
                self.group(owner, i, line, calls, controller, depth)
                continue
            method, args = calls[0]
            if method in {"resource", "apiResource", "resources", "apiResources", "fallback"}:
                self.inv.warnings.add(f"{self.file}:{line}: Laravel {method} expansion is unsupported")
            refs = tuple(ref for name, items in calls[1:] if name == "middleware" for ref in syn.refs(items))
            if method == "match" and len(args) >= 3:
                items = syn.items(args[0]) or []
                values = [syn.literal(item) for item in items]
                verbs = list(dict.fromkeys(value.upper() for value in values)) if all(values) else []
                path, target = args[1:3]
            elif method in _HTTP | {"any", "view", "redirect", "permanentRedirect"} and len(args) >= 2:
                verbs = ["GET"] if method == "view" else (
                    ["*"] if method in {"any", "redirect", "permanentRedirect"} else [method.upper()]
                )
                path, target = args[:2]
            else:
                continue
            action = self.controller(target, controller)
            if method in {"view", "redirect", "permanentRedirect"}:
                action = f"Route::{method}"
            self.inv.add(_Route(owner, line, method, syn.literal(path), verbs, action, refs))

    def controller(self, span, parent=None):
        syn = self.syn
        items = syn.items(span)
        if items and len(items) == 2:
            cls = self.controller(items[0])
            action = syn.literal(items[1])
            return f"{cls}@{action}" if cls and action else None
        a, b = span
        if syn.at(a) == "\\":
            a += 1
        ref = syn.ref((a, b))
        if ref and ref.endswith("::class"):
            return ref.removesuffix("::class")
        literal = syn.literal(span)
        return f"{parent}@{literal}" if parent and literal and "@" not in literal else literal or ref

    def group(self, owner, i, line, calls, controller, depth):
        syn = self.syn
        group_args = next(args for name, args in calls if name == "group")
        if not group_args:
            return
        prefix, refs = "", ()
        for name, args in calls:
            if not args:
                continue
            if name == "prefix":
                value = syn.literal(args[0])
                prefix = _join(prefix, value)
            elif name == "middleware":
                refs += syn.refs(args)
            elif name == "controller":
                controller = self.controller(args[0])
        if len(group_args) == 2:
            items = syn.items(group_args[0])
            if items is None:
                prefix = None
            else:
                options = _php_options(syn, items, "=>")
                if len(options) != len(items):
                    prefix = None
                if "prefix" in options:
                    prefix = _join(prefix, syn.literal(options["prefix"]))
                if "middleware" in options:
                    refs += syn.refs([options["middleware"]])
                if "controller" in options:
                    controller = self.controller(options["controller"])
        elif len(group_args) != 1:
            prefix = None
        a, b = group_args[-1]
        if syn.at(a) == "static":
            a += 1
        body = next((j for j in syn.top(a, b) if syn.at(j) == "{"), None)
        if syn.at(a) != "function" or body is None or syn.pairs[body] != b - 1:
            self.inv.warnings.add(f"{self.file}:{line}: Laravel route group body could not be resolved")
            return
        child = self.file, f"Route::group@{line}:{i}"
        self.inv.owners[child] = _Owner("laravel", "router")
        self.inv.mount(child, _Mount(owner, self.file, line, prefix, refs))
        self.collect(child, body + 1, b - 1, controller, depth + 1)


def inventory(root: Path) -> dict:
    """Return deterministic route records and warnings from a local source tree."""
    state = _Inventory(_Warnings())
    python, express, php = {}, {}, {}
    for file, text in _read_sources(root, state.warnings):
        suffix = PurePosixPath(file).suffix.lower()
        try:
            if suffix == ".py":
                module = _Python(file, ast.parse(text, filename=file))
                python[module.module] = module
            elif suffix == ".php":
                if "Route" in text or file == "bootstrap/app.php":
                    php[file] = _Syntax(text, php=True)
            elif re.search(r"\b(?:express|require|import|export)\b", text):
                express[file] = _Express(file, _Syntax(text))
        except (ValueError, SyntaxError, RecursionError):
            state.warnings.add(f"{file}: source syntax unsupported or exceeds parser limits")

    for module in python.values():
        module.declare(state)
    for module in express.values():
        module.declare(state)
    configured = set()
    has_config = False
    for module in python.values():
        for stmt in module.body:
            if isinstance(stmt, ast.Assign) and any(_py_name(t) == "ROOT_URLCONF" for t in stmt.targets):
                has_config = True
                configured.add(_py_string(stmt.value))
            elif isinstance(stmt, ast.AnnAssign) and _py_name(stmt.target) == "ROOT_URLCONF":
                has_config = True
                configured.add(_py_string(stmt.value))
        module.collect(state, python)
    for urlconf in sorted(configured - {None}) if has_config else ["urls"]:
        module = python.get(urlconf)
        key = (module.file, "urlpatterns") if module else None
        if key in state.owners and (has_config or not state.parents.get(key)):
            state.owners[key].kind = "root"
        elif has_config:
            state.warnings.add("Django ROOT_URLCONF does not match an inventoried URLConf")
    if None in configured:
        state.warnings.add("Dynamic Django ROOT_URLCONF could not be resolved")
    for module in express.values():
        module.collect(state, express)
    roots = _laravel_roots(php, state.warnings)
    for file, syntax in php.items():
        _Laravel(file, syntax, state, roots).collect()
    return state.result()
