import json
import os
from pathlib import Path
import socket
import subprocess
from textwrap import dedent

import pytest

from src.pilot import route_inventory
from src.pilot.route_inventory import inventory


def _write(root, file, source):
    dest = root / file
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(dedent(source).lstrip("\n"), encoding="utf-8")
    return dest


def test_fastapi_nested_router_mounts_and_explicit_parameters(tmp_path):
    _write(tmp_path, "service/main.py", """
        from fastapi import FastAPI, Depends
        from .api import router as api
        app = FastAPI(dependencies=[Depends(require_login)])
        app.include_router(api, prefix='/one')
        app.include_router(api, prefix='/two')
        app.include_router(api, prefix=config.prefix)
        app.add_api_route('/ping', ping, methods=['HEAD'])
    """)
    _write(tmp_path, "service/api.py", """
        from fastapi.routing import APIRouter
        from .items import router as items
        router = APIRouter(prefix='/api')
        router.include_router(items, prefix='/v1')
    """)
    _write(tmp_path, "service/items.py", """
        from fastapi import APIRouter, Query, Security as Sec
        from typing import Annotated
        router = APIRouter(prefix='/items')
        @router.api_route('/{item_id}', methods=['GET', 'PATCH'])
        async def edit(item_id: int, q: Annotated[str, Query(alias='filter')],
                       user=Sec(get_current_user, scopes=['write'])):
            pass
    """)
    result = inventory(tmp_path)
    edits = [route for route in result["routes"] if route["controller"] == "edit"]
    assert [route["path"] for route in edits] == ["/one/api/v1/items/{item_id}", "/two/api/v1/items/{item_id}", None]
    assert len({route["id"] for route in edits}) == 3
    for route in edits:
        assert route["file"] == "service/items.py"
        assert route["line"] == 4
        assert route["framework"] == "fastapi"
        assert route["methods"] == ["GET", "PATCH"]
        assert route["parameters"] == ["item_id", "filter"]
        assert route["authn_refs"] == ["require_login", "get_current_user"]
        assert route["authz_refs"] == ["Sec(scopes)"]
        assert route["registration"]["declared_path"] == "/{item_id}"
        assert route["resolved"] == route["registration"]["resolved"] == (route["path"] is not None)
    assert len(edits[0]["registration"]["mounts"]) == 2
    assert any("effective mount path" in warning for warning in result["warnings"])
    assert any(route["path"] == "/ping" and route["methods"] == ["HEAD"] for route in result["routes"])
    assert json.loads(json.dumps(result)) == inventory(tmp_path)


def test_flask_blueprint_mount_override_and_nested_defaults(tmp_path):
    _write(tmp_path, "site.py", """
        import flask as f
        app = f.Flask(__name__)
        outer = f.Blueprint('outer', __name__, url_prefix='/default')
        inner = f.Blueprint('inner', __name__, url_prefix='/nested')
        outer.register_blueprint(inner)
        app.register_blueprint(outer, url_prefix='/portal/<slug>')
        @inner.route('/<int:item_id>/', methods=['POST'])
        @login_required
        def save(item_id):
            pass
        app.add_url_rule('/health', view_func=health)
    """)
    routes = {route["controller"]: route for route in inventory(tmp_path)["routes"]}
    assert routes["save"]["path"] == "/portal/<slug>/nested/<int:item_id>/"
    assert routes["save"]["parameters"] == ["slug", "item_id"]
    assert routes["save"]["authn_refs"] == ["login_required"]
    assert routes["save"]["methods"] == ["POST"]
    assert routes["health"]["path"] == "/health"
    assert routes["health"]["methods"] == ["GET"]


def test_django_settings_literal_includes_and_regex_fallback(tmp_path):
    _write(tmp_path, "project/settings.py", 'ROOT_URLCONF = "project.urls"\n')
    _write(tmp_path, "project/urls.py", """
        from django.urls import include as incl, path
        urlpatterns = [
            path('teams/<slug:team>/', incl('project.catalog.urls')),
            path('exact-', incl('project.literal_urls')),
        ]
    """)
    _write(tmp_path, "project/catalog/urls.py", """
        from django.urls import path as p, re_path
        from . import views
        urlpatterns = [
            p('items/<int:pk>/', views.item),
            re_path(r'^old/(?P<legacy_id>[0-9]+)/$', views.old),
        ]
        urlpatterns.append(p('class/', views.Example.as_view()))
    """)
    _write(tmp_path, "project/catalog/views.py", """
        @login_required
        @permission_required('catalog.change_item')
        @require_http_methods(['GET', 'POST'])
        def item(request, pk):
            pass
    """)
    _write(tmp_path, "project/literal_urls.py", """
        from django.urls import path
        urlpatterns = [path('concat/', concat)]
    """)
    records = {route["controller"]: route for route in inventory(tmp_path)["routes"]}
    item = records["views.item"]
    assert item["path"] == "/teams/<slug:team>/items/<int:pk>/"
    assert item["parameters"] == ["team", "pk"]
    assert item["methods"] == ["GET", "POST"]
    assert item["authn_refs"] == ["login_required"]
    assert item["authz_refs"] == ["permission_required"]
    assert records["views.old"]["path"] is None
    assert records["views.old"]["parameters"] == ["team", "legacy_id"]
    assert records["views.Example.as_view"]["methods"] == []
    assert records["concat"]["path"] == "/exact-concat/"


def test_express_commonjs_and_esm_mounts_and_fluent_routes(tmp_path):
    _write(tmp_path, "server.mjs", """
        import express, { Router as makeRouter } from 'express';
        import { catalog as imported } from './catalog.cjs';
        const app = express();
        const api = makeRouter();
        app.use(['/v1', '/v2'], requireLogin, api);
        api.use('/catalog/:store', imported);
        app.get('/ready', ready);
    """)
    _write(tmp_path, "catalog.cjs", """
        const {Router} = require('express');
        const catalog = Router();
        exports.catalog = catalog;
        // catalog.get('/comment', unrelated);
        const fake = `catalog.get('/string', unrelated) ${`nested`}`;
        catalog.route('/items/:id?')
            .get([requireLogin, allowRole('editor')], read)
            .post(write);
        catalog.all(['/first', '/second'], list);
        catalog.get(config.suffix, dynamic);
        catalog.get(/^\\/regex\\{[a-z]+\\}$/, regex);
        catalog.get(`/tenant/${tenant}`, interpolated);
    """)
    result = inventory(tmp_path)
    read = [r for r in result["routes"] if r["controller"] == "read"]
    assert [r["path"] for r in read] == ["/v1/catalog/:store/items/:id?", "/v2/catalog/:store/items/:id?"]
    assert read[0]["authn_refs"] == ["requireLogin"]
    assert read[0]["authz_refs"] == ["allowRole"]
    assert read[0]["parameters"] == ["store", "id"]
    assert read[0]["methods"] == ["GET"]
    assert sum(r["methods"] == ["*"] for r in result["routes"]) == 4
    assert all(not r["resolved"] for r in result["routes"] if r["controller"] in {"dynamic", "regex", "interpolated"})
    assert {r["controller"] for r in result["routes"]} == {
        "read", "write", "list", "dynamic", "regex", "interpolated", "ready"
    }


def test_express_commonjs_default_export_and_unknown_prefix(tmp_path):
    _write(tmp_path, "server.js", """
        const express = require('express');
        const app = express();
        const routes = require('./router');
        app.use(routes);
        app.use(process.env.PREFIX, require('./router'));
    """)
    _write(tmp_path, "router/index.js", """
        const express = require('express');
        const router = express.Router();
        router.get('/item', show);
        module.exports = router;
    """)
    routes = inventory(tmp_path)["routes"]
    assert [r["path"] for r in routes] == ["/item", None]
    assert routes[1]["registration"]["declared_path"] == "/item"


def test_laravel_fluent_and_array_groups_with_bootstrap_prefix(tmp_path):
    _write(tmp_path, "bootstrap/app.php", """
        <?php
        return Application::configure(basePath: dirname(__DIR__))
            ->withRouting(api: __DIR__.'/../routes/api.php', apiPrefix: 'v3/{tenant}')
            ->create();
    """)
    _write(tmp_path, "routes/api.php", r"""
        <?php
        use Illuminate\Support\Facades\Route as R;
        R::middleware(['auth:sanctum'])->prefix('admin')->group(function () {
            R::group(['prefix' => 'users', 'middleware' => 'can:view'], static function () {
                R::match(['get', 'patch'], '/{user?}', [UserController::class, 'show'])
                    ->middleware('role:editor');
            });
        });
        R::controller(ProfileController::class)->group(function () {
            R::post('settings', 'update');
        });
        R::prefix($dynamic)->group(function () { R::get('unknown', 'Fallback'); });
        R::resource('books', BookController::class);
        ?>
        <p>R::get('not-php', 'Ignore');</p>
    """)
    result = inventory(tmp_path)
    indexed = {r["controller"]: r for r in result["routes"]}
    route = indexed["UserController@show"]
    assert route["framework"] == "laravel"
    assert route["path"] == "/v3/{tenant}/admin/users/{user?}"
    assert route["parameters"] == ["tenant", "user"]
    assert route["methods"] == ["GET", "PATCH"]
    assert route["authn_refs"] == ["auth:sanctum"]
    assert route["authz_refs"] == ["can:view", "role:editor"]
    assert indexed["ProfileController@update"]["path"] == "/v3/{tenant}/settings"
    assert indexed["Fallback"]["path"] is None
    assert len(indexed) == 3
    assert any("resource expansion is unsupported" in w for w in result["warnings"])


def test_laravel_does_not_guess_api_prefix_without_bootstrap(tmp_path):
    _write(tmp_path, "routes/api.php", "<?php Route::get('/things', 'ThingsController@index');")
    _write(tmp_path, "routes/web.php", "<?php Route::view('/welcome', 'welcome');")
    api, web = inventory(tmp_path)["routes"]
    assert api["path"] is None and not api["resolved"]
    assert api["registration"]["declared_path"] == "/things"
    assert web["path"] == "/welcome"


def test_dynamic_or_cyclic_mounts_do_not_become_root_paths(tmp_path):
    _write(tmp_path, "api.py", """
        from fastapi import APIRouter, FastAPI
        app = FastAPI()
        a = APIRouter()
        b = APIRouter()
        unmounted = APIRouter()
        app.include_router(a, **kwargs)
        a.include_router(b, prefix='/b')
        b.include_router(a, prefix='/a')
        @a.get('/a')
        def handler(): pass
        @unmounted.get('/unmounted')
        def other(): pass
    """)
    result = inventory(tmp_path)
    assert {r["controller"] for r in result["routes"]} == {"handler", "other"}
    assert all(r["path"] is None and not r["resolved"] for r in result["routes"])
    assert any("cyclic" in w for w in result["warnings"])


def test_constructor_kwargs_may_supply_a_router_prefix(tmp_path):
    _write(tmp_path, "api.py", """
        from fastapi import APIRouter, FastAPI
        from flask import Blueprint, Flask
        app = FastAPI()
        router = APIRouter(**router_config)
        app.include_router(router, prefix='/known')
        @router.get('/local')
        def fastapi_handler(): pass
        flask = Flask(__name__)
        bp = Blueprint('bp', __name__, **blueprint_config)
        flask.register_blueprint(bp)
        flask.register_blueprint(bp, url_prefix='/override')
        @bp.get('/local')
        def flask_handler(): pass
    """)
    routes = inventory(tmp_path)["routes"]
    assert [r["path"] for r in routes if r["framework"] == "fastapi"] == [None]
    assert [r["path"] for r in routes if r["framework"] == "flask"] == [None, "/override/local"]


def test_no_execution_or_network_and_dependency_dirs_are_ignored(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("inventory must not start a process or open a socket")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    text = """
        from flask import Flask
        raise RuntimeError('source was executed')
        app = Flask(__name__)
        @app.get('/passive')
        def handler():
            pass
    """
    _write(tmp_path, "main.py", text)
    for directory in ("vendor", "node_modules", ".venv", "site-packages"):
        _write(tmp_path, f"{directory}/ignored.py", text)
    assert [(r["file"], r["path"]) for r in inventory(tmp_path)["routes"]] == [("main.py", "/passive")]


def test_symlinks_and_windows_junctions_are_not_traversed(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    outside = tmp_path / "other"
    source = _write(outside, "php/routes/web.php", "<?php Route::get('/outside', 'Outside');")
    directory = root / "linked"
    if os.name == "nt":
        from _winapi import CreateJunction

        CreateJunction(str(outside), str(directory))
    else:
        directory.symlink_to(outside, target_is_directory=True)
    try:
        try:
            (root / "copied.php").symlink_to(source)
        except OSError:
            if os.name != "nt":
                raise
        assert inventory(root)["routes"] == []
        assert inventory(directory / "php")["routes"] == []
        assert any("reparse" in w for w in inventory(directory / "php")["warnings"])
    finally:
        if os.name == "nt":
            directory.rmdir()


def test_source_limits_and_unreadable_syntax_warn_without_stopping(tmp_path, monkeypatch):
    monkeypatch.setattr(route_inventory, "_FILE_BYTES", 200)
    _write(tmp_path, "huge.py", "x" * 201)
    _write(tmp_path, "bad.py", "from flask import Flask\n{")
    _write(tmp_path, "ok.py", """
        from flask import Flask
        app = Flask(__name__)
        @app.get('/ok')
        def ok(): pass
    """)
    result = inventory(tmp_path)
    assert [r["path"] for r in result["routes"]] == ["/ok"]
    assert any("huge.py" in w and "byte limit" in w for w in result["warnings"])
    assert any("bad.py" in w and "syntax" in w for w in result["warnings"])
    monkeypatch.setattr(route_inventory, "_ENTRIES", 2)
    assert any("entry limit" in w for w in inventory(tmp_path)["warnings"])
    assert inventory(Path(tmp_path, "missing"))["routes"] == []


@pytest.mark.skipif(os.name != "nt", reason="UNC paths are specific to Windows")
def test_unc_root_rejected_before_filesystem_access(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("inventory must not inspect a UNC path")

    monkeypatch.setattr(Path, "lstat", forbidden)
    result = inventory(Path(r"\\inventory.invalid\never-open"))
    assert result["routes"] == []
    assert "must be local" in result["warnings"][0]
