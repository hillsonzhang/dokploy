import http.client
import json
import os
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack, closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from controller import (
    AUTH_CHECK,
    CALLBACK,
    SQL,
    Controller,
    authorization_server,
    key,
    route_revision,
    write_config,
)


class MockAuthentik:
    def __init__(self):
        self.objects = {}
        self.providers = []
        self.users = []
        self.unavailable = False
        self.writes = 0

    def list(self, path, **filters):
        if self.unavailable:
            raise TimeoutError()
        if path == "core/users/":
            return self.users
        return [
            obj for obj in self.objects.get(path, [])
            if all(obj[k.removesuffix("__iexact")] == v for k, v in filters.items())
        ]

    def one(self, path, **filters):
        return next(iter(self.list(path, **filters)), None)

    def request(self, path, method="GET", payload=None):
        if method != "GET":
            self.writes += 1
        if path == "outposts/instances/outpost/":
            if method == "PATCH":
                self.providers = payload["providers"]
            return {
                "managed": "goauthentik.io/outposts/embedded", "providers": self.providers,
                "config": {"authentik_host": "https://id.example.test"},
            }
        assert method == "POST"
        data = {"pk": self.writes, **payload}
        if path == "providers/proxy/":
            data["assigned_application_slug"] = None
        if path == "core/applications/":
            data["pk"] = f"application-{self.writes}"
        if path == "core/groups/":
            data["pk"] = f"group-{self.writes}"
            data["is_superuser"] = False
        self.objects.setdefault(path, []).append(data)
        return data


@contextmanager
def running(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


class ControllerTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name) / "routes.yml"
        self.api = MockAuthentik()
        self.rows = [
            ("app.example.test", "/", True, None, None, "application:id"),
            ("alias.example.test", "/", True, None, None, "application:id"),
            ("compose.example.test", "/web", False, None, "worker", "compose:id:web"),
            ("preview.example.test", "/", True, None, None, "preview:id"),
        ]
        self.controller = Controller(
            self.api, lambda: self.rows, Path(directory.name) / "state.db", "id.example.test",
            {"local": {"websecure": "https://dokploy"}, "worker": {"web": "http://worker"}},
            "outpost", "authorize", "invalidate",
        )

    def request_arguments(self, host="app.example.test", path="/", username="alice", uid="uid-alice"):
        routes = self.controller.routes()[host]
        return host, path, username, uid, key(routes[0].owner, host), route_revision(routes, self.controller.backend)

    def allow_alice(self):
        app_group = self.api.objects["core/groups/"][0]["pk"]
        self.api.users = [{"username": "alice", "uid": "uid-alice", "is_active": True, "groups": [app_group]}]

    def test_inventory_joins_existing_application_compose_and_preview_rows(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript("""
                CREATE TABLE domain (
                    domainId TEXT, host TEXT, path TEXT, https BOOLEAN, customEntrypoint TEXT,
                    domainType TEXT, applicationId TEXT, composeId TEXT, serviceName TEXT,
                    previewDeploymentId TEXT, enabled BOOLEAN
                );
                CREATE TABLE application (applicationId TEXT, serverId TEXT);
                CREATE TABLE compose (composeId TEXT, serverId TEXT);
                CREATE TABLE preview_deployments (previewDeploymentId TEXT, applicationId TEXT, domainId TEXT);
                INSERT INTO application VALUES ('app', 'worker-a');
                INSERT INTO compose VALUES ('compose', 'worker-b');
                INSERT INTO preview_deployments VALUES ('preview', 'app', 'legacy');
                INSERT INTO domain VALUES
                    ('app-domain', 'app.test', '/', 1, NULL, 'application', 'app', NULL, NULL, NULL, 1),
                    ('compose-domain', 'compose.test', '/app', 0, NULL, 'compose', NULL, 'compose', 'web', NULL, 1),
                    ('preview-domain', 'preview.test', '/', 1, NULL, 'preview', NULL, NULL, NULL, 'preview', 1),
                    ('legacy', 'legacy.test', NULL, 1, NULL, 'preview', NULL, NULL, NULL, NULL, 1),
                    ('disabled', 'disabled.test', '/', 1, NULL, 'application', 'app', NULL, NULL, NULL, 0);
            """)
            rows = db.execute(SQL).fetchall()
        self.assertCountEqual(rows, [
            ("app.test", "/", True, None, "worker-a", "application:app"),
            ("compose.test", "/app", False, None, "worker-b", "compose:compose:web"),
            ("preview.test", "/", True, None, "worker-a", "preview:preview"),
            ("legacy.test", "/", True, None, "worker-a", "preview:preview"),
        ])

    def test_reconciles_existing_application_compose_preview_and_alias(self):
        self.controller.reconcile(self.output)
        self.assertEqual(len(self.api.providers), 4)
        self.assertEqual(len(self.api.objects["core/groups/"]), 3)
        config = json.loads(self.output.read_text())["http"]
        for host, _, https, *_ in self.rows:
            name = key(host)
            route = config["routers"][name]
            callback = config["routers"][name + "-callback"]
            self.assertGreater(callback["priority"], route["priority"])
            self.assertNotIn("middlewares", callback)
            self.assertIn(f"Path(`{CALLBACK}/callback`)", callback["rule"])
            self.assertIn(f"Path(`{CALLBACK}/start`)", callback["rule"])
            self.assertEqual("identity", callback["service"])
            self.assertEqual(["authentik", name + "-audience"], route["middlewares"])
            self.assertEqual(
                "https://dokploy" if https else "http://worker",
                config["services"][name]["loadBalancer"]["servers"][0]["url"],
            )
        writes = self.api.writes
        self.controller.reconcile(self.output)
        self.assertEqual(self.api.writes, writes)

    def test_default_deny_permission_is_per_app_and_binding_removal_revokes(self):
        self.controller.reconcile(self.output)
        self.assertFalse(self.controller.permits(*self.request_arguments()))
        self.allow_alice()
        self.assertTrue(self.controller.permits(*self.request_arguments()))
        self.assertTrue(self.controller.permits(*self.request_arguments("alias.example.test")))
        self.assertFalse(self.controller.permits(*self.request_arguments("preview.example.test")))
        self.assertFalse(self.controller.permits(*self.request_arguments("compose.example.test", "/web")))
        self.assertFalse(self.controller.permits(*self.request_arguments(uid="forged")))
        self.api.objects["policies/bindings/"][0]["enabled"] = False
        self.assertFalse(self.controller.permits(*self.request_arguments()))
        self.controller.reconcile(self.output)
        self.assertNotIn("app.example.test", self.output.read_text())

    def test_deletion_reserves_host_and_stale_render_denies(self):
        self.controller.reconcile(self.output)
        self.allow_alice()
        args = self.request_arguments()
        old_route = self.rows.pop(0)
        self.assertFalse(self.controller.permits(*args))
        self.controller.reconcile(self.output)
        self.assertEqual(len(self.api.providers), 3)
        self.rows.append((*old_route[:-1], "application:new-owner"))
        self.controller.reconcile(self.output)
        self.assertNotIn("app.example.test", self.output.read_text())

    def test_conflicting_and_reserved_hosts_are_withheld(self):
        self.rows += [
            ("app.example.test", "/path", True, None, None, "application:someone-else"),
            ("id.example.test", "/", True, None, None, "application:id"),
        ]
        self.controller.reconcile(self.output)
        self.assertNotIn("app.example.test", self.output.read_text())
        self.assertNotIn("id.example.test", self.output.read_text())

    def test_stale_route_revision_and_path_deny(self):
        self.controller.reconcile(self.output)
        self.allow_alice()
        args = self.request_arguments()
        self.rows[0] = ("app.example.test", "/only", True, None, None, "application:id")
        self.assertFalse(self.controller.permits(*args))
        self.assertFalse(self.controller.permits(*self.request_arguments(path="/only-mismatch")))
        self.assertTrue(self.controller.permits(*self.request_arguments(path="/only/page")))

    def test_guard_returns_failure_when_authentik_api_is_unavailable(self):
        self.controller.reconcile(self.output)
        self.allow_alice()
        host, path, username, uid, provider, revision = self.request_arguments()
        self.api.unavailable = True
        with running(authorization_server(self.controller, ("127.0.0.1", 0))) as port:
            client = http.client.HTTPConnection("127.0.0.1", port)
            client.request("GET", f"/authorize/{revision}", headers={
                "X-Forwarded-Host": host, "X-Forwarded-Uri": path,
                "X-authentik-username": username, "X-authentik-uid": uid,
                "X-authentik-meta-provider": provider,
            })
            self.assertEqual(503, client.getresponse().status)
            client.close()

    @unittest.skipUnless(os.getenv("TRAEFIK_TEST_BINARY"), "set TRAEFIK_TEST_BINARY to run real ingress")
    def test_traefik_routes_login_callback_and_guard_before_upstream(self):
        class Identity(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                if self.path == AUTH_CHECK and self.headers.get("Cookie") == "session=ok":
                    self.send_response(200)
                    self.send_header("X-authentik-username", "alice")
                    self.send_header("X-authentik-uid", "uid-alice")
                    self.send_header("X-authentik-meta-provider", key("application:id", "app.example.test"))
                elif self.path == AUTH_CHECK and self.headers.get("Cookie") == "missing-claims":
                    self.send_response(200)
                elif self.path == AUTH_CHECK and not self.headers.get("Cookie"):
                    self.send_response(302)
                    self.send_header("Location", CALLBACK + "/start")
                elif self.path in (CALLBACK + "/start", CALLBACK + "/callback", CALLBACK + "/sign_out"):
                    self.send_response(200)
                else:
                    self.send_response(418)
                self.end_headers()
                self.wfile.write(b"identity")

        class App(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"app" if not self.headers.get("X-authentik-uid") else b"leaked")

        with ExitStack() as stack:
            identity = stack.enter_context(running(ThreadingHTTPServer(("127.0.0.1", 0), Identity)))
            app = stack.enter_context(running(ThreadingHTTPServer(("127.0.0.1", 0), App)))
            guard = stack.enter_context(running(authorization_server(self.controller, ("127.0.0.1", 0))))
            self.rows = self.rows[:1]
            self.controller.backends["local"]["websecure"] = f"http://127.0.0.1:{app}"
            stack.enter_context(patch("controller.IDENTITY", f"http://127.0.0.1:{identity}"))
            self.controller.reconcile(self.output)
            config = json.loads(self.output.read_text())
            config["http"]["middlewares"][key("app.example.test") + "-audience"]["forwardAuth"]["address"] = (
                f"http://127.0.0.1:{guard}/authorize/{self.request_arguments()[-1]}"
            )
            for router in config["http"]["routers"].values():
                router["tls"] = {}
            write_config(self.output, config)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            proxy = stack.enter_context(subprocess.Popen([
                os.environ["TRAEFIK_TEST_BINARY"],
                f"--entrypoints.websecure.address=127.0.0.1:{port}",
                f"--providers.file.filename={self.output}",
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            stack.callback(lambda: proxy.poll() is None and proxy.terminate())

            def get(path="/", cookie=None, host="app.example.test"):
                conn = http.client.HTTPSConnection("127.0.0.1", port, context=ssl._create_unverified_context())
                headers = {
                    "Host": host, "X-authentik-uid": "uid-alice", "X-authentik-username": "alice",
                    "X-authentik-meta-provider": key("application:id", host),
                    "X-Forwarded-Host": "untrusted.example",
                }
                if cookie:
                    headers["Cookie"] = cookie
                try:
                    conn.request("GET", path, headers=headers)
                    response = conn.getresponse()
                    return response.status, response.getheader("Location"), response.read()
                finally:
                    conn.close()

            for _ in range(40):
                try:
                    if get()[0] == 302:
                        break
                except OSError:
                    pass
                time.sleep(0.1)
            self.assertEqual(get()[:2], (302, CALLBACK + "/start"))
            self.assertEqual(get(CALLBACK + "/start"), (200, None, b"identity"))
            self.assertEqual(get(CALLBACK + "/callback"), (200, None, b"identity"))
            self.assertEqual(get(AUTH_CHECK)[0], 404)
            self.assertEqual(get(cookie="session=ok")[0], 403)
            self.allow_alice()
            self.assertEqual(get(cookie="session=ok"), (200, None, b"app"))
            self.assertEqual(get(cookie="missing-claims")[0], 403)
            self.assertEqual(get(cookie="anonymous")[0], 418)
            self.assertEqual(get(host="unknown.example.test")[0], 404)
            self.api.unavailable = True
            self.assertEqual(get(cookie="session=ok")[0], 503)


if __name__ == "__main__":
    unittest.main()
