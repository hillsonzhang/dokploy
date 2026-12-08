"""Reconcile Dokploy ingress with authentik and verify live group membership."""

import fcntl
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import threading
import time
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

CALLBACK = "/outpost.goauthentik.io"
AUTH_CHECK = CALLBACK + "/auth/traefik"
IDENTITY = "http://authentik:9000"
DIRECTORY = Path(__file__).parent
SQL = (DIRECTORY / "inventory.sql").read_text()
HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
PATH = re.compile(r"/[a-zA-Z0-9._~/-]*")


class Closed(Exception):
    """Configuration or upstream state cannot establish access."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Authentik:
    def __init__(self, token):
        self.token = token
        self.opener = build_opener(NoRedirect())

    def request(self, path, method="GET", payload=None):
        request = Request(
            f"{IDENTITY}/api/v3/{path}",
            data=None if payload is None else json.dumps(payload).encode(),
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
            method=method,
        )
        with self.opener.open(request, timeout=3 if method == "GET" else 15) as response:
            return json.load(response)

    def list(self, path, **filters):
        results = []
        for page in range(1, 101):
            value = self.request(f"{path}?{urlencode(dict(filters, page=page, page_size=100))}")
            results.extend(value["results"])
            if not value["pagination"]["next"]:
                return results
        raise Closed("Too many API pages")

    def one(self, path, **filters):
        options = {
            "core/applications/": {"superuser_full_list": "true"},
            "core/groups/": {"include_users": "false"},
        }
        found = [
            item for item in self.list(path, **filters, **options.get(path, {}))
            if all(item.get(key.removesuffix("__iexact")) == value for key, value in filters.items())
        ]
        if len(found) > 1:
            raise Closed("Ambiguous managed object")
        return found[0] if found else None


@dataclass(frozen=True)
class Route:
    host: str
    path: str
    https: bool
    entrypoint: str | None
    server: str
    owner: str


def inventory(rows, identity_host):
    hosts = defaultdict(list)
    for host, path, https, entrypoint, server, owner in rows:
        try:
            host = host.encode("idna").decode().lower()
        except UnicodeError:
            continue
        if HOST.fullmatch(host) and host != identity_host:
            hosts[host].append(Route(host, path, https, entrypoint, server or "local", owner))
    return {
        host: routes for host, routes in hosts.items()
        if routes[0].owner
        and len({(route.owner, route.server, route.https, route.entrypoint) for route in routes}) == 1
        and all(PATH.fullmatch(route.path) and "//" not in route.path
                and not {".", ".."}.intersection(route.path.split("/"))
                for route in routes)
    }


def key(*parts):
    return "dokploy-" + hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:32]


def matches(path, prefix):
    return prefix == "/" or path == prefix or path.startswith(prefix.rstrip("/") + "/")


class Controller:
    def __init__(self, api, read_rows, state, identity_host, backends, outpost, authorization, invalidation):
        self.api = api
        self.read_rows = read_rows
        self.state = state
        self.identity_host = identity_host
        self.backends = backends
        self.outpost = outpost
        self.authorization = authorization
        self.invalidation = invalidation
        with closing(self.state_db()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS host (
                host TEXT PRIMARY KEY, owner TEXT NOT NULL, provider INTEGER,
                application TEXT, audience TEXT, enrolled INTEGER NOT NULL DEFAULT 0
            )""")

    def state_db(self):
        # Connections are short lived and never shared between request threads.
        db = sqlite3.connect(self.state)
        db.row_factory = sqlite3.Row
        return db

    def routes(self):
        return inventory(self.read_rows(), self.identity_host)

    def backend(self, route):
        entrypoint = route.entrypoint or ("websecure" if route.https else "web")
        return self.backends.get(route.server, {}).get(entrypoint)

    def binding(self, app, group):
        bindings = self.api.list("policies/bindings/", target=app)
        return any(
            b["target"] == app and b["group"] == group and b["enabled"] is True
            and b["negate"] is False and b.get("policy") is None and b.get("user") is None
            for b in bindings
        )

    def enroll(self, route):
        # Host ownership is intentionally retained after removal. Stale inner
        # routes and outpost sessions must not inherit a different application's grant.
        with closing(self.state_db()) as db, db:
            db.execute("INSERT OR IGNORE INTO host (host, owner) VALUES (?, ?)", (route.host, route.owner))
            record = db.execute("SELECT * FROM host WHERE host = ?", (route.host,)).fetchone()
        if record["owner"] != route.owner:
            raise Closed("Host previously belonged to another application")

        slug = key(route.owner, route.host)
        name = key(route.owner)
        provider_spec = {
            "name": slug,
            "external_host": f"https://{route.host}",
            "mode": "forward_single",
            "authorization_flow": self.authorization,
            "invalidation_flow": self.invalidation,
            "skip_path_regex": "",
            "basic_auth_enabled": False,
            "intercept_header_auth": False,
        }
        provider = self.api.one("providers/proxy/", name__iexact=slug)
        if provider is None:
            provider = self.api.request("providers/proxy/", "POST", provider_spec)
        if any(provider.get(k) != v for k, v in provider_spec.items()):
            raise Closed("Managed provider was changed")
        if provider["assigned_application_slug"] not in (None, "", slug):
            raise Closed("Provider already belongs to another application")

        audience = self.api.one("core/groups/", name=name)
        if audience is None:
            audience = self.api.request("core/groups/", "POST", {"name": name})
        if audience["is_superuser"]:
            raise Closed("Audience group must have no superuser privilege")

        app_spec = {"name": route.host, "slug": slug, "provider": provider["pk"], "policy_engine_mode": "all"}
        app = self.api.one("core/applications/", slug=slug)
        if app is None:
            app = self.api.request("core/applications/", "POST", app_spec)
        if any(app.get(k) != v for k, v in app_spec.items() if k != "name"):
            raise Closed("Managed application was changed")
        if not self.binding(app["pk"], audience["pk"]):
            if record["enrolled"]:
                raise Closed("Restore the managed audience binding in authentik")
            self.api.request("policies/bindings/", "POST", {
                "target": app["pk"], "group": audience["pk"], "enabled": True,
                "negate": False, "order": 0, "timeout": 5, "failure_result": False,
            })
        with closing(self.state_db()) as db, db:
            db.execute(
                "UPDATE host SET provider = ?, application = ?, audience = ?, enrolled = 1 WHERE host = ?",
                (provider["pk"], app["pk"], audience["pk"], route.host),
            )
        return provider["pk"]

    def reconcile(self, output):
        current = self.routes()
        ready = {}
        for host, routes in current.items():
            if not self.backend(routes[0]):
                continue
            try:
                ready[host] = self.enroll(routes[0])
            except (Closed, HTTPError) as error:
                reason = str(error) if isinstance(error, Closed) else f"API HTTP {error.code}"
                print(f"authentik registration blocked for {host}: {reason}", flush=True)
        # A dedicated outpost is required. Replacing its complete assignments
        # also retires deleted/disabled routes, without deleting users or grants.
        path = f"outposts/instances/{quote(self.outpost, safe='')}/"
        outpost = self.api.request(path)
        if outpost.get("managed") != "goauthentik.io/outposts/embedded":
            raise Closed("Expected the dedicated embedded outpost")
        public_identity = outpost["config"].get("authentik_host", "").rstrip("/")
        if public_identity != f"https://{self.identity_host}":
            raise Closed("Set the embedded outpost authentik_host to the public identity URL")
        with closing(self.state_db()) as db:
            owned = {row[0] for row in db.execute("SELECT provider FROM host WHERE enrolled = 1")}
        if set(outpost["providers"]) - owned:
            raise Closed("Embedded outpost contains providers owned outside this integration")
        expected = sorted(set(ready.values()))
        if sorted(outpost["providers"]) != expected:
            self.api.request(path, "PATCH", {"providers": expected, "type": "proxy"})
        write_config(output, render({h: current[h] for h in ready}, self.backend))

    def permits(self, host, path, username, uid, provider, revision):
        routes = self.routes().get(host, [])
        if not username or not uid or not any(matches(path, route.path) for route in routes):
            return False
        if provider != key(routes[0].owner, host) or revision != route_revision(routes, self.backend):
            return False
        with closing(self.state_db()) as db, db:
            row = db.execute("SELECT * FROM host WHERE host = ?", (host,)).fetchone()
        if not row or not row["enrolled"] or row["owner"] != routes[0].owner or not self.backend(routes[0]):
            return False
        if not self.binding(row["application"], row["audience"]):
            return False
        users = self.api.list("core/users/", search=username, groups_by_pk=row["audience"])
        return any(
            user["username"] == username and user["uid"] == uid and user["is_active"] is True
            and row["audience"] in user["groups"] for user in users
        )


def route_revision(routes, backend):
    first = routes[0]
    return key(first.host, first.owner, first.server, backend(first),
               sorted({route.path for route in routes}))


def render(hosts, backend):
    routers = {}
    services = {"identity": {"loadBalancer": {"servers": [{"url": IDENTITY}]}}}
    middlewares = {
        "authentik": {"forwardAuth": {
            "address": IDENTITY + AUTH_CHECK,
            "preserveLocationHeader": True,
            "trustForwardHeader": False,
            "authRequestHeaders": ["Cookie"],
            "authResponseHeaders": ["X-authentik-username", "X-authentik-uid", "X-authentik-meta-provider"],
        }},
    }

    def router(name, rule, service, priority, chain=None):
        routers[name] = {
            "rule": rule, "service": service, "entryPoints": ["websecure"],
            "tls": {"certResolver": "letsencrypt"}, "priority": priority,
        }
        if chain:
            routers[name]["middlewares"] = chain

    for host, routes in hosts.items():
        name = key(host)
        host_rule = f"Host(`{host}`)"
        callbacks = " || ".join(f"Path(`{CALLBACK}/{endpoint}`)" for endpoint in ("start", "callback", "sign_out"))
        router(name + "-callback", f"{host_rule} && ({callbacks})", "identity", 9000)
        url = backend(routes[0])
        services[name] = {"loadBalancer": {"servers": [{"url": url}], "passHostHeader": True}}
        prefixes = sorted({route.path.rstrip("/") or "/" for route in routes})
        rule = f"{host_rule} && !Path(`{CALLBACK}`) && !PathPrefix(`{CALLBACK}/`)"
        if "/" not in prefixes:
            paths = " || ".join(f"Path(`{prefix}`) || PathPrefix(`{prefix}/`)" for prefix in prefixes)
            rule += f" && ({paths})"
        gate = name + "-audience"
        middlewares[gate] = {"forwardAuth": {
            "address": f"http://controller:8080/authorize/{route_revision(routes, backend)}",
            "trustForwardHeader": False,
            "authRequestHeaders": ["X-authentik-username", "X-authentik-uid", "X-authentik-meta-provider"],
            # Remove session-derived and client-supplied identity headers
            # before the inner proxy receives the application request.
            "authResponseHeadersRegex": "(?i)^x[-_]authentik[-_]",
        }}
        router(name, rule, name, 100, ["authentik", gate])

    return {"http": {"routers": routers, "services": services, "middlewares": middlewares}}


def write_config(output, config):
    # Traefik reads JSON as YAML. Rename a non-provider temporary file in the
    # same directory so file watches never encounter incomplete configuration.
    data = json.dumps(config, sort_keys=True, indent=2)
    if output.exists() and output.read_text() == data:
        return
    with tempfile.NamedTemporaryFile(mode="w", dir=output.parent, suffix=".tmp", delete=False) as tmp:
        tmp.write(data)
        tmp_path = Path(tmp.name)
    try:
        tmp_path.chmod(0o644)
        tmp_path.replace(output)
    finally:
        tmp_path.unlink(missing_ok=True)


def authorization_server(controller, address):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            status = 403
            if self.path.startswith("/authorize/"):
                try:
                    host = self.headers.get("X-Forwarded-Host", "").lower()
                    path = urlsplit(self.headers.get("X-Forwarded-Uri", "")).path
                    if controller.permits(
                        host, path, self.headers.get("X-authentik-username"),
                        self.headers.get("X-authentik-uid"), self.headers.get("X-authentik-meta-provider"),
                        self.path.removeprefix("/authorize/"),
                    ):
                        status = 204
                except Exception:
                    # The gateway never passes traffic when database or API
                    # validation fails. Request headers and secrets stay private.
                    status = 503
            self.send_response(status)
            self.end_headers()

    return ThreadingHTTPServer(address, Handler)


def main():
    from psycopg_pool import ConnectionPool

    identity_host = os.environ["IDENTITY_HOST"].lower()
    if not HOST.fullmatch(identity_host):
        raise Closed("IDENTITY_HOST must be a DNS name")
    backends = json.loads(os.environ["DOKPLOY_BACKENDS"] or "{}")
    for entries in backends.values():
        for url in entries.values():
            parsed = urlsplit(url)
            if (parsed.scheme not in ("http", "https") or not parsed.hostname
                    or parsed.username or parsed.password or parsed.path not in ("", "/")
                    or parsed.query or parsed.fragment):
                raise Closed("Backends must be private HTTP(S) origins")
    for field in ("AUTHENTIK_OUTPOST", "AUTHENTIK_AUTHORIZATION_FLOW", "AUTHENTIK_INVALIDATION_FLOW"):
        if not os.environ[field]:
            raise Closed(f"{field} is required")
    pool = ConnectionPool(Path("/run/secrets/dokploy_dsn").read_text().strip(),
                          min_size=0, max_size=8, timeout=3,
                          kwargs={"options": "-c statement_timeout=3000"})
    def read_rows():
        with pool.connection() as connection:
            return connection.execute(SQL).fetchall()

    output = Path("/routes/dokploy.yml")
    lock = Path("/state/reconcile.lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    controller = Controller(
        Authentik(Path("/run/secrets/authentik_token").read_text().strip()), read_rows,
        "/state/ownership.sqlite", identity_host, backends, os.environ["AUTHENTIK_OUTPOST"],
        os.environ["AUTHENTIK_AUTHORIZATION_FLOW"], os.environ["AUTHENTIK_INVALIDATION_FLOW"],
    )
    # Startup permits only access to authentik until registration is verified.
    write_config(output, render({}, controller.backend))
    server = authorization_server(controller, ("0.0.0.0", 8080))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    while True:
        try:
            controller.reconcile(output)
        except Exception as error:
            write_config(output, render({}, controller.backend))
            reason = str(error) if isinstance(error, Closed) else type(error).__name__
            print(f"authentik reconciliation unavailable ({reason})", flush=True)
        time.sleep(10)


if __name__ == "__main__":
    main()
