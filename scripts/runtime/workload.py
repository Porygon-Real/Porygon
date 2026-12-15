"""Batch 9 realistic workload: per-application "user" traffic for the monitored service.

Batches 1-8 drive every image with one fixed operation (drivers.py): the same one or
two HTTP paths, or one insert/select pair, about twice a second. Batch 9 keeps that
rate and that vantage point -- the driver runs on the host and reaches the service only
through the run's loopback relay, so none of its own processes run inside the
monitored container and none are counted as the application's -- but replaces the
single operation with a mix a real client would send: the application's actual pages
and APIs, reads and writes, failed logins, missing pages, and pauses of varying length.

The profile is chosen per image from the recipe ("workload", set only on batch 9 keys
in recipes.py). Every operation is named; the driver counts each one's successes,
errors and HTTP status codes, and the run stores the profile, its operation catalog
and those counts (status.json "driver_runs" and raw/<key>/workload.json), so the load
behind every window is traceable. Counts are recorded as they happen and never adjusted.

Redirects are never followed: a redirect names the address the application believes
it is served on, which from the host is not the relay, so following it would leave
the run. A 3xx is a normal answer and is counted as such; so is a 4xx, which real
clients also cause (a missing page, a wrong password). A 5xx, a reset connection or a
protocol error counts as an error.
"""
from __future__ import annotations

import base64
import http.client
import json
import socket
import time
from collections import defaultdict
from typing import Any, Callable
from urllib.parse import quote

from drivers import AmqpDriver, Driver, MongoDriver, MqttDriver, MysqlDriver, PostgresDriver, RedisDriver
from recipes import THROWAWAY_PASSWORD

# The pause between operations is drawn uniformly from this range, so the mean rate
# (about 2 per second) matches the batch 1-8 drivers while the spacing is irregular.
THINK_SECONDS = (0.1, 0.9)
GRAFANA_DEFAULT_LOGIN = "admin:admin"  # Grafana's documented first-start login, not a chosen secret


class WorkloadMixin:
    """Per-operation counters and the record shared by every workload driver."""

    profile = ""
    description = ""

    def _init_counts(self) -> None:
        self.op_counts: dict[str, dict[str, Any]] = defaultdict(lambda: {"ok": 0, "error": 0, "status": defaultdict(int)})
        self.started_at: float | None = None

    def catalog(self) -> list[dict[str, Any]]:
        return [{k: v for k, v in op.items() if k != "fn"} for op in self.ops]

    def pick(self) -> dict[str, Any]:
        return self.rng.choices(self.ops, weights=[op["weight"] for op in self.ops])[0]

    def count(self, name: str, ok: bool, status: Any = None) -> None:
        entry = self.op_counts[name]
        entry["ok" if ok else "error"] += 1
        if status is not None:
            entry["status"][str(status)] += 1

    def record(self) -> dict[str, Any]:
        return {"profile": self.profile, "description": self.description,
                "think_seconds": list(THINK_SECONDS), "operations": self.catalog(),
                "per_operation": {name: {"ok": v["ok"], "error": v["error"], "status": dict(v["status"])}
                                  for name, v in sorted(self.op_counts.items())}}

    def summary(self) -> dict[str, Any]:  # type: ignore[override]
        return {**Driver.summary(self), "workload": self.record()}  # type: ignore[arg-type]

    def run(self) -> None:  # type: ignore[override]
        """Driver.run with an irregular pause instead of a fixed interval."""
        while not self.stop_event.is_set():
            minute = int(time.time() // 60)
            try:
                self.operation()
                self.per_minute[minute]["ok"] += 1
            except Exception as exc:  # noqa: BLE001 - recorded, then the driver reconnects
                self.per_minute[minute]["error"] += 1
                self.last_error = f"{type(exc).__name__}: {exc}"[:300]
                self.reset()
                self.stop_event.wait(1.0)
            self.stop_event.wait(self.rng.uniform(*THINK_SECONDS))
        self.reset()


# --------------------------------------------------------------------------- HTTP
def op(name: str, path: str, weight: int = 1, method: str = "GET", body: Any = None,
       headers: dict[str, str] | None = None, auth: str | None = None) -> dict[str, Any]:
    """One HTTP operation. body may be a str, a dict (sent as JSON) or a callable(rng) -> either."""
    return {"name": name, "method": method, "path": path, "weight": weight,
            "body": body if not callable(body) else "generated", "headers": headers or {}, "auth": auth,
            "fn": body if callable(body) else None}


BROWSER_HEADERS = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
                   "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                   "Accept-Language": "en-GB,en;q=0.7"}
API_HEADERS = {"User-Agent": "porygon-runtime-workload/http", "Accept": "application/json"}


class HttpWorkload(WorkloadMixin, Driver):
    """Keep-alive HTTP client that sends the profile's operations through the relay."""

    def __init__(self, port: int, recipe: dict[str, Any], seed: int, profile: str):
        super().__init__(port, recipe, seed)
        self._init_counts()
        self.profile = profile
        spec = HTTP_PROFILES[profile]
        self.description = spec["description"]
        self.base_headers = spec.get("headers", BROWSER_HEADERS)
        self.ops = spec["ops"](recipe)
        self.setup_ops = spec.get("setup", lambda _r: [])(recipe)
        self.setup_done = False

    def _request(self, spec: dict[str, Any]) -> int:
        if self.conn is None:
            self.conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        headers = {**self.base_headers, **spec["headers"]}
        body = spec["fn"](self.rng) if spec["fn"] else spec["body"]
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
            headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, str) and "Content-Type" not in headers:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if spec["auth"]:
            headers["Authorization"] = "Basic " + base64.b64encode(spec["auth"].encode()).decode()
        path = spec["path"](self.rng) if callable(spec["path"]) else spec["path"]
        self.conn.request(spec["method"], path, body=body.encode() if isinstance(body, str) else body,
                          headers=headers)
        response = self.conn.getresponse()
        response.read()
        if response.will_close:
            self.reset()
        return response.status

    def _do(self, spec: dict[str, Any]) -> None:
        try:
            status = self._request(spec)
        except (http.client.HTTPException, OSError):
            self.reset()  # a kept-alive connection the server closed: one fresh retry
            try:
                status = self._request(spec)
            except Exception:
                self.count(spec["name"], False, "no-response")
                raise
        ok = status < 500
        self.count(spec["name"], ok, status)
        if not ok:
            raise RuntimeError(f"{spec['name']}: HTTP {status}")

    def operation(self) -> None:
        if not self.setup_done:
            for spec in self.setup_ops:
                self._do(spec)
            self.setup_done = True
        self._do(self.pick())

    def catalog(self) -> list[dict[str, Any]]:
        out = []
        for spec in self.setup_ops + self.ops:
            item = {k: v for k, v in spec.items() if k not in ("fn", "auth")}
            item["path"] = "generated" if callable(spec["path"]) else spec["path"]
            item["authenticated"] = bool(spec["auth"])
            item["setup"] = spec in self.setup_ops
            out.append(item)
        return out


def _n(rng, a: int = 1, b: int = 50) -> int:
    return rng.randint(a, b)


def _static_site(_r):
    return [op("home", "/", 6), op("home-head", "/", 1, "HEAD"), op("index", "/index.html", 3),
            op("home-revalidate", "/", 2, headers={"If-Modified-Since": "Mon, 01 Jan 2024 00:00:00 GMT"}),
            op("favicon", "/favicon.ico", 2), op("robots", "/robots.txt", 1),
            op("missing-page", lambda rng: f"/blog/post-{_n(rng)}.html", 1)]


def _tomcat(_r):
    return [op("home", "/", 5), op("docs", "/docs/", 2), op("examples", "/examples/", 1),
            op("servlet-hello", "/examples/servlets/servlet/HelloWorldExample", 2),
            op("jsp-el", "/examples/jsp/jsp2/el/basic-arithmetic.jsp", 1),
            op("servlet-params", lambda rng: f"/examples/servlets/servlet/RequestParamExample?firstname=a{_n(rng)}&lastname=b",
               1),
            op("manager-unauthorised", "/manager/html", 1), op("favicon", "/favicon.ico", 1)]


def _php(_r):
    return [op("index", "/index.php", 5), op("home", "/", 2),
            op("index-query", lambda rng: f"/index.php?page={_n(rng)}&sort=date", 3),
            op("form-post", "/index.php", 2, "POST", lambda rng: f"name=user{_n(rng)}&comment=hello+world"),
            op("missing-page", "/admin.php", 1)]


def _ghost(_r):
    return [op("home", "/", 5), op("post-welcome", "/welcome/", 2), op("post-editor", "/the-editor/", 1),
            op("tag", "/tag/getting-started/", 1), op("author", "/author/ghost/", 1), op("rss", "/rss/", 2),
            op("sitemap", "/sitemap.xml", 1), op("admin-site", "/ghost/api/v2/admin/site/", 1, headers=API_HEADERS),
            op("page-2", "/page/2/", 1), op("missing-page", lambda rng: f"/post-{_n(rng)}/", 1)]


def _gitea(_r):
    return [op("home", "/", 4), op("explore-repos", "/explore/repos", 3), op("explore-users", "/explore/users", 2),
            op("explore-orgs", "/explore/organizations", 1), op("login-page", "/user/login", 2),
            op("api-version", "/api/v1/version", 2, headers=API_HEADERS),
            op("api-repo-search", lambda rng: f"/api/v1/repos/search?q=lib{_n(rng, 1, 9)}&limit=10", 2,
               headers=API_HEADERS),
            op("api-health", "/api/healthz", 1, headers=API_HEADERS),
            op("login-failed", "/user/login", 1, "POST", lambda rng: f"user_name=dev{_n(rng)}&password=not-the-password")]


def _grafana(_r):
    a = GRAFANA_DEFAULT_LOGIN
    return [op("login-page", "/login", 3), op("api-health", "/api/health", 2, headers=API_HEADERS),
            op("api-search", "/api/search?limit=20", 3, headers=API_HEADERS, auth=a),
            op("api-org", "/api/org", 1, headers=API_HEADERS, auth=a),
            op("api-datasources", "/api/datasources", 1, headers=API_HEADERS, auth=a),
            op("api-user", "/api/user", 1, headers=API_HEADERS, auth=a),
            op("frontend-settings", "/api/frontend/settings", 1, headers=API_HEADERS, auth=a),
            op("logo", "/public/img/grafana_icon.svg", 1)]


def _drupal(_r):
    return [op("home", "/", 4), op("install", "/install.php", 3), op("install-profile", "/install.php?profile=standard", 1),
            op("script-drupal", "/misc/drupal.js", 2), op("script-jquery", "/misc/jquery.js", 1),
            op("robots", "/robots.txt", 1), op("changelog", "/CHANGELOG.txt", 1), op("user-login", "/?q=user/login", 1)]


def _matomo(_r):
    return [op("home", "/", 4), op("index", "/index.php", 3), op("tracker-js", "/matomo.js", 2),
            op("tracker-js-legacy", "/piwik.js", 1), op("robots", "/robots.txt", 1),
            op("tracking-hit", lambda rng: f"/matomo.php?idsite=1&rec=1&action_name=page{_n(rng)}", 2)]


def _wordpress(_r):
    return [op("home", "/", 4), op("login-page", "/wp-login.php", 2), op("install", "/wp-admin/install.php", 2),
            op("readme", "/readme.html", 1), op("script-jquery", "/wp-includes/js/jquery/jquery.js", 2),
            op("xmlrpc", "/xmlrpc.php", 1), op("feed", "/?feed=rss2", 1),
            op("search", lambda rng: f"/?s=term{_n(rng)}", 1)]


def _juice_shop(_r):
    return [op("home", "/", 3), op("app-version", "/rest/admin/application-version", 1, headers=API_HEADERS),
            op("products", "/api/Products", 2, headers=API_HEADERS),
            op("product", lambda rng: f"/api/Products/{_n(rng, 1, 30)}", 2, headers=API_HEADERS),
            op("search", lambda rng: f"/rest/products/search?q={quote(rng.choice(['apple', 'juice', 'lemon', 'banana']))}",
               3, headers=API_HEADERS),
            op("languages", "/rest/languages", 1, headers=API_HEADERS),
            op("captcha", "/rest/captcha/", 1, headers=API_HEADERS),
            op("login-failed", "/rest/user/login", 1, "POST",
               lambda rng: {"email": f"shopper{_n(rng)}@example.test", "password": "not-the-password"},
               headers=API_HEADERS)]


def _webgoat(_r):
    return [op("login-page", "/WebGoat/login", 4), op("registration-page", "/WebGoat/registration", 2),
            op("root", "/WebGoat/", 2), op("start", "/WebGoat/start.mvc", 1),
            op("login-failed", "/WebGoat/login", 1, "POST", lambda rng: f"username=learner{_n(rng)}&password=not-the-password"),
            op("stylesheet", "/WebGoat/css/main.css", 1)]


def _solr(_r):
    return [op("system-info", "/solr/admin/info/system?wt=json", 3), op("cores", "/solr/admin/cores?action=STATUS&wt=json", 3),
            op("threads", "/solr/admin/info/threads?wt=json", 1), op("properties", "/solr/admin/info/properties?wt=json", 1),
            op("metrics-jvm", "/solr/admin/metrics?group=jvm&wt=json", 2), op("logging", "/solr/admin/info/logging?wt=json", 1),
            op("admin-ui", "/solr/", 1)]


def _kong(_r):
    return [op("status", "/status", 3), op("root", "/", 2), op("services", "/services", 2), op("routes", "/routes", 2),
            op("plugins", "/plugins", 1), op("consumers", "/consumers", 1), op("upstreams", "/upstreams", 1)]


def _couchdb(recipe):
    env = recipe.get("env", {})
    a = f"{env.get('COUCHDB_USER', 'admin')}:{env.get('COUCHDB_PASSWORD', THROWAWAY_PASSWORD)}"
    return [op("welcome", "/", 1, headers=API_HEADERS), op("up", "/_up", 1, headers=API_HEADERS),
            op("all-dbs", "/_all_dbs", 1, headers=API_HEADERS, auth=a),
            op("doc-write", "/porygon_rt", 3, "POST", lambda rng: {"type": "order", "v": _n(rng, 1, 10**6), "t": time.time()},
               headers=API_HEADERS, auth=a),
            op("docs-list", "/porygon_rt/_all_docs?limit=10&descending=true", 2, headers=API_HEADERS, auth=a),
            op("docs-find", "/porygon_rt/_find", 2, "POST",
               lambda rng: {"selector": {"v": {"$gt": _n(rng, 1, 10**6)}}, "limit": 5}, headers=API_HEADERS, auth=a),
            op("db-info", "/porygon_rt", 1, headers=API_HEADERS, auth=a)]


def _couchdb_setup(recipe):
    env = recipe.get("env", {})
    a = f"{env.get('COUCHDB_USER', 'admin')}:{env.get('COUCHDB_PASSWORD', THROWAWAY_PASSWORD)}"
    return [op("db-create", "/porygon_rt", 0, "PUT", headers=API_HEADERS, auth=a)]  # 201, or 412 if it exists


def _consul(_r):
    return [op("kv-put", lambda rng: f"/v1/kv/porygon/rt/k{_n(rng, 1, 40)}", 3, "PUT", lambda rng: str(_n(rng, 1, 10**6)),
               headers={**API_HEADERS, "Content-Type": "text/plain"}),
            op("kv-get", lambda rng: f"/v1/kv/porygon/rt/k{_n(rng, 1, 40)}", 4, headers=API_HEADERS),
            op("kv-list", "/v1/kv/porygon/rt/?keys", 1, headers=API_HEADERS),
            op("kv-delete", lambda rng: f"/v1/kv/porygon/rt/k{_n(rng, 1, 40)}", 1, "DELETE", headers=API_HEADERS),
            op("catalog-services", "/v1/catalog/services", 2, headers=API_HEADERS),
            op("health-any", "/v1/health/state/any", 1, headers=API_HEADERS),
            op("members", "/v1/agent/members", 1, headers=API_HEADERS),
            op("leader", "/v1/status/leader", 1, headers=API_HEADERS)]


def _influxdb(_r):
    def point(rng):
        return (f"requests,host=web{_n(rng, 1, 4)},region={rng.choice(['eu', 'us'])} "
                f"value={_n(rng, 1, 1000)},latency={rng.random():.4f}")
    return [op("write", "/write?db=porygon_rt", 5, "POST", point, headers={"Content-Type": "text/plain"}),
            op("query-mean", "/query?db=porygon_rt&q=" + quote("SELECT mean(value) FROM requests WHERE time > now() - 5m GROUP BY host"),
               3, headers=API_HEADERS),
            op("query-last", "/query?db=porygon_rt&q=" + quote("SELECT last(latency) FROM requests"), 1, headers=API_HEADERS),
            op("show-measurements", "/query?db=porygon_rt&q=" + quote("SHOW MEASUREMENTS"), 1, headers=API_HEADERS),
            op("ping", "/ping", 1)]


def _influxdb_setup(_r):
    return [op("db-create", "/query?q=" + quote("CREATE DATABASE porygon_rt"), 0, "POST", "")]


def _python_file_server(_r):
    # python -m http.server serves the container's working directory (/) read-only:
    # a user browsing a plain file server. Paths are directory listings and ordinary
    # library files; nothing sensitive is requested.
    return [op("root-listing", "/", 3), op("usr-listing", "/usr/", 2), op("lib-listing", "/usr/local/lib/", 2),
            op("doc-listing", "/usr/share/doc/", 1), op("os-release", "/etc/os-release", 1),
            op("library-file", "/usr/local/lib/python3.4/json/__init__.py", 1),
            op("missing-file", lambda rng: f"/files/report-{_n(rng)}.csv", 1)]


def _tiny_api(_r):
    # The bare language images run only the recipe's one-line HTTP server, which answers
    # every request the same way. There is no application to exercise, so the workload is
    # API-shaped client traffic: varied paths, query strings and JSON writes.
    return [op("home", "/", 3), op("health", "/health", 2, headers=API_HEADERS),
            op("list-items", lambda rng: f"/api/items?page={_n(rng, 1, 9)}", 3, headers=API_HEADERS),
            op("get-item", lambda rng: f"/api/items/{_n(rng, 1, 500)}", 2, headers=API_HEADERS),
            op("create-item", "/api/items", 2, "POST", lambda rng: {"name": f"item{_n(rng)}", "qty": _n(rng, 1, 9)},
               headers=API_HEADERS)]


HTTP_PROFILES: dict[str, dict[str, Any]] = {
    "static-site": {"ops": _static_site, "description": "visitors fetching the default site, revalidations, missing pages"},
    "tomcat": {"ops": _tomcat, "description": "Tomcat pages, docs, example servlets and JSPs, an unauthorised manager hit"},
    "php": {"ops": _php, "description": "PHP page views with query strings and form posts"},
    "ghost": {"ops": _ghost, "description": "blog readers: home, posts, tags, author, RSS, sitemap"},
    "gitea": {"ops": _gitea, "description": "explore pages, login page, REST API reads, a failed login"},
    "grafana": {"ops": _grafana, "description": "login page and authenticated API reads (search, org, datasources)"},
    "drupal": {"ops": _drupal, "description": "the not-yet-installed site: installer pages and core assets"},
    "matomo": {"ops": _matomo, "description": "the not-yet-installed site: installer, tracker script and tracking hits"},
    "wordpress": {"ops": _wordpress, "description": "the not-yet-installed site: installer, login page, assets, search"},
    "juice-shop": {"ops": _juice_shop, "description": "shoppers: product list, product pages, search, a failed login",
                   "headers": BROWSER_HEADERS},
    "webgoat": {"ops": _webgoat, "description": "login and registration pages, a failed login, assets"},
    "solr": {"ops": _solr, "description": "Solr admin API reads (system, cores, threads, JVM metrics)", "headers": API_HEADERS},
    "kong": {"ops": _kong, "description": "Kong Admin API reads (status, services, routes, plugins)", "headers": API_HEADERS},
    "couchdb": {"ops": _couchdb, "setup": _couchdb_setup,
                "description": "document writes, listings and Mango queries on one database", "headers": API_HEADERS},
    "consul": {"ops": _consul, "description": "key/value writes, reads and deletes; catalog and health reads",
               "headers": API_HEADERS},
    "influxdb": {"ops": _influxdb, "setup": _influxdb_setup,
                 "description": "time-series point writes and InfluxQL queries", "headers": API_HEADERS},
    "python-file-server": {"ops": _python_file_server,
                           "description": "browsing the python http.server file listing (no app in the image)"},
    "tiny-api": {"ops": _tiny_api, "description": "API-shaped requests to the recipe's one-line server (no app in the image)",
                 "headers": API_HEADERS},
}


# ----------------------------------------------------------------- non-HTTP clients
class NativeWorkload(WorkloadMixin):
    """A protocol client whose operations are methods; built on the batch 1-8 driver's connection code."""

    native_ops: list[tuple[str, int, str]] = []  # (name, weight, method)

    def _init_workload(self) -> None:
        self._init_counts()
        self.ops = [{"name": n, "weight": w, "method": m} for n, w, m in self.native_ops]

    def catalog(self) -> list[dict[str, Any]]:
        return [{"name": o["name"], "weight": o["weight"]} for o in self.ops]

    def operation(self) -> None:
        spec = self.pick()
        try:
            getattr(self, spec["method"])()
        except Exception:
            self.count(spec["name"], False)
            raise
        self.count(spec["name"], True)


class SqlMixin(NativeWorkload):
    native_ops = [("insert-order", 4, "insert_order"), ("read-order", 4, "read_order"),
                  ("report-by-status", 2, "report"), ("update-status", 2, "update_status"),
                  ("transaction", 1, "transaction"), ("purge-old", 1, "purge"), ("reconnect", 1, "reconnect")]
    statuses = ("new", "paid", "shipped", "cancelled")

    def reconnect(self) -> None:
        """Real applications open and close connections; this forces a fresh session."""
        self.reset()
        self.read_order()


class PostgresWorkload(SqlMixin, PostgresDriver):
    profile, description = "postgres-orders", "an orders table: inserts, point reads, reports, updates, transactions"

    def __init__(self, port, recipe, seed):
        super().__init__(port, recipe, seed)
        self._init_workload()

    def _c(self):
        if self.conn is None:
            import pg8000.native  # project .venv
            env = self.recipe.get("env", {})
            self.conn = pg8000.native.Connection(
                user=env.get("POSTGRES_USER", "postgres"), password=env.get("POSTGRES_PASSWORD"),
                host="127.0.0.1", port=self.port, database=env.get("POSTGRES_DB", "postgres"), timeout=10)
            self.conn.run("create table if not exists rt_orders (id serial primary key, customer integer not null, "
                          "amount numeric(10,2) not null, status text not null, created timestamptz default now())")
            # "create index if not exists" needs postgres 9.5; the panel includes 9.4.
            if not self.conn.run("select 1 from pg_class where relname = 'rt_orders_customer'"):
                self.conn.run("create index rt_orders_customer on rt_orders (customer)")
        return self.conn

    def insert_order(self):
        self._c().run("insert into rt_orders (customer, amount, status) values (:c, :a, 'new')",
                      c=self.rng.randint(1, 300), a=round(self.rng.uniform(1, 500), 2))

    def read_order(self):
        self._c().run("select id, amount, status from rt_orders where customer = :c order by created desc limit 10",
                      c=self.rng.randint(1, 300))

    def report(self):
        self._c().run("select status, count(*), sum(amount) from rt_orders where created > now() - interval '1 hour' "
                      "group by status")

    def update_status(self):
        self._c().run("update rt_orders set status = :s where id = (select max(id) from rt_orders) - :o",
                      s=self.rng.choice(self.statuses), o=self.rng.randint(0, 50))

    def transaction(self):
        c = self._c()
        c.run("begin")
        try:
            c.run("insert into rt_orders (customer, amount, status) values (:c, :a, 'paid')",
                  c=self.rng.randint(1, 300), a=round(self.rng.uniform(1, 500), 2))
            c.run("update rt_orders set status = 'shipped' where status = 'paid' and id < (select max(id) from rt_orders) - 20")
            c.run("commit")
        except Exception:
            c.run("rollback")
            raise

    def purge(self):
        self._c().run("delete from rt_orders where status = 'cancelled' and created < now() - interval '10 minutes'")


class MysqlWorkload(SqlMixin, MysqlDriver):
    profile, description = "mysql-orders", "an orders table: inserts, point reads, reports, updates, transactions"

    def __init__(self, port, recipe, seed):
        super().__init__(port, recipe, seed)
        self._init_workload()

    def _x(self, sql: str, args: tuple = ()) -> None:
        if self.conn is None:
            import pymysql  # project .venv
            env = self.recipe.get("env", {})
            self.conn = pymysql.connect(host="127.0.0.1", port=self.port, user="root", password=THROWAWAY_PASSWORD,
                                        database=env.get("MARIADB_DATABASE") or env.get("MYSQL_DATABASE"),
                                        connect_timeout=5, read_timeout=10, write_timeout=10, autocommit=True)
            with self.conn.cursor() as cur:
                cur.execute("create table if not exists rt_orders (id int auto_increment primary key, customer int not null, "
                            "amount decimal(10,2) not null, status varchar(16) not null, "
                            "created timestamp default current_timestamp, index (customer))")
        with self.conn.cursor() as cur:
            cur.execute(sql, args)
            cur.fetchall()

    def insert_order(self):
        self._x("insert into rt_orders (customer, amount, status) values (%s, %s, 'new')",
                (self.rng.randint(1, 300), round(self.rng.uniform(1, 500), 2)))

    def read_order(self):
        self._x("select id, amount, status from rt_orders where customer = %s order by created desc limit 10",
                (self.rng.randint(1, 300),))

    def report(self):
        self._x("select status, count(*), sum(amount) from rt_orders where created > now() - interval 1 hour group by status")

    def update_status(self):
        self._x("update rt_orders set status = %s order by id desc limit 1", (self.rng.choice(self.statuses),))

    def transaction(self):
        self._x("start transaction")
        try:
            self._x("insert into rt_orders (customer, amount, status) values (%s, %s, 'paid')",
                    (self.rng.randint(1, 300), round(self.rng.uniform(1, 500), 2)))
            self._x("update rt_orders set status = 'shipped' where status = 'paid' order by id limit 5")
            self._x("commit")
        except Exception:
            if self.conn is not None:
                self.conn.rollback()
            raise

    def purge(self):
        self._x("delete from rt_orders where status = 'cancelled' and created < now() - interval 10 minute")


class RedisWorkload(NativeWorkload, RedisDriver):
    profile, description = "redis-cache", "a session cache and counters: SET/GET with expiry, hashes, lists, sorted sets"
    native_ops = [("set-session", 3, "set_session"), ("get-session", 5, "get_session"), ("incr-counter", 2, "incr"),
                  ("hash-write", 1, "hset"), ("hash-read", 1, "hgetall"), ("list-push", 1, "lpush"),
                  ("leaderboard", 1, "zadd"), ("delete", 1, "delete")]

    def __init__(self, port, recipe, seed):
        super().__init__(port, recipe, seed)
        self._init_workload()

    def _k(self):
        return f"rt:session:{self.rng.randint(1, 200)}"

    def set_session(self):
        self._cmd("SET", self._k(), str(self.rng.randint(0, 10**6)), "EX", "600")

    def get_session(self):
        self._cmd("GET", self._k())

    def incr(self):
        self._cmd("INCR", f"rt:counter:{self.rng.choice(['views', 'logins', 'orders'])}")

    def hset(self):
        self._cmd("HSET", f"rt:user:{self.rng.randint(1, 50)}", "last_seen", str(int(time.time())))

    def hgetall(self):
        self._cmd("HGETALL", f"rt:user:{self.rng.randint(1, 50)}")

    def lpush(self):
        self._cmd("LPUSH", "rt:events", str(time.time()))
        self._cmd("LTRIM", "rt:events", "0", "99")

    def zadd(self):
        self._cmd("ZADD", "rt:scores", str(self.rng.randint(0, 1000)), f"player{self.rng.randint(1, 30)}")
        self._cmd("ZREVRANGE", "rt:scores", "0", "9")

    def delete(self):
        self._cmd("DEL", self._k())


class AmqpWorkload(NativeWorkload, AmqpDriver):
    profile, description = "amqp-orders", "publish order messages to a durable queue and consume them"
    native_ops = [("publish", 5, "publish"), ("consume", 5, "consume"), ("queue-depth", 1, "depth")]

    def __init__(self, port, recipe, seed):
        super().__init__(port, recipe, seed)
        self._init_workload()
        self.received = 0

    def _ch(self):
        if self.conn is None:
            import pika  # project .venv
            params = pika.ConnectionParameters("127.0.0.1", self.port, socket_timeout=5, blocked_connection_timeout=10)
            self.conn = pika.BlockingConnection(params)
            self.channel = self.conn.channel()
            self.channel.queue_declare("porygon_rt.orders", durable=True)
        return self.channel

    def publish(self):
        body = json.dumps({"order": self.rng.randint(1, 10**6), "amount": round(self.rng.uniform(1, 500), 2)})
        self._ch().basic_publish("", "porygon_rt.orders", body.encode())

    def consume(self):
        method, _props, _body = self._ch().basic_get("porygon_rt.orders", auto_ack=False)
        if method is not None:
            self.channel.basic_ack(method.delivery_tag)
            self.received += 1

    def depth(self):
        self._ch().queue_declare("porygon_rt.orders", durable=True, passive=True)

    def record(self):
        return {**super().record(), "messages_consumed": self.received}


class MqttWorkload(NativeWorkload, MqttDriver):
    """MQTT 3.1.1: subscribe to the sensor topics once, then publish readings and read them back."""

    profile, description = "mqtt-sensors", "sensors publishing readings; a subscriber consuming them on the same topics"
    native_ops = [("publish", 5, "publish"), ("consume", 4, "consume"), ("ping", 1, "pingreq")]

    def __init__(self, port, recipe, seed):
        super().__init__(port, recipe, seed)
        self._init_workload()
        self.received = 0
        self.subscribed = False

    def _ready(self):
        if self.conn is None:
            self._connect()
            self.subscribed = False
        if not self.subscribed:
            topic = b"porygon/rt/#"
            payload = b"\x00\x01" + len(topic).to_bytes(2, "big") + topic + b"\x00"
            self.conn.sendall(b"\x82" + bytes([len(payload)]) + payload)
            ack = self._read_packet()
            while ack[0] >> 4 != 9:  # SUBACK; an early PUBLISH is counted as consumed
                self._count_publish(ack)
                ack = self._read_packet()
            self.subscribed = True

    def _read_packet(self) -> bytes:
        header = self.conn.recv(1)
        if not header:
            raise RuntimeError("mqtt connection closed")
        length, shift = 0, 0
        while True:
            b = self.conn.recv(1)
            if not b:
                raise RuntimeError("mqtt connection closed")
            length |= (b[0] & 0x7F) << shift
            shift += 7
            if not b[0] & 0x80:
                break
        body = b""
        while len(body) < length:
            chunk = self.conn.recv(length - len(body))
            if not chunk:
                raise RuntimeError("mqtt connection closed")
            body += chunk
        return header + body

    def _count_publish(self, packet: bytes) -> None:
        if packet[0] >> 4 == 3:
            self.received += 1

    def publish(self):
        self._ready()
        topic = f"porygon/rt/sensor{self.rng.randint(1, 20)}".encode()
        body = json.dumps({"t": round(time.time(), 3), "c": round(self.rng.uniform(15, 30), 2)}).encode()
        packet = len(topic).to_bytes(2, "big") + topic + body
        self.conn.sendall(b"\x30" + bytes([len(packet)]) + packet)

    def consume(self):
        """Read whatever has arrived on the subscription, without waiting for more."""
        self._ready()
        self.conn.settimeout(0.2)
        try:
            while True:
                try:
                    packet = self._read_packet()
                except (socket.timeout, TimeoutError):
                    break
                self._count_publish(packet)
        finally:
            self.conn.settimeout(5)

    def pingreq(self):
        self._ready()
        self.consume()
        self.conn.sendall(b"\xc0\x00")
        packet = self._read_packet()
        while packet[0] >> 4 == 3:
            self._count_publish(packet)
            packet = self._read_packet()
        if packet[0] != 0xD0:
            raise RuntimeError(f"mqtt pingresp {packet[:4]!r}")

    def record(self):
        return {**super().record(), "messages_consumed": self.received}


NATIVE: dict[str, Callable[..., Driver]] = {"postgres-orders": PostgresWorkload, "mysql-orders": MysqlWorkload,
                                            "redis-cache": RedisWorkload, "amqp-orders": AmqpWorkload,
                                            "mqtt-sensors": MqttWorkload}
# ------------------------------------------------------------- batch 10 additions
# Two profiles for batch 10's new images; every profile above is unchanged.


def _drupal_modern(_r):
    # Drupal 8+ moved the installer and core assets under /core; the not-yet-installed
    # site redirects "/" there. Same visitor mix as the drupal (Drupal 7) profile.
    return [op("home", "/", 4), op("install", "/core/install.php", 3),
            op("install-profile", "/core/install.php?profile=standard", 1),
            op("script-drupal", "/core/misc/drupal.js", 2),
            op("script-jquery", "/core/assets/vendor/jquery/jquery.min.js", 1),
            op("robots", "/robots.txt", 1), op("install-txt", "/core/INSTALL.txt", 1), op("user-login", "/user/login", 1)]


HTTP_PROFILES["drupal-modern"] = {"ops": _drupal_modern,
                                  "description": "the not-yet-installed Drupal 8+ site: installer pages and core assets"}


class MongoWorkload(NativeWorkload, MongoDriver):
    profile, description = ("mongo-orders", "an orders collection: inserts, point reads, aggregations, updates, "
                            "deletes, a fresh connection now and then")
    native_ops = [("insert-order", 4, "insert_order"), ("read-orders", 4, "read_orders"),
                  ("report-by-status", 2, "report"), ("update-status", 2, "update_status"),
                  ("count", 1, "count_orders"), ("purge-old", 1, "purge"), ("reconnect", 1, "reconnect")]
    statuses = ("new", "paid", "shipped", "cancelled")

    def __init__(self, port, recipe, seed):
        super().__init__(port, recipe, seed)
        self._init_workload()

    def _orders(self):
        if self.conn is None:
            import pymongo  # project .venv
            self.conn = pymongo.MongoClient("127.0.0.1", self.port, serverSelectionTimeoutMS=5000,
                                            directConnection=True)
            self.conn["porygon_rt"]["orders"].create_index("customer")
        return self.conn["porygon_rt"]["orders"]

    def insert_order(self):
        self._orders().insert_one({"customer": self.rng.randint(1, 300), "amount": round(self.rng.uniform(1, 500), 2),
                                   "status": "new", "created": time.time()})

    def read_orders(self):
        list(self._orders().find({"customer": self.rng.randint(1, 300)}).sort("created", -1).limit(10))

    def report(self):
        list(self._orders().aggregate([{"$match": {"created": {"$gt": time.time() - 3600}}},
                                       {"$group": {"_id": "$status", "n": {"$sum": 1}, "total": {"$sum": "$amount"}}}]))

    def update_status(self):
        self._orders().update_one({"customer": self.rng.randint(1, 300)},
                                  {"$set": {"status": self.rng.choice(self.statuses)}})

    def count_orders(self):
        self._orders().count_documents({"status": self.rng.choice(self.statuses)})

    def purge(self):
        self._orders().delete_many({"status": "cancelled", "created": {"$lt": time.time() - 600}})

    def reconnect(self):
        """Real applications open and close connections; this forces a fresh session."""
        self.reset()
        self.read_orders()


NATIVE["mongo-orders"] = MongoWorkload
PROFILES = sorted([*HTTP_PROFILES, *NATIVE])


def make_workload(recipe: dict[str, Any], port: int, seed: int) -> Driver:
    profile = recipe["workload"]
    if profile in NATIVE:
        return NATIVE[profile](port, recipe, seed)
    if profile in HTTP_PROFILES:
        return HttpWorkload(port, recipe, seed, profile)
    raise ValueError(f"unknown workload profile {profile!r}; known: {PROFILES}")
