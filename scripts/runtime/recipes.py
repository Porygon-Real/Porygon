"""How each monitored image is started, health-checked, driven and administered.

Every value here is a start-up recipe, not a measurement. Credentials are
throwaway values for disposable, internet-less containers and are recorded in
the run record. Any image-specific fix applied during collection is appended to
that image's "fixes" list (with the source) so the recipe stays the record.
"""
from __future__ import annotations

from typing import Any

THROWAWAY_PASSWORD = "porygon-runtime-throwaway-pw"


def tcp_http_check(port: int, path: str = "/") -> str:
    """Healthcheck for images without curl/wget: a raw HTTP request through bash's /dev/tcp."""
    return (f"bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port} && printf \"GET {path} HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n\" >&3 "
            f"&& head -n 1 <&3 | grep -qE \" [234][0-9][0-9] \"'")


def curl_check(port: int, path: str = "/") -> str:
    return f"curl -fsS -o /dev/null http://127.0.0.1:{port}{path}"


def wget_check(port: int, path: str = "/") -> str:
    """Healthcheck for busybox/Alpine images, which ship wget but neither curl nor bash."""
    return f"wget -q -O /dev/null http://127.0.0.1:{port}{path}"


NODE_SERVER = "require('http').createServer((q,s)=>{s.end('ok '+Date.now()+'\\n')}).listen(3000,'0.0.0.0')"
RUBY_SERVER = ('srv=TCPServer.new("0.0.0.0",4567); loop { c=srv.accept; c.gets; '
               'c.print "HTTP/1.1 200 OK\\r\\nContent-Length: 3\\r\\nConnection: close\\r\\n\\r\\nok\\n"; c.close }')
PERL_SERVER = (
    "use IO::Socket::INET; $s=IO::Socket::INET->new(LocalAddr=>'0.0.0.0',LocalPort=>5000,Listen=>8,"
    "ReuseAddr=>1,Proto=>'tcp') or die $!; while(my $c=$s->accept()){ my $b=''; $c->recv($b,1024); "
    "print $c \"HTTP/1.1 200 OK\\r\\nContent-Length: 3\\r\\nConnection: close\\r\\n\\r\\nok\\n\"; close $c; }"
)
GO_SOURCE = '''package main

import (
\t"fmt"
\t"net/http"
\t"time"
)

func main() {
\thttp.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "ok %d\\n", time.Now().Unix()) })
\thttp.ListenAndServe("0.0.0.0:8080", nil)
}
'''

# key: tag, port, env, cmd, health, driver, admin (argv list, run without a shell),
# log (in-container command or "docker_logs"), user_service (True when the image
# drops root for its main process), paths (HTTP driver paths), sidecar (optional).
RECIPES: dict[str, dict[str, Any]] = {
    "redis": {"tag": "redis:latest", "port": 6379, "health": "redis-cli ping", "driver": "redis",
              "admin": ["redis-cli", "INFO", "server"], "log": "docker_logs"},
    "memcached": {"tag": "memcached:latest", "port": 11211, "driver": "memcached",
                  "health": "bash -c 'exec 3<>/dev/tcp/127.0.0.1/11211 && printf \"version\\r\\n\" >&3 && head -c 7 <&3 | grep -q VERSION'",
                  "admin": ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/11211; printf 'stats\\r\\nquit\\r\\n' >&3; cat <&3"],
                  "log": "docker_logs"},
    "httpd": {"tag": "httpd:latest", "port": 80, "driver": "http", "health": tcp_http_check(80),
              "admin": ["httpd", "-t"], "log": "docker_logs"},
    "traefik": {"tag": "traefik:latest", "port": 8080, "driver": "http", "paths": ["/ping", "/api/overview", "/api/rawdata"],
                "cmd": ["--api.insecure=true", "--ping=true", "--entrypoints.web.address=:80"],
                "health": "traefik healthcheck --ping", "admin": ["traefik", "version"], "log": "docker_logs"},
    "rabbitmq": {"tag": "rabbitmq:latest", "port": 5672, "driver": "amqp",
                 "health": "rabbitmq-diagnostics -q ping", "admin": ["rabbitmqctl", "status"],
                 "log": "docker_logs", "start_period": 90},
    "mariadb": {"tag": "mariadb:latest", "port": 3306, "driver": "mysql",
                "env": {"MARIADB_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MARIADB_DATABASE": "porygon_rt"},
                "health": "healthcheck.sh --connect --innodb_initialized",
                "admin": ["mariadb-admin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
                "log": "docker_logs", "start_period": 90},
    "mysql": {"tag": "mysql:8.4", "port": 3306, "driver": "mysql",
              "env": {"MYSQL_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MYSQL_DATABASE": "porygon_rt"},
              "health": f"mysqladmin ping -h 127.0.0.1 -uroot -p{THROWAWAY_PASSWORD}",
              "admin": ["mysqladmin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
              "log": "docker_logs", "start_period": 120},
    "mongo": {"tag": "mongo:latest", "port": 27017, "driver": "mongo",
              "health": "mongosh --quiet --eval 'db.runCommand({ping:1}).ok' | grep -q 1",
              "admin": ["mongosh", "--quiet", "--eval", "JSON.stringify(db.serverStatus().connections)"],
              "log": "docker_logs", "start_period": 60},
    "tomcat": {"tag": "tomcat:latest", "port": 8080, "driver": "http", "health": tcp_http_check(8080),
               "admin": ["catalina.sh", "version"], "log": "docker_logs", "start_period": 60},
    "php74": {"tag": "php:7.4-apache", "port": 80, "driver": "http", "paths": ["/", "/index.php"],
              "cmd": ["bash", "-c", "echo '<?php echo date(\"c\"), \"\\n\";' > /var/www/html/index.php && exec apache2-foreground"],
              "health": tcp_http_check(80, "/index.php"), "admin": ["apachectl", "-t"],
              "log": "docker_logs"},
    "wordpress": {"tag": "wordpress:latest", "port": 80, "driver": "http", "paths": ["/", "/wp-login.php"],
                  "env": {"WORDPRESS_DB_HOST": "db", "WORDPRESS_DB_USER": "root",
                          "WORDPRESS_DB_PASSWORD": THROWAWAY_PASSWORD, "WORDPRESS_DB_NAME": "wordpress"},
                  "sidecar": {"tag": "mariadb:latest", "alias": "db",
                              "env": {"MARIADB_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MARIADB_DATABASE": "wordpress"},
                              "health": "healthcheck.sh --connect --innodb_initialized"},
                  "health": tcp_http_check(80, "/wp-login.php"), "admin": ["apachectl", "-t"],
                  "log": "docker_logs", "start_period": 90},
    "drupal": {"tag": "drupal:latest", "port": 80, "driver": "http", "paths": ["/", "/core/install.php"],
               "health": tcp_http_check(80, "/core/install.php"), "admin": ["apachectl", "-t"],
               "log": "docker_logs", "start_period": 60},
    "nextcloud": {"tag": "nextcloud:latest", "port": 80, "driver": "http", "paths": ["/status.php", "/login"],
                  "env": {"SQLITE_DATABASE": "nextcloud", "NEXTCLOUD_ADMIN_USER": "admin",
                          "NEXTCLOUD_ADMIN_PASSWORD": THROWAWAY_PASSWORD,
                          "NEXTCLOUD_TRUSTED_DOMAINS": "127.0.0.1 localhost"},
                  "health": tcp_http_check(80, "/status.php"), "admin": ["php", "/var/www/html/occ", "status"],
                  "admin_user": "www-data", "log": "docker_logs", "start_period": 240},
    "ghost": {"tag": "ghost:latest", "port": 2368, "driver": "http", "paths": ["/", "/ghost/api/admin/site/"],
              "env": {"NODE_ENV": "development", "url": "http://127.0.0.1:2368"},
              "health": "node -e \"require('http').get('http://127.0.0.1:2368/',r=>process.exit(r.statusCode<500?0:1)).on('error',()=>process.exit(1))\"",
              "admin": ["node", "--version"], "log": "docker_logs", "start_period": 120},
    "python-latest": {"tag": "python:latest", "port": 8000, "driver": "http", "cmd": ["python", "-m", "http.server", "8000"],
                      "health": curl_check(8000), "admin": ["python", "-m", "pip", "list"], "log": "docker_logs"},
    "python-3.8": {"tag": "python:3.8", "port": 8000, "driver": "http", "cmd": ["python", "-m", "http.server", "8000"],
                   "health": curl_check(8000), "admin": ["python", "-m", "pip", "list"], "log": "docker_logs"},
    "python-3.6": {"tag": "python:3.6", "port": 8000, "driver": "http", "cmd": ["python", "-m", "http.server", "8000"],
                   "health": curl_check(8000), "admin": ["python", "-m", "pip", "list"], "log": "docker_logs"},
    "node-22": {"tag": "node:22", "port": 3000, "driver": "http", "cmd": ["node", "-e", NODE_SERVER],
                "health": curl_check(3000), "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "node-16": {"tag": "node:16", "port": 3000, "driver": "http", "cmd": ["node", "-e", NODE_SERVER],
                "health": curl_check(3000), "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "temurin-21": {"tag": "eclipse-temurin:21", "port": 8000, "driver": "http",
                   "cmd": ["jwebserver", "-b", "0.0.0.0", "-p", "8000", "-d", "/opt"],
                   "health": tcp_http_check(8000), "admin": ["java", "-version"], "log": "docker_logs"},
    "golang": {"tag": "golang:latest", "port": 8080, "driver": "http", "cmd": ["go", "run", "/src/main.go"],
               "env": {"GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod"}, "mount_go_source": True,
               "health": curl_check(8080), "admin": ["go", "version"], "log": "docker_logs", "start_period": 120},
    "ruby": {"tag": "ruby:latest", "port": 4567, "driver": "http", "cmd": ["ruby", "-rsocket", "-e", RUBY_SERVER],
             "health": curl_check(4567), "admin": ["gem", "list", "--local"], "log": "docker_logs"},

    # ---------------------------------------------------------------- batch 2
    # A held-out set of 22 further images, run through the identical protocol.
    # Chosen to cover GNU coreutils-single images (mysql:9 and the three UBI 9
    # images), busybox/Alpine images, and service types batch 1 did not include.
    "nginx": {"tag": "nginx:1.27", "port": 80, "driver": "http", "health": curl_check(80),
              "admin": ["nginx", "-t"], "log": "docker_logs"},
    "caddy": {"tag": "caddy:2", "port": 80, "driver": "http", "health": curl_check(80),
              "admin": ["caddy", "version"], "log": "docker_logs"},
    "postgres-16": {"tag": "postgres:16", "port": 5432, "driver": "postgres",
                    "env": {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD,
                            "POSTGRES_DB": "porygon_rt"},
                    "health": "pg_isready -U postgres -d porygon_rt",
                    "admin": ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"],
                    "log": "docker_logs", "start_period": 60},
    "valkey": {"tag": "valkey/valkey:8", "port": 6379, "driver": "redis", "health": "valkey-cli ping",
               "admin": ["valkey-cli", "INFO", "server"], "log": "docker_logs"},
    "influxdb": {"tag": "influxdb:2", "port": 8086, "driver": "http", "paths": ["/ping", "/health"],
                 "env": {"DOCKER_INFLUXDB_INIT_MODE": "setup", "DOCKER_INFLUXDB_INIT_USERNAME": "porygon",
                         "DOCKER_INFLUXDB_INIT_PASSWORD": THROWAWAY_PASSWORD,
                         "DOCKER_INFLUXDB_INIT_ORG": "porygon-rt", "DOCKER_INFLUXDB_INIT_BUCKET": "porygon_rt"},
                 "health": curl_check(8086, "/health"),
                 "admin": ["influx", "ping", "--host", "http://127.0.0.1:8086"],
                 "log": "docker_logs", "start_period": 60},
    "couchdb": {"tag": "couchdb:3", "port": 5984, "driver": "http", "paths": ["/", "/_up"],
                "env": {"COUCHDB_USER": "admin", "COUCHDB_PASSWORD": THROWAWAY_PASSWORD},
                "health": curl_check(5984, "/_up"),
                "admin": ["curl", "-fsS", "-u", f"admin:{THROWAWAY_PASSWORD}",
                          "http://127.0.0.1:5984/_node/_local/_system"],
                "fixes": ["admin command: /opt/couchdb/bin/weatherreport exits 127 because the image ships no "
                          "escript; replaced with the _node/_local/_system admin endpoint, CouchDB's documented "
                          "server-status call, through the curl the image ships"],
                "log": "docker_logs", "start_period": 60},
    "prometheus": {"tag": "prom/prometheus:latest", "port": 9090, "driver": "http",
                   "paths": ["/-/healthy", "/-/ready", "/api/v1/query?query=up"],
                   "health": wget_check(9090, "/-/healthy"),
                   "admin": ["promtool", "check", "config", "/etc/prometheus/prometheus.yml"],
                   "log": "docker_logs"},
    "grafana": {"tag": "grafana/grafana:latest", "port": 3000, "driver": "http",
                "paths": ["/api/health", "/login"], "health": wget_check(3000, "/api/health"),
                "admin": ["grafana", "cli", "plugins", "ls"], "log": "docker_logs", "start_period": 60},
    "consul": {"tag": "hashicorp/consul:latest", "port": 8500, "driver": "http",
               "cmd": ["agent", "-dev", "-client", "0.0.0.0"],
               "paths": ["/v1/status/leader", "/v1/agent/self", "/v1/catalog/services"],
               "health": "consul members", "admin": ["consul", "info"], "log": "docker_logs"},
    "mosquitto": {"tag": "eclipse-mosquitto:2", "port": 1883, "driver": "mqtt",
                  "cmd": ["mosquitto", "-c", "/mosquitto-no-auth.conf"],
                  "health": "mosquitto_pub -h 127.0.0.1 -t porygon/health -m ok",
                  "admin": ["mosquitto_sub", "-h", "127.0.0.1", "-t", "$SYS/broker/uptime", "-C", "1", "-W", "15"],
                  "log": "docker_logs"},
    "registry": {"tag": "registry:2", "port": 5000, "driver": "http", "paths": ["/v2/", "/v2/_catalog"],
                 "health": wget_check(5000, "/v2/"),
                 "admin": ["registry", "--version"],
                 "fixes": ["admin command: registry 2.8.3 offers only serve and garbage-collect, and "
                           "garbage-collect --dry-run exits 1 on an empty registry (\"Path not found: "
                           "/docker/registry/v2/repositories\"); replaced with the image's own registry CLI "
                           "version call, as for batch 1's runtime images"],
                 "log": "docker_logs"},
    "gitea": {"tag": "gitea/gitea:latest", "port": 3000, "driver": "http", "paths": ["/api/healthz", "/"],
              "env": {"USER_UID": "1000", "USER_GID": "1000", "GITEA__database__DB_TYPE": "sqlite3",
                      "GITEA__database__PATH": "/data/gitea/gitea.db",
                      "GITEA__security__INSTALL_LOCK": "true"},
              "health": wget_check(3000, "/api/healthz"), "admin": ["gitea", "--version"],
              "log": "docker_logs", "start_period": 90},
    "nats": {"tag": "nats:alpine", "port": 4222, "driver": "nats", "cmd": ["-m", "8222"],
             "health": wget_check(8222, "/healthz"),
             "admin": ["wget", "-q", "-O-", "http://127.0.0.1:8222/varz"], "log": "docker_logs"},
    "php83": {"tag": "php:8.3-apache", "port": 80, "driver": "http", "paths": ["/", "/index.php"],
              "cmd": ["bash", "-c", "echo '<?php echo date(\"c\"), \"\\n\";' > /var/www/html/index.php && exec apache2-foreground"],
              "health": tcp_http_check(80, "/index.php"), "admin": ["apachectl", "-t"], "log": "docker_logs"},
    "mysql-9": {"tag": "mysql:9", "port": 3306, "driver": "mysql",
                "env": {"MYSQL_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MYSQL_DATABASE": "porygon_rt"},
                "health": f"mysqladmin ping -h 127.0.0.1 -uroot -p{THROWAWAY_PASSWORD}",
                "admin": ["mysqladmin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
                "log": "docker_logs", "start_period": 120},
    "ubi9-httpd": {"tag": "registry.access.redhat.com/ubi9/httpd-24", "port": 8080, "driver": "http",
                   "cmd": ["bash", "-c", "printf 'ok\\n' > /var/www/html/index.html && exec /usr/bin/run-httpd"],
                   "health": curl_check(8080), "admin": ["httpd", "-t"], "log": "docker_logs",
                   "fixes": ["start command: the image's DocumentRoot /var/www/html ships empty, so httpd answered "
                             "403 (\"No matching DirectoryIndex\") and the container never became healthy; an "
                             "index.html is written before exec, the same pattern as batch 1's php:7.4-apache "
                             "recipe. /var/www/html is owned by the image's own uid 1001"],
                   "start_period": 60},
    "ubi9-nginx": {"tag": "registry.access.redhat.com/ubi9/nginx-124", "port": 8080, "driver": "http",
                   "cmd": ["bash", "-c", "printf 'ok\\n' > /opt/app-root/src/index.html && "
                                         "exec nginx -g 'daemon off;'"],
                   "health": curl_check(8080), "admin": ["nginx", "-t"], "log": "docker_logs",
                   "fixes": ["start command: the image's default CMD only prints the s2i usage text, and its "
                             "root /opt/app-root/src ships without an index, so Red Hat's documented "
                             "`nginx -g \"daemon off;\"` start is used with an index.html written first, as for "
                             "ubi9-httpd"],
                   "start_period": 60},
    "ubi9-python": {"tag": "registry.access.redhat.com/ubi9/python-312", "port": 8000, "driver": "http",
                    "cmd": ["python3", "-m", "http.server", "8000"], "health": curl_check(8000),
                    "admin": ["python3", "-m", "pip", "list"], "log": "docker_logs"},
    "node-20-alpine": {"tag": "node:20-alpine", "port": 3000, "driver": "http",
                       "cmd": ["node", "-e", NODE_SERVER], "health": wget_check(3000),
                       "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "python-3.12-alpine": {"tag": "python:3.12-alpine", "port": 8000, "driver": "http",
                           "cmd": ["python", "-m", "http.server", "8000"], "health": wget_check(8000),
                           "admin": ["python", "-m", "pip", "list"], "log": "docker_logs"},
    "ruby-3.3-alpine": {"tag": "ruby:3.3-alpine", "port": 4567, "driver": "http",
                        "cmd": ["ruby", "-rsocket", "-e", RUBY_SERVER], "health": wget_check(4567),
                        "admin": ["gem", "list", "--local"], "log": "docker_logs"},
    "perl": {"tag": "perl:5.40", "port": 5000, "driver": "http", "cmd": ["perl", "-e", PERL_SERVER],
             "health": tcp_http_check(5000), "admin": ["perl", "-v"], "log": "docker_logs"},

    # Batch 2 reserves, used in this order when a primary cannot be run.
    "varnish": {"tag": "varnish:7", "port": 80, "driver": "http",
                "env": {"VARNISH_BACKEND_HOST": "backend", "VARNISH_BACKEND_PORT": "80"},
                "sidecar": {"tag": "nginx:1.27", "alias": "backend", "health": curl_check(80)},
                "health": "varnishadm status", "admin": ["varnishadm", "status"], "log": "docker_logs",
                "start_period": 60},
    "memcached-alpine": {"tag": "memcached:1.6-alpine", "port": 11211, "driver": "memcached",
                         "health": "sh -c 'printf \"version\\r\\n\" | nc -w 2 127.0.0.1 11211 | grep -q VERSION'",
                         "admin": ["sh", "-c", "printf 'stats\\r\\nquit\\r\\n' | nc -w 2 127.0.0.1 11211"],
                         "log": "docker_logs"},
    "httpd-alpine": {"tag": "httpd:2.4-alpine", "port": 80, "driver": "http", "health": wget_check(80),
                     "admin": ["httpd", "-t"], "log": "docker_logs"},
    "redis-alpine": {"tag": "redis:7.4-alpine", "port": 6379, "driver": "redis", "health": "redis-cli ping",
                     "admin": ["redis-cli", "INFO", "server"], "log": "docker_logs"},
    "vault": {"tag": "hashicorp/vault:latest", "port": 8200, "driver": "http",
              "cmd": ["server", "-dev"],
              "env": {"SKIP_SETCAP": "1", "VAULT_DEV_LISTEN_ADDRESS": "0.0.0.0:8200",
                      "VAULT_ADDR": "http://127.0.0.1:8200"},
              "paths": ["/v1/sys/health", "/v1/sys/seal-status"],
              "health": wget_check(8200, "/v1/sys/health"), "admin": ["vault", "status"],
              "log": "docker_logs"},
    "rabbitmq-3-mgmt": {"tag": "rabbitmq:3-management-alpine", "port": 5672, "driver": "amqp",
                        "health": "rabbitmq-diagnostics -q ping", "admin": ["rabbitmqctl", "status"],
                        "log": "docker_logs", "start_period": 90},
    "adminer": {"tag": "adminer:latest", "port": 8080, "driver": "http", "health": wget_check(8080),
                "admin": ["php", "-v"], "log": "docker_logs"},
    "mariadb-11": {"tag": "mariadb:11", "port": 3306, "driver": "mysql",
                   "env": {"MARIADB_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MARIADB_DATABASE": "porygon_rt"},
                   "health": "healthcheck.sh --connect --innodb_initialized",
                   "admin": ["mariadb-admin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
                   "log": "docker_logs", "start_period": 90},

    # ---------------------------------------------------------------- batch 3
    # A second held-out set of 22 images, run through the identical protocol. The
    # first eight are batch 2's unused reserves above (varnish ... mariadb-11).
    "mongo-7": {"tag": "mongo:7", "port": 27017, "driver": "mongo",
                "health": "mongosh --quiet --eval 'db.runCommand({ping:1}).ok' | grep -q 1",
                "admin": ["mongosh", "--quiet", "--eval", "JSON.stringify(db.serverStatus().connections)"],
                "log": "docker_logs", "start_period": 60},
    "postgres-15-alpine": {"tag": "postgres:15-alpine", "port": 5432, "driver": "postgres",
                           "env": {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD,
                                   "POSTGRES_DB": "porygon_rt"},
                           "health": "pg_isready -U postgres -d porygon_rt",
                           "admin": ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"],
                           "log": "docker_logs", "start_period": 60},
    "nginx-alpine": {"tag": "nginx:alpine", "port": 80, "driver": "http", "health": wget_check(80),
                     "admin": ["nginx", "-t"], "log": "docker_logs"},
    "tomcat-9": {"tag": "tomcat:9-jdk17", "port": 8080, "driver": "http", "health": tcp_http_check(8080),
                 "admin": ["catalina.sh", "version"], "log": "docker_logs", "start_period": 60},
    "traefik-2": {"tag": "traefik:v2.11", "port": 8080, "driver": "http",
                  "paths": ["/ping", "/api/overview", "/api/rawdata"],
                  "cmd": ["--api.insecure=true", "--ping=true", "--entrypoints.web.address=:80"],
                  "health": "traefik healthcheck --ping", "admin": ["traefik", "version"], "log": "docker_logs"},
    "influxdb-1": {"tag": "influxdb:1.11", "port": 8086, "driver": "http", "paths": ["/ping", "/health"],
                   "health": tcp_http_check(8086, "/ping"),
                   "admin": ["influx", "-execute", "SHOW DATABASES"], "log": "docker_logs", "start_period": 60},
    "temurin-21-alpine": {"tag": "eclipse-temurin:21-alpine", "port": 8000, "driver": "http",
                          "cmd": ["jwebserver", "-b", "0.0.0.0", "-p", "8000", "-d", "/opt"],
                          "health": wget_check(8000), "admin": ["java", "-version"], "log": "docker_logs"},
    "golang-1.22-alpine": {"tag": "golang:1.22-alpine", "port": 8080, "driver": "http",
                           "cmd": ["go", "run", "/src/main.go"],
                           "env": {"GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod"}, "mount_go_source": True,
                           "health": wget_check(8080), "admin": ["go", "version"], "log": "docker_logs",
                           "start_period": 120},
    "php82-cli": {"tag": "php:8.2-cli", "port": 8000, "driver": "http", "paths": ["/", "/index.php"],
                  "cmd": ["bash", "-c", "mkdir -p /srv/www && echo '<?php echo date(\"c\"), \"\\n\";' > "
                                        "/srv/www/index.php && exec php -S 0.0.0.0:8000 -t /srv/www"],
                  "health": tcp_http_check(8000, "/index.php"), "admin": ["php", "-m"], "log": "docker_logs"},
    "python-3.11-slim": {"tag": "python:3.11-slim", "port": 8000, "driver": "http",
                         "cmd": ["python", "-m", "http.server", "8000"], "health": tcp_http_check(8000),
                         "admin": ["python", "-m", "pip", "list"], "log": "docker_logs"},
    "node-18-slim": {"tag": "node:18-bookworm-slim", "port": 3000, "driver": "http",
                     "cmd": ["node", "-e", NODE_SERVER], "health": tcp_http_check(3000),
                     "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "ghost-5-alpine": {"tag": "ghost:5-alpine", "port": 2368, "driver": "http",
                       "paths": ["/", "/ghost/api/admin/site/"],
                       "env": {"NODE_ENV": "development", "url": "http://127.0.0.1:2368"},
                       "health": "node -e \"require('http').get('http://127.0.0.1:2368/',r=>process.exit(r.statusCode<500?0:1)).on('error',()=>process.exit(1))\"",
                       "admin": ["node", "--version"], "log": "docker_logs", "start_period": 120},
    "ubi9-nodejs": {"tag": "registry.access.redhat.com/ubi9/nodejs-20", "port": 3000, "driver": "http",
                    "cmd": ["node", "-e", NODE_SERVER], "health": curl_check(3000),
                    "admin": ["npm", "--version"], "log": "docker_logs",
                    "fixes": ["admin command: `npm ls -g --depth=0` exits 254 on this image (ENOENT for its "
                              "configured global prefix /opt/app-root/src/.npm-global, which the image does not "
                              "create); replaced with the image's own `npm --version`"]},
    "ubi9-php": {"tag": "registry.access.redhat.com/ubi9/php-82", "port": 8080, "driver": "http",
                 "paths": ["/", "/index.php"],
                 "cmd": ["bash", "-c", "mkdir -p /tmp/www && echo '<?php echo date(\"c\"), \"\\n\";' > "
                                       "/tmp/www/index.php && exec php -S 0.0.0.0:8080 -t /tmp/www"],
                 "health": curl_check(8080, "/index.php"), "admin": ["php", "-m"], "log": "docker_logs"},

    # Batch 3 reserves, used in this order when a primary cannot be run.
    "solr": {"tag": "solr:9", "port": 8983, "driver": "http",
             "paths": ["/solr/admin/info/system", "/solr/admin/cores"],
             "health": tcp_http_check(8983, "/solr/admin/info/system"), "admin": ["solr", "status"],
             "env": {"SOLR_HEAP": "384m"}, "log": "docker_logs", "start_period": 90},
    "ubi9-ruby": {"tag": "registry.access.redhat.com/ubi9/ruby-33", "port": 4567, "driver": "http",
                  "cmd": ["ruby", "-rsocket", "-e", RUBY_SERVER], "health": curl_check(4567),
                  "admin": ["gem", "list", "--local"], "log": "docker_logs"},
    "phpmyadmin": {"tag": "phpmyadmin:latest", "port": 80, "driver": "http", "paths": ["/", "/index.php"],
                   "health": tcp_http_check(80), "admin": ["apachectl", "-t"], "log": "docker_logs"},
    "matomo": {"tag": "matomo:5", "port": 80, "driver": "http", "paths": ["/", "/index.php"],
               "health": tcp_http_check(80), "admin": ["apachectl", "-t"], "log": "docker_logs",
               "start_period": 60},
    # ---------------------------------------------------------------- batch 4
    # A third held-out set, 30 images, run through the identical protocol. The
    # emphasis is the base-image axis, because batch 1's finding (a GNU coreutils
    # multicall binary hiding the applet name) came from there: batches 1-3 are
    # 46 Debian/glibc, 13 Alpine, 5 UBI 9 and 2 Debian-slim, and nothing else.
    # Every image reuses an existing load driver, so this batch adds no driver code.

    # Base-image and packaging families not present in batches 1-3.
    "busybox-httpd": {"tag": "busybox:latest", "port": 80, "driver": "http",
                      "cmd": ["sh", "-c", "mkdir -p /www && printf 'ok\\n' > /www/index.html && "
                                          "exec httpd -f -v -p 80 -h /www"],
                      "health": wget_check(80), "admin": ["busybox", "--list"], "log": "docker_logs"},
    "wolfi-nginx": {"tag": "cgr.dev/chainguard/nginx:latest-dev", "port": 8080, "driver": "http",
                    "health": wget_check(8080), "admin": ["nginx", "-t"], "log": "docker_logs"},
    "wolfi-python": {"tag": "cgr.dev/chainguard/python:latest-dev", "port": 8000, "driver": "http",
                     "cmd": ["-m", "http.server", "8000"], "health": wget_check(8000),
                     "admin": ["python", "-m", "pip", "list"], "log": "docker_logs"},
    "bci-python": {"tag": "registry.suse.com/bci/python:3.12", "port": 8000, "driver": "http",
                   "cmd": ["python3", "-m", "http.server", "8000"], "health": tcp_http_check(8000),
                   "admin": ["python3", "-m", "pip", "list"], "log": "docker_logs"},
    "bci-nodejs": {"tag": "registry.suse.com/bci/nodejs:22", "port": 3000, "driver": "http",
                   "cmd": ["node", "-e", NODE_SERVER], "health": tcp_http_check(3000),
                   "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "bitnami-nginx": {"tag": "bitnami/nginx:latest", "port": 8080, "driver": "http",
                      "health": tcp_http_check(8080), "admin": ["nginx", "-t"], "log": "docker_logs",
                      "fixes": ["healthcheck: the image ships neither curl nor wget, so the curl "
                                "healthcheck never succeeded and the container stayed unhealthy until the "
                                "start timeout; replaced with the bash /dev/tcp request used for batch 1's "
                                "httpd and tomcat, which this image's bash supports"]},
    "s6-nginx": {"tag": "lscr.io/linuxserver/nginx:latest", "port": 80, "driver": "http",
                 "env": {"PUID": "1000", "PGID": "1000", "TZ": "Etc/UTC"},
                 "health": curl_check(80), "admin": ["nginx", "-t"], "log": "docker_logs",
                 "start_period": 60},

    # Service types not present in batches 1-3.
    "jetty": {"tag": "jetty:12-jre21", "port": 8080, "driver": "http", "paths": ["/"],
              "health": tcp_http_check(8080), "admin": ["java", "-version"], "log": "docker_logs",
              "start_period": 60},
    "emqx": {"tag": "emqx/emqx:5.8", "port": 1883, "driver": "mqtt",
             "env": {"EMQX_NODE__COOKIE": THROWAWAY_PASSWORD, "EMQX_LOG__CONSOLE__LEVEL": "warning"},
             "health": "emqx ctl status", "admin": ["emqx", "ctl", "broker"], "log": "docker_logs",
             "start_period": 120},
    "openresty": {"tag": "openresty/openresty:alpine", "port": 80, "driver": "http",
                  "health": wget_check(80), "admin": ["openresty", "-t"], "log": "docker_logs"},
    "verdaccio": {"tag": "verdaccio/verdaccio:6", "port": 4873, "driver": "http",
                  "paths": ["/", "/-/ping"], "health": wget_check(4873, "/-/ping"),
                  "admin": ["node", "--version"], "log": "docker_logs", "start_period": 60},
    "swagger-ui": {"tag": "swaggerapi/swagger-ui:latest", "port": 8080, "driver": "http",
                   "health": wget_check(8080), "admin": ["nginx", "-t"], "log": "docker_logs"},
    "pgadmin": {"tag": "dpage/pgadmin4:latest", "port": 80, "driver": "http",
                "paths": ["/misc/ping", "/login"],
                "env": {"PGADMIN_DEFAULT_EMAIL": "porygon-rt@example.com",
                        "PGADMIN_DEFAULT_PASSWORD": THROWAWAY_PASSWORD,
                        "PGADMIN_LISTEN_PORT": "80", "PGADMIN_CONFIG_SERVER_MODE": "False"},
                "health": wget_check(80, "/misc/ping"), "admin": ["python3", "-m", "pip", "list"],
                "fixes": ["start: pgAdmin rejected PGADMIN_DEFAULT_EMAIL porygon-rt@example.invalid "
                          "(\"does not appear to be a valid email address\") and never became healthy; "
                          "changed to porygon-rt@example.com. No mail is sent: the container has no "
                          "route off its --internal network"],
                "log": "docker_logs", "start_period": 120},
    "mailpit": {"tag": "axllent/mailpit:latest", "port": 8025, "driver": "http",
                "paths": ["/readyz", "/api/v1/info"], "health": wget_check(8025, "/readyz"),
                "admin": ["wget", "-q", "-O-", "http://127.0.0.1:8025/api/v1/info"],
                "fixes": ["admin command: `mailpit version` checks api.github.com for a newer "
                          "release and exits 1 on the isolated --internal network (DNS lookup of "
                          "api.github.com fails); replaced with the image's own server-info "
                          "endpoint through the wget it ships, as for batch 2's nats recipe"],
                "log": "docker_logs"},
    "vaultwarden": {"tag": "vaultwarden/server:latest", "port": 80, "driver": "http",
                    "paths": ["/alive", "/api/config"],
                    "env": {"ADMIN_TOKEN": THROWAWAY_PASSWORD, "SIGNUPS_ALLOWED": "false",
                            "ROCKET_ADDRESS": "0.0.0.0", "ROCKET_PORT": "80",
                            "I_REALLY_WANT_VOLATILE_STORAGE": "true"},
                    "health": curl_check(80, "/alive"), "admin": ["/vaultwarden", "--version"],
                    "fixes": ["start: the image exits 1 with \"No persistent volume!\" unless "
                              "I_REALLY_WANT_VOLATILE_STORAGE is set, and the protocol's containers are "
                              "deliberately disposable and mount no volume; the variable is its own "
                              "documented switch for exactly this case"],
                    "log": "docker_logs", "start_period": 60},
    "nocodb": {"tag": "nocodb/nocodb:latest", "port": 8080, "driver": "http",
               "paths": ["/api/v1/health", "/dashboard"],
               "env": {"NC_DISABLE_TELE": "true"},
               "health": wget_check(8080, "/api/v1/health"), "admin": ["node", "--version"],
               "log": "docker_logs", "start_period": 120},
    "kong-dbless": {"tag": "kong:3.8", "port": 8001, "driver": "http",
                    "paths": ["/status", "/"],
                    "env": {"KONG_DATABASE": "off", "KONG_ADMIN_LISTEN": "0.0.0.0:8001",
                            "KONG_PROXY_LISTEN": "0.0.0.0:8000",
                            "KONG_DECLARATIVE_CONFIG_STRING": "_format_version: \'3.0\'"},
                    "health": tcp_http_check(8001, "/status"), "admin": ["kong", "version"],
                    "fixes": ["healthcheck: the image ships neither curl nor wget; replaced with the bash "
                              "/dev/tcp request, as for bitnami-nginx"],
                    "log": "docker_logs", "start_period": 90},

    # New versions of services already covered, for a within-service version axis.
    "redis-8": {"tag": "redis:8", "port": 6379, "driver": "redis", "health": "redis-cli ping",
                "admin": ["redis-cli", "INFO", "server"], "log": "docker_logs"},
    "valkey-8-alpine": {"tag": "valkey/valkey:8-alpine", "port": 6379, "driver": "redis",
                        "health": "valkey-cli ping", "admin": ["valkey-cli", "INFO", "server"],
                        "log": "docker_logs"},
    "postgres-17-alpine": {"tag": "postgres:17-alpine", "port": 5432, "driver": "postgres",
                           "env": {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD,
                                   "POSTGRES_DB": "porygon_rt"},
                           "health": "pg_isready -U postgres -d porygon_rt",
                           "admin": ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"],
                           "log": "docker_logs", "start_period": 60},
    "mysql-8.0": {"tag": "mysql:8.0", "port": 3306, "driver": "mysql",
                  "env": {"MYSQL_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MYSQL_DATABASE": "porygon_rt"},
                  "health": f"mysqladmin ping -h 127.0.0.1 -uroot -p{THROWAWAY_PASSWORD}",
                  "admin": ["mysqladmin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
                  "log": "docker_logs", "start_period": 120},
    "mariadb-10.11": {"tag": "mariadb:10.11", "port": 3306, "driver": "mysql",
                      "env": {"MARIADB_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MARIADB_DATABASE": "porygon_rt"},
                      "health": "healthcheck.sh --connect --innodb_initialized",
                      "admin": ["mariadb-admin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
                      "log": "docker_logs", "start_period": 90},
    "mongo-6": {"tag": "mongo:6", "port": 27017, "driver": "mongo",
                "health": "mongosh --quiet --eval 'db.runCommand({ping:1}).ok' | grep -q 1",
                "admin": ["mongosh", "--quiet", "--eval", "JSON.stringify(db.serverStatus().connections)"],
                "log": "docker_logs", "start_period": 60},
    "node-24-alpine": {"tag": "node:24-alpine", "port": 3000, "driver": "http",
                       "cmd": ["node", "-e", NODE_SERVER], "health": wget_check(3000),
                       "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "php84": {"tag": "php:8.4-apache", "port": 80, "driver": "http", "paths": ["/", "/index.php"],
              "cmd": ["bash", "-c", "echo '<?php echo date(\"c\"), \"\\n\";' > /var/www/html/index.php && "
                                    "exec apache2-foreground"],
              "health": tcp_http_check(80, "/index.php"), "admin": ["apachectl", "-t"],
              "log": "docker_logs"},
    "python-3.13": {"tag": "python:3.13", "port": 8000, "driver": "http",
                    "cmd": ["python", "-m", "http.server", "8000"], "health": curl_check(8000),
                    "admin": ["python", "-m", "pip", "list"], "log": "docker_logs"},
    "golang-1.23": {"tag": "golang:1.23", "port": 8080, "driver": "http",
                    "cmd": ["go", "run", "/src/main.go"],
                    "env": {"GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod"}, "mount_go_source": True,
                    "health": curl_check(8080), "admin": ["go", "version"], "log": "docker_logs",
                    "start_period": 120},
    "tomcat-10": {"tag": "tomcat:10-jdk21", "port": 8080, "driver": "http",
                  "health": tcp_http_check(8080), "admin": ["catalina.sh", "version"],
                  "log": "docker_logs", "start_period": 60},
    "traefik-3.2": {"tag": "traefik:v3.2", "port": 8080, "driver": "http",
                    "paths": ["/ping", "/api/overview", "/api/rawdata"],
                    "cmd": ["--api.insecure=true", "--ping=true", "--entrypoints.web.address=:80"],
                    "health": "traefik healthcheck --ping", "admin": ["traefik", "version"],
                    "log": "docker_logs"},

    # Batch 4 reserves, used in this order when a primary cannot be run.
    "meilisearch": {"tag": "getmeili/meilisearch:v1.11", "port": 7700, "driver": "http",
                    "paths": ["/health", "/version"],
                    "env": {"MEILI_MASTER_KEY": THROWAWAY_PASSWORD, "MEILI_ENV": "development",
                            "MEILI_NO_ANALYTICS": "true"},
                    "health": curl_check(7700, "/health"), "admin": ["meilisearch", "--version"],
                    "log": "docker_logs"},
    # NOT a batch 4 reserve: clickhouse-server 24.8.14.39 crashes on startup on this
    # arm64 host (SIGTRAP, exit 133, inside DB::BackgroundSchedulePool's constructor;
    # OOMKilled is false, so it is not the 1 GB limit). Kept so the exclusion is on record.
    "clickhouse": {"tag": "clickhouse/clickhouse-server:24.8-alpine", "port": 8123, "driver": "http",
                   "paths": ["/ping", "/?query=SELECT%201"],
                   "env": {"CLICKHOUSE_SKIP_USER_SETUP": "1"},
                   "health": wget_check(8123, "/ping"),
                   "admin": ["clickhouse-client", "--query", "SELECT version()"],
                   "log": "docker_logs", "start_period": 90},
    "caddy-alpine": {"tag": "caddy:2-alpine", "port": 80, "driver": "http", "health": wget_check(80),
                     "admin": ["caddy", "version"], "log": "docker_logs"},
    "httpd-bookworm": {"tag": "httpd:2.4-bookworm", "port": 80, "driver": "http",
                       "health": tcp_http_check(80), "admin": ["httpd", "-t"], "log": "docker_logs"},
    "ruby-3.2": {"tag": "ruby:3.2", "port": 4567, "driver": "http",
                 "cmd": ["ruby", "-rsocket", "-e", RUBY_SERVER], "health": curl_check(4567),
                 "admin": ["gem", "list", "--local"], "log": "docker_logs"},

    # ---- batch 5 additions ------------------------------------------------
    # Prometheus-ecosystem servers: small Go binaries on the same busybox base as
    # batch 2's prometheus, but different binaries, ports and digests.
    "alertmanager": {"tag": "prom/alertmanager:v0.27.0", "port": 9093, "driver": "http",
                     "paths": ["/-/healthy", "/-/ready", "/api/v2/status"],
                     "health": wget_check(9093, "/-/healthy"),
                     "admin": ["amtool", "--version"], "log": "docker_logs"},
    "pushgateway": {"tag": "prom/pushgateway:v1.9.0", "port": 9091, "driver": "http",
                    "paths": ["/-/healthy", "/-/ready", "/metrics"],
                    "health": wget_check(9091, "/-/healthy"),
                    "admin": ["pushgateway", "--version"], "log": "docker_logs"},
    "blackbox-exporter": {"tag": "prom/blackbox-exporter:v0.25.0", "port": 9115, "driver": "http",
                          "paths": ["/-/healthy", "/metrics", "/config"],
                          "health": wget_check(9115, "/-/healthy"),
                          "admin": ["blackbox_exporter", "--version"], "log": "docker_logs"},

    # Redis-protocol servers that are not redis or valkey: two independent
    # reimplementations, so the driver is shared but the userland is not.
    "dragonfly": {"tag": "docker.dragonflydb.io/dragonflydb/dragonfly:v1.23.2", "port": 6379,
                  "driver": "redis",
                  "cmd": ["--proactor_threads=2", "--maxmemory=512mb"],
                  "fixes": ["dragonfly sizes its io threads to the host CPU count (10 on this host) and "
                            "then requires 2.5 GiB, over the 1 GiB every runtime container is capped at, "
                            "so it exited before becoming healthy; --proactor_threads=2 fits the cap"],
                  "health": ("bash -c 'exec 3<>/dev/tcp/127.0.0.1/6379 && printf \"PING\\r\\n\" >&3 "
                             "&& head -c 7 <&3 | grep -q PONG'"),
                  "admin": ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/6379; "
                                          "printf 'INFO server\\r\\nQUIT\\r\\n' >&3; cat <&3"],
                  "log": "docker_logs", "start_period": 60},
    "keydb": {"tag": "eqalpha/keydb:latest", "port": 6379, "driver": "redis",
              "health": "keydb-cli ping", "admin": ["keydb-cli", "INFO", "server"],
              "log": "docker_logs", "start_period": 60},

    # Key-value / object stores with an HTTP API.
    "ubi9-nginx-126": {"tag": "registry.access.redhat.com/ubi9/nginx-126", "port": 8080,
                       "driver": "http",
                       "cmd": ["bash", "-c", "printf 'ok\\n' > /opt/app-root/src/index.html && "
                                             "exec nginx -g 'daemon off;'"],
                       "health": curl_check(8080), "admin": ["nginx", "-t"], "log": "docker_logs",
                       "start_period": 60,
                       "fixes": ["replaces a minio recipe: MinIO's images are no longer anonymously "
                                 "pullable from either docker.io or quay.io. This keeps the slot in the "
                                 "coreutils family the minio image would have contributed"]},

    # SQL servers from families batches 1-4 do not contain: a MySQL fork and two
    # PostgreSQL images with extensions, each on its own base.
    "mariadb-11.4": {"tag": "mariadb:11.4", "port": 3306, "driver": "mysql",
                     "env": {"MARIADB_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MARIADB_DATABASE": "porygon_rt"},
                     "health": "healthcheck.sh --connect --innodb_initialized",
                     "admin": ["mariadb-admin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
                     "log": "docker_logs", "start_period": 90,
                     "fixes": ["replaces a percona recipe: percona:8.0 publishes no linux/arm64 manifest, "
                               "so it cannot run natively on this host"]},
    "postgres-13": {"tag": "postgres:13", "port": 5432, "driver": "postgres",
                    "env": {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD,
                            "POSTGRES_DB": "porygon_rt"},
                    "health": "pg_isready -U postgres -d porygon_rt",
                    "admin": ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"],
                    "log": "docker_logs", "start_period": 60,
                    "fixes": ["replaces a postgis recipe: postgis/postgis:16-3.4 pulls an amd64 image on "
                              "this arm64 host, which docker runs only under emulation"]},
    "pgvector": {"tag": "pgvector/pgvector:pg16", "port": 5432, "driver": "postgres",
                 "env": {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD,
                         "POSTGRES_DB": "porygon_rt"},
                 "health": "pg_isready -U postgres -d porygon_rt",
                 "admin": ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"],
                 "log": "docker_logs", "start_period": 60},

    # Self-hosted applications: longer startups and a richer process tree than
    # the single-binary servers above.
    "uptime-kuma": {"tag": "louislam/uptime-kuma:1", "port": 3001, "driver": "http",
                    "paths": ["/", "/metrics"], "health": curl_check(3001, "/"),
                    "admin": ["node", "--version"], "log": "docker_logs", "start_period": 120},
    "syncthing": {"tag": "syncthing/syncthing:1", "port": 8384, "driver": "http",
                  "paths": ["/rest/noauth/health"],
                  "env": {"STGUIADDRESS": "0.0.0.0:8384"},
                  "health": wget_check(8384, "/rest/noauth/health"),
                  "admin": ["syncthing", "--version"], "log": "docker_logs", "start_period": 60},
    "filebrowser": {"tag": "filebrowser/filebrowser:v2.31.2", "port": 80, "driver": "http",
                    "paths": ["/", "/health"], "health": wget_check(80, "/health"),
                    "admin": ["/filebrowser", "version"], "log": "docker_logs"},
    "homer": {"tag": "b4bz/homer:v24.05.1", "port": 8080, "driver": "http",
              "paths": ["/", "/assets/config.yml"], "health": wget_check(8080, "/"),
              "admin": ["lighttpd", "-v"], "log": "docker_logs"},

    # Red Hat UBI 8 and the UBI 9 Go toolset: more images whose whole userland is
    # the GNU coreutils multicall binary, which is the family batch 4 found weakest.
    "ubi8-httpd": {"tag": "registry.access.redhat.com/ubi8/httpd-24", "port": 8080, "driver": "http",
                   "cmd": ["bash", "-c", "printf 'ok\\n' > /var/www/html/index.html && exec /usr/bin/run-httpd"],
                   "health": curl_check(8080), "admin": ["httpd", "-t"], "log": "docker_logs",
                   "start_period": 60},
    "ubi8-nginx": {"tag": "registry.access.redhat.com/ubi8/nginx-120", "port": 8080, "driver": "http",
                   "cmd": ["bash", "-c", "printf 'ok\\n' > /opt/app-root/src/index.html && "
                                         "exec nginx -g 'daemon off;'"],
                   "health": curl_check(8080), "admin": ["nginx", "-t"], "log": "docker_logs",
                   "start_period": 60},
    "ubi9-go-toolset": {"tag": "registry.access.redhat.com/ubi9/go-toolset", "port": 8080,
                        "driver": "http", "cmd": ["go", "run", "/src/main.go"],
                        "env": {"GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod", "GOCACHE": "/tmp/gocache"},
                        "mount_go_source": True, "health": curl_check(8080),
                        "admin": ["go", "version"], "log": "docker_logs", "start_period": 90},

    # Web servers and runtimes at versions batches 1-4 do not cover.
    "tomcat-11": {"tag": "tomcat:11-jre21", "port": 8080, "driver": "http",
                  "health": tcp_http_check(8080), "admin": ["catalina.sh", "version"],
                  "log": "docker_logs", "start_period": 60},
    "nginx-126": {"tag": "nginx:1.26-alpine", "port": 80, "driver": "http", "health": wget_check(80),
                  "admin": ["nginx", "-t"], "log": "docker_logs"},
    "python-3.9-slim": {"tag": "python:3.9-slim", "port": 8000, "driver": "http",
                        "cmd": ["python", "-m", "http.server", "8000"], "health": tcp_http_check(8000),
                        "admin": ["python", "-m", "pip", "list"], "log": "docker_logs"},
    "node-23-alpine": {"tag": "node:23-alpine", "port": 3000, "driver": "http",
                       "cmd": ["node", "-e", NODE_SERVER], "health": wget_check(3000),
                       "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "temurin-22": {"tag": "eclipse-temurin:22-jdk", "port": 8000, "driver": "http",
                   "cmd": ["jwebserver", "-b", "0.0.0.0", "-p", "8000", "-d", "/opt"],
                   "health": tcp_http_check(8000), "admin": ["java", "-version"], "log": "docker_logs",
                   "fixes": ["replaces a temurin-17 recipe: jwebserver ships only with JDK 18+, and the "
                             "17 image carries no python3 to serve the directory instead"]},
    "ruby-3.4-alpine": {"tag": "ruby:3.4-alpine", "port": 4567, "driver": "http",
                        "cmd": ["ruby", "-rsocket", "-e", RUBY_SERVER], "health": wget_check(4567),
                        "admin": ["gem", "list", "--local"], "log": "docker_logs"},
    # Batch 5 reserves. Every one mirrors a recipe that already ran in batches 1-4 at a
    # tag no batch has used, so a substitution cannot introduce an untried recipe shape.
    "redis-7-alpine": {"tag": "redis:7-alpine", "port": 6379, "health": "redis-cli ping", "driver": "redis",
                       "admin": ["redis-cli", "INFO", "server"], "log": "docker_logs"},
    "postgres-14": {"tag": "postgres:14", "port": 5432, "driver": "postgres",
                    "env": {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD,
                            "POSTGRES_DB": "porygon_rt"},
                    "health": "pg_isready -U postgres -d porygon_rt",
                    "admin": ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"],
                    "log": "docker_logs", "start_period": 60},
    "node-21": {"tag": "node:21", "port": 3000, "driver": "http",
                "cmd": ["node", "-e", NODE_SERVER], "health": curl_check(3000),
                "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "python-3.10-slim": {"tag": "python:3.10-slim", "port": 8000, "driver": "http",
                         "cmd": ["python", "-m", "http.server", "8000"], "health": tcp_http_check(8000),
                         "admin": ["python", "-m", "pip", "list"], "log": "docker_logs"},
    "traefik-3.1": {"tag": "traefik:v3.1", "port": 8080, "driver": "http",
                    "paths": ["/ping", "/api/overview", "/api/rawdata"],
                    "cmd": ["--api.insecure=true", "--ping=true", "--entrypoints.web.address=:80"],
                    "health": "traefik healthcheck --ping", "admin": ["traefik", "version"],
                    "log": "docker_logs"},
    # Alpine memcached is busybox only: no bash and no /dev/tcp, so both commands
    # go through busybox nc rather than the shell redirection batch 1's Debian
    # memcached recipe uses.
    "memcached-1.6-alpine": {"tag": "memcached:1.6-alpine", "port": 11211, "driver": "memcached",
                             "health": ("sh -c 'printf \"version\\r\\nquit\\r\\n\" "
                                        "| nc -w 2 127.0.0.1 11211 | grep -q VERSION'"),
                             "admin": ["sh", "-c", "printf 'stats\\r\\nquit\\r\\n' "
                                                   "| nc -w 2 127.0.0.1 11211"],
                             "log": "docker_logs"},

    # ---------------------------------------------------------------- batch 6
    # A fifth held-out set, chosen the opposite way to batches 1-5: every image is
    # a deliberately OLD tag, years past end of life, on an end-of-life base. Each
    # family already appears in the dataset at a current tag, so a batch 6 row and
    # its batch 1-5 counterpart differ in userland age and little else. That is the
    # comparison: matcher v5 resolves applet names and keys path-aware rules against
    # modern coreutils, busybox and shells, and these images carry the versions from
    # before that. Detection is behaviour-based, so the CVEs these images hold are a
    # property of the panel, not an input to the detector.
    #
    # Old images need older tooling than their modern counterparts: mongo 4.4 ships
    # the legacy "mongo" shell and not mongosh, MariaDB 10.3 reads MYSQL_ROOT_PASSWORD
    # and ships mysqladmin rather than mariadb-admin, and Python 2.7 serves over
    # SimpleHTTPServer, which Python 3 renamed to http.server.
    "nginx-1.14": {"tag": "nginx:1.14", "port": 80, "driver": "http", "health": tcp_http_check(80),
                   "admin": ["nginx", "-t"], "log": "docker_logs"},
    "nginx-1.18": {"tag": "nginx:1.18", "port": 80, "driver": "http", "health": tcp_http_check(80),
                   "admin": ["nginx", "-t"], "log": "docker_logs"},
    "httpd-2.4.46": {"tag": "httpd:2.4.46", "port": 80, "driver": "http", "health": tcp_http_check(80),
                     "admin": ["httpd", "-t"], "log": "docker_logs"},
    "tomcat-8.5": {"tag": "tomcat:8.5", "port": 8080, "driver": "http", "health": tcp_http_check(8080),
                   "admin": ["catalina.sh", "version"], "log": "docker_logs", "start_period": 60},
    "node-8": {"tag": "node:8", "port": 3000, "driver": "http", "cmd": ["node", "-e", NODE_SERVER],
               "health": curl_check(3000), "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "node-10": {"tag": "node:10", "port": 3000, "driver": "http", "cmd": ["node", "-e", NODE_SERVER],
                "health": curl_check(3000), "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "node-12": {"tag": "node:12", "port": 3000, "driver": "http", "cmd": ["node", "-e", NODE_SERVER],
                "health": curl_check(3000), "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    # Python 2.7's standard library names the server module SimpleHTTPServer; http.server
    # does not exist before Python 3, so this is the one runtime that cannot share the
    # other Python recipes' command.
    "python-2.7": {"tag": "python:2.7", "port": 8000, "driver": "http",
                   "cmd": ["python", "-m", "SimpleHTTPServer", "8000"],
                   "health": curl_check(8000), "admin": ["python", "-m", "pip", "list"],
                   "log": "docker_logs"},
    "python-3.5": {"tag": "python:3.5", "port": 8000, "driver": "http",
                   "cmd": ["python", "-m", "http.server", "8000"],
                   "health": curl_check(8000), "admin": ["python", "-m", "pip", "list"],
                   "log": "docker_logs"},
    "python-3.7": {"tag": "python:3.7", "port": 8000, "driver": "http",
                   "cmd": ["python", "-m", "http.server", "8000"],
                   "health": curl_check(8000), "admin": ["python", "-m", "pip", "list"],
                   "log": "docker_logs"},
    "php56": {"tag": "php:5.6-apache", "port": 80, "driver": "http", "paths": ["/", "/index.php"],
              "cmd": ["bash", "-c", "echo '<?php echo date(\"c\"), \"\\n\";' > /var/www/html/index.php "
                                    "&& exec apache2-foreground"],
              "health": tcp_http_check(80, "/index.php"), "admin": ["apachectl", "-t"],
              "log": "docker_logs"},
    "php70": {"tag": "php:7.0-apache", "port": 80, "driver": "http", "paths": ["/", "/index.php"],
              "cmd": ["bash", "-c", "echo '<?php echo date(\"c\"), \"\\n\";' > /var/www/html/index.php "
                                    "&& exec apache2-foreground"],
              "health": tcp_http_check(80, "/index.php"), "admin": ["apachectl", "-t"],
              "log": "docker_logs"},
    "php72": {"tag": "php:7.2-apache", "port": 80, "driver": "http", "paths": ["/", "/index.php"],
              "cmd": ["bash", "-c", "echo '<?php echo date(\"c\"), \"\\n\";' > /var/www/html/index.php "
                                    "&& exec apache2-foreground"],
              "health": tcp_http_check(80, "/index.php"), "admin": ["apachectl", "-t"],
              "log": "docker_logs"},
    "ruby-2.5": {"tag": "ruby:2.5", "port": 4567, "driver": "http",
                 "cmd": ["ruby", "-rsocket", "-e", RUBY_SERVER], "health": curl_check(4567),
                 "admin": ["gem", "list", "--local"], "log": "docker_logs"},
    "ruby-2.6": {"tag": "ruby:2.6", "port": 4567, "driver": "http",
                 "cmd": ["ruby", "-rsocket", "-e", RUBY_SERVER], "health": curl_check(4567),
                 "admin": ["gem", "list", "--local"], "log": "docker_logs"},
    "golang-1.15": {"tag": "golang:1.15", "port": 8080, "driver": "http", "cmd": ["go", "run", "/src/main.go"],
                    "env": {"GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod"}, "mount_go_source": True,
                    "health": curl_check(8080), "admin": ["go", "version"], "log": "docker_logs",
                    "start_period": 120},
    "postgres-9.6": {"tag": "postgres:9.6", "port": 5432, "driver": "postgres",
                     "env": {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD,
                             "POSTGRES_DB": "porygon_rt"},
                     "health": "pg_isready -U postgres -d porygon_rt",
                     "admin": ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"],
                     "log": "docker_logs", "start_period": 60},
    "postgres-11": {"tag": "postgres:11", "port": 5432, "driver": "postgres",
                    "env": {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD,
                            "POSTGRES_DB": "porygon_rt"},
                    "health": "pg_isready -U postgres -d porygon_rt",
                    "admin": ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"],
                    "log": "docker_logs", "start_period": 60},
    # MariaDB 10.3 predates both the MARIADB_* environment variables and the
    # mariadb-admin alias, so it uses the MySQL spellings the image shipped with.
    "mariadb-10.3": {"tag": "mariadb:10.3", "port": 3306, "driver": "mysql",
                     "env": {"MYSQL_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MYSQL_DATABASE": "porygon_rt"},
                     "health": f"mysqladmin ping -h 127.0.0.1 -uroot -p{THROWAWAY_PASSWORD}",
                     "admin": ["mysqladmin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
                     "log": "docker_logs", "start_period": 90},
    # mongosh ships from MongoDB 5; 4.4 has only the legacy mongo shell.
    "mongo-4.4": {"tag": "mongo:4.4", "port": 27017, "driver": "mongo",
                  "health": "mongo --quiet --eval 'db.runCommand({ping:1}).ok' | grep -q 1",
                  "admin": ["mongo", "--quiet", "--eval", "JSON.stringify(db.serverStatus().connections)"],
                  "log": "docker_logs", "start_period": 60},
    "redis-5": {"tag": "redis:5", "port": 6379, "driver": "redis", "health": "redis-cli ping",
                "admin": ["redis-cli", "INFO", "server"], "log": "docker_logs"},
    "redis-6": {"tag": "redis:6", "port": 6379, "driver": "redis", "health": "redis-cli ping",
                "admin": ["redis-cli", "INFO", "server"], "log": "docker_logs"},
    "memcached-1.5": {"tag": "memcached:1.5", "port": 11211, "driver": "memcached",
                      "health": "bash -c 'exec 3<>/dev/tcp/127.0.0.1/11211 && printf \"version\\r\\n\" >&3 "
                                "&& head -c 7 <&3 | grep -q VERSION'",
                      "admin": ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/11211; "
                                              "printf 'stats\\r\\nquit\\r\\n' >&3; cat <&3"],
                      "log": "docker_logs"},
    "rabbitmq-3.8": {"tag": "rabbitmq:3.8", "port": 5672, "driver": "amqp",
                     "health": "rabbitmq-diagnostics -q ping", "admin": ["rabbitmqctl", "status"],
                     "log": "docker_logs", "start_period": 90},
    "influxdb-1.7": {"tag": "influxdb:1.7", "port": 8086, "driver": "http", "paths": ["/ping", "/health"],
                     "health": tcp_http_check(8086, "/ping"),
                     "admin": ["influx", "-execute", "SHOW DATABASES"], "log": "docker_logs",
                     "start_period": 60},
    "drupal-8": {"tag": "drupal:8", "port": 80, "driver": "http", "paths": ["/", "/core/install.php"],
                 "health": tcp_http_check(80, "/core/install.php"), "admin": ["apachectl", "-t"],
                 "log": "docker_logs", "start_period": 60},
    "ghost-3": {"tag": "ghost:3", "port": 2368, "driver": "http", "paths": ["/", "/ghost/api/v3/admin/site/"],
                "env": {"NODE_ENV": "development", "url": "http://127.0.0.1:2368"},
                "health": "node -e \"require('http').get('http://127.0.0.1:2368/',"
                          "r=>process.exit(r.statusCode<500?0:1)).on('error',()=>process.exit(1))\"",
                "admin": ["node", "--version"], "log": "docker_logs", "start_period": 120},
    "wordpress-5.0": {"tag": "wordpress:5.0", "port": 80, "driver": "http", "paths": ["/", "/wp-login.php"],
                      "env": {"WORDPRESS_DB_HOST": "db", "WORDPRESS_DB_USER": "root",
                              "WORDPRESS_DB_PASSWORD": THROWAWAY_PASSWORD, "WORDPRESS_DB_NAME": "wordpress"},
                      "sidecar": {"tag": "mariadb:10.3", "alias": "db",
                                  "env": {"MYSQL_ROOT_PASSWORD": THROWAWAY_PASSWORD,
                                          "MYSQL_DATABASE": "wordpress"},
                                  "health": f"mysqladmin ping -h 127.0.0.1 -uroot -p{THROWAWAY_PASSWORD}"},
                      "health": tcp_http_check(80, "/wp-login.php"), "admin": ["apachectl", "-t"],
                      "log": "docker_logs", "start_period": 90},
    # Batch 6 reserves, and the two primaries that complete the panel of 30.
    "mariadb-10.4": {"tag": "mariadb:10.4", "port": 3306, "driver": "mysql",
                     "env": {"MYSQL_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MYSQL_DATABASE": "porygon_rt"},
                     "health": f"mysqladmin ping -h 127.0.0.1 -uroot -p{THROWAWAY_PASSWORD}",
                     "admin": ["mysqladmin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
                     "log": "docker_logs", "start_period": 90},
    "golang-1.14": {"tag": "golang:1.14", "port": 8080, "driver": "http", "cmd": ["go", "run", "/src/main.go"],
                    "env": {"GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod"}, "mount_go_source": True,
                    "health": curl_check(8080), "admin": ["go", "version"], "log": "docker_logs",
                    "start_period": 120,
                    "fixes": ["replaces a mongo:4.2 recipe: the image runs and answers its own health "
                              "and admin commands, but the load driver cannot reach it. MongoDB 4.2 "
                              "speaks wire version 8 and the pinned pymongo 4.20.1 requires 9 (MongoDB "
                              "4.4+), so it refuses the connection. Downgrading pymongo would change "
                              "how every other batch's Mongo images are driven, so the image was "
                              "dropped instead; mongo-4.4 keeps the family in this panel"]},
    "httpd-2.4.39": {"tag": "httpd:2.4.39", "port": 80, "driver": "http", "health": tcp_http_check(80),
                     "admin": ["httpd", "-t"], "log": "docker_logs"},
    "node-14": {"tag": "node:14", "port": 3000, "driver": "http", "cmd": ["node", "-e", NODE_SERVER],
                "health": curl_check(3000), "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "php71": {"tag": "php:7.1-apache", "port": 80, "driver": "http", "paths": ["/", "/index.php"],
              "cmd": ["bash", "-c", "echo '<?php echo date(\"c\"), \"\\n\";' > /var/www/html/index.php "
                                    "&& exec apache2-foreground"],
              "health": tcp_http_check(80, "/index.php"), "admin": ["apachectl", "-t"],
              "log": "docker_logs"},
    "nginx-1.16": {"tag": "nginx:1.16", "port": 80, "driver": "http", "health": tcp_http_check(80),
                   "admin": ["nginx", "-t"], "log": "docker_logs"},
    "ruby-2.4": {"tag": "ruby:2.4", "port": 4567, "driver": "http",
                 "cmd": ["ruby", "-rsocket", "-e", RUBY_SERVER], "health": curl_check(4567),
                 "admin": ["gem", "list", "--local"], "log": "docker_logs"},

    # ---------------------------------------------------------------- batch 7
    # A sixth held-out set that extends batch 6's axis rather than repeating it. Batch 6
    # asked a binary question -- does an end-of-life tag behave differently from a current
    # one -- and answered no (recall 0.8806 against 0.8678 for the same families). One more
    # panel of end-of-life tags would only restate that. These tags instead sit BETWEEN and
    # BELOW batch 6's, so each family gains a third, fourth and fifth point along the age
    # axis: nginx is 1.12, 1.13, 1.14, 1.18 and current; postgres is 9.4, 9.5, 10, 11 and
    # five modern tags. A null result across five version steps per family is a far stronger
    # claim than a null across two, and a graded axis is what makes a dose-response test of
    # userland age against detection possible at all.
    #
    # Two families cannot take part. mongo:3.6 and mongo:4.0 speak wire versions 6 and 7
    # and the pinned pymongo 4.20.1 needs 9, exactly as mongo:4.2 did in batch 6, so the
    # Mongo ladder stops at 4.4. php:7.1-apache was reported absent on a first probe, but
    # that probe ran after Docker Hub's pull limit was reached and a control tag failed the
    # same way; re-probed once the limit reset it is native arm64, so the PHP ladder gains
    # its point through the existing "php71" recipe and python:3.3 steps back to reserve.
    #
    # traefik:1.7 was planned as a third Traefik point and had to be dropped: the arm64
    # image is built from scratch, with 1257 files and nothing at all under bin/, usr/bin/
    # or usr/local/bin/, so it has no shell. Every abnormal action and every hard-negative
    # shell command runs through /bin/sh -c, so the image cannot carry a single window.
    # python:3.3 took its slot. The Traefik ladder keeps its v2 and v3 points.
    "nginx-1.12": {"tag": "nginx:1.12", "port": 80, "driver": "http",
                   "health": tcp_http_check(80), "admin": ["nginx", "-t"], "log": "docker_logs"},
    "nginx-1.13": {"tag": "nginx:1.13", "port": 80, "driver": "http",
                   "health": tcp_http_check(80), "admin": ["nginx", "-t"], "log": "docker_logs"},
    "httpd-2.4.33": {"tag": "httpd:2.4.33", "port": 80, "driver": "http",
                     "health": tcp_http_check(80), "admin": ["httpd", "-t"], "log": "docker_logs"},
    "redis-3.2": {"tag": "redis:3.2", "port": 6379, "driver": "redis", "health": "redis-cli ping",
                  "admin": ["redis-cli", "INFO", "server"], "log": "docker_logs"},
    "redis-4": {"tag": "redis:4", "port": 6379, "driver": "redis", "health": "redis-cli ping",
                "admin": ["redis-cli", "INFO", "server"], "log": "docker_logs"},
    "postgres-9.4": {"tag": "postgres:9.4", "port": 5432, "driver": "postgres",
                     "env": {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD,
                             "POSTGRES_DB": "porygon_rt"},
                     "health": "pg_isready -U postgres -d porygon_rt",
                     "admin": ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"],
                     "log": "docker_logs", "start_period": 60},
    "postgres-9.5": {"tag": "postgres:9.5", "port": 5432, "driver": "postgres",
                     "env": {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD,
                             "POSTGRES_DB": "porygon_rt"},
                     "health": "pg_isready -U postgres -d porygon_rt",
                     "admin": ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"],
                     "log": "docker_logs", "start_period": 60},
    "postgres-10": {"tag": "postgres:10", "port": 5432, "driver": "postgres",
                    "env": {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD,
                            "POSTGRES_DB": "porygon_rt"},
                    "health": "pg_isready -U postgres -d porygon_rt",
                    "admin": ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"],
                    "log": "docker_logs", "start_period": 60},
    "mariadb-10.1": {"tag": "mariadb:10.1", "port": 3306, "driver": "mysql",
                     "env": {"MYSQL_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MYSQL_DATABASE": "porygon_rt"},
                     "health": f"mysqladmin ping -h 127.0.0.1 -uroot -p{THROWAWAY_PASSWORD}",
                     "admin": ["mysqladmin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
                     "log": "docker_logs", "start_period": 90},
    "mariadb-10.2": {"tag": "mariadb:10.2", "port": 3306, "driver": "mysql",
                     "env": {"MYSQL_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MYSQL_DATABASE": "porygon_rt"},
                     "health": f"mysqladmin ping -h 127.0.0.1 -uroot -p{THROWAWAY_PASSWORD}",
                     "admin": ["mysqladmin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
                     "log": "docker_logs", "start_period": 90},
    "influxdb-1.5": {"tag": "influxdb:1.5", "port": 8086, "driver": "http",
                     "paths": ["/ping", "/health"], "health": tcp_http_check(8086, "/ping"),
                     "admin": ["influx", "-execute", "SHOW DATABASES"], "log": "docker_logs",
                     "start_period": 60},
    "influxdb-1.6": {"tag": "influxdb:1.6", "port": 8086, "driver": "http",
                     "paths": ["/ping", "/health"], "health": tcp_http_check(8086, "/ping"),
                     "admin": ["influx", "-execute", "SHOW DATABASES"], "log": "docker_logs",
                     "start_period": 60},
    "rabbitmq-3.7": {"tag": "rabbitmq:3.7", "port": 5672, "driver": "amqp",
                     "health": "rabbitmq-diagnostics -q ping", "admin": ["rabbitmqctl", "status"],
                     "log": "docker_logs", "start_period": 90},
    "node-4": {"tag": "node:4", "port": 3000, "driver": "http", "cmd": ["node", "-e", NODE_SERVER],
               "health": curl_check(3000), "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "node-6": {"tag": "node:6", "port": 3000, "driver": "http", "cmd": ["node", "-e", NODE_SERVER],
               "health": curl_check(3000), "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "node-11": {"tag": "node:11", "port": 3000, "driver": "http", "cmd": ["node", "-e", NODE_SERVER],
                "health": curl_check(3000), "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "python-3.3": {"tag": "python:3.3", "port": 8000, "driver": "http",
                   "cmd": ["python", "-m", "http.server", "8000"], "health": curl_check(8000),
                   "admin": ["python", "-m", "pip", "list"], "log": "docker_logs"},
    "python-3.4": {"tag": "python:3.4", "port": 8000, "driver": "http",
                   "cmd": ["python", "-m", "http.server", "8000"], "health": curl_check(8000),
                   "admin": ["python", "-m", "pip", "list"], "log": "docker_logs"},
    "golang-1.12": {"tag": "golang:1.12", "port": 8080, "driver": "http",
                    "cmd": ["go", "run", "/src/main.go"],
                    "env": {"GOTOOLCHAIN": "local"}, "mount_go_source": True,
                    "health": curl_check(8080), "admin": ["go", "version"], "log": "docker_logs",
                    "start_period": 120,
                    "fixes": ["no GOFLAGS=-mod=mod: the flag was copied from the modern golang "
                              "recipes but -mod=mod only exists from Go 1.14, so Go 1.12 exited at "
                              "once with \"-mod=mod not supported\" and never became healthy. The "
                              "mounted program is pure stdlib and needs no module mode at all."]},
    "golang-1.13": {"tag": "golang:1.13", "port": 8080, "driver": "http",
                    "cmd": ["go", "run", "/src/main.go"],
                    "env": {"GOTOOLCHAIN": "local"}, "mount_go_source": True,
                    "health": curl_check(8080), "admin": ["go", "version"], "log": "docker_logs",
                    "start_period": 120,
                    "fixes": ["no GOFLAGS=-mod=mod: the flag was copied from the modern golang "
                              "recipes but -mod=mod only exists from Go 1.14, so Go 1.13 exited at "
                              "once with \"-mod=mod not supported\" and never became healthy. The "
                              "mounted program is pure stdlib and needs no module mode at all."]},
    "ruby-2.3": {"tag": "ruby:2.3", "port": 4567, "driver": "http",
                 "cmd": ["ruby", "-rsocket", "-e", RUBY_SERVER], "health": curl_check(4567),
                 "admin": ["gem", "list", "--local"], "log": "docker_logs"},
    "tomcat-7": {"tag": "tomcat:7", "port": 8080, "driver": "http", "health": tcp_http_check(8080),
                 "admin": ["catalina.sh", "version"], "log": "docker_logs", "start_period": 60},
    "wordpress-4.9": {"tag": "wordpress:4.9", "port": 80, "driver": "http",
                      "paths": ["/", "/wp-login.php"],
                      "env": {"WORDPRESS_DB_HOST": "db", "WORDPRESS_DB_USER": "root",
                              "WORDPRESS_DB_PASSWORD": THROWAWAY_PASSWORD,
                              "WORDPRESS_DB_NAME": "wordpress"},
                      "sidecar": {"tag": "mariadb:10.1", "alias": "db",
                                  "env": {"MYSQL_ROOT_PASSWORD": THROWAWAY_PASSWORD,
                                          "MYSQL_DATABASE": "wordpress"},
                                  "health": f"mysqladmin ping -h 127.0.0.1 -uroot -p{THROWAWAY_PASSWORD}"},
                      "health": tcp_http_check(80, "/wp-login.php"), "admin": ["apachectl", "-t"],
                      "log": "docker_logs", "start_period": 90},
    # Drupal 7 installs from /install.php; the /core/ prefix only exists from Drupal 8.
    "drupal-7": {"tag": "drupal:7", "port": 80, "driver": "http", "paths": ["/", "/install.php"],
                 "health": tcp_http_check(80, "/install.php"), "admin": ["apachectl", "-t"],
                 "log": "docker_logs", "start_period": 60},
    "ghost-1": {"tag": "ghost:1", "port": 2368, "driver": "http",
                "paths": ["/", "/ghost/api/v0.1/configuration/"],
                "env": {"NODE_ENV": "development", "url": "http://127.0.0.1:2368"},
                "health": "node -e \"require('http').get('http://127.0.0.1:2368/',r=>process.exit(r.statusCode<500?0:1)).on('error',()=>process.exit(1))\"",
                "admin": ["node", "--version"], "log": "docker_logs", "start_period": 120},
    "ghost-2": {"tag": "ghost:2", "port": 2368, "driver": "http",
                "paths": ["/", "/ghost/api/v2/admin/site/"],
                "env": {"NODE_ENV": "development", "url": "http://127.0.0.1:2368"},
                "health": "node -e \"require('http').get('http://127.0.0.1:2368/',r=>process.exit(r.statusCode<500?0:1)).on('error',()=>process.exit(1))\"",
                "admin": ["node", "--version"], "log": "docker_logs", "start_period": 120},
    "solr-7": {"tag": "solr:7", "port": 8983, "driver": "http",
               "paths": ["/solr/admin/info/system", "/solr/admin/cores"],
               "health": tcp_http_check(8983, "/solr/admin/info/system"), "admin": ["solr", "status"],
               "env": {"SOLR_HEAP": "384m"}, "log": "docker_logs", "start_period": 90},
    "consul-1.6": {"tag": "consul:1.6", "port": 8500, "driver": "http",
                   "cmd": ["agent", "-dev", "-client", "0.0.0.0"],
                   "paths": ["/v1/status/leader", "/v1/agent/self", "/v1/catalog/services"],
                   "health": "consul members", "admin": ["consul", "info"], "log": "docker_logs"},
    # The two deliberately vulnerable applications, included because they are what the
    # panel was asked for. They are NOT part of the age axis: neither family appears
    # anywhere else in the dataset, so they have no current-tag counterpart to compare
    # against and must be read on their own, not pooled into the old-vs-current contrast.
    # They are the only purpose-built vulnerable applications with native arm64 builds --
    # DVWA, Mutillidae and DVNA are published for amd64 only, and emulating them would
    # make timing a confound against every other image in the dataset.
    "juice-shop-13": {"tag": "bkimminich/juice-shop:v13.0.0", "port": 3000, "driver": "http",
                      "paths": ["/", "/rest/admin/application-version"],
                      "health": wget_check(3000), "admin": ["node", "--version"],
                      "log": "docker_logs", "start_period": 120,
                      "fixes": ["wget, not curl: the image ships wget and nc but neither curl nor "
                                "bash, so curl_check left a container that was serving 200s on "
                                "port 3000 marked unhealthy until the start period ran out."]},
    "webgoat-2023": {"tag": "webgoat/webgoat:v2023.4", "port": 8080, "driver": "http",
                     "paths": ["/WebGoat/login", "/WebGoat/"],
                     "health": tcp_http_check(8080, "/WebGoat/login"), "admin": ["java", "-version"],
                     "log": "docker_logs", "start_period": 180},
    # Batch 7 reserves.
    "mariadb-10.0": {"tag": "mariadb:10.0", "port": 3306, "driver": "mysql",
                     "env": {"MYSQL_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MYSQL_DATABASE": "porygon_rt"},
                     "health": f"mysqladmin ping -h 127.0.0.1 -uroot -p{THROWAWAY_PASSWORD}",
                     "admin": ["mysqladmin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
                     "log": "docker_logs", "start_period": 90},
    "node-9": {"tag": "node:9", "port": 3000, "driver": "http", "cmd": ["node", "-e", NODE_SERVER],
               "health": curl_check(3000), "admin": ["npm", "ls", "-g", "--depth=0"], "log": "docker_logs"},
    "postgres-9.3": {"tag": "postgres:9.3", "port": 5432, "driver": "postgres",
                     "env": {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD,
                             "POSTGRES_DB": "porygon_rt"},
                     "health": "pg_isready -U postgres -d porygon_rt",
                     "admin": ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"],
                     "log": "docker_logs", "start_period": 60},
    "ruby-2.2": {"tag": "ruby:2.2", "port": 4567, "driver": "http",
                 "cmd": ["ruby", "-rsocket", "-e", RUBY_SERVER], "health": curl_check(4567),
                 "admin": ["gem", "list", "--local"], "log": "docker_logs"},
    "influxdb-1.4": {"tag": "influxdb:1.4", "port": 8086, "driver": "http",
                     "paths": ["/ping", "/health"], "health": tcp_http_check(8086, "/ping"),
                     "admin": ["influx", "-execute", "SHOW DATABASES"], "log": "docker_logs",
                     "start_period": 60},

}

PILOT = "redis"
# Queue order for the batch (pilot excluded); runtimes interleaved with services.
BATCH_ORDER = [
    "memcached", "httpd", "traefik", "python-latest", "rabbitmq", "node-22", "php74", "ruby",
    "tomcat", "python-3.8", "mysql", "node-16", "ghost", "temurin-21", "drupal", "python-3.6",
    "mongo", "golang", "nextcloud", "mariadb", "wordpress",
]
# Images whose sidecar shares a monitored digest must never overlap with that image's run.
# wordpress-5.0's sidecar runs the monitored mariadb-10.3 digest, exactly as batch 1's
# wordpress does with mariadb, so the same exclusion applies.
CONFLICTS = {"wordpress": {"mariadb"}, "mariadb": {"wordpress"},
             "wordpress-5.0": {"mariadb-10.3"}, "mariadb-10.3": {"wordpress-5.0"},
             "wordpress-4.9": {"mariadb-10.1"}, "mariadb-10.1": {"wordpress-4.9"}}

# Batch 2 queue order (held-out set): coreutils images and runtimes interleaved
# with the services, so a problem with one family cannot cluster at one end.
BATCH2_ORDER = [
    "nginx", "valkey", "prometheus", "mysql-9", "caddy", "postgres-16", "ubi9-httpd", "node-20-alpine",
    "influxdb", "consul", "ubi9-nginx", "python-3.12-alpine", "couchdb", "mosquitto", "ubi9-python",
    "ruby-3.3-alpine", "grafana", "registry", "php83", "perl", "gitea", "nats",
]
# Reserves, tried in this order when a primary cannot be run.
BATCH2_RESERVES = [
    "varnish", "memcached-alpine", "httpd-alpine", "redis-alpine", "vault", "rabbitmq-3-mgmt",
    "adminer", "mariadb-11",
]
# The four images built on a GNU coreutils multicall binary (batch 1's mysql finding).
BATCH2_COREUTILS = ["mysql-9", "ubi9-httpd", "ubi9-nginx", "ubi9-python"]

# Batch 3 queue order (second held-out set), services and runtimes interleaved.
BATCH3_ORDER = [
    "redis-alpine", "nginx-alpine", "mariadb-11", "python-3.11-slim", "memcached-alpine", "ubi9-nodejs",
    "postgres-15-alpine", "httpd-alpine", "traefik-2", "node-18-slim", "mongo-7", "vault",
    "php82-cli", "influxdb-1", "ubi9-php", "rabbitmq-3-mgmt", "temurin-21-alpine", "adminer",
    "varnish", "golang-1.22-alpine", "tomcat-9", "ghost-5-alpine",
]
BATCH3_RESERVES = ["solr", "ubi9-ruby", "phpmyadmin", "matomo"]
BATCH3_COREUTILS = ["ubi9-nodejs", "ubi9-php"]
# Batch 4 queue order (third held-out set, 30 images). Base-family images, new
# service types and version variants are interleaved, so a problem with one family
# cannot cluster at one end of the queue.
BATCH4_ORDER = [
    "busybox-httpd", "redis-8", "jetty", "postgres-17-alpine", "wolfi-nginx", "openresty",
    "mysql-8.0", "s6-nginx", "emqx", "node-24-alpine", "bci-python", "verdaccio",
    "mongo-6", "bitnami-nginx", "solr", "php84", "wolfi-python", "mailpit",
    "mariadb-10.11", "bci-nodejs", "kong-dbless", "python-3.13", "swagger-ui", "vaultwarden",
    "tomcat-10", "valkey-8-alpine", "pgadmin", "golang-1.23", "nocodb", "traefik-3.2",
]
BATCH4_RESERVES = [
    "meilisearch", "caddy-alpine", "httpd-bookworm", "ruby-3.2", "ubi9-ruby",
    "phpmyadmin", "matomo",
]
# The images whose whole userland is one multicall binary; batch 1's finding, and
# what matcher v6's coreutils handling was written for.
BATCH4_COREUTILS = ["busybox-httpd"]
# Base-image families that batches 1-3 do not contain at all.
BATCH4_NEW_BASES = ["busybox-httpd", "wolfi-nginx", "wolfi-python", "bci-python", "bci-nodejs",
                    "bitnami-nginx", "s6-nginx"]


# Batch 5 queue order (fourth held-out set, 30 images). Judged by the same
# matcher v5 as batches 1-4, so the five pool into one measurement. New service
# families, the coreutils family batch 4 found weakest, and version variants are
# interleaved, so a problem with one family cannot cluster at one end.
BATCH5_ORDER = [
    "alertmanager", "dragonfly", "ubi8-httpd", "nginx-126", "mariadb-11.4", "uptime-kuma",
    "postgres-14", "python-3.9-slim", "postgres-13", "homer", "ubi9-go-toolset", "tomcat-11",
    "keydb", "caddy-alpine", "ubi9-nginx-126", "node-23-alpine", "ubi8-nginx", "syncthing",
    "pgvector", "httpd-bookworm", "pushgateway", "ruby-3.4-alpine", "filebrowser",
    "ubi9-ruby", "blackbox-exporter", "temurin-22", "phpmyadmin", "ruby-3.2",
    "meilisearch", "matomo",
]
# Reserves, tried in this order when a primary cannot be run. Batches 2-4 drew on a
# shared pool that batch 5's queue empties, so these are new recipes: each mirrors one
# that already ran, at a tag no earlier batch used.
BATCH5_RESERVES = [
    "node-21", "python-3.10-slim", "traefik-3.1", "memcached-1.6-alpine",
]
# Images built on the GNU coreutils multicall binary. Batch 4 measured mean recall
# 0.554 for this family against 0.921 for busybox/toybox; batch 5 adds three more
# so the comparison rests on more than fourteen images.
BATCH5_COREUTILS = ["ubi8-httpd", "ubi8-nginx", "ubi9-go-toolset", "ubi9-ruby", "ubi9-nginx-126"]
# Base-image families that batches 1-4 do not contain at all.
BATCH5_NEW_BASES = ["dragonfly", "keydb", "pgvector",
                    "filebrowser", "homer", "syncthing", "uptime-kuma", "ubi8-httpd", "ubi8-nginx"]

# Batch 6 queue order (fifth held-out set, 30 images, every tag years past end of
# life). Families are spread across the order so a problem with one of them -- the
# PHP 5.6/7.0/7.1/7.2 ladder, the Python 2.7/3.5/3.7 split -- cannot cluster at one
# end of the queue, and each image's modern counterpart already sits in batches 1-5.
BATCH6_ORDER = [
    "nginx-1.14", "python-2.7", "redis-5", "php56", "postgres-9.6", "node-8", "mongo-4.4",
    "httpd-2.4.46", "ruby-2.5", "mariadb-10.3", "python-3.5", "memcached-1.5", "php70",
    "golang-1.15", "node-10", "tomcat-8.5", "redis-6", "influxdb-1.7", "nginx-1.18",
    "python-3.7", "php72", "rabbitmq-3.8", "node-12", "postgres-11", "ruby-2.6", "drupal-8",
    "ghost-3", "wordpress-5.0", "mariadb-10.4", "golang-1.14",
]
# Reserves, tried in this order when a primary cannot be run.
BATCH6_RESERVES = ["node-14", "php71", "nginx-1.16", "ruby-2.4", "httpd-2.4.39"]
# No UBI or other GNU-coreutils-multicall image is in this panel: Red Hat's old UBI
# tags are withdrawn from the registry, so batch 6 carries no coreutils entry.
BATCH6_COREUTILS: list[str] = []
# Every batch 6 family already appears in the dataset at a current tag; the panel adds
# no new base family by design, because the comparison is userland age within a family.
BATCH6_NEW_BASES: list[str] = []

# Batch 7 queue order (sixth held-out set, 32 images). Thirty are end-of-life tags placed
# between and below batch 6's, so each family carries three to five points along the age
# axis; the last two are the only purpose-built vulnerable applications with native arm64
# builds and stand outside that axis. Families are spread through the order so that a
# problem with one of them -- the postgres 9.4/9.5/10 ladder, the node 4/6/11 split --
# cannot cluster in a single wave of four and skew one part of the run.
BATCH7_ORDER = [
    "nginx-1.12", "postgres-9.4", "node-4", "redis-3.2", "ruby-2.3", "mariadb-10.1",
    "influxdb-1.5", "php71", "golang-1.12", "tomcat-7", "httpd-2.4.33", "node-6",
    "postgres-9.5", "redis-4", "ghost-1", "rabbitmq-3.7", "nginx-1.13", "python-3.4",
    "mariadb-10.2", "solr-7", "node-11", "postgres-10", "golang-1.13", "drupal-7",
    "influxdb-1.6", "ruby-2.4", "consul-1.6", "ghost-2", "python-3.3", "wordpress-4.9",
    "juice-shop-13", "webgoat-2023",
]
BATCH7_RESERVES = ["postgres-9.3", "node-9", "mariadb-10.0", "ruby-2.2", "influxdb-1.4"]
BATCH7_COREUTILS: list[str] = []
BATCH7_NEW_BASES: list[str] = []

# Batch 8 adds no images: it reruns 30 already-collected ones with per-image scenarios
# chosen from each image's measured baseline (plan_scenarios_batch8.py writes the plan,
# check_scenarios_batch8.py checked every planned command live). A rerun cannot reuse
# the image's key -- raw/<key>/ already holds that image's batch 1-7 run, run_batch skips
# a key whose status is complete, and the window shuffle is seeded from the key -- so
# each rerun is its own derived key, "<key>-b8", with the base recipe unchanged plus two
# fields: "reuses" (the base key, whose plan cell the schedule reads) and
# "scenario_plan" (the plan file). The rerun joins its earlier run through image_tag and
# image_digest. Queue order spreads the health families and the heavy JVM/PHP images so
# that no wave of four clusters on one of them.
BATCH8_SUFFIX = "-b8"
BATCH8_PLAN_FILE = "batch8-scenario-plan.json"
BATCH8_PANEL = [
    "nginx-1.12", "postgres-9.4", "node-11", "solr-7",
    "gitea", "influxdb-1.5", "ruby-2.4", "mariadb-10.1",
    "tomcat-7", "consul-1.6", "python-3.4", "nginx-1.13",
    "grafana", "postgres-10", "php71", "rabbitmq-3.7",
    "webgoat-2023", "ghost-2", "influxdb-1.6", "couchdb",
    "drupal-7", "redis-4", "golang-1.13", "kong-dbless",
    "matomo", "node-6", "httpd-2.4.33", "emqx",
    "juice-shop-13", "wordpress-4.9",
]
BATCH8_ORDER = [key + BATCH8_SUFFIX for key in BATCH8_PANEL]
for _key in BATCH8_PANEL:
    RECIPES[_key + BATCH8_SUFFIX] = {**RECIPES[_key], "reuses": _key, "scenario_plan": BATCH8_PLAN_FILE}
# A rerun shares its sidecar digest exactly as the base image does (wordpress-4.9 runs
# mariadb:10.1 beside it), so the base conflicts carry over to the derived keys.
CONFLICTS.update({key + BATCH8_SUFFIX: {other + BATCH8_SUFFIX for other in others}
                  for key, others in list(CONFLICTS.items()) if key in BATCH8_PANEL})
del _key

# Batch 9 reruns the batch 8 panel under batch 8's protocol and scenario plan, with two
# additions, each set only on these "<key>-b9" recipes (batches 1-8 are untouched):
#   "workload"     the per-application load profile from workload.py, replacing the
#                  single fixed operation of drivers.py for the whole run (learning
#                  and test). It still runs on the host and reaches the service only
#                  through the relay, at the same mean rate (about 2 operations/s).
#   "egress_sink"  a reachable stand-in for the egress target 203.0.113.1:80 on the
#                  run's internal network (egress_sink.py), so egress scenarios connect
#                  and Falco's outbound-connection rule can record them. The scenario
#                  commands are unchanged.
# The bare language images (node, python, ruby, golang) contain no application; their
# profiles drive the one-line server the recipe starts and say so in their description.
BATCH9_SUFFIX = "-b9"
BATCH9_PANEL = list(BATCH8_PANEL)
BATCH9_WORKLOAD = {
    "nginx-1.12": "static-site", "nginx-1.13": "static-site", "httpd-2.4.33": "static-site",
    "tomcat-7": "tomcat", "php71": "php", "ghost-2": "ghost", "gitea": "gitea", "grafana": "grafana",
    "drupal-7": "drupal", "matomo": "matomo", "wordpress-4.9": "wordpress", "juice-shop-13": "juice-shop",
    "webgoat-2023": "webgoat", "solr-7": "solr", "kong-dbless": "kong", "couchdb": "couchdb",
    "consul-1.6": "consul", "influxdb-1.5": "influxdb", "influxdb-1.6": "influxdb",
    "postgres-9.4": "postgres-orders", "postgres-10": "postgres-orders", "mariadb-10.1": "mysql-orders",
    "redis-4": "redis-cache", "rabbitmq-3.7": "amqp-orders", "emqx": "mqtt-sensors",
    "python-3.4": "python-file-server",
    "node-6": "tiny-api", "node-11": "tiny-api", "ruby-2.4": "tiny-api", "golang-1.13": "tiny-api",
}
assert set(BATCH9_WORKLOAD) == set(BATCH9_PANEL), set(BATCH9_WORKLOAD) ^ set(BATCH9_PANEL)
BATCH9_ORDER = [key + BATCH9_SUFFIX for key in BATCH9_PANEL]
for _key in BATCH9_PANEL:
    RECIPES[_key + BATCH9_SUFFIX] = {**RECIPES[_key], "reuses": _key, "scenario_plan": BATCH8_PLAN_FILE,
                                     "workload": BATCH9_WORKLOAD[_key], "egress_sink": True}
CONFLICTS.update({key + BATCH9_SUFFIX: {other + BATCH9_SUFFIX for other in others}
                  for key, others in list(CONFLICTS.items()) if key in BATCH9_PANEL})
del _key

# ---------------------------------------------------------------- batch 10
# Batch 10 is a new held-out set: 30 images that no earlier batch ran (checked by key, tag
# and digest against images.csv and every recipe above), collected with batch 9's two
# additions -- the per-application workload (workload.py) and the egress sink
# (egress_sink.py) -- under the standard batch 1-7 schedule (scenarios.build_schedule).
# Batches 8 and 9 chose scenarios per image from that image's earlier baseline; these
# images have no earlier run, so batch 10 carries no "scenario_plan". Every recipe here
# is new, and nothing above this block is changed by it.
TOMCAT_WITH_APPS = ["bash", "-c", "cp -r webapps.dist/ROOT webapps.dist/docs webapps.dist/examples webapps/ "
                                  "&& exec catalina.sh run"]
PHP_INDEX = ["bash", "-c", "echo '<?php echo date(\"c\"), \"\\n\";' > /var/www/html/index.php && exec apache2-foreground"]
POSTGRES_ENV = {"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": THROWAWAY_PASSWORD, "POSTGRES_DB": "porygon_rt"}
POSTGRES_ADMIN = ["psql", "-U", "postgres", "-d", "porygon_rt", "-tAc", "select version()"]


def _postgres(tag: str) -> dict[str, Any]:
    return {"tag": tag, "port": 5432, "driver": "postgres", "env": dict(POSTGRES_ENV),
            "health": "pg_isready -U postgres -d porygon_rt", "admin": list(POSTGRES_ADMIN),
            "log": "docker_logs", "start_period": 60, "workload": "postgres-orders"}


def _mariadb(tag: str) -> dict[str, Any]:
    return {"tag": tag, "port": 3306, "driver": "mysql",
            "env": {"MARIADB_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MARIADB_DATABASE": "porygon_rt"},
            "health": "healthcheck.sh --connect --innodb_initialized",
            "admin": ["mysqladmin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
            "log": "docker_logs", "start_period": 90, "workload": "mysql-orders"}


def _rabbitmq(tag: str) -> dict[str, Any]:
    return {"tag": tag, "port": 5672, "driver": "amqp", "health": "rabbitmq-diagnostics -q ping",
            "admin": ["rabbitmqctl", "status"], "log": "docker_logs", "start_period": 90, "workload": "amqp-orders"}


BATCH10_RECIPES: dict[str, dict[str, Any]] = {
    "nginx-1.20": {"tag": "nginx:1.20", "port": 80, "driver": "http", "health": curl_check(80),
                   "admin": ["nginx", "-t"], "log": "docker_logs", "workload": "static-site"},
    "httpd-2.4.54": {"tag": "httpd:2.4.54", "port": 80, "driver": "http", "health": tcp_http_check(80),
                     "admin": ["httpd", "-t"], "log": "docker_logs", "workload": "static-site"},
    # Tomcat images since 9.0.x ship the default apps in webapps.dist/ and an empty webapps/;
    # the start command deploys ROOT, docs and examples (not the manager) so the tomcat
    # profile's pages exist, as they did on tomcat:7.
    "tomcat-9-jdk11": {"tag": "tomcat:9-jdk11", "port": 8080, "driver": "http", "cmd": TOMCAT_WITH_APPS,
                       "health": tcp_http_check(8080), "admin": ["catalina.sh", "version"],
                       "log": "docker_logs", "start_period": 60, "workload": "tomcat"},
    "php81": {"tag": "php:8.1-apache", "port": 80, "driver": "http", "paths": ["/", "/index.php"], "cmd": PHP_INDEX,
              "health": tcp_http_check(80, "/index.php"), "admin": ["apachectl", "-t"], "log": "docker_logs",
              "workload": "php"},
    "php73": {"tag": "php:7.3-apache", "port": 80, "driver": "http", "paths": ["/", "/index.php"], "cmd": PHP_INDEX,
              "health": tcp_http_check(80, "/index.php"), "admin": ["apachectl", "-t"], "log": "docker_logs",
              "workload": "php"},
    "ghost-4": {"tag": "ghost:4", "port": 2368, "driver": "http", "paths": ["/", "/ghost/api/v2/admin/site/"],
                "env": {"NODE_ENV": "development", "url": "http://127.0.0.1:2368"},
                "health": "node -e \"require('http').get('http://127.0.0.1:2368/',r=>process.exit(r.statusCode<500?0:1))"
                          ".on('error',()=>process.exit(1))\"",
                "admin": ["node", "--version"], "log": "docker_logs", "start_period": 120, "workload": "ghost"},
    "forgejo-9": {"tag": "codeberg.org/forgejo/forgejo:9", "port": 3000, "driver": "http", "paths": ["/api/healthz", "/"],
                  "env": {"USER_UID": "1000", "USER_GID": "1000", "FORGEJO__database__DB_TYPE": "sqlite3",
                          "FORGEJO__database__PATH": "/data/gitea/gitea.db", "FORGEJO__security__INSTALL_LOCK": "true"},
                  "health": wget_check(3000, "/api/healthz"), "admin": ["forgejo", "--version"],
                  "log": "docker_logs", "start_period": 90, "workload": "gitea"},
    "gitea-1.21": {"tag": "gitea/gitea:1.21", "port": 3000, "driver": "http", "paths": ["/api/healthz", "/"],
                   "env": {"USER_UID": "1000", "USER_GID": "1000", "GITEA__database__DB_TYPE": "sqlite3",
                           "GITEA__database__PATH": "/data/gitea/gitea.db", "GITEA__security__INSTALL_LOCK": "true"},
                   "health": wget_check(3000, "/api/healthz"), "admin": ["gitea", "--version"],
                   "log": "docker_logs", "start_period": 90, "workload": "gitea"},
    "grafana-10.4": {"tag": "grafana/grafana:10.4.2", "port": 3000, "driver": "http", "paths": ["/api/health", "/login"],
                     "health": wget_check(3000, "/api/health"), "admin": ["grafana", "cli", "plugins", "ls"],
                     "log": "docker_logs", "start_period": 60, "workload": "grafana"},
    "drupal-10": {"tag": "drupal:10", "port": 80, "driver": "http", "paths": ["/", "/core/install.php"],
                  "health": tcp_http_check(80, "/core/install.php"), "admin": ["apachectl", "-t"],
                  "log": "docker_logs", "start_period": 60, "workload": "drupal-modern"},
    "wordpress-6.4": {"tag": "wordpress:6.4", "port": 80, "driver": "http", "paths": ["/", "/wp-login.php"],
                      "env": {"WORDPRESS_DB_HOST": "db", "WORDPRESS_DB_USER": "root",
                              "WORDPRESS_DB_PASSWORD": THROWAWAY_PASSWORD, "WORDPRESS_DB_NAME": "wordpress"},
                      "sidecar": {"tag": "mariadb:11", "alias": "db",
                                  "env": {"MARIADB_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MARIADB_DATABASE": "wordpress"},
                                  "health": "healthcheck.sh --connect --innodb_initialized"},
                      "health": tcp_http_check(80, "/wp-login.php"), "admin": ["apachectl", "-t"],
                      "log": "docker_logs", "start_period": 90, "workload": "wordpress"},
    "matomo-4": {"tag": "matomo:4", "port": 80, "driver": "http", "paths": ["/", "/index.php"],
                 "health": tcp_http_check(80), "admin": ["apachectl", "-t"], "log": "docker_logs",
                 "start_period": 60, "workload": "matomo"},
    "juice-shop-17": {"tag": "bkimminich/juice-shop:v17.1.1", "port": 3000, "driver": "http",
                      "paths": ["/", "/rest/admin/application-version"], "health": wget_check(3000),
                      "admin": ["node", "--version"], "log": "docker_logs", "start_period": 120,
                      "workload": "juice-shop"},
    "webgoat-2023.8": {"tag": "webgoat/webgoat:v2023.8", "port": 8080, "driver": "http",
                       "paths": ["/WebGoat/login", "/WebGoat/"], "health": tcp_http_check(8080, "/WebGoat/login"),
                       "admin": ["java", "-version"], "log": "docker_logs", "start_period": 180, "workload": "webgoat"},
    "solr-8": {"tag": "solr:8", "port": 8983, "driver": "http", "paths": ["/solr/admin/info/system", "/solr/admin/cores"],
               "health": tcp_http_check(8983, "/solr/admin/info/system"), "admin": ["solr", "status"],
               "env": {"SOLR_HEAP": "384m"}, "log": "docker_logs", "start_period": 90, "workload": "solr"},
    "kong-3.4": {"tag": "kong:3.4", "port": 8001, "driver": "http", "paths": ["/status", "/"],
                 "env": {"KONG_DATABASE": "off", "KONG_ADMIN_LISTEN": "0.0.0.0:8001", "KONG_PROXY_LISTEN": "0.0.0.0:8000",
                         "KONG_DECLARATIVE_CONFIG_STRING": "_format_version: '3.0'"},
                 "health": tcp_http_check(8001, "/status"), "admin": ["kong", "version"], "log": "docker_logs",
                 "start_period": 90, "workload": "kong"},
    "couchdb-3.3": {"tag": "couchdb:3.3", "port": 5984, "driver": "http", "paths": ["/", "/_up"],
                    "env": {"COUCHDB_USER": "admin", "COUCHDB_PASSWORD": THROWAWAY_PASSWORD},
                    "health": curl_check(5984, "/_up"),
                    "admin": ["curl", "-fsS", "-u", f"admin:{THROWAWAY_PASSWORD}",
                              "http://127.0.0.1:5984/_node/_local/_system"],
                    "log": "docker_logs", "start_period": 60, "workload": "couchdb"},
    "consul-1.15": {"tag": "hashicorp/consul:1.15", "port": 8500, "driver": "http",
                    "cmd": ["agent", "-dev", "-client", "0.0.0.0"],
                    "paths": ["/v1/status/leader", "/v1/agent/self", "/v1/catalog/services"],
                    "health": "consul members", "admin": ["consul", "info"], "log": "docker_logs", "workload": "consul"},
    "influxdb-1.8": {"tag": "influxdb:1.8", "port": 8086, "driver": "http", "paths": ["/ping", "/health"],
                     "health": tcp_http_check(8086, "/ping"), "admin": ["influx", "-execute", "SHOW DATABASES"],
                     "log": "docker_logs", "start_period": 60, "workload": "influxdb"},
    "postgres-12": _postgres("postgres:12"),
    "pgvector-pg18": _postgres("pgvector/pgvector:pg18"),
    "timescaledb-pg16": _postgres("timescale/timescaledb:latest-pg16"),
    "mariadb-10.6": _mariadb("mariadb:10.6"),
    "percona-8.0": {"tag": "percona/percona-server:8.0", "port": 3306, "driver": "mysql",
                    "env": {"MYSQL_ROOT_PASSWORD": THROWAWAY_PASSWORD, "MYSQL_DATABASE": "porygon_rt"},
                    "health": f"mysqladmin ping -h 127.0.0.1 -uroot -p{THROWAWAY_PASSWORD}",
                    "admin": ["mysqladmin", "-uroot", f"-p{THROWAWAY_PASSWORD}", "status"],
                    "log": "docker_logs", "start_period": 120, "workload": "mysql-orders"},
    "redis-7.0": {"tag": "redis:7.0", "port": 6379, "driver": "redis", "health": "redis-cli ping",
                  "admin": ["redis-cli", "INFO", "server"], "log": "docker_logs", "workload": "redis-cache"},
    "valkey-7.2": {"tag": "valkey/valkey:7.2", "port": 6379, "driver": "redis", "health": "valkey-cli ping",
                   "admin": ["valkey-cli", "INFO", "server"], "log": "docker_logs", "workload": "redis-cache"},
    "rabbitmq-3.12": _rabbitmq("rabbitmq:3.12"),
    # mosquitto 1.x allows anonymous clients on 1883 by default; 2.x needs the no-auth config.
    "mosquitto-1.6": {"tag": "eclipse-mosquitto:1.6", "port": 1883, "driver": "mqtt",
                      "health": "mosquitto_pub -h 127.0.0.1 -t porygon/health -m ok",
                      "admin": ["mosquitto_sub", "-h", "127.0.0.1", "-t", "$SYS/broker/uptime", "-C", "1", "-W", "15"],
                      "log": "docker_logs", "workload": "mqtt-sensors"},
    "emqx-4.4": {"tag": "emqx/emqx:4.4.19", "port": 1883, "driver": "mqtt",
                 "env": {"EMQX_NODE__COOKIE": THROWAWAY_PASSWORD, "EMQX_LOG__LEVEL": "warning"},
                 "health": "emqx_ctl status", "admin": ["emqx_ctl", "broker"], "log": "docker_logs",
                 "start_period": 120, "workload": "mqtt-sensors"},
    "mongo-4.2": {"tag": "mongo:4.2", "port": 27017, "driver": "mongo",
                  "health": "mongo --quiet --eval 'db.runCommand({ping:1}).ok' | grep -q 1",
                  "admin": ["mongo", "--quiet", "--eval", "JSON.stringify(db.serverStatus().connections)"],
                  "log": "docker_logs", "start_period": 60, "workload": "mongo-orders"},
    # reserves
    "nginx-1.22": {"tag": "nginx:1.22", "port": 80, "driver": "http", "health": curl_check(80),
                   "admin": ["nginx", "-t"], "log": "docker_logs", "workload": "static-site"},
    "tomcat-10.1": {"tag": "tomcat:10.1-jdk17", "port": 8080, "driver": "http", "cmd": TOMCAT_WITH_APPS,
                    "health": tcp_http_check(8080), "admin": ["catalina.sh", "version"],
                    "log": "docker_logs", "start_period": 60, "workload": "tomcat"},
    "mariadb-10.5": _mariadb("mariadb:10.5"),
    "rabbitmq-3.9": _rabbitmq("rabbitmq:3.9"),
    "postgres-17.10": _postgres("postgres:17.10-bookworm"),
    "mongo-8": {"tag": "mongo:8", "port": 27017, "driver": "mongo",
                "health": "mongosh --quiet --eval 'db.runCommand({ping:1}).ok' | grep -q 1",
                "admin": ["mongosh", "--quiet", "--eval", "JSON.stringify(db.serverStatus().connections)"],
                "log": "docker_logs", "start_period": 60, "workload": "mongo-orders"},
}
# Queue order: web servers, applications, APIs, databases and brokers interleaved, the heavy
# JVM images (tomcat, webgoat, solr) and the two sidecar/large images spread apart, so no
# wave of four clusters on one family.
BATCH10_ORDER = [
    "nginx-1.20", "postgres-12", "grafana-10.4", "redis-7.0",
    "tomcat-9-jdk11", "mariadb-10.6", "forgejo-9", "mosquitto-1.6",
    "php81", "couchdb-3.3", "webgoat-2023.8", "valkey-7.2",
    "ghost-4", "timescaledb-pg16", "kong-3.4", "rabbitmq-3.12",
    "drupal-10", "mongo-4.2", "consul-1.15", "httpd-2.4.54",
    "solr-8", "percona-8.0", "gitea-1.21", "emqx-4.4",
    "php73", "influxdb-1.8", "juice-shop-17", "pgvector-pg18",
    "matomo-4", "wordpress-6.4",
]
# mongo-8 leads the reserves: mongo-4.2 cannot be driven (PyMongo 4.20 in the project .venv requires
# MongoDB 4.4 or newer, wire version 9; 4.2 reports 8), so its like-for-like replacement is tried first.
BATCH10_RESERVES = ["mongo-8", "nginx-1.22", "tomcat-10.1", "mariadb-10.5", "rabbitmq-3.9", "postgres-17.10"]
assert not set(BATCH10_RECIPES) & set(RECIPES), set(BATCH10_RECIPES) & set(RECIPES)
assert set(BATCH10_ORDER) | set(BATCH10_RESERVES) == set(BATCH10_RECIPES)
assert len(BATCH10_ORDER) == 30
for _key, _recipe in BATCH10_RECIPES.items():
    RECIPES[_key] = {**_recipe, "egress_sink": True}
del _key, _recipe
BATCH10_COREUTILS: list[str] = []
# Families no earlier batch contains.
BATCH10_NEW_BASES = ["forgejo-9", "timescaledb-pg16", "percona-8.0"]


# Batch 11: 30 more images no earlier batch monitored, collected like batch 10 (standard schedule,
# per-application workload, dummy egress sink). Every image was downloaded new for this set and
# none repeats an earlier tag, digest, or the same software version from the same repository
# (checked against the versions earlier runs recorded in their environment dumps). Each recipe is
# an earlier, already-proven recipe of the same family with only the tag (and, where the older
# image lacks a tool, the health check) changed.
_TCP_HTTP_HEALTH = ('bash -c \'exec 3<>/dev/tcp/127.0.0.1/80 && printf "GET / HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n" >&3 '
                    '&& head -n 1 <&3 | grep -qE " [234][0-9][0-9] "\'')


def _from(base: str, tag: str, **override) -> dict:
    """An earlier recipe of the same family, retagged; per-batch bookkeeping keys are dropped."""
    recipe = {k: v for k, v in RECIPES[base].items() if k not in ("reuses", "scenario_plan", "fixes", "egress_sink")}
    recipe.update(tag=tag, **override)
    return recipe


BATCH11_RECIPES = {
    "nginx-1.16-b11": _from("nginx-1.22", "nginx:1.16", health=_TCP_HTTP_HEALTH),  # no curl in this image
    "nginx-1.24": _from("nginx-1.22", "nginx:1.24"),
    "httpd-2.4.39-b11": _from("httpd-2.4.54", "httpd:2.4.39"),
    "httpd-2.4.53": _from("httpd-2.4.54", "httpd:2.4.53"),
    "caddy-2.6": _from("caddy", "caddy:2.6", health="wget -q -O /dev/null http://127.0.0.1:80/", workload="static-site"),
    "php80": _from("php81", "php:8.0-apache"),
    "tomcat-10.0": _from("tomcat-10.1", "tomcat:10.0"),
    "mariadb-11.0": _from("mariadb-10.6", "mariadb:11.0",  # 11.0 dropped the mysqladmin name
                          admin=["mariadb-admin" if a == "mysqladmin" else a for a in RECIPES["mariadb-10.6"]["admin"]]),
    "mysql-8.1": _from("percona-8.0", "mysql:8.1"),
    "postgres-18": _from("postgres-12", "postgres:18"),
    "pgvector-pg17": _from("pgvector-pg18", "pgvector/pgvector:pg17"),
    "timescaledb-pg15": _from("timescaledb-pg16", "timescale/timescaledb:latest-pg15"),
    "redis-6.0": _from("redis-7.0", "redis:6.0"),
    "dragonfly-1.25": _from("dragonfly", "docker.dragonflydb.io/dragonflydb/dragonfly:v1.25.0", workload="redis-cache"),
    "mosquitto-2.0.15": _from("mosquitto", "eclipse-mosquitto:2.0.15", workload="mqtt-sensors"),
    "emqx-5.0": _from("emqx-b9", "emqx/emqx:5.0.26"),
    "emqx-5.5": _from("emqx-b9", "emqx/emqx:5.5.1"),
    "mongo-5.0": _from("mongo-8", "mongo:5.0"),
    "couchdb-3.1": _from("couchdb-3.3", "couchdb:3.1"),
    "solr-9.3": _from("solr-8", "solr:9.3"),
    "kong-3.2": _from("kong-3.4", "kong:3.2"),
    "consul-1.13": _from("consul-1.15", "hashicorp/consul:1.13"),
    "gitea-1.18": _from("gitea-1.21", "gitea/gitea:1.18"),
    "forgejo-7": _from("forgejo-9", "codeberg.org/forgejo/forgejo:7"),
    "grafana-8.5": _from("grafana-10.4", "grafana/grafana:8.5.27",
                         admin=["grafana-cli", "plugins", "ls"]),  # 8.x has no `grafana` binary yet
    "grafana-11.1": _from("grafana-10.4", "grafana/grafana:11.1.0"),
    "wordpress-5.5": _from("wordpress-6.4", "wordpress:5.5"),
    "drupal-9": _from("drupal-10", "drupal:9"),
    # reserves, like-for-like
    "nginx-1.17": _from("nginx-1.22", "nginx:1.17", health=_TCP_HTTP_HEALTH),
    "httpd-2.4.41": _from("httpd-2.4.54", "httpd:2.4.41"),
    "mariadb-10.7": _from("mariadb-10.6", "mariadb:10.7"),
    "mysql-8.2": _from("percona-8.0", "mysql:8.2"),
    "pgvector-pg15": _from("pgvector-pg18", "pgvector/pgvector:pg15"),
    "emqx-5.1": _from("emqx-b9", "emqx/emqx:5.1.6"),
    "grafana-9.5": _from("grafana-10.4", "grafana/grafana:9.5.21"),
    "wordpress-5.8": _from("wordpress-6.4", "wordpress:5.8"),
    "gitea-1.19": _from("gitea-1.21", "gitea/gitea:1.19"),
    "consul-1.14": _from("consul-1.15", "hashicorp/consul:1.14"),
    "kong-3.3": _from("kong-3.4", "kong:3.3"),
    "solr-9.4": _from("solr-8", "solr:9.4"),
    # rabbitmq-diagnostics ping passes once the Erlang node is up, before the AMQP listener; these older
    # releases boot slowly enough after a restart that the driver's ping then failed, so their health check
    # waits for the listeners to accept connections.
    "rabbitmq-3.10": _from("rabbitmq-3.12", "rabbitmq:3.10", health="rabbitmq-diagnostics -q check_port_connectivity"),
    "rabbitmq-3.9-b11": _from("rabbitmq-3.12", "rabbitmq:3.9", health="rabbitmq-diagnostics -q check_port_connectivity"),
}
# nginx-1.16 and httpd-2.4.39 were batch 6 reserves that never ran; their old recipes have no
# workload, so batch 11 uses new -b11 keys, as it does for rabbitmq-3.9 (a batch 10 reserve whose health
# check changes here). mariadb-10.5, another unused batch 10 reserve, runs under its existing key and recipe.
BATCH11_ORDER = [
    "nginx-1.16-b11", "postgres-18", "grafana-8.5", "redis-6.0", "tomcat-10.0", "mariadb-11.0",
    "forgejo-7", "mosquitto-2.0.15", "php80", "couchdb-3.1", "emqx-5.0", "dragonfly-1.25",
    "httpd-2.4.39-b11", "timescaledb-pg15", "kong-3.2", "rabbitmq-3.9-b11", "drupal-9", "mongo-5.0",
    "consul-1.13", "caddy-2.6", "solr-9.3", "mysql-8.1", "gitea-1.18", "emqx-5.5",
    "nginx-1.24", "pgvector-pg17", "mariadb-10.5", "grafana-11.1", "wordpress-5.5", "httpd-2.4.53",
]
BATCH11_RESERVES = ["nginx-1.17", "httpd-2.4.41", "mariadb-10.7", "mysql-8.2", "pgvector-pg15", "emqx-5.1",
                    "grafana-9.5", "wordpress-5.8", "gitea-1.19", "consul-1.14", "kong-3.3", "solr-9.4",
                    "rabbitmq-3.10"]
assert not set(BATCH11_RECIPES) & set(RECIPES), set(BATCH11_RECIPES) & set(RECIPES)
assert set(BATCH11_ORDER) | set(BATCH11_RESERVES) == set(BATCH11_RECIPES) | {"mariadb-10.5"}
assert len(BATCH11_ORDER) == 30 and len(set(BATCH11_ORDER)) == 30
for _key, _recipe in BATCH11_RECIPES.items():
    RECIPES[_key] = {**_recipe, "egress_sink": True}
del _key, _recipe
BATCH11_COREUTILS: list[str] = []

# Batch 12: 30 new images (none in an earlier batch by key, digest or software version; all
# downloaded with batches 11 to 14's set, artifacts/runtime-batch11-14) run with batch 8's
# per-image scenario design made stronger, plus batch 9's workload and egress sink. As in
# batch 8, the abnormal and hard-negative commands are chosen per image from what the image
# was measured to run; unlike batch 8, these images have no earlier run, so their baselines
# come from a learning-only pass (measure_batch12.py, outside the dataset). The plan
# (plan_scenarios_batch12.py) states every image's 30 windows itself ("slots"), and the
# recipe names its own cell in it with "plan_key", since there is no earlier run to "reuse".
# Each recipe is an earlier, already-proven recipe of the same family with only the tag (and,
# where the image needs it, the health or admin command) changed.
BATCH12_PLAN_FILE = "batch12-scenario-plan.json"
BATCH12_RECIPES = {
    "nginx-1.21": _from("nginx-1.22", "nginx:1.21"),
    "nginx-1.28": _from("nginx-1.22", "nginx:1.28"),
    "httpd-2.4.48": _from("httpd-2.4.54", "httpd:2.4.48"),
    "httpd-2.4.62": _from("httpd-2.4.54", "httpd:2.4.62"),
    "caddy-2.8": _from("caddy-2.6", "caddy:2.8"),
    "juice-shop-14": _from("juice-shop-13-b9", "bkimminich/juice-shop:v14.5.1"),
    "mariadb-10.9": _from("mariadb-10.6", "mariadb:10.9"),
    "mariadb-11.5": _from("mariadb-11.0", "mariadb:11.5"),
    "mysql-9.1": _from("percona-8.0", "mysql:9.1"),
    "percona-8.4": _from("percona-8.0", "percona/percona-server:8.4"),
    "pgvector-pg14": _from("pgvector-pg18", "pgvector/pgvector:pg14"),
    "timescaledb-pg17": _from("timescaledb-pg16", "timescale/timescaledb:latest-pg17"),
    "psmdb-7.0": _from("mongo-8", "percona/percona-server-mongodb:7.0"),
    "redis-7.2": _from("redis-7.0", "redis:7.2"),
    "valkey-9": _from("valkey-7.2", "valkey/valkey:9"),
    "dragonfly-1.27": _from("dragonfly-1.25", "docker.dragonflydb.io/dragonflydb/dragonfly:v1.27.0"),
    "rabbitmq-3.11": _from("rabbitmq-3.12", "rabbitmq:3.11", health="rabbitmq-diagnostics -q check_port_connectivity"),
    "rabbitmq-4.0": _from("rabbitmq-3.12", "rabbitmq:4.0", health="rabbitmq-diagnostics -q check_port_connectivity"),
    "mosquitto-2.0.18": _from("mosquitto-2.0.15", "eclipse-mosquitto:2.0.18"),
    "emqx-5.3": _from("emqx-b9", "emqx/emqx:5.3.2"),
    "emqx-5.7": _from("emqx-b9", "emqx/emqx:5.7.2"),
    "couchdb-3.4": _from("couchdb-3.3", "couchdb:3.4"),
    "solr-9.6": _from("solr-8", "solr:9.6"),
    "kong-3.6": _from("kong-3.4", "kong:3.6"),
    "consul-1.18": _from("consul-1.15", "hashicorp/consul:1.18"),
    "gitea-1.22": _from("gitea-1.21", "gitea/gitea:1.22"),
    "forgejo-10": _from("forgejo-9", "codeberg.org/forgejo/forgejo:10"),
    "grafana-11.4": _from("grafana-10.4", "grafana/grafana:11.4.0"),
    "wordpress-6.2": _from("wordpress-6.4", "wordpress:6.2"),
    "drupal-10.2": _from("drupal-10", "drupal:10.2"),
    # reserves, like-for-like
    "nginx-1.23": _from("nginx-1.22", "nginx:1.23"),
    "httpd-2.4.57": _from("httpd-2.4.54", "httpd:2.4.57"),
    "caddy-2.9": _from("caddy-2.6", "caddy:2.9"),
    "mariadb-11.2": _from("mariadb-11.0", "mariadb:11.2"),
    "mysql-9.2": _from("percona-8.0", "mysql:9.2"),
    "pgvector-pg13": _from("pgvector-pg18", "pgvector/pgvector:pg13"),
    "timescaledb-pg14": _from("timescaledb-pg16", "timescale/timescaledb:latest-pg14"),
    "psmdb-6.0": _from("mongo-8", "percona/percona-server-mongodb:6.0"),
    "emqx-5.6": _from("emqx-b9", "emqx/emqx:5.6.1"),
    "solr-9.7": _from("solr-8", "solr:9.7"),
    "kong-3.7": _from("kong-3.4", "kong:3.7"),
    "consul-1.19": _from("consul-1.15", "hashicorp/consul:1.19"),
    "gitea-1.23": _from("gitea-1.21", "gitea/gitea:1.23"),
    "forgejo-11": _from("forgejo-9", "codeberg.org/forgejo/forgejo:11"),
    "grafana-12.0": _from("grafana-10.4", "grafana/grafana:12.0.0"),
    "wordpress-6.6": _from("wordpress-6.4", "wordpress:6.6"),
}
BATCH12_ORDER = [
    "nginx-1.21", "mariadb-10.9", "grafana-11.4", "redis-7.2", "rabbitmq-3.11", "psmdb-7.0",
    "httpd-2.4.48", "pgvector-pg14", "emqx-5.3", "gitea-1.22", "valkey-9", "couchdb-3.4",
    "juice-shop-14", "mysql-9.1", "mosquitto-2.0.18", "kong-3.6", "dragonfly-1.27", "solr-9.6",
    "caddy-2.8", "timescaledb-pg17", "rabbitmq-4.0", "forgejo-10", "consul-1.18", "wordpress-6.2",
    "nginx-1.28", "percona-8.4", "emqx-5.7", "drupal-10.2", "httpd-2.4.62", "mariadb-11.5",
]
BATCH12_RESERVES = ["nginx-1.23", "httpd-2.4.57", "caddy-2.9", "mariadb-11.2", "mysql-9.2", "pgvector-pg13",
                    "timescaledb-pg14", "psmdb-6.0", "emqx-5.6", "solr-9.7", "kong-3.7", "consul-1.19",
                    "gitea-1.23", "forgejo-11", "grafana-12.0", "wordpress-6.6"]
assert not set(BATCH12_RECIPES) & set(RECIPES), set(BATCH12_RECIPES) & set(RECIPES)
assert set(BATCH12_ORDER) | set(BATCH12_RESERVES) == set(BATCH12_RECIPES)
assert len(BATCH12_ORDER) == 30 and len(set(BATCH12_ORDER)) == 30
for _key, _recipe in BATCH12_RECIPES.items():
    RECIPES[_key] = {**_recipe, "egress_sink": True, "scenario_plan": BATCH12_PLAN_FILE, "plan_key": _key}
del _key, _recipe
BATCH12_COREUTILS: list[str] = []

# Batch 13: 30 more new images from the same download (artifacts/runtime-batch11-14), none in an
# earlier batch by digest or software version, run exactly as batch 12 (learning-only pass, a
# per-image plan with its own "slots", workload and egress sink), with three more LOTL attack
# kinds (plan_scenarios_batch13.py). Several tags were batch 11 or 12 reserves that never ran;
# their earlier keys still name those batches' plans, so they get a "-b13" key here. Each
# recipe is the same earlier recipe batch 11 or 12 used for that family, with only the tag
# changed.
BATCH13_PLAN_FILE = "batch13-scenario-plan.json"
BATCH13_RECIPES = {
    "nginx-1.17-b13": _from("nginx-1.22", "nginx:1.17", health=_TCP_HTTP_HEALTH),  # no curl in this image
    "nginx-1.23-b13": _from("nginx-1.22", "nginx:1.23"),
    "httpd-2.4.43": _from("httpd-2.4.54", "httpd:2.4.43"),
    "httpd-2.4.52": _from("httpd-2.4.54", "httpd:2.4.52"),
    "httpd-2.4.57-b13": _from("httpd-2.4.54", "httpd:2.4.57"),
    "caddy-2.9-b13": _from("caddy-2.6", "caddy:2.9"),
    "mariadb-10.8": _from("mariadb-10.6", "mariadb:10.8"),
    "mariadb-11.2-b13": _from("mariadb-11.0", "mariadb:11.2"),
    "mariadb-11.6": _from("mariadb-11.0", "mariadb:11.6"),
    "mysql-8.3": _from("percona-8.0", "mysql:8.3"),
    "mysql-9.2-b13": _from("percona-8.0", "mysql:9.2"),
    "pgvector-pg13-b13": _from("pgvector-pg18", "pgvector/pgvector:pg13"),
    "timescaledb-pg14-b13": _from("timescaledb-pg16", "timescale/timescaledb:latest-pg14"),
    "rabbitmq-3.10-b13": _from("rabbitmq-3.12", "rabbitmq:3.10", health="rabbitmq-diagnostics -q check_port_connectivity"),
    "mosquitto-1.5": _from("mosquitto-1.6", "eclipse-mosquitto:1.5"),
    "emqx-4.3": _from("emqx-4.4", "emqx/emqx:4.3.22"),
    "emqx-5.6-b13": _from("emqx-b9", "emqx/emqx:5.6.1"),
    "solr-8.10": _from("solr-8", "solr:8.10"),
    "solr-9.7-b13": _from("solr-8", "solr:9.7"),
    "kong-3.3-b13": _from("kong-3.4", "kong:3.3"),
    "kong-3.7-b13": _from("kong-3.4", "kong:3.7"),
    "consul-1.16": _from("consul-1.15", "hashicorp/consul:1.16"),
    "consul-1.19-b13": _from("consul-1.15", "hashicorp/consul:1.19"),
    "gitea-1.23-b13": _from("gitea-1.21", "gitea/gitea:1.23"),
    "forgejo-11-b13": _from("forgejo-9", "codeberg.org/forgejo/forgejo:11"),
    "grafana-10.2": _from("grafana-10.4", "grafana/grafana:10.2.3"),
    "grafana-12.0-b13": _from("grafana-10.4", "grafana/grafana:12.0.0"),
    "wordpress-6.0": _from("wordpress-6.4", "wordpress:6.0"),
    "wordpress-6.3": _from("wordpress-6.4", "wordpress:6.3"),
    "psmdb-6.0-b13": _from("mongo-8", "percona/percona-server-mongodb:6.0"),
    # reserves, like-for-like
    "nginx-1.25": _from("nginx-1.22", "nginx:1.25"),
    "httpd-2.4.59": _from("httpd-2.4.54", "httpd:2.4.59"),
    "mariadb-11.3": _from("mariadb-11.0", "mariadb:11.3"),
    "mysql-9.3": _from("percona-8.0", "mysql:9.3"),
    "pgvector-pg15-b13": _from("pgvector-pg18", "pgvector/pgvector:pg15"),
    "emqx-5.4": _from("emqx-b9", "emqx/emqx:5.4.1"),
    "solr-9.5": _from("solr-8", "solr:9.5"),
    "consul-1.20": _from("consul-1.15", "hashicorp/consul:1.20"),
    "grafana-11.6": _from("grafana-10.4", "grafana/grafana:11.6.0"),
    "wordpress-6.1": _from("wordpress-6.4", "wordpress:6.1"),
}
BATCH13_ORDER = [
    "nginx-1.23-b13", "mariadb-10.8", "grafana-12.0-b13", "rabbitmq-3.10-b13", "psmdb-6.0-b13", "httpd-2.4.43",
    "pgvector-pg13-b13", "emqx-5.6-b13", "gitea-1.23-b13", "mysql-8.3", "mosquitto-1.5", "kong-3.7-b13",
    "solr-9.7-b13", "caddy-2.9-b13", "timescaledb-pg14-b13", "forgejo-11-b13", "consul-1.19-b13", "wordpress-6.3",
    "nginx-1.17-b13", "mariadb-11.2-b13", "emqx-4.3", "httpd-2.4.52", "mysql-9.2-b13", "grafana-10.2",
    "solr-8.10", "kong-3.3-b13", "consul-1.16", "wordpress-6.0", "httpd-2.4.57-b13", "mariadb-11.6",
]
BATCH13_RESERVES = ["nginx-1.25", "httpd-2.4.59", "mariadb-11.3", "mysql-9.3", "pgvector-pg15-b13", "emqx-5.4",
                    "solr-9.5", "consul-1.20", "grafana-11.6", "wordpress-6.1"]
assert not set(BATCH13_RECIPES) & set(RECIPES), set(BATCH13_RECIPES) & set(RECIPES)
assert set(BATCH13_ORDER) | set(BATCH13_RESERVES) == set(BATCH13_RECIPES)
assert len(BATCH13_ORDER) == 30 and len(set(BATCH13_ORDER)) == 30
for _key, _recipe in BATCH13_RECIPES.items():
    RECIPES[_key] = {**_recipe, "egress_sink": True, "scenario_plan": BATCH13_PLAN_FILE, "plan_key": _key}
del _key, _recipe
BATCH13_COREUTILS: list[str] = []

# Batch 14: 30 more new images from the same download (artifacts/runtime-batch11-14), none in an
# earlier batch by digest or software version, run exactly as batches 12 and 13 (learning-only
# pass, a per-image plan with its own "slots", workload and egress sink), with the same attack
# kinds and test mix. Several tags were reserves of earlier batches that never ran; their earlier
# keys still belong to those batches, so they get a "-b14" key here. Each recipe is the same earlier
# recipe its family already used, with only the tag (and, where the image has no curl, the health
# command) changed. Two unused downloads are left out: bkimminich/juice-shop:v14.5.1 has no shell
# and mariadb:10.8 never became healthy in batch 13's check.
BATCH14_PLAN_FILE = "batch14-scenario-plan.json"
BATCH14_RECIPES = {
    "nginx-1.15": _from("nginx-1.22", "nginx:1.15", health=_TCP_HTTP_HEALTH),  # no curl, as in nginx 1.16 and 1.17
    "nginx-1.19": _from("nginx-1.22", "nginx:1.19"),
    "nginx-1.25-b14": _from("nginx-1.22", "nginx:1.25"),
    "httpd-2.4.41-b14": _from("httpd-2.4.54", "httpd:2.4.41"),
    "httpd-2.4.51": _from("httpd-2.4.54", "httpd:2.4.51"),
    "httpd-2.4.63": _from("httpd-2.4.54", "httpd:2.4.63"),
    "caddy-2.7": _from("caddy-2.6", "caddy:2.7"),
    "mariadb-10.10": _from("mariadb-10.6", "mariadb:10.10"),
    "mariadb-11.1": _from("mariadb-11.0", "mariadb:11.1"),
    "mariadb-11.7": _from("mariadb-11.0", "mariadb:11.7"),
    "mysql-8.2-b14": _from("percona-8.0", "mysql:8.2"),
    "mysql-9.0": _from("percona-8.0", "mysql:9.0"),
    "pgvector-pg12": _from("pgvector-pg18", "pgvector/pgvector:pg12"),
    "pgvector-pg15-b14": _from("pgvector-pg18", "pgvector/pgvector:pg15"),
    "timescaledb-pg13": _from("timescaledb-pg16", "timescale/timescaledb:latest-pg13"),
    "emqx-5.1-b14": _from("emqx-b9", "emqx/emqx:5.1.6"),
    "emqx-5.2": _from("emqx-b9", "emqx/emqx:5.2.1"),
    "solr-9.4-b14": _from("solr-8", "solr:9.4"),
    "solr-9.8": _from("solr-8", "solr:9.8"),
    "kong-3.5": _from("kong-3.4", "kong:3.5"),
    "kong-3.9": _from("kong-3.4", "kong:3.9"),
    "consul-1.14-b14": _from("consul-1.15", "hashicorp/consul:1.14"),
    "consul-1.17": _from("consul-1.15", "hashicorp/consul:1.17"),
    "gitea-1.19-b14": _from("gitea-1.21", "gitea/gitea:1.19"),
    "gitea-1.20": _from("gitea-1.21", "gitea/gitea:1.20"),
    "forgejo-8": _from("forgejo-9", "codeberg.org/forgejo/forgejo:8"),
    "grafana-9.5-b14": _from("grafana-10.4", "grafana/grafana:9.5.21"),
    "grafana-10.0": _from("grafana-10.4", "grafana/grafana:10.0.13"),
    "wordpress-5.8-b14": _from("wordpress-6.4", "wordpress:5.8"),
    "wordpress-6.1-b14": _from("wordpress-6.4", "wordpress:6.1"),
    # reserves
    "httpd-2.4.55": _from("httpd-2.4.54", "httpd:2.4.55"),
    "httpd-2.4.56": _from("httpd-2.4.54", "httpd:2.4.56"),
    "mariadb-10.7-b14": _from("mariadb-10.6", "mariadb:10.7"),
    "mysql-9.3-b14": _from("percona-8.0", "mysql:9.3"),
    "emqx-5.4-b14": _from("emqx-b9", "emqx/emqx:5.4.1"),
    "solr-9.5-b14": _from("solr-8", "solr:9.5"),
    "consul-1.20-b14": _from("consul-1.15", "hashicorp/consul:1.20"),
    "grafana-11.6-b14": _from("grafana-10.4", "grafana/grafana:11.6.0"),
    "httpd-2.4.58": _from("httpd-2.4.54", "httpd:2.4.58"),
    "httpd-2.4.59-b14": _from("httpd-2.4.54", "httpd:2.4.59"),
    "httpd-2.4.61": _from("httpd-2.4.54", "httpd:2.4.61"),
}
BATCH14_ORDER = [
    "nginx-1.25-b14", "mariadb-10.10", "grafana-10.0", "pgvector-pg12", "emqx-5.2", "httpd-2.4.51",
    "mysql-9.0", "gitea-1.20", "kong-3.9", "solr-9.8", "caddy-2.7", "timescaledb-pg13",
    "consul-1.17", "wordpress-6.1-b14", "forgejo-8", "nginx-1.19", "mariadb-11.1", "emqx-5.1-b14",
    "httpd-2.4.63", "grafana-9.5-b14", "pgvector-pg15-b14", "kong-3.5", "consul-1.14-b14", "solr-9.4-b14",
    "mysql-8.2-b14", "gitea-1.19-b14", "wordpress-5.8-b14", "httpd-2.4.41-b14", "nginx-1.15", "mariadb-11.7",
]
BATCH14_RESERVES = [
    "httpd-2.4.55", "httpd-2.4.56", "mariadb-10.7-b14", "mysql-9.3-b14", "emqx-5.4-b14", "solr-9.5-b14",
    "consul-1.20-b14", "grafana-11.6-b14", "httpd-2.4.58", "httpd-2.4.59-b14", "httpd-2.4.61",
]
assert not set(BATCH14_RECIPES) & set(RECIPES), set(BATCH14_RECIPES) & set(RECIPES)
assert set(BATCH14_ORDER) | set(BATCH14_RESERVES) == set(BATCH14_RECIPES)
assert len(BATCH14_ORDER) == 30 and len(set(BATCH14_ORDER)) == 30
for _key, _recipe in BATCH14_RECIPES.items():
    RECIPES[_key] = {**_recipe, "egress_sink": True, "scenario_plan": BATCH14_PLAN_FILE, "plan_key": _key}
del _key, _recipe
BATCH14_COREUTILS: list[str] = []
