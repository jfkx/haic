"""haic-web conf-check (validator of site users' nginx configs) and rendering
of validated configs (dry run with HAIC_WEB_CONF_STORE)."""

import os
import subprocess
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parents[1] / "server" / "sbin" / "haic-web"

SAMPLE = r'''
# Site-specific configuration
index index.php;

set $robots "";
if ($host !~* ^(www\.)?example\.cz$) {
    set $robots "noindex, nofollow";
}
add_header X-Robots-Tag $robots always;

location = /robots.txt {
    default_type text/plain;
    if ($host !~* ^(www\.)?example\.cz$) {
        return 200 "User-agent: *\nDisallow: /\n";
    }
    return 200 "User-agent: *\nAllow: /\n";
}

location ^~ /pages/ { return 404; }
location ^~ /inc/ { return 404; }

location / {
    try_files $uri $uri/ @page_router;
}

location @page_router {
    rewrite ^/([a-z0-9-]+)/?$ /index.php?page=$1 last;
    return 404;
}

location ~ /\. {
    deny all;
}
'''


def check(text: str) -> subprocess.CompletedProcess:
    return subprocess.run([str(WEB), "conf-check"], input=text, capture_output=True, text=True)


def accepted(text: str) -> str:
    res = check(text)
    assert res.returncode == 0, res.stderr
    return res.stdout


def test_sample_is_accepted_and_canonical():
    out = accepted(SAMPLE)
    assert out.startswith("# haic: own-root-location\n# haic: own-index\n")
    assert "rewrite ^/([a-z0-9-]+)/?$ /index.php?page=$1 last;" in out
    assert 'if ($host !~* "^(www\\\\.)?example\\\\.cz$)" {' in out
    assert 'return 200 "User-agent: *\\nDisallow: /\\n";' in out
    assert "# Site-specific" not in out                     # comments dropped


def test_output_is_stable():
    once = accepted(SAMPLE)
    body = "".join(l + "\n" for l in once.splitlines() if not l.startswith("# haic:"))
    assert accepted(body) == once


@pytest.mark.parametrize(
    "text",
    [
        'add_header X "quote \\" and \\\\ backslash; {braces} #hash";',
        "return 200 'single \"quoted\"';",
        'location ~ "^/(?<lang>[a-z]{2})/(.*)$" { return 302 /$2?lang=$lang; }',
        "location /a { location /a/b { return 404; } }",
        "error_page 404 /404.html;",
        "error_page 500 502 = @down; location @down { return 503; }",
        "rewrite ^/old/(.*)$ /new/$1 permanent;",
        "rewrite ^/(.*)$ https://example.cz/$1 redirect;",
        "rewrite ^ $scheme://www.example.cz$request_uri;",
        "rewrite ^/shop/([0-9]+)$ /shop.php?id=$1&ref=$arg_ref last;",
        "try_files $uri $uri/ /index.php?$query_string;",
        "try_files ${uri}.html =404;",
        "location /x { internal; }",
        "expires 7d; charset utf-8; autoindex off; allow 10.0.0.0/8; deny all;",
        "if (!-f $request_filename) { rewrite ^ /index.php last; }",
        "",
        "# only a comment\n",
    ],
)
def test_accepted(text):
    out = accepted(text)
    body = "".join(l + "\n" for l in out.splitlines() if not l.startswith("# haic:"))
    assert accepted(body) == out


@pytest.mark.parametrize(
    "text, reason",
    [
        ("include /etc/nginx/php.conf;", '"include" is not allowed'),
        ("access_log /etc/cron.d/x;", '"access_log" is not allowed'),
        ("error_log /etc/cron.d/x;", '"error_log" is not allowed'),
        ("location / { alias /; }", '"alias" is not allowed'),
        ("root /etc;", '"root" is not allowed'),
        ("location ~ \\.php$ { fastcgi_pass unix:/run/php/haic-other.cz.sock; }", '"fastcgi_pass" is not allowed'),
        ("location / { proxy_pass http://127.0.0.1:3306; }", '"proxy_pass" is not allowed'),
        ("ssl_certificate_key /etc/shadow;", '"ssl_certificate_key" is not allowed'),
        ("load_module x.so;", '"load_module" is not allowed'),
        ("client_body_temp_path /etc;", '"client_body_temp_path" is not allowed'),
        ("if ($x) { root /; }", '"root" is not allowed'),
        ("location / { if ($x) { location /y { proxy_pass http://x; } } }", '"proxy_pass" is not allowed'),
        ("rewrite ^/x(.*)$ /$1 last;", "internal rewrite target"),
        ("rewrite ^ /$arg_file;", "internal rewrite target"),
        ("rewrite ^ /../../other/x break;", "internal rewrite target"),
        ("try_files $arg_f =404;", "try_files may use only $uri"),
        ("try_files /../x =404;", "try_files may use only $uri"),
        ("try_files $uri $http_x /index.php;", "try_files may use only $uri"),
        ("error_page 404 /$arg_x;", "error_page target"),
        ("index ../../x.php;", "index may not"),
        ("index $arg_x;", "index may not"),
        ("if (-f /etc/passwd) { return 200; }", "file tests"),
        ("if (-e $arg_x) { return 200; }", "file tests"),
        ("set $haic_sub x;", "invalid variable name"),
        ("location / { return 200;", "not closed"),
        ("return 200; }", 'unexpected "}"'),
        ("return 200", 'missing ";"'),
        ('return 200 "unterminated;', "unterminated"),
        ('return 200 "a"b;', "quoted string must be followed"),
        ("location { }", "location needs a path"),
        ("location !! /x { }", "unknown location modifier"),
        ("rewrite ^ /x weird;", "unknown rewrite flag"),
        ("location / { return 200; } }", 'unexpected "}"'),
        ("return 200 \x01;", "binary or control"),
        ("location /x return 200;", '"location" needs a { } block'),
        ("return 200 { }", '"return" cannot have a { } block'),
        ("add_header X;", "add_header needs"),
        ("autoindex yes;", "autoindex takes on or off"),
        ("internal x;", "takes no arguments"),
    ],
)
def test_rejected(text, reason):
    res = check(text)
    assert res.returncode == 2, (text, res.stdout)
    assert reason in res.stderr, res.stderr


def test_rejects_large_file():
    res = check("# x\n" * 20000)
    assert res.returncode == 2 and "larger than 64 KB" in res.stderr


def test_rejects_deep_nesting_and_many_directives():
    assert "nested too deep" in check("if ($a) { " * 10 + "}" * 10).stderr
    assert "too many directives" in check("expires 1d;\n" * 1001).stderr


def test_reports_line_numbers():
    res = check("expires 1d;\n\n\ninclude x;\n")
    assert res.stderr.startswith("line 4: ")


# ---------------------------------------------------------------- rendering

def render(store: Path, *args: str) -> str:
    env = {**os.environ, "HAIC_WEB_DRY_RUN": "1", "HAIC_WEB_CONF_STORE": str(store)}
    res = subprocess.run([str(WEB), "site-add", "example.cz", "8.4", "--cert", "example.cz", *args],
                         capture_output=True, text=True, env=env)
    assert res.returncode == 0, res.stderr
    return res.stdout.split("### vhost\n", 1)[1].split("### pool", 1)[0]


def test_render_includes_validated_configs(tmp_path):
    site = tmp_path / "example.cz"
    site.mkdir()
    (site / "www.conf").write_text(accepted("add_header X-Test yes;"))
    (site / "pl.conf").write_text(accepted(SAMPLE))
    (site / "Bad_Name.conf").write_text(accepted("expires 1d;"))
    out = render(tmp_path, "www.example.cz")
    main, rest = out.split("# Subdomains:", 1)
    assert f"include {site}/www.conf;" in main
    assert "location / {" in main and "\n    index index.php index.html;" in main  # www has neither
    regex, dedicated = rest.split("# web/pl with its own conf/nginx.conf", 1)
    assert f"include {site}" not in regex
    assert dedicated.count("server_name pl.example.cz;") == 2                   # HTTP + HTTPS
    assert "root /srv/www/example.cz/web/pl/public;" in dedicated
    assert f"include {site}/pl.conf;" in dedicated
    https = dedicated.split("listen 443", 1)[1]
    assert "location / {" not in https and "\n    index " not in https          # pl has its own
    assert "location ~ \\.php$ {" in https                                     # PHP stays managed
    assert https.index("include") < https.index("location ~ \\.php$")
    assert "Bad_Name" not in out


def test_render_without_subdomains_ignores_subdomain_configs(tmp_path):
    site = tmp_path / "example.cz"
    site.mkdir()
    (site / "www.conf").write_text(accepted("expires 1d;"))
    (site / "pl.conf").write_text(accepted("expires 1d;"))
    out = render(tmp_path, "--no-subdomains")
    assert f"include {site}/www.conf;" in out and "pl.example.cz" not in out


@pytest.mark.parametrize("args", [("conf-check", "x"), ("conf-sync", "x")])
def test_conf_actions_reject_arguments(args):
    res = subprocess.run([str(WEB), *args], capture_output=True, text=True, input="")
    assert res.returncode == 2


def test_security_headers(tmp_path):
    out = render(tmp_path, "www.example.cz")
    https = out.split("listen 443", 1)[1].split("server {", 1)[0]
    for h in ('add_header Strict-Transport-Security "max-age=15552000" always;',
              'add_header X-Content-Type-Options "nosniff" always;',
              'add_header X-Frame-Options "SAMEORIGIN" always;',
              'add_header Referrer-Policy "strict-origin-when-cross-origin" always;'):
        assert h in https


def test_no_hsts_without_tls():
    env = {**os.environ, "HAIC_WEB_DRY_RUN": "1"}
    out = subprocess.run([str(WEB), "site-add", "example.cz", "none"], capture_output=True, text=True, env=env).stdout
    assert "Strict-Transport-Security" not in out and 'X-Content-Type-Options "nosniff"' in out


def test_own_header_replaces_default(tmp_path):
    site = tmp_path / "example.cz"
    site.mkdir()
    (site / "www.conf").write_text(accepted(
        'add_header strict-transport-security "max-age=300" always;\n'
        'location /x { add_header X-Frame-Options DENY; }\n'))      # in a location: not a server header
    out = render(tmp_path)
    main = out.split("# Subdomains:", 1)[0].split("listen 443", 1)[1]
    assert "max-age=15552000" not in main                  # replaced by the user's (in the include)
    assert 'X-Frame-Options "SAMEORIGIN"' in main          # still ours at server level
    sub = out.split("# Subdomains:", 1)[1]
    assert "max-age=15552000" in sub                       # other blocks keep the default


def test_header_meta_and_name_check():
    out = accepted("add_header X-Test 1; location / { add_header X-Loc 1; }")
    assert "# haic: header x-test\n" in out and "x-loc" not in out
    assert check("add_header 'Bad Name' 1;").returncode == 2


def test_pool_disables_mail():
    env = {**os.environ, "HAIC_WEB_DRY_RUN": "1"}
    out = subprocess.run([str(WEB), "site-add", "example.cz", "8.4"], capture_output=True, text=True, env=env).stdout
    assert "php_admin_value[sendmail_path] = /bin/false" in out
