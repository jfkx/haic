# Own nginx configuration for a website

A site user can add their own nginx rules for the website and for each
subdomain, such as pretty URLs, redirects, headers or blocked paths. There
is no `.htaccess`, and no admin is needed.

## Where

```
web/
├── www/
│   ├── public/          document root of <site> and www.<site>
│   └── conf/nginx.conf  rules for <site> and www.<site>
└── shop/
    ├── public/          document root of shop.<site>
    └── conf/nginx.conf  rules for shop.<site>
```

The server checks for new or changed files **once a minute**. The result is
written next to the file, in `conf/nginx.conf.status`:

```
ok – applied 2026-12-05 12:03 (shop.example.cz)
```

```
error – not applied (2026-12-05 12:03)
line 4: "include" is not allowed (allowed: location, if, rewrite, ...)
The previous configuration of shop.example.cz stays active.
```

To go back to the default behaviour, delete `conf/nginx.conf`.

## What the file contains

It holds the inside of a `server { }` block, i.e. what you would put
between its braces. PHP, HTTPS, logs and the document root are set up
automatically, so don't add them.

By default, a request for a file that does not exist goes to `/index.php`.
If your file defines `location / { ... }`, it replaces that default.

### Allowed directives

`location`, `if`, `rewrite`, `return`, `set`, `break`, `try_files`,
`internal`, `index`, `error_page`, `add_header`, `expires`, `default_type`,
`charset`, `allow`, `deny`, `autoindex`.

Everything else is refused: `include`, `root`, `alias`, logs, `*_pass`,
`ssl_*`, and anything else that names a file or connects somewhere. These
could reach outside your site.

### Rules for paths

- An internal rewrite (flag `last`, `break` or none) may not use variables
  before the `?`. Put them in the query part:
  `rewrite ^/([a-z0-9-]+)/?$ /index.php?page=$1 last;`
  Redirects (`redirect`, `permanent`, or a target starting with `https://`)
  may use variables anywhere.
- `try_files` may use only `$uri` (and `$uri/`) before the `?`:
  `try_files $uri $uri/ /index.php?$query_string;`
- No `..` in rewrite targets, `try_files`, `error_page` or `index`.
- In `if`, a file test (`-f`, `-d`, `-e`, `-x`) may only check
  `$request_filename`.

## Example: a front controller with pretty URLs

```nginx
index index.php;

# /pension → /index.php?page=pension
location / {
    try_files $uri $uri/ @router;
}
location @router {
    rewrite ^/([a-z0-9-]+)/?$ /index.php?page=$1 last;
    return 404;
}

# partials are not public
location ^~ /inc/ { return 404; }

# old URLs
rewrite ^/old/(.*)$ /new/$1 permanent;

add_header X-Frame-Options SAMEORIGIN always;
location ~* \.(css|js|png|jpg|svg|woff2)$ { expires 30d; }
```

## Security headers

Every site sends these headers by default. `Strict-Transport-Security` is
only sent over HTTPS.

```
Strict-Transport-Security: max-age=15552000
X-Content-Type-Options: nosniff
X-Frame-Options: SAMEORIGIN
Referrer-Policy: strict-origin-when-cross-origin
```

To change one of them, set it with `add_header` at the top level of your
file, i.e. not inside a `location`. Your value then replaces the default,
for example `add_header X-Frame-Options DENY always;`.

**nginx caveat:** a `location` that has its own `add_header` drops *all*
top-level headers for that location, including the defaults. If you add a
header inside a `location`, repeat the security headers there too.

Regular expressions that contain `{` or `}` must be quoted:
`location ~ "^/[a-z]{2}/"`.
