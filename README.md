# CPEE Auth

Login with username, password + TOTP code (authenticator app), and a backend for nginx'
[auth_request](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html)
module.

## Users

One subdirectory per user in `server/users/` (option `:users_dir:`), each
containing a `user.json`:

```json
{
  "username": "etm",
  "password": "scrypt$16384$8$5$...",
  "totp": "4W3P5IBTHVTRHPTMFZSP5MNLNC4DW46R",
  "role": "admin"
}
```

`username` has to match the directory name, `password` is a salted scrypt hash
(users without one can not log in), `totp` is the base32 2fa key
(SHA1, 6 digits, 30s), `role` an arbitrary string. Users with `"acknowledged":
false` can not log in (a missing attribute counts as acknowledged).

Users either register themselves (see below), or are created by hand with a
fresh key. The qr code has to be scanned with an authenticator app. It is shown
in terminals that support the kitty graphics protocol (e.g. ghostty, also through
ssh), for others the uri is printed too (`qrencode -t ansiutf8 'otpauth://...'`):

```bash
cpee-auth user server etm admin
```

It asks for the password (12 to 200 characters). To set only the password of an
existing user, and keep its key:

```bash
cpee-auth password server etm
```

Deleting a user's directory, or replacing its password or `totp` key, invalidates
all of its sessions immediately. Changing the role takes effect on the next request.

## Invitations

Registration needs an invitation code. They are managed with the CEWebS service
`cewebs-cpee-auth-invitations`, which works directly with the files described below,
or by users with the role `admin` through the resource `/invitations` (see below). A
code is valid for 1-365 days, and has a role for the users that register with it. Both
can not be changed later. It can be used by any number of users until it expires or is
deleted.

There is one file per code in `server/invitations/` (option `:invitations_dir:`).
The files of expired codes are removed once an hour (`:expire_frequency:`). The code
stays in the `user.json` of the users that registered with it (`invitation`).

## UI

The pages are static html, the backend only returns status codes and data.
Deploy them to a directory served by nginx:

```bash
cpee-auth cpui /srv/www/auth-ui
```

This copies `ui/` and installs the browser build of the npm package
[qrcode](https://www.npmjs.com/package/qrcode) as `js/libs/qrcode.min.js`
(needs `npm`). The defaults are `qrcode` `1.4.4` `build/qrcode.min.js`, the last
version that contains a browser build. Change them with `--qrcode-package`,
`--qrcode-version`, `--qrcode-file`, and pass further npm options (e.g. a
registry) with `--npm-options "..."`. Running `cpui` on an existing directory
updates it, but keeps `js/config.js`.

The file names are fixed:

* `login.html?redirect=/some/path` - everything after `redirect=` is taken raw,
  so nginx' (not urlencoded) `$request_uri` can be passed directly.
* `register.html?invitation=...` - the parameter is optional.
* `confirm.html?user=...&token=...` - the link in the confirmation mail.
* `js/config.js` - `auth_backend`, the url of the backend, relative to the ui
  dir (default `../`) or absolute.

All pages need `/js_libs/` (jquery, `uidash.css`, `uidash_util.js`,
`uidash_dialogue.*`) and `/global_ui/ui.css` (colors, logo) on the same host.

Where the ui dir is served is configured in the backend with `:ui:`, which is
used for the confirmation link in the mail.

## Resources

* `GET /` - the auth_request target. Checks the session cookie. Returns `200`
  with `X-User`, `X-Role` and `X-Name` headers, `401` if not logged in, or `403` if the
  request carries a `X-Required-Role: role1, role2` header and the user's role
  is none of them. `X-Name` is first and last name, urlencoded (utf-8), and missing for
  users without a name. Pages can ask for it as well: `fetch('/auth/')`, then
  `decodeURIComponent(res.headers.get('X-Name') || '')`.
* `POST /login` - `username`, `password`, `code`, optional `redirect`. Sets the
  session cookie and returns the redirect target (only local paths, else
  `:default_redirect:`). `401` for wrong username/password/code, `429` after
  `:max_failures:` (5) failures within `:lockout_time:` (300s). Every code can
  only be used once.
* `GET /logout?redirect=/some/path` - ends this session (a copy of the cookie does not
  work any longer, other sessions of the user do), deletes the cookie, redirects.
* `POST /register` - `firstname`, `lastname`, optional `organisation`, optional `user-id`
  (only stored, not for logging in), `email`, `invitation`. The
  (lowercased) email address becomes the username. Writes `user.json` with a
  fresh 2fa key, the role of the invitation, `"acknowledged": false` and a one-time
  `token`, and mails a link to `confirm.html` to the address. `400` with reason
  `invitation`, `fields` or `email` for invalid input. The password is only set when
  confirming, so that nobody can choose it for somebody else's address. A
  registration can be repeated, e.g. when the mail or the 2fa key got lost, but only
  once per `:mail_interval:` (2 days) after the last mail (`mailed`), else `429`.
  For acknowledged users the new data is kept in `renewal`, and the old password and
  key work until the new link is confirmed. Their role stays the same. `409` if the
  user was blocked by hand (`"acknowledged": false`, but no `token`), or has the role
  `admin` (access to the mailbox must not be enough to take over the account, use
  `cpee-auth password` or `cpee-auth user` instead), `502` if the mail could not be sent.
* `GET /confirm?user=...&token=...` - only checks the link (`200`, `404`).
  `confirm.html` then asks for the password, mail scanners that prefetch links do not
  use up the link.
* `POST /confirm` - `user`, `token`, `password`. Sets the password and `"acknowledged":
  true`, deletes the token, and returns `username`, `firstname`, `lastname`, `secret` and
  the otpauth `uri` as json, for the QR code. Works only once. `404` for an invalid link,
  `400` with reason `password` if it does not have 12 to 200 characters (the link stays
  valid).
* `GET /invitations` - json list of all invitations. This and the following only
  with the session of an `admin`, else `401` or `403`. The header `X-Default-Role`
  contains `:default_role:`.
* `POST /invitations` - `days` (1-365), optional `role` (characters, digits, `_`,
  `-`, default `:default_role:`), adds one that is valid that long.
* `DELETE /invitations/CODE`

Sessions are HMAC-signed cookies (`username:expires:signature`), so they survive
restarts. Only the signatures of sessions that logged out are stored, in `revoked` in the
`user.json`, until they would have expired. The signing secret is generated into `server/auth.secret`
(option `:secret_file:`) on first use.

## Options (server/auth.conf)

* `:port:` - 9345, listens on 127.0.0.1 only.
* `:users_dir:` - `server/users`.
* `:invitations_dir:` - `server/invitations`.
* `:expire_frequency:` - 3600 (one hour), seconds between removing expired invitations,
  unconfirmed users and failed logins older than `:lockout_time:`.
* `:confirm_lifetime:` - 172800 (2 days), users that did not confirm their registration
  are removed that many seconds after the last mail. Should not be shorter than
  `:mail_interval:`, as removed users can register again immediately. Users blocked by hand
  (`"acknowledged": false`, but no `token`) are kept. For users that registered again
  only the `renewal` is removed.
* `:cookie_name:` - `cpee_auth`.
* `:cookie_secure:` - `true`. Set to false only for testing over plain http.
* `:cookie_domain:` - unset. Set to share a login across subdomains.
* `:session_lifetime:` - 43200 (12h).
* `:default_redirect:` - `/`.
* `:default_role:` - `user`, suggested role for new invitations, i.e. of the users that
  register with them.
* `:issuer:` - `cpee-auth`, the name shown in authenticator apps.
* `:ui:` - external url of the ui dir, e.g. `https://example.org/auth/ui/`,
  used for the link in the confirmation mail. Default
  `http://localhost/auth/ui/`.
* `:mail_from:` - `cpee-auth <noreply@localhost>`.
* `:mail_reply_to:` - unset. Address for replies, if they should not go to
  `:mail_from:`.
* `:mail_interval:` - 172800 (2 days, also mentioned in `register.html`), seconds until another registration mail to the
  same address is allowed.
* `:smtp:` - `:host:`, `:port:` (587), `:user:`, `:password:`, `:starttls:`
  (default: when offered, `true`: required), `:tls:`. If unset, mails are only written to the log.

## nginx

```nginx
# the auth check, internal only
location = /_auth {
  internal;
  proxy_pass http://127.0.0.1:9345/;
  proxy_pass_request_body off;
  proxy_set_header Content-Length "";
  proxy_set_header Accept "*/*";
}
# optional: one such location per set of required roles
location = /_auth_admin {
  internal;
  proxy_pass http://127.0.0.1:9345/;
  proxy_pass_request_body off;
  proxy_set_header Content-Length "";
  proxy_set_header Accept "*/*";
  proxy_set_header X-Required-Role "admin";
}

# backend: login, logout, register, confirm
location /auth/ {
  proxy_pass http://127.0.0.1:9345/;
}
# the pages, deployed with cpee-auth cpui (js/config.js: auth_backend = '../')
location /auth/ui/ {
  alias /srv/www/auth-ui/;
  # against clickjacking, only pages of the same host may show them in a frame
  add_header Content-Security-Policy "frame-ancestors 'self'" always;
  add_header X-Frame-Options SAMEORIGIN always;
}
location @login {
  return 302 /auth/ui/login.html?redirect=$request_uri;
}

location / {
  auth_request /_auth;
  auth_request_set $auth_user $upstream_http_x_user;
  auth_request_set $auth_role $upstream_http_x_role;
  auth_request_set $auth_name $upstream_http_x_name;
  error_page 401 = @login;

  proxy_set_header X-User $auth_user;
  proxy_set_header X-Role $auth_role;
  proxy_set_header X-Name $auth_name;
  proxy_pass http://backend;
}
location /admin/ {
  auth_request /_auth_admin;
  error_page 401 = @login;
  proxy_pass http://backend;
}
```

Note that `auth_request` runs after the rewrite phase, so a `return` in a
protected location is answered without any check.

## Run

```bash
./auth start      # or: -v start, for foreground
./auth stop
```
