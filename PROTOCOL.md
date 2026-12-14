# SmartCaptcha invisible mode — protocol notes

Everything below was recovered from `service.har` and the live bundles
`smartcaptcha.yandexcloud.net/backend.98fa9f06cb479987.js` (widget logic) and
`smartcaptcha.yandexcloud.net/captchapgrd` (PGreed fingerprint, v6.3.1).

## Endpoints

| Purpose | Request |
|---|---|
| task / submit | `POST https://smartcaptcha.yandexcloud.net/check?host=<host>&sitekey=<key>&href=<url-encoded page>` |
| backend page | `GET https://smartcaptcha.yandexcloud.net/backend.<hash>.html?sitekey=…` |
| widget | `GET https://smartcaptcha.yandexcloud.net/captcha.js` |
| fingerprint lib | `GET https://smartcaptcha.yandexcloud.net/captchapgrd` |

Body is `text/plain;charset=UTF-8`, pairs joined with `&`, values encoded with
`encodeURIComponent`.

## Step 1 — task

```
POST …/check?host=cafe-fishka.ru&sitekey=ysc1_…&href=https%3A%2F%2Fcafe-fishka.ru%2F
sitekey=ysc1_…
```

```json
{
  "status": "failed",
  "unique_key": "9756546763151769990",
  "captcha": {
    "key": "<1024 hex>_<uuid-like>_2/1794651317/<32 hex>_<32 hex>",
    "type": "checkbox",
    "d": "",
    "k": ""
  },
  "pow": {
    "prefix": "743D313739343635313331373B703D39316266616236652D…",
    "complexity": 10
  }
}
```

`captcha.key` layout:

```
<512-byte encrypted session blob, hex>
  _ <session uuid>
  _ <attempt>/<task issued at>/<task id>
  _ <32 hex>
```

The leading number before the first `/` grows on every submission (2 → 4 …).
`unique_key` is *not* sent back by the widget and is only informational.

## Step 2 — proof of work

`prefix` is hex of an ASCII string:

```
t=1794651317;p=91bfab6e-3ad49312-671ff28e-a2b4733;c=10;d=0AA7907E4BA0A66EA8FD7CB35A52D03F;
```

The validator (embedded in the backend bundle) is a standard `hashcash`-style
check:

* nonce length between 8 and 32 bytes;
* first 8 bytes = unix time in **milliseconds**, big endian;
* `|now − nonce.timestamp| ≤ 60 s` (server side);
* `sha256(prefix_bytes ‖ nonce)` has at least `complexity` leading zero bits;
* nonce is not a replay (server keeps rotating Bloom filters).

`pdata` = `base64(JSON({"powNonce": hex, "powCalcTime": ms, "powPrefix": prefix}))`
(no spaces — JS `JSON.stringify`).

## Step 3 — `rdata` (PGreed fingerprint)

`PGreed.safeGet()` returns an object of ~100 measured fields:

```
a1..a9 b1..b9 c1..c9 d1..d9 e1..e9 f1..f9 g1..g9 h1..h9 i1..i6
z1 z2 y2 y3 y6 y8 x4 z3..z9 y1 y4 y5 y7 y9 y10 x1 x2 x3 x5
v pgrdt pgrd
```

The whole object is `JSON.stringify`-ed, then `btoa`. Every field except
`v`/`pgrd`/`pgrdt`-plain is a pair:

```
"<base64 ciphertext>;<field index>"
```

Indices are assigned sequentially in object-key order: `a1=0 … i6=76, z1=77,
z2=78, y2=79, …, pgrdt=101`.

### Field cipher

Custom ChaCha: same quarter-round and 16-bit word layout, but

* fixed 16-word initial state (not `"expand 32-byte k"`):

  ```
  1868719733 1935892852 1696622450 1701143585
  1619873276 3821723123 3404663977 1042053282
  724060814  303469071  2715807040 89914004
  <counter>  344738823  521800798  3887828770
  ```

  (build `SPEC_A`; the newer `SPEC_B` rotates words 4–11 and 13–15 — see
  "Rotating builds" below)

* **18** double rounds (the bundle splits them 7 + 9 + 2),
* final `state[i] += initial[i]`,
* plaintext is expanded to UTF-16LE, XOR-ed byte-by-byte with the 64-byte
  keystream,
* `base64(...) + ";" + counter`.

Because the key material is static, the cipher is reversible: the bundled
profile was decrypted field by field and is re-encrypted on each submission
with a fresh `pgrdt`.

#### Rotating builds

`captchapgrd` is served in **more than one variant at the same time** during a
rollout, and each variant carries its own state table, round count and `pgrd`
blob. Both are accepted by the backend simultaneously, so a client that speaks
either keeps working. Two builds are known:

| spec | `captchapgrd` md5 | state words 4–15 | rounds | `pgrd` |
|---|---|---|---|---|
| `SPEC_A` | `ab2ae0bd…` | `1619873276 … 3887828770` | 18 (7+9+2) | `9JlbyT…` |
| `SPEC_B` | `089a71cb…` | `4040270657 … 1910102532` | 13 (5+3+5 / 6+4+3 / 10+3) | `hjfsED…` |

Words 0–3 never changed; word 12 is the counter slot. Selection:

```python
from yandexcaptcha import SPEC_A, SPEC_B, Profile, solve

await solve(URL, proxy=PROXY, profile=Profile.reference(SPEC_B))
```

`Profile.from_rdata()` detects the build by decrypting a few fields and keeping
the parameter set that yields printable text, so captures from either variant
decode correctly. When a new build appears, add a `CipherSpec` with its state,
round count and blob to `SPECS` in `yandexcaptcha/cipher.py`; nothing else
changes.

Decrypted reference capture (Chrome/Linux/ru-RU):

```
a1 ru-RU        a2 Google Inc.   a3 20030107     a4 ru-RU        a5 Gecko
c1 114          c2 1680x1050     c3 1680x1050    c6 24           c8 4
d2 13           d7 -180          d8 0.false.false
z1 d41d8cd98f00b204e9800998ecf8427e    z2 21ded937b4c2a73865c55a355224de48
pgrdt <unix seconds>                   v 6.3.1
```

`pgrd` is a static 164-byte blob baked into `captchapgrd` — it is version
specific, not session specific.

## Step 4 — submit

```
rdata=<b64>
key=<captcha.key>
pdata=<b64>
picasso=<b64 JSON of two canvas reports>
sitekey=<key>
lang=ru
test=false
webview=false
tdata=<b64 JSON of pointer/click/keyboard telemetry>
```

* `picasso` entries look like
  `{"seed":928,"rounds":5,"width":300,"height":300,"fontSizeFactor":1.5,"maxShadowBlur":50,"result":"<md5>","calcTime":35}`.
  Seeds are chosen client-side (`Math.random()*1000`), so the server cannot
  verify the pixel result — it is a cost/consistency signal only.
* `tdata` is empty in a normal invisible pass:
  `{"pointerPositions":[],"clickPositions":[],"keyboard":{"total":0,"copy":0,"paste":0}}`.
* Observed gates: valid PoW, decryptable + structurally complete `rdata` with a
  fresh `pgrdt`, and a browser-like `User-Agent`. Sending `picasso`/`tdata`
  empty still passes; sending a `curl` UA or a stale/absent `rdata` escalates to
  an image challenge.

## Step 5 — result

```json
{"status":"ok","spravka":"dD0xNzk0NjUxNTk1O2k9…"}
```

`spravka` is either plain `t=…;i=…;D=…;u=…;h=…` or base64 of the same string:

| field | meaning |
|---|---|
| `t` | issue time (unix) |
| `i` | client IP as seen by Yandex |
| `D` | signature over the above |
| `u` | microsecond timestamp / nonce |
| `h` | token hash |

That string is the value passed to `onSuccess` and validated server-side via
`POST https://smartcaptcha.yandexcloud.net/validate?secret=<server key>&token=<spravka>&ip=<client ip>`.

## Verification against a live backend

`cafe-fishka.ru` redeems the token through
`POST /api/account/sendLoginCode` with `{"phone": …, "recaptchaToken": …}`.
Observed matrix:

| input | site response |
|---|---|
| fresh token, phone not throttled | `200 {"token":"<JWT>"}` |
| fresh token, phone throttled | `422 {"errors":{"phone":["Код авторизации уже был отправлен…"]}}` |
| corrupted token | `422 {"errors":{"phone":[…],"recaptchaToken":["Fail!"]}}` |
| replayed token | `422 … "recaptchaToken":["Fail!"]` |
| token from another sitekey | `422 … "recaptchaToken":["Fail!"]` |

The captcha verdict is therefore strictly: `recaptchaToken` absent from the
error object = accepted. Rate limiting and single use are site-side, not
token-side.

## Escalation

```
{"status":"failed","captcha":{"type":"silhouette","key":"…","voice":"…"},"unique_key":"…"}
```

`type` moves from `checkbox` to `silhouette`/`image` when the score is poor.
The widget would then render the puzzle. In that state the `captcha.key` keeps
the original task segment (`/<issued>/<task id>`) and increments the attempt
counter. A solver should treat it as a hard stop for the current IP/session
(`ChallengeRequiredError` in this library).
