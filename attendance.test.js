const test = require("node:test"),
  assert = require("node:assert/strict");
const { PGlite } = require("@electric-sql/pglite");
const { verify } = require("./lib/card");
const key = "000102030405060708090a0b0c0d0e0f",
  p = "ebfc61fa8077a129bbec8e6eef0abd66",
  m = "af97ac7f62149a2f";
const scan = (s, k = key) => verify(new URLSearchParams(s), k);
test("Arx reference vectors and rejection", () => {
  for (const q of [
    "e=" + p + m,
    "picc_data=" + p + "&cmac=" + m,
    "e=" + p + key + "17cde5e5fd1d1c0a",
    "picc_data=" + p + "&enc=" + key + "&cmac=367d1cfd135dd390",
  ])
    assert.deepEqual(scan(q), { card: "04112233445566", reading: 66051 });
  for (const q of [
    "e=" + p + m + "&email=x",
    "e=" + p + m + "&e=x",
    "e=" + p + m.slice(0, -1) + "0",
    "",
  ])
    assert.equal(scan(q), undefined);
  assert.equal(scan("e=" + p + m, "1".repeat(32)), undefined);
});
test("Postgres permissions, replay, roster and timing", async () => {
  const db = new PGlite();
  try {
    await db.exec(
      "create role anon;create role authenticated;create role service_role;",
    );
    await db.exec(require("fs").readFileSync(__dirname + "/setup.sql", "utf8"));
    const call = async (sql) =>
      (await db.query("select " + sql + " as value")).rows[0].value;
    const start = (n, t) =>
      call("roll_start('04112233445566'," + n + ",'" + t + "')");
    const finish = (t, email = "a@example.org") =>
      call("roll_finish('" + t + "','" + email + "')");
    assert.equal(await start(1, "x"), "invalid");
    await db.exec(
      "insert into roll_cards(uid) values('04112233445566');insert into roll_people values('a@example.org','Test');set role anon",
    );
    await assert.rejects(start(1, "x"), /permission denied/);
    await db.exec("set role service_role");
    assert.equal(await start(1, "x"), "closed");
    await db.exec(
      "reset role;insert into roll_classes(starts,ends) values(now()-interval '1 minute',now()+interval '5 minutes');set role service_role",
    );
    assert.equal(await start(1, "x"), "invalid");
    assert.deepEqual(await Promise.all([start(2, "y"), start(2, "z")]), [
      "ready",
      "invalid",
    ]);
    assert.equal(await finish("y"), "saved");
    assert.equal(await finish("y"), "expired");
    await start(3, "a");
    assert.equal(await finish("a", "b@example.org"), "denied");
    await start(4, "b");
    assert.equal(await finish("b"), "already");
    await start(5, "c");
    await db.exec(
      "reset role;update roll_tickets set expires=now()-interval '1 minute'",
    );
    assert.equal(await finish("c"), "expired");
    assert.equal(await call("(select count(*) from roll_log)"), 1);
  } finally {
    await db.close();
  }
});
test("mocked Google and Supabase handoff", async (t) => {
  const handler = require("./api/checkin");
  Object.assign(process.env, {
    GOOGLE_CLIENT_ID: "demo.apps.googleusercontent.com",
    APP_ORIGIN: "https://example.org",
    TAG_AES_KEY_HEX: key,
    SUPABASE_SERVICE_ROLE_KEY: "fake",
  });
  const calls = [];
  t.mock.method(global, "fetch", async (url, opts) => {
    calls.push(JSON.parse(opts.body));
    return {
      ok: true,
      json: async () => (url.endsWith("start") ? "ready" : "saved"),
    };
  });
  const send = async (q, headers = {}, body) => {
    const res = {
      setHeader(k, v) {
        this[k] = v;
      },
      writeHead(n, h) {
        this.statusCode = n;
        Object.assign(this, h);
      },
      end(s) {
        this.html = s;
      },
    };
    await handler(
      { url: "/api/checkin" + q, headers, method: body ? "POST" : "GET", body },
      res,
    );
    return res;
  };
  const first = await send("?e=" + p + m);
  assert.equal(first.statusCode, 303);
  const cookie = first["Set-Cookie"].split(";")[0];
  const page = await send("?signin", { cookie });
  const nonce = page.html.match(/nonce:"(\w+)"/)[1];
  const headers = {
    cookie,
    origin: "https://example.org",
    "content-type": "application/json",
  };
  const body = { credential: "fake", email: "fake@example.org" };
  let user = {
    nonce: "wrong",
    email_verified: true,
    email: "student@example.org",
    sub: "1",
    hd: "example.org",
  };
  t.mock.method(
    require("google-auth-library").OAuth2Client.prototype,
    "verifyIdToken",
    async () => ({ getPayload: () => user }),
  );
  assert.equal((await send("", headers, body)).statusCode, 400);
  user.nonce = nonce;
  assert.equal(
    (await send("", { ...headers, origin: "https://wrong.example" }, body))
      .statusCode,
    400,
  );
  assert.match((await send("", headers, body)).html, /checked in/);
  assert.deepEqual(calls[1], { claim: calls[0].claim, student: user.email });
});

test("Arx trial notice permits only a single empty marker with a valid MAC", () => {
  const flag = "_____TRIAL_VERSION______NOT_FOR_PRODUCTION_____";
  const data = "&picc_data=" + p + "&enc=" + key + "&cmac=367d1cfd135dd390";
  assert.deepEqual(scan(flag + data), {
    card: "04112233445566",
    reading: 66051,
  });
  for (const q of [
    flag + "=x" + data,
    flag + "X" + data,
    flag + "&" + flag + data,
    flag + data + "&email=x",
    flag + data.slice(0, -1) + "1",
    flag + "&e=" + p + m,
  ])
    assert.equal(scan(q), undefined);
});

test("NFC Developer App legacy key derivation matches independent Python vector", () => {
  const base =
    "picc_data=68ce0eac90caa2143eeaa827f968b685&enc=" +
    key +
    "&cmac=2042b8634f16a97b";
  const q = "_____TRIAL_VERSION______NOT_FOR_PRODUCTION_____&" + base;
  assert.deepEqual(scan(q), { card: "04112233445566", reading: 66051 });
  assert.equal(scan(q.slice(0, -1) + "0"), undefined);
  assert.equal(scan(q, "1".repeat(32)), undefined);
  assert.equal(scan(base), undefined);
});
