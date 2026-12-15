const { verify } = require("../lib/card");
const { OAuth2Client } = require("google-auth-library");
const { randomBytes, createHash } = require("node:crypto");
const google = new OAuth2Client();
const env = process.env;
const hash = (x) => createHash("sha256").update(x).digest("hex");
async function rpc(name, args) {
  const key = env.SUPABASE_SERVICE_ROLE_KEY;
  const headers = { apikey: key, "Content-Type": "application/json" };
  if (key.startsWith("ey")) headers.Authorization = "Bearer " + key;
  const r = await fetch(env.SUPABASE_URL + "/rest/v1/rpc/roll_" + name, {
    method: "POST",
    headers,
    body: JSON.stringify(args),
    signal: AbortSignal.timeout(6000),
  });
  if (!r.ok) throw Error("db");
  return r.json();
}
module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "private, no-store");
  res.setHeader("Referrer-Policy", "strict-origin");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  const page = (title, body = "", status = 200) => {
    res.statusCode = status;
    res.end(`<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Class attendance</title>
 <style>body{background:#eff5f2;color:#123c36;font:18px/1.5 system-ui;margin:10vh auto;padding:24px;max-width:420px}main{border-top:5px solid #177960;padding:25px 0}b{letter-spacing:2px;font-size:13px}h1{line-height:1.1}</style><main><b>CLASS ATTENDANCE</b><h1>${title}</h1>${body}</main>`);
  };
  const invalid = () =>
    page(
      "Tap the card again",
      "This scan is invalid or has already been used.",
      400,
    );
  try {
    const url = new URL(req.url, "https://localhost");
    const token = (req.headers.cookie || "").match(
      /(?:^|; )__Host-roll=([a-f0-9]{64})(?:;|$)/,
    )?.[1];
    const id = env.GOOGLE_CLIENT_ID;
    if (req.method === "GET" && url.pathname === "/api/checkin" && !url.search)
      return invalid();
    if (!/^[\w-]+\.apps\.googleusercontent\.com$/.test(id)) throw Error();
    if (req.method === "POST") {
      if (
        !token ||
        req.headers.origin !== env.APP_ORIGIN ||
        req.headers["content-type"] !== "application/json" ||
        typeof req.body?.credential !== "string"
      )
        return invalid();
      let user;
      try {
        user = (
          await google.verifyIdToken({
            idToken: req.body.credential,
            audience: id,
          })
        ).getPayload();
      } catch {
        return invalid();
      }
      if (
        user.nonce !== hash("google" + token) ||
        user.email_verified !== true ||
        !user.email ||
        !user.sub ||
        (!user.hd && !user.email.endsWith("@gmail.com"))
      )
        return invalid();
      const result = await rpc("finish", {
        claim: hash(token),
        student: user.email.toLowerCase(),
      });
      res.setHeader(
        "Set-Cookie",
        "__Host-roll=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
      );
      const messages = {
        saved: "You’re checked in.",
        already: "Already checked in.",
        denied: "Account missing from the class list. Ask your teacher.",
        expired: "Time ran out. Tap again.",
      };
      if (!Object.hasOwn(messages, result)) throw Error();
      return page(messages[result]);
    }
    if (req.method !== "GET") return invalid();
    if (url.search === "?signin" && token) {
      return page(
        "Confirm attendance",
        `<p>Choose your school Google account within 90 seconds.</p><div id="button"></div><p id="help">If the button doesn’t load, open in Safari or Chrome and tap again.</p>
 <script>function start(){
 google.accounts.id.initialize({client_id:"${id}",nonce:"${hash("google" + token)}",callback:async({credential})=>{
 document.querySelector('main').textContent='Checking…'
 try{const r=await fetch('/api/checkin',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({credential})})
 document.open();document.write(await r.text());document.close()}catch{location.reload()}
 }})
 google.accounts.id.renderButton(document.getElementById('button'),{theme:'outline',size:'large'})
 }</script><script src="https://accounts.google.com/gsi/client" async onload="start()"></script>`,
      );
    }
    const scan = verify(url.searchParams, env.TAG_AES_KEY_HEX);
    if (!scan) return invalid();
    const secret = randomBytes(32).toString("hex");
    const result = await rpc("start", { ...scan, claim: hash(secret) });
    if (result === "closed")
      return page(
        "Attendance is closed.",
        "Ask your teacher when to tap again.",
      );
    if (result !== "ready") return invalid();
    res.setHeader(
      "Set-Cookie",
      "__Host-roll=" +
        secret +
        "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=90",
    );
    res.writeHead(303, { Location: "/api/checkin?signin" });
    res.end();
  } catch {
    page("Check-in unavailable", "Please ask your teacher for help.", 503);
  }
};
