const c = require("node:crypto");
const hex = (s) => Buffer.from(s, "hex");
const join = Buffer.concat;
const h = (k, m) => c.createHmac("sha256", k).update(m).digest();
const first = (b) => b.subarray(0, 16);
function cmac(k, m) {
  const aes = (b) =>
    c.createCipheriv("aes-128-ecb", k, null).setAutoPadding(false).update(b);
  const xor = (a, b) => a.map((v, i) => v ^ b[i]);
  const twice = (b) =>
    b.map((x, i) => (x << 1) ^ (i === 15 ? (b[0] >> 7) * 135 : b[i + 1] >> 7));
  let state = Buffer.alloc(16),
    sub = twice(aes(state));
  while (m.length > 16) {
    state = aes(xor(state, m));
    m = m.subarray(16);
  }
  if (m.length < 16) {
    m = first(join([m, Buffer.from([128]), Buffer.alloc(16)]));
    sub = twice(sub);
  }
  return aes(xor(state, xor(sub, m)));
}
function verify(params, key) {
  if (!/^[a-f0-9]{32}$/i.test(key) || /^0+$/.test(key))
    throw Error("configuration");
  const bulk = params.has("e");
  const names = bulk ? ["e"] : ["picc_data", "enc", "cmac"];
  // Arx trial cards include a bare notice. Keep the same MAC and counter checks.
  const notice = "_____TRIAL_VERSION______NOT_FOR_PRODUCTION_____";
  if (!bulk && params.get(notice) === "") names.push(notice);
  for (const name of params.keys())
    if (!names.includes(name) || params.getAll(name).length !== 1) return;
  const raw = params.get("e") || "";
  const p = bulk ? raw.slice(0, 32) : params.get("picc_data");
  const mac = bulk ? raw.slice(-16) : params.get("cmac");
  const enc = (bulk ? raw.slice(32, -16) : params.get("enc")) || "";
  if (
    (bulk && raw.length < 48) ||
    !(
      /^[a-f0-9]{32}$/i.test(p) &&
      /^[a-f0-9]{16}$/i.test(mac) &&
      /^(?:[a-f0-9]{32}){0,12}$/i.test(enc)
    )
  )
    return;
  const master = hex(key);
  const meta = first(h(master, "PICCDataKey"));
  const data = c
    .createDecipheriv("aes-128-cbc", meta, Buffer.alloc(16))
    .setAutoPadding(false)
    .update(hex(p));
  const uid = data.subarray(1, 8);
  const file = cmac(
    first(h(master, "SlotMasterKey\x02")),
    join([Buffer.from([1]), first(h(h(master, "DivBaseKey"), uid))]),
  );
  const session = cmac(file, join([hex("3cc300010080"), data.subarray(1, 11)]));
  const expected = cmac(
    session,
    Buffer.from(enc.toUpperCase() + (enc && !bulk ? "&cmac=" : "")),
  ).filter((_, i) => i % 2);
  if (c.timingSafeEqual(expected, hex(mac)) && data[0] === 199)
    return {
      card: uid.toString("hex").toUpperCase(),
      reading: data.readUIntLE(8, 3),
    };
}
module.exports = { verify, cmac };
