const { JSDOM } = require("jsdom");
const fs = require("fs");
const BASE = process.env.VOULT_BASE || "http://127.0.0.1:8770";
const results = [];
const check = (name, ok, detail = "") => { results.push([name, ok]); console.log((ok ? "PASS " : "FAIL ") + name + (detail ? "  (" + detail + ")" : "")); };
const wait = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  const dom = await JSDOM.fromURL(BASE + "/", {
    runScripts: "dangerously", pretendToBeVisual: true,
    beforeParse(w) { w.fetch = (u, o) => fetch(new URL(u, BASE), o); w.TextEncoder = TextEncoder; },
  });
  const w = dom.window, d = w.document;
  const P = w.HTMLDialogElement.prototype;
  P.showModal = function () { this.open = true; };
  P.close = function () { this.open = false; };
  const $ = s => d.querySelector(s);
  const $$ = s => Array.from(d.querySelectorAll(s));
  const submit = el => el.dispatchEvent(new w.Event("submit", { cancelable: true, bubbles: true }));

  await wait(1000);
  check("landing page loads and config is fetched", !!$("#home") && !!$("#tabs") === true);
  check("landing page is visible before login", !$("#home").hidden && $("#app").hidden);

  // 1. Sign up through the dialog
  const email = `ui${Date.now()}@voult.test`;
  $$('[data-auth="signup"]')[0].click();
  $("#em").value = email; $("#pw").value = "password123";
  submit($("#af"));
  await wait(1500);
  check("sign-up opens the app", !$("#app").hidden);
  check("header shows the signed-in email", $("#who").textContent === email, $("#who").textContent);
  check("unverified banner is shown", $("#banner").textContent.includes("Confirm your email"));

  // 2. Confirm the email using the link the server printed (local development mode)
  const log = fs.readFileSync(process.env.SERVER_LOG || "/tmp/ui-server.log", "utf8");
  const links = [...log.matchAll(new RegExp(`verify_email for ${email.replace(/\./g, "\\.")}: \\S+#verify=([A-Za-z0-9_-]+)`, "g"))];
  check("confirmation link was issued for the new account", links.length > 0);
  const token = links.length ? links[links.length - 1][1] : "";
  await fetch(BASE + "/api/auth/verify", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token }) });

  // 3. Overview, test funds, balances
  $('[data-t="overview"]').click(); await wait(1200);
  const fund = $("#fund");
  check("test-funds button is present in test mode", !!fund && !fund.disabled);
  fund.click(); await wait(1000);
  check("balances update after test funds", $("#view").textContent.includes("250.00"), "USDT balance shown");

  // 4. Send to bank through the form
  $('[data-t="bank"]').click(); await wait(1200);
  check("banner clears after email confirmation", !$("#banner").textContent.includes("Confirm your email"));
  $("#b-acc").value = "0123456789"; $("#b-amt").value = "10"; $("#b-asset").value = "USDT";
  submit($('form[data-action="bank"]'));
  await wait(1500);
  const msg = $('form[data-action="bank"] [data-msg]').textContent;
  check("bank transfer submits and shows a reference", msg.includes("Submitted VLT-"), msg);

  // 5. History shows the transfer
  $('[data-t="history"]').click(); await wait(1200);
  check("history lists the transfer", $("#view").textContent.includes("Bank transfer to"));

  // 6. Validation errors come from the server and are shown, not hidden
  $('[data-t="bank"]').click(); await wait(1000);
  $("#b-acc").value = "123"; $("#b-amt").value = "5";
  submit($('form[data-action="bank"]')); await wait(1000);
  check("server validation error is shown to the user", $('form[data-action="bank"] [data-msg]').textContent.length > 0);

  // 7. Security tab offers two-factor setup
  $('[data-t="security"]').click(); await wait(1000);
  check("security tab offers two-factor setup", $("#view").textContent.includes("Two-factor sign-in"));

  // 8. Log out returns to the landing page
  $("#out").click(); await wait(800);
  check("log out returns to landing page", !$("#home").hidden && $("#app").hidden);

  const failed = results.filter(r => !r[1]).length;
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error("RUN ERROR", e); process.exit(2); });
