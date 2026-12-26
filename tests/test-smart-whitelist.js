const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("vm");
const { pathToFileURL } = require("node:url");

const ROOT = path.resolve(__dirname, "..");
const code = fs.readFileSync(path.join(ROOT, "scripts/po1-firewall-whitelist.js"), "utf8");

let store = {};
let notifications = [];
let doneResult = null;
let httpCalls = [];
let httpOpts = [];

function makeSandbox(arg, trigger, network, customResponder) {
  store = {};
  notifications = [];
  doneResult = null;
  httpCalls = [];
  httpOpts = [];

  return {
    $argument: arg,
    $trigger: trigger,
    $network: network || { v4: { primaryInterface: "pdp_ip0" } },
    $persistentStore: {
      read: (k) => (k in store ? store[k] : null),
      write: (v, k) => { store[k] = v; return true; }
    },
    $notification: {
      post: (t, s, b) => notifications.push({ t, s, b })
    },
    $httpClient: {
      get: (opts, cb) => {
        httpCalls.push(opts.url);
        httpOpts.push(opts);
        if (customResponder) {
          customResponder(opts, cb);
          return;
        }
        if (opts.url.includes("traffic/query")) {
          cb(null, { status: 200 }, JSON.stringify({
            status: 200,
            msg: "请求成功",
            data: {
              version: 2,
              quota_type: "display",
              unit: "KB",
              unlimited: false,
              used_transfer: 2800662,
              remaining_transfer: 836060138,
              total_transfer: 838860800,
              used_gb: 2.670919,
              remaining_gb: 797.329081,
              total_gb: 800,
              queried_at: "2026-11-11T19:00:05+08:00",
              cached: false
            }
          }));
        } else if (opts.url.includes("guguyun.com")) {
          cb(null, { status: 200 }, JSON.stringify({ status: 200, msg: "IP: 117.136.32.15 添加成功", data: [] }));
        } else {
          cb("not found", null, null);
        }
      }
    },
    $done: (res) => { doneResult = res; },
    setTimeout,
    Date,
    JSON,
    String,
    Number,
    Array,
    Promise,
    encodeURIComponent,
    decodeURIComponent,
    console
  };
}

async function runTest(name, sandboxFn, verifyFn) {
  const sb = sandboxFn();
  const ctx = vm.createContext(sb);
  vm.runInContext(code, ctx);
  await new Promise(r => setTimeout(r, 200));
  await verifyFn(sb);
  console.log(`✅ [PASS] ${name}`);
}

async function main() {
  console.log("Starting Test Suite for Restored Whitelist & Slot Logic...\n");

  // Test 1: Surge query string + First Run with Traffic Query & Fixed Slot @0
  await runTest("Fixed Slot @0 + Traffic Query",
    () => makeSandbox("tokens=tok1@0&skip_wifi=HomeWiFi&ua=mobile"),
    () => {
      if (!doneResult || !doneResult.title.includes("GGY 加白 1/1")) throw new Error("Title mismatch: " + JSON.stringify(doneResult));
      if (!httpCalls.some(u => u.includes("token=tok1%400") || u.includes("token=tok1@0"))) {
        throw new Error("Whitelist API was not called with token@0: " + JSON.stringify(httpCalls));
      }
      if (!httpCalls.some(u => u.includes("traffic/query?token=tok1") && !u.includes("%400") && !u.includes("@0"))) {
        throw new Error("Traffic query did not strip @0 suffix: " + JSON.stringify(httpCalls));
      }
      if (!doneResult.content.includes("📊 流量: 2.67 GB / 800 GB (0.3%) · 余 797.3 GB")) throw new Error("Traffic line missing: " + doneResult.content);
      if (!doneResult.content.includes("@0")) throw new Error("Slot @0 missing in describe: " + doneResult.content);
      if (!doneResult.content.includes("117.136.32.15")) throw new Error("Response IP missing in content: " + doneResult.content);
    }
  );

  // Test 2: Rotation Slot Mode (@rotate across 0..4)
  await runTest("Slot Rotation Mode (@rotate across 0..4)",
    () => makeSandbox("tokens=tok_rot@rotate&ua=mobile"),
    () => {
      if (!httpCalls.some(u => u.includes("token=tok_rot%400") || u.includes("token=tok_rot@0"))) {
        throw new Error("Whitelist API should use slot @0 on initial run: " + JSON.stringify(httpCalls));
      }
      if (store["ggy_fw_slot_active_0"] !== "0") {
        throw new Error("Slot active should be 0, got: " + store["ggy_fw_slot_active_0"]);
      }
    }
  );

  // Test 3: Rotation Slot Pointer Persistence (Drift to next network uses slot 1)
  await runTest("Slot Rotation Advances on Network Change",
    () => {
      const sb = makeSandbox("tokens=tok_rot@rotate&ua=mobile");
      store["ggy_fw_slot_active_0"] = "0";
      store["ggy_fw_last_net"] = "wifi:CoffeeShop";
      return sb;
    },
    () => {
      if (!httpCalls.some(u => u.includes("token=tok_rot%401") || u.includes("token=tok_rot@1"))) {
        throw new Error("Whitelist API should advance to slot @1 on network change: " + JSON.stringify(httpCalls));
      }
      if (store["ggy_fw_slot_active_0"] !== "1") {
        throw new Error("Slot active should be 1 after network change, got: " + store["ggy_fw_slot_active_0"]);
      }
    }
  );

  // Test 4: Global slot argument: tokens=tok1&slot=3
  await runTest("Global slot=3 Argument",
    () => makeSandbox("tokens=tok1&slot=3&ua=mobile"),
    () => {
      if (!httpCalls.some(u => u.includes("token=tok1%403") || u.includes("token=tok1@3"))) {
        throw new Error("Whitelist API did not use global slot 3: " + JSON.stringify(httpCalls));
      }
    }
  );

  // Test 5: Loon Array format argument with slot
  await runTest("Loon Array Object Argument with slot",
    () => makeSandbox(["tok_loon", "HomeSSID", "mobile", "2"]),
    () => {
      if (!httpCalls.some(u => u.includes("token=tok_loon%402") || u.includes("token=tok_loon@2"))) {
        throw new Error("Loon slot 2 not extracted");
      }
    }
  );

  // Test 6: Skip Wi-Fi in Background (including SSID with spaces!)
  await runTest("Skip Wi-Fi with spaces in Background",
    () => makeSandbox("tokens=tok1&skip_wifi=MyHome 5G，Office WiFi&from=cron", undefined, { wifi: { ssid: "MyHome 5G" } }),
    () => {
      if (httpCalls.length > 0) throw new Error("Should make 0 HTTP calls on skip_wifi: " + JSON.stringify(httpCalls));
      if (!doneResult.content.includes("已连入路由器网络")) throw new Error("Content mismatch: " + JSON.stringify(doneResult));
    }
  );

  // Test 7: Panel auto-refresh on Home Wi-Fi makes 0 HTTP calls and displays cached traffic with timestamp
  await runTest("Panel auto-refresh on Home Wi-Fi makes 0 HTTP calls (Scheme A)",
    () => {
      const sb = makeSandbox("tokens=tok1&skip_wifi=HomeWiFi&from=panel", "auto-interval", { wifi: { ssid: "HomeWiFi" } });
      store["ggy_fw_traffic_0"] = "📊 流量: 2.67 GB / 800 GB (0.3%)";
      store["ggy_fw_traffic_ts_0"] = String(new Date(2026, 11, 27, 3, 45).getTime());
      return sb;
    },
    () => {
      if (httpCalls.length !== 0) throw new Error("Panel auto-refresh on home Wi-Fi should make 0 HTTP calls: " + JSON.stringify(httpCalls));
      if (!doneResult.content.includes("📊 流量: 2.67 GB / 800 GB (0.3%) (缓存 12-27 03:45)")) throw new Error("Cached traffic timestamp missing: " + doneResult.content);
      if (!doneResult.content.includes("定时刷新已跳过")) throw new Error("Skip hint missing: " + doneResult.content);
    }
  );

  // Test 7b: Panel manual tap on Home Wi-Fi STILL skips whitelist but fetches live traffic
  await runTest("Panel manual tap on Home Wi-Fi skips whitelist & refreshes live traffic",
    () => makeSandbox("tokens=tok1&skip_wifi=HomeWiFi&from=panel", "button", { wifi: { ssid: "HomeWiFi" } }),
    () => {
      if (httpCalls.some(u => u.includes("firewall/whitelist"))) throw new Error("Should NOT call whitelist API on home Wi-Fi");
      if (!httpCalls.some(u => u.includes("traffic/query"))) throw new Error("Manual tap should call traffic query API even on home Wi-Fi");
      if (!doneResult.content.includes("📊 流量: 2.67 GB / 800 GB")) throw new Error("Traffic missing on manual tap: " + doneResult.content);
      if (!doneResult.content.includes("跳过加白防占坑")) throw new Error("Skip hint missing: " + doneResult.content);
    }
  );

  // Test 7c: skip_wifi supports wildcard SSID, normalized BSSID, and ROUTER gateway IP (wired Mac)
  await runTest("skip_wifi supports wildcard SSID, normalized BSSID, and ROUTER IP",
    () => makeSandbox("tokens=tok1&skip_wifi=MyHome*&from=cron", undefined, { wifi: { ssid: "MyHome-5G" } }),
    () => {
      assert.equal(httpCalls.length, 0);
    }
  );
  await runTest("skip_wifi matches normalized BSSID (single-digit hex octet)",
    () => makeSandbox("tokens=tok1&skip_wifi=BSSID:aa:0b:cc:dd:ee:0f&from=cron", undefined, { wifi: { ssid: "Other", bssid: "AA:b:CC:DD:EE:f" } }),
    () => {
      assert.equal(httpCalls.length, 0);
    }
  );
  await runTest("skip_wifi matches ROUTER gateway IP on wired Ethernet",
    () => makeSandbox("tokens=tok1&skip_wifi=ROUTER:192.168.10.1&from=cron", undefined, { v4: { primaryInterface: "en0", primaryRouter: "192.168.10.1" } }),
    () => {
      assert.equal(httpCalls.length, 0);
      assert.match(doneResult.title, /192\.168\.10\.1/);
    }
  );

  // Test 8: Direct Whitelist Call does NOT probe 3322 / ip.sb / 1.1.1.1
  await runTest("No External IP Sniffing (No 3322 / ip.sb / 1.1.1.1)",
    () => makeSandbox("tokens=tok_clean"),
    () => {
      const externalProbes = httpCalls.filter(u => u.includes("3322") || u.includes("ip.sb") || u.includes("1.1.1.1") || u.includes("ipip.net"));
      if (externalProbes.length > 0) {
        throw new Error("Found unwanted external IP sniffing calls: " + JSON.stringify(externalProbes));
      }
    }
  );

  // Test 9: Independent traffic_tokens argument overrides traffic query target
  await runTest("Explicit traffic_tokens override",
    () => makeSandbox("tokens=tok_wl@0&traffic_tokens=tok_tf&slot=0&from=panel"),
    () => {
      if (!httpCalls.some(u => u.includes("firewall/whitelist?token=tok_wl%400"))) {
        throw new Error("Whitelist should use tok_wl@0: " + JSON.stringify(httpCalls));
      }
      if (!httpCalls.some(u => u.includes("traffic/query?token=tok_tf"))) {
        throw new Error("Traffic query should use tok_tf: " + JSON.stringify(httpCalls));
      }
    }
  );

  // Test 10: Auto-pair ctecstr_ traffic token mixed into tokens parameter
  await runTest("Auto-pair ctecstr_ traffic token mixed into tokens",
    () => makeSandbox("tokens=tok_wl@0,https://www.guguyun.com/cany_tencentecs/traffic/query?token=ctecstr_wOVqh6bZZG-41_xu9bEB2xsm7q4N23ew-g7LMeGCcjA&slot=0&from=panel"),
    () => {
      const wlCalls = httpCalls.filter(u => u.includes("firewall/whitelist"));
      if (wlCalls.length !== 1 || !wlCalls[0].includes("token=tok_wl%400")) {
        throw new Error("Whitelist was incorrectly called with: " + JSON.stringify(wlCalls));
      }
      const tfCalls = httpCalls.filter(u => u.includes("traffic/query"));
      if (tfCalls.length !== 1 || !tfCalls[0].includes("ctecstr_wOVqh6bZZG-41_xu9bEB2xsm7q4N23ew-g7LMeGCcjA")) {
        throw new Error("Traffic query was not called with ctecstr_: " + JSON.stringify(tfCalls));
      }
    }
  );

  // Test 11: Only traffic token provided (no whitelist token) skips whitelist and displays traffic
  await runTest("Only traffic token provided (traffic mode)",
    () => makeSandbox("tokens=ctecstr_wOVqh6bZZG-41_xu9bEB2xsm7q4N23ew-g7LMeGCcjA&from=panel"),
    () => {
      const wlCalls = httpCalls.filter(u => u.includes("firewall/whitelist"));
      if (wlCalls.length !== 0) throw new Error("Should not call whitelist for ctecstr_: " + JSON.stringify(wlCalls));
      if (!doneResult.title.includes("流量查询")) throw new Error("Title should indicate traffic query mode: " + doneResult.title);
      if (!doneResult.content.includes("2.67 GB / 800 GB")) throw new Error("Traffic stats missing: " + doneResult.content);
    }
  );

  // Test 12: Single traffic token shared across multiple whitelist nodes
  await runTest("Single traffic token shared across multiple whitelist tokens",
    () => makeSandbox("tokens=node1,node2&traffic_tokens=ctecstr_shared&from=panel"),
    () => {
      const tfCalls = httpCalls.filter(u => u.includes("traffic/query"));
      if (tfCalls.length !== 2) throw new Error("Expected 2 traffic calls: " + JSON.stringify(tfCalls));
      if (!tfCalls[0].includes("token=ctecstr_shared") || !tfCalls[1].includes("token=ctecstr_shared")) {
        throw new Error("Shared traffic token was not used for both nodes: " + JSON.stringify(tfCalls));
      }
    }
  );

  // Test 13: Un-interpolated template variables {{{tokens}}} are ignored
  await runTest("Un-interpolated template placeholders ignored",
    () => makeSandbox("tokens={{{tokens}}}&skip_wifi={{{skip_wifi}}}&from=cron"),
    () => {
      assert.equal(httpCalls.length, 0);
      assert.match(doneResult.title, /未配置 token/);
    }
  );

  // Test 14: Structured data.cidr / changed / removed_cidr triggers notification even with static msg
  await runTest("Structured data.cidr & removed_cidr notification",
    () => {
      const sb = makeSandbox("tokens=tok_struct&from=cron", undefined, undefined, (opts, cb) => {
        if (opts.url.includes("traffic/query")) {
          cb(null, { status: 200 }, JSON.stringify({ status: 200, data: { used_gb: 1, total_gb: 100 } }));
        } else {
          cb(null, { status: 200 }, JSON.stringify({
            status: 200,
            msg: "添加白名单成功",
            data: { cidr: "203.0.113.99/32", action: "added", changed: 1, removed_cidr: "198.51.100.5/32" }
          }));
        }
      });
      store["ggy_fw_0"] = "1|203.0.113.88/32|添加白名单成功";
      return sb;
    },
    () => {
      assert.equal(notifications.length, 1);
      assert.match(notifications[0].b, /顶替 198\.51\.100\.5\/32/);
      assert.match(doneResult.content, /出口 IP: 203\.0\.113\.99/);
    }
  );

  // Test 15: Cellular-to-cellular network-changed event advances @rotate slot
  await runTest("Cellular network-changed event advances @rotate",
    () => {
      const sb = makeSandbox("tokens=tok_rot@rotate&from=event", undefined, { v4: { primaryInterface: "pdp_ip0" } });
      store["ggy_fw_slot_active_0"] = "1";
      store["ggy_fw_last_net"] = "cellular";
      return sb;
    },
    () => {
      assert.ok(httpCalls.some(u => u.includes("token=tok_rot%402") || u.includes("token=tok_rot@2")));
      assert.equal(store["ggy_fw_slot_active_0"], "2");
    }
  );

  // Test 16: Egern native ESM module (parallel, skip_wifi with space, @rotate, structured response)
  const egernMod = await import(pathToFileURL(path.join(ROOT, "egern/po1-firewall-whitelist.js")).href);
  const egernStorage = new Map();
  const egernCalls = [];
  const egernNotifs = [];
  await egernMod.default({
    env: { tokens: "tok_eg1@rotate,tok_eg2@0", skip_wifi: "MyHome 5G", ua: "mobile", from: "event" },
    device: { wifi: {}, cellular: { carrier: "CMCC", radio: "5G" } },
    storage: {
      get: (k) => egernStorage.get(k),
      set: (k, v) => egernStorage.set(k, v),
    },
    http: {
      async get(url) {
        egernCalls.push(url);
        if (url.includes("traffic/query")) {
          return {
            status: 200,
            async text() {
              return JSON.stringify({ status: 200, data: { used_gb: 10, total_gb: 500, remaining_gb: 490 } });
            },
          };
        }
        return {
          status: 200,
          async text() {
            return JSON.stringify({
              status: 200,
              msg: "添加白名单成功",
              data: { cidr: "203.0.113.55/32", action: "added", changed: 1, removed_cidr: "198.51.100.2/32" },
            });
          },
        };
      },
    },
    notify: (n) => egernNotifs.push(n),
  });
  assert.equal(egernCalls.filter(u => u.includes("firewall/whitelist")).length, 2);
  assert.equal(egernCalls.filter(u => u.includes("traffic/query")).length, 2);
  assert.equal(egernNotifs.length, 1);
  assert.match(egernNotifs[0].subtitle, /📶/);
  assert.match(egernNotifs[0].body, /顶替 198\.51\.100\.2\/32/);
  console.log("✅ [PASS] Egern native ESM module parallel & notification check");

  // Test 17: Egern skip_wifi (with spaces & wildcard / ROUTER) makes 0 HTTP calls
  const egernCallsWifi = [];
  const egernNotifsWifi = [];
  await egernMod.default({
    env: { tokens: "tok_eg1@0", skip_wifi: "MyHome 5G,ROUTER:192.168.10.1", from: "cron" },
    device: { wifi: { ssid: "MyHome 5G" } },
    storage: { get: () => null, set: () => {} },
    http: {
      async get(url) {
        egernCallsWifi.push(url);
        return { status: 200, body: JSON.stringify({ status: 200, data: { used_gb: 5, total_gb: 100 } }) };
      },
    },
    notify: (n) => egernNotifsWifi.push(n),
  });
  assert.equal(egernCallsWifi.length, 0);
  assert.equal(egernNotifsWifi.length, 0);
  console.log("✅ [PASS] Egern skip_wifi zero-request check (Scheme A)");

  // Test 15b: Surge requests force policy=DIRECT (even in Global Proxy mode) + notify=0 silences routine notification
  await runTest("Surge forces policy=DIRECT & notify=0 silences routine notification",
    () => makeSandbox("tokens=ctecsfw_live_abc&notify=0&from=cron"),
    () => {
      assert.ok(httpOpts.length >= 1);
      assert.ok(httpOpts.every(o => o.policy === "DIRECT"), "Expected policy=DIRECT on all Surge requests");
      assert.equal(notifications.length, 0, "Expected notify=0 to suppress routine notifications");
    }
  );

  // Test 15c: Error messages redact ctecsfw_ / ctecstr_ secrets
  await runTest("Error messages redact ctecsfw_ / token secrets",
    () => makeSandbox("tokens=ctecsfw_topsecret_999&from=cron", undefined, undefined, (opts, cb) => {
      if (opts.url.includes("traffic/query")) {
        cb(null, { status: 200 }, JSON.stringify({ status: 200, data: { used_gb: 1, total_gb: 100 } }));
      } else {
        cb(null, { status: 200 }, JSON.stringify({ status: 400, msg: "invalid ctecsfw_topsecret_999 for ?token=ctecsfw_topsecret_999" }));
      }
    }),
    () => {
      assert.doesNotMatch(doneResult.content, /topsecret_999/);
      assert.match(doneResult.content, /ctecsfw_\*\*\*/);
    }
  );

  // Test 18: Static audit of Surge & Egern module manifests + docs/index.html
  const sgmodule = fs.readFileSync(path.join(ROOT, "surge/po1-firewall-whitelist.sgmodule"), "utf8");
  assert.match(sgmodule, /DOMAIN,www\.guguyun\.com,DIRECT/);
  assert.match(sgmodule, /cronexp="\{\{\{cron\}\}\}"/);
  assert.match(sgmodule, /notify=\{\{\{notify\}\}\}/);
  assert.match(sgmodule, /schwarzgelben\/ggyfw\/main\/scripts\/po1-firewall-whitelist\.js/);
  const egernYaml = fs.readFileSync(path.join(ROOT, "egern/po1-firewall-whitelist.yaml"), "utf8");
  assert.match(egernYaml, /match: www\.guguyun\.com/);
  assert.match(egernYaml, /schwarzgelben\/ggyfw\/main\/egern\/po1-firewall-whitelist\.js/);
  const docsHtml = fs.readFileSync(path.join(ROOT, "docs/index.html"), "utf8");
  assert.doesNotMatch(docsHtml, /方法 POST|发送一个 POST 请求/);
  console.log("✅ [PASS] Module manifests & docs/index.html static audit");

  console.log("\n🎉 ALL TESTS PASSED SUCCESSFULLY!");
}

main().catch(err => {
  console.error("Test failed:", err);
  process.exit(1);
});
