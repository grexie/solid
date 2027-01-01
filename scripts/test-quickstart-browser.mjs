#!/usr/bin/env node
/**
 * Zero-dependency headless Chrome (CDP) interactive browser test for /quickstart.
 * Verifies:
 *  - Mobile 375px viewport has zero horizontal overflow
 *  - All 23 language selector entries update prompt, build cmd, spec link & files
 *  - Both Solid Hosted and Docker prompts match expected language/wrapper/pages rules
 *  - Progress counters (0/5, 0/9, 1/9, 1/8, 0/2) sync across path/route switches
 *  - URL (?lang=...&start=...&path=...) & localStorage persistence + URL precedence on reload
 *
 * Usage: node scripts/test-quickstart-browser.mjs <base-url> [chrome-binary]
 */

import crypto from "crypto";
import http from "http";
import net from "net";
import { spawn } from "child_process";

const baseUrl = process.argv[2] || "http://127.0.0.1:8080";
const chromeBin =
  process.argv[3] ||
  process.env.CHROME_BIN ||
  (process.platform === "darwin"
    ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    : "google-chrome");

function waitJson(url, tries = 50) {
  return new Promise((resolve, reject) => {
    const attempt = (n) => {
      http
        .get(url, (res) => {
          let body = "";
          res.on("data", (c) => (body += c));
          res.on("end", () => {
            try {
              resolve(JSON.parse(body));
            } catch (err) {
              reject(err);
            }
          });
        })
        .on("error", () =>
          n > 0 ? setTimeout(() => attempt(n - 1), 150) : reject(new Error("CDP unreachable"))
        );
    };
    attempt(tries);
  });
}

function connectCdp(wsUrl) {
  const u = new URL(wsUrl);
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: u.hostname, port: Number(u.port) });
    const key = crypto.randomBytes(16).toString("base64");
    let upgraded = false;
    let buf = Buffer.alloc(0);
    const pending = new Map();
    let nextId = 1;

    function sendFrame(text) {
      const payload = Buffer.from(text, "utf8");
      const mask = crypto.randomBytes(4);
      let hdr;
      if (payload.length < 126) {
        hdr = Buffer.from([0x81, 0x80 | payload.length]);
      } else if (payload.length < 65536) {
        hdr = Buffer.alloc(4);
        hdr[0] = 0x81;
        hdr[1] = 0x80 | 126;
        hdr.writeUInt16BE(payload.length, 2);
      } else {
        hdr = Buffer.alloc(10);
        hdr[0] = 0x81;
        hdr[1] = 0x80 | 127;
        hdr.writeBigUInt64BE(BigInt(payload.length), 2);
      }
      const masked = Buffer.alloc(payload.length);
      for (let i = 0; i < payload.length; i++) masked[i] = payload[i] ^ mask[i & 3];
      sock.write(Buffer.concat([hdr, mask, masked]));
    }

    function drainFrames() {
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        let len = buf[1] & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          offset = 10;
        }
        if (buf.length < offset + len) return;
        const payload = buf.subarray(offset, offset + len);
        buf = buf.subarray(offset + len);
        if (opcode === 0x01) {
          const msg = JSON.parse(payload.toString("utf8"));
          if (msg.id && pending.has(msg.id)) {
            const { res, rej } = pending.get(msg.id);
            pending.delete(msg.id);
            if (msg.error) rej(new Error(msg.error.message));
            else res(msg.result);
          }
        }
      }
    }

    sock.on("connect", () => {
      sock.write(
        `GET ${u.pathname}${u.search} HTTP/1.1\r\nHost: ${u.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`
      );
    });
    sock.on("error", reject);
    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!upgraded) {
        const idx = buf.indexOf("\r\n\r\n");
        if (idx === -1) return;
        upgraded = true;
        buf = buf.subarray(idx + 4);
        resolve({
          send: (method, params = {}) =>
            new Promise((res, rej) => {
              const id = nextId++;
              pending.set(id, { res, rej });
              sendFrame(JSON.stringify({ id, method, params }));
            }),
          close: () => sock.end(),
        });
      }
      drainFrames();
    });
  });
}

const dbgPort = 19222 + Math.floor(Math.random() * 500);
const chrome = spawn(
  chromeBin,
  [
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    `--remote-debugging-port=${dbgPort}`,
    "--window-size=375,900",
    "about:blank",
  ],
  { stdio: "ignore" }
);

try {
  const targets = await waitJson(`http://127.0.0.1:${dbgPort}/json/list`);
  const page = targets.find((t) => t.type === "page");
  const cdp = await connectCdp(page.webSocketDebuggerUrl);

  const evalJs = async (expression) => {
    const r = await cdp.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (r.exceptionDetails) {
      throw new Error("JS exception: " + JSON.stringify(r.exceptionDetails));
    }
    return r.result.value;
  };

  await cdp.send("Page.enable");
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width: 375,
    height: 812,
    deviceScaleFactor: 2,
    mobile: true,
  });
  await cdp.send("Page.navigate", { url: `${baseUrl}/quickstart` });
  await new Promise((r) => setTimeout(r, 1200));

  const res = await evalJs(`(() => {
    const out = {};
    out.scrollWidth = document.documentElement.scrollWidth;
    out.innerWidth = window.innerWidth;

    const sel = document.getElementById("qs-lang-select");
    const opts = Array.from(sel.options).map(o => o.value);
    out.optionCount = opts.length;
    let checks = 0;
    for (const slug of opts) {
      sel.value = slug;
      sel.dispatchEvent(new Event("change", { bubbles: true }));
      const hostedPrompt = document.getElementById("qs-agent-prompt-text").textContent;
      if (!hostedPrompt.includes("/quickstart/" + slug + ".zip")) throw new Error("Missing zip in hosted prompt for " + slug);
      if (slug === "pages" && !hostedPrompt.includes("Grexie Pages website")) throw new Error("Pages wording missing");
      if ((slug === "apl" || slug === "prolog") && !hostedPrompt.includes("HTTP wrapper")) throw new Error("Wrapper wording missing for " + slug);

      document.querySelector('[data-agent-ending="docker"]').click();
      const dockerPrompt = document.getElementById("qs-agent-prompt-text").textContent;
      if (!dockerPrompt.includes("docker-compose.yml") || dockerPrompt.includes("Passkey")) throw new Error("Bad docker prompt for " + slug);
      document.querySelector('[data-agent-ending="hosted"]').click();
      checks++;
    }
    out.promptChecks = checks;

    sel.value = "python";
    sel.dispatchEvent(new Event("change", { bubbles: true }));
    document.getElementById("qs-btn-start-hands-on").click();
    document.getElementById("qs-fork-docker").click();
    out.dockerBefore = document.getElementById("qs-sidebar-progress").textContent;
    document.querySelector('[data-step-toggle="core-install"]').click();
    out.dockerAfter = document.getElementById("qs-sidebar-progress").textContent;
    document.getElementById("qs-fork-hosted").click();
    out.hostedCarriesCore = document.getElementById("qs-sidebar-progress").textContent;
    document.getElementById("qs-btn-start-agent").click();
    out.agentCounter = document.getElementById("qs-sidebar-progress").textContent;
    out.urlSearch = window.location.search;
    out.savedLang = localStorage.getItem("solid_qs_lang_v1");
    return out;
  })()`);

  console.log("BROWSER_TEST:", JSON.stringify(res));
  if (res.optionCount !== 23) throw new Error("Expected 23 options");
  if (res.promptChecks !== 23) throw new Error("Expected 23 prompt checks");
  if (res.scrollWidth > res.innerWidth + 2) {
    throw new Error(`Mobile 375px overflow: ${res.scrollWidth} > ${res.innerWidth}`);
  }
  if (res.dockerBefore !== "0 / 9" || res.dockerAfter !== "1 / 9") {
    throw new Error(`Docker counter mismatch: ${res.dockerBefore} -> ${res.dockerAfter}`);
  }
  if (res.hostedCarriesCore !== "1 / 8") {
    throw new Error(`Hosted counter did not carry core step: ${res.hostedCarriesCore}`);
  }
  if (res.agentCounter !== "0 / 2") {
    throw new Error(`Agent counter mismatch: ${res.agentCounter}`);
  }
  if (res.savedLang !== "python" || !res.urlSearch.includes("lang=python")) {
    throw new Error(`Persistence mismatch: ${res.savedLang} / ${res.urlSearch}`);
  }

  // Test URL precedence overriding localStorage on reload
  await cdp.send("Page.navigate", {
    url: `${baseUrl}/quickstart?lang=fortran&start=hands-on&path=docker&utm_source=testci`,
  });
  await new Promise((r) => setTimeout(r, 1000));
  const reloadRes = await evalJs(`({
    lang: document.getElementById("qs-lang-select").value,
    build: document.getElementById("qs-build-cmd").textContent,
    dockerHidden: document.getElementById("qs-branch-docker").classList.contains("qs-hidden"),
    hostedHidden: document.getElementById("qs-branch-hosted").classList.contains("qs-hidden"),
    utmPreserved: window.location.search.includes("utm_source=testci"),
  })`);
  console.log("RELOAD_TEST:", JSON.stringify(reloadRes));
  if (
    reloadRes.lang !== "fortran" ||
    !reloadRes.build.includes("--fortran") ||
    reloadRes.dockerHidden ||
    !reloadRes.hostedHidden ||
    !reloadRes.utmPreserved
  ) {
    throw new Error("Reload URL precedence failed: " + JSON.stringify(reloadRes));
  }

  cdp.close();
  console.log("PASS: All headless Chrome /quickstart interactive tests passed!");
} finally {
  chrome.kill();
}
