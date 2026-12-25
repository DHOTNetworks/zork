const EXAMPLES = {
  "erc20_standard.zork": `contract Erc20Standard
  version 1

  singleton entity TokenConfig
    owner: Address
    total_supply: u256 = 0

  singleton entity TokenLedger
    balances: Dict<Address, u256>
    allowances: Dict<Address, Dict<Address, u256>>

  event Transfer(from: indexed Address, to: indexed Address, value: u256)
  event Approval(owner: indexed Address, spender: indexed Address, value: u256)

  invariant supply_non_negative
    cfg.total_supply >= 0

  init(cfg: mut TokenConfig, owner_addr: Address)
    requires owner_addr != 0
    does
      cfg.owner = owner_addr
      cfg.total_supply = 0

  view name() -> String
    return "Zork Token"

  view symbol() -> String
    return "ZORK"

  view decimals() -> u8
    return 18

  view totalSupply(cfg: TokenConfig) -> u256
    return cfg.total_supply

  view balanceOf(ledger: TokenLedger, account: Address) -> u256
    return ledger.balances[account]

  view allowance(ledger: TokenLedger, owner_addr: Address, spender: Address) -> u256
    return ledger.allowances[owner_addr][spender]

  action transfer(ledger: mut TokenLedger, recipient: Address, amount: u256) -> Bool
    by caller
    requires recipient != 0
    requires ledger.balances[caller] >= amount
    does
      ledger.balances[caller] = ledger.balances[caller] - amount
      ledger.balances[recipient] = ledger.balances[recipient] + amount
      return true
    emits Transfer(caller, recipient, amount)

  action approve(ledger: mut TokenLedger, spender: Address, amount: u256) -> Bool
    by caller
    requires spender != 0
    does
      ledger.allowances[caller][spender] = amount
      return true
    emits Approval(caller, spender, amount)

  action transferFrom(ledger: mut TokenLedger, sender: Address, recipient: Address, amount: u256) -> Bool
    by caller
    requires sender != 0
    requires recipient != 0
    requires ledger.allowances[sender][caller] >= amount
    requires ledger.balances[sender] >= amount
    does
      ledger.allowances[sender][caller] = ledger.allowances[sender][caller] - amount
      ledger.balances[sender] = ledger.balances[sender] - amount
      ledger.balances[recipient] = ledger.balances[recipient] + amount
      return true
    emits Transfer(sender, recipient, amount)

  action mint(cfg: mut TokenConfig, ledger: mut TokenLedger, recipient: Address, amount: u256) -> Bool
    by cfg.owner
    requires amount > 0
    requires recipient != 0
    does
      cfg.total_supply = cfg.total_supply + amount
      ledger.balances[recipient] = ledger.balances[recipient] + amount
      return true
    ensures cfg.total_supply >= old(cfg.total_supply)
    emits Transfer(0, recipient, amount)

  action burn(cfg: mut TokenConfig, ledger: mut TokenLedger, amount: u256) -> Bool
    by cfg.owner
    requires amount > 0
    requires ledger.balances[caller] >= amount
    does
      cfg.total_supply = cfg.total_supply - amount
      ledger.balances[caller] = ledger.balances[caller] - amount
      return true
    emits Transfer(caller, 0, amount)
`,
  "init_vault.zork": `contract InitVault
  version 2

  entity Config
    admin: Address
    quorum: u128
    paused: Bool = false

  event Paused(by: Address)

  init(config: mut Config, admin: Address, quorum: u128)
    requires quorum > 0
    does
      config.admin = admin
      config.quorum = quorum
      config.paused = false

  action pause(config: mut Config)
    by config.admin
    requires not config.paused
    does
      config.paused = true
    emits Paused(caller)
`,
  "registry.zork": `contract Registry
  version 2

  entity Board
    admin: Address
    scores: Array<u128, 4>
    members: List<Address>

  init(board: mut Board, admin: Address)
    does
      board.admin = admin

  action set_score(board: mut Board, idx: u64, value: u128)
    by board.admin
    requires idx < 4
    does
      board.scores[idx] = value

  action get_score(board: Board, idx: u64) -> u128
    by anyone
    requires idx < 4
    does
      return board.scores[idx]
`,
  "staking.zork": `import std::token
import std::math

contract StakingPool
  version 2

  entity PoolConfig
    admin: Address
    reward_rate: u128 = 100
    total_staked: Amount<u128, decimals: 6> = 0
    paused: Bool = false

  resource StakeBalance
    owner: Address
    amount: Amount<u128, decimals: 6>

  event Staked(user: Address, amount: Amount<u128, decimals: 6>)
  event Paused(by: Address)

  invariant staked_non_negative
    poolconfig.total_staked >= 0

  init(config: mut PoolConfig, admin: Address, reward_rate: u128)
    requires reward_rate > 0
    does
      config.admin = admin
      config.reward_rate = reward_rate
      config.paused = false

  action stake(config: mut PoolConfig, user_vault: mut StakeBalance, pool_vault: mut StakeBalance, amount: Amount<u128, decimals: 6>)
    by caller
    requires not config.paused
    requires amount > 0
    requires user_vault.amount >= amount
    does
      config.total_staked = config.total_staked + amount
      transfer amount from user_vault to pool_vault
    emits Staked(caller, amount)

  action pause(config: mut PoolConfig)
    by config.admin
    requires not config.paused
    does
      config.paused = true
    emits Paused(caller)
`,
  "std_math.zork": `contract StdMath
  version 2

  entity MathState
    result: u128 = 0

  action checked_add(state: mut MathState, a: u128, b: u128) -> u128
    by anyone
    does
      let r = a + b
      state.result = r
      return r

  action checked_sub(state: mut MathState, a: u128, b: u128) -> u128
    by anyone
    requires a >= b
    does
      let r = a - b
      state.result = r
      return r

  action checked_mul(state: mut MathState, a: u128, b: u128) -> u128
    by anyone
    does
      let r = a * b
      state.result = r
      return r

  action checked_div(state: mut MathState, a: u128, b: u128) -> u128
    by anyone
    requires b > 0
    does
      let r = a / b
      state.result = r
      return r
`,
  "buggy_demo.zork": `# Try compiling this file to see Zork safety checks E0201-E0209!
contract BuggyDemo
  resource Token
    owner: Address
    amount: u128

  action free_mint(t: mut Token, amt: u128)
    by anyone
    does
      mint amt to t
`,
};

let wasmCompile = null;
let files = { ...EXAMPLES };
let activeFile = "init_vault.zork";
let lastResult = null;
let provider = null;
let signer = null;

const $ = (id) => document.getElementById(id);
const editor = $("code-editor");
const lineNumbers = $("line-numbers");
const highlightLayer = $("highlight-layer");

const KW_RE = /^(contract|version|upgradeable|import|interface|implements|const|role|struct|enum|singleton|entity|resource|seed|event|indexed|error|invariant|init|action|view|helper|let|mut|if|else|match|for|in|return|fail|transfer|mint|burn|create|destroy|from|to|call|and|or|not|old)$/;
const CL_RE = /^(by|anyone|caller|owner|automated|every|when|requires|ensures|does|emits)$/;
const TY_RE = /^(Bool|Address|String|Bytes|Hash|Timestamp|Bps|Duration|Amount|Option|Result|List|Array|Map|Dict|u8|u16|u32|u64|u128|u256|i8|i16|i32|i64|i128|i256)$/;
const BOOL_RE = /^(true|false)$/;

function escHtml(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function highlightZork(src) {
  const tokenRe = /(#.*$)|("(?:\\.|[^"\\])*")|(@[a-zA-Z_][a-zA-Z0-9_]*)|(0x[0-9a-fA-F_]+|\b\d[\d_]*(?:\.\d+)?\b)|(\b[a-zA-Z_][a-zA-Z0-9_]*\b)/gm;
  let out = "";
  let last = 0;
  let m;
  while ((m = tokenRe.exec(src)) !== null) {
    out += escHtml(src.slice(last, m.index));
    const [full, cmt, str, attr, num, word] = m;
    if (cmt) out += `<span class="tk-cmt">${escHtml(cmt)}</span>`;
    else if (str) out += `<span class="tk-str">${escHtml(str)}</span>`;
    else if (attr) out += `<span class="tk-attr">${escHtml(attr)}</span>`;
    else if (num) out += `<span class="tk-num">${escHtml(num)}</span>`;
    else if (word) {
      if (KW_RE.test(word)) out += `<span class="tk-kw">${word}</span>`;
      else if (CL_RE.test(word)) out += `<span class="tk-cl">${word}</span>`;
      else if (TY_RE.test(word)) out += `<span class="tk-ty">${word}</span>`;
      else if (BOOL_RE.test(word)) out += `<span class="tk-bool">${word}</span>`;
      else out += escHtml(word);
    } else {
      out += escHtml(full);
    }
    last = tokenRe.lastIndex;
  }
  out += escHtml(src.slice(last));
  return out + "\n";
}

function syncHighlight() {
  highlightLayer.innerHTML = highlightZork(editor.value);
}

function log(msg, level = "info") {
  const el = document.createElement("div");
  el.className = `log-${level}`;
  el.textContent = `[${new Date().toLocaleTimeString()}] ${msg}`;
  $("console-log").appendChild(el);
  $("console-log").scrollTop = $("console-log").scrollHeight;
}

function updateLineNumbers() {
  const count = editor.value.split("\n").length;
  lineNumbers.textContent = Array.from({ length: count }, (_, i) => i + 1).join("\n");
  syncHighlight();
}

function renderFiles() {
  const ul = $("file-list");
  ul.innerHTML = "";
  Object.keys(files).forEach((name) => {
    const li = document.createElement("li");
    li.className = `file-item${name === activeFile ? " active" : ""}`;
    li.textContent = `◆ ${name}`;
    li.onclick = () => {
      files[activeFile] = editor.value;
      activeFile = name;
      $("active-file").textContent = name;
      editor.value = files[name];
      updateLineNumbers();
      renderFiles();
      compileCurrent();
    };
    ul.appendChild(li);
  });
}

function renderDiagnostics(diags, okName, bytes) {
  const box = $("tab-diagnostics");
  $("diag-count").textContent = diags.length;
  if (!diags.length) {
    box.innerHTML = `<div class="diag-item diag-ok">✓ Compiled <strong>${okName}</strong> (${bytes} bytes, zero errors)</div>`;
    return;
  }
  box.innerHTML = diags
    .map(
      (d) =>
        `<div class="diag-item"><span class="diag-code">[${d.code}]</span>${d.message}<div class="diag-loc">line ${d.line}, col ${d.col}</div></div>`
    )
    .join("");
}

function renderConstructor(abi) {
  const box = $("constructor-fields");
  box.innerHTML = "";
  const ctor = abi.find((x) => x.type === "constructor");
  if (!ctor || !ctor.inputs.length) {
    box.innerHTML = `<div class="empty-hint">No constructor arguments required.</div>`;
    return;
  }
  ctor.inputs.forEach((inp, i) => {
    const div = document.createElement("div");
    div.className = "field";
    const placeholder =
      inp.type === "address"
        ? "0x7099..."
        : inp.type === "bytes32"
        ? "0x0000... (32 bytes)"
        : "e.g. 5";
    const defVal =
      inp.type === "bytes32"
        ? "0x" + "0".repeat(64)
        : inp.type === "uint128" || inp.type === "uint64"
        ? "1"
        : "";
    div.innerHTML = `<label>${inp.name}: ${inp.type}</label><input data-idx="${i}" data-type="${inp.type}" value="${defVal}" placeholder="${placeholder}" />`;
    box.appendChild(div);
  });
}

function compileCurrent() {
  files[activeFile] = editor.value;
  if (!wasmCompile) {
    log("WASM compiler not loaded yet — run wasm-pack build or wait for GitHub Pages deploy.", "warn");
    return;
  }
  const cancun = $("cancun-toggle").checked;
  const raw = wasmCompile(editor.value, cancun);
  const res = JSON.parse(raw);
  lastResult = res;

  if (!res.ok) {
    renderDiagnostics(res.diagnostics || [], "", 0);
    $("size-badge").textContent = "ERR";
    $("deploy-btn").disabled = true;
    $("copy-bin-btn").disabled = true;
    $("dl-abi-btn").disabled = true;
    log(`Compilation failed (${res.diagnostics.length} error(s)).`, "err");
    return;
  }

  renderDiagnostics([], res.name, res.bytes);
  $("tab-bytecode").textContent = "0x" + res.bin;
  $("tab-abi").textContent = res.abi;
  $("tab-yul").textContent = res.yul;
  $("tab-solana").textContent = res.solana_ll;
  $("size-badge").textContent = `${res.bytes} B`;
  $("copy-bin-btn").disabled = false;
  $("dl-abi-btn").disabled = false;
  $("deploy-btn").disabled = !signer;

  const abi = JSON.parse(res.abi);
  renderConstructor(abi);
  log(`Compiled ${res.name} → ${res.bytes} bytes (${cancun ? "Osaka TLOAD/TSTORE + CLZ" : "Shanghai PUSH0"}).`, "ok");
}

async function connectWallet() {
  if (!window.ethereum) {
    log("No EVM wallet found. Install MetaMask, Rabby, or Coinbase Wallet.", "err");
    return;
  }
  try {
    provider = new window.ethers.BrowserProvider(window.ethereum);
    await provider.send("eth_requestAccounts", []);
    signer = await provider.getSigner();
    const addr = await signer.getAddress();
    const net = await provider.getNetwork();
    $("network-badge").textContent = `Chain ${net.chainId}`;
    $("network-badge").className = "badge badge-ok";
    $("connect-btn").textContent = `${addr.slice(0, 6)}…${addr.slice(-4)}`;
    if (lastResult?.ok) $("deploy-btn").disabled = false;
    log(`Connected wallet ${addr} on chain ${net.chainId}.`, "ok");
  } catch (e) {
    log(`Wallet connection failed: ${e.message}`, "err");
  }
}

async function deployContract() {
  if (!signer || !lastResult?.ok) return;
  try {
    const abi = JSON.parse(lastResult.abi);
    const ctor = abi.find((x) => x.type === "constructor");
    const inputs = Array.from(document.querySelectorAll("#constructor-fields input"));
    const args = inputs.map((el) => {
      const v = el.value.trim();
      return el.dataset.type.startsWith("uint") ? BigInt(v || "0") : v;
    });
    log(`Deploying ${lastResult.name} (${lastResult.bytes} B)…`, "info");
    const factory = new window.ethers.ContractFactory(abi, "0x" + lastResult.bin, signer);
    const contract = await factory.deploy(...(ctor ? args : []));
    await contract.waitForDeployment();
    const addr = await contract.getAddress();
    log(`Deployed ${lastResult.name} at ${addr}`, "ok");
    addDeployedCard(lastResult.name, addr, abi, contract);
  } catch (e) {
    log(`Deploy failed: ${e.shortMessage || e.message}`, "err");
  }
}

function addDeployedCard(name, addr, abi, contract) {
  const card = document.createElement("div");
  card.className = "deployed-card";

  const head = document.createElement("div");
  head.className = "deployed-head";
  head.innerHTML = `<span class="deployed-title">${name}</span>`;
  const copyAddr = document.createElement("button");
  copyAddr.className = "btn-ghost";
  copyAddr.textContent = "Copy";
  copyAddr.onclick = async () => {
    await navigator.clipboard.writeText(addr);
    log(`Copied contract address ${addr}`, "ok");
  };
  head.appendChild(copyAddr);
  card.appendChild(head);

  const addrEl = document.createElement("div");
  addrEl.className = "deployed-addr";
  addrEl.textContent = addr;
  card.appendChild(addrEl);

  abi
    .filter((x) => x.type === "function")
    .forEach((fn) => {
      const wrap = document.createElement("div");
      wrap.className = "fn-card";
      wrap.innerHTML = `<div class="fn-name">${fn.name}(${fn.inputs.map((i) => `${i.name}: ${i.type}`).join(", ")})</div>`;
      const argInputs = fn.inputs.map((inp) => {
        const el = document.createElement("input");
        el.className = "fn-input";
        el.placeholder = `${inp.name}: ${inp.type}`;
        el.value = inp.type === "bytes32" ? "0x" + "0".repeat(64) : "";
        wrap.appendChild(el);
        return { el, type: inp.type };
      });

      const resultBox = document.createElement("div");
      resultBox.className = "fn-result";

      const btnRow = document.createElement("div");
      btnRow.style.cssText = "display:flex;gap:6px;";

      const callStaticBtn = document.createElement("button");
      callStaticBtn.className = "btn btn-ghost";
      callStaticBtn.style.flex = "1";
      callStaticBtn.textContent = "Call (read)";

      const sendBtn = document.createElement("button");
      sendBtn.className = "btn btn-secondary";
      sendBtn.style.flex = "1";
      sendBtn.textContent = `Transact`;

      const parseArgs = () =>
        argInputs.map(({ el, type }) =>
          type.startsWith("uint") ? BigInt(el.value.trim() || "0") : el.value.trim()
        );

      callStaticBtn.onclick = async () => {
        try {
          const args = parseArgs();
          const data = contract.interface.encodeFunctionData(fn.name, args);
          const rawRet = await signer.call({ to: addr, data });
          const text =
            rawRet && rawRet !== "0x"
              ? `raw: ${rawRet}\ndec: ${rawRet.length === 66 ? BigInt(rawRet).toString() : rawRet}`
              : "0x (empty return / success)";
          resultBox.className = "fn-result show ok";
          resultBox.textContent = text;
          log(`Call ${fn.name} → ${rawRet || "0x"}`, "ok");
        } catch (e) {
          resultBox.className = "fn-result show err";
          resultBox.textContent = `REVERTED: ${e.shortMessage || e.message}`;
          log(`Call ${fn.name} reverted: ${e.shortMessage || e.message}`, "err");
        }
      };

      sendBtn.onclick = async () => {
        try {
          const args = parseArgs();
          const tx = await contract[fn.name](...args);
          resultBox.className = "fn-result show";
          resultBox.textContent = `tx: ${tx.hash}\nwaiting for confirmation…`;
          log(`Sent ${fn.name} → ${tx.hash}`, "ok");
          const receipt = await tx.wait();
          const logsCount = receipt.logs ? receipt.logs.length : 0;
          const gasUsed = receipt.gasUsed ? receipt.gasUsed.toString() : "?";

          // Read REAL executed return value via debug_traceTransaction (same mechanism Remix uses on nodes that support it)
          let tracedOutput = "";
          try {
            const trace = await provider.send("debug_traceTransaction", [tx.hash, {}]);
            if (trace && trace.returnValue && trace.returnValue !== "") {
              const hex = trace.returnValue.startsWith("0x") ? trace.returnValue : "0x" + trace.returnValue;
              tracedOutput = hex.length === 66
                ? `\noutput: ${BigInt(hex).toString()} (${hex})`
                : `\noutput: ${hex}`;
            }
          } catch (_) {
            // Public RPCs like Sepolia disable debug_traceTransaction
          }

          // Display actual on-chain emitted event logs from the mined receipt
          let logsDetail = "";
          if (receipt.logs && receipt.logs.length > 0) {
            logsDetail = receipt.logs
              .map((l, i) => `\nlog[${i}] topic0: ${l.topics[0] || "none"}${l.data && l.data !== "0x" ? ` data: ${l.data}` : ""}`)
              .join("");
          }

          resultBox.className = "fn-result show ok";
          resultBox.textContent =
            `status: ${receipt.status === 1 ? "success" : "reverted"}\n` +
            `tx: ${tx.hash}\n` +
            `block: ${receipt.blockNumber} | gas: ${gasUsed} | logs: ${logsCount}` +
            tracedOutput +
            logsDetail;
          log(`Confirmed ${fn.name} | block ${receipt.blockNumber} | gas ${gasUsed} | logs ${logsCount}${tracedOutput ? " | " + tracedOutput.trim() : ""}`, "ok");
        } catch (e) {
          resultBox.className = "fn-result show err";
          resultBox.textContent = `REVERTED: ${e.shortMessage || e.message}`;
          log(`Transact ${fn.name} reverted: ${e.shortMessage || e.message}`, "err");
        }
      };

      btnRow.appendChild(callStaticBtn);
      btnRow.appendChild(sendBtn);
      wrap.appendChild(btnRow);
      wrap.appendChild(resultBox);
      card.appendChild(wrap);
    });
  $("deployed-list").prepend(card);
}

// Tabs
document.querySelectorAll(".tab").forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".tab-view").forEach((v) => v.classList.remove("active"));
    btn.classList.add("active");
    $(`tab-${btn.dataset.tab}`).classList.add("active");
  };
});

// Editor ergonomics: 2-space Tab (Zork E0001 rule) + Cmd/Ctrl+Enter compile
editor.addEventListener("keydown", (e) => {
  if (e.key === "Tab") {
    e.preventDefault();
    const s = editor.selectionStart;
    editor.value = editor.value.slice(0, s) + "  " + editor.value.slice(editor.selectionEnd);
    editor.selectionStart = editor.selectionEnd = s + 2;
    updateLineNumbers();
  }
  if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
    e.preventDefault();
    compileCurrent();
  }
});
editor.addEventListener("input", updateLineNumbers);
editor.addEventListener("scroll", () => {
  lineNumbers.scrollTop = editor.scrollTop;
  highlightLayer.scrollTop = editor.scrollTop;
  highlightLayer.scrollLeft = editor.scrollLeft;
});

$("compile-btn").onclick = compileCurrent;
$("cancun-toggle").onchange = compileCurrent;
$("connect-btn").onclick = connectWallet;
$("deploy-btn").onclick = deployContract;
$("clear-console-btn").onclick = () => { $("console-log").innerHTML = ""; };
$("new-file-btn").onclick = () => {
  const name = prompt("Contract file name:", "my_contract.zork");
  if (!name) return;
  const fname = name.endsWith(".zork") ? name : `${name}.zork`;
  files[fname] = `contract NewContract\n  version 2\n\n  entity State\n    owner: Address\n\n  action ping(state: State)\n    by anyone\n    does\n      return\n`;
  activeFile = fname;
  $("active-file").textContent = fname;
  editor.value = files[fname];
  updateLineNumbers();
  renderFiles();
};
$("copy-bin-btn").onclick = async () => {
  if (!lastResult?.bin) return;
  await navigator.clipboard.writeText("0x" + lastResult.bin);
  log("Copied bytecode (.bin) to clipboard.", "ok");
};
$("dl-abi-btn").onclick = () => {
  if (!lastResult?.abi) return;
  const blob = new Blob([lastResult.abi], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${lastResult.name.toLowerCase()}.abi.json`;
  a.click();
};

// Boot UI & load zork-wasm
editor.value = files[activeFile];
updateLineNumbers();
renderFiles();

(async () => {
  try {
    const mod = await import("./pkg/zork_wasm.js");
    await mod.default();
    wasmCompile = mod.compile_zork;
    $("compiler-badge").textContent = "zork-wasm v0.4.1 ready";
    $("compiler-badge").className = "badge badge-ok";
    log("Loaded native zork-wasm compiler (zero solc, client-side).", "ok");
    compileCurrent();
  } catch (e) {
    $("compiler-badge").textContent = "WASM not built";
    $("compiler-badge").className = "badge badge-warn";
    log("Run `wasm-pack build crates/zork-wasm --target web --out-dir ../../web/pkg` or push to GitHub Pages.", "warn");
  }
})();
