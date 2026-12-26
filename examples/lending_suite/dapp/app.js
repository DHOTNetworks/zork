(() => {
  const ART = window.ZORK_LEND_ARTIFACTS;
  const ANVIL_URL = "http://127.0.0.1:8545";

  let provider = null;
  let signer = null;
  let contract = null;
  let mode = null; // "anvil" | "metamask"

  const $ = (id) => document.getElementById(id);

  function log(msg, kind = "info") {
    const el = document.createElement("div");
    el.className = `log-entry ${kind}`;
    const ts = new Date().toLocaleTimeString();
    el.textContent = `[${ts}] ${msg}`;
    $("consoleLog").prepend(el);
  }

  function setConn(label, colorClass) {
    $("connLabel").textContent = label;
    $("connDot").className = `dot ${colorClass}`;
  }

  function shortAddr(a) {
    return a ? `${a.slice(0, 6)}…${a.slice(-4)}` : "";
  }

  function requireContract() {
    if (!contract) throw new Error("Deploy or attach a CrossChainLending contract first.");
    return contract;
  }

  function toBytes32FromId(idVal, overrideVal) {
    const ov = (overrideVal || "").trim();
    if (ov) {
      if (/^0x[0-9a-fA-F]{64}$/.test(ov)) return ov;
      return "0x" + BigInt(ov).toString(16).padStart(64, "0");
    }
    return "0x" + BigInt(idVal || "1").toString(16).padStart(64, "0");
  }

  function vaultSlot() {
    return toBytes32FromId($("vaultId").value, $("vaultSlotOverride").value);
  }
  function noteSrcSlot() {
    return toBytes32FromId($("noteSrcId").value, $("noteSrcOverride").value);
  }
  function noteDstSlot() {
    return toBytes32FromId($("noteDstId").value, $("noteDstOverride").value);
  }

  function revertHint(actionName) {
    switch (actionName) {
      case "liquidate":
        return " (Hint: switch signer to #1 Liquidator, ensure vault has borrowed > 0, and protocol is active.)";
      case "post_collateral":
      case "borrow":
      case "repay":
        return " (Hint: switch signer to the vault's borrower, open the vault first, and check amount bounds.)";
      case "mint_note":
      case "burn_note":
      case "set_active(false)":
      case "set_active(true)":
        return " (Hint: requires contract owner signer #0.)";
      default:
        return "";
    }
  }

  // Init static displays
  $("kpiBytecodeSize").textContent = `${ART.evmBytecodeBytes.toLocaleString()} B`;
  $("zorkSourceBox").textContent = ART.zorkSource;
  $("accrueTs").value = Math.floor(Date.now() / 1000);

  // Chain tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".chain-view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      $(`view-${btn.dataset.chain}`).classList.add("active");
    });
  });

  // Connect MetaMask
  $("btnWallet").addEventListener("click", async () => {
    try {
      if (!window.ethereum) throw new Error("No injected wallet found. Use Local Anvil mode or install MetaMask.");
      provider = new ethers.BrowserProvider(window.ethereum);
      await provider.send("eth_requestAccounts", []);
      signer = await provider.getSigner();
      mode = "metamask";
      $("anvilAccountRow").style.display = "none";
      const addr = await signer.getAddress();
      const net = await provider.getNetwork();
      setConn(`Wallet ${shortAddr(addr)} (chain ${net.chainId})`, "dot-green");
      if (!$("initLiquidator").value) $("initLiquidator").value = addr;
      log(`Connected MetaMask ${addr} on chain ${net.chainId}`, "ok");
      if ($("contractAddr").value.trim()) attachContract($("contractAddr").value.trim());
    } catch (e) {
      log(e.message || String(e), "err");
    }
  });

  // Connect Local Anvil
  $("btnAnvil").addEventListener("click", async () => {
    try {
      provider = new ethers.JsonRpcProvider(ANVIL_URL);
      const net = await provider.getNetwork();
      const rawAccts = await provider.send("eth_accounts", []);
      if (!rawAccts.length) throw new Error("Anvil returned no unlocked accounts.");
      const sel = $("anvilAccountSelect");
      sel.innerHTML = "";
      rawAccts.slice(0, 5).forEach((a, idx) => {
        const opt = document.createElement("option");
        opt.value = a;
        const role = idx === 0 ? "owner" : idx === 1 ? "liquidator" : idx === 2 ? "borrower" : `acct #${idx}`;
        opt.textContent = `#${idx} (${role}) — ${shortAddr(a)}`;
        sel.appendChild(opt);
      });
      signer = await provider.getSigner(rawAccts[0]);
      mode = "anvil";
      $("anvilAccountRow").style.display = "flex";
      $("initLiquidator").value = rawAccts[1] || rawAccts[0];
      setConn(`Anvil ${shortAddr(rawAccts[0])} (chain ${net.chainId})`, "dot-green");
      log(`Connected Local Anvil (${ANVIL_URL}, chain ${net.chainId})`, "ok");
      if ($("contractAddr").value.trim()) attachContract($("contractAddr").value.trim());
    } catch (e) {
      log(`Cannot reach Local Anvil at ${ANVIL_URL}. Start it with: anvil`, "err");
    }
  });

  $("anvilAccountSelect").addEventListener("change", async (e) => {
    if (mode !== "anvil" || !provider) return;
    signer = await provider.getSigner(e.target.value);
    const net = await provider.getNetwork();
    setConn(`Anvil ${shortAddr(e.target.value)} (chain ${net.chainId})`, "dot-green");
    if (contract) contract = contract.connect(signer);
    log(`Switched active signer to ${shortAddr(e.target.value)}`, "info");
    await refreshAll();
  });

  function attachContract(addr) {
    if (!signer) throw new Error("Connect Local Anvil or MetaMask first.");
    if (!ethers.isAddress(addr)) throw new Error("Invalid contract address.");
    contract = new ethers.Contract(addr, ART.evmAbi, signer);
    $("contractAddr").value = addr;
    log(`Attached to CrossChainLending at ${addr}`, "ok");
  }

  $("btnAttach").addEventListener("click", async () => {
    try {
      attachContract($("contractAddr").value.trim());
      await refreshAll();
    } catch (e) {
      log(e.message || String(e), "err");
    }
  });

  $("btnDeploy").addEventListener("click", async () => {
    try {
      if (!signer) throw new Error("Connect Local Anvil or MetaMask first.");
      const liq = $("initLiquidator").value.trim();
      const interval = BigInt($("initInterval").value || "30");
      const rate = BigInt($("initRate").value || "300");
      if (!ethers.isAddress(liq)) throw new Error("Enter a valid liquidator address.");
      log(`Deploying CrossChainLending (${ART.evmBytecodeBytes} B native Zork bytecode)...`, "info");
      const factory = new ethers.ContractFactory(ART.evmAbi, ART.evmBytecode, signer);
      const deployed = await factory.deploy(liq, interval, rate);
      await deployed.waitForDeployment();
      const addr = await deployed.getAddress();
      attachContract(addr);
      log(`Deployed at ${addr}`, "ok");
      await refreshAll();
    } catch (e) {
      log(`Deploy failed: ${e.shortMessage || e.message || e}`, "err");
    }
  });

  async function refreshAll() {
    if (!contract) return;
    try {
      const [name, tagHex, totalDebt] = await Promise.all([
        contract.get_market_name(),
        contract.get_market_tag(),
        contract.get_total_debt(),
      ]);
      $("kpiMarketName").textContent = name;
      let tagText = tagHex;
      try { tagText = ethers.toUtf8String(tagHex); } catch (_) {}
      $("kpiMarketTag").textContent = `tag: ${tagText}`;
      $("kpiTotalDebt").textContent = totalDebt.toString();

      await readVault();
      await readNote();
    } catch (e) {
      log(`Refresh warning: ${e.shortMessage || e.message || e}`, "err");
    }
  }

  async function readVault() {
    if (!contract || !signer) return;
    const who = await signer.getAddress();
    const vid = BigInt($("vaultId").value || "1");
    const [col, debt] = await Promise.all([
      contract.get_collateral(who, vid),
      contract.get_debt(who, vid),
    ]);
    $("kpiVaultStats").textContent = `${col} / ${debt}`;
    const bar = $("healthBar");
    if (debt === 0n) {
      bar.style.width = col > 0n ? "100%" : "0%";
      bar.style.background = "var(--green)";
      $("kpiHealth").textContent = col > 0n ? "ratio: ∞ (debt-free)" : "ratio: —";
    } else {
      const ratio = Number((col * 100n) / debt);
      const pct = Math.max(8, Math.min(100, Math.round(ratio / 2)));
      bar.style.width = `${pct}%`;
      bar.style.background = ratio >= 150 ? "var(--green)" : ratio >= 100 ? "var(--amber)" : "var(--danger)";
      $("kpiHealth").textContent = `collateral ratio: ${ratio}%`;
    }
  }

  async function readNote() {
    if (!contract) return;
    const bal = await contract.note_balance(noteSrcSlot());
    $("kpiNoteBal").textContent = bal.toString();
  }

  async function sendAction(label, fn) {
    try {
      requireContract();
      log(`Sending ${label}...`, "info");
      const tx = await fn();
      const rc = await tx.wait();
      const events = (rc.logs || []).map((l) => {
        try {
          const parsed = contract.interface.parseLog(l);
          return parsed ? `${parsed.name}(${parsed.args.map(String).join(", ")})` : null;
        } catch (_) {
          return null;
        }
      }).filter(Boolean);
      log(
        `${label} confirmed · tx ${shortAddr(rc.hash)} · gas ${rc.gasUsed}${events.length ? ` · events: ${events.join(" | ")}` : ""}`,
        "ok"
      );
      await refreshAll();
    } catch (e) {
      log(`${label} reverted/failed: ${e.shortMessage || e.message || e}${revertHint(label)}`, "err");
    }
  }

  $("btnRefresh").addEventListener("click", refreshAll);
  $("btnQueryVault").addEventListener("click", () => readVault().then(() => log("Vault stats refreshed.", "info")));
  $("btnReadNote").addEventListener("click", () => readNote().then(() => log("Note balance refreshed.", "info")));
  $("vaultId").addEventListener("change", () => contract && readVault());
  $("noteSrcId").addEventListener("change", () => contract && readNote());

  $("btnOpenVault").addEventListener("click", () =>
    sendAction("open_vault", () =>
      contract.open_vault(vaultSlot(), BigInt($("vaultId").value), BigInt($("vaultTier").value))
    )
  );
  $("btnPostCollateral").addEventListener("click", () =>
    sendAction("post_collateral", () =>
      contract.post_collateral(vaultSlot(), BigInt($("vaultId").value), BigInt($("vaultAmount").value))
    )
  );
  $("btnBorrow").addEventListener("click", () =>
    sendAction("borrow", () =>
      contract.borrow(vaultSlot(), BigInt($("vaultId").value), BigInt($("vaultAmount").value))
    )
  );
  $("btnRepay").addEventListener("click", () =>
    sendAction("repay", () =>
      contract.repay(vaultSlot(), BigInt($("vaultId").value), BigInt($("vaultAmount").value))
    )
  );
  $("btnLiquidate").addEventListener("click", () =>
    sendAction("liquidate", () =>
      contract.liquidate(vaultSlot(), BigInt($("vaultId").value))
    )
  );

  $("btnMintNote").addEventListener("click", () =>
    sendAction("mint_note", () =>
      contract.mint_note(noteSrcSlot(), BigInt($("noteAmount").value))
    )
  );
  $("btnTransferNote").addEventListener("click", () =>
    sendAction("transfer_note", () =>
      contract.transfer_note(noteSrcSlot(), noteDstSlot(), BigInt($("noteAmount").value))
    )
  );
  $("btnBurnNote").addEventListener("click", () =>
    sendAction("burn_note", () =>
      contract.burn_note(noteSrcSlot(), BigInt($("noteAmount").value))
    )
  );

  $("btnAccrue").addEventListener("click", () =>
    sendAction("accrue_interest", () => contract.accrue_interest(BigInt($("accrueTs").value)))
  );
  $("btnPause").addEventListener("click", () =>
    sendAction("set_active(false)", () => contract.set_active(false))
  );
  $("btnUnpause").addEventListener("click", () =>
    sendAction("set_active(true)", () => contract.set_active(true))
  );

  $("btnCheckUpkeep").addEventListener("click", async () => {
    try {
      requireContract();
      const addr = await contract.getAddress();
      const data = "0x6e04ff0d" + "0".repeat(62) + "20" + "0".repeat(64);
      const raw = await provider.call({ to: addr, data });
      const needed = BigInt("0x" + raw.slice(2, 66)) !== 0n;
      $("upkeepStatus").textContent = `upkeep: ${needed ? "READY ✓" : "waiting"}`;
      log(`checkUpkeep(bytes) -> upkeepNeeded=${needed}`, "info");
    } catch (e) {
      log(`checkUpkeep failed: ${e.shortMessage || e.message || e}`, "err");
    }
  });

  $("btnClearLog").addEventListener("click", () => {
    $("consoleLog").innerHTML = "";
  });

  // Render Solana Anchor-compatible IDL & live Borsh encoder
  function renderSolanaIdl() {
    const idl = ART.solanaIdl;
    const list = $("solIxList");
    const errBox = $("solErrorList");

    idl.instructions.forEach((ix, idx) => {
      const btn = document.createElement("button");
      btn.className = `ix-item ${idx === 0 ? "active" : ""}`;
      btn.innerHTML = `<span>${ix.name}</span><span class="muted">disc ${ix.discriminant}</span>`;
      btn.addEventListener("click", () => {
        document.querySelectorAll(".ix-item").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        showSolIx(ix);
      });
      list.appendChild(btn);
    });

    (idl.errors || []).forEach((er) => {
      const chip = document.createElement("span");
      chip.className = "err-chip";
      chip.textContent = `${er.code}: ${er.name}`;
      chip.title = er.msg;
      errBox.appendChild(chip);
    });

    if (idl.instructions.length) showSolIx(idl.instructions[0]);
  }

  function showSolIx(ix) {
    const accts = (ix.accounts || [])
      .map((a) => `<code>${a.name}</code> (${a.isMut ? "mut" : "ro"})`)
      .join(", ");
    const args = (ix.args || []).map((a) => `<code>${a.name}: ${a.type}</code>`).join(", ");
    $("solIxDetail").innerHTML =
      `<strong>${ix.name}</strong> · discriminant <code>${ix.discriminant}</code> · automated: <code>${ix.automated}</code><br/>` +
      `Accounts: ${accts || "none"}<br/>Args: ${args || "none"}`;

    const bytes = [ix.discriminant];
    (ix.accounts || []).forEach(() => bytes.push(1, ...new Array(15).fill(0)));
    (ix.args || []).forEach((a) => {
      if (a.type === "pubkey") {
        bytes.push(...new Array(32).fill(0x11));
      } else if (a.type === "string" || a.type === "bytes") {
        const s = [0x5a, 0x6f, 0x72, 0x6b];
        bytes.push(s.length, 0, 0, 0, ...s);
      } else {
        bytes.push(1, ...new Array(15).fill(0));
      }
    });
    const hex = bytes.map((b) => b.toString(16).padStart(2, "0")).join("");
    $("solPayloadHex").textContent =
      `// Sample Solana ix_data (${bytes.length} bytes)\n` +
      `// Layout: [disc: u8] [record_ids: 16B LE each] [args: pubkey=32B, int=16B LE, str/bytes=u32+UTF8]\n` +
      `0x${hex}`;
  }

  renderSolanaIdl();
})();
