const vscode = require("vscode");
const cp = require("child_process");

function activate(context) {
  const diags = vscode.languages.createDiagnosticCollection("zork");
  const cfg = vscode.workspace.getConfiguration("zork");
  const lspPath = cfg.get("lspPath", "zork-lsp");

  // Spawn native zork-lsp binary over stdio when available
  let proc = null;
  try {
    proc = cp.spawn(lspPath, [], { stdio: ["pipe", "pipe", "ignore"] });
    proc.on("error", () => { proc = null; });
    context.subscriptions.push({ dispose: () => { if (proc) proc.kill(); } });
  } catch (_) {
    proc = null;
  }

  const completions = [
    ["std::token", "Standard linear token module"],
    ["std::access", "Two-step ownership and Guardian pause"],
    ["std::dao", "Governance proposals, voting, and execution"],
    ["std::autopay", "Automated recurring subscriptions"],
    ["std::math", "Checked arithmetic and bps helpers"],
    ["std::escrow", "Two-party atomic escrow"],
    ["std::vesting", "Cliff + automated vesting schedule"],
    ["std::multisig", "M-of-N multisig approvals and execution"],
    ["contract", "Declare a Zork smart contract"],
    ["entity", "Declare shared on-chain state"],
    ["resource", "Declare linear Move-style value"],
    ["init", "Deploy-time constructor"],
    ["action", "State-changing entrypoint (requires `by`)"],
    ["automated", "Keeper-triggered schedule (`every ... when ...`)"],
    ["invariant", "Z3 SMT-verified contract property"],
    ["Amount<u128, decimals: 6>", "Domain-safe fixed-decimal token amount"],
    ["List<Address>", "Dynamic list type"],
    ["Array<u128, 4>", "Fixed-length array type"],
    ["Map<Address, u128>", "Key-value mapping type"],
  ];

  const hoverDocs = {
    entity: "Shared on-chain record passed explicitly as `name: Type` or `name: mut Type`.",
    resource: "Linear Move-style value: cannot be double-destroyed (`E0203`) or self-transferred (`E0208`).",
    by: "Mandatory authorization clause (`by caller`, `by anyone`, `by owner`, or `by <expr>`). Checked by `E0201`.",
    automated: "Keeper-triggered automation (`automated every <interval> [when <cond>]`). Emits Chainlink `checkUpkeep`/`performUpkeep` on EVM.",
    init: "Deploy-time constructor. On EVM, decodes ABI-encoded args via `codecopy` and rejects `address(0)`.",
    invariant: "Formal contract property checked with Z3 via `zorkc verify`.",
    Amount: "Decimal-safe numeric type (`Amount<u128, decimals: N>`). Prevents mixing decimals (`E0204`).",
    view: "Read-only query function; mutations and external calls are rejected (`E0206`).",
  };

  context.subscriptions.push(
    diags,
    vscode.languages.registerCompletionItemProvider("zork", {
      provideCompletionItems() {
        return completions.map(([label, detail]) => {
          const item = new vscode.CompletionItem(label, vscode.CompletionItemKind.Keyword);
          item.detail = detail;
          return item;
        });
      },
    }, ":", "."),
    vscode.languages.registerHoverProvider("zork", {
      provideHover(document, position) {
        const range = document.getWordRangeAtPosition(position);
        if (!range) return null;
        const word = document.getText(range);
        const doc = hoverDocs[word];
        return doc ? new vscode.Hover(new vscode.MarkdownString(`**\`${word}\`** — ${doc}`)) : null;
      },
    })
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
