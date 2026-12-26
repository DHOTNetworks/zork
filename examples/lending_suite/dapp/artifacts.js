// Auto-generated from `zorkc build examples/lending_suite/lending.zork --target all`
window.ZORK_LEND_ARTIFACTS = {
  contractName: 'CrossChainLending',
  compilerVersion: 'zorkc v0.4.5',
  evmBytecodeBytes: 3807,
  evmBytecode: "0x3461022157336001556060606038035f395f5160a01c6102215760205160401c6102215760405160101c610221575f5f51141515610221575f602051111561022157600660e05260e05154806001166001905061006157505f6101205261006f565b60011c601f0160051c610120525b7f5a6f726b4c656e6400000000000000000000000000000000000000000000001060e051555f6101205111156100d757602060e020610100525f610140525b610120516101405110156100d7575f6101405161010051015560016101405101610140526100ae565b600760e05260e0515480600116600190506100f757505f61012052610105565b60011c601f0160051c610120525b7f5a4c2d555344000000000000000000000000000000000000000000000000000c60e051555f61012051111561016d57602060e020610100525f610140525b6101205161014051101561016d575f610140516101005101556001610140510161014052610144565b61012c600855601e6009556001600a555f600b555f600c555f600d555f5f600e6080526060526040606020555f5f600f60805260605260406060205561012c5f601060805260605260406060205560015f60116080526060526040606020555f5f60126080526060526040606020555f5f60136080526060526040606020555f516014556020516009556040516008556001600a555f600b555f600c555f600d55610213565b610cba6102255f39610cba5ff35b5f5ffd60043610610cb6575f3560e01c80636a65aa1b146100d7578063c835d3791461016c57806311184433146102015780630af827f91461024757806370a032571461028d578063275531eb1461029d578063e855d2bf146102c1578063d7221910146103a0578063c08c6ea0146104b1578063b361bfc2146105dd5780635937d8ba146106eb578063d88cdc811461084f578063cb7555f4146108f7578063caf7c904146109ad57806365aa14f514610aa957806381c4d34414610b575780636e04ff0d14610b9c5780634585e33b14610c4957610cb6565b5034610cb6576006806080525460a05260205f52600160a051166101105760ff60a0511660011c60205260ff1960a0511660405260605ff35b60a05160011c8060c052602052602060802060e0525f610100525b60c05161010051101561015c576101005160051c60e05101546101005160400152602061010051016101005261012b565b601f19601f60c05101166040015ff35b5034610cb6576007806080525460a05260205f52600160a051166101a55760ff60a0511660011c60205260ff1960a0511660405260605ff35b60a05160011c8060c052602052602060802060e0525f610100525b60c0516101005110156101f1576101005160051c60e0510154610100516040015260206101005101610100526101c0565b601f19601f60c05101166040015ff35b5034610cb65760443610610cb65760043560a01c610cb65760243560401c610cb6576015600435906020525f5260405f20602435906020525f5260405f20545f5260205ff35b5034610cb65760443610610cb65760043560a01c610cb65760243560401c610cb6576016600435906020525f5260405f20602435906020525f5260405f20545f5260205ff35b5034610cb657600c545f5260205ff35b5034610cb65760243610610cb65760043560176020525f5260405f20545f5260205ff35b5034610cb6575f54610cb65760015f5560643610610cb65760243560401c610cb65760443560081c610cb657600a5415610cb6575f6044351115610cb6573360043560186020525f5260405f20555f600435600e6020525f5260405f20555f600435600f6020525f5260405f205560085460043560106020525f5260405f205560443560043560116020525f5260405f20555f60043560136020525f5260405f205560443560a052336024357f7a6dcc0aefd8e5635857feef680cd190fa99e1d9e16317b3d8b33958eb197d2d602060a0a36044355f525f5f5560205ff35b5034610cb6575f54610cb65760015f5560643610610cb65760243560401c610cb65760443560801c610cb6573315610cb65760043560186020525f5260405f2054331415610cb657600a5415610cb6575f6044351115610cb657604435600435600e6020525f5260405f205480910180919010610cb6578060801c610cb65760a05260a051600435600e6020525f5260405f205560a051601533906020525f5260405f20602435906020525f5260405f2055604435600b5480910180919010610cb6578060801c610cb65760c05260c051600b5560443560e052336024357fc6f476a48d735a1d59b791db849c53a23538c308606462cb8a05735656071499602060e0a360a0515f525f5f5560205ff35b5034610cb6575f54610cb65760015f5560643610610cb65760243560401c610cb65760443560801c610cb6573315610cb65760043560186020525f5260405f2054331415610cb657600a5415610cb6575f6044351115610cb657604435600435600e6020525f5260405f2054101515610cb657604435600435600f6020525f5260405f205480910180919010610cb6578060801c610cb65760c05260c051600435600f6020525f5260405f205560c051601633906020525f5260405f20602435906020525f5260405f2055604435600c5480910180919010610cb6578060801c610cb65760e05260e051600c5560443561010052336024357ffe860d74fdd0842d4a0d35a2ba5b6ec56ea928d9cbab262cd6c8bc8d5b6c6cc96020610100a360c0515f525f5f5560205ff35b5034610cb6575f54610cb65760015f5560643610610cb65760243560401c610cb65760443560801c610cb6573315610cb65760043560186020525f5260405f2054331415610cb6575f6044351115610cb657604435600435600f6020525f5260405f2054101515610cb657604435600435600f6020525f5260405f2054818110610cb6570360c05260c051600435600f6020525f5260405f205560c051601633906020525f5260405f20602435906020525f5260405f2055604435600c54818110610cb6570360e05260e051600c5560443561010052336024357fdb78a6539d719d4ef0a8562548f2e5c032f052ea630da4ee2413a3fabaa533856020610100a360c0515f525f5f5560205ff35b5034610cb6575f54610cb65760015f5560443610610cb65760243560401c610cb6573315610cb657601454331415610cb657600a5415610cb6575f600435600f6020525f5260405f20541115610cb6575f60a052600435600f6020525f5260405f2054600435600e6020525f5260405f20541160c05260c05161076d57610784565b600435600f6020525f5260405f205460a05261079b565b600435600e6020525f5260405f205460a05261079b565b600160043560136020525f5260405f205560a051600435600e6020525f5260405f2054818110610cb6570360e05260e051600435600e6020525f5260405f2055600435600f6020525f5260405f2054600c54818110610cb657036101005261010051600c555f600435600f6020525f5260405f205560a05161012052336024357fa46ee19384487b5f134316fe2fc99465a0498a7d2194ddf0f7f0a126634f50886020610120a360a0515f525f5f5560205ff35b5034610cb6575f54610cb65760015f5560243610610cb65760043560401c610cb6576021544210610cb657600954420180429010610cb657602155600a5415610cb657600a5415610cb6576001600d5480910180919010610cb6578060401c610cb657608052608051600d5560043560a0526080517f721a8b031db3ef747c0db6a73ca9c8590a8a0dfbbb06529c0f7f0ddeed9b93f6602060a0a26080515f525f5f5560205ff35b5034610cb6575f54610cb65760015f5560443610610cb65760243560801c610cb6573315610cb657600154331415610cb657600a5415610cb6575f6024351115610cb6573360043560236020525f5260405f205560243560043560176020525f5260405f20805480920180839010610cb6578060801c610cb65790555060243560a052337fd881851441a621550068f2cfda8eb624ed952b0eaf89e15878c494a42b35918d602060a0a260015f525f5f5560205ff35b5034610cb6575f54610cb65760015f5560643610610cb65760443560801c610cb6573315610cb65760043560236020525f5260405f2054331415610cb6575f6044351115610cb65760443560043560176020525f5260405f2054101515610cb65760443560043560176020525f5260405f208054828110610cb657829003905560243560176020525f5260405f20805480920180839010610cb6578060801c610cb65790555060443560c05260243560236020525f5260405f205460043560236020525f5260405f20547fdec227642e1c1fa0fbca8b4af479ea035d452beb8d12edfa65601a3319ebebc7602060c0a360015f525f5f5560205ff35b5034610cb6575f54610cb65760015f5560443610610cb65760243560801c610cb6573315610cb657600154331415610cb6575f6024351115610cb65760243560043560176020525f5260405f2054101515610cb65760243560043560176020525f5260405f208054828110610cb65782900390555060243560c052337fcc61d47125ad9e1d13568d363cddc8067546e82bfeb445adb89ab1f8a2dd171d602060c0a260015f525f5f5560205ff35b5034610cb6575f54610cb65760015f5560243610610cb657600160043511610cb6573315610cb657600154331415610cb657600435600a556004355f525f5f5560205ff35b505f5f525f60205236604411610bdd576024360360043511610cb657600460043501604052604051356020526020604051015f525f51360360205111610cb6575b602154421015610bfc575f5f5260406020525f6040525f60605260805ff35b5f5160805260205160a05260015f526040602052600460a051018060405263d88cdc8160e01b60605260a05115610c4357601f01601f191660600160a0516080516064375ff35b5060805ff35b5034610cb65760443610610cb657600435602436038111610cb65760040180358060049010610cb657906020018036038211610cb657803560e01c8063d88cdc8114610c9457610cb6565b508181608037505f5f826080305af43d5f60803e610cb1573d6080fd5b3d6080f35b5f5ffd",
  evmAbi: [
  {
    "type": "constructor",
    "inputs": [
      {
        "name": "liquidator",
        "type": "address"
      },
      {
        "name": "accrual_interval",
        "type": "uint64"
      },
      {
        "name": "base_rate_bps",
        "type": "uint16"
      }
    ],
    "stateMutability": "nonpayable"
  },
  {
    "type": "function",
    "name": "get_market_name",
    "inputs": [],
    "outputs": [
      {
        "name": "",
        "type": "string"
      }
    ],
    "stateMutability": "view"
  },
  {
    "type": "function",
    "name": "get_market_tag",
    "inputs": [],
    "outputs": [
      {
        "name": "",
        "type": "bytes"
      }
    ],
    "stateMutability": "view"
  },
  {
    "type": "function",
    "name": "get_collateral",
    "inputs": [
      {
        "name": "user",
        "type": "address"
      },
      {
        "name": "vault_id",
        "type": "uint64"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "uint128"
      }
    ],
    "stateMutability": "view"
  },
  {
    "type": "function",
    "name": "get_debt",
    "inputs": [
      {
        "name": "user",
        "type": "address"
      },
      {
        "name": "vault_id",
        "type": "uint64"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "uint128"
      }
    ],
    "stateMutability": "view"
  },
  {
    "type": "function",
    "name": "get_total_debt",
    "inputs": [],
    "outputs": [
      {
        "name": "",
        "type": "uint128"
      }
    ],
    "stateMutability": "view"
  },
  {
    "type": "function",
    "name": "note_balance",
    "inputs": [
      {
        "name": "note",
        "type": "bytes32"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "uint128"
      }
    ],
    "stateMutability": "view"
  },
  {
    "type": "function",
    "name": "open_vault",
    "inputs": [
      {
        "name": "vault",
        "type": "bytes32"
      },
      {
        "name": "vault_id",
        "type": "uint64"
      },
      {
        "name": "tier",
        "type": "uint8"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "uint8"
      }
    ],
    "stateMutability": "nonpayable"
  },
  {
    "type": "event",
    "name": "VaultOpened",
    "inputs": [
      {
        "name": "vault_id",
        "type": "uint64",
        "indexed": true
      },
      {
        "name": "borrower",
        "type": "address",
        "indexed": true
      },
      {
        "name": "tier",
        "type": "uint8",
        "indexed": false
      }
    ],
    "anonymous": false
  },
  {
    "type": "function",
    "name": "post_collateral",
    "inputs": [
      {
        "name": "vault",
        "type": "bytes32"
      },
      {
        "name": "vault_id",
        "type": "uint64"
      },
      {
        "name": "amount",
        "type": "uint128"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "uint128"
      }
    ],
    "stateMutability": "nonpayable"
  },
  {
    "type": "event",
    "name": "CollateralPosted",
    "inputs": [
      {
        "name": "vault_id",
        "type": "uint64",
        "indexed": true
      },
      {
        "name": "borrower",
        "type": "address",
        "indexed": true
      },
      {
        "name": "amount",
        "type": "uint128",
        "indexed": false
      }
    ],
    "anonymous": false
  },
  {
    "type": "function",
    "name": "borrow",
    "inputs": [
      {
        "name": "vault",
        "type": "bytes32"
      },
      {
        "name": "vault_id",
        "type": "uint64"
      },
      {
        "name": "amount",
        "type": "uint128"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "uint128"
      }
    ],
    "stateMutability": "nonpayable"
  },
  {
    "type": "event",
    "name": "LoanDrawn",
    "inputs": [
      {
        "name": "vault_id",
        "type": "uint64",
        "indexed": true
      },
      {
        "name": "borrower",
        "type": "address",
        "indexed": true
      },
      {
        "name": "amount",
        "type": "uint128",
        "indexed": false
      }
    ],
    "anonymous": false
  },
  {
    "type": "function",
    "name": "repay",
    "inputs": [
      {
        "name": "vault",
        "type": "bytes32"
      },
      {
        "name": "vault_id",
        "type": "uint64"
      },
      {
        "name": "amount",
        "type": "uint128"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "uint128"
      }
    ],
    "stateMutability": "nonpayable"
  },
  {
    "type": "event",
    "name": "LoanRepaid",
    "inputs": [
      {
        "name": "vault_id",
        "type": "uint64",
        "indexed": true
      },
      {
        "name": "borrower",
        "type": "address",
        "indexed": true
      },
      {
        "name": "amount",
        "type": "uint128",
        "indexed": false
      }
    ],
    "anonymous": false
  },
  {
    "type": "function",
    "name": "liquidate",
    "inputs": [
      {
        "name": "vault",
        "type": "bytes32"
      },
      {
        "name": "vault_id",
        "type": "uint64"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "uint128"
      }
    ],
    "stateMutability": "nonpayable"
  },
  {
    "type": "event",
    "name": "VaultLiquidated",
    "inputs": [
      {
        "name": "vault_id",
        "type": "uint64",
        "indexed": true
      },
      {
        "name": "liquidator",
        "type": "address",
        "indexed": true
      },
      {
        "name": "seized",
        "type": "uint128",
        "indexed": false
      }
    ],
    "anonymous": false
  },
  {
    "type": "function",
    "name": "accrue_interest",
    "inputs": [
      {
        "name": "ts",
        "type": "uint64"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "uint64"
      }
    ],
    "stateMutability": "nonpayable"
  },
  {
    "type": "event",
    "name": "InterestAccrued",
    "inputs": [
      {
        "name": "tick",
        "type": "uint64",
        "indexed": true
      },
      {
        "name": "ts",
        "type": "uint64",
        "indexed": false
      }
    ],
    "anonymous": false
  },
  {
    "type": "function",
    "name": "mint_note",
    "inputs": [
      {
        "name": "note",
        "type": "bytes32"
      },
      {
        "name": "amount",
        "type": "uint128"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "bool"
      }
    ],
    "stateMutability": "nonpayable"
  },
  {
    "type": "event",
    "name": "NoteMinted",
    "inputs": [
      {
        "name": "owner",
        "type": "address",
        "indexed": true
      },
      {
        "name": "amount",
        "type": "uint128",
        "indexed": false
      }
    ],
    "anonymous": false
  },
  {
    "type": "function",
    "name": "transfer_note",
    "inputs": [
      {
        "name": "src",
        "type": "bytes32"
      },
      {
        "name": "dst",
        "type": "bytes32"
      },
      {
        "name": "amount",
        "type": "uint128"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "bool"
      }
    ],
    "stateMutability": "nonpayable"
  },
  {
    "type": "event",
    "name": "NoteTransferred",
    "inputs": [
      {
        "name": "from",
        "type": "address",
        "indexed": true
      },
      {
        "name": "to",
        "type": "address",
        "indexed": true
      },
      {
        "name": "amount",
        "type": "uint128",
        "indexed": false
      }
    ],
    "anonymous": false
  },
  {
    "type": "function",
    "name": "burn_note",
    "inputs": [
      {
        "name": "note",
        "type": "bytes32"
      },
      {
        "name": "amount",
        "type": "uint128"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "bool"
      }
    ],
    "stateMutability": "nonpayable"
  },
  {
    "type": "event",
    "name": "NoteBurned",
    "inputs": [
      {
        "name": "owner",
        "type": "address",
        "indexed": true
      },
      {
        "name": "amount",
        "type": "uint128",
        "indexed": false
      }
    ],
    "anonymous": false
  },
  {
    "type": "function",
    "name": "set_active",
    "inputs": [
      {
        "name": "active",
        "type": "bool"
      }
    ],
    "outputs": [
      {
        "name": "",
        "type": "bool"
      }
    ],
    "stateMutability": "nonpayable"
  }
],
  solanaIdl: {
  "name": "CrossChainLending",
  "version": "2",
  "target": "sbf-solana-solana",
  "metadata": {
    "name": "CrossChainLending",
    "version": "2",
    "spec": "zork-0.4",
    "discriminant": "u8"
  },
  "instructions": [
    {
      "name": "get_market_name",
      "discriminant": 0,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": false,
          "writable": false,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": []
    },
    {
      "name": "get_market_tag",
      "discriminant": 1,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": false,
          "writable": false,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": []
    },
    {
      "name": "get_collateral",
      "discriminant": 2,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": false,
          "writable": false,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "user",
          "type": "pubkey"
        },
        {
          "name": "vault_id",
          "type": "u64"
        }
      ]
    },
    {
      "name": "get_debt",
      "discriminant": 3,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": false,
          "writable": false,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "user",
          "type": "pubkey"
        },
        {
          "name": "vault_id",
          "type": "u64"
        }
      ]
    },
    {
      "name": "get_total_debt",
      "discriminant": 4,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": false,
          "writable": false,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": []
    },
    {
      "name": "note_balance",
      "discriminant": 5,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "note",
          "type": "account<CollateralNote>",
          "role": "account",
          "isMut": false,
          "writable": false,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": []
    },
    {
      "name": "open_vault",
      "discriminant": 6,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": false,
          "writable": false,
          "isSigner": false,
          "signer": false
        },
        {
          "name": "vault",
          "type": "account<LoanVault>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "vault_id",
          "type": "u64"
        },
        {
          "name": "tier",
          "type": "u8"
        }
      ]
    },
    {
      "name": "post_collateral",
      "discriminant": 7,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        },
        {
          "name": "vault",
          "type": "account<LoanVault>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "vault_id",
          "type": "u64"
        },
        {
          "name": "amount",
          "type": "u128"
        }
      ]
    },
    {
      "name": "borrow",
      "discriminant": 8,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        },
        {
          "name": "vault",
          "type": "account<LoanVault>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "vault_id",
          "type": "u64"
        },
        {
          "name": "amount",
          "type": "u128"
        }
      ]
    },
    {
      "name": "repay",
      "discriminant": 9,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        },
        {
          "name": "vault",
          "type": "account<LoanVault>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "vault_id",
          "type": "u64"
        },
        {
          "name": "amount",
          "type": "u128"
        }
      ]
    },
    {
      "name": "liquidate",
      "discriminant": 10,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        },
        {
          "name": "vault",
          "type": "account<LoanVault>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "vault_id",
          "type": "u64"
        }
      ]
    },
    {
      "name": "accrue_interest",
      "discriminant": 11,
      "automated": true,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "ts",
          "type": "u64"
        }
      ]
    },
    {
      "name": "mint_note",
      "discriminant": 12,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": false,
          "writable": false,
          "isSigner": false,
          "signer": false
        },
        {
          "name": "note",
          "type": "account<CollateralNote>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "amount",
          "type": "u128"
        }
      ]
    },
    {
      "name": "transfer_note",
      "discriminant": 13,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "src",
          "type": "account<CollateralNote>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        },
        {
          "name": "dst",
          "type": "account<CollateralNote>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "amount",
          "type": "u128"
        }
      ]
    },
    {
      "name": "burn_note",
      "discriminant": 14,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": false,
          "writable": false,
          "isSigner": false,
          "signer": false
        },
        {
          "name": "note",
          "type": "account<CollateralNote>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "amount",
          "type": "u128"
        }
      ]
    },
    {
      "name": "set_active",
      "discriminant": 15,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "active",
          "type": "bool"
        }
      ]
    },
    {
      "name": "init",
      "discriminant": 16,
      "automated": false,
      "cpi": false,
      "accounts": [
        {
          "name": "cfg",
          "type": "account<ProtocolConfig>",
          "role": "account",
          "isMut": true,
          "writable": true,
          "isSigner": false,
          "signer": false
        }
      ],
      "args": [
        {
          "name": "liquidator",
          "type": "pubkey"
        },
        {
          "name": "accrual_interval",
          "type": "u64"
        },
        {
          "name": "base_rate_bps",
          "type": "u16"
        }
      ]
    }
  ],
  "errors": [
    {
      "code": 1,
      "name": "InvalidAccountCount",
      "msg": "Account count exceeds MAX_ACCOUNTS or CPI account index is out of bounds"
    },
    {
      "code": 2,
      "name": "MissingStateAccount",
      "msg": "Program state account is missing or uninitialized"
    },
    {
      "code": 3,
      "name": "EmptyInstructionData",
      "msg": "Instruction data is empty"
    },
    {
      "code": 4,
      "name": "StorageFull",
      "msg": "KV store has no slots or is full"
    },
    {
      "code": 5,
      "name": "AlreadyInitialized",
      "msg": "Contract is already initialized"
    },
    {
      "code": 6,
      "name": "DivisionByZero",
      "msg": "Division or remainder by zero or signed overflow"
    },
    {
      "code": 7,
      "name": "AccountNotWritable",
      "msg": "Required writable account is read-only"
    },
    {
      "code": 8,
      "name": "InvalidAccountOwner",
      "msg": "Account owner or executable check failed"
    },
    {
      "code": 9,
      "name": "InvalidInstructionData",
      "msg": "Instruction data too short or argument out of range"
    },
    {
      "code": 10,
      "name": "ConstraintViolation",
      "msg": "Precondition or require constraint failed"
    },
    {
      "code": 11,
      "name": "ArithmeticOverflow",
      "msg": "Checked arithmetic overflow, underflow, or division/remainder error"
    },
    {
      "code": 12,
      "name": "Revert",
      "msg": "Explicit revert or deleted record access"
    },
    {
      "code": 13,
      "name": "Unauthorized",
      "msg": "Caller or signer authorization check failed"
    },
    {
      "code": 14,
      "name": "InvalidControlFlow",
      "msg": "Unreachable basic block"
    },
    {
      "code": 15,
      "name": "InvalidArgument",
      "msg": "Invalid argument passed to runtime helper"
    },
    {
      "code": 16,
      "name": "AutomationCooldown",
      "msg": "Automated action called before next allowed timestamp"
    },
    {
      "code": 17,
      "name": "ZeroAddress",
      "msg": "Zero address passed where non-zero is required"
    },
    {
      "code": 18,
      "name": "NotInitialized",
      "msg": "Contract is not yet initialized"
    },
    {
      "code": 19,
      "name": "InvalidPda",
      "msg": "Account key does not match derived PDA"
    }
  ]
},
  zorkSource: "# Hybrid Cross-Chain Lending Protocol Suite\n# Style: Singleton config with nested Dicts + keyed LoanVault entities +\n# CollateralNote linear resource + struct + automated accrual + multi-signer auth\n# (`by owner`, `by vault.borrower`, `by config.liquidator`, `by anyone`) + if/else\n# + typed integer suffixes + String/Bytes + indexed events.\n# Strictly Solana-compatible (no payable / msg_value).\n\ncontract CrossChainLending\n  version 2\n\n  struct RateParams\n    base_bps: u16 = 300u16\n    slope_bps: u16 = 800u16\n    ltv_pct: u8 = 75u8\n\n  singleton entity ProtocolConfig\n    market_name: String = \"ZorkLend\"\n    market_tag: Bytes = \"ZL-USD\"\n    liquidator: Address\n    base_rate_bps: u16 = 300u16\n    accrual_interval: u64 = 30u64\n    active: Bool = true\n    total_collateral: u128 = 0u128\n    total_debt: u128 = 0u128\n    accrual_ticks: u64 = 0u64\n    collateral_ledger: Dict<Address, Dict<u64, u128>>\n    debt_ledger: Dict<Address, Dict<u64, u128>>\n\n  entity LoanVault\n    borrower: Address\n    collateral: u128 = 0u128\n    principal: u128 = 0u128\n    rate_bps: u16 = 300u16\n    tier: u8 = 1u8\n    last_accrued: u64 = 0u64\n    liquidated: Bool = false\n\n  resource CollateralNote\n    owner: Address\n    amount: Amount<u128, decimals: 6>\n\n  event VaultOpened(vault_id: indexed u64, borrower: indexed Address, tier: u8)\n  event CollateralPosted(vault_id: indexed u64, borrower: indexed Address, amount: u128)\n  event LoanDrawn(vault_id: indexed u64, borrower: indexed Address, amount: u128)\n  event LoanRepaid(vault_id: indexed u64, borrower: indexed Address, amount: u128)\n  event VaultLiquidated(vault_id: indexed u64, liquidator: indexed Address, seized: u128)\n  event InterestAccrued(tick: indexed u64, ts: u64)\n  event NoteMinted(owner: indexed Address, amount: Amount<u128, decimals: 6>)\n  event NoteTransferred(from: indexed Address, to: indexed Address, amount: Amount<u128, decimals: 6>)\n  event NoteBurned(owner: indexed Address, amount: Amount<u128, decimals: 6>)\n\n  invariant debt_non_negative\n    cfg.total_debt >= 0\n\n  invariant collateral_non_negative\n    cfg.total_collateral >= 0\n\n  helper calc_interest(principal: u128, rate_bps: u128) -> u128\n    let prod = principal * rate_bps\n    let interest = prod / 10000\n    return interest\n\n  init(cfg: mut ProtocolConfig, liquidator: Address, accrual_interval: u64, base_rate_bps: u16)\n    requires liquidator != 0\n    requires accrual_interval > 0\n    does\n      cfg.liquidator = liquidator\n      cfg.accrual_interval = accrual_interval\n      cfg.base_rate_bps = base_rate_bps\n      cfg.active = true\n      cfg.total_collateral = 0u128\n      cfg.total_debt = 0u128\n      cfg.accrual_ticks = 0u64\n\n  view get_market_name(cfg: ProtocolConfig) -> String\n    return cfg.market_name\n\n  view get_market_tag(cfg: ProtocolConfig) -> Bytes\n    return cfg.market_tag\n\n  view get_collateral(cfg: ProtocolConfig, user: Address, vault_id: u64) -> u128\n    return cfg.collateral_ledger[user][vault_id]\n\n  view get_debt(cfg: ProtocolConfig, user: Address, vault_id: u64) -> u128\n    return cfg.debt_ledger[user][vault_id]\n\n  view get_total_debt(cfg: ProtocolConfig) -> u128\n    return cfg.total_debt\n\n  view note_balance(note: CollateralNote) -> Amount<u128, decimals: 6>\n    return note.amount\n\n  action open_vault(cfg: ProtocolConfig, vault: mut LoanVault, vault_id: u64, tier: u8) -> u8\n    by caller\n    requires cfg.active\n    requires tier > 0\n    does\n      vault.borrower = caller\n      vault.collateral = 0u128\n      vault.principal = 0u128\n      vault.rate_bps = cfg.base_rate_bps\n      vault.tier = tier\n      vault.liquidated = false\n      return tier\n    emits VaultOpened(vault_id, caller, tier)\n\n  action post_collateral(cfg: mut ProtocolConfig, vault: mut LoanVault, vault_id: u64, amount: u128) -> u128\n    by vault.borrower\n    requires cfg.active\n    requires amount > 0\n    does\n      let next_col = vault.collateral + amount\n      vault.collateral = next_col\n      cfg.collateral_ledger[caller][vault_id] = next_col\n      let next_total = cfg.total_collateral + amount\n      cfg.total_collateral = next_total\n      return next_col\n    ensures cfg.total_collateral >= old(cfg.total_collateral)\n    emits CollateralPosted(vault_id, caller, amount)\n\n  action borrow(cfg: mut ProtocolConfig, vault: mut LoanVault, vault_id: u64, amount: u128) -> u128\n    by vault.borrower\n    requires cfg.active\n    requires amount > 0\n    requires vault.collateral >= amount\n    does\n      let next_debt = vault.principal + amount\n      vault.principal = next_debt\n      cfg.debt_ledger[caller][vault_id] = next_debt\n      let next_total_debt = cfg.total_debt + amount\n      cfg.total_debt = next_total_debt\n      return next_debt\n    emits LoanDrawn(vault_id, caller, amount)\n\n  action repay(cfg: mut ProtocolConfig, vault: mut LoanVault, vault_id: u64, amount: u128) -> u128\n    by vault.borrower\n    requires amount > 0\n    requires vault.principal >= amount\n    does\n      let next_debt = vault.principal - amount\n      vault.principal = next_debt\n      cfg.debt_ledger[caller][vault_id] = next_debt\n      let next_total_debt = cfg.total_debt - amount\n      cfg.total_debt = next_total_debt\n      return next_debt\n    emits LoanRepaid(vault_id, caller, amount)\n\n  action liquidate(cfg: mut ProtocolConfig, vault: mut LoanVault, vault_id: u64) -> u128\n    by cfg.liquidator\n    requires cfg.active\n    requires vault.principal > 0\n    does\n      let mut seized = 0u128\n      if vault.collateral > vault.principal\n        seized = vault.principal\n      else\n        seized = vault.collateral\n      vault.liquidated = true\n      let next_col = vault.collateral - seized\n      vault.collateral = next_col\n      let rem_debt = cfg.total_debt - vault.principal\n      cfg.total_debt = rem_debt\n      vault.principal = 0u128\n      return seized\n    emits VaultLiquidated(vault_id, caller, seized)\n\n  action accrue_interest(cfg: mut ProtocolConfig, ts: u64) -> u64\n    by anyone\n    automated every cfg.accrual_interval when cfg.active\n    requires cfg.active\n    does\n      let next_tick = cfg.accrual_ticks + 1u64\n      cfg.accrual_ticks = next_tick\n      return next_tick\n    emits InterestAccrued(next_tick, ts)\n\n  action mint_note(cfg: ProtocolConfig, note: mut CollateralNote, amount: Amount<u128, decimals: 6>) -> Bool\n    by owner\n    requires cfg.active\n    requires amount > 0\n    does\n      note.owner = caller\n      mint amount to note\n      return true\n    emits NoteMinted(caller, amount)\n\n  action transfer_note(src: mut CollateralNote, dst: mut CollateralNote, amount: Amount<u128, decimals: 6>) -> Bool\n    by src.owner\n    requires amount > 0\n    requires src.amount >= amount\n    does\n      transfer amount from src to dst\n      return true\n    emits NoteTransferred(src.owner, dst.owner, amount)\n\n  action burn_note(cfg: ProtocolConfig, note: mut CollateralNote, amount: Amount<u128, decimals: 6>) -> Bool\n    by owner\n    requires amount > 0\n    requires note.amount >= amount\n    does\n      burn amount from note\n      return true\n    emits NoteBurned(caller, amount)\n\n  action set_active(cfg: mut ProtocolConfig, active: Bool) -> Bool\n    by owner\n    does\n      cfg.active = active\n      return active\n"
};
