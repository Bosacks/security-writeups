# The ghost contract: a live payable endpoint dropped from every manifest

**Severity:** High (loss of user funds against a service that can no longer be delivered)
**Target:** `PromotionPayment` on Optimism (chainId 10), [`0x414dC3f0670227Ab3DDAd8B0A52aF7AdebC4a504`](https://optimistic.etherscan.io/address/0x414dC3f0670227Ab3DDAd8B0A52aF7AdebC4a504)
**Status:** Remediated — all paid codes zeroed on-chain via Safe; `pay()` now reverts for everyone (verified below).

---

## Context

`PromotionPayment` is a small on-chain payment contract behind a "promote your token" feature. A user calls `pay(token, durationCode)` with native currency; the contract emits `PromotionPaid`, and an off-chain indexer watches for that event to create the promotion record that gets displayed to end users.

```solidity
event PromotionPaid(
    address indexed payer, address indexed token, uint8 indexed durationCode,
    uint256 amountPaid, uint256 timestamp
);
mapping(uint8 => uint256) public priceByCode;   // 0 = code disabled
```

Payment is on-chain; **delivery is off-chain**. That split is the whole story of this finding.

## The finding

This is not a flaw in the contract's logic. The contract does exactly what it was written to do — which is the problem. It kept **accepting payments for a service that had been silently disconnected on both sides**.

Three independent facts, each harmless alone, combined into a live money-taking endpoint that nobody owned:

**1. It was dropped from every deployment manifest.** During a July 2026 redeploy wave, `deployments/optimism.json` was rewritten wholesale with the new wave addresses. The `PromotionPayment` key was simply not carried over. Tracing the manifest across every commit that touched it:

| Commit | Date | `PromotionPayment` in `deployments/optimism.json` |
|---|---|---|
| `e81c885` | 2026-06-02 | **present** |
| `328c71c` | 2026-07-01 | **absent** — wave redeploy rewrote the manifest |
| `f6f8e5b` | 2026-07-20 | absent |

The address survived only in an untracked local backup file (`optimism.json.pre-redeploy-bak`). From the repository's point of view, this contract no longer existed — so every tool that enumerates "our deployed contracts" from the manifests (monitoring, pause coverage, audit scoping, ownership review) stopped seeing it.

**2. The delivery side had stopped honoring it.** The indexer no longer created promotion records from this contract's `PromotionPaid` events. A user paying would get a successful transaction, an emitted event, and **no promotion**.

**3. The prices were still live.** Codes 1 through 6 were still priced at 0.01 → 0.06 ETH. Nothing in the contract knows or cares whether anyone is listening to its events. `pay()` remained callable by anyone, on mainnet, taking real money.

A user could therefore pay up to 0.06 ETH for a promotion that would never be displayed, with a transaction that succeeds and no on-chain signal that anything is wrong.

### The version drift that came with it

Reading the deployed bytecode rather than the repository source revealed a second discrepancy. The source in the repo is the remediated version:

```solidity
function pay(address token, uint8 durationCode, uint256 maxPrice) external payable nonReentrant
function withdraw() external onlyOwner            // pull-payment
```

The bytecode actually deployed on Optimism is the **pre-remediation** version — `pay(address,uint8)`, with no `maxPrice` price-protection argument and no pull-payment `withdraw()`; it forwards `msg.value` straight to `feeRecipient`. Confirmed by selector inspection of the live bytecode:

```console
$ cast code 0x414dC3f0670227Ab3DDAd8B0A52aF7AdebC4a504 --rpc-url https://mainnet.optimism.io > code.hex
$ cast sig "pay(address,uint8)"            # af335476  -> PRESENT in deployed code
$ cast sig "pay(address,uint8,uint256)"    # 22955f6c  -> absent
$ cast sig "withdraw()"                    # 3ccfd60b  -> absent
```

The frontend, meanwhile, encodes calls against the **3-argument** ABI. So the payment path to this address was doubly broken: the frontend's calldata would not even match the deployed function selector. The repo's picture of this contract — its address, its ABI, its very existence — had drifted from the chain in three different directions at once.

## Impact

Direct user fund loss, bounded by the promotion price (0.01–0.06 ETH per payment), for a service that could not be delivered. No funds were at risk *inside* the contract: the deployed version forwards value immediately to `feeRecipient`, and its balance was verified at 0.

The severity here is operational rather than cryptographic, and it is the more interesting kind: **no line of code was wrong**. The defect lived in the gap between the repository and the chain.

## Remediation

The contract's `priceByCode` mapping treats `0` as "code disabled", and `pay()` rejects unpriced codes:

```solidity
uint256 price = priceByCode[durationCode];
require(price > 0, "Unknown duration code");
```

So zeroing every active code neutralizes the endpoint without touching bytecode, without a redeploy, and reversibly. One Safe transaction from the owner:

```json
{
  "to": "0x414dC3f0670227Ab3DDAd8B0A52aF7AdebC4a504",
  "value": "0",
  "contractMethod": { "name": "setPricesBatch",
    "inputs": [ {"name":"codes","type":"uint8[]"}, {"name":"prices","type":"uint256[]"} ] },
  "contractInputsValues": { "codes": "[1,2,3,4,5,6]", "prices": "[0,0,0,0,0,0]" }
}
```

Codes 7 and above were verified to already be 0. Owner is the project Safe (`Ownable2Step`), so the action is reversible with non-zero prices whenever the feature is properly reconnected.

## On-chain verification of the fix

Executed 2026-08-01 and re-verified live for this write-up:

```console
$ for c in 1 2 3 4 5 6; do cast call 0x414dC3f0670227Ab3DDAd8B0A52aF7AdebC4a504 \
    "priceByCode(uint8)(uint256)" $c --rpc-url https://mainnet.optimism.io; done
0
0
0
0
0
0

$ cast balance 0x414dC3f0670227Ab3DDAd8B0A52aF7AdebC4a504 --rpc-url https://mainnet.optimism.io
0

$ cast call 0x414dC3f0670227Ab3DDAd8B0A52aF7AdebC4a504 \
    "pay(address,uint8)" 0x4200...0006 1 --rpc-url https://mainnet.optimism.io
Error: execution reverted: Unknown duration code

$ cast call 0x414dC3f0670227Ab3DDAd8B0A52aF7AdebC4a504 "owner()(address)" \
    --rpc-url https://mainnet.optimism.io
0xC4c96aF54cdE078dc993d6948199b0AF8cD6717a
```

The payment path reverts for every code, the contract holds nothing, and ownership remains with the Safe.

## How it was found

Not by reading code. By **enumerating from the chain instead of from the repository**: a routine rescan that inventories deployed bytecode and compares it against the manifests. The contract was invisible to every repo-driven tool precisely because the manifest no longer listed it — so any audit scoped from the manifest would have skipped it forever.

A companion finding on the same sweep (a live cross-chain LP receiver on Gnosis that appeared in *no* manifest at all) confirmed the pattern rather than the instance: see [write-up 01](../01-xchain-lp-receiver-unbacked-claims/README.md).

## Takeaways

- **A contract's true attack surface is what is deployed, not what is committed.** Manifests, deployment records, and `deployments/*.json` are a convenience index, not ground truth. Any audit whose scope is derived from the repository inherits the repository's blind spots — and a wholesale manifest rewrite creates those blind spots silently, with no diff that looks like a security event.
- **Payable endpoints outlive the features they serve.** Turning off a feature in the frontend and the indexer does nothing to the contract still holding a non-zero price. The retirement checklist for any paid feature has to include an on-chain step, verified on-chain.
- **Enumerate deployed code independently, on a schedule.** The cheapest version of this control is: for each chain, walk the deployer's history and the manifests, diff the two sets, and read the bytecode of anything that appears in only one of them. That single diff is what surfaced both this contract and the Gnosis receiver.
