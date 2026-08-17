# Unbacked native claims in a cross-chain LP receiver

**Severity:** Critical (fund segregation / theft of pooled funds)
**Target:** `MagnetaXChainLpReceiver` — a cross-chain liquidity receiver, deployed on Gnosis Chain (chainId 100) at [`0xeca6092e37E9d0692C21294473aDD604D9331fA9`](https://gnosisscan.io/address/0xeca6092e37E9d0692C21294473aDD604D9331fA9).
**Status:** Remediated — the vulnerable path was permanently disabled on-chain (verified below).

---

## Context

Magneta Finance lets a user add liquidity on a destination chain from funds bridged out of a different source chain. One design for this was a *receiver + keeper + signed-intent* flow:

1. On the source chain, the user signs an EIP-712 `LpIntent` describing what they want built on the destination chain (which token to pair against native, the LP recipient, the amount of native they are bridging, and slippage floors).
2. The user bridges native currency to the receiver contract on the destination chain.
3. A Magneta-operated **keeper** calls `fulfillSigned(intent, signature)` on the receiver, which swaps half the native for the token, adds liquidity, and sends the LP to the user.

The intent binds the LP destination to the user's own signature, so even a compromised keeper cannot redirect the LP. That part is sound. The flaw is in how the contract decides that the native being spent actually belongs to the intent being fulfilled.

## The vulnerability

`fulfillSigned` is the only privileged build path. Here is the check that is supposed to guarantee the caller's intent is funded:

```solidity
function fulfillSigned(LpIntent calldata intent, bytes calldata signature)
    external
    nonReentrant
    onlyKeeper
    returns (uint256 amountToken, uint256 amountNative, uint256 liquidity)
{
    // ... field validation ...

    bytes32 digest = hashIntent(intent);
    if (intentFulfilled[digest]) revert IntentAlreadyFulfilled();
    if (ECDSA.recover(digest, signature) != intent.to) revert BadSignature();
    intentFulfilled[digest] = true;

    // The user's bridged native must have landed here.
    if (address(this).balance < intent.amountNative) revert InsufficientBridgedNative();

    uint256 nativeBaseline = address(this).balance - intent.amountNative;
    (amountToken, amountNative, liquidity) = _buildLp(
        intent.token, intent.to, intent.amountNative, /* ...floors... */, nativeBaseline
    );
    emit IntentFulfilled(digest, intent.to, intent.token, intent.amountNative, liquidity);
}
```

The only funding test is:

```solidity
if (address(this).balance < intent.amountNative) revert InsufficientBridgedNative();
```

This checks the **aggregate contract balance**, not what *this signer* bridged. There is no per-depositor ledger anywhere in the contract — `intentFulfilled[digest]` (a replay guard) is the *only* intent-related storage. There is no `deposit()`, no `totalEscrowedNative`, no mapping from a bridge message or a depositor to an amount.

The receiver is a shared pool: every user's bridged native lands in the same `address(this).balance`. So the check `balance >= intent.amountNative` is satisfied by *anyone's* funds, not the caller's.

### Attack

Assume two honest users have each bridged 10 native units, so the contract holds 20.

1. Attacker signs their own valid `LpIntent` with `amountNative = 20` and `to = attacker`.
2. Attacker bridges nothing (or dust).
3. The keeper — which cannot tell whose money is whose, because the contract exposes no attribution — fulfills it. `address(this).balance` (20) `>= 20` passes. The contract builds a 20-unit LP position and sends it to the attacker.
4. The two honest users' intents now revert with `InsufficientBridgedNative`: the balance backing their claims is gone.

The signature requirement does not help: the attacker signs their *own* intent honestly. The digest and `intentFulfilled` replay guard are irrelevant — this is a first-and-only fulfillment of a fresh intent. The attacker simply lays claim to native they never bridged, and the LP is minted to them. This is direct theft of pooled user funds, amplifiable by whatever balance other pending intents have parked in the contract.

### Why the intended defense fails

The comment on the balance math states the security intent:

```solidity
// Baseline = everything EXCEPT this intent's native, so the build spends
// and refunds only intent.amountNative — never other pending intents'
// funds or donations.
uint256 nativeBaseline = address(this).balance - intent.amountNative;
```

`nativeBaseline` correctly stops `_buildLp` from *over-spending* beyond `intent.amountNative` and correctly refunds only the intent's own delta. But it defends the wrong boundary. It bounds *how much* native the build consumes; it never establishes that those `intent.amountNative` units were bridged *by the signer of this intent*. The contract conflates "there is enough native in the pool" with "this claimant funded it" — and with a shared, unattributed balance those are not the same statement.

The contract's own security-model comment block asserts the opposite of the truth:

> "bounded against a tx-scoped balance baseline, so concurrent intents and donations can't be cross-spent or drained"

Concurrent intents *can* be cross-spent, precisely because the baseline is a quantity bound, not an ownership bound.

## Impact

Any user (a valid keeper is required to *submit*, but the keeper is honest-but-blind — it has no on-chain data to distinguish a funded intent from an unfunded one) can drain native bridged by other users, up to the full pooled balance, by signing an intent for more than they deposited. Loss is bounded only by how much native other users have parked awaiting fulfillment. Severity: **Critical** — theft of user funds.

The permissionless sibling entry point, `addLiquidityNative`, is *not* affected: it spends only the caller's own `msg.value` in the same transaction and never reads pooled balance.

## Remediation

The correct code-level fix is per-deposit accounting: record `depositId → amount` when native arrives, add `depositId` to the `LpIntent` EIP-712 type, and debit that specific deposit in `fulfillSigned` — so an intent can only ever spend the native recorded against its own deposit.

That fix was **not** applied to this contract. Instead, the design was abandoned: Magneta moved cross-chain LP to a non-custodial CCTP + LI.FI flow where the frontend bridges to the **user's own wallet** and adds liquidity there, so no shared receiver, keeper, or intent exists. The contract header records this decision:

```solidity
/**
 * @title MagnetaXChainLpReceiver
 * @custom:deprecated DO NOT REDEPLOY. Superseded by the non-custodial CCTP+LI.FI
 *   flow ... the keeper (`lifiLpKeeper`) is NOT run on the VPS. Only one dormant
 *   instance exists (gnosis). ... ops should confirm the gnosis instance holds no
 *   funds and decommission it.
 */
```

Because one live pilot instance still existed on Gnosis, the dormant path had to be closed on-chain. `fulfillSigned` is gated by `onlyKeeper`, and `keeper` is owner-settable:

```solidity
function setKeeper(address newKeeper) external onlyOwner {
    if (newKeeper == address(0)) revert ZeroAddress();   // can't zero it out
    emit KeeperUpdated(keeper, newKeeper);
    keeper = newKeeper;
}
```

Since `setKeeper(address(0))` is rejected, the keeper was pointed at the burn address via a Safe transaction, permanently bricking `fulfillSigned` while leaving the harmless permissionless path callable.

## On-chain verification of the fix

Contract balance was confirmed at 0 before decommissioning, and the keeper was set to the burn address. Verified live:

```console
$ cast call 0xeca6092e37E9d0692C21294473aDD604D9331fA9 "keeper()(address)" \
    --rpc-url https://rpc.gnosischain.com
0x000000000000000000000000000000000000dEaD

$ cast balance 0xeca6092e37E9d0692C21294473aDD604D9331fA9 \
    --rpc-url https://rpc.gnosischain.com
0
```

`keeper()` is the burn address, so `onlyKeeper` can never again pass and `fulfillSigned` is unreachable. The contract holds no funds. The vulnerable path is permanently disabled.

## Timeline

- **2026-05-26/27** — Signed-intent path added; instance deployed on Gnosis as a pilot.
- **2026-06-29** — Flaw identified during internal triage as a critical fund-segregation defect (over-claim of pooled native in `fulfillSigned`).
- **2026-06-30** — Design deprecated in favor of the non-custodial CCTP + LI.FI flow; instance excluded from the redeploy wave.
- **2026-07-31** — The still-live Gnosis instance (absent from every deployment manifest) was rediscovered; decommission Safe batch prepared.
- **2026-08-01** — `setKeeper(0x…dEaD)` executed and verified on-chain.

## Takeaways

- **A balance check is not an ownership check.** In any contract that pools funds from multiple parties into a single balance, `address(this).balance >= amount` proves only that the pool is large enough — never that *this* claimant funded it. Attribution has to be explicit storage keyed to the depositor or the bridge message.
- **Deprecating a design is not the same as retiring its deployments.** The vulnerable instance survived in no deployment manifest, which is exactly how it stayed live and forgotten after the code was abandoned. Closing the design in the repo did nothing to the bytecode on Gnosis; only an on-chain action did.
