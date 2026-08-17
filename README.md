# Security Write-ups — Bosacks

Security research on the [Magneta Finance](https://magneta.finance) protocol suite (multi-chain token launcher, DEX, AMM — 20+ EVM chains in production).

These write-ups document findings from my continuous internal audit pipeline: free deterministic layers (Slither, Aderyn, custom economic scanners), a multi-agent LLM audit panel (Sentinelleai, multi-scan orchestration with cross-model verification), and manual review with on-chain verification of every claim. **Only findings whose remediation is deployed and verified on-chain are published here.**

## Write-ups

| # | Title | Severity | Status |
|---|-------|----------|--------|
| 01 | [Unbacked native claims in a cross-chain LP receiver](01-xchain-lp-receiver-unbacked-claims/README.md) | Critical | Remediated (decommissioned, verified on-chain) |
| 02 | [The ghost contract: a live payable endpoint dropped from every manifest](02-optimism-ghost-promotion-payment/README.md) | High (ops) | Remediated (neutralized via Safe batch, verified on-chain) |

## Method

Each write-up follows the same structure: context → vulnerability → impact → proof → remediation → on-chain verification of the fix. Where a PoC is included, it is a Foundry test that can be run against the pinned commit.
