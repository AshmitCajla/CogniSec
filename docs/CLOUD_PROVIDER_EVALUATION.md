# Cloud provider evaluation (free tier only)

Checked on 2026-12-02. Free-tier terms change; the provider's own page decides. Nothing was bought
or created.

## Requirements

Ubuntu 24.04, a public IPv4 address, UDP inbound for WireGuard, IP forwarding, nftables,
`nfnetlink_queue`, SSH. CogniSecure needs about 2 vCPU and **at least 4 GB of RAM** (its container
is capped at 3 GB) and about 30 GB of disk for the image build.

## Options

| Provider | Free offer | Enough for CogniSecure? | Permanent? | Verdict |
|---|---|---|---|---|
| **Oracle Cloud (OCI) Always Free** | Ampere A1 (arm64) Flex. Oracle's documentation listed 3,000 OCPU-hours and 18,000 GB-hours a month (4 OCPU, 24 GB). Several 2026 reports say it was halved to about 2 OCPU and 12 GB. Also 2 AMD micro VMs (1/8 OCPU, 1 GB). 200 GB block storage. Public IPv4 | **Yes**: 2 OCPU and 12 GB fit even the reduced figure. The micro VMs (1 GB) do not | "Always Free" with no expiry, but Oracle may reclaim idle instances and has changed limits | **Chosen** |
| Google Cloud Free Tier | 1 e2-micro (2 shared vCPU, **1 GB RAM**) in us-west1, us-central1 or us-east1; new accounts also get $300 of credit for 90 days | No: 1 GB is too little. A larger VM would use the trial credit, which expires | The e2-micro is permanent; the credit is not | Not suitable |
| AWS | The free plan for new accounts is credit-based and time-limited (not re-checked this session) | t-series micro instances have 1 GB | Not permanent | Not suitable |
| Azure | 12 months of a B1s (1 GB) after card verification | No | No, 12 months | Not suitable |

Ampere A1 is arm64. The CogniSecure image is built and tested on arm64 (the release was validated on
an Apple-silicon Mac), so it builds natively on the VM.

## What Oracle asks of you

These steps need you, not me:

1. Sign-up needs your name, email, phone and a **credit or debit card for identity verification**.
   Oracle says Always Free resources are not charged. Do not upgrade to "Pay As You Go".
2. You choose a **home region** at sign-up and cannot change it. Ampere capacity is often short.
   An Indian region (Mumbai or Hyderabad) is closest to you. If it says "Out of capacity", try again
   later or another availability domain.
3. CAPTCHA, email verification and the console's two-step sign-in.

## Risks

* "Out of capacity" for Ampere A1 is common. There is no paid workaround I will use.
* Oracle may stop Always Free instances that stay idle.
* If the card is rejected or no capacity appears, the blocker is the provider, and I report it as
  such. **A macOS PF firewall would not be an equivalent of Linux nftables enforcement**, and I will
  not present it as one. The working fallback is the isolated Docker lab (`make live-up`), which uses
  a real Linux kernel inside Docker Desktop's VM but no physical client.

## What was used: Azure for Students

The owner had no credit card, so Oracle (which verifies with a card) was not possible. **Azure for
Students** needs no card: $100 of credit for 12 months, verified with a college email. It gives a real
VM with root and its own kernel. Findings from using it:

* The subscription allows only some regions (a policy error otherwise). The VM ran in East Asia.
* The "Free services" creation form made a 1 GB VM (`Standard_B2ats_v2`) without a public IP. A public
  IP was added in Cloud Shell (about $3-4 a month from the credit). 1 GB cannot build the image, so it
  is built on the Mac and copied (`cloud-deploy.sh --prebuilt`), with 2 GB of swap.
* Claude is not available from East Asia, so the Mac's tunnel excludes Anthropic's range.
* GratisVPS-style "free VPS" sites were rejected: unverifiable, reports of ad-gated or never-activated
  servers, and usually containers that cannot load WireGuard or NFQUEUE.

## Sources

* Azure for Students: <https://azure.microsoft.com/free/students/> and its FAQ

* [Oracle: Always Free resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/resourceref.htm)
* [InfoQ: Oracle Cloud free tier limits (July 2026)](https://infoq.com/news/2026/07/oracle-cloud-free-tier-limits/)
* [FreeTierWatch: Oracle halved its free tier](https://buttondown.com/freetierwatch/archive/oracle-quietly-halved-its-famous-free-tier-and/)
* [Google Cloud: free features and trial](https://docs.cloud.google.com/free)
