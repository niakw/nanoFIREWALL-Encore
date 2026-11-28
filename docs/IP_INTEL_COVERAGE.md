# Official domain/IP coverage contract

The deny policy imports all nanoDNS 4096 override masks every Monday at 04:17 UTC (and when the collector changes). The manifest and ZIP carry the same official database bytes. The console checks the manifest once after local activation in list modes only; official DNS collection stays off-console. Custom DNS resolution is only for user-added names.

Deny: union of public A/AAAA answers obtained from configured resolvers; a single observed answer is admitted as a host prefix, not as ownership evidence. DNS over HTTPS fallback handles missing families or insufficient resolver evidence. CNAME chains are resolved by the DNS resolver. ASN ranges are used only for explicitly verified dedicated sources, never inferred from shared CDN ownership. Allow: independent resolver agreement on individual addresses; two transports to one provider do not count twice. When a refresh cannot validate the allow set, retain its previous timestamped snapshot and report the deferred update. Prior missing-domain observations can be retained for up to 14 days, without refreshing their evidence timestamp. Report missing names rather than inventing addresses. The two explicit PlayStation seeds must have concrete DNS evidence before a new collected deny snapshot is published.

The coverage report distinguishes exact names and wildcard masks. Wildcards cannot be enumerated exhaustively and observed concrete matches do not prove complete coverage. IP filtering can also affect shared CDN addresses; current DNS answers are not guarantees about future DNS responses. Size and unique-rule ceilings prevent an overlarge snapshot from being published. Package creation checks equality with committed generated DB bytes. No hardware qualification is implied.

Bootstrap: previously collected but discarded deny observations are admitted using the new union policy, without claiming a new DNS collection date. Fresh weekly collection is required to close remaining gaps.

## Expanded deny collection

Keep every observed public A/AAAA answer per exact name. Priority PlayStation/Sony, Xbox, Valve, Riot and Blizzard names also retain individually timestamped rotating addresses for up to 14 days. Concrete hostname seeds observed in network logs and selected by existing masks, plus www candidates for unresolved exact roots, are collected off-console. A resolved subdomain is evidence for its matching wildcard, not invented evidence for the root. Dedicated Valve AS32590, Riot AS6507 and Blizzard AS57976 are configured for RIPEstat validation, with explicit INI selectors; existing ASN churn checks are per source. New source ranges are admitted only after live holder and announced-prefix validation. No shared cloud/CDN-wide prefixes are inferred. Community inventories may be used as hostname candidates only until independently resolved or verified against allocation/routing records. Published coverage and size ceilings remain mandatory; an over-limit snapshot is rejected, not truncated. No claim of complete IP coverage or PS5 hardware qualification.

Runtime compaction preserves the entire selected address union: it removes contained prefixes and merges only adjacent sibling CIDRs of the same generated action, after local INI filtering. The raw database retains every domain-to-IP relationship. This optimization neither widens the selected union nor modifies fixed local rules. Capacity and native IPFW stability are separate constraints; no hardware qualification is implied.

Additional candidate dedicated networks: Nintendo AS11278, Electronic Arts AS7060/47791/206071 and Epic Games AS4356/397645. These are subject to live RIPEstat holder and announced-prefix checks. Ubisoft's AS8361 is currently not globally routed, so no Ubisoft or i3D-wide range is inferred. For unresolved deny names, the collector also tries the runner's configured resolver and publishes per-resolver A/AAAA outcomes in `unresolved-dns-evidence.json`; the system resolver is not used for allowlist consensus. An observed subdomain remains separate from its apex.

## Passive wildcard discovery

Every weekly refresh matches public concrete names against the same nanoDNS wildcard semantics. Majestic Million (https://majestic.com/reports/majestic-million, CC BY 3.0) supplies root domains across extensions; crt.sh supplies certificate names, with priority masks queried every week and up to 24 additional masks in each bounded rotation. Wildcard certificates are not concrete hostnames. The inventory records source, name, discovery date, attempted names, source failures and pending candidates. Up to 512 additional candidate names are resolved per collection; already admitted wildcard names are revalidated every week. Unresolved candidates stay queued. No target scans or inferred addresses; the existing public DNS validation precedes admission. Evidence artifacts remain available even when an expanded candidate exceeds the currently qualified database/rule budget. This is partial public visibility, not an exhaustive DNS namespace. The existing database is not silently truncated to fit the PS5.


## Upstream regional CDN observations

Official domains remain upstream-resolved only. The console does not re-resolve
repository-owned names for enforcement.

For the bounded `priority_exact_domains` deny host set, the weekly GitHub collector also
queries Google Public DNS JSON DoH with explicit EDNS Client Subnet samples.
The configured samples span ten bounded IPv4 /24 client-subnet probes across France plus representative German, US, UK, Korean, Malaysian and Chinese access networks. This is used to observe locality-dependent
CDN edges that a GitHub-hosted runner in another region would otherwise miss.

ECS labels are normalized back to the Google resolver identity for consensus:
all ECS variants are still one Google vote, not independent resolver votes.
The deny database may retain these exact /32 or /128 observations according to
the existing deny/history rules; no CDN/provider prefix is inferred from ECS.

## Selector-only generated profiles

The generated `plus-ip-intel` and `plus-weekly-preseed` profiles do not duplicate collected addresses as `cidr=` ordered rules. Authoritative provider prefixes and observed host prefixes are already represented in `deny-ip.db`, selected by `domain=` masks, and compacted into the dedicated IPFW CIDR table. The profiles retain selector policy plus evidence counts. This keeps the 4,096 ordered-rule ceiling independent from the 8,192 compact-table software ceiling.

## Publisher and shared-IP reports

Every database build emits `publisher-coverage.json` for the configured publisher groups and `shared-ip-report.json` for risk review. Coverage reports concrete observed hostnames, host CIDRs, dedicated provider CIDRs, wildcard-discovery backlog coverage and holder-validated dedicated ASNs. Shared-IP reporting identifies addresses serving multiple observed names, addresses crossing configured publisher groups and allow/deny observation overlap. These findings never cause automatic CDN/cloud prefix widening. Dedicated network sources remain explicit and holder-validated; shared infrastructure stays hostname/IP evidence only.

### Bounded certificate-discovery parallelism

The expanded crt.sh rotation is fetched with at most four concurrent workers. Network completion order never controls generated output: results are ingested again in the deterministic planned-mask order. DNS candidate resolution remains separately bounded by the configured 32-worker pool. This prevents the 24-query rotation from becoming a serial chain of 30-second public-API timeouts without turning certificate discovery into an unbounded fan-out.

### Consensus evidence ceiling

The multi-resolver observation inventory is capped at 8,192 exact host prefixes, matching the scale of the active CIDR software ceiling but remaining a separate off-console evidence file. It is not injected as 8,192 ordered rules: the generated profiles record only its count, while enforcement is built independently from the selector-projected, CIDR-compacted domain/IP database. The active table's own 8,192-entry gate therefore remains authoritative for packet policy.
