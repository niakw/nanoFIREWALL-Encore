# IP intelligence

nanoFirewall keeps **three different evidence classes**. They must never be
silently merged:

1. **Authoritative ASN prefixes** — prefixes currently originated in BGP by an
   explicitly allowlisted Sony Interactive Entertainment ASN. These are
   generated from RIPE NCC RIPEstat and may be materialized as CIDR firewall
   rules.
2. **Weekly DNS observations** — A/AAAA answers observed for exact domain names
   from the synchronized nanoDNS profile. These are research/pre-seed data only:
   they are not widened into provider/CDN ranges and are not automatically
   treated as permanent ownership.
3. **Live DNS observations** — runtime hostname observations from nanoDNS feed
   the TTL-bounded dynamic IP set. This remains the precise path for wildcard,
   CDN and fast-changing hostnames.

A wildcard such as `*.playstation.net` cannot be exhaustively resolved in
advance. Likewise, an observed CDN IP does not prove ownership of the whole
provider prefix.

## Weekly refresh

`.github/workflows/ip-intel-weekly.yml` runs every Monday at 04:17 UTC and can
also be dispatched manually. It:

- checks out the current nanoDNS-Encore source;
- regenerates the synchronized `nanodns4096` companion profile;
- validates the configured SIE ASN holders;
- pulls their currently announced prefixes from RIPEstat;
- observes A/AAAA answers for non-wildcard nanoDNS entries through multiple
  independent resolvers;
- rejects unexpectedly large authoritative-prefix churn;
- builds the combined nanoDNS + authoritative-CIDR profile;
- runs the repository tests and policy parser;
- commits the generated dataset back to `main` when permitted, otherwise
  pushes a bot branch and opens a pull request.

The generated DNS observations are intentionally not a firewall guarantee.
