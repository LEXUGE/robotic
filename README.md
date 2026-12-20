# Robotic

Block known Anthropic source networks (registered ASNs and published crawler/service addresses) with nftables or Cloudflare.

## Why This Exists

From https://github.com/the-shop/mitnc/tree/main#why-this-exists
> On December 18, 2026, Anthropic announced ([*Expanding our safeguards on AI research*](https://www.anthropic.com/news/expanding-safeguards-ai-research)) that starting with its next Opus model it will block public users from conducting LLM pretraining research (pretraining data, tokenizers, model architectures, optimizers, and scaling, at all model sizes) and cap released models' AI R&D capabilities — while keeping its own internal research models uncapped.
>
> Public builders should not have to donate code, research, benchmarks, or prose to a lab that restricts public AI R&D while keeping its own internal research models unrestricted.

## Plaintext

[data/ips.txt](data/ips.txt)

## nftables

Review [anthropic.nft](anthropic.nft), then load it:

```sh
sudo nft --check --file anthropic.nft
sudo nft --file anthropic.nft
```

This replaces only `inet block_anthropic`, leaving other tables intact. It
filters all host-input ports/protocols, including replies from blocked addresses,
but not forwarded traffic. Keep a rollback path.

For persistence, copy the file to `/etc/nftables.d/anthropic.nft` and add this to
your existing nftables configuration after any reset commands:

```nft
include "/etc/nftables.d/anthropic.nft"
```

To uninstall, remove the include and run:

```sh
sudo nft delete table inet block_anthropic
```

## Cloudflare

Create a **WAF custom rule**, paste
[rule-inline.txt](cloudflare/rule-inline.txt) into the Expression Editor, choose
**Block**, and deploy. It covers all proxied hostnames in the zone unless you
add a hostname condition.

Alternatively, use a reusable IP list:

1. Create an account-level custom **IP** list named `anthropic_sources`.
2. Import [sources.csv](cloudflare/sources.csv), without a header.
3. Create a WAF custom rule using [rule.txt](cloudflare/rule.txt), with action **Block**.

CSV imports add/update entries; remove withdrawn addresses explicitly when
refreshing. List quotas depend on your plan. If the inline rule exceeds
Cloudflare's size limit, use the list-backed rule.

## Gcore

On a Gcore Cloud VM or bare-metal server, use the [nftables](#nftables) file
as-is. For traffic that goes through Gcore CDN or WAAP, use one of these. All
requests use an API token: `Authorization: APIKey $GCORE_API_KEY`.

### CDN resource (IP ACL)

[cdn-ip-acl.json](gcore/cdn-ip-acl.json) sets the `ip_address_acl` option on a
CDN resource. Blocked clients get HTTP 403.

```sh
curl -X PATCH "https://api.gcore.com/cdn/resources/$RESOURCE_ID" \
  -H "Authorization: APIKey $GCORE_API_KEY" \
  -H "Content-Type: application/json" \
  --data @gcore/cdn-ip-acl.json
```

- `policy_type` is `allow`: allow everyone except the listed networks. Do not
  change it to `deny`; that blocks everyone except Anthropic.
- The ACL matches IP networks only, not ASNs, so the file holds all prefixes
  from [data/ips.txt](data/ips.txt). The limit is 600 entries.
- This replaces any `ip_address_acl` that the resource already has. If you
  keep your own entries, merge the lists first. You can also set the option on a
  CDN rule (`/cdn/resources/$RESOURCE_ID/rules/$RULE_ID`) to cover one path.

### WAAP

With an advanced-rules plan, create one rule from
[waap-advanced-rule.json](gcore/waap-advanced-rule.json). It matches the ASNs
(`whois.asn`) or any prefix (`request.ip_in_range`):

```sh
curl -X POST "https://api.gcore.com/waap/v1/domains/$WAAP_DOMAIN_ID/advanced-rules" \
  -H "Authorization: APIKey $GCORE_API_KEY" \
  -H "Content-Type: application/json" \
  --data @gcore/waap-advanced-rule.json
```

Without advanced rules, use custom rules. Custom rule conditions are combined
with AND, so [waap-custom-rules.json](gcore/waap-custom-rules.json) holds one
ASN rule plus one IP-range rule per prefix. Post each item:

```sh
jq -c '.[]' gcore/waap-custom-rules.json | while read -r rule; do
  curl -X POST "https://api.gcore.com/waap/v1/domains/$WAAP_DOMAIN_ID/custom-rules" \
    -H "Authorization: APIKey $GCORE_API_KEY" \
    -H "Content-Type: application/json" \
    --data "$rule"
done
```

Custom rule count depends on your WAAP plan. When you refresh, update or delete
the old rules; a second POST adds duplicates.

## Update

Local updates require Python 3.10+ and curl:

```sh
python3 data/update.py
```

Refreshes [data/anthropic.json](data/anthropic.json) and all exports; applies no
firewall changes. Source URLs and timestamps are recorded in the JSON. Review
the diff before deploying. Use `--render` to regenerate from local data or
`--check` to check export consistency without fetching.
