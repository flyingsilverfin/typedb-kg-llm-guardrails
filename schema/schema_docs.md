# CTI Schema Documentation for LLM Extraction

This document describes the Cyber Threat Intelligence (CTI) schema structure. Use this as a reference when extracting entities and relationships from unstructured threat intelligence reports.

## CRITICAL RULES

1. **Only use entity types and relationships defined below** - do not invent new types
2. **Relationships have strict type constraints** - only specific entity types can participate in each relationship
3. **Required fields must be provided** - marked with (REQUIRED)
4. **Use STIX-style IDs** - format: `{type}--{uuid}` (e.g., `threat-actor--a1b2c3d4-e5f6-...`)
5. **Attribute names use underscores** - use `threat_actor_type` not `threat-actor-type` in JSON output

## Entity Types

### Threat Actor
Individuals, groups, or organizations operating with malicious intent.

**Use when:** The text mentions hackers, APT groups, threat groups, nation-state actors, cybercriminals, or named adversaries.

| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `threat-actor--{uuid}` |
| name | string | YES | Name of the threat actor (e.g., "APT1", "Lazarus Group") |
| description | string | NO | Detailed description |
| alias | string[] | NO | Alternative names |
| threat-actor-type | enum | NO | One of: activist, competitor, crime-syndicate, criminal, hacker, insider-accidental, insider-disgruntled, nation-state, sensationalist, spy, terrorist, unknown |
| sophistication | enum | NO | One of: none, minimal, intermediate, advanced, expert, innovator, strategic |
| resource-level | enum | NO | One of: individual, club, contest, team, organization, government |
| primary-motivation | enum | NO | One of: accidental, coercion, dominance, ideology, notoriety, organizational-gain, personal-gain, personal-satisfaction, revenge, unpredictable |
| first-seen | datetime | NO | First observed activity |
| last-seen | datetime | NO | Most recent activity |

### Malware
Software designed to compromise the confidentiality, integrity, or availability of systems.

**Use when:** The text mentions specific malware families, trojans, RATs, ransomware, viruses, or malicious tools.

| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `malware--{uuid}` |
| name | string | YES | Name of the malware (e.g., "Emotet", "Cobalt Strike") |
| description | string | NO | How the malware works |
| alias | string[] | NO | Alternative names |
| malware-type | enum | NO | One of: adware, backdoor, bot, bootkit, ddos, downloader, dropper, exploit-kit, keylogger, ransomware, remote-access-trojan, resource-exploitation, rogue-security-software, rootkit, screen-capture, spyware, trojan, unknown, virus, webshell, wiper, worm |
| is-family | boolean | NO | True if this represents a malware family vs specific sample |
| architecture | string | NO | Target architecture (e.g., "x86", "arm64") |
| capability | string[] | NO | What the malware can do |
| first-seen | datetime | NO | First observed in the wild |
| last-seen | datetime | NO | Most recent observation |

### Campaign
A grouping of adversarial behaviors describing a set of malicious activities over a period of time against a set of targets.

**Use when:** The text describes a named operation, attack campaign, or coordinated series of attacks.

| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `campaign--{uuid}` |
| name | string | YES | Campaign name (e.g., "Operation Aurora") |
| description | string | NO | Campaign details |
| alias | string[] | NO | Alternative campaign names |
| objective | string | NO | Goal of the campaign |
| first-seen | datetime | NO | Campaign start date |
| last-seen | datetime | NO | Campaign end date |

### Attack Pattern
A type of TTP (Tactic, Technique, or Procedure) describing ways adversaries attempt to compromise targets.

**Use when:** The text describes attack techniques, TTPs, or references MITRE ATT&CK techniques.

| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `attack-pattern--{uuid}` |
| name | string | YES | Technique name (e.g., "Spear Phishing", "DLL Side-Loading") |
| description | string | NO | How the technique works |
| alias | string[] | NO | Alternative names |
| kill-chain-phase | string | NO | Phase in kill chain (e.g., "initial-access", "execution") |

### Indicator
A pattern used to detect suspicious or malicious activity.

**Use when:** The text contains IOCs (Indicators of Compromise) like specific patterns, signatures, or detection rules.

| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `indicator--{uuid}` |
| name | string | NO | Indicator name |
| description | string | NO | What the indicator detects |
| pattern | string | YES | The detection pattern |
| pattern-type | enum | YES | One of: stix, pcre, sigma, snort, suricata, yara |
| indicator-type | enum | NO | One of: anomalous-activity, anonymization, benign, compromised, malicious-activity, attribution, unknown |
| valid-from | datetime | YES | When indicator becomes valid |
| valid-until | datetime | NO | When indicator expires |

### Infrastructure
Physical or virtual resources used by threat actors.

**Use when:** The text mentions C2 servers, hosting infrastructure, botnets, or attacker-controlled systems.

| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `infrastructure--{uuid}` |
| name | string | YES | Infrastructure name/identifier |
| description | string | NO | Infrastructure details |
| infrastructure-type | enum | NO | One of: amplification, anonymization, botnet, command-and-control, control-system, exfiltration, firewall, hosting-malware, hosting-target-lists, phishing, reconnaissance, routers-switches, staging, workstation, unknown |
| first-seen | datetime | NO | First observed |
| last-seen | datetime | NO | Most recent observation |

### Vulnerability
A flaw in software that can be exploited.

**Use when:** The text mentions CVEs, security vulnerabilities, or exploitable flaws.

| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `vulnerability--{uuid}` |
| name | string | YES | Vulnerability name |
| description | string | NO | Vulnerability details |
| cve-id | string | NO | CVE identifier (e.g., "CVE-2021-44228") |
| cvss-score | double | NO | CVSS score (0.0 - 10.0) |

### Identity
Organizations, individuals, or groups that may be targets.

**Use when:** The text mentions victim organizations, targeted industries, or specific companies.

| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `identity--{uuid}` |
| name | string | YES | Identity name |
| description | string | NO | Identity details |

### Cyber Observables (IOCs)

#### IP Address
| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `ip-address--{uuid}` |
| ipv4-address | string | NO* | IPv4 address |
| ipv6-address | string | NO* | IPv6 address |
*At least one address type required

#### Domain
| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `domain--{uuid}` |
| domain-name | string | YES | The domain name |

#### URL
| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `url--{uuid}` |
| url-value | string | YES | The full URL |

#### File Hash
| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `file-hash--{uuid}` |
| file-hash-md5 | string | NO | MD5 hash |
| file-hash-sha1 | string | NO | SHA1 hash |
| file-hash-sha256 | string | NO | SHA256 hash |

#### Email
| Attribute | Type | Required | Description |
|-----------|------|----------|-------------|
| stix-id | string | YES | Unique ID: `email--{uuid}` |
| email-address | string | YES | Email address |

---

## Relationships

### CRITICAL: Type Constraints

Each relationship can only connect specific entity types. Violating these constraints will cause rejection.

### attributed-to
Links campaigns to threat actors responsible for them.

| Role | Allowed Types | Description |
|------|---------------|-------------|
| attributed-activity | campaign | The campaign being attributed |
| attribution-target | threat-actor | The actor responsible |

**Example:** "The SolarWinds campaign was attributed to APT29"
- attributed-activity: campaign (SolarWinds campaign)
- attribution-target: threat-actor (APT29)

### authored-by
Links malware to the threat actors who created it. The relationship reads as "malware authored-by threat-actor".

| Role | Allowed Types | Description |
|------|---------------|-------------|
| creation | malware | The created malware (source) |
| author | threat-actor | The creator (target) |

**CRITICAL:** Only threat-actors can be authors. If text says "John Smith created malware", create a threat-actor entity for John Smith, NOT a person entity.

**Example:** "APT28 developed the X-Agent malware"
- source_ref: malware (X-Agent) - the thing being authored
- target_ref: threat-actor (APT28) - the author

### uses
Links actors/campaigns to the tools, malware, techniques, or infrastructure they use.

| Role | Allowed Types | Description |
|------|---------------|-------------|
| user | threat-actor, campaign | Who uses it |
| tool-used | malware, attack-pattern, infrastructure | What is used |

**Example:** "APT1 uses the Poison Ivy RAT"
- user: threat-actor (APT1)
- tool-used: malware (Poison Ivy)

### targets
Links attackers to their victims.

| Role | Allowed Types | Description |
|------|---------------|-------------|
| attacker | threat-actor, campaign, attack-pattern | The attacker |
| target | identity, infrastructure, vulnerability | The victim/target |

**Example:** "APT10 targets financial institutions"
- attacker: threat-actor (APT10)
- target: identity (financial institutions)

### indicates
Links indicators to the threats they detect.

| Role | Allowed Types | Description |
|------|---------------|-------------|
| evidence | indicator | The indicator |
| indicated-threat | malware, attack-pattern | What it indicates |

### delivers
Links delivery mechanisms to payloads.

| Role | Allowed Types | Description |
|------|---------------|-------------|
| delivery-method | attack-pattern, url, email | How payload is delivered |
| payload | malware | The delivered malware |

### communicates-with
Links malware to its C2 infrastructure.

| Role | Allowed Types | Description |
|------|---------------|-------------|
| communicator | malware | The malware |
| communication-target | infrastructure, ip-address, domain, url | The C2 endpoint |

### exploits
Links malware/actors to vulnerabilities they exploit.

| Role | Allowed Types | Description |
|------|---------------|-------------|
| exploiter | malware | What exploits |
| exploited-weakness | vulnerability | The CVE/vuln exploited |

### operates
Links threat actors to infrastructure they control.

| Role | Allowed Types | Description |
|------|---------------|-------------|
| operator | threat-actor | Who operates |
| operated-infrastructure | infrastructure | What they operate |

### resolves-to
Links domains to IP addresses.

| Role | Allowed Types | Description |
|------|---------------|-------------|
| resolved-name | domain | The domain |
| resolution-target | ip-address | The IP it resolves to |

### based-on
Links indicators to the observables they're derived from.

| Role | Allowed Types | Description |
|------|---------------|-------------|
| derived-indicator | indicator | The indicator |
| observable-basis | ip-address, domain, url, file-hash, email | The underlying IOC |

---

## Output Format

When extracting CTI data, output JSON in this format:

```json
{
  "entities": [
    {
      "type": "threat-actor",
      "stix_id": "threat-actor--a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "name": "APT28",
      "description": "Russian state-sponsored threat actor",
      "threat_actor_type": "nation-state",
      "sophistication": "advanced",
      "aliases": ["Fancy Bear", "Sofacy"]
    },
    {
      "type": "malware",
      "stix_id": "malware--b2c3d4e5-f6a7-8901-bcde-f12345678901",
      "name": "X-Agent",
      "malware_type": "remote-access-trojan",
      "is_family": true
    }
  ],
  "relationships": [
    {
      "type": "authored-by",
      "source_ref": "malware--b2c3d4e5-f6a7-8901-bcde-f12345678901",
      "target_ref": "threat-actor--a1b2c3d4-e5f6-7890-abcd-ef1234567890"
    }
  ]
}
```

---

## Common Mistakes to Avoid

1. **Using "person" instead of "threat-actor"**: All human adversaries should be threat-actors
2. **Wrong relationship types**: Check the allowed types for each relationship role
3. **Missing required fields**: Ensure all REQUIRED fields are populated
4. **Invalid enum values**: Only use values from the defined enums
5. **Creating relationships between incompatible types**: Review the type constraints above
6. **Wrong relationship direction**: Check source_ref and target_ref match the role definitions

---

## TypeQL 3.0 Notes

This schema uses TypeDB 3.x with TypeQL 3.0 syntax:

- **Attribute names use underscores**: `stix_id`, `threat_actor_type`, `malware_type`
- **Entity/relation types use underscores**: `threat_actor`, `attack_pattern`, `attributed_to`
- **Cardinality defaults to 0..1**: Multi-value attributes explicitly use `@card(0..)`
- **Relations use `isa` before role players**: `$rel isa uses (user: $actor, tool_used: $malware);`
- **Upsert with `put`**: Creates if not exists, matches if exists
