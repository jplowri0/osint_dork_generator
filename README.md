# DORPK Google Dork OSINT People Recon Kit

A zero dependency Python script that generates categorised Google Dork queries for OSINT people investigations. Feed it identity fields — name, company, phone, email, location — and it produces targeted search queries you can paste straight into Google.

## Why

Manually constructing Google Dorks for people investigations is tedious and easy to get wrong (missing quotes, forgetting operators, not covering enough angles). This script automates the boring part: given a set of identity fields, it produces a comprehensive set of dorks across 12 categories, only generating queries where all required fields are present.

## Requirements

- Python 3.10+ (uses `list[tuple[...]]` type hints)
- No external dependencies — stdlib only (`argparse`, `urllib.parse`, `datetime`, `sys`)

## Quick Start

```bash
# Interactive mode — prompts for each field
python3 google_dork_osint.py

# CLI mode — minimum viable (name only)
python3 google_dork_osint.py -f Jane -l Smith

# CLI mode — full fields
python3 google_dork_osint.py \
  -f Jane -l Smith \
  -c "Initech Corp" \
  -p "+447771123123" \
  -e jane.smith@initech.com \
  --country United Kindom \
  --city Brighton \
  --state Sussex \
  --postal "BN1 1AA"

# With clickable Google URLs
python3 google_dork_osint.py -f Jane -l Smith -c Initech --urls

# Save to file
python3 google_dork_osint.py -f Jane -l Smith -c Initech -o dorks.txt
```

## CLI Flags

| Flag | Short | Required | Description |
|------|-------|----------|-------------|
| `--first` | `-f` | Yes | First name |
| `--last` | `-l` | Yes | Last name |
| `--company` | `-c` | No | Company or organisation |
| `--phone` | `-p` | No | Phone number (any format) |
| `--email` | `-e` | No | Email address |
| `--country` | | No | Country |
| `--city` | | No | City |
| `--state` | | No | State or province |
| `--postal` | | No | Postal / ZIP code |
| `--urls` | | No | Append clickable Google search URLs |
| `--output` | `-o` | No | Write plain text output to a file |

If `--first` and `--last` are omitted, the script enters interactive mode and prompts for each field.

## Dork Categories

The script produces dorks across **12 categories**. Queries are only generated when all their required placeholders have values — so providing just a name yields around 17 dorks, while all fields populated yields around 49.

### Documents

Searches for the target's name (and surname only variants) across common document types indexed by Google: PDF, CSV, XLSX, DOCX, PPTX, TXT, JSON, and XML. Useful for finding org charts, contact lists, exported directories, memos, and accidental data exports.

### Username / Email Patterns

Generates common username permutations (`first.last`, `firstlast`, `first_last`, `j.doe`, `jdoe`) and searches for them on code hosting platforms (GitHub, GitLab, Bitbucket). Also guesses email address patterns (`first.last@`, `last.first@`) and company domain specific variants.

### Resume / CV

Targets resume and CV PDFs using `inurl:resume`, `inurl:cv`, and `intitle:` operators. Also searches common job boards (Indeed, Glassdoor, Seek).

### Social Media

Site scoped searches across LinkedIn, X/Twitter, Facebook, GitHub, Reddit, Medium, and YouTube. Includes a broader surname plus company LinkedIn variant to catch middle names and name variations.

### Corporate

Searches for board and leadership mentions, SEC and regulatory filings, company about and team pages, and press releases or news quotes featuring the target.

### Public Speaking

Finds conference talks, speaker bios, keynote appearances, panel discussions, and webinar listings.

### PII Exposure

Pairs the target's name with phone numbers, email addresses, and location data to find exposed PII. Includes paste site searches (`pastebin.com`, `paste.ee`) and directory or white pages lookups.

### Breach / Leak

Searches for the target's email in credential dumps (`filetype:sql`, `filetype:txt`, `filetype:csv` paired with `password` or `credentials`) and name plus company in database backup files.

### Location

Scopes the target's name and company to specific countries, cities, and states. Includes surname only location variants for broader coverage.

### Name Variations

Uses `{first}` and `{last}` independently to catch edge cases: surname only plus company (finds "J. Doe" style references), first name only plus company (catches misspelt surnames), surname plus phone (household or family matches), and surname plus email domain (other employees at the same organisation).

### Archived

Searches `web.archive.org` for cached or removed content mentioning the target.

### Misc

Catch all category covering PDFs mentioning phone or contact info, open directory listings (`intitle:"index of"`), government and education domains (`.gov`, `.edu`), and court or legal record sites.

## Placeholder System

Templates use placeholders like `{name}`, `{first}`, `{last}`, `{email}`, and so on. A dork is only emitted when **every** placeholder it contains has a non empty value. This means the output scales naturally with the amount of information provided.

### Derived Placeholders

| Placeholder | Source | Example |
|---|---|---|
| `{name}` | `f"{first} {last}"` | `Jane Smith` |
| `{first_initial}` | `first[0].lower()` | `j` |

All others map directly to their input field.

### Substring Safety

Because `{first}` is a substring of `{first_initial}`, the template engine processes placeholders **longest first** to prevent corruption during substitution.

## Extending

Adding new dorks is a single tuple in the `DORK_TEMPLATES` list:

```python
("Category Name",
 "Human readable description of what this finds",
 '"{name}" "{company}" site:example.com filetype:pdf'),
```

The template engine handles the rest — placeholder validation, rendering, and output formatting.

### Available Placeholders

```
{first}          {last}           {first_initial}
{name}           {company}        {phone}
{email}          {country}        {city}
{state}          {postal}
```

## Output Formats

**Terminal** — colour coded with ANSI escapes, grouped by category, numbered for reference.

**File** (`-o dorks.txt`) — plain text version of the same output, suitable for sharing or feeding into other tools.

**URLs** (`--urls`) — appends a `https://www.google.com/search?q=...` link after each dork so you can click or open directly.

## Ethical Use

This tool generates Google search queries — it does not scrape, store, or exfiltrate any data. All results come from Google's public index. Use responsibly and in accordance with applicable laws and your organisation's policies. Common legitimate use cases include:

- **Personal exposure audits** — checking what information about yourself is publicly indexed
- **Pre engagement OSINT** — threat intelligence and red team reconnaissance
- **Due diligence** — background research on business contacts or potential hires
- **Incident response** — determining the scope of a data leak involving specific individuals

## Licence

MIT
