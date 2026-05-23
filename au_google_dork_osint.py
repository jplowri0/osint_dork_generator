#!/usr/bin/env python3
"""
google_dork_osint_au.py — Australia focused Google Dork generator for OSINT
people investigations.

No external dependencies. Takes identity fields as input and produces
categorised Google Dork queries targeting Australian data sources.

Phone numbers are entered in +614xxxxxxxx format and automatically expanded
into four permutations: +61412345678, 0412345678, 0412 345 678, +61412 345 678.

Usage:
    python3 google_dork_osint_au.py
    python3 google_dork_osint_au.py -f John -m William -l Doe -c "BHP Group"
    python3 google_dork_osint_au.py -f John -l Doe -p "+61412345678" -e john@bhp.com
"""

import argparse
import os
import re
import sys
import urllib.parse
from datetime import datetime

# ─── Colour helpers (ANSI, degrades gracefully) ──────────────────────────────

BOLD   = "\033[1m"
DIM    = "\033[2m"
CYAN   = "\033[96m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
RESET  = "\033[0m"

BANNER = rf"""
{CYAN}{BOLD}
   ██████╗  ██████╗  ██████╗ ██████╗ ██╗  ██╗     █████╗ ██╗   ██╗
   ██╔══██╗██╔═══██╗██╔══██╗██╔══██╗██║ ██╔╝    ██╔══██╗██║   ██║
   ██║  ██║██║   ██║██████╔╝██████╔╝█████╔╝     ███████║██║   ██║
   ██║  ██║██║   ██║██╔══██╗██╔═══╝ ██╔═██╗     ██╔══██║██║   ██║
   ██████╔╝╚██████╔╝██║  ██║██║     ██║  ╚██╗   ██║  ██║╚██████╔╝
   ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝
{RESET}{DIM}   Google Dork OSINT Generator — Australia Edition v1.0{RESET}
"""


# ─── Australian phone number permutations ────────────────────────────────────

AU_MOBILE_RE = re.compile(r"^\+61(4\d{8})$")


def expand_au_mobile(raw: str) -> list[str]:
    """Given a +614xxxxxxxx string, return all common AU mobile formats.

    Returns four permutations:
        +61412345678        international compact
        0412345678          national compact
        0412 345 678        national spaced
        +61412 345 678      international spaced
    """
    cleaned = raw.replace(" ", "").replace("-", "")
    m = AU_MOBILE_RE.match(cleaned)
    if not m:
        # Not a valid AU mobile — return as is so it still gets used
        return [raw.strip()]

    digits = m.group(1)  # 9 digits: 4xxxxxxxx
    return [
        f"+61{digits}",                                              # +61412345678
        f"0{digits}",                                                # 0412345678
        f"0{digits[0:3]} {digits[3:6]} {digits[6:9]}",              # 0412 345 678
        f"+61{digits[0:3]} {digits[3:6]} {digits[6:9]}",            # +61412 345 678
    ]


# ─── Dork definitions ────────────────────────────────────────────────────────
# Placeholders:
#   {name}           "First Last" or "First Middle Last"
#   {name_no_mid}    "First Last" (always, even when middle is provided)
#   {first}          first name
#   {middle}         middle name
#   {last}           last name
#   {first_initial}  first letter of first name, lowercase
#   {mid_initial}    first letter of middle name, lowercase
#   {company}        company / organisation
#   {phone}          one phone permutation (expanded at generation time)
#   {email}          one email address (expanded at generation time)
#   {state}          AU state or territory
#   {city}           city / suburb
#   {postcode}       4 digit Australian postcode

DORK_TEMPLATES: list[tuple[str, str, str]] = [

    # ── Documents ─────────────────────────────────────────────────────────
    ("Documents",
     "PDFs mentioning name + company (resumes, org charts, bios)",
     '"{name}" "{company}" filetype:pdf'),

    ("Documents",
     "Spreadsheets / CSVs mentioning name + company (contact lists, directories)",
     '"{name}" "{company}" filetype:csv'),

    ("Documents",
     "Excel files mentioning name + company",
     '"{name}" "{company}" filetype:xlsx'),

    ("Documents",
     "Word docs mentioning name + company (letters, memos, policies)",
     '"{name}" "{company}" filetype:docx'),

    ("Documents",
     "Presentations mentioning name + company (conference talks, slide decks)",
     '"{name}" "{company}" filetype:pptx'),

    ("Documents",
     "Plain text files mentioning name (logs, dumps, directory listings)",
     '"{name}" filetype:txt'),

    ("Documents",
     "XML / JSON data mentioning name (API leaks, data exports)",
     '"{name}" filetype:json OR filetype:xml'),

    ("Documents",
     "Surname only + company in PDFs (catches nicknames, initials, married names)",
     '"{last}" "{company}" filetype:pdf'),

    ("Documents",
     "Name without middle name + company in PDFs (catches shortened references)",
     '"{name_no_mid}" "{company}" filetype:pdf'),

    # ── Name variations ───────────────────────────────────────────────────
    ("Name Variations",
     "First + middle + last (full formal name references)",
     '"{first} {middle} {last}"'),

    ("Name Variations",
     "First initial + middle + last (F. Middle Last)",
     '"{first_initial}. {middle} {last}"'),

    ("Name Variations",
     "First + middle initial + last (First M. Last)",
     '"{first} {mid_initial}. {last}"'),

    ("Name Variations",
     "First + middle initial + last without dot (First M Last)",
     '"{first} {mid_initial} {last}"'),

    ("Name Variations",
     "Surname only + company (catches J. Doe style references)",
     '"{last}" "{company}" -"{first}"'),

    ("Name Variations",
     "First name only + company (catches misspelt surnames)",
     '"{first}" "{company}" -"{last}"'),

    # ── Username / email patterns ─────────────────────────────────────────
    ("Username / Email Patterns",
     "Common username formats (first.last, firstlast, first_last)",
     '"{first}.{last}" OR "{first}{last}" OR "{first}_{last}" (site:github.com OR site:gitlab.com OR site:bitbucket.org)'),

    ("Username / Email Patterns",
     "Email address pattern guessing (first.last@ or firstlast@)",
     '"{first}.{last}@" OR "{first}{last}@" OR "{last}.{first}@"'),

    ("Username / Email Patterns",
     "Email pattern + company domain",
     '"{first}.{last}@{company}" OR "{first}_{last}@{company}"'),

    ("Username / Email Patterns",
     "Initial + surname pattern (j.doe, jdoe)",
     '"{first_initial}.{last}" OR "{first_initial}{last}"'),

    ("Username / Email Patterns",
     "First + middle initial + surname email pattern",
     '"{first}.{mid_initial}.{last}@" OR "{first}{mid_initial}{last}@"'),

    # ── Resume / CV ───────────────────────────────────────────────────────
    ("Resume / CV",
     "Resume or CV documents for this person",
     '"{name}" (inurl:resume OR inurl:cv OR intitle:resume OR intitle:cv) filetype:pdf'),

    ("Resume / CV",
     "Resume on Australian job boards (Seek, Indeed AU, Jora)",
     '"{name}" (site:seek.com.au OR site:indeed.com.au OR site:jora.com)'),

    ("Resume / CV",
     "Resume on global job boards (LinkedIn, Glassdoor, Monster AU)",
     '"{name}" (site:linkedin.com OR site:glassdoor.com.au OR site:monster.com.au)'),

    ("Resume / CV",
     "Resume on Adzuna AU and CareerOne",
     '"{name}" (site:adzuna.com.au OR site:careerone.com.au)'),

    # ── Social media ──────────────────────────────────────────────────────
    ("Social Media",
     "LinkedIn profile",
     '"{name}" "{company}" site:linkedin.com'),

    ("Social Media",
     "LinkedIn — surname + company (broader, catches name variations)",
     '"{last}" "{company}" site:linkedin.com'),

    ("Social Media",
     "X / Twitter profile",
     '"{name}" (site:twitter.com OR site:x.com)'),

    ("Social Media",
     "Facebook profile",
     '"{name}" site:facebook.com'),

    ("Social Media",
     "GitHub profile (developer footprint)",
     '"{name}" site:github.com'),

    ("Social Media",
     "Reddit mentions",
     '"{name}" site:reddit.com'),

    # ── Corporate / governance ────────────────────────────────────────────
    ("Corporate",
     "Board or leadership mentions",
     '"{name}" "{company}" ("board of directors" OR "advisory board" OR "leadership team")'),

    ("Corporate",
     "Company about / team pages",
     '"{name}" "{company}" (inurl:about OR inurl:team OR inurl:people)'),

    ("Corporate",
     "Press releases or news quotes",
     '"{name}" "{company}" ("press release" OR "said in a statement" OR "announced")'),

    ("Corporate",
     "ASX announcements and annual reports",
     '"{name}" "{company}" (site:asx.com.au OR "annual report" OR "ASX announcement")'),

    # ── ABR / ABN / business registry ─────────────────────────────────────
    ("ABR / ABN",
     "ABR lookup — name on Australian Business Register",
     '"{name}" site:abr.business.gov.au'),

    ("ABR / ABN",
     "ABN search — name associated with an ABN",
     '"{name}" ("ABN" OR "Australian Business Number")'),

    ("ABR / ABN",
     "ABN search — name + company on ABR",
     '"{name}" "{company}" site:abr.business.gov.au'),

    ("ABR / ABN",
     "ABN search — surname only on ABR (sole trader, trust, partnership)",
     '"{last}" site:abr.business.gov.au'),

    ("ABR / ABN",
     "ABN + company name (finds the ABN for a specific business)",
     '"{company}" ("ABN" OR "Australian Business Number") site:abr.business.gov.au'),

    ("ABR / ABN",
     "ASIC company register (director, officeholder records)",
     '"{name}" site:connectonline.asic.gov.au'),

    ("ABR / ABN",
     "ASIC search — company + name (officeholder filings)",
     '"{name}" "{company}" (site:asic.gov.au OR "ASIC" "officeholder")'),

    # ── Public speaking ───────────────────────────────────────────────────
    ("Public Speaking",
     "Conference talks, speaker bios, event appearances",
     '"{name}" (conference OR speaker OR keynote OR panelist OR webinar)'),

    # ── PII exposure ──────────────────────────────────────────────────────
    ("PII Exposure",
     "Phone number exposure alongside name",
     '"{name}" "{phone}"'),

    ("PII Exposure",
     "Surname + phone (household / family matches)",
     '"{last}" "{phone}"'),

    ("PII Exposure",
     "Email address exposure alongside name",
     '"{name}" "{email}"'),

    ("PII Exposure",
     "Email + phone together (high value PII leak)",
     '"{email}" "{phone}"'),

    ("PII Exposure",
     "Email on paste / dump sites",
     '"{email}" (site:pastebin.com OR site:paste.ee OR site:ghostbin.co)'),

    ("PII Exposure",
     "Name + postcode (directory, white pages, roll)",
     '"{name}" "{postcode}" (directory OR "white pages" OR "electoral roll")'),

    ("PII Exposure",
     "Name + city + state + postcode (residential exposure)",
     '"{name}" "{city}" "{state}" "{postcode}"'),

    # ── Breach / leak ─────────────────────────────────────────────────────
    ("Breach / Leak",
     "Email in breach compilations or exposed databases",
     '"{email}" (filetype:txt OR filetype:csv OR filetype:sql) (password OR passwd OR credentials)'),

    ("Breach / Leak",
     "Name in database dumps",
     '"{name}" "{company}" (filetype:sql OR filetype:bak OR filetype:log)'),

    # ── Location / postcode ───────────────────────────────────────────────
    ("Location / Postcode",
     "Name + city + state",
     '"{name}" "{city}" "{state}"'),

    ("Location / Postcode",
     "Surname + city + state (broader, catches name variations)",
     '"{last}" "{city}" "{state}"'),

    ("Location / Postcode",
     "Name + company + city",
     '"{name}" "{company}" "{city}"'),

    ("Location / Postcode",
     "Name + postcode (Australian 4 digit)",
     '"{name}" "{postcode}"'),

    ("Location / Postcode",
     "Surname + postcode (household / family)",
     '"{last}" "{postcode}"'),

    ("Location / Postcode",
     "Name + postcode + company",
     '"{name}" "{postcode}" "{company}"'),

    ("Location / Postcode",
     "Phone + postcode (residential / business listing correlation)",
     '"{phone}" "{postcode}"'),

    # ── Australian government & legal ─────────────────────────────────────
    ("AU Government / Legal",
     "Australian government domains (.gov.au)",
     '"{name}" site:gov.au'),

    ("AU Government / Legal",
     "ATO / tax related references",
     '"{name}" (site:ato.gov.au OR "tax file number" OR "TFN")'),

    ("AU Government / Legal",
     "AUSTRAC / financial intelligence (sanctions, regulatory actions)",
     '"{name}" (site:austrac.gov.au OR "AUSTRAC")'),

    ("AU Government / Legal",
     "Federal Court of Australia decisions",
     '"{name}" site:judgments.fedcourt.gov.au'),

    ("AU Government / Legal",
     "Austlii — Australian legal database (court decisions, tribunals)",
     '"{name}" site:austlii.edu.au'),

    ("AU Government / Legal",
     "NSW caselaw",
     '"{name}" site:caselaw.nsw.gov.au'),

    ("AU Government / Legal",
     "Victorian court decisions",
     '"{name}" (site:austlii.edu.au/au/cases/VicSC OR "Supreme Court of Victoria")'),

    ("AU Government / Legal",
     "Queensland court decisions",
     '"{name}" site:sclqld.org.au'),

    ("AU Government / Legal",
     "ACCC enforcement actions (consumer law, competition)",
     '"{name}" site:accc.gov.au'),

    ("AU Government / Legal",
     "Royal Commission transcripts and submissions",
     '"{name}" ("royal commission" site:gov.au)'),

    ("AU Government / Legal",
     "Australian Parliament / Hansard",
     '"{name}" (site:aph.gov.au OR site:parlinfo.aph.gov.au)'),

    ("AU Government / Legal",
     "Gazette notices (insolvency, deregistration, government appointments)",
     '"{name}" site:legislation.gov.au OR "Commonwealth Gazette"'),

    # ── Australian education & professional ───────────────────────────────
    ("AU Education / Professional",
     "Australian university domains (.edu.au)",
     '"{name}" site:edu.au'),

    ("AU Education / Professional",
     "AHPRA — registered health practitioner search",
     '"{name}" site:ahpra.gov.au'),

    ("AU Education / Professional",
     "CPA / CA ANZ — accounting professional registrations",
     '"{name}" (site:cpaaustralia.com.au OR site:charteredaccountantsanz.com)'),

    ("AU Education / Professional",
     "Engineers Australia membership",
     '"{name}" site:engineersaustralia.org.au'),

    ("AU Education / Professional",
     "Law Society / Bar Association (state based)",
     '"{name}" ("law society" OR "bar association") site:au'),

    ("AU Education / Professional",
     "ORCID / research profiles",
     '"{name}" site:orcid.org'),

    # ── Australian directories & white pages ──────────────────────────────
    ("AU Directories",
     "White Pages Australia",
     '"{name}" site:whitepages.com.au'),

    ("AU Directories",
     "Yellow Pages Australia (business listings)",
     '"{name}" site:yellowpages.com.au'),

    ("AU Directories",
     "True Local business directory",
     '"{name}" site:truelocal.com.au'),

    ("AU Directories",
     "Name + postcode on directory sites",
     '"{name}" "{postcode}" (site:whitepages.com.au OR site:yellowpages.com.au)'),

    ("AU Directories",
     "Surname + city on directory sites",
     '"{last}" "{city}" (site:whitepages.com.au OR site:yellowpages.com.au)'),

    ("AU Directories",
     "Surname + postcode on directory sites",
     '"{last}" "{postcode}" (site:whitepages.com.au OR site:yellowpages.com.au)'),

    # ── Property / land ───────────────────────────────────────────────────
    ("AU Property",
     "Name on property / real estate sites (ownership, sales history)",
     '"{name}" (site:realestate.com.au OR site:domain.com.au OR site:onthehouse.com.au)'),

    ("AU Property",
     "Name + postcode on property sites",
     '"{name}" "{postcode}" (site:realestate.com.au OR site:domain.com.au)'),

    ("AU Property",
     "Name on state land title registries",
     '"{name}" ("land title" OR "certificate of title" OR "title search") site:gov.au'),

    # ── Archived ──────────────────────────────────────────────────────────
    ("Archived",
     "Wayback Machine / cached pages (content that may have been removed)",
     '"{name}" "{company}" site:web.archive.org'),

    # ── Misc ──────────────────────────────────────────────────────────────
    ("Misc",
     "Mentions in PDFs alongside any phone number pattern",
     '"{name}" filetype:pdf (phone OR mobile OR tel OR contact)'),

    ("Misc",
     "Surname in open directory listings",
     '"{last}" intitle:"index of" (filetype:pdf OR filetype:csv OR filetype:xlsx)'),

    ("Misc",
     "Name on .au domains broadly",
     '"{name}" site:au'),

    ("Misc",
     "Name on Australian news sites",
     '"{name}" (site:abc.net.au OR site:smh.com.au OR site:theaustralian.com.au OR site:9news.com.au)'),

    ("Misc",
     "Name in Australian Charities and Not for profits (ACNC)",
     '"{name}" site:acnc.gov.au'),

    ("Misc",
     "Electoral roll / electoral commission references",
     '"{name}" ("electoral roll" OR "electoral commission" OR site:aec.gov.au)'),

    ("Misc",
     "Name on court / legal record sites (international fallback)",
     '"{name}" (site:courtlistener.com OR site:law.com OR "court record" OR "case number")'),
]


# ─── Placeholder mapping ─────────────────────────────────────────────────────

PLACEHOLDER_TO_KEY = {
    "{name_no_mid}":  "name_no_mid",
    "{first_initial}": "first_initial",
    "{mid_initial}":   "mid_initial",
    "{postcode}":      "postcode",
    "{company}":       "company",
    "{middle}":        "middle",
    "{phone}":         "phone",
    "{email}":         "email",
    "{first}":         "first",
    "{state}":         "state",
    "{name}":          "name",
    "{last}":          "last",
    "{city}":          "city",
}

# Sort longest first so {first_initial} is replaced before {first}, etc.
_SORTED_PLACEHOLDERS = sorted(PLACEHOLDER_TO_KEY.items(), key=lambda x: len(x[0]), reverse=True)


def can_render(template: str, values: dict[str, str]) -> bool:
    """Return True if every placeholder in `template` has a non empty value.
    Checks longest placeholders first so {first_initial} is matched before {first}."""
    remaining = template
    for ph, key in _SORTED_PLACEHOLDERS:
        if ph in remaining:
            if not values.get(key):
                return False
            remaining = remaining.replace(ph, "")
    return True


def render(template: str, values: dict[str, str]) -> str:
    """Substitute placeholders into a dork template (longest first)."""
    result = template
    for ph, key in _SORTED_PLACEHOLDERS:
        if ph in result:
            result = result.replace(ph, values[key])
    return result


def google_url(query: str) -> str:
    return "https://www.google.com/search?" + urllib.parse.urlencode({"q": query})


# ─── Input helpers ────────────────────────────────────────────────────────────

def prompt_input(label: str, required: bool = False) -> str:
    suffix = f" {RED}(required){RESET}" if required else f" {DIM}(optional, Enter to skip){RESET}"
    while True:
        val = input(f"  {CYAN}>{RESET} {label}{suffix}: ").strip()
        if val or not required:
            return val
        print(f"    {RED}This field is required.{RESET}")


def prompt_phone() -> list[str]:
    """Prompt for one or more AU mobile numbers in +614xxxxxxxx format."""
    phones: list[str] = []
    while True:
        suffix = f" {DIM}(optional, Enter to skip){RESET}" if not phones else f" {DIM}(Enter to stop){RESET}"
        label = "Mobile number" if not phones else "Another mobile number?"
        val = input(f"  {CYAN}>{RESET} {label} [+614xxxxxxxx]{suffix}: ").strip()
        if not val:
            break
        cleaned = val.replace(" ", "").replace("-", "")
        if not AU_MOBILE_RE.match(cleaned):
            print(f"    {YELLOW}Warning: '{val}' doesn't match +614xxxxxxxx format.")
            print(f"    It will be used as is without AU permutations.{RESET}")
        phones.append(val)
    return phones


def prompt_multi(label: str) -> list[str]:
    """Prompt for one or more values. Empty input ends the loop."""
    values: list[str] = []
    first_val = input(f"  {CYAN}>{RESET} {label} {DIM}(optional, Enter to skip){RESET}: ").strip()
    if not first_val:
        return values
    values.append(first_val)
    while True:
        more = input(f"  {CYAN}>{RESET} Another {label.lower()}? {DIM}(Enter to stop){RESET}: ").strip()
        if not more:
            break
        values.append(more)
    return values


def prompt_postcode() -> str:
    """Prompt for a 4 digit Australian postcode."""
    val = input(f"  {CYAN}>{RESET} Postcode (4 digits) {DIM}(optional, Enter to skip){RESET}: ").strip()
    if val and not re.match(r"^\d{4}$", val):
        print(f"    {YELLOW}Warning: '{val}' doesn't look like a 4 digit AU postcode. Using as is.{RESET}")
    return val


# ─── Argument collection ─────────────────────────────────────────────────────

def collect_args() -> dict:
    parser = argparse.ArgumentParser(
        description="Generate Google Dork queries for OSINT people investigations (Australia focused).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="If no flags are provided the script will prompt interactively.",
    )
    parser.add_argument("-f", "--first",    help="First name")
    parser.add_argument("-m", "--middle",   help="Middle name")
    parser.add_argument("-l", "--last",     help="Last name")
    parser.add_argument("-c", "--company",  help="Company / organisation")
    parser.add_argument("-p", "--phone",    nargs="+", default=[],
                        help="Mobile number(s) in +614xxxxxxxx format — repeat for multiple")
    parser.add_argument("-e", "--email",    nargs="+", default=[],
                        help="Email address(es) — repeat for multiple")
    parser.add_argument("--state",          help="AU state/territory (e.g. VIC, NSW, QLD)")
    parser.add_argument("--city",           help="City / suburb")
    parser.add_argument("--postcode",       help="4 digit Australian postcode")
    parser.add_argument("-o", "--output",   help="Write dorks to an additional plain text file")
    parser.add_argument("--urls",           action="store_true",
                        help="Include clickable Google search URLs in terminal output")
    args = parser.parse_args()

    if not args.first or not args.last:
        print(BANNER)
        print(f"  {BOLD}Enter target details below.{RESET}\n")
        first    = args.first   or prompt_input("First name", required=True)
        middle   = args.middle  or prompt_input("Middle name")
        last     = args.last    or prompt_input("Last name",  required=True)
        company  = args.company or prompt_input("Company / organisation")
        phones   = args.phone   or prompt_phone()
        emails   = args.email   or prompt_multi("Email address")

        if input(f"\n  {CYAN}>{RESET} Add location fields? (y/N): ").strip().lower() == "y":
            state    = prompt_input("State / territory (e.g. VIC, NSW)")
            city     = prompt_input("City / suburb")
            postcode = prompt_postcode()
        else:
            state = city = postcode = ""

        show_urls = args.urls or (
            input(f"\n  {CYAN}>{RESET} Include clickable Google URLs? (y/N): ").strip().lower() == "y"
        )
        output_file = args.output
    else:
        first    = args.first
        middle   = args.middle or ""
        last     = args.last
        company  = args.company  or ""
        phones   = args.phone    or []
        emails   = args.email    or []
        state    = args.state    or ""
        city     = args.city     or ""
        postcode = args.postcode or ""
        output_file = args.output
        show_urls   = args.urls

    # Build the name field — includes middle name when present
    if middle:
        name = f"{first} {middle} {last}"
    else:
        name = f"{first} {last}"

    # Expand phone numbers into AU permutations
    phone_perms: list[str] = []
    for p in phones:
        phone_perms.extend(expand_au_mobile(p))

    return {
        "first":         first,
        "middle":        middle,
        "last":          last,
        "first_initial": first[0].lower() if first else "",
        "mid_initial":   middle[0].lower() if middle else "",
        "name":          name,
        "name_no_mid":   f"{first} {last}",
        "company":       company,
        "phone":         "",        # set dynamically during generation
        "email":         "",        # set dynamically during generation
        "_phones":       phone_perms,
        "_phones_raw":   phones,
        "_emails":       emails,
        "state":         state,
        "city":          city,
        "postcode":      postcode,
        "_output":       output_file or "",
        "_urls":         "1" if show_urls else "",
    }


# ─── Dork generation ─────────────────────────────────────────────────────────

def generate_dorks(values: dict) -> list[tuple[str, str, str]]:
    """Return (category, description, rendered_query) tuples.

    Templates containing {phone} are expanded once per phone permutation.
    Templates containing {email} are expanded once per email address.
    Templates containing both are expanded for every combination.
    """
    phone_perms = values.get("_phones", [])
    emails      = values.get("_emails", [])
    results: list[tuple[str, str, str]] = []
    seen: set[str] = set()

    for category, desc, template in DORK_TEMPLATES:
        uses_phone = "{phone}" in template
        uses_email = "{email}" in template

        if uses_phone and uses_email:
            pairs = [(p, e) for p in phone_perms for e in emails]
        elif uses_phone:
            pairs = [(p, "") for p in phone_perms]
        elif uses_email:
            pairs = [("", e) for e in emails]
        else:
            pairs = [("", "")]

        for p, e in pairs:
            vals = {**values, "phone": p, "email": e}
            if not can_render(template, vals):
                continue
            query = render(template, vals)
            if query in seen:
                continue
            seen.add(query)

            # Annotate description when there are multiple values
            d = desc
            if uses_phone and len(phone_perms) > 1 and p:
                d += f" [{p}]"
            if uses_email and len(emails) > 1 and e:
                d += f" [{e}]"

            results.append((category, d, query))

    return results


# ─── Output ───────────────────────────────────────────────────────────────────

def print_dorks(dorks: list[tuple[str, str, str]], values: dict) -> str:
    show_urls = bool(values.get("_urls"))
    lines: list[str] = []
    current_cat = ""
    count = 0

    phones_raw = values.get("_phones_raw", [])
    emails     = values.get("_emails", [])
    detail_parts = []
    if values["company"]:
        detail_parts.append(values["company"])
    if phones_raw:
        detail_parts.append(f"{len(phones_raw)} phone(s)")
    if emails:
        detail_parts.append(f"{len(emails)} email(s)")

    header = (
        f"\n{'=' * 72}\n"
        f"  OSINT Dorks for: {values['name']}"
        + (f" | {' | '.join(detail_parts)}" if detail_parts else "")
        + f"\n  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        + f"\n{'=' * 72}"
    )
    print(f"{BOLD}{GREEN}{header}{RESET}")
    lines.append(header)

    if phones_raw:
        perm_note = (
            f"\n  Phone permutations generated per number:\n"
            f"    +614xxxxxxxx | 04xxxxxxxx | 04xx xxx xxx | +614xx xxx xxx"
        )
        print(f"{DIM}{perm_note}{RESET}")
        lines.append(perm_note)

    for category, desc, query in dorks:
        if category != current_cat:
            current_cat = category
            cat_hdr = f"\n── {category} {'─' * (66 - len(category))}"
            print(f"\n{BOLD}{YELLOW}{cat_hdr}{RESET}")
            lines.append(cat_hdr)

        count += 1
        desc_line = f"  [{count:02d}] {desc}"
        query_line = f"       {query}"
        print(f"{DIM}{desc_line}{RESET}")
        print(f"  {CYAN}{query_line}{RESET}")
        lines.append(desc_line)
        lines.append(query_line)

        if show_urls:
            url = google_url(query)
            url_line = f"       → {url}"
            print(f"  {DIM}{url_line}{RESET}")
            lines.append(url_line)

    summary = f"\n{'=' * 72}\n  Total dorks generated: {count}\n{'=' * 72}\n"
    print(f"{BOLD}{GREEN}{summary}{RESET}")
    lines.append(summary)

    return "\n".join(lines)


def export_txt(dorks: list[tuple[str, str, str]], values: dict) -> str:
    """Write dorks to a .txt file named First_Last_Timestamp.txt with bare clickable URLs."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{values['first']}_{values['last']}_{timestamp}.txt"
    filepath = filename

    generated  = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    phones_raw = values.get("_phones_raw", [])
    emails     = values.get("_emails", [])
    current_cat = ""
    count = 0

    lines: list[str] = []
    lines.append(f"OSINT Dork Report (Australia): {values['name']}")
    lines.append(f"{'=' * 72}")
    if values["company"]:
        lines.append(f"Company:    {values['company']}")
    if values["middle"]:
        lines.append(f"Middle:     {values['middle']}")
    if emails:
        lines.append(f"Email(s):   {', '.join(emails)}")
    if phones_raw:
        lines.append(f"Phone(s):   {', '.join(phones_raw)}")
        lines.append(f"Perms/num:  +614xxxxxxxx | 04xxxxxxxx | 04xx xxx xxx | +614xx xxx xxx")
    if values["state"] or values["city"] or values["postcode"]:
        loc = ", ".join(v for v in [values["city"], values["state"], values["postcode"]] if v)
        lines.append(f"Location:   {loc}")
    lines.append(f"Generated:  {generated}")
    lines.append(f"Total:      {len(dorks)} dorks")
    lines.append(f"{'=' * 72}")
    lines.append("")

    for category, desc, query in dorks:
        if category != current_cat:
            current_cat = category
            lines.append(f"── {category} {'─' * (66 - len(category))}")
            lines.append("")

        count += 1
        lines.append(f"[{count:02d}] {desc}")
        lines.append(f"     {query}")
        lines.append(f"     {google_url(query)}")
        lines.append("")

    lines.append(f"{'=' * 72}")
    lines.append(f"Generated by DORPK AU v1.0 — {generated}")

    with open(filepath, "w") as fh:
        fh.write("\n".join(lines) + "\n")

    return filepath


# ─── Entrypoint ───────────────────────────────────────────────────────────────

def main() -> None:
    values = collect_args()
    dorks = generate_dorks(values)

    if not dorks:
        print(f"\n{RED}No dorks could be generated — at minimum, first + last name are required.{RESET}")
        sys.exit(1)

    plain = print_dorks(dorks, values)

    txt_path = export_txt(dorks, values)
    print(f"{GREEN}  Report saved to: {txt_path}{RESET}")

    outfile = values.get("_output", "")
    if outfile:
        with open(outfile, "w") as fh:
            fh.write(plain)
        print(f"{GREEN}  Plain text also written to: {outfile}{RESET}\n")


if __name__ == "__main__":
    main()
