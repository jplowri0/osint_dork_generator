#!/usr/bin/env python3
"""
google_dork_osint.py — Google Dork generator for OSINT people investigations.

No external dependencies. Takes identity fields as input and produces
categorised Google Dork queries you can paste straight into a browser.

Usage:
    python3 google_dork_osint.py                        # interactive prompts
    python3 google_dork_osint.py --first John --last Doe --company Acme
    python3 google_dork_osint.py -f John -l Doe -c Acme -p "+61400123456" -e john@acme.com
    python3 google_dork_osint.py -f John -l Doe -c Acme --country Australia --city Melbourne --state Victoria
"""

import argparse
import os
import sys
import urllib.parse
from datetime import datetime

# ─── Colour helpers (ANSI, degrades gracefully) ──────────────────────────────

BOLD  = "\033[1m"
DIM   = "\033[2m"
CYAN  = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED   = "\033[91m"
RESET = "\033[0m"

BANNER = rf"""
{CYAN}{BOLD}
   ██████╗  ██████╗  ██████╗ ██████╗ ██╗  ██╗
   ██╔══██╗██╔═══██╗██╔══██╗██╔══██╗██║ ██╔╝
   ██║  ██║██║   ██║██████╔╝██████╔╝█████╔╝
   ██║  ██║██║   ██║██╔══██╗██╔═══╝ ██╔═██╗
   ██████╔╝╚██████╔╝██║  ██║██║     ██║  ╚██╗
   ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝   ╚═╝
{RESET}{DIM}   Google Dork OSINT Generator — v1.0{RESET}
"""


# ─── Dork definitions ────────────────────────────────────────────────────────
# Each entry: (category, description, query_template)
# Placeholders: {name}, {first}, {last}, {company}, {phone}, {email},
#               {country}, {city}, {state}, {postal}
# A dork is only emitted when every placeholder it uses has a value.

DORK_TEMPLATES: list[tuple[str, str, str]] = [

    # ── Documents & file types ────────────────────────────────────────────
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
     "Plain text files mentioning name + company (logs, dumps, directory listings)",
     '"{name}" "{company}" filetype:txt'),

    ("Documents",
     "XML / JSON data mentioning name (API leaks, data exports)",
     '"{name}" filetype:json OR filetype:xml'),

    ("Documents",
     "Surname-only + company in PDFs (catches nicknames, initials, married names)",
     '"{last}" "{company}" filetype:pdf'),

    # ── Username & email pattern discovery ────────────────────────────────
    ("Username / Email Patterns",
     "Common username formats (first.last, firstlast, first_last)",
     '"{first}.{last}" OR "{first}{last}" OR "{first}_{last}" (site:github.com OR site:gitlab.com OR site:bitbucket.org)'),

    ("Username / Email Patterns",
     "Email address pattern guessing (first.last@ or firstlast@)",
     '"{first}.{last}@" OR "{first}{last}@" OR "{last}.{first}@"'),

    ("Username / Email Patterns",
     "Email pattern + company domain (if domain matches company name)",
     '"{first}.{last}@{company}" OR "{first}_{last}@{company}"'),

    ("Username / Email Patterns",
     "Initial + surname pattern (j.doe, jdoe style)",
     '"{first_initial}.{last}" OR "{first_initial}{last}"'),

    # ── Resume / CV exposure ──────────────────────────────────────────────
    ("Resume / CV",
     "Resume or CV documents for this person",
     '"{name}" (inurl:resume OR inurl:cv OR intitle:resume OR intitle:cv) filetype:pdf'),

    ("Resume / CV",
     "Resume on common job-board hosting paths",
     '"{name}" "{company}" (site:indeed.com OR site:glassdoor.com OR site:seek.com.au)'),

    # ── Social media & profiles ───────────────────────────────────────────
    ("Social Media",
     "LinkedIn — surname + company (broader, catches middle names / name variations)",
     '"{last}" "{company}" site:linkedin.com'),

    ("Social Media",
     "LinkedIn profile",
     '"{name}" "{company}" site:linkedin.com'),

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

    ("Social Media",
     "Medium / blog authorship",
     '"{name}" (site:medium.com OR inurl:author)'),

    ("Social Media",
     "YouTube appearances or channel",
     '"{name}" site:youtube.com'),

    # ── Corporate / governance ────────────────────────────────────────────
    ("Corporate",
     "Board or leadership mentions",
     '"{name}" "{company}" ("board of directors" OR "advisory board" OR "leadership team")'),

    ("Corporate",
     "SEC / regulatory filings (US-centric)",
     '"{name}" site:sec.gov'),

    ("Corporate",
     "Company about/team pages",
     '"{name}" "{company}" (inurl:about OR inurl:team OR inurl:people)'),

    ("Corporate",
     "Press releases or news quotes",
     '"{name}" "{company}" ("press release" OR "said in a statement" OR "announced")'),

    # ── Conference / public speaking ──────────────────────────────────────
    ("Public Speaking",
     "Conference talks, speaker bios, event appearances",
     '"{name}" (conference OR speaker OR keynote OR panelist OR webinar)'),

    # ── Phone / contact exposure ──────────────────────────────────────────
    ("PII Exposure",
     "Phone number exposure alongside name",
     '"{name}" "{phone}"'),

    ("PII Exposure",
     "Email address exposure alongside name",
     '"{name}" "{email}"'),

    ("PII Exposure",
     "Email + phone together (high-value PII leak)",
     '"{email}" "{phone}"'),

    ("PII Exposure",
     "Email on paste / dump sites",
     '"{email}" (site:pastebin.com OR site:paste.ee OR site:ghostbin.co)'),

    ("PII Exposure",
     "Name + address / location indicators",
     '"{name}" "{city}" "{state}" (address OR directory OR "white pages")'),

    ("PII Exposure",
     "Postal code + name (voter rolls, public records)",
     '"{name}" "{postal}" (directory OR records OR register)'),

    # ── Data breach / credential exposure ─────────────────────────────────
    ("Breach / Leak",
     "Email in breach compilations or exposed databases",
     '"{email}" (filetype:txt OR filetype:csv OR filetype:sql) (password OR passwd OR credentials)'),

    ("Breach / Leak",
     "Name in database dumps",
     '"{name}" "{company}" (filetype:sql OR filetype:bak OR filetype:log)'),

    # ── Location-enriched queries ─────────────────────────────────────────
    ("Location",
     "Name + company scoped to country",
     '"{name}" "{company}" "{country}"'),

    ("Location",
     "Name scoped to city + state (local news, directories)",
     '"{name}" "{city}" "{state}"'),

    ("Location",
     "Surname + city + state (broader — catches maiden/married name, nicknames)",
     '"{last}" "{city}" "{state}"'),

    ("Location",
     "Name + company + city (local office / branch references)",
     '"{name}" "{company}" "{city}"'),

    # ── Name variations ───────────────────────────────────────────────────
    ("Name Variations",
     "Surname only + company (catches initials-only references, e.g. J. Doe)",
     '"{last}" "{company}" -"{first}"'),

    ("Name Variations",
     "First name + company (catches misspelled or truncated surnames)",
     '"{first}" "{company}" -"{last}"'),

    ("Name Variations",
     "Surname + phone (phone tied to family/household, not just individual)",
     '"{last}" "{phone}"'),

    ("Name Variations",
     "Surname + email domain (catches other family/employees at same domain)",
     '"{last}" "@{company}"'),

    # ── Cached / archived ─────────────────────────────────────────────────
    ("Archived",
     "Wayback Machine / cached pages (content that may have been removed)",
     '"{name}" "{company}" site:web.archive.org'),

    # ── Miscellaneous ─────────────────────────────────────────────────────
    ("Misc",
     "Mentions in PDFs alongside any phone number pattern",
     '"{name}" filetype:pdf (phone OR mobile OR tel OR contact)'),

    ("Misc",
     "Surname in open directory listings (broader catch than full name)",
     '"{last}" intitle:"index of" (filetype:pdf OR filetype:csv OR filetype:xlsx)'),

    ("Misc",
     "Name on government / education domains",
     '"{name}" (site:gov OR site:gov.au OR site:edu OR site:edu.au)'),

    ("Misc",
     "Surname on government / education domains (broader)",
     '"{last}" "{company}" (site:gov OR site:gov.au OR site:edu OR site:edu.au)'),

    ("Misc",
     "Name on court / legal record sites",
     '"{name}" (site:courtlistener.com OR site:law.com OR "court record" OR "case number")'),

    # ── UK specific ───────────────────────────────────────────────────────
    ("UK",
     "Companies House filings (director, officer, PSC records)",
     '"{name}" site:beta.companieshouse.gov.uk'),

    ("UK",
     "Companies House document search (annual returns, accounts, filings)",
     '"{name}" "{company}" site:find-and-update.company-information.service.gov.uk'),

    ("UK",
     "UK government domains (.gov.uk)",
     '"{name}" site:gov.uk'),

    ("UK",
     "Electoral roll / open register references",
     '"{name}" ("electoral roll" OR "electoral register" OR "open register")'),

    ("UK",
     "UK charity commission (trustee, charity officer records)",
     '"{name}" site:register-of-charities.charitycommission.gov.uk'),

    ("UK",
     "ICO data protection register (data controller records)",
     '"{name}" "{company}" site:ico.org.uk'),

    ("UK",
     "FCA register (financial services, approved persons)",
     '"{name}" site:register.fca.org.uk'),

    ("UK",
     "UK Land Registry (property ownership, title documents)",
     '"{name}" ("land registry" OR site:gov.uk/government/organisations/land-registry)'),

    ("UK",
     "UK court and tribunal decisions (bailii.org)",
     '"{name}" site:bailii.org'),

    ("UK",
     "UK planning applications (council submissions, objections)",
     '"{name}" ("planning application" OR "planning permission") site:gov.uk'),

    ("UK",
     "UK Gazette (insolvency, probate, honours, corporate notices)",
     '"{name}" site:thegazette.co.uk'),

    ("UK",
     "UK Parliament (Hansard, written answers, committee evidence)",
     '"{name}" (site:hansard.parliament.uk OR site:parliament.uk)'),

    ("UK",
     "192.com / UK directory lookups",
     '"{name}" (site:192.com OR site:ukphonebook.com OR site:bt.com/directory)'),

    ("UK",
     "UK academic and research profiles (ORCID, university staff pages)",
     '"{name}" (site:orcid.org OR site:ac.uk)'),

    ("UK",
     "NHS / CQC professional registrations",
     '"{name}" (site:cqc.org.uk OR site:nmc-uk.org OR site:gmc-uk.org)'),

    ("UK",
     "Surname + company on UK domains (broader)",
     '"{last}" "{company}" site:co.uk'),
]


# ─── Helpers ──────────────────────────────────────────────────────────────────

# Map placeholder names → the arg keys that supply them
PLACEHOLDER_TO_KEY = {
    "{name}":          "name",
    "{first}":         "first",
    "{last}":          "last",
    "{first_initial}": "first_initial",
    "{company}":       "company",
    "{phone}":         "phone",
    "{email}":         "email",
    "{country}":       "country",
    "{city}":          "city",
    "{state}":         "state",
    "{postal}":        "postal",
}

# Sort longest-first so {first_initial} is replaced before {first}
_SORTED_PLACEHOLDERS = sorted(PLACEHOLDER_TO_KEY.items(), key=lambda x: len(x[0]), reverse=True)


def can_render(template: str, values: dict[str, str]) -> bool:
    """Return True if every placeholder in `template` has a non-empty value.
    Checks longest placeholders first so {first_initial} is matched before {first}."""
    remaining = template
    for ph, key in _SORTED_PLACEHOLDERS:
        if ph in remaining:
            if not values.get(key):
                return False
            # Remove matched placeholder so shorter substrings don't false-match
            remaining = remaining.replace(ph, "")
    return True


def render(template: str, values: dict[str, str]) -> str:
    """Substitute placeholders into a dork template (longest-first)."""
    result = template
    for ph, key in _SORTED_PLACEHOLDERS:
        if ph in result:
            result = result.replace(ph, values[key])
    return result


def google_url(query: str) -> str:
    return "https://www.google.com/search?" + urllib.parse.urlencode({"q": query})


def prompt_input(label: str, required: bool = False) -> str:
    """Prompt the user interactively for a value."""
    suffix = f" {RED}(required){RESET}" if required else f" {DIM}(optional, Enter to skip){RESET}"
    while True:
        val = input(f"  {CYAN}>{RESET} {label}{suffix}: ").strip()
        if val or not required:
            return val
        print(f"    {RED}This field is required.{RESET}")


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


# ─── Main ─────────────────────────────────────────────────────────────────────

def collect_args() -> dict:
    """Parse CLI flags or fall back to interactive prompts."""
    parser = argparse.ArgumentParser(
        description="Generate Google Dork queries for OSINT people investigations.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="If no flags are provided the script will prompt interactively.",
    )
    parser.add_argument("-f", "--first",   help="First name")
    parser.add_argument("-l", "--last",    help="Last name")
    parser.add_argument("-c", "--company", help="Company / organisation")
    parser.add_argument("-p", "--phone",   nargs="+", default=[],
                        help="Phone number(s) — repeat for multiple")
    parser.add_argument("-e", "--email",   nargs="+", default=[],
                        help="Email address(es) — repeat for multiple")
    parser.add_argument("--country",       help="Country")
    parser.add_argument("--city",          help="City")
    parser.add_argument("--state",         help="State / Province")
    parser.add_argument("--postal",        help="Postal / ZIP code")
    parser.add_argument("-o", "--output",  help="Write dorks to a text file as well")
    parser.add_argument("--urls",          action="store_true",
                        help="Also print clickable Google search URLs")
    args = parser.parse_args()

    # If the two required fields aren't supplied via flags, go interactive
    if not args.first or not args.last:
        print(BANNER)
        print(f"  {BOLD}Enter target details below.{RESET}\n")
        first   = args.first   or prompt_input("First name", required=True)
        last    = args.last    or prompt_input("Last name",  required=True)
        company = args.company or prompt_input("Company / organisation")
        phones  = args.phone   or prompt_multi("Phone number")
        emails  = args.email   or prompt_multi("Email address")

        # Ask whether they want the extended location fields
        if input(f"\n  {CYAN}>{RESET} Add location fields? (y/N): ").strip().lower() == "y":
            country = prompt_input("Country")
            city    = prompt_input("City")
            state   = prompt_input("State / Province")
            postal  = prompt_input("Postal / ZIP code")
        else:
            country = city = state = postal = ""

        output_file = args.output
        show_urls   = args.urls or (
            input(f"\n  {CYAN}>{RESET} Include clickable Google URLs? (y/N): ").strip().lower() == "y"
        )
    else:
        first   = args.first
        last    = args.last
        company = args.company or ""
        phones  = args.phone   or []
        emails  = args.email   or []
        country = args.country or ""
        city    = args.city    or ""
        state   = args.state   or ""
        postal  = args.postal  or ""
        output_file = args.output
        show_urls   = args.urls

    return {
        "first":         first,
        "last":          last,
        "first_initial": first[0].lower() if first else "",
        "name":          f"{first} {last}",
        "company":       company,
        "phone":         "",      # set dynamically during generation
        "email":         "",      # set dynamically during generation
        "_phones":       phones,
        "_emails":       emails,
        "country":       country,
        "city":          city,
        "state":         state,
        "postal":        postal,
        "_output":       output_file or "",
        "_urls":         "1" if show_urls else "",
    }


def generate_dorks(values: dict) -> list[tuple[str, str, str]]:
    """Return a list of (category, description, rendered_query) tuples.

    Templates containing {phone} are expanded once per phone number.
    Templates containing {email} are expanded once per email address.
    Templates containing both are expanded for every combination.
    Templates containing neither are rendered once.
    """
    phones = values.get("_phones", [])
    emails = values.get("_emails", [])
    results: list[tuple[str, str, str]] = []
    seen: set[str] = set()  # deduplicate identical rendered queries

    for category, desc, template in DORK_TEMPLATES:
        uses_phone = "{phone}" in template
        uses_email = "{email}" in template

        # Build the list of (phone, email) pairs to iterate over
        if uses_phone and uses_email:
            pairs = [(p, e) for p in phones for e in emails]
        elif uses_phone:
            pairs = [(p, "") for p in phones]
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

            # Annotate the description with which phone/email if multiples exist
            d = desc
            if uses_phone and len(phones) > 1 and p:
                d += f" [{p}]"
            if uses_email and len(emails) > 1 and e:
                d += f" [{e}]"

            results.append((category, d, query))

    return results


def print_dorks(dorks: list[tuple[str, str, str]], values: dict) -> str:
    """Pretty-print dorks grouped by category. Returns the plain text version."""
    show_urls = bool(values.get("_urls"))
    lines: list[str] = []
    current_cat = ""
    count = 0

    phones = values.get("_phones", [])
    emails = values.get("_emails", [])
    detail_parts = []
    if values["company"]:
        detail_parts.append(values["company"])
    if phones:
        detail_parts.append(f"{len(phones)} phone(s)")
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
    """Write dorks to a .txt file named First_Last_Timestamp.txt and return the path."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{values['first']}_{values['last']}_{timestamp}.txt"

    outdir = values.get("_output_dir", "")
    filepath = os.path.join(outdir, filename) if outdir else filename

    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    phones = values.get("_phones", [])
    emails = values.get("_emails", [])
    current_cat = ""
    count = 0

    lines: list[str] = []
    lines.append(f"OSINT Dork Report: {values['name']}")
    lines.append(f"{'=' * 72}")
    if values["company"]:
        lines.append(f"Company:  {values['company']}")
    if emails:
        lines.append(f"Email(s): {', '.join(emails)}")
    if phones:
        lines.append(f"Phone(s): {', '.join(phones)}")

    loc_parts = [v for k in ("city", "state", "country", "postal") if (v := values.get(k))]
    if loc_parts:
        lines.append(f"Location: {', '.join(loc_parts)}")

    lines.append(f"Generated: {generated}")
    lines.append(f"Total dorks: {len(dorks)}")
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
        url = google_url(query)
        lines.append(f"     {url}")
        lines.append("")

    lines.append(f"{'=' * 72}")
    lines.append(f"Generated by DORPK v1.0 — {generated}")

    with open(filepath, "w") as fh:
        fh.write("\n".join(lines) + "\n")

    return filepath


def main() -> None:
    values = collect_args()
    dorks = generate_dorks(values)

    if not dorks:
        print(f"\n{RED}No dorks could be generated — at minimum, first + last name are required.{RESET}")
        sys.exit(1)

    plain = print_dorks(dorks, values)

    # Always export txt report with bare clickable URLs
    txt_path = export_txt(dorks, values)
    print(f"{GREEN}  Report saved to: {txt_path}{RESET}")

    # Optionally also write the plain terminal version
    outfile = values.get("_output", "")
    if outfile:
        with open(outfile, "w") as fh:
            fh.write(plain)
        print(f"{GREEN}  Plain text also written to: {outfile}{RESET}\n")


if __name__ == "__main__":
    main()
