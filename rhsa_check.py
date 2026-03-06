#!/usr/bin/env python3
"""
rhsa_check.py - Check if CVEs from an RHSA are present/fixed in OSP/RHOSO/OCP containers.

Usage:
    python3 rhsa_check.py RHSA-2022:0258 --osp 16.2
    python3 rhsa_check.py RHSA-2022:0258 --osp 16.2 --container openstack-nova-compute
    python3 rhsa_check.py RHSA-2024:1234 --rhoso 18.0
    python3 rhsa_check.py RHSA-2026:1176 --ocp 4.20

The script:
  1. Fetches all CVEs from the given RHSA via Red Hat Security Data API
  2. For each CVE, checks fix status against the RHEL version mapped to your OSP/RHOSO/OCP
  3. Identifies which packages are affected
  4. Queries the Red Hat Container Catalog (Pyxis API) to verify if those packages
     exist in the specified container image
  5. Cross-references to determine if the fix is included
"""

import argparse
import json
import os
import ssl
import sys
import urllib.request
import urllib.parse
import urllib.error
import re

# ============================================================================
# CONFIGURATION: OSP/RHOSO/OCP -> RHEL version + container mappings
# ============================================================================

VERSION_MAP = {
    "osp": {
        "13":   {"rhel": "7",   "rhel_major": 7, "registry": "registry.access.redhat.com", "repo_prefix": "rhosp13",     "base_container": "openstack-base", "eol": True},
        "16.1": {"rhel": "8.2", "rhel_major": 8, "registry": "registry.access.redhat.com", "repo_prefix": "rhosp-rhel8", "base_container": "openstack-base", "eol": True},
        "16.2": {"rhel": "8.4", "rhel_major": 8, "registry": "registry.access.redhat.com", "repo_prefix": "rhosp-rhel8", "base_container": "openstack-base", "eol": True},
        "17.0": {"rhel": "9.0", "rhel_major": 9, "registry": "registry.access.redhat.com", "repo_prefix": "rhosp-rhel9", "base_container": "openstack-base", "eol": True},
        "17.1": {"rhel": "9.2", "rhel_major": 9, "registry": "registry.access.redhat.com", "repo_prefix": "rhosp-rhel9", "base_container": "openstack-base", "eol": False},
    },
    "rhoso": {
        "18.0":   {"rhel": "9.4", "rhel_major": 9, "registry": "registry.access.redhat.com", "repo_prefix": "rhosp-rhel9", "base_container": "openstack-base", "eol": False},
        "18.0.1": {"rhel": "9.4", "rhel_major": 9, "registry": "registry.access.redhat.com", "repo_prefix": "rhosp-rhel9", "base_container": "openstack-base", "eol": False},
        "18.0.2": {"rhel": "9.4", "rhel_major": 9, "registry": "registry.access.redhat.com", "repo_prefix": "rhosp-rhel9", "base_container": "openstack-base", "eol": False},
        "18.0.3": {"rhel": "9.4", "rhel_major": 9, "registry": "registry.access.redhat.com", "repo_prefix": "rhosp-rhel9", "base_container": "openstack-base", "eol": False},
    },
    "ocp": {
        "4.14": {"rhel": "9.2", "rhel_major": 9, "registry": "registry.redhat.io", "repo_prefix": "openshift4", "base_container": "ose-cli-rhel9", "eol": False},
        "4.15": {"rhel": "9.2", "rhel_major": 9, "registry": "registry.redhat.io", "repo_prefix": "openshift4", "base_container": "ose-cli-rhel9", "eol": False},
        "4.16": {"rhel": "9.4", "rhel_major": 9, "registry": "registry.redhat.io", "repo_prefix": "openshift4", "base_container": "ose-cli-rhel9", "eol": False},
        "4.17": {"rhel": "9.4", "rhel_major": 9, "registry": "registry.redhat.io", "repo_prefix": "openshift4", "base_container": "ose-cli-rhel9", "eol": False},
        "4.18": {"rhel": "9.4", "rhel_major": 9, "registry": "registry.redhat.io", "repo_prefix": "openshift4", "base_container": "ose-cli-rhel9", "eol": False},
        "4.19": {"rhel": "9.6", "rhel_major": 9, "registry": "registry.redhat.io", "repo_prefix": "openshift4", "base_container": "ose-cli-rhel9", "eol": False},
        "4.20": {"rhel": "9.6", "rhel_major": 9, "registry": "registry.redhat.io", "repo_prefix": "openshift4", "base_container": "ose-cli-rhel9", "eol": False},
    },
}

SECURITY_API = "https://access.redhat.com/hydra/rest/securitydata"
PYXIS_API = "https://catalog.redhat.com/api/containers/v1"

RHEL_CPE_PATTERNS = {
    7: [r"enterprise_linux:7", r"rhel:7", r"rhel_eus:7"],
    8: [r"enterprise_linux:8", r"rhel:8", r"rhel_eus:8"],
    9: [r"enterprise_linux:9", r"rhel:9", r"rhel_eus:9"],
}

# ============================================================================
# API HELPERS
# ============================================================================

def _build_ssl_context():
    """Build an SSL context that works on macOS and Linux.

    macOS Python often ships without access to the system certificate store,
    causing SSL verification failures. This tries multiple cert bundle paths
    before falling back to unverified (with a warning).
    """
    # 1. Try default context (works on most Linux, and macOS if certs installed)
    ctx = ssl.create_default_context()
    try:
        ctx.load_default_certs()
    except Exception:
        pass

    # Test if default context can actually verify a connection
    # by checking if it has any CA certs loaded
    stats = ctx.cert_store_stats()
    if stats.get("x509_ca", 0) > 0:
        return ctx

    # 2. Try common cert bundle paths (macOS Homebrew, various Linux)
    cert_paths = [
        "/etc/ssl/certs/ca-certificates.crt",          # Debian/Ubuntu
        "/etc/pki/tls/certs/ca-bundle.crt",             # RHEL/CentOS
        "/etc/ssl/ca-bundle.pem",                        # openSUSE
        "/usr/local/etc/openssl/cert.pem",               # Homebrew openssl (Intel)
        "/opt/homebrew/etc/openssl/cert.pem",            # Homebrew openssl (Apple Silicon)
        "/usr/local/share/ca-certificates/cacert.pem",   # Homebrew ca-certificates
        "/etc/ssl/cert.pem",                             # macOS system (sometimes works)
    ]
    for path in cert_paths:
        if os.path.exists(path):
            try:
                ctx = ssl.create_default_context(cafile=path)
                return ctx
            except Exception:
                continue

    # 3. Try certifi if installed
    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
        return ctx
    except ImportError:
        pass

    # 4. Last resort: unverified context with a warning
    print("  [WARNING] Could not find CA certificates. Using unverified SSL.", file=sys.stderr)
    print("  Fix: run 'pip install certifi' or '/Applications/Python 3.*/Install Certificates.command'", file=sys.stderr)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


# Build once at module load
_SSL_CTX = _build_ssl_context()


def api_get(url, timeout=30):
    req = urllib.request.Request(url, headers={
        "User-Agent": "rhsa-check/1.0",
        "Accept": "application/json",
    })
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=_SSL_CTX)
        return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        print(f"  [ERROR] HTTP {e.code} for {url}", file=sys.stderr)
        return None
    except Exception as e:
        print(f"  [ERROR] {e} for {url}", file=sys.stderr)
        return None


def get_cves_for_advisory(rhsa):
    url = f"{SECURITY_API}/cve.json?advisory={rhsa}"
    data = api_get(url)
    return data if data else []


def get_cve_detail(cve_id):
    url = f"{SECURITY_API}/cve/{cve_id}.json"
    return api_get(url)


def get_container_images(registry, repo_path, tag=None):
    encoded_repo = urllib.parse.quote(repo_path, safe="")
    base = f"{PYXIS_API}/repositories/registry/{registry}/repository/{encoded_repo}/images?page_size=5"
    if tag:
        base += f"&filter={urllib.parse.quote(f'repositories.tags.name=={tag}')}"
    return api_get(base)


def get_rpm_manifest(image_id):
    url = f"{PYXIS_API}/images/id/{image_id}/rpm-manifest"
    return api_get(url)


# ============================================================================
# ANALYSIS LOGIC
# ============================================================================

def matches_rhel_version(text, rhel_minor, rhel_major):
    if not text:
        return False
    text_lower = text.lower()
    if rhel_minor in text_lower:
        return True
    for pattern in RHEL_CPE_PATTERNS.get(rhel_major, []):
        if re.search(pattern, text_lower):
            return True
    major_str = str(rhel_major)
    if f"enterprise linux {major_str}" in text_lower:
        return True
    if f"rhel {major_str}" in text_lower:
        return True
    return False


def matches_osp_version(text, osp_version):
    """Check if text matches an OpenStack Platform product/CPE for the given OSP version.

    Matches patterns like:
      - 'Red Hat OpenStack Platform 16.2'
      - 'cpe:/a:redhat:openstack:16.2::el8'
    """
    if not text:
        return False
    text_lower = text.lower()
    # CPE match: openstack:16.2
    if f"openstack:{osp_version}" in text_lower:
        return True
    # Product name match
    if f"openstack platform {osp_version}" in text_lower:
        return True
    return False


def matches_ocp_version(text, ocp_version):
    """Check if text matches an OpenShift Container Platform product/CPE for the given OCP version.

    Matches patterns like:
      - 'Red Hat OpenShift Container Platform 4.17'
      - 'cpe:/a:redhat:openshift:4.17::el9'
    """
    if not text:
        return False
    text_lower = text.lower()
    # CPE match: openshift:4.17
    if f"openshift:{ocp_version}" in text_lower:
        return True
    # Product name match
    if f"openshift container platform {ocp_version}" in text_lower:
        return True
    return False


def extract_package_name(pkg_string):
    if not pkg_string:
        return None

    # Handle module streams like "httpd:2.4-8040020220111011738.522a0ee4"
    # Module stream: colon appears before any dash (name:stream-buildid)
    first_dash = pkg_string.find("-")
    first_colon = pkg_string.find(":")
    if first_colon != -1 and (first_dash == -1 or first_colon < first_dash):
        return pkg_string[:first_colon]

    # Standard NEVRA: name-[epoch:]version-release.arch
    # e.g. "openstack-nova-1:20.6.2-2.el8ost"  -> "openstack-nova"
    # e.g. "httpd-0:2.4.6-97.el7_9.4"           -> "httpd"
    # e.g. "sudo-0:1.8.29-7.el8_4.2"            -> "sudo"
    parts = pkg_string.split("-")
    if len(parts) >= 2:
        for i in range(1, len(parts)):
            seg = parts[i]
            # Version starts with digit, or epoch like "0:" or "1:"
            if seg and (seg[0].isdigit() or (len(seg) > 1 and seg[0].isdigit() and seg[1] == ":")):
                return "-".join(parts[:i])
        return parts[0]
    return pkg_string


def analyze_cve(cve_detail, rhel_minor, rhel_major, osp_version=None, ocp_version=None):
    result = {
        "status": "unknown",
        "packages": [],
        "advisory": None,
        "release_date": None,
        "product_name": None,
        "details": [],
    }

    if not cve_detail:
        return result

    def _matches(product, cpe):
        if matches_rhel_version(product, rhel_minor, rhel_major):
            return True
        if matches_rhel_version(cpe, rhel_minor, rhel_major):
            return True
        if osp_version and matches_osp_version(product, osp_version):
            return True
        if osp_version and matches_osp_version(cpe, osp_version):
            return True
        if ocp_version and matches_ocp_version(product, ocp_version):
            return True
        if ocp_version and matches_ocp_version(cpe, ocp_version):
            return True
        return False

    # Check affected_release (already fixed)
    for rel in cve_detail.get("affected_release", []):
        product = rel.get("product_name", "")
        cpe = rel.get("cpe", "")
        if _matches(product, cpe):
            result["status"] = "fixed"
            result["advisory"] = rel.get("advisory")
            result["release_date"] = rel.get("release_date", "")[:10]
            result["product_name"] = product
            if rel.get("package"):
                result["packages"].append(rel.get("package", ""))
            result["details"].append({
                "type": "fixed",
                "product": product,
                "advisory": rel.get("advisory"),
                "package": rel.get("package"),
                "date": rel.get("release_date", "")[:10],
            })

    # Check package_state (unfixed)
    for state in cve_detail.get("package_state", []):
        product = state.get("product_name", "")
        cpe = state.get("cpe", "")
        if _matches(product, cpe):
            fix_state = state.get("fix_state", "").lower()
            pkg_name = state.get("package_name", "")

            if result["status"] == "fixed":
                result["details"].append({
                    "type": "state", "product": product,
                    "fix_state": state.get("fix_state"), "package": pkg_name,
                })
                continue

            if "not affected" in fix_state:
                result["status"] = "not_affected"
            elif "will not fix" in fix_state:
                result["status"] = "will_not_fix"
            elif "affected" in fix_state:
                result["status"] = "affected"
            elif "investigation" in fix_state:
                result["status"] = "under_investigation"
            elif "out of support" in fix_state:
                result["status"] = "out_of_support"
            else:
                result["status"] = fix_state

            result["product_name"] = product
            if pkg_name:
                result["packages"].append(pkg_name)
            result["details"].append({
                "type": "state", "product": product,
                "fix_state": state.get("fix_state"), "package": pkg_name,
            })

    return result


def check_package_in_container(rpms, package_names):
    matches = []
    base_names = set()
    for pn in package_names:
        base = extract_package_name(pn)
        if base:
            base_names.add(base.lower())
    if not base_names:
        return matches
    for rpm in rpms:
        rpm_name = rpm.get("name", "").lower()
        for bn in base_names:
            if rpm_name == bn or rpm_name.startswith(bn + "-"):
                matches.append(rpm.get("nvra", rpm.get("name", "unknown")))
                break
    return matches


# ============================================================================
# OUTPUT FORMATTING
# ============================================================================

STATUS_LABELS = {
    "fixed":               "\033[32m[FIXED]\033[0m",
    "not_affected":        "\033[36m[NOT AFFECTED]\033[0m",
    "will_not_fix":        "\033[33m[WILL NOT FIX]\033[0m",
    "affected":            "\033[31m[AFFECTED - NO FIX YET]\033[0m",
    "under_investigation":  "\033[33m[UNDER INVESTIGATION]\033[0m",
    "out_of_support":      "\033[90m[OUT OF SUPPORT SCOPE]\033[0m",
    "unknown":             "\033[90m[UNKNOWN - no RHEL match found]\033[0m",
}


def print_header(text):
    print(f"\n{'='*72}")
    print(f"  {text}")
    print(f"{'='*72}")


def print_separator():
    print(f"{chr(0x2500)*72}")


# ============================================================================
# MAIN
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Check if CVEs from an RHSA affect OSP/RHOSO/OCP containers.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s RHSA-2022:0258 --osp 16.2
  %(prog)s RHSA-2022:0258 --osp 16.2 --container openstack-nova-compute
  %(prog)s RHSA-2024:1234 --rhoso 18.0
  %(prog)s RHSA-2026:1176 --ocp 4.20
  %(prog)s RHSA-2022:0258 --osp 16.2 --json
        """,
    )
    parser.add_argument("rhsa", help="RHSA identifier (e.g. RHSA-2022:0258)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--osp", metavar="VER", help="OSP version (13, 16.1, 16.2, 17.0, 17.1)")
    group.add_argument("--rhoso", metavar="VER", help="RHOSO version (18.0, 18.0.1, etc.)")
    group.add_argument("--ocp", metavar="VER", help="OCP version (4.14, 4.15, ..., 4.20)")
    parser.add_argument("--container", "-c", metavar="NAME", default=None,
                        help="Container to check (default: openstack-base). Comma-separate for multiple.")
    parser.add_argument("--tag", "-t", metavar="TAG", default=None,
                        help="Container image tag (default: derived from version)")
    parser.add_argument("--json", dest="json_output", action="store_true",
                        help="Output as JSON")
    parser.add_argument("--no-color", action="store_true", help="Disable color output")
    parser.add_argument("--skip-container", action="store_true",
                        help="Skip container package verification")

    args = parser.parse_args()

    if args.osp:
        product_type, version = "osp", args.osp
    elif args.rhoso:
        product_type, version = "rhoso", args.rhoso
    else:
        product_type, version = "ocp", args.ocp

    if version not in VERSION_MAP[product_type]:
        print(f"ERROR: Unknown {product_type.upper()} version '{version}'.", file=sys.stderr)
        print(f"Known: {', '.join(sorted(VERSION_MAP[product_type].keys()))}", file=sys.stderr)
        sys.exit(1)

    cfg = VERSION_MAP[product_type][version]
    rhel_minor = cfg["rhel"]
    rhel_major = cfg["rhel_major"]
    if args.tag:
        tag = args.tag
    elif product_type == "ocp":
        tag = f"v{version}"
    else:
        tag = version

    if args.no_color:
        for k in STATUS_LABELS:
            STATUS_LABELS[k] = re.sub(r"\033\[\d+m", "", STATUS_LABELS[k])

    containers = [c.strip() for c in args.container.split(",")] if args.container else [cfg["base_container"]]

    rhsa = args.rhsa.upper()
    if not rhsa.startswith("RHSA-"):
        rhsa = "RHSA-" + rhsa

    # -- Step 1: Fetch CVEs --
    if not args.json_output:
        print_header(f"RHSA Check: {rhsa}")
        plabel = {"osp": f"OSP {version}", "rhoso": f"RHOSO {version}", "ocp": f"OCP {version}"}[product_type]
        print(f"  Product:      {plabel}")
        print(f"  RHEL base:    {rhel_minor} (major: {rhel_major})")
        print(f"  Container(s): {', '.join(containers)}")
        print(f"  Tag:          {tag}")
        if cfg.get("eol"):
            print(f"  \033[33mWARNING: {plabel} is EOL\033[0m")
        print()
        print("Fetching CVEs from advisory...")

    cve_list = get_cves_for_advisory(rhsa)
    if not cve_list:
        if args.json_output:
            print(json.dumps({"error": f"No CVEs found for {rhsa}"}, indent=2))
        else:
            print(f"  No CVEs found for {rhsa}. Verify the advisory ID.")
        sys.exit(1)

    if not args.json_output:
        print(f"  Found {len(cve_list)} CVE(s): {', '.join(c['CVE'] for c in cve_list)}")

    # -- Step 2: Analyze each CVE --
    if not args.json_output:
        print(f"\nAnalyzing CVEs against RHEL {rhel_minor}...")

    cve_results = []
    for cve_entry in cve_list:
        cve_id = cve_entry["CVE"]
        severity = cve_entry.get("severity", "unknown")

        if not args.json_output:
            print(f"\n  Fetching {cve_id}...")

        detail = get_cve_detail(cve_id)
        osp_ver = version if product_type in ("osp", "rhoso") else None
        ocp_ver = version if product_type == "ocp" else None
        analysis = analyze_cve(detail, rhel_minor, rhel_major, osp_version=osp_ver, ocp_version=ocp_ver)
        analysis["cve_id"] = cve_id
        analysis["severity"] = severity
        analysis["cvss3"] = cve_entry.get("cvss3_score")
        analysis["description"] = cve_entry.get("bugzilla_description", "")

        if not args.json_output:
            label = STATUS_LABELS.get(analysis["status"], f"[{analysis['status'].upper()}]")
            print(f"  {cve_id} ({severity}) - {label}")
            if analysis["advisory"]:
                print(f"    Fixed via: {analysis['advisory']} on {analysis['release_date']}")
            if analysis["packages"]:
                print(f"    Package(s): {', '.join(analysis['packages'])}")
            if analysis["product_name"]:
                print(f"    Matched: {analysis['product_name']}")
            print(f"    {analysis['description']}")
            print(f"    https://access.redhat.com/security/cve/{cve_id}")

        cve_results.append(analysis)

    # -- Step 3: Container check --
    container_results = {}
    if not args.skip_container:
        all_packages = set()
        for r in cve_results:
            for p in r["packages"]:
                base = extract_package_name(p)
                if base:
                    all_packages.add(base)

        if all_packages:
            if not args.json_output:
                print_separator()
                print(f"\nContainer verification...")

            for container_name in containers:
                repo_path = f"{cfg['repo_prefix']}/{container_name}"
                if not args.json_output:
                    print(f"\n  Container: {repo_path} (tag: {tag})")

                images = get_container_images(cfg["registry"], repo_path, tag=tag)
                if not images or not images.get("data"):
                    if not args.json_output:
                        print(f"    [!] No images found with tag '{tag}'")
                        images_any = get_container_images(cfg["registry"], repo_path)
                        if images_any and images_any.get("data"):
                            sample_tags = set()
                            for img in images_any["data"][:3]:
                                for repo in img.get("repositories", []):
                                    for t in repo.get("tags", []):
                                        sample_tags.add(t["name"])
                            if sample_tags:
                                print(f"    Available tags: {', '.join(sorted(sample_tags)[:10])}")
                    container_results[container_name] = {"error": f"No images with tag '{tag}'"}
                    continue

                target_img = None
                for img in images["data"]:
                    if img.get("parsed_data", {}).get("architecture") == "amd64":
                        target_img = img
                        break
                if not target_img:
                    target_img = images["data"][0]

                img_id = target_img["_id"]
                if not args.json_output:
                    arch = target_img.get("parsed_data", {}).get("architecture", "N/A")
                    print(f"    Image ID: {img_id} (arch: {arch})")

                manifest = get_rpm_manifest(img_id)
                if not manifest or not manifest.get("rpms"):
                    if not args.json_output:
                        print(f"    [!] Could not retrieve RPM manifest")
                    container_results[container_name] = {"error": "RPM manifest unavailable"}
                    continue

                rpms = manifest["rpms"]
                if not args.json_output:
                    print(f"    Total RPMs: {len(rpms)}")

                pkg_findings = {}
                for r in cve_results:
                    if not r["packages"]:
                        continue
                    found = check_package_in_container(rpms, r["packages"])
                    pkg_findings[r["cve_id"]] = found
                    if not args.json_output:
                        if found:
                            print(f"    {r['cve_id']}: PRESENT -> {', '.join(found)}")
                        else:
                            bases = [extract_package_name(p) for p in r["packages"]]
                            print(f"    {r['cve_id']}: NOT in container (looked for: {', '.join(filter(None, bases))})")

                container_results[container_name] = {
                    "image_id": img_id,
                    "total_rpms": len(rpms),
                    "findings": pkg_findings,
                }

    # -- Step 4: Summary --
    if args.json_output:
        output = {
            "rhsa": rhsa,
            "product": {"osp": f"OSP {version}", "rhoso": f"RHOSO {version}", "ocp": f"OCP {version}"}[product_type],
            "rhel_version": rhel_minor,
            "eol": cfg.get("eol", False),
            "cves": [],
            "container_checks": container_results,
        }
        for r in cve_results:
            output["cves"].append({
                "cve_id": r["cve_id"], "severity": r["severity"],
                "cvss3": r["cvss3"], "status": r["status"],
                "advisory": r["advisory"], "release_date": r["release_date"],
                "packages": r["packages"], "product_name": r["product_name"],
                "description": r["description"],
                "url": f"https://access.redhat.com/security/cve/{r['cve_id']}",
            })
        print(json.dumps(output, indent=2))
    else:
        print_header("SUMMARY")
        plabel = {"osp": f"OSP {version}", "rhoso": f"RHOSO {version}", "ocp": f"OCP {version}"}[product_type]
        print(f"  Advisory: {rhsa}")
        print(f"  Product:  {plabel} (RHEL {rhel_minor})")
        print()

        for r in cve_results:
            label = STATUS_LABELS.get(r["status"], f"[{r['status'].upper()}]")
            print(f"  {r['cve_id']:20s} {r['severity']:12s} {label}")
            if r["status"] == "fixed":
                print(f"  {'':20s} Fixed: {r['advisory']} ({r['release_date']})")
            for cname, cdata in container_results.items():
                if isinstance(cdata, dict) and "findings" in cdata:
                    findings = cdata["findings"].get(r["cve_id"], [])
                    if findings:
                        msg = "PRESENT in container"
                        if r["status"] == "fixed":
                            msg += f" -> fix included if rebuilt after {r['release_date'] or '?'}"
                        print(f"  {'':20s} {cname}: {msg}")
                    elif r["packages"]:
                        print(f"  {'':20s} {cname}: NOT in container (N/A)")
            print()

        print_separator()
        print("\n  GUIDANCE:")
        fixed = [r for r in cve_results if r["status"] == "fixed"]
        unfixed = [r for r in cve_results if r["status"] in ("affected", "under_investigation")]
        wontfix = [r for r in cve_results if r["status"] == "will_not_fix"]
        notaff = [r for r in cve_results if r["status"] == "not_affected"]
        unknown = [r for r in cve_results if r["status"] == "unknown"]

        if fixed:
            latest = max(r["release_date"] or "" for r in fixed)
            print(f"\n  {len(fixed)} CVE(s) FIXED in RHEL {rhel_minor}. Latest fix: {latest}")
            print(f"  Container images rebuilt after {latest} include these fixes.")
            if cfg.get("eol"):
                print(f"  WARNING: {plabel} is EOL. No new rebuilds expected. Upgrade recommended.")

        if unfixed:
            print(f"\n  {len(unfixed)} CVE(s) OPEN (affected/under investigation):")
            for r in unfixed:
                print(f"    - {r['cve_id']}: {r['description']}")

        if wontfix:
            print(f"\n  {len(wontfix)} CVE(s) WILL NOT FIX for RHEL {rhel_minor}.")

        if notaff:
            print(f"\n  {len(notaff)} CVE(s) NOT AFFECTED on RHEL {rhel_minor}.")

        if unknown:
            print(f"\n  {len(unknown)} CVE(s) UNKNOWN status. Check manually:")
            print(f"    https://access.redhat.com/errata/{rhsa}")

        print(f"\n  Catalog: https://catalog.redhat.com/search?q={cfg['repo_prefix']}/{containers[0]}")
        print(f"  Advisory: https://access.redhat.com/errata/{rhsa}")
        print()


if __name__ == "__main__":
    main()
