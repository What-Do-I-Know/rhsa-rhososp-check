Tested on macOS 26.3 with python 3 (from brew)

## What it automates
Given an RHSA, hits `access.redhat.com/hydra/rest/securitydata/cve.json?advisory=<RHSA>` to get all associated CVEs

For each CVE, hits `/cve/<CVE>.json` to get affected_release and package_state, this is the equivalent to manually "scroll to CVE reference, type 8.4" step.

Checks fix status (fixed, will not fix, not affected, etc.) for the RHEL version mapped to your OSP/RHOSO/OCP version. For OCP, it also matches OpenShift-specific CPEs (`cpe:/a:redhat:openshift:4.XX`) and product names.

Queries the Pyxis API (`catalog.redhat.com/api/containers/v1`) to find the container image by tag, pulls its RPM manifest, and checks if the affected packages are actually present.

Version mappings built in:

- OSP 13→RHEL7, 16.1→8.2, 16.2→8.4, 17.0→9.0, 17.1→9.2
- RHOSO 18.0/18.0.1/18.0.2/18.0.3→9.4
- OCP 4.14/4.15→9.2, 4.16/4.17/4.18→9.4, 4.19/4.20→9.6

It should be easy to extend in the VERSION_MAP dictionary.

Usage:
`python3 rhsa_check.py RHSA-2022:0258 --osp 16.2`
`python3 rhsa_check.py RHSA-2022:0258 --osp 16.2 -c openstack-nova-compute`
`python3 rhsa_check.py RHSA-2024:XXXX --rhoso 18.0 --json`
`python3 rhsa_check.py RHSA-2022:0258 --osp 17.1 --skip-container`
`python3 rhsa_check.py RHSA-2026:1176 --ocp 4.20 --skip-container`
`python3 rhsa_check.py RHSA-2026:1176 --ocp 4.20 -c ose-tools-rhel9`

Caveats to be aware of: The RHOSO container repo prefix/naming may differ from what I set (rhosp-rhel9). If you find the Pyxis lookups fail for RHOSO containers, update the `repo_prefix` in `VERSION_MAP`. Similarly, for OCP the default base container is `ose-cli-rhel9` under the `openshift4` repo prefix — adjust if needed.

The individual CVE detail endpoint (/cve/CVE-xxx.json) requires a User-Agent header, already handled in the script, but if Red Hat tightens access, that's the first thing that'll break.

No dependencies beyond Python 3 stdlib.

