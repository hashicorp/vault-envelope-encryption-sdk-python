#!/usr/bin/env python3
# Copyright IBM Corp. 2026
# SPDX-License-Identifier: MPL-2.0
"""Print a coverage summary table to stdout.

In CI the caller redirects stdout to $GITHUB_STEP_SUMMARY:
    python3 scripts/coverage_summary.py >> $GITHUB_STEP_SUMMARY
"""

import xml.etree.ElementTree as ET

tree = ET.parse("coverage.xml")
root = tree.getroot()
total_rate = float(root.attrib["line-rate"]) * 100

print("### Coverage Report\n")
print(f"**Total line coverage: {total_rate:.1f}%** (gate: 90%)\n")
print("")
print("| File | Stmts | Miss | Cover |")
print("|------|------:|-----:|------:|")

for pkg in root.iter("package"):
    for cls in pkg.iter("class"):
        filename = cls.attrib.get("filename", "")
        stmts = sum(1 for line in cls.iter("line"))
        misses = sum(
            1 for line in cls.iter("line") if line.attrib.get("hits", "0") == "0"
        )
        rate = (1 - misses / stmts) * 100 if stmts else 100
        print(f"| `{filename}` | {stmts} | {misses} | {rate:.0f}% |")
