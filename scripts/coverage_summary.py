#!/usr/bin/env python3
# Copyright IBM Corp. 2026
# SPDX-License-Identifier: MPL-2.0
"""Write a coverage summary table to $GITHUB_STEP_SUMMARY (or stdout)."""

import os
import xml.etree.ElementTree as ET

tree = ET.parse("coverage.xml")
root = tree.getroot()
total_rate = float(root.attrib["line-rate"]) * 100

lines = []
lines.append("### Coverage Report\n")
lines.append(f"**Total line coverage: {total_rate:.1f}%** (gate: 90%)\n")
lines.append("")
lines.append("| File | Stmts | Miss | Cover |")
lines.append("|------|------:|-----:|------:|")

for pkg in root.iter("package"):
    for cls in pkg.iter("class"):
        filename = cls.attrib.get("filename", "")
        stmts = sum(1 for line in cls.iter("line"))
        misses = sum(
            1 for line in cls.iter("line") if line.attrib.get("hits", "0") == "0"
        )
        rate = (1 - misses / stmts) * 100 if stmts else 100
        lines.append(f"| `{filename}` | {stmts} | {misses} | {rate:.0f}% |")

output = "\n".join(lines) + "\n"

summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
if summary_path:
    with open(summary_path, "a") as f:
        f.write(output)
else:
    print(output)
