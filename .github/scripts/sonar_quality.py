"""Turns a finished SonarQube analysis into library-quality.json for TSK Generic Auth's "Code quality" page.

Usage: sonar_quality.py <sonar-url> <user:password> <project-key> <commit> <out-dir>
Writes <out-dir>/library-quality.json and keeps every raw SonarQube answer next to it.
"""
import base64
import datetime
import json
import sys
import urllib.parse
import urllib.request

METRICS = [
    "coverage", "line_coverage", "branch_coverage", "tests", "test_failures", "skipped_tests", "ncloc",
    "bugs", "vulnerabilities", "code_smells", "security_hotspots", "duplicated_lines_density",
    "reliability_rating", "security_rating", "sqale_rating", "lines_to_cover", "uncovered_lines",
]
RATING = {"1.0": "A", "2.0": "B", "3.0": "C", "4.0": "D", "5.0": "E"}
NUMBER = {
    "coverage": "coverage", "line_coverage": "lineCoverage", "branch_coverage": "branchCoverage",
    "tests": "tests", "test_failures": "testFailures", "skipped_tests": "skippedTests", "ncloc": "linesOfCode",
    "bugs": "bugs", "vulnerabilities": "vulnerabilities", "code_smells": "codeSmells",
    "security_hotspots": "securityHotspots", "duplicated_lines_density": "duplication",
}
GRADE = {"reliability_rating": "reliability", "security_rating": "security", "sqale_rating": "maintainability"}


class Sonar:
    def __init__(self, url, credentials, out_dir):
        self.url = url.rstrip("/")
        self.auth = "Basic " + base64.b64encode(credentials.encode()).decode()
        self.out_dir = out_dir

    def get(self, path, params, save_as):
        query = urllib.parse.urlencode(params)
        request = urllib.request.Request(f"{self.url}{path}?{query}", headers={"Authorization": self.auth})
        with urllib.request.urlopen(request, timeout=60) as response:
            body = json.load(response)
        with open(f"{self.out_dir}/raw-{save_as}.json", "w") as raw:
            json.dump(body, raw, indent=1)
        return body


def measures_of(component):
    values = {m["metric"]: m.get("value") for m in component.get("measures", [])}
    result = {}
    for metric, name in NUMBER.items():
        if values.get(metric) is not None:
            result[name] = float(values[metric]) if "." in values[metric] else int(values[metric])
    result["ratings"] = {name: RATING.get(values.get(metric), "-") for metric, name in GRADE.items()}
    return result


def main(url, credentials, project, commit, out_dir):
    sonar = Sonar(url, credentials, out_dir)
    keys = ",".join(METRICS)
    total = sonar.get("/api/measures/component", {"component": project, "metricKeys": keys}, "project")
    tree = sonar.get("/api/measures/component_tree", {
        "component": project, "metricKeys": keys, "qualifiers": "DIR", "strategy": "children", "ps": 500,
    }, "modules")
    gate = sonar.get("/api/qualitygates/project_status", {"projectKey": project}, "gate")
    issues = sonar.get("/api/issues/search", {
        "componentKeys": project, "resolved": "false", "ps": 100, "s": "SEVERITY", "asc": "false",
    }, "issues")
    report = {
        "scannedAt": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat(),
        "commit": commit,
        "tool": "SonarQube Community, coverage by JaCoCo",
        "qualityGate": gate["projectStatus"]["status"],
        "totals": measures_of(total["component"]),
        "issues": [
            {"type": i.get("type"), "severity": i.get("severity"), "rule": i.get("rule"),
             "file": i.get("component", "").split(":", 1)[-1], "line": i.get("line"), "message": i.get("message")}
            for i in issues.get("issues", [])
        ],
        "modules": sorted(
            ({"name": c["name"], **measures_of(c)} for c in tree["components"]),
            key=lambda module: module["name"],
        ),
    }
    with open(f"{out_dir}/library-quality.json", "w") as out:
        json.dump(report, out, indent=2)
    return report


if __name__ == "__main__":
    main(*sys.argv[1:6])
