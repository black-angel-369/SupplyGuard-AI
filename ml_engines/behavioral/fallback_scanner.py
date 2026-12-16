"""
Regex fallback for files the parser cannot handle (tree-sitter ERROR
nodes over 30% of a JS file, or Python source that ast.parse rejects
even in 3.8 mode, typically Python 2 code).

The patterns are deliberately conservative: they look for the same
APIs as the AST rules, line by line, and every hit carries confidence
0.45 and the limitation "regex fallback". Regex matches can be fooled
by comments and strings, which is why they are never used for files
that parse.
"""

import re

from ml_engines.behavioral import capability_rules as rules
from ml_engines.behavioral.models import CapabilityHit, snippet_at


FALLBACK_CONFIDENCE = 0.45

MAX_LINE = 20000

MAX_HITS_PER_RULE = 10

JS_PATTERNS = [
    ("js.proc.import", r"""require\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"]"""),
    ("js.proc.exec", r"""\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\(\s*['"`]"""),
    ("js.net.module", r"""require\(\s*['"](?:node:)?(?:https?|net|tls|dgram|dns|http2)['"]\s*\)|from\s+['"](?:node:)?(?:https?|net|tls|dgram|http2)['"]"""),
    ("js.net.request", r"""\b(?:https?|net|tls)\.(?:request|get|connect|createConnection)\s*\("""),
    ("js.net.global", r"""\bfetch\s*\(\s*['"`]https?://|\bnew\s+(?:XMLHttpRequest|WebSocket)\s*\("""),
    ("js.dyn.eval", r"""(?<![\w.$])eval\s*\("""),
    ("js.dyn.function", r"""\bnew\s+Function\s*\("""),
    ("js.dyn.vm", r"""\bvm\.(?:runInNewContext|runInThisContext|runInContext|Script|compileFunction)\b|\._compile\s*\("""),
    ("js.fs.destructive", r"""\bfs\.(?:rm|rmSync|rmdir|rmdirSync|unlink|unlinkSync|truncate|truncateSync)\s*\("""),
    ("env.bulk_enumeration", r"""(?:Object\.(?:keys|entries|values)|JSON\.stringify)\(\s*process\.env\s*\)|\.\.\.\s*process\.env\b"""),
    ("env.read_sensitive", r"""process\.env(?:\.|\[\s*['"])(?:NPM_TOKEN|NODE_AUTH_TOKEN|GITHUB_TOKEN|GH_TOKEN|AWS_[A-Z_]+|[A-Z_]*(?:SECRET|PASSWORD|_KEY|_TOKEN))\b"""),
    ("obf.decode_then_execute", r"""(?:eval|Function)\s*\(\s*(?:atob\s*\(|Buffer\.from\s*\([^)]*['"](?:base64|hex)['"])"""),
]

PY_PATTERNS = [
    ("py.proc.exec", r"""\b(?:subprocess\.(?:run|call|Popen|check_output|check_call|getoutput)|os\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)|commands\.getoutput)\s*\("""),
    ("py.net.module", r"""^\s*(?:import|from)\s+(?:socket|urllib2?|httplib|requests|httpx|urllib3|ftplib|smtplib|paramiko)\b"""),
    ("py.net.request", r"""\b(?:requests\.(?:get|post|put)|urllib2?\.(?:request\.)?urlopen|socket\.socket|httplib\.HTTPS?Connection)\s*\("""),
    ("py.dyn.exec", r"""(?<![\w.])(?:exec|eval|execfile)\s*[\("]|^\s*exec\s+['"\w]"""),
    ("py.dyn.marshal", r"""\bmarshal\.loads?\s*\("""),
    ("py.fs.destructive", r"""\b(?:shutil\.rmtree|os\.(?:remove|unlink|rmdir|removedirs))\s*\("""),
    ("env.bulk_enumeration", r"""\b(?:dict|json\.dumps)\(\s*os\.environ\s*\)|os\.environ\.(?:copy|items|keys|values)\(\)"""),
    ("env.read_sensitive", r"""os\.(?:environ(?:\.get)?\s*[\[(]|getenv\s*\()\s*['"](?:PYPI_TOKEN|TWINE_PASSWORD|GITHUB_TOKEN|AWS_[A-Z_]+|[A-Z_]*(?:SECRET|PASSWORD|_KEY|_TOKEN))['"]"""),
    ("obf.decode_then_execute", r"""\b(?:exec|eval)\s*\(\s*(?:base64\.\w*decode|zlib\.decompress|marshal\.loads|codecs\.decode|bytes\.fromhex)"""),
]

COMPILED = {
    "npm": [(rule_id, re.compile(pattern)) for rule_id, pattern in JS_PATTERNS],
    "pypi": [(rule_id, re.compile(pattern)) for rule_id, pattern in PY_PATTERNS],
}

LIMITATION = "regex fallback"


def scan(path: str, text: str, ecosystem: str, existing=()) -> list:
    """
    Fallback hits for one file. Lines already covered by an AST hit
    of the same rule (existing) are skipped.
    """

    covered = {(hit.rule_id, hit.line) for hit in existing}
    lines = text.splitlines()
    hits = []
    counts = {}

    for number, line in enumerate(lines, 1):

        sample = line[:MAX_LINE]

        for rule_id, pattern in COMPILED[ecosystem]:

            match = pattern.search(sample)

            if match is None or (rule_id, number) in covered:
                continue

            counts[rule_id] = counts.get(rule_id, 0) + 1

            if counts[rule_id] > MAX_HITS_PER_RULE:
                continue

            rule = rules.rule(rule_id)
            hits.append(CapabilityHit(
                rule_id=rule_id,
                category=rule.category,
                api=match.group(0).strip()[:60],
                file=path,
                line=number,
                column=match.start() + 1,
                snippet=snippet_at(lines, number),
                source="regex",
                confidence=FALLBACK_CONFIDENCE,
                data={"limitation": LIMITATION},
            ))

        # Literals (URLs, IPs, credential paths) via the shared matcher.
        for literal in re.findall(r"""['"]([^'"\n]{4,400})['"]""", sample):
            for rule, api, data in rules.match_event({"type": "string", "value": literal}, ecosystem):

                counts[rule.id] = counts.get(rule.id, 0) + 1

                if counts[rule.id] > MAX_HITS_PER_RULE or (rule.id, number) in covered:
                    continue

                hits.append(CapabilityHit(
                    rule_id=rule.id, category=rule.category, api=api, file=path, line=number,
                    snippet=snippet_at(lines, number), source="regex", confidence=FALLBACK_CONFIDENCE,
                    data={**data, "limitation": LIMITATION},
                ))

    return hits
