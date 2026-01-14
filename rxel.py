import ast
import os
import sys
import base64

# ---------------- CONFIG ---------------- #

HIGH_RISK = {
    "exec": 30,
    "eval": 30,
    "compile": 25,
    "os.system": 30,
    "subprocess": 30,
    "pickle.loads": 35,
    "marshal": 35,
    "__import__": 20,
    "ctypes": 35,
}

MEDIUM_RISK = {
    "socket": 15,
    "requests": 10,
    "urllib": 10,
    "open": 10,
    "remove": 15,
    "unlink": 15,
    "rmtree": 20,
}

BASE64_HINT = 20

# ---------------- CORE ---------------- #

class Analyzer(ast.NodeVisitor):
    def __init__(self):
        self.score = 0
        self.reasons = set()

    def add(self, points, reason):
        self.score += points
        self.reasons.add(reason)

    def visit_Call(self, node):
        name = self._get_name(node.func)

        if name in HIGH_RISK:
            self.add(HIGH_RISK[name], f"Uses dangerous function `{name}()`")

        if name in MEDIUM_RISK:
            self.add(MEDIUM_RISK[name], f"Uses sensitive function `{name}()`")

        if name == "b64decode":
            self.add(BASE64_HINT, "Decodes Base64 data (often used for obfuscation)")

        self.generic_visit(node)

    def visit_Import(self, node):
        for n in node.names:
            if n.name in HIGH_RISK:
                self.add(HIGH_RISK[n.name], f"Imports dangerous module `{n.name}`")
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module in HIGH_RISK:
            self.add(HIGH_RISK[node.module], f"Imports dangerous module `{node.module}`")
        self.generic_visit(node)

    def visit_Constant(self, node):
        if isinstance(node.value, str):
            try:
                if len(node.value) > 40:
                    base64.b64decode(node.value)
                    self.add(BASE64_HINT, "Contains suspicious encoded string")
            except Exception:
                pass
        self.generic_visit(node)

    def _get_name(self, node):
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return f"{self._get_name(node.value)}.{node.attr}"
        return ""

# ---------------- UTIL ---------------- #

def danger_level(score):
    if score >= 80:
        return "🔴 VERY DANGEROUS"
    if score >= 50:
        return "🟠 DANGEROUS"
    if score >= 20:
        return "🟡 SUSPICIOUS"
    return "🟢 SAFE"

def explain(reasons):
    text = []
    for r in reasons:
        text.append(f"- {r}")
    return "\n".join(text) if text else "- No dangerous behavior detected"

def scan_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            tree = ast.parse(f.read())
    except Exception as e:
        return 100, [f"Cannot parse file (possibly obfuscated or broken): {e}"]

    analyzer = Analyzer()
    analyzer.visit(tree)
    return analyzer.score, analyzer.reasons

# ---------------- MAIN ---------------- #

def main():
    target = sys.argv[1] if len(sys.argv) > 1 else "."

    for root, _, files in os.walk(target):
        for file in files:
            if file.endswith(".py") and file != "rxel.py":
                path = os.path.join(root, file)
                score, reasons = scan_file(path)

                print("\n" + "=" * 60)
                print(f"File: {path}")
                print(f"Danger Level: {danger_level(score)} ({score}/100)")
                print("Reasons:")
                print(explain(reasons))
                print("=" * 60)

if __name__ == "__main__":
    main()
