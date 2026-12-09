import json, pathlib, subprocess, sys, tempfile, unittest

SAMPLE = chr(0xFEFF) + 'import hashlib\nimport jinja2\nimport pickle\nimport requests\nimport sqlite3\nimport subprocess\nimport tempfile\nimport yaml\nfrom flask import Flask, make_response, request\n\napp = Flask(__name__)\nAPI_SECRET_KEY = "prod_secret_key_99887766554433221100"\n\n\ndef dirty_endpoint():\n    user_id = request.args.get("id", "1")\n    host = request.args.get("host", "127.0.0.1")\n    fname = request.args.get("file", "note.txt")\n    name = request.args.get("name", "guest")\n    raw_expr = request.args.get("expr", "1+1")\n    raw_yaml = request.args.get("yaml", "a: 1")\n    blob = request.args.get("blob", b"")\n    password = request.args.get("password", "secret123")\n\n    conn = sqlite3.connect(":memory:")\n    cur = conn.cursor()\n    cur.execute(f"SELECT * FROM users WHERE id = \'{user_id}\'")\n\n    subprocess.run(f"ping -c 1 {host}", shell=True)\n\n    f = open("/var/data/" + fname, "r")\n    f.close()\n\n    resp_http = requests.get("https://example.com", verify=False)\n    digest = hashlib.md5(b"hello").hexdigest()\n    pwd_hash = hashlib.sha1(password.encode()).hexdigest()\n    tmp_path = tempfile.mktemp()\n    cfg = yaml.load(raw_yaml)\n    obj = pickle.loads(blob)\n    val = eval(raw_expr)\n    env = jinja2.Environment()\n\n    resp = make_response(f"<h1>Hello {name}</h1>")\n    resp.set_cookie("session_id", "abc123")\n    return resp\n\n\nif __name__ == "__main__":\n    app.run(host="0.0.0.0", debug=True)\n'

class TestAutofix15Rules(unittest.TestCase):
    def test_all_15_rules_and_imports(self):
        with tempfile.TemporaryDirectory() as td:
            fp = pathlib.Path(td) / "vuln.py"
            fp.write_text(SAMPLE, encoding="utf-8")
            r = subprocess.run([sys.executable, "cli.py", "scan", str(fp), "--format", "json", "--with-autofix", "--all"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=False)
            data = json.loads(r.stdout[r.stdout.index("{"):])
            fixable = [x for x in data.get("findings", []) if x.get("autofix")]
            self.assertEqual(len(fixable), 15, [x["cwe"] for x in fixable])
            imports = {a["replacement_text"].strip() for x in fixable for a in x["autofix"].get("additional_edits", [])}
            self.assertTrue({"from pathlib import Path", "import html"}.issubset(imports), imports)

if __name__ == "__main__":
    unittest.main()
