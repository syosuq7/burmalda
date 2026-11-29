#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Автонастройка входа через Google для burmalda (MultiLLM Chat). Запуск в Termux:

  pkg install -y python nodejs curl
  curl -sLo s.py https://raw.githubusercontent.com/syosuq7/burmalda/HEAD/tools/setup_google_login.py && python s.py

Что делает:
  1. ставит Firebase CLI и входит в твой Google (один раз, вставляешь код)
  2. берёт SHA-1 ключа подписи из логов GitHub Actions (если нет — сам запускает сборку)
  3. добавляет в Firebase Android-приложение com.nicever.multillm и этот SHA-1
  4. узнаёт Web client ID Google-входа и Web API key
  5. вписывает их в index.html прямо в GitHub (коммит -> сборка APK)
  6. закрывает базу: каждый видит только свою папку users/<uid>

Единственное, что нельзя сделать через API: включить провайдер Google в Authentication.
Скрипт откроет страницу и сам дождётся, пока ты нажмёшь Enable -> Save.

Только стандартная библиотека Python. Можно запускать повторно. Свой SHA-1: python s.py --sha1 AA:BB:...
"""
import base64
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

PROJECT = "cornapr"
DB = "https://cornapr-default-rtdb.firebaseio.com"
PKG = "com.nicever.multillm"
REPO = "syosuq7/burmalda"
INDEX = "index.html"
RULES = {"rules": {"users": {"$uid": {".read": "$uid === auth.uid", ".write": "$uid === auth.uid"}}}}

HOME = os.path.expanduser("~")
FBM = "https://firebase.googleapis.com/v1beta1"
IDT = "https://identitytoolkit.googleapis.com/admin/v2/projects/%s/defaultSupportedIdpConfigs/google.com" % PROJECT
GH = "https://api.github.com"
GH_TOKEN_FILE = os.path.join(HOME, ".burmalda_gh")
SHA_RE = re.compile(r"SHA1:\s*((?:[0-9A-Fa-f]{2}:){19}[0-9A-Fa-f]{2})")


def say(m=""):
    print(m, flush=True)


def die(m):
    print("\n❌ " + m, flush=True)
    sys.exit(1)


def err(j):
    e = j.get("error") if isinstance(j, dict) else None
    if isinstance(e, dict):
        return str(e.get("message") or json.dumps(e, ensure_ascii=False))[:300]
    return str(e or j)[:300]


def http(method, url, body=None, headers=None, raw=False, timeout=60):
    h = dict(headers or {})
    data = None
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode("utf-8")
        h.setdefault("Content-Type", "application/json")
    elif isinstance(body, str):
        data = body.encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            code, t = r.status, r.read()
    except urllib.error.HTTPError as e:
        code, t = e.code, e.read()
    except Exception as e:
        die("нет сети или сайт не отвечает: %s" % e)
    if raw:
        return code, t
    try:
        j = json.loads(t) if t else {}
    except ValueError:
        j = {"_text": t.decode("utf-8", "replace")[:300]}
    return code, j


# ---------------------------------------------------------------- GitHub
def _gh_headers(tok):
    return {"Authorization": "Bearer " + tok, "Accept": "application/vnd.github+json",
            "User-Agent": "burmalda-setup", "X-GitHub-Api-Version": "2022-11-28"}


def gh(method, path, tok, body=None):
    return http(method, GH + path, body, _gh_headers(tok))


def gh_token():
    t = ""
    try:
        t = open(GH_TOKEN_FILE).read().strip()
    except OSError:
        pass
    if t:
        c, _j = gh("GET", "/user", t)
        if c == 200:
            return t
        say("Сохранённый GitHub-токен не подошёл.")
    say("Нужен GitHub-токен (тот же, что в приложении в поле GitHub). Права: repo (или Contents + Actions).")
    t = getpass.getpass("Вставь токен (ввод не виден): ").strip()
    c, j = gh("GET", "/user", t)
    if c != 200:
        die("GitHub не принял токен: " + err(j))
    with open(GH_TOKEN_FILE, "w") as f:
        f.write(t)
    os.chmod(GH_TOKEN_FILE, 0o600)
    return t


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def job_log(job_id, tok):
    # лог отдаётся редиректом на временную ссылку; заголовок Authorization туда слать нельзя
    req = urllib.request.Request("%s/repos/%s/actions/jobs/%s/logs" % (GH, REPO, job_id), headers=_gh_headers(tok))
    try:
        return urllib.request.build_opener(_NoRedirect).open(req, timeout=60).read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location")
        if e.code in (301, 302, 303, 307, 308) and loc:
            try:
                return urllib.request.urlopen(loc, timeout=60).read().decode("utf-8", "replace")
            except Exception:
                return ""
        return ""
    except Exception:
        return ""


def scan_sha(tok):
    c, j = gh("GET", "/repos/%s/actions/runs?per_page=6" % REPO, tok)
    if c != 200:
        return None
    for run in j.get("workflow_runs") or []:
        c2, jj = gh("GET", "/repos/%s/actions/runs/%s/jobs" % (REPO, run["id"]), tok)
        if c2 != 200:
            continue
        for job in jj.get("jobs") or []:
            if any("SHA-1" in (s.get("name") or "") and s.get("status") == "completed" for s in job.get("steps") or []):
                m = SHA_RE.search(job_log(job["id"], tok))
                if m:
                    return m.group(1).upper()
    return None


def find_sha(tok, branch):
    s = scan_sha(tok)
    if s:
        return s
    say("В логах сборок SHA-1 пока нет — запускаю сборку и жду (до 12 минут)…")
    c, j = gh("POST", "/repos/%s/actions/workflows/build.yml/dispatches" % REPO, tok, {"ref": branch})
    if c not in (200, 204):
        die("не смог запустить сборку (%s: %s). Дай SHA-1 сам: python s.py --sha1 AA:BB:…" % (c, err(j)))
    for _i in range(72):
        time.sleep(10)
        print(".", end="", flush=True)
        s = scan_sha(tok)
        if s:
            print()
            return s
    die("SHA-1 не появился в логах. Открой GitHub -> Actions -> последний запуск -> шаг «Print signing SHA-1» "
        "и запусти: python s.py --sha1 AA:BB:…")


def patch_index(tok, cid, key):
    c, f = gh("GET", "/repos/%s/contents/%s" % (REPO, INDEX), tok)
    if c != 200 or not f.get("content"):
        die("не смог прочитать %s из GitHub (%s)" % (INDEX, c))
    src = base64.b64decode(f["content"]).decode("utf-8")
    new, n1 = re.subn(r"(const G_WEB_CLIENT_ID = ')[^']*(')", lambda m: m.group(1) + cid + m.group(2), src)
    new, n2 = re.subn(r"(const FB_API_KEY = ')[^']*(')", lambda m: m.group(1) + key + m.group(2), new)
    if n1 != 1 or n2 != 1:
        die("в index.html не нашёл строки G_WEB_CLIENT_ID / FB_API_KEY")
    if new == src:
        say("✓ index.html уже содержит эти значения")
        return False
    body = {"message": "Google sign-in: Web client ID и Firebase API key",
            "content": base64.b64encode(new.encode("utf-8")).decode("ascii"), "sha": f["sha"]}
    c, r = gh("PUT", "/repos/%s/contents/%s" % (REPO, INDEX), tok, body)
    if c not in (200, 201):
        die("не удалось записать index.html (%s): %s" % (c, err(r)))
    say("✓ index.html обновлён в GitHub — пошла сборка APK")
    return True


def wait_build(tok):
    say("Жду сборку APK (Ctrl+C — можно не ждать)…")
    try:
        time.sleep(10)
        c, j = gh("GET", "/repos/%s/actions/runs?per_page=1" % REPO, tok)
        runs = j.get("workflow_runs") or [] if c == 200 else []
        if not runs:
            return
        rid = runs[0]["id"]
        for _i in range(120):
            c, r = gh("GET", "/repos/%s/actions/runs/%s" % (REPO, rid), tok)
            if c == 200 and r.get("status") == "completed":
                print()
                say("✓ Сборка закончена: %s" % r.get("conclusion"))
                return
            print(".", end="", flush=True)
            time.sleep(10)
    except KeyboardInterrupt:
        say("\nОк, не жду.")


# ---------------------------------------------------------------- Firebase / Google
def ensure_cli():
    if shutil.which("firebase"):
        return
    if not shutil.which("npm"):
        die("нет npm. Выполни: pkg install -y nodejs   — и запусти скрипт снова")
    say("Ставлю Firebase CLI (несколько минут, один раз)…")
    for cmd in (["npm", "install", "-g", "firebase-tools"], ["npm", "install", "-g", "firebase-tools", "--ignore-scripts"]):
        subprocess.call(cmd)
        if shutil.which("firebase"):
            return
    die("Firebase CLI не поставился. Попробуй вручную: npm install -g firebase-tools --ignore-scripts")


def _cfg_path():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config")
    return os.path.join(base, "configstore", "firebase-tools.json")


def _tokens():
    try:
        with open(_cfg_path()) as f:
            return json.load(f).get("tokens") or {}
    except Exception:
        return {}


def token():
    """Токен Google из сессии Firebase CLI (твой вход, на твоём телефоне). Сам обновляется."""
    t = _tokens()
    if not t.get("access_token"):
        say("\nВход в Google (один раз): откроется ссылка -> выбери аккаунт, где создан проект -> вставь код сюда.")
        if subprocess.call(["firebase", "login", "--no-localhost"]) != 0:
            die("вход в Google не получился")
        t = _tokens()
    if t.get("expires_at", 0) < (time.time() + 120) * 1000:
        subprocess.call(["firebase", "projects:list", "--json"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t = _tokens()
    if not t.get("access_token"):
        die("нет токена Google — выполни: firebase login --no-localhost")
    return t["access_token"]


def api(method, url, body=None):
    return http(method, url, body, {"Authorization": "Bearer " + token()})


def wait_op(j):
    if j.get("done"):
        return j
    name = j.get("name", "")
    for _i in range(60):
        time.sleep(3)
        c, o = api("GET", "%s/%s" % (FBM, name))
        if c == 200 and o.get("done"):
            if "error" in o:
                die("Firebase: " + json.dumps(o["error"], ensure_ascii=False)[:300])
            return o
    die("операция Firebase не завершилась")


def open_url(u):
    say("  " + u)
    for cmd in (["termux-open-url", u], ["xdg-open", u]):
        if shutil.which(cmd[0]):
            subprocess.call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return


def ensure_android():
    c, j = api("GET", "%s/projects/%s/androidApps" % (FBM, PROJECT))
    if c != 200:
        die("не могу получить список Android-приложений (%s): %s" % (c, err(j)))
    for a in j.get("apps") or []:
        if a.get("packageName") == PKG:
            return a["appId"]
    say("Создаю Android-приложение %s в Firebase…" % PKG)
    c, j = api("POST", "%s/projects/%s/androidApps" % (FBM, PROJECT), {"packageName": PKG, "displayName": "MultiLLM"})
    if c != 200:
        die("не удалось создать Android-приложение (%s): %s" % (c, err(j)))
    return wait_op(j)["response"]["appId"]


def add_sha(app, sha):
    plain = sha.replace(":", "").lower()
    last = None
    for h in (plain, sha.upper()):
        c, j = api("POST", "%s/projects/%s/androidApps/%s/sha" % (FBM, PROJECT, app), {"shaHash": h, "certType": "SHA_1"})
        if c == 200:
            say("✓ SHA-1 добавлен в Firebase")
            return
        if c == 409 or "ALREADY_EXISTS" in json.dumps(j):
            say("✓ SHA-1 уже был в Firebase")
            return
        last = (c, err(j))
    die("не удалось добавить SHA-1 (%s): %s" % last)


def _client_from_services(app):
    c, j = api("GET", "%s/projects/%s/androidApps/%s/config" % (FBM, PROJECT, app))
    if c != 200:
        return None
    try:
        cfg = json.loads(base64.b64decode(j["configFileContents"]))
    except Exception:
        return None
    for cl in cfg.get("client", []):
        for o in cl.get("oauth_client", []):
            if o.get("client_type") == 3:
                return o.get("client_id")
    return None


def google_client(app):
    """Web client ID, если вход через Google в Authentication включён; иначе None."""
    c, j = api("GET", IDT)
    if c == 200:
        return j.get("clientId") if j.get("enabled") else None
    if c == 404:
        return None
    return _client_from_services(app)  # API Identity Toolkit недоступен — берём из конфига приложения


def ensure_google(app):
    cid = google_client(app)
    if cid:
        say("✓ Вход через Google в Firebase включён")
        return cid
    url = "https://console.firebase.google.com/project/%s/authentication/providers" % PROJECT
    say("\n👉 ОДИН ТАП (Google не даёт включить это через API):")
    say("   Authentication -> (Get started) -> Google -> Enable -> выбери почту поддержки -> Save")
    open_url(url)
    say("Жду, пока ты включишь (до 6 минут)…")
    for _i in range(120):
        time.sleep(3)
        print(".", end="", flush=True)
        cid = google_client(app)
        if cid:
            print()
            say("✓ Вход через Google включён")
            return cid
    die("не дождался. Включи Google-вход по ссылке выше и запусти скрипт снова — всё остальное уже сделано")


def web_api_key():
    c, j = api("GET", "%s/projects/%s/webApps" % (FBM, PROJECT))
    apps = (j.get("apps") or []) if c == 200 else []
    if apps:
        wid = apps[0]["appId"]
    else:
        say("Создаю веб-приложение в Firebase (нужно, чтобы получить API key)…")
        c, j = api("POST", "%s/projects/%s/webApps" % (FBM, PROJECT), {"displayName": "MultiLLM web"})
        if c != 200:
            die("не удалось создать веб-приложение (%s): %s" % (c, err(j)))
        wid = wait_op(j)["response"]["appId"]
    c, j = api("GET", "%s/projects/%s/webApps/%s/config" % (FBM, PROJECT, wid))
    key = j.get("apiKey") if c == 200 else None
    if not key:
        die("не удалось получить Web API key (%s): %s" % (c, err(j)))
    return key


def set_rules():
    url = "%s/.settings/rules.json?access_token=%s" % (DB, token())
    c, old = http("GET", url, raw=True)
    if c != 200:
        die("не могу прочитать правила базы (%s): %s" % (c, old.decode("utf-8", "replace")[:200]))
    bak = os.path.join(HOME, "burmalda_rules_backup.json")
    with open(bak, "wb") as f:
        f.write(old)
    say("Правила базы сейчас: " + re.sub(r"\s+", " ", old.decode("utf-8", "replace"))[:200])
    say("Бэкап сохранён: " + bak)
    ans = input("Закрыть базу (каждый видит только свою папку)? [Enter = да, n = нет]: ").strip().lower()
    if ans == "n":
        say("Пропускаю. ВНИМАНИЕ: пока правила открыты, любой может читать и менять данные базы.")
        return
    c, j = http("PUT", url, json.dumps(RULES))
    if c != 200:
        die("не удалось записать правила (%s): %s" % (c, err(j)))
    say("✓ База закрыта: доступ только к users/<свой uid>")


def main():
    sha_arg = None
    if "--sha1" in sys.argv:
        i = sys.argv.index("--sha1")
        sha_arg = sys.argv[i + 1] if i + 1 < len(sys.argv) else None
        if not sha_arg or not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:?){19}[0-9A-Fa-f]{2}", sha_arg):
            die("--sha1 нужен в виде AA:BB:CC:… (40 hex-символов)")

    say("=== Вход через Google для burmalda ===\n")
    say("[1/7] GitHub")
    gtok = gh_token()
    c, repo = gh("GET", "/repos/" + REPO, gtok)
    if c != 200:
        die("нет доступа к репозиторию %s (%s): %s" % (REPO, c, err(repo)))
    branch = repo.get("default_branch", "main")

    say("[2/7] Firebase CLI и вход в Google")
    ensure_cli()
    token()

    say("[3/7] Проект Firebase «%s»" % PROJECT)
    c, p = api("GET", "%s/projects/%s" % (FBM, PROJECT))
    if c != 200:
        die("проект %s недоступен этому Google-аккаунту (%s): %s\n   Войди тем аккаунтом, где он создан: firebase logout, потом python s.py"
            % (PROJECT, c, err(p)))

    say("[4/7] SHA-1 ключа подписи")
    sha = sha_arg or find_sha(gtok, branch)
    say("   " + sha)

    say("[5/7] Android-приложение и вход через Google")
    app = ensure_android()
    add_sha(app, sha)
    cid = ensure_google(app)
    key = web_api_key()
    say("   Web client ID: " + cid)
    say("   Web API key:   " + key[:8] + "…")

    say("[6/7] Запись в index.html (GitHub)")
    changed = patch_index(gtok, cid, key)

    say("[7/7] Правила базы")
    set_rules()

    if changed:
        wait_build(gtok)
    say("\n✅ Готово. В приложении: ☰ -> «Обновление приложения» -> поставь новую сборку,")
    say("   потом ☰ -> «Войти через Google». Если Google пишет про SHA-1 / 28444 — подожди 5–10 минут и повтори.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        say("\nОстановлено. Скрипт можно запускать повторно — сделанное он пропустит.")
