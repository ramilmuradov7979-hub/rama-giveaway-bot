#!/usr/bin/env python3
"""Telegram giveaway bot that verifies a Twitch follow (or paid sub) via OAuth.

Stdlib only. Configuration comes from environment variables (never hard-code
secrets, never paste them into chat):

  TELEGRAM_BOT_TOKEN   token from @BotFather
  TWITCH_CLIENT_ID     from dev.twitch.tv/console/apps
  TWITCH_CLIENT_SECRET from dev.twitch.tv/console/apps
  TWITCH_BROADCASTER_LOGIN  e.g. youtuberama (login, not display name)
  PUBLIC_BASE_URL      public HTTPS base, e.g. https://example.com
                       (Twitch redirect URI = PUBLIC_BASE_URL + /twitch/callback)
  ADMIN_TELEGRAM_ID    Ruslan's numeric Telegram id (for /draw, /list)
  CHECK_MODE           follow | sub | both   (default: follow)
  PORT                 callback server port (default 8080)

Participant flow: /start in Telegram -> button -> Twitch login/consent ->
callback checks the follow/sub with the participant's own token
(user:read:follows / user:read:subscriptions) -> ticket number in Telegram.
Admin: /list, /draw [n] (re-checks are not possible without stored tokens,
so eligibility is as verified at entry; tokens are never stored).
"""
import hashlib, hmac, json, os, secrets, sqlite3, threading, time, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TG_TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]
CLIENT_ID = os.environ["TWITCH_CLIENT_ID"]
CLIENT_SECRET = os.environ["TWITCH_CLIENT_SECRET"]
BROADCASTER_LOGIN = os.environ.get("TWITCH_BROADCASTER_LOGIN", "youtuberama").lower()
BASE = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
if not BASE and os.environ.get("RAILWAY_PUBLIC_DOMAIN"):
    BASE = "https://" + os.environ["RAILWAY_PUBLIC_DOMAIN"].strip().strip("/")
if not BASE:
    raise SystemExit("Set PUBLIC_BASE_URL or generate a Railway public domain first")
ADMIN_IDS = {int(x) for x in os.environ.get("ADMIN_TELEGRAM_ID", "0").replace(";", ",").split(",") if x.strip().lstrip("-").isdigit()}
CHECK_MODE = os.environ.get("CHECK_MODE", "follow")
TG_CHANNELS = [c.strip() for c in os.environ.get("TELEGRAM_CHANNELS", os.environ.get("TELEGRAM_CHANNEL", "@YoutubeRama7pubg,@AllianceYoutubeRama")).split(",") if c.strip()]
REDIRECT = BASE + "/twitch/callback"
DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "participants.db"))
DB = sqlite3.connect(DB_PATH, check_same_thread=False)
DB.execute("""CREATE TABLE IF NOT EXISTS participants(
  telegram_id INTEGER PRIMARY KEY, telegram_name TEXT, twitch_id TEXT UNIQUE,
  twitch_login TEXT, ticket INTEGER, entered_at INTEGER)""")
DB.execute("CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT)")
DB.commit()
_lock = threading.Lock()

def http_json(url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def tg(method, **params):
    body = json.dumps(params).encode()
    return http_json(f"https://api.telegram.org/bot{TG_TOKEN}/{method}", body,
                     {"Content-Type": "application/json"})

def send(chat_id, text, markup=None):
    p = {"chat_id": chat_id, "text": text}
    if markup: p["reply_markup"] = markup
    tg("sendMessage", **p)

def sign_state(telegram_id):
    raw = f"{telegram_id}.{int(time.time())}.{secrets.token_hex(8)}"
    sig = hmac.new(CLIENT_SECRET.encode(), raw.encode(), hashlib.sha256).hexdigest()[:32]
    return raw + "." + sig

def verify_state(state):
    try:
        raw, sig = state.rsplit(".", 1)
        good = hmac.new(CLIENT_SECRET.encode(), raw.encode(), hashlib.sha256).hexdigest()[:32]
        tid, ts, _ = raw.split(".")
        if hmac.compare_digest(sig, good) and time.time() - int(ts) < 1800:
            return int(tid)
    except Exception:
        pass
    return None

def twitch_get(path, token, params):
    url = "https://api.twitch.tv/helix/" + path + "?" + urllib.parse.urlencode(params)
    return http_json(url, headers={"Client-Id": CLIENT_ID, "Authorization": f"Bearer {token}"})

_broadcaster_id = None
def broadcaster_id(app_token):
    global _broadcaster_id
    if not _broadcaster_id:
        _, d = twitch_get("users", app_token, {"login": BROADCASTER_LOGIN})
        _broadcaster_id = d["data"][0]["id"]
    return _broadcaster_id

def check_participant(code):
    """Exchange OAuth code, verify identity + follow/sub. Returns (ok, login, twitch_id, reason)."""
    body = urllib.parse.urlencode({
        "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "code": code,
        "grant_type": "authorization_code", "redirect_uri": REDIRECT}).encode()
    status, tok = http_json("https://id.twitch.tv/oauth2/token", body,
                            {"Content-Type": "application/x-www-form-urlencoded"})
    if status != 200:
        return False, None, None, "twitch_login_failed"
    token = tok["access_token"]  # used once here, never stored
    _, me = twitch_get("users", token, {})
    user = me["data"][0]
    bid = broadcaster_id(token)
    if CHECK_MODE in ("follow", "both"):
        _, d = twitch_get("channels/followed", token,
                          {"user_id": user["id"], "broadcaster_id": bid})
        if not d.get("data"):
            return False, user["login"], user["id"], "not_following"
    if CHECK_MODE in ("sub", "both"):
        status, _ = twitch_get("subscriptions/user", token,
                               {"broadcaster_id": bid, "user_id": user["id"]})
        if status != 200:
            return False, user["login"], user["id"], "not_subscribed"
    return True, user["login"], user["id"], "ok"

class Callback(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if urllib.parse.urlparse(self.path).path in ("/", "/health"):
            self.send_response(200); self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers(); self.wfile.write("OK".encode()); return
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        telegram_id = verify_state(q.get("state", [""])[0])
        code = q.get("code", [""])[0]
        page = "Готово, вернись в Telegram — бот уже написал тебе."
        if not telegram_id or not code:
            page = "Ссылка устарела. Вернись в Telegram и нажми /start ещё раз."
        else:
            ok, login, twitch_id, reason = check_participant(code)
            if ok:
                with _lock:
                    row = DB.execute("SELECT ticket FROM participants WHERE telegram_id=?",
                                     (telegram_id,)).fetchone()
                    if row:
                        ticket = row[0]
                    else:
                        ticket = (DB.execute("SELECT COALESCE(MAX(ticket),0)+1 FROM participants")
                                  .fetchone()[0])
                        DB.execute("INSERT OR IGNORE INTO participants VALUES (?,?,?,?,?,?)",
                                   (telegram_id, "", twitch_id, login, ticket, int(time.time())))
                        DB.commit()
                send(telegram_id, f"✅ Подписка на Twitch подтверждена ({login}).\n"
                                  f"Ты в розыгрыше, твой номер: {ticket}")
            elif reason == "not_following":
                send(telegram_id, f"❌ Twitch-аккаунт {login} не подписан на канал. "
                                  "Подпишись (кнопка Follow) и нажми /start ещё раз.")
            elif reason == "not_subscribed":
                send(telegram_id, f"❌ У Twitch-аккаунта {login} нет платной подписки на канал.")
            else:
                send(telegram_id, "Не получилось проверить Twitch. Нажми /start ещё раз.")
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers(); self.wfile.write(f"<h2>{page}</h2>".encode())

def auth_url(telegram_id):
    scopes = {"follow": "user:read:follows", "sub": "user:read:subscriptions",
              "both": "user:read:follows user:read:subscriptions"}[CHECK_MODE]
    return "https://id.twitch.tv/oauth2/authorize?" + urllib.parse.urlencode({
        "client_id": CLIENT_ID, "redirect_uri": REDIRECT, "response_type": "code",
        "scope": scopes, "state": sign_state(telegram_id), "force_verify": "true"})

def setting(key, default=""):
    row = DB.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row[0] if row else default

def set_setting(key, value):
    DB.execute("INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
    DB.commit()

def giveaway_text():
    prize = setting("prize", "325 UC × 3 победителя")
    date = setting("date", "дата будет объявлена")
    custom = setting("text")
    if custom:
        return custom
    return (f"🎁 Розыгрыш для подписчиков Twitch-канала YoutubeRama!\n"
            f"Приз: {prize}\nИтоги: {date}\n\n"
            "Нажми кнопку, войди в свой Twitch — бот сам проверит подписку. Скриншоты не нужны.")

ADMIN_HELP = ("Админские команды:\n"
    "/admin — эта справка\n"
    "/setprize 325 UC × 3 — изменить приз\n"
    "/setdate 25 декабря в 20:00 — изменить дату итогов\n"
    "/settext Текст — свой текст розыгрыша целиком\n"
    "/resettext — вернуть стандартный текст\n"
    "/list — список участников\n"
    "/draw 3 — выбрать 3 победителей\n"
    "/clear — очистить список участников (новый розыгрыш)\n"
    "/post — опубликовать пост розыгрыша в канале с кнопкой «Участвовать здесь»\n"
    "/myid — показать свой Telegram ID")

def missing_channels(user_id):
    missing = []
    for ch in TG_CHANNELS:
        _, d = tg("getChatMember", chat_id=ch, user_id=user_id)
        if d.get("result", {}).get("status") not in ("member", "administrator", "creator"):
            missing.append(ch)
    return missing

def handle(msg):
    chat_id, text = msg["chat"]["id"], (msg.get("text") or "").strip()
    if chat_id in ADMIN_IDS and msg.get("photo"):
        set_setting("photo", msg["photo"][-1]["file_id"])
        send(chat_id, "Баннер сохранён. Теперь /post опубликует пост с баннером сверху.")
        return
    if text.startswith("/myid"):
        send(chat_id, f"Твой Telegram ID: {chat_id}")
    elif text.startswith("/start"):
        missing = missing_channels(chat_id)
        if missing:
            send(chat_id, "Сначала подпишись на каналы: " + ", ".join(missing) +
                 ", потом нажми /start ещё раз.",
                 {"inline_keyboard": [[{"text": "Открыть " + ch,
                                         "url": "https://t.me/" + ch.lstrip("@")}] for ch in missing]})
            return
        send(chat_id, giveaway_text(),
             {"inline_keyboard": [[{"text": "Проверить подписку Twitch",
                                     "url": auth_url(chat_id)}]]})
    elif chat_id in ADMIN_IDS and text.startswith("/admin"):
        send(chat_id, ADMIN_HELP)
    elif chat_id in ADMIN_IDS and text.startswith("/setprize"):
        value = text[len("/setprize"):].strip()
        if value: set_setting("prize", value); send(chat_id, f"Приз изменён: {value}")
        else: send(chat_id, "Напиши так: /setprize 325 UC × 3")
    elif chat_id in ADMIN_IDS and text.startswith("/setdate"):
        value = text[len("/setdate"):].strip()
        if value: set_setting("date", value); send(chat_id, f"Дата изменена: {value}")
        else: send(chat_id, "Напиши так: /setdate 25 декабря в 20:00")
    elif chat_id in ADMIN_IDS and text.startswith("/settext"):
        value = text[len("/settext"):].strip()
        if value: set_setting("text", value); send(chat_id, "Текст розыгрыша изменён.")
        else: send(chat_id, "Напиши так: /settext Твой текст розыгрыша")
    elif chat_id in ADMIN_IDS and text.startswith("/resettext"):
        DB.execute("DELETE FROM settings WHERE key='text'"); DB.commit()
        send(chat_id, "Вернул стандартный текст.")
    elif chat_id in ADMIN_IDS and text.startswith("/clear"):
        DB.execute("DELETE FROM participants"); DB.commit()
        send(chat_id, "Список участников очищен. Можно начинать новый розыгрыш.")
    elif chat_id in ADMIN_IDS and text.startswith("/list"):
        rows = DB.execute("SELECT ticket,twitch_login FROM participants ORDER BY ticket").fetchall()
        send(chat_id, f"Участников: {len(rows)}\n" +
             "\n".join(f"{t}. {l}" for t, l in rows) if rows else "Пока никого.")
    elif chat_id in ADMIN_IDS and text.startswith("/post"):
        post = setting("post") or giveaway_text()
        markup = {"inline_keyboard": [[{"text": "Участвовать здесь",
                                         "url": "https://t.me/Youtuberama1_bot?start=join"}]]}
        photo = setting("photo")
        if photo:
            _, d = tg("sendPhoto", chat_id=TG_CHANNELS[0], photo=photo, caption=post[:1024], parse_mode="HTML",
                      reply_markup=markup)
        else:
            _, d = tg("sendMessage", chat_id=TG_CHANNELS[0], text=post, parse_mode="HTML", reply_markup=markup)
        send(chat_id, "Пост опубликован в канале с кнопкой «Участвовать здесь»." if d.get("ok")
             else "Не получилось опубликовать. Проверь, что бот админ канала с правом публикации.")
    elif chat_id in ADMIN_IDS and text.startswith("/setpost"):
        value = text[len("/setpost"):].strip()
        if value: set_setting("post", value); send(chat_id, "Текст поста сохранён. Опубликовать: /post")
        else: send(chat_id, "Напиши так: /setpost Текст поста целиком")
    elif chat_id in ADMIN_IDS and text.startswith("/draw"):
        n = int(text.split()[1]) if len(text.split()) > 1 else 1
        rows = DB.execute("SELECT ticket,twitch_login,telegram_id FROM participants").fetchall()
        winners = secrets.SystemRandom().sample(rows, min(n, len(rows))) if rows else []
        send(chat_id, "🏆 Победители:\n" + "\n".join(
            f"№{t} — {l} (telegram_id {tid})" for t, l, tid in winners) if winners else "Нет участников.")

def poll():
    offset = 0
    while True:
        try:
            _, d = tg("getUpdates", offset=offset, timeout=30)
            for upd in d.get("result", []):
                offset = upd["update_id"] + 1
                if "message" in upd:
                    handle(upd["message"])
        except Exception as e:
            print("poll error:", e); time.sleep(5)

if __name__ == "__main__":
    threading.Thread(target=lambda: ThreadingHTTPServer(
        ("0.0.0.0", int(os.environ.get("PORT", "8080"))), Callback).serve_forever(),
        daemon=True).start()
    print("Bot running, mode:", CHECK_MODE)
    poll()
