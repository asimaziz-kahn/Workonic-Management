# Workonic dashboard settings.

from pathlib import Path

# Where the database file lives. Best: a folder outside the website folder,
# e.g. /var/lib/workonic/workonic.sqlite (create it, give the server user write access).
DB_FILE = Path(__file__).resolve().parent / "data" / "workonic.sqlite"

# Server time zone for backup file names. The dashboard itself uses each browser's clock.
TIMEZONE = "Asia/Karachi"

# Local address. On a VPS, nginx sends HTTPS traffic here.
HOST = "127.0.0.1"
PORT = 8080

# WhatsApp Cloud API (Meta). Prefer environment variables on the VPS.
# The dashboard can also save these in data/whatsapp.json, which is not served to the web.
WHATSAPP_TOKEN = ""
WHATSAPP_PHONE_NUMBER_ID = ""
WHATSAPP_WABA_ID = ""
WHATSAPP_FROM = "923111103035"
WHATSAPP_TEMPLATE = ""
WHATSAPP_TEMPLATE_LANG = "en"
WHATSAPP_API_VERSION = "v21.0"
