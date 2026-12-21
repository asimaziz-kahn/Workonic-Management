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
