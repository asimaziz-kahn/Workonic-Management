<?php
// Workonic dashboard settings. Change SETUP_KEY before the first visit.
// It is asked for once, when you create the first super admin login.
// Generate one with:  openssl rand -hex 16
define('SETUP_KEY', 'CHANGE-ME-TO-A-LONG-RANDOM-KEY');

// Where the database file lives. Best: a folder outside the website folder,
// e.g. /var/lib/workonic/workonic.sqlite (create it, give the web server user write access).
define('DB_FILE', __DIR__ . '/data/workonic.sqlite');

// Your time zone for server-side timestamps (the dashboard itself uses each browser's clock).
date_default_timezone_set('Asia/Karachi');
