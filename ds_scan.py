# ds_scan.py - Data Sentinel Vantage V2 scan worker
#
# Reads the objects discovery found as byte streams. For each file it takes the SHA-256 of the raw
# bytes, skips what the installation already knows, reads the rest into working files for classify,
# and hands in what it found through sentinel.sys_post_scan_batch. Tables are read whole on every run.
#
# Built to: the worker core standard 2026-48-11, architect note 2026-48-10 (rulings and the first
# build), architect directive 2026-48-09 (what scan hands the database), ds_connect_lib 2026.53.3.
#
# Layout of this file
#    1  versions, settings, logging, catalogs of reasons and health codes
#    2  text rules
#    3  limits, the temporary-disk budget, spooling and hashing, the source of an object
#    4  what a file is: sniffing from the bytes
#    5  working files for classify
#    6  readers: text, csv, json, xml, html, pdf, docx, pptx, xlsx, xls, zip, a message
#    7  the pass for one object: a file, an archive's entry, a table, a file of a SharePoint or a OneDrive
#    8  the database
#    9  the worker: check-in, heartbeat, claiming, the queue, renewals, hand-ins, stopping
#   10  the endpoints and serve()
#
#__version__ = '2026.49.7'    # Microsoft's cloud (notes 2026-49-390 and 2026-49-400; contract 2026.48.60.41): the files of
#                              SharePoint and OneDrive (section 7.4), each with its content tag, and the messages of Exchange
#                              mailboxes (7.5); the reader of a message (6.11), for those, for .eml files on a share and for a
#                              message attached to another; a damaged Excel 97-2003 workbook read as far as its data can be
#                              found, and a Word or PowerPoint document with an embedded workbook no longer taken for one;
#                              worker groups (standard 2026-49-342); connect 2026.53.3
#__version__ = '2026.49.4'    # a ZIP inside held back until its last entry is read, failing alone with none of its entries
#                              handed in (note 2026-49-185 §3.1); the processors the worker may use on the start line, with a
#                              warning when DS_SCAN_THREADS is above them (§3.3); a delimited file holding a character newer
#                              than Unicode 15.1 that pyarrow normalizes goes the present way (§3.4); ds_rows by its own names
#__version__ = '2026.49.3'    # delimited files read by pyarrow in 8 MB blocks, two passes, with today's code as the way back for
#                              what it can't read exactly (note 2026-49-180 §2); xlsx sheets walked by ds_rows, the compiled
#                              walk, with today's walk as the way back (§3); a hand-in at 10 seconds or 500 objects (§4); bytes
#                              on a sheet and on a failed contained object, in_hand for as many objects as readers (note 176)
#__version__ = '2026.49.2'    # contract 2026.48.60.25: objects announced in four cases, tries, a lost hand-in reported; what
#                              is read of an object in hand handed in at each hand-in, in listing order (note 2026-49-169);
#                              the hand-in on its own one-minute clock, beside the reading; in_hand at each renewal; known
#                              content looked up in batches; folder_unusable; db_connect_failed (note 2026-49-117)
#__version__ = '2026.49.1'    # standard 2026-49-105: one port setting (DS_SERVICE_EXTERNAL_PORT), check-in on the two base
#                              calls, the check-in's answer on the report logged, queue_set_aside's shared sentence, /status
#                              asks; contract 2026.48.60.24 (the optional calls of earlier databases are required); the speed
#                              changes and the cleanup of note 2026-49-107; the worker document
#__version__ = '2026.48.5'    # labels from docMetadata/LabelInfo.xml; a PDF's XMP and MSIP labels, and meta.pdf (version,
#                              encryption, permissions, form, signatures); an HTML page's title and meta tags (note 2026-48-48)
#__version__ = '2026.48.4'    # the worker's report as a document, sent at check-in (v_report) and again when it changes; reads
#                              with why, loaded readers (standard 2026-48-37); a known container with parts_unread opened again
#                              in a run with classify (note 2026-48-39); document properties in meta.doc, meta.labels and
#                              meta.custom; customer files opened with O_NOATIME (note 2026-48-45); US spelling (note 2026-48-44)
#__version__ = '2026.48.3'    # against db 2026-48-02 as built (note 2026-48-17): the {held, known} lookup, became_skipped_parts,
#                              10,000 objects and 50,000 parts a call, part and meta limits; folders checked again until usable
#                              (note 2026-48-22); the shared health sentences (note 2026-48-23); deploy/ds_scan_worker.example.yml
#__version__ = '2026.48.2'    # the start-up report (architect note 2026-48-20): what the container was given, before the
#                              settings are checked; settings_invalid names the path it looked at
#__version__ = '2026.48.1'    # first V2 build: directory and postgres through ds_connect_lib; txt, csv, json, xml, html,
#                              pdf (behind one function), docx, pptx, xlsx, xls, zip at any depth; fingerprints and the
#                              known-content skip; parts; working files; the standard's driver

import asyncio
import base64
import binascii
import codecs
import collections
import contextlib
import contextvars
import csv
import datetime as dt
import hashlib
import io
import json
import logging
import math
import mmap
import os
import random
import re
import shutil
import stat
import struct
import sys
import threading
import time
import unicodedata
import urllib.parse
import uuid
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

import ds_connect_lib

# ===========================================================================
# 1. VERSIONS, SETTINGS, LOGGING, CATALOGS
# ===========================================================================
VERSION = "2026.49.7"
WORKER_TYPE = "scan"
STAGE = "scan"
STANDARD = "worker-core-standard 2026-48-37, with the changes of 2026-49-105, 2026-49-187, 2026-49-222 and 2026-49-342"
STANDARD_EDITION = "2026-49-342"

# what this worker can read, by data source type; the capabilities are these, less any whose driver
# the image lacks (ds_connect_lib.types()) or, for directory, when no file roots are set
DRIVE_TYPES = ("sharepoint", "onedrive")   # files of Microsoft's cloud (section 7.4)
MAIL_TYPES = ("msoutlook",)                # its mailboxes (section 7.5)
SCAN_SOURCE_TYPES = ("directory", "postgres") + DRIVE_TYPES + MAIL_TYPES
CLOUD_LIBRARY = (2026, 53, 1)              # the connection library that knows which of Microsoft's clouds a tenant is in

# timers (seconds). The standard's numbers; the tests shorten them by setting these attributes
HEARTBEAT_SEC = 30.0
RENEW_SEC = 30.0
HANDIN_OBJECTS = 500               # a hand-in at 500 objects (or 50,000 contained objects) or ...
BATCH_SEC = 10.0                   # ... 10 seconds after the last one, whichever comes first (note 2026-49-180 §4: fixed, not a setting)
BATCH_OBJECTS = 10000              # the most objects in one call (db 2026-48-02); what waits for the hand-in stays under twice this
HANDIN_CHECK_SEC = 1.0             # how often the hand-in's clock looks, whatever the readers are doing
ANNOUNCE_AFTER_SEC = 10.0          # an object still in hand this long is announced (note 2026-49-169 §4, case 4)
IN_HAND_REPORT_SEC = 60.0          # an object in hand this long is named in the renewal's in_hand (note 2026-49-163 §3.2)
IN_HAND_MAX = 16                   # at most as many as the worker has readers (note 2026-49-176 §2), the longest held first
IN_HAND_CONTRACT = (2026, 48, 60, 30)   # the edition whose check-in says it keeps in_hand; before it, in_hand is tried once
LOOKUP_AHEAD = 64                  # objects fingerprinted ahead of their reading, so their known-content lookups go together
LOOKUP_LINGER_SEC = 0.05           # a lookup waits at most this long for others to go with it
HANDIN_TIMEOUTS_ALLOWED = 3        # the same hand-in timing out this many times running sets the queue aside (note 2026-49-117)
STOP_RELEASE_MARGIN_SEC = 2.0      # what a stop keeps of its 10 s, after a hand-in, for the renewal and the release
STOP_LIMIT_SEC = 10.0              # scan's stop limit (architect note 2026-48-10 §3)
SIGTERM_LIMIT_SEC = 30.0           # the standard's SIGTERM allowance
RECONNECT_MAX_SEC = 30.0
CONTRACT_RECHECK_SEC = 60.0
PAGE_LIMIT = 500                   # objects read from the queue per call
PARTS_PER_CALL = 50000             # parts in all in one call (db 2026-48-02); an object's parts beyond go over several calls (parts_final)
INNER_PATH_MAX = 1000              # a part's inner_path, characters (db 2026-48-02)
PART_NAME_MAX = 400                # a part's name, characters (db 2026-48-02)
META_DB_TYPES_MAX = 8000           # bytes of a table's meta.db_types before the list is cut
TABLE_PART_ROWS = 50000            # rows per working-file part
TEXT_PART_CHARS = 64 * 1024 * 1024 # a text part is also cut at this many characters
TABLE_FETCH_ROWS = 5000            # rows per fetch on a server-side cursor
DRIVE_CHUNK = 1024 * 1024          # a drive's file comes in pieces of this, and a stop is looked for between them
DRIVE_MEMORY_BYTES = 1024 * 1024   # a drive's file up to this is held in memory until it is read; a larger one on disk
DRIVE_AHEAD_BYTES = 1024 * 1024 * 1024   # what is downloaded and not read yet, at most (one file larger than this goes alone)
DRIVE_SLOW_DOWNS_MAX = 30          # answers to slow down with none between them that wasn't: the queue goes back for a retry
SOURCE_WAIT_SHOWN_SEC = 5.0        # a wait the data source asked for, longer than this, shows in the worker's health
DRIVE_FAULTS = ("service_error", "no_reply", "no_answer", "unexpected", "refused")     # the library's codes of a fault that may pass
DRIVE_FAULTS_MAX = 3               # a call that failed in passing is asked again this often ...
DRIVE_FAULT_WAIT_SEC = 1.0         # ... after 1, 3 and 9 seconds
DRIVE_AGAIN_MAX = 5                # a download that breaks off is taken up again this often
DRIVE_UNREACHED_MAX = 10           # files running whose content can't be reached: the queue goes back for a retry
MAIL_AT_ONCE = 4                   # questions one mailbox takes at a time from one application (Microsoft's limit)
MAIL_BATCH = 50                    # messages asked for in one question
MAIL_GOOD_ANSWERS = 200            # good answers after which a mailbox that asked to slow down is asked one more at once
MAIL_BATCHES_AHEAD = 3             # batches past the one being read that a waiting thread may ask for
MAIL_ANSWER_MAX = 256 * 1024 * 1024    # one answer's size, at most
OBJECT_PARTS_MAX = 200000          # an object's contained objects, at every depth: the database's cap (note 2026-49-210 §3.2)
SOURCE_BANDS_MS = (10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000)   # eleven bands: under each of these, and longer
SOURCE_CONTRACT = (2026, 48, 60, 31)   # the edition that takes `source` in the renewal's progress (note 2026-49-210 §3.1)
CLOUD_CONTRACT = (2026, 48, 60, 41)    # the edition with the types of Microsoft's cloud: `content_tag`, and `link_only`
ANNOUNCE_BYTES = 64 * 1024 * 1024  # an object this large is announced before it is read (contract 2026.48.60.25)
WORK_SPACE_RECHECK_SEC = 15.0
STALE_RUN_FOLDER_DAYS = 7
CHUNK = 4 * 1024 * 1024
HEAD = 8192

_MB = 1024 * 1024

# The functions this worker calls, with the parameters it sends (contract 2026.48.60.25), in two parts (standard
# 2026-49-105 §3): the base, enough to check in and be seen, and the job. The worker checks in as soon as the base
# holds; while the job doesn't, it says so in its heartbeat and asks for no work.
CONTRACT_BASE = {
    "sys_post_worker_checkin": ("v_worker_type", "v_worker_name", "v_worker_version", "v_address", "v_port", "v_capabilities", "v_report"),
    "sys_post_worker_heartbeat": ("v_worker_id", "v_status", "v_health"),
}
CONTRACT_JOB = {
    "sys_post_worker_report": ("v_worker_id", "v_report"),
    "sys_get_partitions_held": ("v_worker_id",),
    "sys_post_partition_claim_next": ("v_worker_id",),
    "sys_post_partition_renew": ("v_run_id", "v_stage", "v_partition_id", "v_worker_id", "v_attempt", "v_progress", "v_checkpoint"),
    "sys_post_partition_complete": ("v_run_id", "v_stage", "v_partition_id", "v_worker_id", "v_attempt", "v_summary"),
    "sys_post_partition_release": ("v_run_id", "v_stage", "v_partition_id", "v_worker_id", "v_attempt", "v_outcome", "v_code",
                                   "v_params", "v_text"),
    "sys_get_partition_objects": ("v_run_id", "v_stage", "v_partition_id", "v_worker_id", "v_attempt", "v_after", "v_limit"),
    "sys_get_data_source_connection": ("v_data_source_id",),
    "sys_post_scan_batch": ("v_run_id", "v_partition_id", "v_worker_id", "v_attempt", "v_objects"),
    "sys_get_known_content": ("v_run_id", "v_partition_id", "v_worker_id", "v_attempt", "v_sha256"),
    "sys_post_object_start": ("v_run_id", "v_stage", "v_partition_id", "v_worker_id", "v_attempt", "v_location_id", "v_alone"),
    "sys_post_object_lost": ("v_run_id", "v_stage", "v_partition_id", "v_worker_id", "v_attempt", "v_location_id", "v_kind"),
}
CONTRACT = dict(CONTRACT_BASE, **CONTRACT_JOB)
# Called where the database has them, never required (standard 2026-49-187 §1.3): checked with the contract, skipped where absent.
CONTRACT_OPTIONAL = {
    "sys_post_release_notes": ("v_worker_id", "v_hash", "v_notes"),
}
# An argument sent where the function has it (standard 2026-49-342 §1.2 and §1.3): the worker's group.
CONTRACT_GROUP = ("sys_post_worker_checkin", "sys_post_partition_claim_next")

# the SQL type of every parameter sent, so each call is unambiguous
PARAM_TYPES = {
    "v_worker_type": "text", "v_worker_name": "text", "v_worker_version": "text", "v_address": "text", "v_port": "integer",
    "v_capabilities": "jsonb", "v_worker_id": "bigint", "v_status": "text", "v_health": "jsonb", "v_run_id": "bigint",
    "v_stage": "text", "v_partition_id": "integer", "v_attempt": "integer", "v_progress": "jsonb", "v_checkpoint": "jsonb",
    "v_summary": "jsonb", "v_outcome": "text", "v_code": "text", "v_params": "jsonb", "v_text": "text", "v_after": "bigint",
    "v_limit": "integer", "v_data_source_id": "bigint", "v_objects": "jsonb", "v_sha256": "text[]", "v_report": "jsonb",
    "v_location_id": "bigint", "v_alone": "boolean", "v_kind": "text", "v_hash": "text", "v_notes": "jsonb",
    "v_worker_group": "text",
}


class SettingsError(Exception):
    """A setting that can't be used: the process stops before it serves anything (exit code 2)."""

    def __init__(self, variable, problem, path=None):
        super().__init__(variable + ": " + problem)
        self.variable = variable
        self.problem = problem
        self.path = path            # the file or folder looked at, when the problem is one


def _read_secret_file(path):
    """A secret file's value: a JSON object keyed by the secret's own name (the platform's convention),
    or the file's text as it is."""
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    name = os.path.basename(path)
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and name in parsed:
            return str(parsed[name])
    except (ValueError, TypeError):
        pass
    return text.rstrip("\r\n")


def worker_group(env):
    """DS_WORKER_GROUP as it is sent, or None where it isn't set (standard 2026-49-342 §1.1). The first group's key is the
    database's to give: this code never names it."""
    key = (env.get("DS_WORKER_GROUP") or "").strip().lower()
    if key and not re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", key):
        raise SettingsError("DS_WORKER_GROUP", "must be 1 to 40 letters, digits, hyphens or underscores, a letter first")
    return key or None


class Settings(object):
    """Every setting, read once at start from the environment. A value that can't be used raises
    SettingsError naming the variable."""

    def __init__(self, env=None):
        env = os.environ if env is None else env
        self._env = env

        self.service = (env.get("DS_SERVICE") or "").strip()
        if not self.service:
            raise SettingsError("DS_SERVICE", "is required")
        if not re.match(r"^[A-Za-z0-9_.-]{1,60}$", self.service):
            raise SettingsError("DS_SERVICE", "must be 1 to 60 letters, digits, dots, dashes or underscores")
        # one port (standard 2026-49-105 §1): listened on inside the container and given at check-in
        self.port = self._int("DS_SERVICE_EXTERNAL_PORT", 5540, 1, 65535)
        self.external_host = (env.get("DS_SERVICE_EXTERNAL_HOST") or self.service).strip()
        self.worker_group = worker_group(env)

        self.secrets_dir = (env.get("DS_SECRETS_DIR") or "/run/secrets").rstrip("/") or "/"
        self.db_host = self._db_value("DS_DB_HOST", "repository_host", None)
        if not self.db_host:
            raise SettingsError("DS_DB_HOST", "is required when the secret repository_host isn't mounted")
        self.db_port = self._int_value(self._db_value("DS_DB_PORT", "repository_port", "5432"), "DS_DB_PORT", 1, 65535)
        self.db_name = self._db_value("DS_DB_NAME", "repository_name", "data_sentinel")
        self.db_user = self._db_value("DS_DB_USER", "repository_username", "sentinel_worker")
        self.db_password_file = (env.get("DS_DB_PASSWORD_FILE") or self.secrets_dir + "/sentinel_worker_password").strip()
        state = file_state(self.db_password_file)
        if state == "cannot_tell":
            raise SettingsError("DS_DB_PASSWORD_FILE", "its folder can't be looked into by this user", self.db_password_file)
        if state == "not_found":
            raise SettingsError("DS_DB_PASSWORD_FILE", "no file at that path", self.db_password_file)
        if state == "found_unreadable":
            raise SettingsError("DS_DB_PASSWORD_FILE", "the file can't be read by this user", self.db_password_file)

        self.poll_sec = self._int("DS_POLL_SEC", 5, 1, 20)
        self.log_dir = (env.get("DS_LOG_DIR") or "/mnt/logs").strip()
        self.log_run_days = self._int("DS_LOG_RUN_DAYS", 30, 0, 3650)   # standard 2026-49-222 §1.5: 0 keeps them
        self.log_level = (env.get("DS_LOG_LEVEL") or "info").strip().lower()
        if self.log_level not in ("debug", "info", "warning", "error"):
            raise SettingsError("DS_LOG_LEVEL", "must be debug, info, warning or error")

        # the settings passed to the connection library (standard 2026-48-11 §4)
        roots = [r.strip() for r in (env.get("DS_FILE_ROOTS") or "").split(":") if r.strip()]
        for r in roots:
            if not os.path.isabs(r):
                raise SettingsError("DS_FILE_ROOTS", "every root must be an absolute path", r)
        self.file_roots = roots
        self.ca_bundle = (env.get("DS_CA_BUNDLE") or "").strip() or None
        if self.ca_bundle and file_state(self.ca_bundle) != "found":
            raise SettingsError("DS_CA_BUNDLE", "no readable file at that path", self.ca_bundle)
        self.https_proxy = (env.get("HTTPS_PROXY") or env.get("https_proxy") or "").strip() or None
        self.no_proxy = (env.get("NO_PROXY") or env.get("no_proxy") or "").strip() or None

        self.work_dir = self._abs("DS_WORK_DIR", "/mnt/datasets")
        self.scan_tmp = self._abs("DS_SCAN_TMP", "/mnt/scan_tmp")
        self.threads = self._int("DS_SCAN_THREADS", 2, 1, 16)
        self.downloads = self._int("DS_SCAN_DOWNLOADS", 4, 1, 16)      # files of a SharePoint or OneDrive downloaded at once
        self.memory_mb = self._int("DS_SCAN_MEMORY_MB", 8, 1, 1024)
        # the fast ways (note 2026-49-180): on unless set off; what either can't read exactly goes the present way
        self.fast_delimited = self._switch("DS_SCAN_FAST_DELIMITED", True)
        self.compiled_walk = self._switch("DS_SCAN_COMPILED_WALK", True)

        # the limits (architect note 2026-48-10, ruling 13)
        self.archive_max_depth = self._int("DS_ARCHIVE_MAX_DEPTH", 8, 1, 64)
        self.archive_max_mb = self._int("DS_ARCHIVE_MAX_MB", 20480, 1, 10 ** 8)
        self.archive_entry_max_mb = self._int("DS_ARCHIVE_ENTRY_MAX_MB", 4096, 1, 10 ** 8)
        self.archive_max_entries = self._int("DS_ARCHIVE_MAX_ENTRIES", 200000, 1, 10 ** 8)
        self.archive_max_ratio = self._int("DS_ARCHIVE_MAX_RATIO", 200, 2, 10 ** 6)
        self.archive_ratio_min_mb = self._int("DS_ARCHIVE_RATIO_MIN_MB", 1, 0, 10 ** 6)
        self.scan_tmp_max_mb = self._int("DS_SCAN_TMP_MAX_MB", 51200, 1, 10 ** 9)
        self.object_max_mb = self._int("DS_OBJECT_MAX_MB", 51200, 1, 10 ** 9)
        self.work_min_free_mb = self._int("DS_WORK_MIN_FREE_MB", 2048, 0, 10 ** 9)

    # -- helpers
    def _switch(self, name, default):
        raw = self._env.get(name)
        if raw is None or str(raw).strip() == "":
            return default
        v = str(raw).strip().lower()
        if v in ("on", "true", "1", "yes"):
            return True
        if v in ("off", "false", "0", "no"):
            return False
        raise SettingsError(name, "must be on or off")

    def _int(self, name, default, lo, hi):
        raw = self._env.get(name)
        if raw is None or str(raw).strip() == "":
            return default
        return self._int_value(raw, name, lo, hi)

    @staticmethod
    def _int_value(raw, name, lo, hi):
        try:
            value = int(str(raw).strip())
        except (TypeError, ValueError):
            raise SettingsError(name, "must be a whole number")
        if value < lo or value > hi:
            raise SettingsError(name, "must be from %d to %d" % (lo, hi))
        return value

    def _abs(self, name, default):
        value = (self._env.get(name) or default).strip()
        if not os.path.isabs(value):
            raise SettingsError(name, "must be an absolute path", value)
        return value.rstrip("/") or "/"

    def _db_value(self, env_name, secret_name, default):
        value = (self._env.get(env_name) or "").strip()
        if value:
            return value
        path = self.secrets_dir + "/" + secret_name
        state = file_state(path)
        if state == "cannot_tell":
            raise SettingsError(env_name, "the secrets folder can't be looked into by this user", self.secrets_dir)
        if state == "found_unreadable":
            raise SettingsError(env_name, "the secret file " + secret_name + " can't be read by this user", path)
        if state == "found":
            try:
                value = _read_secret_file(path).strip()
            except (OSError, UnicodeError):
                raise SettingsError(env_name, "the secret file " + secret_name + " can't be read", path)
            if value:
                return value
        return default

    def read_password(self):
        """The database password, read at every connect so a rotated secret is picked up."""
        return _read_secret_file(self.db_password_file)

    def proxy(self):
        if not self.https_proxy:
            return None
        out = {"https": self.https_proxy}
        if self.no_proxy:
            out["no_proxy"] = self.no_proxy
        return out

    def summary(self):
        """The start line's settings: no secret and no connection value beyond the host."""
        return {"service": self.service, "port": self.port, "poll_sec": self.poll_sec, "file_roots": len(self.file_roots),
                "ca_bundle": bool(self.ca_bundle), "proxy": bool(self.https_proxy), "work_dir": self.work_dir,
                "scan_tmp": self.scan_tmp, "threads": self.threads, "memory_mb": self.memory_mb,
                "fast_delimited": self.fast_delimited, "compiled_walk": self.compiled_walk,
                "archive_max_depth": self.archive_max_depth, "archive_max_mb": self.archive_max_mb,
                "archive_entry_max_mb": self.archive_entry_max_mb, "archive_max_entries": self.archive_max_entries,
                "archive_max_ratio": self.archive_max_ratio, "archive_ratio_min_mb": self.archive_ratio_min_mb,
                "scan_tmp_max_mb": self.scan_tmp_max_mb, "object_max_mb": self.object_max_mb,
                "work_min_free_mb": self.work_min_free_mb, "log_level": self.log_level, "log_run_days": self.log_run_days}


def _contract_numbers(text):
    """The check-in's contract as four numbers, or None where the answer names none (a database before db 2026-48-31)."""
    try:
        parts = tuple(int(x) for x in str(text).strip().split("."))
    except (TypeError, ValueError):
        return None
    return parts if len(parts) == 4 else None


def release_notes_file(path=None):
    """release_notes.json beside the code (standard 2026-49-187 §1.1): (document, sha256 of its bytes in lower-case
    hexadecimal), or (None, None) when it can't be read."""
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "release_notes.json")
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        return json.loads(data.decode("utf-8")), hashlib.sha256(data).hexdigest()
    except (OSError, ValueError):
        return None, None


def file_state(path):
    """found, not_found, found_unreadable, or cannot_tell (its folder can't be looked into). Opens the
    file to know whether it can be read; never reads it."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return "not_found"
    except NotADirectoryError:
        return "not_found"
    except PermissionError:
        return "cannot_tell"
    except OSError:
        return "not_found"
    if not stat.S_ISREG(st.st_mode):
        return "not_found"
    try:
        with open(path, "rb"):
            pass
    except PermissionError:
        return "found_unreadable"
    except OSError:
        return "found_unreadable"
    return "found"


# ---------------------------------------------------------------------------
# 1.1 the start-up report (architect note 2026-48-20): what the container was given, and what it wasn't
#   SETTINGS_SPEC is this worker's; startup_report() has nothing of scan in it, for the standard's next edition.
#   Kinds: value (shown), connection (set or not set, never the value), path (a file, shown), dir_write (a folder
#   the worker writes, shown and checked), dirs_read (folders separated by colons, shown, each checked for reading).
#   The default is what is shown when the variable isn't set: a text, a function of the environment, or None.
# ---------------------------------------------------------------------------
SECRET_FILES = ("repository_host", "repository_port", "repository_name", "repository_username", "sentinel_worker_password")
REQUIRED_SETTINGS = ("DS_SERVICE",)
SETTINGS_SPEC = (
    ("DS_SERVICE", "value", None),
    ("DS_SERVICE_EXTERNAL_HOST", "connection", "the service's name"),
    ("DS_SERVICE_EXTERNAL_PORT", "value", "5540"),
    ("DS_WORKER_GROUP", "value", None),
    ("DS_SECRETS_DIR", "path", "/run/secrets"),
    ("DS_DB_HOST", "connection", "the secret file repository_host"),
    ("DS_DB_PORT", "connection", "the secret file repository_port, else the standard's"),
    ("DS_DB_NAME", "connection", "the secret file repository_name, else the standard's"),
    ("DS_DB_USER", "connection", "the secret file repository_username, else the standard's"),
    ("DS_DB_PASSWORD_FILE", "path", lambda env: ((env.get("DS_SECRETS_DIR") or "/run/secrets").rstrip("/") or "") + "/sentinel_worker_password"),
    ("DS_POLL_SEC", "value", "5"),
    ("DS_LOG_DIR", "dir_write", "/mnt/logs"),
    ("DS_LOG_RUN_DAYS", "value", "30"),
    ("DS_LOG_LEVEL", "value", "info"),
    ("DS_FILE_ROOTS", "dirs_read", None),
    ("DS_CA_BUNDLE", "path", None),
    ("HTTPS_PROXY", "connection", None, ("https_proxy",)),
    ("NO_PROXY", "connection", None, ("no_proxy",)),
    ("DS_WORK_DIR", "dir_write", "/mnt/datasets"),
    ("DS_SCAN_TMP", "dir_write", "/mnt/scan_tmp"),
    ("DS_SCAN_THREADS", "value", "2"),
    ("DS_SCAN_DOWNLOADS", "value", "4"),
    ("DS_SCAN_MEMORY_MB", "value", "8"),
    ("DS_SCAN_FAST_DELIMITED", "value", "on"),
    ("DS_SCAN_COMPILED_WALK", "value", "on"),
    ("DS_ARCHIVE_MAX_DEPTH", "value", "8"),
    ("DS_ARCHIVE_MAX_MB", "value", "20480"),
    ("DS_ARCHIVE_ENTRY_MAX_MB", "value", "4096"),
    ("DS_ARCHIVE_MAX_ENTRIES", "value", "200000"),
    ("DS_ARCHIVE_MAX_RATIO", "value", "200"),
    ("DS_ARCHIVE_RATIO_MIN_MB", "value", "1"),
    ("DS_SCAN_TMP_MAX_MB", "value", "51200"),
    ("DS_OBJECT_MAX_MB", "value", "51200"),
    ("DS_WORK_MIN_FREE_MB", "value", "2048"),
)


def worker_report(title, settings_spec, secret_files, env=None, required=(), reads=None, loaded=None, standard=None, mode=None):
    """The worker's report (standard 2026-48-37 §18): what the container was given and what the worker can do,
    as (document, lines). The document is what the check-in's v_report carries; the lines are the log's, from
    the same facts, so the two never disagree. Nothing in it is a password, a key, a connection value or
    anything read from a customer's data. Standard names it relies on: DS_SERVICE, DS_LOG_DIR,
    DS_SECRETS_DIR, DS_DB_PASSWORD_FILE. reads and loaded are the worker's own lists, given as data."""
    import json as _json
    import os as _os
    import platform as _platform
    import stat as _stat

    env = _os.environ if env is None else env

    def q(value):
        text = str(value)
        if len(text) > 500:
            text = text[:500] + "..."
        if text == "" or any(ch in text for ch in ' \t|="\\') or not text.isprintable():
            return _json.dumps(text, ensure_ascii=False)
        return text

    def line(level, event, **fields):
        lines.append((level, event + "".join(" %s=%s" % (k, q(v)) for k, v in fields.items())))

    def state_of(path):
        try:
            st = _os.stat(path)
        except PermissionError:
            return "cannot_tell"
        except OSError:
            return "not_found"
        if not _stat.S_ISREG(st.st_mode):
            return "not_found"
        try:
            with open(path, "rb"):
                pass
        except OSError:
            return "found_unreadable"
        return "found"

    def folder(path, mode_):
        try:
            st = _os.stat(path)
        except PermissionError:
            return "cannot_tell", "no"
        except OSError:
            return "no", "no"
        if not _stat.S_ISDIR(st.st_mode):
            return "not_a_folder", "no"
        ok = _os.access(path, (_os.W_OK | _os.X_OK) if mode_ == "write" else (_os.R_OK | _os.X_OK))
        return "yes", "yes" if ok else "no"

    def raw(name, aliases=()):
        for n in (name,) + tuple(aliases):
            v = env.get(n)
            if v is not None and str(v).strip() != "":
                return str(v).strip()
        return None

    doc_state = {"found": "found", "not_found": "not_found", "found_unreadable": "unreadable", "cannot_tell": "unreadable"}
    machine = _platform.machine().lower()
    lines = []
    doc = {"standard": standard, "build": {"worker": title.get("version"), "connect": title.get("connect"), "python": title.get("python"),
                                           "platform": "linux/" + {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine),
                                           "uid": _os.getuid(), "gid": _os.getgid()},
           "mode": mode, "settings": [], "secrets": [], "folders": [], "reads": list(reads or []), "loaded": list(loaded or []),
           "unknown_settings": []}
    line("INFO", "startup_report", **title)
    # 1. who it runs as
    line("INFO", "startup_user", uid=_os.getuid(), gid=_os.getgid())
    # 2. every setting the worker knows, in a fixed order
    folders = []
    known = set()
    for item in settings_spec:
        name, kind, default = item[0], item[1], item[2]
        aliases = tuple(item[3]) if len(item) > 3 else ()
        known.add(name)
        known.update(a for a in aliases if a.startswith("DS_"))
        value = raw(name, aliases)
        is_set = value is not None
        if not is_set:
            default = default(env) if callable(default) else default
        source = "set" if is_set else ("missing" if name in required else "default")
        if kind == "connection":
            doc["settings"].append({"name": name, "value": None, "from": source, "hidden": True})
            if is_set:
                line("INFO", "startup_setting", name=name, state="set")
            elif default is None:
                line("INFO", "startup_setting", name=name, state="not_set")
            else:
                line("INFO", "startup_setting", name=name, state="not_set", default=default)
            continue
        shown = value if is_set else (default if default is not None else "none")
        doc["settings"].append({"name": name, "value": value if is_set else default, "from": source})
        line("INFO", "startup_setting", name=name, state="set" if is_set else "not_set", value=shown)
        if kind == "dir_write":
            folders.append((name, value or default, "write"))
        elif kind == "dirs_read" and (value or default):
            for path in [x.strip() for x in str(value or default).split(":") if x.strip()]:
                folders.append((name, path, "read"))
    # 3. the secrets folder
    secrets_dir = (raw("DS_SECRETS_DIR") or "/run/secrets").rstrip("/") or "/"
    exists, _w = folder(secrets_dir, "read")
    can_look = "no"
    if exists == "yes":
        try:
            _os.listdir(secrets_dir)
            can_look = "yes"
        except OSError:
            can_look = "no"
    doc["secrets_folder"] = {"path": secrets_dir, "exists": exists == "yes", "can_look_in": can_look == "yes"}
    line("INFO", "startup_secrets_folder", path=secrets_dir, exists=exists, can_look_in=can_look)
    # 4. each secret file the worker looks for: the state only
    for name in secret_files:
        st = state_of(_os.path.join(secrets_dir, name))
        doc["secrets"].append({"name": name, "state": doc_state[st]})
        line("INFO" if st == "found" else "WARNING", "startup_secret_file", name=name, state=st)
    # 5. the password file in use
    pw = raw("DS_DB_PASSWORD_FILE") or (secrets_dir.rstrip("/") + "/sentinel_worker_password")
    st = state_of(pw)
    doc["password_file"] = {"path": pw, "state": doc_state[st]}
    line("INFO" if st == "found" else "WARNING", "startup_password_file", path=pw, state=st)
    # 6. each folder it needs
    for name, path, mode_ in folders:
        exists, ok = folder(path, mode_)
        doc["folders"].append({"setting": name, "path": path, "needs": mode_, "exists": exists == "yes", "usable": exists == "yes" and ok == "yes"})
        fields = {"setting": name, "path": path, "exists": exists}
        fields["writable" if mode_ == "write" else "readable"] = ok
        line("INFO" if (exists == "yes" and ok == "yes") else "WARNING", "startup_folder", **fields)
    # what it can read, and what it loaded (the worker's own lists)
    for r in doc["reads"]:
        fields = {"type": r.get("type"), "offered": "yes" if r.get("offered") else "no"}
        if r.get("why"):
            fields["why"] = r["why"]
        line("INFO" if r.get("offered") else "WARNING", "startup_reads", **fields)
    for item in doc["loaded"]:
        fields = {"kind": item.get("kind"), "name": item.get("name")}
        if item.get("version"):
            fields["version"] = item["version"]
        fields["ok"] = "yes" if item.get("ok") else "no"
        if item.get("why"):
            fields["why"] = item["why"]
        line("INFO", "startup_loaded", **fields)
    # 7. DS_ variables this worker doesn't know: names only
    for name in sorted(k for k in env if k.startswith("DS_") and k not in known):
        doc["unknown_settings"].append(name)
        line("WARNING", "startup_unknown_variable", name=name)
    return doc, lines


def startup_report(title, settings_spec, secret_files, check, env=None, required=(), reads_fn=None, loaded_fn=None, standard=None):
    """Writes the worker's report before the settings are checked, then runs check(): settings_ok, or
    settings_invalid with the variable, the problem and the path looked at. One line per item, in the log's
    format, to stdout and to <DS_LOG_DIR>/<DS_SERVICE>.log when that folder can be used. Returns check()'s
    result, or None when the settings can't be used (the caller exits 2)."""
    import logging as _logging
    import os as _os
    import re as _re
    import sys as _sys

    env = _os.environ if env is None else env
    try:
        reads = reads_fn(env) if reads_fn else None
    except Exception:
        reads = None
    try:
        loaded = loaded_fn() if loaded_fn else None
    except Exception:
        loaded = None
    _doc, lines = worker_report(title, settings_spec, secret_files, env=env, required=required, reads=reads, loaded=loaded, standard=standard)

    logger = _logging.getLogger("startup_report")
    logger.propagate = False
    logger.setLevel(_logging.INFO)
    for h in list(logger.handlers):
        logger.removeHandler(h)
    fmt = _logging.Formatter("%(asctime)s|%(levelname)s|%(message)s")
    handlers = [_logging.StreamHandler(_sys.stdout)]
    service = (env.get("DS_SERVICE") or "").strip()
    log_dir = (env.get("DS_LOG_DIR") or "").strip() or "/mnt/logs"
    log_file = None
    if _re.match(r"^[A-Za-z0-9_.-]{1,60}$", service) and _os.path.isdir(log_dir) and _os.access(log_dir, _os.W_OK | _os.X_OK):
        try:
            log_file = _logging.FileHandler(_os.path.join(log_dir, service + ".log"), mode="a", encoding="utf-8")
            handlers.append(log_file)
        except OSError:
            log_file = None
    for h in handlers:
        h.setFormatter(fmt)
        logger.addHandler(h)
    levels = {"INFO": _logging.INFO, "WARNING": _logging.WARNING, "ERROR": _logging.ERROR}
    try:
        for level, message in lines:
            logger.log(levels[level], message)
        try:
            result = check()
        except Exception as e:
            fields = {"variable": getattr(e, "variable", "-"), "problem": str(getattr(e, "problem", type(e).__name__)).replace(" ", "_")}
            text = "settings_invalid" + "".join(" %s=%s" % (k, v) for k, v in fields.items())
            if getattr(e, "path", None):
                text += " path=" + (e.path if (e.path and " " not in e.path and "|" not in e.path) else '"%s"' % e.path)
            logger.error(text)
            return None
        logger.info("settings_ok")
        return result
    finally:
        for h in handlers:
            try:
                h.flush()
            except Exception:
                pass
            logger.removeHandler(h)
        if log_file is not None:
            log_file.close()


log = logging.getLogger("ds_scan")
LOG_FORMAT = "%(asctime)s|%(levelname)s|%(message)s"


# ---------------------------------------------------------------------------
# A worker's log is broken by run (standard 2026-49-222 §1): a queue's lines go to its own file,
# <log dir>/run_<run_id>/<service>_queue_<partition_id>.log; the worker's own file keeps what belongs to no run, the
# two lines a queue gives it, and every line at WARNING or above. Stdout gets every line. A line belongs to the queue
# whose context it is written in: the queue's task and its tasks, and the reading threads, which take the context of
# whoever handed them the work (_ContextExecutor).
# ---------------------------------------------------------------------------
_QUEUE_LOG = contextvars.ContextVar("ds_scan_queue_log", default=None)


class QueueLog(object):
    """One queue's file. Opened at the claim, closed at the queue's end; a later attempt adds to it."""

    def __init__(self, settings, run_id, partition_id):
        self.run_id = int(run_id)
        self.partition_id = int(partition_id)
        self.folder = "run_%d" % self.run_id
        self.rel = "%s/%s_queue_%d.log" % (self.folder, settings.service, self.partition_id)
        self.path = os.path.join(settings.log_dir, self.folder, "%s_queue_%d.log" % (settings.service, self.partition_id))
        self.lock = threading.Lock()
        self.fh = None

    def open(self):
        """Raises OSError, with the step that failed in its .step: create (the run's folder) or open (the file)."""
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
        except OSError as e:
            e.step = "create"
            raise
        try:
            self.fh = open(self.path, "a", encoding="utf-8")
        except OSError as e:
            e.step = "open"
            raise

    def write(self, text):
        with self.lock:
            if self.fh is not None:
                self.fh.write(text + "\n")
                self.fh.flush()

    def close(self):
        with self.lock:
            if self.fh is not None:
                try:
                    self.fh.close()
                finally:
                    self.fh = None


class _QueueLogHandler(logging.Handler):
    """Writes a line to the file of the queue it is written for, if any."""

    def emit(self, record):
        ql = _QUEUE_LOG.get()
        if ql is None:
            return
        try:
            ql.write(self.format(record))
        except Exception:
            pass


class _OwnLogFilter(logging.Filter):
    """The worker's own file: what belongs to no queue, and any line at WARNING or above."""

    def filter(self, record):
        return _QUEUE_LOG.get() is None or record.levelno >= logging.WARNING


class _ContextExecutor(ThreadPoolExecutor):
    """A reading thread works in the context of the queue that gave it the work, so its lines go to that queue's file."""

    def submit(self, fn, *args, **kwargs):
        return super().submit(contextvars.copy_context().run, fn, *args, **kwargs)


def remove_old_run_logs(settings, now=None):
    """Standard 2026-49-222 §1.5: this worker's own run files older than DS_LOG_RUN_DAYS, and a run's folder left empty.
    Never a file it didn't write (another worker's, by its name). Returns how many files went."""
    days = settings.log_run_days
    if not days or not settings.log_dir or not os.path.isdir(settings.log_dir):
        return 0
    limit = (now if now is not None else time.time()) - days * 86400
    mine = re.compile(r"^%s_queue_\d+\.log$" % re.escape(settings.service))
    removed = 0
    try:
        names = os.listdir(settings.log_dir)
    except OSError:
        return 0
    for name in names:
        folder = os.path.join(settings.log_dir, name)
        if not re.match(r"^run_\d+$", name) or not os.path.isdir(folder):
            continue
        try:
            for f in os.listdir(folder):
                p = os.path.join(folder, f)
                if mine.match(f) and os.path.isfile(p) and os.stat(p).st_mtime < limit:
                    os.remove(p)
                    removed += 1
            if not os.listdir(folder):
                os.rmdir(folder)
        except OSError:
            continue
    return removed


def setup_logging(settings):
    """One format, to stdout always and to <log dir>/<service>.log when the folder is there; a queue's lines to its
    run's file (standard 2026-49-222)."""
    level = getattr(logging, settings.log_level.upper(), logging.INFO)
    fmt = logging.Formatter(LOG_FORMAT)
    for h in list(log.handlers):
        log.removeHandler(h)
        try:
            h.close()
        except Exception:
            pass
    out = logging.StreamHandler(sys.stdout)
    out.setFormatter(fmt)
    log.addHandler(out)
    if settings.log_dir and os.path.isdir(settings.log_dir):
        try:
            fh = logging.FileHandler(os.path.join(settings.log_dir, settings.service + ".log"), mode="a", encoding="utf-8")
            fh.setFormatter(fmt)
            fh.addFilter(_OwnLogFilter())
            log.addHandler(fh)
        except OSError:
            pass
    qh = _QueueLogHandler()
    qh.setFormatter(fmt)
    log.addHandler(qh)
    log.setLevel(level)
    log.propagate = False
    # the libraries' own loggers: warnings only, through the same handlers, never a request line
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "quart", "quart.app", "quart.serving", "asyncio", "ds_connect_lib"):
        lg = logging.getLogger(name)
        lg.handlers = list(log.handlers)
        lg.setLevel(logging.WARNING if name != "uvicorn.access" else logging.CRITICAL)
        lg.propagate = False


def _kv_value(v):
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float):
        return ("%.3f" % v).rstrip("0").rstrip(".")
    s = str(v)
    return re.sub(r"[\s|=]+", "_", s)[:120]


def kv(event, **fields):
    """A key=value log line. Only ids, counts, sizes, codes and the worker's own words go in."""
    return event + " " + " ".join(k + "=" + _kv_value(v) for k, v in fields.items())


def where(exc):
    """The exception's class and the function it happened in: never a traceback, never a path."""
    tb = exc.__traceback__
    fn = "?"
    while tb is not None:
        fn = tb.tb_frame.f_code.co_name
        tb = tb.tb_next
    return type(exc).__name__, fn


# ---------------------------------------------------------------------------
# Reasons: a code, its parameters and one sentence (standard §13). The library's codes come from
# ds_connect_lib.message(). Each text: one sentence, no full stop, at most 200 characters.
# ---------------------------------------------------------------------------
REASONS = collections.OrderedDict([
    ("object_unreadable", ("The object couldn't be read: {reason}", ("reason",))),
    ("object_gone", ("The object was no longer there", ())),
    ("unexpected", ("The worker failed unexpectedly: {reason}", ("reason",))),
    ("archive_too_deep", ("The archive is nested more than {limit} levels deep", ("limit",))),
    ("archive_too_large", ("The archive expands to more than {limit_mb} MB", ("limit_mb",))),
    ("archive_too_many_entries", ("The archive holds more than {limit} entries", ("limit",))),
    ("object_too_many_contained", ("The object holds more than {limit} contained objects", ("limit",))),
    ("archive_ratio_exceeded", ("An entry expands to more than {limit} times its compressed size", ("limit",))),
    ("object_too_large", ("The object is larger than the limit of {limit_mb} MB", ("limit_mb",))),
    ("path_outside_root", ("The object's path leads outside the data source's root", ())),
    ("object_encrypted", ("The object is encrypted", ())),
    ("workbook_damaged", ("The workbook is damaged and can't be read. Open it in Excel, let Excel repair it, and save it", ())),
    ("sheet_lost", ("The workbook is damaged and this sheet can't be found in it. Open it in Excel, let Excel repair it, and save it", ())),
    ("object_changed", ("The object changed while it was being read", ())),
    ("scan_tmp_full", ("The worker's temporary folder has no room for this object", ())),
    ("handin_refused", ("The database refused what the worker found for this object: {problem}", ("problem",))),
    ("data_source_unusable", ("The data source can't be used: {problem}", ("problem",))),
])

# health codes (standard §7): one code for one sentence; problems and work alike
HEALTH = collections.OrderedDict([
    # the five every worker has, word for word as every worker sends them (architect note 2026-48-23)
    ("idle", "Idle"),
    ("starting", "The worker is still starting"),
    ("loading", "Loading {what} ({step} of {steps})"),
    ("reconnecting", "The worker is reconnecting to the database"),
    ("stopping", "The worker is stopping"),
    ("contract_missing", "The database is missing functions this worker needs"),
    ("worker_group_not_taken", "This database can't take a worker group yet, so the worker takes no work"),
    # a queue worker's work codes, as the standard has them (§7)
    ("working", "Working on the {stage} stage of run {run_id}"),
    ("waiting_for_work", "Waiting for objects on run {run_id}"),
    ("winding_down", "Finishing up on run {run_id}"),
    # scan's own
    ("waiting_for_space", "Waiting for free space in the working folder on run {run_id}"),
    ("waiting_for_source", "Waiting as long as the data source asked, on run {run_id}"),
    # every worker's, with the same sentence (note 2026-49-117 §3): a folder it needs and can't use
    ("folder_unusable", "The worker can't use the folder set by {setting}: the {step} step failed"),
    ("queue_set_aside", "A queue of run {run_id} was set aside after the database refused it or didn't answer three times"),
])
HEALTH_STANDARD = ("idle", "starting", "loading", "reconnecting", "stopping", "contract_missing", "worker_group_not_taken", "working", "waiting_for_work", "winding_down",
                   "folder_unusable", "queue_set_aside")


def _sentence(text):
    text = re.sub(r"[\r\n\t]+", " ", str(text)).strip()
    while text.endswith("."):
        text = text[:-1].rstrip()
    return text[:200]


def reason(code, **params):
    """{code, params, text} for a reason of this worker or of the connection library."""
    if code in REASONS:
        template, keys = REASONS[code]
        clean = {}
        for k in keys:
            v = params.get(k, "")
            v = re.sub(r"[\x00-\x1f\x7f]+", " ", str(v)).strip()
            if k in ("reason", "problem"):
                v = v.splitlines()[0][:120] if v else ""
            clean[k] = v
        out_params = {k: params[k] for k in keys if k in params}
        for k in ("reason", "problem"):
            if k in out_params:
                out_params[k] = clean[k]
        return {"code": code, "params": out_params, "text": _sentence(template.format(**clean))}
    try:
        text = ds_connect_lib.message(code, params)
    except Exception:
        text = code
    return {"code": code, "params": dict(params), "text": _sentence(text)}


def health_item(code, **params):
    return {"code": code, "params": params, "text": _sentence(HEALTH[code].format(**params))}


# ---------------------------------------------------------------------------
# What goes wrong
# ---------------------------------------------------------------------------
class ScanFail(Exception):
    """One object, or one part, can't be read: it is marked failed with this reason."""

    def __init__(self, code, whole_archive=False, **params):
        super().__init__(code)
        self.code = code
        self.params = params
        self.whole_archive = whole_archive      # an archive-wide limit: the archive being read fails, not just the entry


class Stopped(Exception):
    """A stop reached the reader: the object is left waiting, unread."""


class QueueAbort(Exception):
    """The data source can't be reached: the queue is released as retry with the library's code."""

    def __init__(self, code, params):
        super().__init__(code)
        self.code = code
        self.params = params or {}


class DbAway(Exception):
    """The database is out of reach. kind says how a call was lost (contract 2026.48.60.25, §2.6): call_timeout,
    backend_lost, or crash (57P02, another backend crashed: sent again, never reported)."""

    def __init__(self, cls, kind="backend_lost"):
        super().__init__(cls)
        self.cls = cls
        self.kind = kind


class ContractBroken(Exception):
    """A function is gone or changed (42883, 3F000, 42501, 42P01)."""


class NotService(Exception):
    """The login isn't the workers' (PT403 not_service): the process stops with exit code 1."""


class Refused(Exception):
    """A function refused the call: matched on its HINT, never on its message."""

    def __init__(self, sqlstate, hint, detail):
        super().__init__(hint or sqlstate)
        self.sqlstate = sqlstate
        self.hint = hint
        self.detail = detail


# ===========================================================================
# 2. TEXT RULES (from V1 2025.41.2-.4, unchanged in spirit)
#   A character is never silently deleted: what is removed becomes a space. Real characters are kept.
#   Content is NFC-normalized; identifiers are not.
# ===========================================================================
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_PG_UNSAFE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_unwanted = {i: 32 for i in range(32)}
_unwanted.update({i: 32 for i in range(127, 160)})
_unwanted[10] = 10
_unwanted[13] = 10
_unwanted[9] = 32
_CLEAN_TBL = str.maketrans(_unwanted)
_ASCII_CHANGED_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")    # what clean_text changes in ASCII text (CR too)
MAX_UNIT_CHARS = 20000


def clean_text(text):
    """Content: controls become spaces (LF kept, CRLF and CR become LF, TAB a space), lone surrogates
    become spaces, NFC."""
    if not isinstance(text, str):
        return text
    if text.isascii() and (text.isprintable() or not _ASCII_CHANGED_RE.search(text)):    # nothing it would change: LF is kept
        return text
    if "\r" in text:
        text = text.replace("\r\n", "\n")
    if not text.isascii():
        text = _SURROGATE_RE.sub(" ", text)
        text = unicodedata.normalize("NFC", text)
    return text.translate(_CLEAN_TBL)


def pg_safe_str(s):
    """Identifiers and JSON values: every control character and lone surrogate becomes a space."""
    if not isinstance(s, str):
        return s
    return _PG_UNSAFE_RE.sub(" ", s)


def split_unit(text, max_length=MAX_UNIT_CHARS):
    """One unit (a line, a paragraph, a slide, a page) as rows of at most max_length characters,
    cut at the last line feed, then sentence punctuation, then a space. Line feeds inside are kept."""
    text = clean_text(text).strip()
    if not text:
        return []
    n = len(text)
    if n <= max_length:
        return [text]
    rows = []
    start = 0
    while start < n:
        end = min(start + max_length, n)
        if end == n:
            boundary = n
        else:
            boundary = text.rfind("\n", start, end)
            if boundary <= start:
                best = max(text.rfind(ch, start, end) for ch in (".", "!", "?"))
                boundary = best + 1 if best > start else -1
            if boundary <= start:
                sp = text.rfind(" ", start, end)
                boundary = sp if sp > start else end
        chunk = text[start:boundary].strip()
        if chunk:
            rows.append(chunk)
        start = boundary if boundary > start else start + max_length
    return rows


def decode_bytes(b):
    """Bytes as text without losing a byte: strict UTF-8, else cp1252 with replacement."""
    if b is None:
        return ""
    if isinstance(b, str):
        return b
    try:
        return bytes(b).decode("utf-8")
    except UnicodeDecodeError:
        return bytes(b).decode("cp1252", errors="replace")


def json_safe(obj, depth=0):
    """A value fit for JSONB: controls and surrogates become spaces, NaN and infinities null, anything
    else its text."""
    if depth > 20:
        return None
    if isinstance(obj, dict):
        return {pg_safe_str(str(k)): json_safe(v, depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [json_safe(v, depth + 1) for v in obj]
    if isinstance(obj, str):
        return pg_safe_str(obj)
    if obj is None or isinstance(obj, bool) or isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, (bytes, bytearray)):
        return pg_safe_str(decode_bytes(obj))
    if isinstance(obj, (dt.datetime, dt.date)):
        return obj.isoformat()
    return pg_safe_str(str(obj))


META_TARGET = 15360        # what scan keeps meta under: the database allows 16,384 bytes of JSON text, and its text and Python's can differ by a little


def _meta_bytes(meta):
    return len(json.dumps(meta, ensure_ascii=False).encode("utf-8"))


def cap_meta(meta):
    """meta held under META_TARGET (note 2026-48-45): the custom properties go first, then long values, and
    the short fields of doc and labels last. Whenever anything was cut, meta_cut is true."""
    meta = json_safe(meta or {})
    if _meta_bytes(meta) <= META_TARGET:
        return meta

    def cut(v, n):
        if isinstance(v, str):
            return v[:n]
        if isinstance(v, list):
            return [cut(x, n) for x in v[:50]]
        if isinstance(v, dict):
            return {k: cut(x, n) for k, x in v.items()}
        return v

    meta["meta_cut"] = True
    meta.pop("custom", None)
    if _meta_bytes(meta) <= META_TARGET:
        return meta
    protected = ("doc", "labels", "meta_cut")
    for n in (1000, 200, 60):
        for k in list(meta):
            if k not in protected:
                meta[k] = cut(meta[k], n)
        if _meta_bytes(meta) <= META_TARGET:
            return meta
    others = sorted((k for k in meta if k not in protected), key=lambda k: len(json.dumps(meta[k], ensure_ascii=False)), reverse=True)
    for k in others:
        meta.pop(k, None)
        if _meta_bytes(meta) <= META_TARGET:
            return meta
    for n in (200, 60):
        for k in ("doc", "labels"):
            if k in meta:
                meta[k] = cut(meta[k], n)
        if _meta_bytes(meta) <= META_TARGET:
            return meta
    meta.pop("labels", None)
    if _meta_bytes(meta) > META_TARGET:
        meta.pop("doc", None)
    return meta


# ===========================================================================
# 3. LIMITS, THE TEMPORARY-DISK BUDGET, SPOOLING AND HASHING, THE SOURCE OF AN OBJECT
# ===========================================================================
class Budget(object):
    """The temporary disk this worker may hold at once (DS_SCAN_TMP_MAX_MB)."""

    def __init__(self, limit_bytes):
        self.limit = limit_bytes
        self.used = 0
        self.lock = threading.Lock()

    def take(self, n):
        with self.lock:
            if self.used + n > self.limit:
                raise ScanFail("scan_tmp_full")
            self.used += n

    def give(self, n):
        with self.lock:
            self.used = max(0, self.used - n)


O_NOATIME = getattr(os, "O_NOATIME", 0)
NOATIME_REFUSED = [0]           # opens of a customer's file the system refused O_NOATIME for (the worker doesn't own the file)


def open_customer_fd(path, follow=False, noatime=True):
    """Opens a customer's file for reading without moving its access time (note 2026-48-45): O_NOATIME where
    the system has it. The system refuses that flag to a process that doesn't own the file; then the file
    is opened again without it. Returns (fd, noatime_held). follow=True for /proc/self/fd links."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if not follow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    if O_NOATIME and noatime:
        try:
            return os.open(path, flags | O_NOATIME), True
        except PermissionError as e:
            if getattr(e, "errno", None) != 1:      # EPERM: O_NOATIME refused. Anything else is the file's own refusal
                raise
            NOATIME_REFUSED[0] += 1
    return os.open(path, flags), False


class Source(object):
    """The bytes of one object or part, in memory, spooled to the worker's temporary folder, or read in
    place on a mounted share. Knows its size, its SHA-256 and its first bytes. noatime is None for bytes of
    our own (memory, spool), and for a customer's file read in place says whether O_NOATIME was allowed."""

    def __init__(self, name, path=None, data=None, size=0, sha256=None, head=b"", owned=False, budget=None, budgeted=0, noatime=None):
        self.name = name or ""
        self.path = path
        self.data = data
        self.size = size
        self.sha256 = sha256
        self.head = head
        self.noatime = noatime
        self._owned = owned         # a spool file of ours, removed by cleanup()
        self._budget = budget
        self._budgeted = budgeted
        self._copies = []           # copies made for a library that opens files itself
        self.watch = None           # an object's Progress: the handle the reader opens is how far it has read

    @property
    def ext(self):
        base = self.name.rsplit("/", 1)[-1]
        return base.rsplit(".", 1)[-1].lower() if "." in base else ""

    def open(self):
        if self.data is not None:
            fh = io.BytesIO(self.data)
        elif self.noatime is not None:
            fd, _held = open_customer_fd(self.path, follow=True, noatime=self.noatime)
            fh = os.fdopen(fd, "rb")
        else:
            fh = open(self.path, "rb")
        if self.watch is not None:
            self.watch.reading(fh)
        return fh

    def bytes(self):
        """The whole object in memory: only for objects under the memory threshold."""
        if self.data is not None:
            return self.data
        with self.open() as fh:
            return fh.read()

    def for_library(self, ctx):
        """What to give a library that opens files by itself (PyMuPDF, xlrd): (path, data). A customer's file
        held with O_NOATIME is never given by its path, because the library's own open would move its access
        time: one under DS_SCAN_MEMORY_MB goes in memory, a larger one is copied to the temporary folder
        first, through our own open."""
        if self.data is not None:
            return None, self.data
        if not self.noatime:
            return self.path, None
        if self.size <= ctx.settings.memory_mb * _MB:
            return None, self.bytes()
        self._budget = self._budget or ctx.budget
        self._budget.take(self.size)
        self._budgeted += self.size
        out, path = ctx.new_spool_file()
        self._copies.append(path)
        with out, self.open() as fh:
            while True:
                ctx.check()
                chunk = fh.read(CHUNK)
                if not chunk:
                    break
                out.write(chunk)
        return path, None

    def cleanup(self):
        for path in self._copies:
            try:
                os.remove(path)
            except OSError:
                pass
        self._copies = []
        if self._owned and self.path:
            try:
                os.remove(self.path)
            except OSError:
                pass
            self.path = None
        if self._budget is not None and self._budgeted:
            self._budget.give(self._budgeted)
            self._budgeted = 0
        self.data = None


_ARCHIVE_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"7z\xbc\xaf\x27\x1c",
                  b"Rar!\x1a\x07")


def looks_like_archive(head):
    return any(head.startswith(m) for m in _ARCHIVE_MAGIC) or (len(head) > 262 and head[257:262] == b"ustar")


def spool_stream(read_chunk, name, ctx, declared=None, compressed=None, archive_entry=False, memory=None):
    """Copies a stream to memory or to disk while taking its SHA-256: the fingerprint and the spool are
    one pass. An archive goes to disk whatever its size; anything else stays in memory under
    DS_SCAN_MEMORY_MB. For an archive's entry the limits are enforced as the bytes come: the entry's
    size, its expansion ratio and the archive's expanded total."""
    s = ctx.settings
    mem_limit = s.memory_mb * _MB if memory is None else memory
    entry_max = s.archive_entry_max_mb * _MB
    object_max = s.object_max_mb * _MB
    ratio = s.archive_max_ratio
    ratio_min = s.archive_ratio_min_mb * _MB
    h = hashlib.sha256()
    n = 0
    head = b""
    buf = None
    fh = None
    path = None
    budgeted = 0
    to_disk = False
    try:
        while True:
            ctx.check()
            chunk = read_chunk(CHUNK)
            if not chunk:
                break
            if not head:
                head = bytes(chunk[:HEAD])
                to_disk = looks_like_archive(head) or (declared is not None and declared >= mem_limit)
                if not to_disk:
                    buf = io.BytesIO()
            n += len(chunk)
            if archive_entry:
                if n > entry_max:
                    raise ScanFail("object_too_large", limit_mb=s.archive_entry_max_mb)
                if compressed is not None and n > ratio_min and n > ratio * max(1, compressed):
                    raise ScanFail("archive_ratio_exceeded", limit=ratio)
                ctx.add_expanded(len(chunk))
            elif n > object_max:
                raise ScanFail("object_too_large", limit_mb=s.object_max_mb)
            h.update(chunk)
            if not to_disk and buf is not None and buf.tell() + len(chunk) >= mem_limit:
                to_disk = True
                held = buf.getvalue()
                buf = None
                fh, path = ctx.new_spool_file()
                ctx.budget.take(len(held))
                budgeted += len(held)
                fh.write(held)
            if to_disk:
                if fh is None:
                    fh, path = ctx.new_spool_file()
                ctx.budget.take(len(chunk))
                budgeted += len(chunk)
                fh.write(chunk)
            else:
                buf.write(chunk)
        if fh is not None:
            fh.close()
            fh = None
            return Source(name, path=path, size=n, sha256=h.hexdigest(), head=head, owned=True, budget=ctx.budget, budgeted=budgeted)
        return Source(name, data=(buf.getvalue() if buf is not None else b""), size=n, sha256=h.hexdigest(), head=head)
    except BaseException:
        if fh is not None:
            try:
                fh.close()
            except Exception:
                pass
        if path:
            try:
                os.remove(path)
            except OSError:
                pass
        if budgeted:
            ctx.budget.give(budgeted)
        raise


def hash_in_place(fobj, ctx, touch=None, clock=None, opened_at=None):
    """A file on a mounted share is already on disk: it is read in place, in chunks, for its SHA-256 and
    its first bytes. Returns (sha256, size, head). With a clock (an object's first read from its source), each read
    is timed: the first byte from opened_at, and the seconds inside read."""
    h = hashlib.sha256()
    n = 0
    head = b""
    while True:
        ctx.check()
        if clock is None:
            chunk = fobj.read(CHUNK)
        else:
            t = time.perf_counter()
            chunk = fobj.read(CHUNK)
            t2 = time.perf_counter()
            clock.wait += t2 - t
            if clock.first_byte is None:
                clock.first_byte = t2 - (opened_at if opened_at is not None else t)
            else:
                clock.flow += t2 - t
            clock.bytes += len(chunk)
        if not chunk:
            break
        if not head:
            head = bytes(chunk[:HEAD])
        n += len(chunk)
        h.update(chunk)
        ctx.add_bytes_read(len(chunk))
    return h.hexdigest(), n, head


# ===========================================================================
# 4. WHAT A FILE IS: SNIFFING FROM THE BYTES
#   The type comes from the bytes. The name's extension only decides among text formats, which bytes
#   can't tell apart. Readers exist for the types in READ_TYPES; the rest are done with read.why.
# ===========================================================================
TYPE_GROUPS = {
    "docx": "docx", "docm": "docx", "dotx": "docx", "dotm": "docx",
    "xlsx": "xlsx", "xlsm": "xlsx", "xltx": "xlsx", "xltm": "xlsx",
    "pptx": "pptx", "pptm": "pptx", "potx": "pptx", "potm": "pptx", "ppsx": "pptx", "ppsm": "pptx",
}
UNSUPPORTED_TYPES = {"doc", "ppt", "msg", "ole", "xlsb", "odt", "ods", "odp", "odg", "odf", "epub", "mobi", "fb2", "xps", "rtf",
                     "gz", "bz2", "xz", "7z", "rar", "tar", "calendar", "contact"}
IMAGE_TYPES = {"jpg", "png", "gif", "bmp", "tiff", "webp", "heic", "avif", "ico", "svg"}
TEXT_EXT = {
    "csv": "csv", "tsv": "csv", "tab": "csv",
    "json": "json", "jsonl": "txt", "ndjson": "txt",
    "xml": "xml", "xsd": "xml", "xsl": "xml", "xslt": "xml", "rss": "xml", "atom": "xml", "kml": "xml", "gpx": "xml",
    "htm": "html", "html": "html", "xhtml": "html", "shtml": "html",
}

MESSAGE_EXT = ("eml",)              # a message saved as a file, where its first lines are a message's headers


class TypeInfo(object):
    def __init__(self, type_, encrypted=False):
        self.type = type_
        self.encrypted = encrypted

    @property
    def reader(self):
        return READERS.get(TYPE_GROUPS.get(self.type, self.type))

    @property
    def why(self):
        if self.reader is not None:
            return None
        if self.type in IMAGE_TYPES:
            return "image"
        if self.type in UNSUPPORTED_TYPES:
            return "unsupported_type"
        return "unknown_type"


def _looks_like_text(head):
    if not head:
        return True
    if head.startswith((codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return True
    if b"\x00" in head:
        return False
    sample = head[:4096]
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        if e.start >= len(sample) - 4:          # a character cut by the sample's end
            return True
    printable = sum(1 for b in sample if b in (9, 10, 12, 13) or 32 <= b < 127 or b >= 160)
    return printable >= 0.95 * len(sample)


def _zip_type(src):
    """Which zip-based format: OOXML, ODF, EPUB, XPS, or a plain archive."""
    try:
        with src.open() as fh:
            zf = zipfile.ZipFile(fh)
            names = set(zf.namelist())
            if "word/document.xml" in names:
                return "docx"
            if "xl/workbook.xml" in names:
                return "xlsx"
            if "xl/workbook.bin" in names:
                return "xlsb"
            if "ppt/presentation.xml" in names:
                return "pptx"
            if "mimetype" in names:
                try:
                    mt = zf.read("mimetype")[:100].decode("ascii", "replace").strip()
                except Exception:
                    mt = ""
                odf = {"application/vnd.oasis.opendocument.text": "odt",
                       "application/vnd.oasis.opendocument.spreadsheet": "ods",
                       "application/vnd.oasis.opendocument.presentation": "odp",
                       "application/vnd.oasis.opendocument.graphics": "odg",
                       "application/epub+zip": "epub"}
                if mt in odf:
                    return odf[mt]
                if mt.startswith("application/vnd.oasis.opendocument"):
                    return "odf"
            if "FixedDocumentSequence.fdseq" in names or any(n.endswith(".fdseq") for n in names):
                return "xps"
    except (zipfile.BadZipFile, OSError, ValueError, EOFError):
        return "zip"
    return "zip"


def _ole_type(src):
    """Which OLE compound file: xls, doc, ppt, msg, an encrypted Office file, or unknown."""
    try:
        from xlrd import compdoc
    except ImportError:
        return TypeInfo("ole")
    mm = None
    fh = None
    try:
        if src.data is not None:
            mem = src.data
        else:
            fh = src.open()
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            mem = mm
        cd = compdoc.CompDoc(mem, logfile=io.StringIO(), ignore_workbook_corruption=True)
        # the file's own streams: a Word document that holds an embedded workbook has a Workbook stream too, further
        # down, and isn't a workbook (note 2026-49-390 §6). A file whose directory gives the root nothing: any name.
        own = [cd.dirlist[i] for i in cd.dirlist[0].children] or cd.dirlist
        names = set(d.name for d in own if getattr(d, "name", None))
    except Exception:
        return TypeInfo("ole")
    finally:
        if mm is not None:
            try:
                mm.close()
            except Exception:
                pass
        if fh is not None:
            fh.close()
    if "EncryptedPackage" in names and "EncryptionInfo" in names:
        return TypeInfo("ole", encrypted=True)
    if "Workbook" in names or "Book" in names:
        return TypeInfo("xls")
    if "WordDocument" in names:
        return TypeInfo("doc")
    if "PowerPoint Document" in names:
        return TypeInfo("ppt")
    if any(n.startswith("__substg1.0_") or n.startswith("__properties_version1.0") for n in names):
        return TypeInfo("msg")
    return TypeInfo("ole")


def identify(src):
    """The type of an object from its bytes."""
    head = src.head or b""
    if src.ext in MESSAGE_EXT and _looks_like_message(head):
        return TypeInfo("message")
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return TypeInfo(_zip_type(src))
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return _ole_type(src)
    if b"%PDF-" in head[:1024]:
        return TypeInfo("pdf")
    if head.startswith(b"\xff\xd8\xff"):
        return TypeInfo("jpg")
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return TypeInfo("png")
    if head.startswith((b"GIF87a", b"GIF89a")):
        return TypeInfo("gif")
    if head.startswith(b"BM") and len(head) > 14 and src.ext in ("bmp", "dib"):
        return TypeInfo("bmp")
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return TypeInfo("tiff")
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return TypeInfo("webp")
    if head[4:8] == b"ftyp" and head[8:12] in (b"avif", b"avis"):
        return TypeInfo("avif")
    if head[4:8] == b"ftyp" and head[8:12] in (b"heic", b"heix", b"hevc", b"heim", b"heis", b"mif1", b"msf1"):
        return TypeInfo("heic")
    if head.startswith(b"\x00\x00\x01\x00") and src.ext == "ico":
        return TypeInfo("ico")
    if head.startswith(b"\x1f\x8b"):
        return TypeInfo("gz")
    if head.startswith(b"BZh"):
        return TypeInfo("bz2")
    if head.startswith(b"\xfd7zXZ\x00"):
        return TypeInfo("xz")
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return TypeInfo("7z")
    if head.startswith(b"Rar!\x1a\x07"):
        return TypeInfo("rar")
    if len(head) > 262 and head[257:262] == b"ustar":
        return TypeInfo("tar")
    if len(head) >= 68 and head[60:68] == b"BOOKMOBI":
        return TypeInfo("mobi")
    if head.startswith(b"{\\rtf"):
        return TypeInfo("rtf")
    if not _looks_like_text(head):
        return TypeInfo("binary")
    # text: the bytes say it is text; the extension and the first characters say which
    lower = head[:2048].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if b"<svg" in lower[:1024] and (lower.startswith(b"<?xml") or lower.startswith(b"<svg") or lower.startswith(b"<!doctype svg")):
        return TypeInfo("svg")
    if b"<fictionbook" in lower[:1024]:
        return TypeInfo("fb2")
    by_ext = TEXT_EXT.get(src.ext)
    if by_ext:
        return TypeInfo(by_ext)
    if lower.startswith(b"<!doctype html") or lower.startswith(b"<html"):
        return TypeInfo("html")
    if lower.startswith(b"<?xml"):
        return TypeInfo("xml")
    return TypeInfo("txt")


# ===========================================================================
# 5. WORKING FILES FOR CLASSIFY, AND THE CONTEXT OF ONE READ
# ===========================================================================
def _band(seconds):
    """The band of a time: 0 for under 10 ms ... 9 for under 10 s, 10 for longer."""
    ms = seconds * 1000.0
    for i, edge in enumerate(SOURCE_BANDS_MS):
        if ms < edge:
            return i
    return len(SOURCE_BANDS_MS)


class SourceClock(object):
    """One object's first read from its source, as its reader times it (note 2026-49-210 §3.1): the open and every
    read of the fingerprint pass, or a table's statements and fetches. Seconds and counts only; one reader writes it."""

    __slots__ = ("begun", "first_byte", "wait", "flow", "bytes", "busy", "rows", "first_row", "table", "counted", "taken", "held")

    def __init__(self):
        self.begun = False          # a read was begun: the file opened (or its open tried), the table's query sent
        self.first_byte = None      # seconds from the open, or the query, to the first byte (or the end without one)
        self.wait = 0.0             # seconds inside the source's calls
        self.flow = 0.0             # seconds inside them after the first byte
        self.bytes = 0
        self.busy = 0.0             # the reader's own seconds on the object, both passes
        self.held = 0.0             # seconds waited because the source asked to slow down, or before asking again
        self.rows = 0
        self.first_row = None
        self.table = False
        self.counted = False        # the read is in the queue's totals (its first pass ended, or a table's first row came)
        self.taken = (0.0, 0.0, 0, 0)   # what of wait, flow, bytes and rows the totals already hold


class SourceMeter(object):
    """What scan measures of a source, for one queue: totals since the claim (note 2026-49-210 §3.1). Counts and
    seconds only, never a name, a path or a value; fixed in size, nothing kept by object. Safe from every thread.
    first_row_ms and rows are a database's only (contract 2026.48.60.31): a file system's queue leaves them out."""

    KEYS = ("reads", "first_byte_ms", "bytes", "flow_seconds", "wait_seconds", "work_seconds", "throttled",
            "throttled_seconds", "connects", "connect_ms", "first_row_ms", "rows")
    TABLE_KEYS = ("first_row_ms", "rows")

    def __init__(self, table=False):
        self.table = table          # the queue's source is a database
        self.lock = threading.Lock()
        n = len(SOURCE_BANDS_MS) + 1
        self.reads = 0
        self.first_byte = [0] * n
        self.bytes = 0
        self.flow = 0.0
        self.wait = 0.0
        self.work = 0.0
        self.throttled = 0
        self.throttled_sec = 0.0
        self.connects = 0
        self.connect_bands = [0] * n
        self.first_row = [0] * n
        self.rows = 0

    def _take(self, clock):
        """What the clock has added since the totals last took from it. Under the lock."""
        w, f, b, r = clock.taken
        self.wait += clock.wait - w
        self.flow += clock.flow - f
        self.bytes += clock.bytes - b
        self.rows += clock.rows - r
        clock.taken = (clock.wait, clock.flow, clock.bytes, clock.rows)

    def first_read(self, clock):
        """An object's first read, counted when it ends, while the object is still in hand (note 2026-49-225 §3.2): a
        file's at the end of its fingerprint pass, a table's at its first row. Its work is counted at the object's end."""
        if clock is None or not clock.begun or clock.counted:
            return
        fb = clock.first_byte if clock.first_byte is not None else clock.wait
        with self.lock:
            clock.counted = True
            self.reads += 1
            self.first_byte[_band(fb)] += 1
            if clock.table:
                self.first_row[_band(clock.first_row if clock.first_row is not None else fb)] += 1
            self._take(clock)

    def object(self, clock):
        """An object's end: its first read if it wasn't counted yet, what its source gave since, and its work. A read
        is counted only when it was begun."""
        if clock is None or not clock.begun:
            return
        self.first_read(clock)
        with self.lock:
            self._take(clock)
            self.work += max(0.0, clock.busy - clock.wait)

    def connect(self, seconds):
        with self.lock:
            self.connects += 1
            self.connect_bands[_band(seconds)] += 1

    def throttle(self, seconds):
        """A call the source throttled, and the seconds waited for it (an HTTP type: none is read yet)."""
        with self.lock:
            self.throttled += 1
            self.throttled_sec += max(0.0, seconds)

    def doc(self):
        with self.lock:
            d = {"reads": self.reads, "first_byte_ms": list(self.first_byte), "bytes": self.bytes,
                 "flow_seconds": round(self.flow, 3), "wait_seconds": round(self.wait, 3), "work_seconds": round(self.work, 3),
                 "throttled": self.throttled, "throttled_seconds": round(self.throttled_sec, 3),
                 "connects": self.connects, "connect_ms": list(self.connect_bands)}
            if self.table:
                d["first_row_ms"] = list(self.first_row)
                d["rows"] = self.rows
            return d

    def line(self):
        """The queue's end line's fields: the bands as eleven counts joined by '/'."""
        d = self.doc()
        return dict((k, "/".join(str(x) for x in v) if isinstance(v, list) else v) for k, v in d.items())


class Scope(object):
    """What every object of one queue shares: the settings, the run, whether to write working files,
    the stop, the fingerprint lookup, the temporary-disk budget. Safe to use from the reading threads."""

    def __init__(self, settings, run_id, write, full, stop_event, lookup=None, budget=None, on_bytes=None, touch=None, source=None, links=True):
        self.settings = settings
        self.run_id = run_id
        self.write = write                  # the run has a classify stage: working files are written
        self.full = full                    # a force run: no lookup, everything is read
        self.stop = stop_event
        self.lookup = lookup                # sha256 -> {extracted, why, read_again, ...} or None; None in a force run and in tests
        self.budget = budget or Budget(settings.scan_tmp_max_mb * _MB)
        self.on_bytes = on_bytes
        self.touch = touch
        self.spool_dir = os.path.join(settings.scan_tmp, settings.service)
        self._ways = collections.Counter()  # which way each delimited file and workbook was read, and why one went back
        self._ways_lock = threading.Lock()
        self.source = source if source is not None else SourceMeter()
        self.links = links                  # the database takes a link that came with a message, an object with no content

    def note(self, key):
        """A count for the queue's summary and its log line: a fixed name, never a value of the object."""
        with self._ways_lock:
            self._ways[key] += 1

    def ways(self):
        with self._ways_lock:
            return dict(self._ways)

    def run_dir(self):
        return os.path.join(self.settings.work_dir, str(self.run_id))


class Progress(object):
    """How far a reader is inside one object in hand, for the renewal's in_hand (note 2026-49-163 §3.2, kinds of
    note 2026-49-169 §5). Written by the reading thread, read at each renewal: numbers only, never a name or a value.
    kind is what the object is doing now: fingerprint (the first pass over its bytes; download, where they come from
    Microsoft's cloud), then its reader's kind."""

    KINDS = ("fingerprint", "download", "archive", "workbook", "document", "pdf", "file", "table")

    def __init__(self, location_id, size=None):
        self.location_id = location_id
        self.t0 = time.monotonic()
        self.size = size
        self.kind = "fingerprint"
        self.entries_done = None
        self.entries_total = None
        self.bytes_done = None
        self.bytes_total = size
        self.entries_estimate = None
        self.hashed = 0
        self.announced = False
        self._base = 0.0            # bytes of members already read (each pass at its weight)
        self._fh = None             # the handle being read now, and its size and weight
        self._fh_size = None
        self._fh_weight = 1.0

    def begin(self, kind, entries_total=None, bytes_total=None, entries=True, count_bytes=True):
        """The reader's own pass starts: its kind, and what it knows it holds."""
        self.kind = kind
        self.entries_done = 0 if entries else None
        self.entries_total = entries_total if entries else None
        self.bytes_total = bytes_total if count_bytes else None
        self.bytes_done = 0 if count_bytes else None
        self._base = 0.0
        self._fh = None

    def hashing(self, n):
        self.hashed += n

    def reading(self, fh, size=None, weight=1.0):
        """The handle a reader reads from now: how far it has read is its position."""
        self._fh, self._fh_size, self._fh_weight = fh, size, weight

    def member_end(self, size, weight=1.0):
        """A member of a container read through at this weight (a sheet's XML is read twice, each pass half)."""
        self._base += (size or 0) * weight
        self._fh = None

    def add_entries(self, n):
        if self.entries_total is not None:
            self.entries_total += n

    def add_bytes_total(self, n):
        if self.bytes_total is not None:
            self.bytes_total += n

    def entry(self):
        if self.entries_done is not None:
            self.entries_done += 1

    def add_bytes(self, n):
        if self.bytes_done is not None:
            self.bytes_done += n

    def _position(self):
        fh = self._fh
        if fh is None:
            return 0
        try:
            pos = fh.tell()
        except Exception:
            return 0
        if self._fh_size is not None:
            pos = min(pos, self._fh_size)
        return pos * self._fh_weight

    def snapshot(self):
        if self.kind in ("fingerprint", "download"):
            entry = {"location_id": self.location_id, "kind": self.kind, "entries_done": None, "entries_total": None,
                     "bytes_done": int(self.hashed), "bytes_total": self.size}
            return entry
        done = self.bytes_done
        if done is not None:
            done = int(done + self._base + self._position())
            if self.bytes_total is not None:
                done = min(done, int(self.bytes_total))
        total = int(self.bytes_total) if self.bytes_total is not None else None
        entry = {"location_id": self.location_id, "kind": self.kind, "entries_done": self.entries_done,
                 "entries_total": self.entries_total, "bytes_done": done, "bytes_total": total}
        if self.kind == "table":
            entry["entries_estimate"] = self.entries_estimate
        return entry


class ReadCtx(object):
    """One object being read, at one level of nesting. Children share the object's contained objects (parts),
    its refs, its working files, its archive total and its progress. The parts list is read by the hand-in while
    the reader adds to it (note 2026-49-169 §2): a lock guards it, and a part is handed in once it is ready, in
    listing order, each parent before what it contains."""

    def __init__(self, scope, location_id, depth=1, parent_ref=None, shared=None, progress=None, clock=None):
        self.scope = scope
        self.settings = scope.settings
        self.budget = scope.budget
        self.location_id = location_id
        self.depth = depth
        self.parent_ref = parent_ref
        self.part = None            # the part this level reads (None for the object itself)
        self.shared = shared if shared is not None else {"parts": [], "next_ref": 0, "written": [], "expanded": 0,
                                                         "lock": threading.Lock(), "cursor": 0, "cancel": False,
                                                         "progress": progress, "content": None, "count": 0,
                                                         "clock": clock}

    @property
    def source_clock(self):
        """The object's first read from its source, timed (note 2026-49-210 §3.1); None where nothing measures it."""
        return self.shared.get("clock")

    @property
    def parts(self):
        return self.shared["parts"]

    @property
    def progress(self):
        return self.shared.get("progress")

    def child(self, ref):
        return ReadCtx(self.scope, self.location_id, self.depth + 1, ref, self.shared)

    def next_ref(self):
        self.shared["next_ref"] += 1
        return str(self.shared["next_ref"])

    def check(self):
        if self.scope.stop.is_set() or self.shared.get("cancel"):
            raise Stopped()

    def add_expanded(self, n):
        self.shared["expanded"] += n
        prog = self.progress
        if prog is not None and prog.kind in ("archive", "document"):
            prog.add_bytes(n)
        if self.shared["expanded"] > self.settings.archive_max_mb * _MB:
            raise ScanFail("archive_too_large", whole_archive=True, limit_mb=self.settings.archive_max_mb)

    def add_bytes_read(self, n):
        if self.scope.on_bytes is not None:
            self.scope.on_bytes(n)
        prog = self.progress
        if prog is not None and self.depth == 1:
            prog.hashing(n)

    # -- the parts list, shared with the hand-in
    def list_part(self, part):
        """A part is listed when its reading starts, so what it contains follows it. The listing holds every
        contained object the database will hold for this object, at every depth: past the database's cap of
        OBJECT_PARTS_MAX the object fails, and reading stops (note 2026-49-210 §3.2)."""
        with self.shared["lock"]:
            if len(self.parts) >= OBJECT_PARTS_MAX:
                raise ScanFail("object_too_many_contained", whole_archive=True, limit=OBJECT_PARTS_MAX)
            self.parts.append(part)
            return len(self.parts) - 1

    def part_ready(self, part):
        """The part's own fields are final and its reading has ended: it can be handed in. A ZIP inside and a
        workbook inside are ready only once their last entry or sheet is read (note 2026-49-185 §3.1), so what they
        contain waits behind them in the listing."""
        with self.shared["lock"]:
            part["_ready"] = True
        if self.progress is not None:
            self.progress.entry()

    def take_ready(self):
        """From the hand-in: the parts ready since the last take, in listing order up to the first not ready, as
        elements. Their working files are the database's from now on: a later failure leaves them alone."""
        with self.shared["lock"]:
            start = self.shared["cursor"]
            end = start
            parts = self.parts
            while end < len(parts) and parts[end].get("_ready"):
                end += 1
            if end == start:
                return []
            taken = [part_element(p) for p in parts[start:end]]
            refs = set(p["ref"] for p in parts[start:end])
            self.shared["written"] = [(r, path) for r, path in self.shared["written"] if r not in refs]
            for i in range(start, end):
                parts[i] = None             # handed in: nothing of it is held any more but its place in the listing
            self.shared["cursor"] = end
            return taken

    def take_rest(self):
        """At the object's end, from the queue: every part not handed in yet, as elements."""
        with self.shared["lock"]:
            start = self.shared["cursor"]
            parts = self.parts
            taken = [part_element(p) for p in parts[start:]]
            for i in range(start, len(parts)):
                parts[i] = None
            self.shared["cursor"] = len(parts)
            return taken

    def handed(self):
        return self.shared["cursor"]

    def new_spool_file(self):
        os.makedirs(self.scope.spool_dir, exist_ok=True)
        path = os.path.join(self.scope.spool_dir, uuid.uuid4().hex + ".spool")
        fh = open(path, "wb")
        return fh, path

    def sink(self, ref, shape, obj_type, columns=None):
        if not self.scope.write:
            return NullSink(shape)
        return Sink(self, ref, shape, obj_type, columns)

    def forget_written(self, refs):
        """Removes the working files of the parts named (a failed archive's descendants)."""
        keep, gone = [], []
        with self.shared["lock"]:
            for ref, path in self.shared["written"]:
                (gone if ref in refs else keep).append((ref, path))
            self.shared["written"] = keep
        for _ref, path in gone:
            remove_tree(path)

    def discard_from(self, index):
        """Drops parts from index on (the descendants of a part that failed), and their working files. What was
        handed in already stays: it is the database's."""
        with self.shared["lock"]:
            index = max(index, self.shared["cursor"])
            gone = self.parts[index:]
            del self.parts[index:]
        refs = set(p["ref"] for p in gone)
        if refs:
            self.forget_written(refs)


def remove_tree(path):
    try:
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        elif os.path.exists(path):
            os.remove(path)
    except OSError:
        pass


def tree_bytes(path):
    total = 0
    try:
        for name in os.listdir(path):
            p = os.path.join(path, name)
            if os.path.isfile(p):
                total += os.path.getsize(p)
    except OSError:
        pass
    return total


class NullSink(object):
    """No classify stage: nothing is written; rows are counted and dropped."""

    def __init__(self, shape):
        self.shape = shape
        self.rows = 0
        self.chars = 0
        self.bytes_out = 0

    def add_text(self, text, row_id=None, other=None):
        self.rows += 1
        self.chars += len(text)

    def add_row(self, values, row_id=None, other=None):
        self.rows += 1

    def add_arrays(self, arrays, rownums, row_chars, other=None):
        self.rows += len(rownums)

    def finish(self):
        return None

    def abort(self):
        pass


_KEY_DUMPS = json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).encode


class Sink(object):
    """The working files of one object or part: part-NNNNN.parquet, shape text (data, ds_key) or rows
    (one column per source column, then ds_key), written under a temporary name in the run's folder and
    renamed into place when complete, so classify never meets half a file."""

    def __init__(self, ctx, ref, shape, obj_type, columns=None):
        import pyarrow  # noqa: F401  (fail early, inside the object's own error handling)
        scope = ctx.scope
        self.ctx = ctx
        self.ref = ref
        self.shape = shape
        self.obj_type = obj_type
        self.run_id = scope.run_id
        self.location_id = ctx.location_id
        self.rel = "%s/%s%s" % (scope.run_id, ctx.location_id, ("-" + ref) if ref else "")
        self.final = os.path.join(scope.settings.work_dir, self.rel)
        self.tmp = os.path.join(scope.run_dir(), ".tmp-%s-%s" % (scope.settings.service, uuid.uuid4().hex))
        self.columns = list(columns or [])
        self.rows = 0
        self.chars = 0
        self.parts = 0
        self.bytes_out = 0
        self._data = [] if shape == "text" else [[] for _ in self.columns]
        self._keys = []
        self._buf_chars = 0
        self._opened = False
        self._key_pre = None
        self._w = None              # add_arrays: the part's writer, kept open while the part fills
        self._w_rows = 0

    def _key(self, row_id, other):
        """The row's ds_key, as json.dumps(..., ensure_ascii=False, separators=(",", ":")) writes it; the part that is the same on
        every row of the sink is made once."""
        pre = self._key_pre
        if pre is None:
            dumps = _KEY_DUMPS
            pre = self._key_pre = ('{"location_id":' + dumps(self.location_id) + ',"ref":' + dumps(self.ref) + ',"row_id":',
                                   ',"run_id":' + dumps(self.run_id) + ',"obj_type":' + dumps(self.obj_type))
        rid = str(row_id) if type(row_id) is int else _KEY_DUMPS(row_id)
        if other:
            return pre[0] + rid + pre[1] + ',"other":' + _KEY_DUMPS(other) + "}"
        return pre[0] + rid + pre[1] + "}"

    def add_text(self, text, row_id=None, other=None):
        self.rows += 1
        self.chars += len(text)
        self._buf_chars += len(text)
        self._data.append(text)
        self._keys.append(self._key(row_id if row_id is not None else self.rows, other))
        if len(self._keys) >= TABLE_PART_ROWS or self._buf_chars >= TEXT_PART_CHARS:
            self._flush()

    def add_row(self, values, row_id=None, other=None):
        self.rows += 1
        width = len(self.columns)
        for i in range(width):
            v = values[i] if i < len(values) else None
            if v is not None:
                self.chars += len(v)
                self._buf_chars += len(v)
            self._data[i].append(v)
        self._keys.append(self._key(row_id if row_id is not None else self.rows, other))
        if len(self._keys) >= TABLE_PART_ROWS or self._buf_chars >= TEXT_PART_CHARS:
            self._flush()

    def add_arrays(self, arrays, rownums, row_chars, other=None):
        """A block of rows as columns (note 2026-49-180): pyarrow string arrays, one per column, each row's number and
        its characters as int64 arrays. The parts are cut where add_row would cut them, after the row that brings a
        part to TABLE_PART_ROWS rows or TEXT_PART_CHARS characters, and each part is written by one writer kept
        open while it fills, a row group for each block it holds."""
        import pyarrow as pa
        import pyarrow.compute as pc
        n = len(rownums)
        if n == 0:
            return
        self._key(1, other)                     # the parts of the key every row shares
        pre0, pre1 = self._key_pre
        tail = pre1 + (',"other":' + _KEY_DUMPS(other) if other else "") + "}"
        keys = pc.binary_join_element_wise(pa.scalar(pre0), pc.cast(rownums, pa.string()), pa.scalar(tail), "")
        start = 0
        while start < n:
            cum = pc.add(pc.cumulative_sum(row_chars.slice(start)), self._buf_chars)
            k_chars = pc.index(pc.greater_equal(cum, TEXT_PART_CHARS), True).as_py()
            need = TABLE_PART_ROWS - self._w_rows
            k = need - 1 if k_chars < 0 else min(need - 1, k_chars)
            end = n if k >= n - start else start + k + 1
            self._write_block([a.slice(start, end - start) for a in arrays] + [keys.slice(start, end - start)])
            self._w_rows += end - start
            self._buf_chars = int(cum[end - start - 1].as_py())
            if k < n - start:
                self._close_part()
            start = end
        self.rows += n
        self.chars += int(pc.sum(row_chars).as_py() or 0)

    def _write_block(self, arrays):
        import pyarrow as pa
        import pyarrow.parquet as pq
        if not self._opened:
            os.makedirs(self.tmp, exist_ok=True)
            self._opened = True
        schema = pa.schema([(name, pa.string()) for name in list(self.columns) + ["ds_key"]])
        if self._w is None:
            path = os.path.join(self.tmp, "part-%05d.parquet" % self.parts)
            self._w = pq.ParquetWriter(path, schema, compression="snappy", use_dictionary=False, write_statistics=False)
        self._w.write_table(pa.Table.from_arrays(arrays, schema=schema))

    def _close_part(self):
        if self._w is not None:
            self._w.close()
            self._w = None
            self.parts += 1
        self._w_rows = 0
        self._buf_chars = 0

    def _flush(self):
        if not self._keys:
            return
        import pyarrow as pa
        import pyarrow.parquet as pq
        if not self._opened:
            os.makedirs(self.tmp, exist_ok=True)
            self._opened = True
        if self.shape == "text":
            arrays = [pa.array(self._data, type=pa.string()), pa.array(self._keys, type=pa.string())]
            names = ["data", "ds_key"]
            self._data = []
        else:
            arrays = [pa.array(col, type=pa.string()) for col in self._data] + [pa.array(self._keys, type=pa.string())]
            names = list(self.columns) + ["ds_key"]
            self._data = [[] for _ in self.columns]
        path = os.path.join(self.tmp, "part-%05d.parquet" % self.parts)
        pq.write_table(pa.Table.from_arrays(arrays, names=names), path, compression="snappy")
        self.parts += 1
        self._keys = []
        self._buf_chars = 0

    def finish(self):
        """Renames the files into place: the extract, or None when nothing was extracted."""
        self._flush()
        self._close_part()
        if not self._opened or self.rows == 0:
            self.abort()
            return None
        remove_tree(self.final)
        os.rename(self.tmp, self.final)
        self.bytes_out = tree_bytes(self.final)
        with self.ctx.shared["lock"]:
            self.ctx.shared["written"].append((self.ref, self.final))
        return {"path": self.rel, "shape": self.shape, "parts": self.parts, "rows": self.rows}

    def abort(self):
        if self._w is not None:
            try:
                self._w.close()
            except Exception:
                pass
            self._w = None
        if self._opened:
            remove_tree(self.tmp)
            self._opened = False


def read_result(extracted=True, why=None, meta=None, sink=None, columns=None, extract=None):
    """What a reader found, in the hand-in's terms."""
    out = {"read": {"extracted": bool(extracted), "why": why, "scan_version": VERSION},
           "meta": meta or {}, "rows": None, "chars": None, "columns": columns, "extract": extract, "bytes_out": 0}
    if sink is not None and extracted:
        out["extract"] = sink.finish()
        out["bytes_out"] = sink.bytes_out
        out["rows"] = sink.rows
        out["chars"] = sink.chars
    return out


def no_classify_result(meta=None, columns=None):
    """The run has no classify stage: nothing is extracted, and a later run with one reads it again."""
    return read_result(False, "no_classify_stage", meta=meta, columns=columns)


# ===========================================================================
# 6. READERS
#   Each takes (src, ctx, ti) and returns read_result(...). A reader that finds parts (an archive's
#   entries, a document's embedded files, a workbook's sheets) appends them to ctx.parts.
#   Every long loop calls ctx.check() between rows, pages, entries or chunks: a stop is honoured there.
# ===========================================================================

# ---------------------------------------------------------------------------
# 6.1 text lines (txt, and the fall-back for JSON and CSV that can't be read as such)
# ---------------------------------------------------------------------------
LINE_PIECE = 1 << 20


def _bom_encoding(head):
    if head.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    if head.startswith(codecs.BOM_UTF32_LE) or head.startswith(codecs.BOM_UTF32_BE):
        return "utf-32"
    if head.startswith(codecs.BOM_UTF16_LE) or head.startswith(codecs.BOM_UTF16_BE):
        return "utf-16"
    return None


def iter_text_pieces(fobj, head, ctx):
    """The text of a file as lines (or pieces of at most 1 MiB of a longer line): a BOM's encoding when
    there is one, otherwise UTF-8 line by line, falling back to cp1252 for a line that isn't UTF-8."""
    enc = _bom_encoding(head or b"")
    if enc:
        reader = io.TextIOWrapper(fobj, encoding=enc, errors="replace", newline=None)
        while True:
            ctx.check()
            piece = reader.readline(LINE_PIECE)
            if not piece:
                return
            yield piece
    carry = b""
    while True:
        ctx.check()
        raw = fobj.readline(LINE_PIECE)
        if not raw:
            if carry:
                yield carry.decode("cp1252", errors="replace")
            return
        raw = carry + raw
        carry = b""
        try:
            yield raw.decode("utf-8")
        except UnicodeDecodeError as e:
            if not raw.endswith(b"\n") and e.start >= len(raw) - 3 and e.reason.startswith("unexpected end"):
                good = raw[:e.start]
                carry = raw[e.start:]
                if good:
                    yield good.decode("utf-8", errors="replace")
            else:
                yield raw.decode("cp1252", errors="replace")


def _sink_ref(ctx):
    """The ref a reader's working files belong to: None for the object itself, else the part being read."""
    return ctx.parent_ref


def read_text(src, ctx, ti, obj_type="text"):
    if not ctx.scope.write:
        return no_classify_result()
    sink = ctx.sink(_sink_ref(ctx), "text", obj_type)
    try:
        n = 0
        with src.open() as fh:
            for piece in iter_text_pieces(fh, src.head, ctx):
                for row in split_unit(piece):
                    n += 1
                    sink.add_text(row, n)
        meta = {"encoding": _bom_encoding(src.head or b"") or "utf-8/cp1252"}
        return read_result(True, meta=meta, sink=sink)
    except BaseException:
        sink.abort()
        raise


# ---------------------------------------------------------------------------
# 6.2 typed rows: the spreadsheet header rules, shared by xlsx, xls and csv (V1 2025.41.1, unchanged)
#   Header detection is a confidence call: all four conditions must pass; otherwise col_N and row 1 stays
#   a data row. Losing a real record is the only failure worse than no headers.
# ---------------------------------------------------------------------------
_XLSX_LOOKAHEAD = 100
_XLSX_HEADER_MAX_LEN = 64
_XLSX_DTYPE_MAJORITY = 0.90
_XLSX_COLUMN_CAP = 1000
_XLSX_SHARED_MAX_ENTRIES = 5_000_000
_XLSX_SHARED_MAX_BYTES = 1_500_000_000
_XLSX_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_XLSX_BUILTIN_DATE_FMTS = {14, 15, 16, 17, 18, 19, 20, 21, 22, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 45, 46, 47, 50, 51, 52, 53,
                           54, 55, 56, 57, 58}
_XLSX_FMT_STRIP_RE = re.compile(r'(\[[^\]]*\])|("[^"]*")|(\\.)')
_XLSX_FMT_DATE_RE = re.compile(r"[dmhysDMHYS]")
_T_STR, _T_NUM, _T_DATE, _T_BOOL, _T_ERR = "s", "n", "d", "b", "e"


class SheetLimit(Exception):
    """A sheet breaks a configured spreadsheet limit (the column cap, the shared strings)."""


def _header_verdict(buffer_rows, width):
    verdict = {"is_header": False,
               "conditions": {"textual_short": False, "typologically_distinct": False, "no_verbatim_repeat": False, "not_sparser": False},
               "failed": [], "header_candidate": []}
    if not buffer_rows:
        verdict["failed"] = list(verdict["conditions"].keys())
        return verdict
    row1 = list(buffer_rows[0]) + [None] * (width - len(buffer_rows[0]))
    body = buffer_rows[1:]
    verdict["header_candidate"] = [(c[0] if c is not None else None) for c in row1]
    nonempty = [c for c in row1 if c is not None]
    c1 = bool(nonempty) and all(c[1] == _T_STR and len(c[0]) <= _XLSX_HEADER_MAX_LEN and "\n" not in c[0] for c in nonempty)
    verdict["conditions"]["textual_short"] = c1
    col_cells = []
    for ci in range(width):
        col_cells.append([r[ci] for r in body if ci < len(r) and r[ci] is not None])
    c2 = False
    for ci in range(width):
        h = row1[ci]
        cells = col_cells[ci]
        if h is None or h[1] != _T_STR or len(cells) < 3:
            continue
        n = len(cells)
        num_share = sum(1 for v in cells if v[1] in (_T_NUM, _T_BOOL)) / n
        date_share = sum(1 for v in cells if v[1] == _T_DATE) / n
        email_share = sum(1 for v in cells if v[1] == _T_STR and _XLSX_EMAIL_RE.match(v[0] or "")) / n
        if num_share >= _XLSX_DTYPE_MAJORITY or date_share >= _XLSX_DTYPE_MAJORITY:
            c2 = True
            break
        if email_share >= _XLSX_DTYPE_MAJORITY and not _XLSX_EMAIL_RE.match(h[0] or ""):
            c2 = True
            break
    verdict["conditions"]["typologically_distinct"] = c2
    c3 = True
    for ci in range(width):
        h = row1[ci]
        if h is not None and any(v[0] == h[0] for v in col_cells[ci]):
            c3 = False
            break
    verdict["conditions"]["no_verbatim_repeat"] = c3
    if body:
        empties = sorted(sum(1 for ci in range(width) if ci >= len(r) or r[ci] is None) for r in body)
        median_empty = empties[len(empties) // 2]
    else:
        median_empty = 0
    c4 = sum(1 for c in row1 if c is None) <= median_empty
    verdict["conditions"]["not_sparser"] = c4
    verdict["is_header"] = c1 and c2 and c3 and c4
    verdict["failed"] = [k for k, ok in verdict["conditions"].items() if not ok]
    return verdict


def _normalize_header(text):
    return re.sub(r"\s+", " ", pg_safe_str(text)).strip()


def _column_names(verdict, width):
    if verdict["is_header"]:
        names = []
        for ci in range(width):
            cand = verdict["header_candidate"][ci] if ci < len(verdict["header_candidate"]) else None
            names.append(_normalize_header(cand) if cand else "col_%d" % (ci + 1))
    else:
        names = ["col_%d" % (ci + 1) for ci in range(width)]
    seen = {"ds_key": 1}
    out = []
    for name in names:
        base = name if name else "col"
        if base not in seen:
            seen[base] = 1
            out.append(base)
        else:
            seen[base] += 1
            out.append("%s_%d" % (base, seen[base]))
    return out


def emit_rowshape(make_rows, sheet_name, ctx, ref, max_width, obj_type="spreadsheet", region=True):
    """Streams typed rows into a sink: one row per source row, one column per source column, the header
    decided on a look-ahead. Returns (sink, columns, verdict, dtypes)."""
    if max_width > _XLSX_COLUMN_CAP:
        raise SheetLimit("more than %d columns" % _XLSX_COLUMN_CAP)
    source = iter(make_rows())
    buffer = []
    for numbered in source:
        buffer.append(numbered)
        if len(buffer) >= _XLSX_LOOKAHEAD:
            break
    verdict = _header_verdict([r for _n, r in buffer], max_width)
    columns = _column_names(verdict, max_width)
    data_buffer = buffer[1:] if verdict["is_header"] else buffer
    sink = ctx.sink(ref, "rows", obj_type, columns)
    other = {"data_region": pg_safe_str(str(sheet_name))} if (region and sheet_name is not None) else None
    type_counts = [dict(s=0, n=0, d=0, b=0, e=0) for _ in range(max_width)]
    try:
        def take(row_num, typed):
            values = []
            for ci in range(max_width):
                cell = typed[ci] if ci < len(typed) else None
                if cell is None:
                    values.append(None)
                else:
                    values.append(clean_text(cell[0]))
                    type_counts[ci][cell[1]] += 1
            sink.add_row(values, row_num, other)

        for i, (row_num, typed) in enumerate(data_buffer):
            take(row_num, typed)
        k = 0
        for row_num, typed in source:
            k += 1
            if k % 256 == 0:
                ctx.check()
            take(row_num, typed)
    except BaseException:
        sink.abort()
        raise
    dtypes = []
    for c in type_counts:
        filled = c["s"] + c["n"] + c["d"] + c["b"] + c["e"]
        if filled and (c["n"] + c["b"]) / filled >= _XLSX_DTYPE_MAJORITY:
            dtypes.append("number")
        elif filled and c["d"] / filled >= _XLSX_DTYPE_MAJORITY:
            dtypes.append("date")
        else:
            dtypes.append("string")
    return sink, columns, verdict, dtypes


def _columns_json(columns, dtypes):
    return [{"name": columns[i], "pos": i, "dtype": dtypes[i]} for i in range(len(columns))]


def sheet_part(ctx, name, position, prescan, emit, size=None):
    """One sheet of a workbook as a part: is_asset false, part_type sheet, no content of its own; an xlsx sheet's
    bytes are its unpacked size (note 2026-49-170 §3). A sheet without data isn't a part; it is listed in the
    workbook's meta."""
    safe = (pg_safe_str(str(name)) or ("Sheet %d" % position))[:PART_NAME_MAX]
    entry = {"name": safe, "position": position}
    failed = None
    try:
        data_rows, max_width = prescan()
    except SheetLimit as e:
        data_rows, max_width = None, 0
        entry["error"] = str(e)
    except Stopped:
        raise
    except Exception as e:
        data_rows, max_width = None, 0
        entry["error"] = e.code if isinstance(e, ScanFail) else type(e).__name__
        failed = e
    if data_rows == 0:
        entry.update(status="empty", rows=0)
        if ctx.progress is not None:
            ctx.progress.entry()
        return entry
    ref = ctx.next_ref()
    part = {"ref": ref, "parent_ref": ctx.parent_ref, "inner_path": safe, "name": safe, "is_asset": False, "part_type": "sheet",
            "content": None}
    if size is not None:
        part["bytes"] = size
    ctx.list_part(part)
    entry["ref"] = ref
    if data_rows is None:
        part.update(outcome="failed", bytes_out=0, **_reason_fields(_sheet_reason(failed, entry["error"])))
        entry["status"] = "error"
        ctx.part_ready(part)
        return entry
    try:
        sink, columns, verdict, dtypes = emit(ref, max_width)
        cols = _columns_json(columns, dtypes)
        if ctx.scope.write:
            res = read_result(True, meta={"header": verdict["is_header"], "header_failed": verdict["failed"]}, sink=sink, columns=cols)
        else:
            res = no_classify_result(meta={"header": verdict["is_header"], "header_failed": verdict["failed"]}, columns=cols)
        part.update(outcome="done", **_done_fields(res))
        entry.update(status="scanned", rows=data_rows, columns=len(columns))
    except Stopped:
        raise
    except SheetLimit as e:
        part.update(outcome="failed", bytes_out=0, **_reason_fields(reason("object_unreadable", reason=str(e))))
        entry["status"] = "error"
    except Exception as e:
        part.update(outcome="failed", bytes_out=0, **_reason_fields(_sheet_reason(e, type(e).__name__)))
        entry["status"] = "error"
    ctx.part_ready(part)
    return entry


def _sheet_reason(e, word):
    """A sheet's reason: scan's own where the reader gave one, else that it couldn't be read, with the class."""
    if isinstance(e, ScanFail):
        return reason(e.code, **e.params)
    return reason("object_unreadable", reason=word)


def _reason_fields(r):
    return {"code": r["code"], "params": r["params"], "text": r["text"]}


def _done_fields(res):
    return {"bytes_out": res["bytes_out"], "read": res["read"], "meta": cap_meta(res["meta"]), "rows": res["rows"],
            "chars": res["chars"], "columns": res["columns"], "extract": res["extract"]}


# ---------------------------------------------------------------------------
# 6.3 xlsx (V1 2025.41.1 streaming reader: the workbook is a container, each sheet with data a part)
# ---------------------------------------------------------------------------
def _xl_local(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else tag


def _xl_attr(elem, name):
    val = elem.get(name)
    if val is not None:
        return val
    for k, v in elem.attrib.items():
        if _xl_local(k) == name:
            return v
    return None


def _xl_iterparse(fobj, end_tags):
    from lxml import etree
    tags = ["{*}" + t for t in end_tags]
    for _event, elem in etree.iterparse(fobj, events=("end",), tag=tags, huge_tree=True, resolve_entities=False, no_network=True):
        name = _xl_local(elem.tag)
        if name in end_tags:
            yield name, elem
            elem.clear()


def _xl_is_date_format(fmt_code):
    if not fmt_code:
        return False
    return bool(_XLSX_FMT_DATE_RE.search(_XLSX_FMT_STRIP_RE.sub("", fmt_code)))


def _xl_date_styles(zf):
    date_xf = set()
    try:
        if "xl/styles.xml" not in zf.namelist():
            return date_xf
        custom = set()
        xf_numfmt = []
        with zf.open("xl/styles.xml") as fh:
            for name, elem in _xl_iterparse(fh, {"numFmt", "cellXfs"}):
                if name == "numFmt":
                    fid = _xl_attr(elem, "numFmtId")
                    if fid is not None and _xl_is_date_format(_xl_attr(elem, "formatCode")):
                        custom.add(int(fid))
                else:
                    for xf in elem:
                        if _xl_local(xf.tag) == "xf":
                            fid = _xl_attr(xf, "numFmtId")
                            xf_numfmt.append(int(fid) if fid is not None else 0)
        for idx, fid in enumerate(xf_numfmt):
            if fid in _XLSX_BUILTIN_DATE_FMTS or fid in custom:
                date_xf.add(idx)
    except Exception:
        pass
    return date_xf


def _xl_shared_strings(zf, ctx):
    shared = []
    if "xl/sharedStrings.xml" not in zf.namelist():
        return shared
    total = 0
    with zf.open("xl/sharedStrings.xml") as fh:
        for _name, si in _xl_iterparse(fh, {"si"}):
            parts = []
            for child in si.iter():
                cname = _xl_local(child.tag)
                if cname == "rPh":
                    for t in child.iter():
                        t.text = None
                elif cname == "t" and child.text:
                    parts.append(child.text)
            text = "".join(parts)
            shared.append(text)
            total += len(text)
            if len(shared) % 10000 == 0:
                ctx.check()
            if len(shared) > _XLSX_SHARED_MAX_ENTRIES or total > _XLSX_SHARED_MAX_BYTES:
                raise SheetLimit("shared strings exceed the limit")
    return shared


def _xl_sheets(zf):
    rels = {}
    rels_path = "xl/_rels/workbook.xml.rels"
    if rels_path in zf.namelist():
        with zf.open(rels_path) as fh:
            for _n, rel in _xl_iterparse(fh, {"Relationship"}):
                rid = _xl_attr(rel, "Id")
                target = _xl_attr(rel, "Target") or ""
                if target.startswith("/"):
                    target = target.lstrip("/")
                elif not target.startswith("xl/"):
                    target = "xl/" + target
                rels[rid] = target
    sheets = []
    date1904 = False
    names = set(zf.namelist())
    with zf.open("xl/workbook.xml") as fh:
        for name, elem in _xl_iterparse(fh, {"sheet", "workbookPr"}):
            if name == "workbookPr":
                date1904 = str(_xl_attr(elem, "date1904")).lower() in ("1", "true")
                continue
            target = rels.get(_xl_attr(elem, "id"))
            if target is None:
                target = "xl/worksheets/sheet%s.xml" % _xl_attr(elem, "sheetId")
            if target in names:
                sheets.append({"name": _xl_attr(elem, "name"), "target": target})
    return sheets, date1904


def _xl_render_date(serial, date1904):
    if 0 <= serial < 1:
        total = round(serial * 86400)
        h, rem = divmod(total, 3600)
        m, s = divmod(rem, 60)
        return "%02d:%02d:%02d" % (h, m, s)
    epoch = dt.datetime(1904, 1, 1) if date1904 else dt.datetime(1899, 12, 30)
    d = epoch + dt.timedelta(days=serial)
    if abs(serial - int(serial)) < 1e-9:
        return d.strftime("%Y-%m-%d")
    return d.strftime("%Y-%m-%d %H:%M:%S")


def _xl_split_ref(cell_ref):
    for i, ch in enumerate(cell_ref):
        if "0" <= ch <= "9":
            return cell_ref[:i], cell_ref[i:]
    return cell_ref, ""


@lru_cache(maxsize=None)
def _xl_col2idx(letters):
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A")) + 1
    return idx


def _xl_render_cell(cell, shared, date_xf, date1904):
    ctype = _xl_attr(cell, "t") or ""
    style = _xl_attr(cell, "s")
    raw = None
    inline = None
    for child in cell:
        cname = _xl_local(child.tag)
        if cname == "v":
            raw = child.text
        elif cname == "is":
            inline = "".join(t.text for t in child.iter() if _xl_local(t.tag) == "t" and t.text)
    if ctype == "inlineStr":
        return (inline if inline else None), _T_STR
    if raw is None or raw == "":
        return None, _T_STR
    if ctype == "s":
        try:
            text = shared[int(raw)]
        except (ValueError, IndexError):
            text = raw
        return (text if text != "" else None), _T_STR
    if ctype == "str":
        return raw, _T_STR
    if ctype == "b":
        return ("TRUE" if raw.strip() == "1" else "FALSE"), _T_BOOL
    if ctype == "e":
        return raw, _T_ERR
    try:
        if style is not None and int(style) in date_xf:
            return _xl_render_date(float(raw), date1904), _T_DATE
    except (ValueError, OverflowError):
        return raw, _T_NUM
    return raw, _T_NUM


def _xl_typed_rows(zf, target, shared, date_xf, date1904, watch=None, size=None):
    """A sheet's rows. watch: the workbook's Progress; every sheet is read twice (its width and header, then its
    extract), so each pass counts half its unpacked size (note 2026-49-163 §5)."""
    seq_row = 0
    with zf.open(target) as fh:
        if watch is not None:
            watch.reading(fh, size, 0.5)
        for _name, row in _xl_iterparse(fh, {"row"}):
            r_attr = _xl_attr(row, "r")
            seq_row = int(r_attr) if r_attr else seq_row + 1
            out = []
            seq_col = -1
            for cell in row:
                if _xl_local(cell.tag) != "c":
                    continue
                ref = _xl_attr(cell, "r")
                if ref:
                    ci = _xl_col2idx(_xl_split_ref(ref)[0]) - 1
                else:
                    ci = seq_col + 1
                seq_col = ci
                val, ntype = _xl_render_cell(cell, shared, date_xf, date1904)
                while len(out) < ci:
                    out.append(None)
                out.append((val, ntype) if val is not None else None)
            while out and out[-1] is None:
                out.pop()
            if out:
                yield seq_row, out
    if watch is not None:
        watch.member_end(size, 0.5)


def _prescan(make_rows, ctx):
    data_rows = 0
    max_width = 0
    for _num, typed in make_rows():
        data_rows += 1
        if data_rows % 1024 == 0:
            ctx.check()
        if len(typed) > max_width:
            max_width = len(typed)
    return data_rows, max_width


def _workbook_result(ctx, sheet_list, meta_extra=None):
    meta = {"is_container": True, "shape": "workbook", "sheets": sheet_list}
    if meta_extra:
        meta.update(meta_extra)
    return read_result(False, "container", meta=meta)


def read_xlsx(src, ctx, ti):
    """A workbook's sheets by ds_rows, the compiled walk (note 2026-49-180 §3), when it is there and on; otherwise,
    and for a workbook it can't read exactly as the present walk reads it, the present walk."""
    if ctx.settings.compiled_walk and ds_rows_module() is not None:
        try:
            res = read_xlsx_compiled(src, ctx, ti)
            ctx.scope.note("workbooks_compiled")
            return res
        except HandBack as hb:
            ctx.scope.note("workbooks_back_" + hb.code)
    return _read_xlsx_python(src, ctx, ti)


def _read_xlsx_python(src, ctx, ti):
    with src.open() as fh:
        zf = zipfile.ZipFile(fh)
        sheets, date1904 = _xl_sheets(zf)
        date_xf = _xl_date_styles(zf)
        try:
            shared = _xl_shared_strings(zf, ctx)
        except SheetLimit as e:
            raise ScanFail("object_unreadable", reason=str(e))
        sheet_list = []
        sizes = [_member_size(zf, sh["target"]) for sh in sheets]
        prog = ctx.progress
        watch = None
        if prog is not None and ctx.depth == 1:
            prog.begin("workbook", entries_total=len(sheets), bytes_total=sum(sizes))
            watch = prog
        elif prog is not None:
            prog.add_entries(len(sheets))
        for i, sh in enumerate(sheets):
            ctx.check()

            def make_rows(sh=sh, size=sizes[i]):
                return _xl_typed_rows(zf, sh["target"], shared, date_xf, date1904, watch=watch, size=size)

            entry = sheet_part(ctx, sh["name"], i + 1, lambda mk=make_rows: _prescan(mk, ctx),
                               lambda ref, w, mk=make_rows, nm=sh["name"]: emit_rowshape(mk, nm, ctx, ref, w), size=sizes[i])
            if watch is not None and entry.get("status") in ("empty", "error"):
                watch.member_end(sizes[i], 0.5)         # no second pass for an empty sheet or one that failed
            sheet_list.append(entry)
        try:
            props = office_properties(zf)
        except Exception:
            props = {}
        return _workbook_result(ctx, sheet_list, props)


# ---------------------------------------------------------------------------
# 6.3a xlsx by ds_rows, the compiled walk (note 2026-49-180 §3)
#   Python's zipfile finds each member as ZipFile.open would, with the same checks; ds_rows inflates it, checks it as
#   lxml would and walks it in steps. Every sheet's first walk comes before anything is listed, so a workbook the
#   library refuses (RowsError) goes back to the present walk whole, and the present walk gives what it gives today.
#   Each step is a few thousand rows: a stop is obeyed between them, and in_hand's counts move.
# ---------------------------------------------------------------------------
_DS_ROWS = []                       # [module or None], found once
SHEET_STEP_ROWS = 20000             # rows a first-walk step takes before scan looks for a stop
SHEET_PART_ROWS = 16384             # rows the second walk gives at a time, and ...
SHEET_PART_CHARS = 16 * _MB         # ... at most this many characters
SHARED_STEP = 20000                 # shared strings read before scan looks for a stop


_DS_ROWS_NAMES = ("__version__", "Workbook", "RowsError")


def ds_rows_module():
    """ds_rows when the image has it (linux/amd64), else None: the present walk reads every workbook. A module of that
    name without the library's own names is not it (the crate's source folder beside ds_scan.py imports as an empty
    namespace package where the wheel isn't installed): not installed."""
    if not _DS_ROWS:
        try:
            import ds_rows
            if not all(hasattr(ds_rows, n) for n in _DS_ROWS_NAMES):
                ds_rows = None
            _DS_ROWS.append(ds_rows)
        except Exception:
            _DS_ROWS.append(None)
    return _DS_ROWS[0]


class _Inflated(object):
    """For Progress: how far a member's walk is, as the handle's tell() would say; set by the reading thread between steps."""

    def __init__(self):
        self.n = 0

    def tell(self):
        return self.n


def _xl_member(zf, fh, name):
    """Where a member's bytes are, found as ZipFile.open finds them, with its checks: (data offset, compressed size,
    size, method, crc). HandBack for anything ZipFile.open would refuse, or that the library doesn't inflate."""
    import struct
    try:
        info = zf.getinfo(name)
    except KeyError:
        raise HandBack("member")
    if info.flag_bits & 0x61 or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise HandBack("member")
    try:
        fh.seek(info.header_offset)
        head = fh.read(30)
        if len(head) != 30 or head[:4] != b"PK\x03\x04":
            raise HandBack("member")
        flags, = struct.unpack("<H", head[6:8])
        n_name, n_extra = struct.unpack("<HH", head[26:30])
        raw = fh.read(n_name)
        fname = raw.decode("utf-8") if flags & 0x800 else raw.decode(zf.metadata_encoding or "cp437")
    except (OSError, UnicodeDecodeError, struct.error):
        raise HandBack("member")
    if fname != info.orig_filename:
        raise HandBack("member")
    offset = info.header_offset + 30 + n_name + n_extra
    end = getattr(info, "_end_offset", None)
    if end is not None and offset + info.compress_size > end:
        raise HandBack("member")
    return (offset, info.compress_size, info.file_size, info.compress_type, info.CRC)


def _rows_error(e):
    return HandBack("rows_" + (str(e.args[0]) if e.args else "error"))


def read_xlsx_compiled(src, ctx, ti):
    rows_lib = ds_rows_module()
    with src.open() as fh:
        zf = zipfile.ZipFile(fh)
        sheets, date1904 = _xl_sheets(zf)
        date_xf = _xl_date_styles(zf)
        names = set(zf.namelist())
        shared_m = _xl_member(zf, fh, "xl/sharedStrings.xml") if "xl/sharedStrings.xml" in names else None
        members = [_xl_member(zf, fh, sh["target"]) for sh in sheets]
        sizes = [_member_size(zf, sh["target"]) for sh in sheets]
        try:
            if src.data is None:
                fd = os.dup(fh.fileno())        # the library's own descriptor: read by position, closed by it, never by path
                wb = rows_lib.Workbook(fd, None, sorted(date_xf), date1904)
            else:
                wb = rows_lib.Workbook(None, src.data, sorted(date_xf), date1904)
            wb.shared_begin(shared_m, _XLSX_SHARED_MAX_ENTRIES, _XLSX_SHARED_MAX_BYTES)
            while not wb.shared_step(SHARED_STEP):
                ctx.check()
        except rows_lib.RowsError as e:
            if e.args and e.args[0] == "shared_limit":
                raise ScanFail("object_unreadable", reason="shared strings exceed the limit")
            raise _rows_error(e)
        except OSError:
            raise HandBack("member")
        prog = ctx.progress
        watch = None
        if prog is not None and ctx.depth == 1:
            prog.begin("workbook", entries_total=len(sheets), bytes_total=sum(sizes))
            watch = prog
        elif prog is not None:
            prog.add_entries(len(sheets))
        # every sheet's first walk, before anything is listed
        first = []
        for i, m in enumerate(members):
            pos = _Inflated()
            if watch is not None:
                watch.reading(pos, sizes[i], 0.5)
            try:
                ps = wb.prescan(m, _XLSX_LOOKAHEAD)
                while not ps.step(SHEET_STEP_ROWS):
                    pos.n = ps.inflated
                    ctx.check()
                first.append(ps.result())
            except rows_lib.RowsError as e:
                raise _rows_error(e)
            if watch is not None:
                watch.member_end(sizes[i], 0.5)
        sheet_list = []
        for i, sh in enumerate(sheets):
            ctx.check()
            n_rows, width, look = first[i]
            entry = sheet_part(ctx, sh["name"], i + 1, lambda n=n_rows, w=width: (n, w),
                               lambda ref, w, i=i, nm=sh["name"], look=look: _emit_compiled(wb, members[i], look, nm, ctx, ref, w,
                                                                                            sizes[i], watch, rows_lib),
                               size=sizes[i])
            if watch is not None and entry.get("status") in ("empty", "error"):
                watch.member_end(sizes[i], 0.5)
            sheet_list.append(entry)
        try:
            props = office_properties(zf)
        except Exception:
            props = {}
        return _workbook_result(ctx, sheet_list, props)


def _emit_compiled(wb, member, look, sheet_name, ctx, ref, max_width, size, watch, rows_lib):
    """emit_rowshape, from the compiled walk: the header decided on the first rows by the same _header_verdict, then
    the rows a part at a time into the sink, cleaned and typed by the library as clean_text and _xl_render_cell do."""
    import pyarrow as pa
    if max_width > _XLSX_COLUMN_CAP:
        raise SheetLimit("more than %d columns" % _XLSX_COLUMN_CAP)
    buffer = []
    for length, cells in look:
        row = [None] * length
        for p, v, t in cells:
            row[p] = (v, t)
        buffer.append(row)
    verdict = _header_verdict(buffer, max_width)
    columns = _column_names(verdict, max_width)
    skip = 1 if verdict["is_header"] else 0
    sink = ctx.sink(ref, "rows", "spreadsheet", columns)
    other = {"data_region": pg_safe_str(str(sheet_name))} if sheet_name is not None else None
    pos = _Inflated()
    if watch is not None:
        watch.reading(pos, size, 0.5)
    try:
        rows = wb.rows(member, skip, max_width)
        while True:
            ctx.check()
            part = rows.next_part(SHEET_PART_ROWS, SHEET_PART_CHARS)
            pos.n = rows.inflated
            if part is None:
                break
            cols, nums, chars, n = part
            arrays = [pa.StringArray.from_buffers(n, pa.py_buffer(off), pa.py_buffer(data), pa.py_buffer(valid), null_count=nulls)
                      for off, data, valid, nulls in cols]
            rownums = pa.Array.from_buffers(pa.int64(), n, [None, pa.py_buffer(nums)])
            row_chars = pa.Array.from_buffers(pa.int64(), n, [None, pa.py_buffer(chars)])
            sink.add_arrays(arrays, rownums, row_chars, other)
        counts = rows.counts()
    except BaseException:
        sink.abort()
        raise
    if watch is not None:
        watch.member_end(size, 0.5)
    dtypes = []
    for s_, n_, d_, b_, e_ in counts:
        filled = s_ + n_ + d_ + b_ + e_
        if filled and (n_ + b_) / filled >= _XLSX_DTYPE_MAJORITY:
            dtypes.append("number")
        elif filled and d_ / filled >= _XLSX_DTYPE_MAJORITY:
            dtypes.append("date")
        else:
            dtypes.append("string")
    return sink, columns, verdict, dtypes


# ---------------------------------------------------------------------------
# 6.4 xls (xlrd, the same model as xlsx)
# ---------------------------------------------------------------------------
def _xls_typed_rows(sheet, datemode):
    import xlrd
    for r in range(sheet.nrows):
        out = []
        for cell in sheet.row(r):
            ct, v = cell.ctype, cell.value
            if ct in (xlrd.XL_CELL_EMPTY, xlrd.XL_CELL_BLANK):
                out.append(None)
                continue
            if ct == xlrd.XL_CELL_TEXT:
                item = (v, _T_STR) if v != "" else None
            elif ct == xlrd.XL_CELL_NUMBER:
                item = (str(int(v)) if float(v).is_integer() and abs(v) < 1e15 else repr(float(v)), _T_NUM)
            elif ct == xlrd.XL_CELL_DATE:
                try:
                    item = (_xl_render_date(float(v), datemode == 1), _T_DATE)
                except Exception:
                    item = (repr(v), _T_NUM)
            elif ct == xlrd.XL_CELL_BOOLEAN:
                item = ("TRUE" if v else "FALSE", _T_BOOL)
            elif ct == xlrd.XL_CELL_ERROR:
                item = (xlrd.error_text_from_code.get(v, "#ERR"), _T_ERR)
            else:
                item = (str(v), _T_STR)
            out.append(item)
        while out and out[-1] is None:
            out.pop()
        if out:
            yield r + 1, out


def _xls_errors():
    """What xlrd raises on a file that isn't as the format says: its own errors, and those of its parsing. Its compound
    file reader checks with assert, so an AssertionError is a damaged file and not a fault of the worker's."""
    from xlrd import biffh, compdoc
    return (biffh.XLRDError, compdoc.CompDocError, AssertionError, struct.error, IndexError, KeyError, ValueError, TypeError,
            AttributeError, UnicodeError, OverflowError, RecursionError)


class XlsStream(object):
    """The Workbook stream of a damaged .xls, as far as the file's own sector table leads (note 2026-49-390 §6):
    data, declared (what the directory says it holds) and found (what the table leads to). Nothing is guessed: where
    the chain breaks, the stream ends."""
    __slots__ = ("data", "declared", "found")

    def __init__(self, data, declared, found):
        self.data, self.declared, self.found = data, declared, found

    @property
    def whole(self):
        return self.found >= self.declared


def _xls_streams(mem):
    """The Workbook and Book streams of a compound file whose chain xlrd won't follow to its end, whole ones first,
    each as far as the chain leads: until it ends, leaves the file, meets itself or has the declared size."""
    from xlrd import compdoc
    cd = compdoc.CompDoc(mem, logfile=io.StringIO(), ignore_workbook_corruption=True)
    out = []
    for want in ("workbook", "book"):
        for d in (cd.dirlist[i] for i in cd.dirlist[0].children):
            if (d.name or "").lower() != want or d.etype != 2 or d.tot_size <= 0:
                continue
            if d.tot_size >= cd.min_size_std_stream:
                table, size, base, held, end = cd.SAT, cd.sec_size, 512, mem, cd.mem_data_secs
            else:
                held = cd.SSCS or b""
                table, size, base, end = cd.SSAT, cd.short_sec_size, 0, len(held) // cd.short_sec_size
            need = (d.tot_size + size - 1) // size
            got, seen, sid = [], set(), d.first_SID
            while 0 <= sid < end and sid not in seen and len(got) < need:
                seen.add(sid)
                got.append(bytes(held[base + sid * size:base + (sid + 1) * size]))
                sid = table[sid] if sid < len(table) else -1
            data = b"".join(got)[:d.tot_size]
            out.append(XlsStream(data, d.tot_size, len(data)))
    return sorted(out, key=lambda st: not st.whole)


def _xls_whole_records(data):
    """A stream cut short, up to its last whole record, with an end record after it: the sheet it was cut in is read
    as far as it goes."""
    pos, n = 0, len(data)
    while pos + 4 <= n:
        code, length = struct.unpack_from("<HH", data, pos)
        if pos + 4 + length > n or (code == 0 and length == 0):
            break
        pos += 4 + length
    return data[:pos] + b"\x0a\x00\x00\x00", pos


def _xls_open(src, ctx):
    """(the workbook, XlsStream or None). A workbook xlrd can't open, for its sector chain or for what it finds at the
    chain's end, is read from the stream the file's own table leads to."""
    import xlrd

    def opened(**what):
        try:
            return xlrd.open_workbook(on_demand=True, logfile=io.StringIO(), ignore_workbook_corruption=True, **what)
        except _xls_errors() as e:
            if isinstance(e, xlrd.biffh.XLRDError) and "encrypt" in str(e).lower():
                raise ScanFail("object_encrypted")
            return None

    path, data = src.for_library(ctx)
    book = opened(filename=path) if path is not None else opened(file_contents=data)
    if book is not None:
        return book, None
    try:
        if data is None:
            with open(path, "rb") as fh:
                data = fh.read()
        streams = _xls_streams(data)
    except _xls_errors():
        raise ScanFail("workbook_damaged")
    if not streams:
        raise ScanFail("object_unreadable", reason="not a readable Excel 97-2003 workbook")
    for st in streams:
        stream = st.data
        if not st.whole:
            stream, st.found = _xls_whole_records(st.data)
        book = opened(file_contents=stream)
        if book is not None:
            return book, st
    raise ScanFail("workbook_damaged")


def read_xls(src, ctx, ti):
    book, damaged = _xls_open(src, ctx)
    try:
        names = book.sheet_names()
        sheet_list = []
        starts, cut = [], None              # of a workbook cut short: where its sheets begin, and the one it is cut in
        if damaged is not None:
            ctx.scope.note("workbooks_damaged_whole" if damaged.whole else "workbooks_damaged_part")
            if not damaged.whole:
                starts = [x if isinstance(x, int) else 0 for x in (getattr(book, "_sh_abs_posn", None) or ())]
                cut = max((x, i) for i, x in enumerate(starts) if x < damaged.found)[1] if any(x < damaged.found for x in starts) else None
        prog = ctx.progress
        if prog is not None and ctx.depth == 1:
            prog.begin("workbook", entries_total=len(names), count_bytes=False)   # the sheets share one stream
        elif prog is not None:
            prog.add_entries(len(names))
        for i, nm in enumerate(names):
            ctx.check()

            def make_rows(i=i):
                if i < len(starts) and starts[i] >= damaged.found:
                    raise ScanFail("sheet_lost")
                try:
                    sheet = book.sheet_by_index(i)
                except MemoryError:
                    raise
                except _xls_errors():
                    raise ScanFail("workbook_damaged")
                return _xls_typed_rows(sheet, book.datemode)

            entry = sheet_part(ctx, nm, i + 1, lambda mk=make_rows: _prescan(mk, ctx),
                               lambda ref, w, mk=make_rows, n=nm: emit_rowshape(mk, n, ctx, ref, w))
            try:
                book.unload_sheet(i)
            except Exception:
                pass
            if i == cut and entry.get("status") == "scanned":
                entry["cut"] = True         # read to where the workbook is cut
            sheet_list.append(entry)
        if damaged is None:
            return _workbook_result(ctx, sheet_list)
        if not any(e.get("status") in ("scanned", "empty") for e in sheet_list):
            raise ScanFail("workbook_damaged")
        return _workbook_result(ctx, sheet_list, {"damaged": {"bytes": damaged.declared, "bytes_found": damaged.found}})
    finally:
        try:
            book.release_resources()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 6.5 csv: streamed with the csv module, typed by pattern, header by the same confidence rules
# ---------------------------------------------------------------------------
_NUM_RE = re.compile(r"^[-+]?(\d{1,3}(,\d{3})+|\d+)?(\.\d+)?([eE][-+]?\d+)?%?$")
_DATE_RE = re.compile(r"^(\d{4}-\d{1,2}-\d{1,2}([ T]\d{1,2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?)?"
                      r"|\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}|\d{1,2}[ -][A-Za-z]{3,9}[ -]\d{2,4})$")
_BOOL_VALUES = {"true", "false", "yes", "no"}
CSV_FIELD_LIMIT = 16 * _MB
_DELIMS = {",": "comma", ";": "semicolon", "\t": "tab", "|": "pipe"}


def _type_of(value):
    v = value.strip()
    if not v:
        return None
    if _NUM_RE.match(v) and _DIGIT_RE.search(v):           # a match holds only [-+,.eE%] and \d, so a digit there is a \d
        return (value, _T_NUM)
    if _DATE_RE.match(v):
        return (value, _T_DATE)
    if v.lower() in _BOOL_VALUES:
        return (value, _T_BOOL)
    return (value, _T_STR)


_DIGIT_RE = re.compile(r"\d")
_ESCAPED_RE = re.compile("[\udc80-\udcff]")


def _fix_cell(s):
    """A cell read with surrogateescape: bytes that weren't UTF-8 are read again as cp1252."""
    if not s.isascii() and _ESCAPED_RE.search(s):
        return s.encode("utf-8", "surrogateescape").decode("cp1252", errors="replace")
    return s


def _csv_delimiter(src):
    if src.ext in ("tsv", "tab"):
        return "\t"
    head = decode_bytes(src.head[:8192])
    try:
        return csv.Sniffer().sniff(head, delimiters=",;\t|").delimiter
    except csv.Error:
        return ","


def _csv_rows(src, delim):
    def gen():
        csv.field_size_limit(CSV_FIELD_LIMIT)
        with src.open() as raw:
            enc = _bom_encoding(src.head or b"")
            text = io.TextIOWrapper(raw, encoding=enc or "utf-8", errors="replace" if enc else "surrogateescape", newline="")
            n = 0
            for rec in csv.reader(text, delimiter=delim):
                n += 1
                out = [(_type_of(_fix_cell(v)) if v != "" else None) for v in rec]
                while out and out[-1] is None:
                    out.pop()
                if out:
                    yield n, out
    return gen


def read_csv(src, ctx, ti):
    delim = _csv_delimiter(src)
    if ctx.settings.fast_delimited:
        try:
            res = read_delimited_fast(src, ctx, delim)
            ctx.scope.note("delimited_fast")
            return res
        except HandBack as hb:
            ctx.scope.note("delimited_back_" + hb.code)
    return _read_csv_python(src, ctx, ti, delim)


def _read_csv_python(src, ctx, ti, delim):
    make_rows = _csv_rows(src, delim)
    try:
        data_rows, width = _prescan(make_rows, ctx)
    except csv.Error:
        # a field past the limit, or a file the csv module can't follow: read as text lines
        return read_text(src, ctx, ti, obj_type="text")
    if width > _XLSX_COLUMN_CAP:
        return read_text(src, ctx, ti, obj_type="text")
    if not ctx.scope.write:
        buffer = []
        for numbered in make_rows():
            buffer.append(numbered)
            if len(buffer) >= _XLSX_LOOKAHEAD:
                break
        verdict = _header_verdict([r for _n, r in buffer], width)
        columns = _column_names(verdict, width)
        return no_classify_result(meta={"delimiter": _DELIMS.get(delim, "other"), "header": verdict["is_header"]},
                                  columns=[{"name": c, "pos": i, "dtype": "string"} for i, c in enumerate(columns)])
    sink, columns, verdict, dtypes = emit_rowshape(make_rows, None, ctx, _sink_ref(ctx), width, obj_type="table", region=False)
    meta = {"delimiter": _DELIMS.get(delim, "other"), "header": verdict["is_header"], "header_failed": verdict["failed"]}
    return read_result(True, meta=meta, sink=sink, columns=_columns_json(columns, dtypes))


# ---------------------------------------------------------------------------
# 6.5a delimited files by pyarrow (note 2026-49-180 §2): the same results as _read_csv_python, or the file goes back
#   Read in 8 MB blocks, twice. Pass 1: the checks, the width, the first 100 rows (the header decided by the same
#   _type_of and _header_verdict). Pass 2: blank cells, clean_text's steps, _type_of's counts and the keys on whole
#   columns, a block at a time, into parts cut where Sink.add_row cuts them. A file it can't read exactly as the
#   present way reads it is handed back before a part is written, with a fixed code: uneven_width, encoding,
#   nul_or_odd_whitespace, newer_unicode, field_limit, columns, empty, reader_error. The reader's own message is never
#   kept: it quotes the row it stopped on.
# ---------------------------------------------------------------------------
FAST_BLOCK_BYTES = 8 * _MB
# whitespace Python's strip() removes and Arrow's ASCII trim doesn't, and NUL: a file holding any is read the present way
_FAST_ODD_RE = "[\\x00\\x1c-\\x1f\\x{85}\\x{a0}\\x{1680}\\x{2000}-\\x{200a}\\x{2028}\\x{2029}\\x{202f}\\x{205f}\\x{3000}]"
# clean_text's translate table as one class: every control character but LF and CR (CR is made LF first)
_FAST_CONTROLS_RE = "[\\x00-\\x09\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x{9f}]"
# pyarrow's utf8_normalize carries its utf8proc's Unicode (pyarrow 26.0.1: utf8proc 2.12.0, Unicode 18.0.0); clean_text
# carries Python's (3.13: Unicode 15.1), as ds_rows does. By Unicode's normalization stability the two give the same NFC
# for any text of characters Unicode 15.1 assigns. They can differ only where a character 15.1 leaves unassigned has, in
# the newer Unicode, a decomposition or a combining class, or is part of another's decomposition. A file holding one of
# those goes the present way: newer_unicode (note 2026-49-185 §3.4). The set for the pinned pyarrow, as
# newer_unicode_ranges(compute=True) finds it (116 characters); for any other pyarrow it is found once, at first need.
_NEWER_UNICODE_PYARROW = "26.0.1"
_NEWER_UNICODE_RANGES = (
    (0x5C8, 0x5C9), (0x897, 0x897), (0x1ACF, 0x1AF0), (0x105C9, 0x105C9), (0x105D2, 0x105D2), (0x105DA, 0x105DA),
    (0x105E4, 0x105E4), (0x10D69, 0x10D6D), (0x10ECB, 0x10ECF), (0x10EF0, 0x10EFB), (0x11382, 0x11385), (0x1138B,
    0x1138B), (0x1138E, 0x1138E), (0x11390, 0x11391), (0x113B8, 0x113B8), (0x113BB, 0x113BB), (0x113C2, 0x113C2),
    (0x113C5, 0x113C5), (0x113C7, 0x113C9), (0x113CE, 0x113D0), (0x1611E, 0x16129), (0x1612F, 0x1612F), (0x16D63,
    0x16D63), (0x16D67, 0x16D6A), (0x1D127, 0x1D128), (0x1D250, 0x1D252), (0x1D25B, 0x1D25C), (0x1D25F, 0x1D25F),
    (0x1D280, 0x1D281), (0x1E5EE, 0x1E5EF), (0x1E6E3, 0x1E6E3), (0x1E6E6, 0x1E6E6), (0x1E6EE, 0x1E6EF), (0x1E6F5,
    0x1E6F5))
_NEWER_UNICODE = []
_NEWER_UNICODE_LOCK = threading.Lock()


def newer_unicode_ranges(compute=False):
    """The characters Unicode 15.1 leaves unassigned that pyarrow's NFC doesn't leave alone, as (first, last) ranges:
    a decomposition (NFD changes it), a combining class (NFD moves it past U+0334, class 1, or U+0345, class 240), or a
    place in another's decomposition."""
    import pyarrow as pa
    import pyarrow.compute as pc
    if not compute and pa.__version__ == _NEWER_UNICODE_PYARROW:
        return _NEWER_UNICODE_RANGES
    cn = [cp for cp in range(0x110000) if not 0xD800 <= cp <= 0xDFFF and unicodedata.category(chr(cp)) == "Cn"]
    chars = [chr(cp) for cp in cn]
    arr = pa.array(chars)
    nfd = pc.utf8_normalize(arr, form="NFD")
    low = pa.array(["a" + c + "\u0334" for c in chars])
    high = pa.array(["a\u0345" + c for c in chars])
    moved = pc.or_(pc.not_equal(nfd, arr), pc.or_(pc.not_equal(pc.utf8_normalize(low, form="NFD"), low),
                                                   pc.not_equal(pc.utf8_normalize(high, form="NFD"), high)))
    found = set()
    for cp, m, d in zip(cn, moved.to_pylist(), nfd.to_pylist()):
        if m:
            found.add(cp)
            found.update(ord(ch) for ch in d if unicodedata.category(ch) == "Cn")
    ranges = []
    for cp in sorted(found):
        if ranges and ranges[-1][1] == cp - 1:
            ranges[-1][1] = cp
        else:
            ranges.append([cp, cp])
    return tuple((a, b) for a, b in ranges)


def _fast_newer_re():
    """newer_unicode_ranges() as one RE2 class, or None when there are none."""
    with _NEWER_UNICODE_LOCK:
        if not _NEWER_UNICODE:
            ranges = newer_unicode_ranges()
            _NEWER_UNICODE.append(("[" + "".join("\\x{%x}" % a if a == b else "\\x{%x}-\\x{%x}" % (a, b) for a, b in ranges)
                                   + "]") if ranges else None)
        return _NEWER_UNICODE[0]


class HandBack(Exception):
    """The fast way can't read this object exactly as the present way reads it: it goes the present way."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _fast_first_width(src, delim):
    """The first record's width, as the csv module counts it: pyarrow is told this many columns, and refuses a row
    of any other width."""
    csv.field_size_limit(CSV_FIELD_LIMIT)
    try:
        with src.open() as raw:
            text = io.TextIOWrapper(raw, encoding="utf-8-sig", newline="")
            rec = next(csv.reader(text, delimiter=delim), [])
    except (UnicodeDecodeError, csv.Error, ValueError):
        raise HandBack("encoding")
    return len(rec)


def _fast_blocks(src, ctx, delim, ncols):
    """The file's blocks as text columns, one thread for the reader, an empty cell as "" and never null."""
    import pyarrow as pa
    import pyarrow.compute as pc
    import pyarrow.csv as pacsv
    names = ["f%d" % i for i in range(ncols)]
    ro = pacsv.ReadOptions(column_names=names, use_threads=False, block_size=FAST_BLOCK_BYTES)
    po = pacsv.ParseOptions(delimiter=delim, quote_char='"', double_quote=True, escape_char=False, newlines_in_values=True,
                            ignore_empty_lines=False)
    co = pacsv.ConvertOptions(column_types={n: pa.string() for n in names}, strings_can_be_null=False,
                              quoted_strings_can_be_null=False, check_utf8=True)
    with src.open() as raw:
        try:
            for batch in pacsv.open_csv(raw, read_options=ro, parse_options=po, convert_options=co):
                ctx.check()
                if batch.num_columns != ncols:
                    raise HandBack("uneven_width")
                yield [pc.fill_null(batch.column(j), "") for j in range(ncols)]
        except (pa.ArrowInvalid, pa.ArrowNotImplementedError, pa.ArrowTypeError) as e:
            msg = str(e)
            if "Expected" in msg and "columns" in msg:
                raise HandBack("uneven_width")
            if "UTF8" in msg or "UTF-8" in msg or "utf8" in msg:
                raise HandBack("encoding")
            raise HandBack("reader_error")


def _fast_types(raw, keep, all_ascii):
    """_type_of's counts for one column's kept cells (s, n, d, b): each test only on the cells the one before didn't
    take, with _NUM_RE's and _DATE_RE's own patterns. A cell that isn't ASCII is typed by _type_of itself."""
    import pyarrow as pa
    import pyarrow.compute as pc
    counts = {"s": 0, "n": 0, "d": 0, "b": 0, "e": 0}
    ascii_ = None if all_ascii else pc.string_is_ascii(raw)
    sel = keep if all_ascii else pc.and_(keep, ascii_)
    v = pc.ascii_trim_whitespace(pc.filter(raw, sel))
    n_all = len(v)
    num = pc.and_(pc.match_substring_regex(v, _NUM_RE.pattern), pc.match_substring_regex(v, r"\d"))
    counts["n"] = pc.sum(num).as_py() or 0
    v = pc.filter(v, pc.invert(num))
    date = pc.match_substring_regex(v, _DATE_RE.pattern)
    counts["d"] = pc.sum(date).as_py() or 0
    v = pc.filter(v, pc.invert(date))
    counts["b"] = pc.sum(pc.is_in(pc.ascii_lower(v), value_set=pa.array(sorted(_BOOL_VALUES)))).as_py() or 0
    counts["s"] = n_all - counts["n"] - counts["d"] - counts["b"]
    if not all_ascii:
        for value in pc.filter(raw, pc.and_(keep, pc.invert(ascii_))).to_pylist():
            t = _type_of(value)
            if t is not None:
                counts[t[1]] += 1
    return counts


def _fast_clean(col, all_ascii, printable):
    """clean_text on a whole column. A column of printable ASCII is left as it is, as clean_text leaves such a cell."""
    import pyarrow.compute as pc
    if printable:
        return col
    s = pc.replace_substring(col, "\r\n", "\n")
    if not all_ascii:
        s = pc.if_else(pc.string_is_ascii(s), s, pc.utf8_normalize(s, form="NFC"))
    s = pc.replace_substring(s, "\r", "\n")
    return pc.replace_substring_regex(s, _FAST_CONTROLS_RE, " ")


def read_delimited_fast(src, ctx, delim):
    import pyarrow as pa
    import pyarrow.compute as pc
    head = src.head or b""
    if src.size == 0:
        raise HandBack("empty")
    if head.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
        raise HandBack("encoding")
    ncols = _fast_first_width(src, delim)
    if ncols < 1:
        raise HandBack("empty")
    if ncols > _XLSX_COLUMN_CAP:
        raise HandBack("columns")
    # pass 1: the checks, the width, the first rows with something in them
    has = [False] * ncols
    first = []
    offset = 0
    for cols in _fast_blocks(src, ctx, delim, ncols):
        nonblank_any = None
        for j, c in enumerate(cols):
            if (pc.max(pc.utf8_length(c)).as_py() or 0) >= CSV_FIELD_LIMIT:
                raise HandBack("field_limit")
            if pc.all(pc.ascii_is_printable(c)).as_py() is False:
                if pc.any(pc.match_substring_regex(c, _FAST_ODD_RE)).as_py():
                    raise HandBack("nul_or_odd_whitespace")
                newer = _fast_newer_re()
                if newer is not None and pc.any(pc.match_substring_regex(c, newer)).as_py():
                    raise HandBack("newer_unicode")
            nb = pc.invert(pc.equal(pc.ascii_trim_whitespace(c), ""))
            if not has[j] and pc.any(nb).as_py():
                has[j] = True
            nonblank_any = nb if nonblank_any is None else pc.or_(nonblank_any, nb)
        if len(first) < _XLSX_LOOKAHEAD and len(cols[0]):
            idx = pc.indices_nonzero(nonblank_any).slice(0, _XLSX_LOOKAHEAD - len(first))
            if len(idx):
                picked = [pc.take(c, idx).to_pylist() for c in cols]
                for k, i in enumerate(idx.to_pylist()):
                    first.append((offset + i + 1, [picked[j][k] for j in range(ncols)]))
        offset += len(cols[0])
    width = max([j + 1 for j in range(ncols) if has[j]] or [0])
    if width == 0:
        raise HandBack("empty")
    buffer = []
    for _n, vals in first:
        out = [(_type_of(vals[j]) if vals[j] != "" else None) for j in range(width)]
        while out and out[-1] is None:
            out.pop()
        buffer.append(out)
    verdict = _header_verdict(buffer, width)
    columns = _column_names(verdict, width)
    meta = {"delimiter": _DELIMS.get(delim, "other"), "header": verdict["is_header"]}
    if not ctx.scope.write:
        return no_classify_result(meta=meta, columns=[{"name": c, "pos": i, "dtype": "string"} for i, c in enumerate(columns)])
    header_rec = first[0][0] if verdict["is_header"] else 0
    # pass 2: the rows, a block at a time, into parts as they fill
    sink = ctx.sink(_sink_ref(ctx), "rows", "table", columns)
    counts = [{"s": 0, "n": 0, "d": 0, "b": 0, "e": 0} for _ in range(width)]
    offset = 0
    try:
        for cols in _fast_blocks(src, ctx, delim, ncols):
            nb_rows = len(cols[0])
            blank = [pc.equal(pc.ascii_trim_whitespace(cols[j]), "") for j in range(width)]
            keep_row = pc.invert(blank[0])
            for j in range(1, width):
                keep_row = pc.or_(keep_row, pc.invert(blank[j]))
            if header_rec and offset < header_rec <= offset + nb_rows:
                keep_row = pc.and_(keep_row, pc.not_equal(pa.array(range(offset + 1, offset + nb_rows + 1), pa.int64()), header_rec))
            kept = pc.indices_nonzero(keep_row)
            rownums = pc.add(pc.cast(kept, pa.int64()), offset + 1)
            offset += nb_rows
            if len(kept) == 0:
                continue
            cleaned, row_chars = [], None
            for j in range(width):
                col = pc.take(cols[j], kept)
                b = pc.take(blank[j], kept)
                printable = pc.all(pc.ascii_is_printable(col)).as_py() is not False
                all_ascii = printable or pc.all(pc.string_is_ascii(col)).as_py() is not False
                c = _fast_types(col, pc.invert(b), all_ascii)
                for key in c:
                    counts[j][key] += c[key]
                cl = pc.if_else(b, pa.scalar(None, pa.string()), _fast_clean(col, all_ascii, printable))
                cleaned.append(cl)
                ln = pc.fill_null(pc.utf8_length(cl), 0)
                row_chars = ln if row_chars is None else pc.add(row_chars, ln)
            sink.add_arrays(cleaned, rownums, pc.cast(row_chars, pa.int64()), None)
    except BaseException:
        sink.abort()
        raise
    dtypes = []
    for c in counts:
        filled = c["s"] + c["n"] + c["d"] + c["b"] + c["e"]
        if filled and (c["n"] + c["b"]) / filled >= _XLSX_DTYPE_MAJORITY:
            dtypes.append("number")
        elif filled and c["d"] / filled >= _XLSX_DTYPE_MAJORITY:
            dtypes.append("date")
        else:
            dtypes.append("string")
    meta["header_failed"] = verdict["failed"]
    return read_result(True, meta=meta, sink=sink, columns=_columns_json(columns, dtypes))


# ---------------------------------------------------------------------------
# 6.6 json: a list of flat records is a table (note 2026-49-289 §2.4); anything else one row per top-level key of
#     each record; a large or invalid file is read as text lines
# ---------------------------------------------------------------------------
JSON_MAX_BYTES = 64 * _MB
JSON_RECORDS_MAX_COLUMNS = _XLSX_COLUMN_CAP     # the keys of all records together; more, and the file is read as before
JSON_RECORD_MAX_CHARS = 16 * _MB                # one record's text; longer, and the file is read as before
JSON_RECORDS_CHUNK = 4 * _MB
JSON_LINES_EXT = ("jsonl", "ndjson")


class _NotRecords(Exception):
    """The file isn't a list of flat records: it is read as before. Its argument is a fixed word, never a value."""


def _json_scalar(v):
    """A record's value as its row's text, with its kind for the column's dtype: (text, kind). A nested value isn't."""
    if v is None:
        return None, None
    if v is True or v is False:
        return ("true" if v else "false"), _T_BOOL
    if isinstance(v, str):
        return v, _T_STR
    if isinstance(v, (int, float)):
        return json.dumps(v), _T_NUM
    raise _NotRecords("nested")


def _json_text_reader(src):
    """The file as text: the encoding its BOM names, else UTF-8, strictly (JSON's own rule): a file that isn't is
    read as before."""
    enc = _bom_encoding(src.head or b"") or "utf-8"
    fh = src.open()
    return fh, codecs.getincrementaldecoder("utf-8-sig" if enc == "utf-8" else enc)(errors="strict")


def _iter_json_lines(src, ctx):
    """JSON Lines: one object a line; blank lines are passed over."""
    fh, dec = _json_text_reader(src)
    try:
        buf = ""
        n = 0
        eof = False
        while not eof:
            chunk = fh.read(JSON_RECORDS_CHUNK)
            try:
                text = dec.decode(chunk, final=not chunk)
            except UnicodeDecodeError:
                raise _NotRecords("encoding")
            eof = not chunk
            buf += text
            lines = buf.split("\n")
            buf = "" if eof else lines.pop()
            if len(buf) > JSON_RECORD_MAX_CHARS:
                raise _NotRecords("record_size")
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                n += 1
                if n % 256 == 0:
                    ctx.check()
                if len(line) > JSON_RECORD_MAX_CHARS:
                    raise _NotRecords("record_size")
                try:
                    rec = json.loads(line)
                except (ValueError, RecursionError):
                    raise _NotRecords("invalid")
                if not isinstance(rec, dict):
                    raise _NotRecords("not_an_object")
                yield rec
    finally:
        fh.close()


def _iter_json_array(src, ctx):
    """A JSON array of objects, decoded one element at a time from 4 MB pieces, so memory holds one record at most."""
    fh, dec = _json_text_reader(src)
    decoder = json.JSONDecoder()
    try:
        state = {"buf": "", "pos": 0, "eof": False}

        def more():
            if state["eof"]:
                return False
            chunk = fh.read(JSON_RECORDS_CHUNK)
            try:
                text = dec.decode(chunk, final=not chunk)
            except UnicodeDecodeError:
                raise _NotRecords("encoding")
            if not chunk:
                state["eof"] = True
            state["buf"] = state["buf"][state["pos"]:] + text
            state["pos"] = 0
            return bool(text) or not state["eof"]

        def skip_ws():
            while True:
                buf, pos = state["buf"], state["pos"]
                while pos < len(buf) and buf[pos] in " \t\r\n":
                    pos += 1
                state["pos"] = pos
                if pos < len(buf):
                    return buf[pos]
                if not more():
                    return None

        if skip_ws() != "[":
            raise _NotRecords("not_a_list")
        state["pos"] += 1
        first = True
        n = 0
        while True:
            c = skip_ws()
            if c is None:
                raise _NotRecords("invalid")
            if c == "]":
                state["pos"] += 1
                if skip_ws() is not None:
                    raise _NotRecords("invalid")
                return
            if not first:
                if c != ",":
                    raise _NotRecords("invalid")
                state["pos"] += 1
                if skip_ws() is None:
                    raise _NotRecords("invalid")
            first = False
            while True:
                try:
                    rec, end = decoder.raw_decode(state["buf"], state["pos"])
                    break
                except ValueError:
                    if len(state["buf"]) - state["pos"] > JSON_RECORD_MAX_CHARS:
                        raise _NotRecords("record_size")
                    if not more():
                        raise _NotRecords("invalid")
                except RecursionError:
                    raise _NotRecords("nested")
            if not isinstance(rec, dict):
                raise _NotRecords("not_an_object")
            if end - state["pos"] > JSON_RECORD_MAX_CHARS:
                raise _NotRecords("record_size")
            state["pos"] = end
            n += 1
            if n % 256 == 0:
                ctx.check()
            yield rec
    finally:
        fh.close()


def read_json_records(src, ctx, lines):
    """A JSON array of objects, or JSON Lines, whose values are all text, numbers, true, false or null: one row a record,
    one column a key (note 2026-49-289 §2.4). Two passes over the file, each holding one record at most: the first
    finds the keys, in the order they first appear, and that every value is flat; the second writes the rows. A record
    without a key has null there. Raises _NotRecords where the file isn't that, before anything is written."""
    walk = _iter_json_lines if lines else _iter_json_array
    keys = {}
    records = 0
    for rec in walk(src, ctx):
        records += 1
        for k, v in rec.items():
            _json_scalar(v)
            if k not in keys:
                if len(keys) >= JSON_RECORDS_MAX_COLUMNS:
                    raise _NotRecords("columns")
                keys[k] = len(keys)
    if not records or not keys:
        raise _NotRecords("empty")
    order = list(keys)
    names = []
    for i, k in enumerate(order):
        name = _normalize_header(k)[:PART_NAME_MAX] if k else ""
        names.append(name or "col_%d" % (i + 1))
    columns = _column_names({"is_header": True, "header_candidate": names}, len(names))
    kinds = [dict(s=0, n=0, b=0) for _ in order]
    sink = ctx.sink(_sink_ref(ctx), "rows", "json", columns)
    try:
        ri = 0
        for rec in walk(src, ctx):
            ri += 1
            values = [None] * len(order)
            for k, v in rec.items():
                text, kind = _json_scalar(v)
                i = keys[k]
                if text is not None:
                    values[i] = clean_text(text)
                    kinds[i][kind] += 1
            sink.add_row(values, ri)
    except _NotRecords:
        sink.abort()
        raise ScanFail("object_changed")        # the file changed between the two passes
    except BaseException:
        sink.abort()
        raise
    dtypes = []
    for c in kinds:
        filled = c["s"] + c["n"] + c["b"]
        dtypes.append("number" if filled and c["n"] / filled >= _XLSX_DTYPE_MAJORITY else "string")
    meta = {"json": "records", "format": "lines" if lines else "list", "records": records}
    return read_result(True, meta=meta, sink=sink, columns=_columns_json(columns, dtypes))


def _try_json_records(src, ctx, lines):
    """read_json_records, or None where the file isn't a list of flat records (counted by why, for the queue's line)."""
    try:
        return read_json_records(src, ctx, lines)
    except _NotRecords as e:
        ctx.scope.note("json_not_records_" + str(e.args[0] if e.args else "other"))
        return None


def read_json_lines(src, ctx, ti):
    """A .jsonl or .ndjson file: its records as rows when they are flat, otherwise text lines, as before."""
    if ctx.scope.write:
        out = _try_json_records(src, ctx, lines=True)
        if out is not None:
            return out
    return read_text(src, ctx, ti)


def read_json(src, ctx, ti):
    if not ctx.scope.write:
        return no_classify_result()
    head = (src.head or b"").lstrip(b"\xef\xbb\xbf \t\r\n")
    if head.startswith(b"["):
        out = _try_json_records(src, ctx, lines=False)
        if out is not None:
            return out
    elif head.startswith(b"{") and b"\n" in head:
        out = _try_json_records(src, ctx, lines=True)      # JSON Lines in a .json file
        if out is not None:
            return out
    if src.size > JSON_MAX_BYTES:
        return read_text(src, ctx, ti, obj_type="json")
    try:
        data = json.loads(decode_bytes(src.bytes()).lstrip("﻿"))
    except (ValueError, RecursionError):
        res = read_text(src, ctx, ti, obj_type="json")
        res["meta"]["json"] = "invalid"
        return res
    records = data if isinstance(data, list) else [data]
    sink = ctx.sink(_sink_ref(ctx), "text", "json")
    try:
        n = 0
        for ri, rec in enumerate(records):
            if ri % 256 == 0:
                ctx.check()
            if isinstance(rec, dict):
                items = rec.items()
            else:
                items = [(None, rec)]
            for key, value in items:
                if isinstance(value, (dict, list)):
                    value = json.dumps(value, ensure_ascii=False)
                text = "" if value is None else str(value)
                other = {"record_index": ri}
                if key is not None:
                    other["json_key"] = pg_safe_str(str(key))
                for row in split_unit(text):
                    n += 1
                    sink.add_text(row, n, other)
        return read_result(True, meta={"records": len(records)}, sink=sink)
    except BaseException:
        sink.abort()
        raise


# ---------------------------------------------------------------------------
# 6.7 xml and html: streamed through lxml's parser target (no tree is built). Text and tails both
#     come through data(), in document order, so nothing after an inline tag is lost.
# ---------------------------------------------------------------------------
class _XmlTarget(object):
    def __init__(self, emit):
        self.emit = emit
        self.buf = []

    def _flush(self):
        if self.buf:
            text = "".join(self.buf)
            self.buf = []
            if text.strip():
                self.emit(text)

    def start(self, tag, attrib, nsmap=None):
        self._flush()

    def end(self, tag):
        self._flush()

    def data(self, text):
        self.buf.append(text)

    def comment(self, text):
        pass

    def pi(self, target, data=None):
        pass

    def close(self):
        self._flush()
        return None


_HTML_SKIP = {"script", "style", "head", "title", "noscript", "template", "xml", "svg", "math"}
_HTML_BLOCK = {"p", "div", "li", "ul", "ol", "tr", "table", "tbody", "thead", "tfoot", "h1", "h2", "h3", "h4", "h5", "h6",
               "blockquote", "pre", "section", "article", "header", "footer", "address", "hr", "dl", "dt", "dd", "form", "fieldset",
               "figure", "figcaption", "caption", "center", "body", "html", "nav", "aside", "main", "details", "summary", "option"}
_HTML_CELL = {"td", "th"}
_WS_RE = re.compile(r"[ \t\r\n\f\v]+")


class _HtmlTarget(object):
    """Visible text by block: a block element ends a row, <br> is a line feed inside it, table cells are
    separated by a space, script and style are dropped, whitespace collapsed as a browser does except
    inside <pre>."""

    def __init__(self, emit):
        self.emit = emit
        self.buf = []
        self.skip = 0
        self.pre = 0

    def _flush(self):
        if self.buf:
            text = "".join(self.buf)
            self.buf = []
            lines = [ln.strip(" ") for ln in text.split("\n")]
            text = "\n".join(ln for ln in lines if ln)
            if text.strip():
                self.emit(text)

    @staticmethod
    def _name(tag):
        return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""

    def start(self, tag, attrib, nsmap=None):
        name = self._name(tag)
        if name in _HTML_SKIP:
            self.skip += 1
            return
        if self.skip:
            return
        if name == "pre":
            self.pre += 1
        if name == "br":
            self.buf.append("\n")
        elif name in _HTML_BLOCK:
            self._flush()
        elif name in _HTML_CELL:
            self.buf.append(" ")

    def end(self, tag):
        name = self._name(tag)
        if name in _HTML_SKIP:
            self.skip = max(0, self.skip - 1)
            return
        if self.skip:
            return
        if name in _HTML_BLOCK:
            self._flush()
        if name == "pre":
            self.pre = max(0, self.pre - 1)

    def data(self, text):
        if self.skip:
            return
        self.buf.append(text if self.pre else _WS_RE.sub(" ", text))

    def comment(self, text):
        pass

    def close(self):
        self._flush()
        return None


_META_CHARSET_RE = re.compile(rb"""<meta[^>]+charset\s*=\s*["']?\s*([A-Za-z0-9_.:-]+)""", re.I)


def _html_encoding(head):
    enc = _bom_encoding(head or b"")
    if enc:
        return enc
    m = _META_CHARSET_RE.search(head or b"")
    if m:
        try:
            return codecs.lookup(m.group(1).decode("ascii")).name
        except LookupError:
            pass
    return "utf-8"


def _read_markup(src, ctx, html_mode):
    from lxml import etree
    if not ctx.scope.write:
        return no_classify_result()
    sink = ctx.sink(_sink_ref(ctx), "text", "html" if html_mode else "xml")
    n = [0]

    def emit(text):
        for row in split_unit(text):
            n[0] += 1
            sink.add_text(row, n[0])

    target = _HtmlTarget(emit) if html_mode else _XmlTarget(emit)
    if html_mode:
        parser = etree.HTMLParser(target=target, recover=True, no_network=True, remove_comments=True, remove_pis=True)
    else:
        parser = etree.XMLParser(target=target, recover=True, huge_tree=True, resolve_entities=False, no_network=True, load_dtd=False)
    enc = _html_encoding(src.head) if html_mode else (_bom_encoding(src.head or b"") or None)
    decoder = codecs.getincrementaldecoder(enc)(errors="replace") if (html_mode or enc) else None
    try:
        with src.open() as fh:
            while True:
                ctx.check()
                chunk = fh.read(_MB)
                if not chunk:
                    break
                parser.feed(decoder.decode(chunk) if decoder else chunk)
            if decoder:
                tail = decoder.decode(b"", final=True)
                if tail:
                    parser.feed(tail)
            try:
                parser.close()
            except etree.XMLSyntaxError:
                target.close()
        return read_result(True, sink=sink)
    except etree.XMLSyntaxError:
        target.close()
        return read_result(True, sink=sink)
    except BaseException:
        sink.abort()
        raise


_HTML_META_NAMES = {"author": "author", "description": "comments", "keywords": "keywords", "generator": "application"}
HTML_HEAD_MAX = 256 * 1024


class _HtmlProps(object):
    """The page's <title> and the author, description, keywords and generator of its <meta> tags, up to <body>
    (architect note 2026-48-48 §3.4). Customer text: never logged."""

    def __init__(self):
        self.doc = {}
        self.title = None
        self.done = False

    def start(self, tag, attrib, nsmap=None):
        if self.done:
            return
        name = _HtmlTarget._name(tag)
        if name == "body":
            self.done = True
        elif name == "title" and "title" not in self.doc and self.title is None:
            self.title = []
        elif name == "meta":
            key = _HTML_META_NAMES.get((attrib.get("name") or "").strip().lower())
            content = (attrib.get("content") or "").strip()
            if key and content and key not in self.doc:
                self.doc[key] = _prop_text(_WS_RE.sub(" ", content))

    def end(self, tag):
        name = _HtmlTarget._name(tag)
        if name == "title" and self.title is not None:
            text = _WS_RE.sub(" ", "".join(self.title)).strip()
            if text:
                self.doc["title"] = _prop_text(text)
            self.title = None
        elif name == "head":
            self.done = True

    def data(self, text):
        if self.title is not None and not self.done:
            self.title.append(text)

    def comment(self, text):
        pass

    def close(self):
        return None


def html_properties(src, ctx):
    """meta.doc of a page, from at most its first HTML_HEAD_MAX bytes, with or without a classify stage.
    A page that can't be read for them gives nothing; the object doesn't fail."""
    from lxml import etree
    props = _HtmlProps()
    try:
        parser = etree.HTMLParser(target=props, recover=True, no_network=True, remove_comments=True, remove_pis=True)
        decoder = codecs.getincrementaldecoder(_html_encoding(src.head))(errors="replace")
        with src.open() as fh:
            left = HTML_HEAD_MAX
            while left > 0 and not props.done:
                ctx.check()
                chunk = fh.read(min(64 * 1024, left))
                if not chunk:
                    break
                left -= len(chunk)
                parser.feed(decoder.decode(chunk))
        try:
            parser.close()
        except etree.XMLSyntaxError:
            pass
    except (ScanFail, QueueAbort, Stopped):
        raise
    except Exception:
        return {}
    return {"doc": props.doc} if props.doc else {}


def read_xml(src, ctx, ti):
    return _read_markup(src, ctx, False)


def read_html(src, ctx, ti):
    meta = html_properties(src, ctx)
    out = _read_markup(src, ctx, True)
    if meta:
        out["meta"] = dict(out.get("meta") or {}, **meta)
    return out


# ---------------------------------------------------------------------------
# 6.8 pdf, behind one function (architect note 2026-48-10, ruling 9: the library may change)
# ---------------------------------------------------------------------------
class PdfDocument(object):
    """THE ONE PLACE A PDF LIBRARY IS USED. Today PyMuPDF; replacing it means rewriting this class only.
    .meta (document properties and the page count), .pages() yields (page number from 1, text with its
    line feeds), .close(). An encrypted PDF raises ScanFail(object_encrypted)."""

    LIBRARY = ("PyMuPDF", "pymupdf")     # the distribution and the module, named in the worker's report

    def __init__(self, src, ctx):
        import pymupdf
        try:
            pymupdf.TOOLS.mupdf_display_errors(False)
            pymupdf.TOOLS.mupdf_display_warnings(False)
        except Exception:
            pass
        try:
            path, data = src.for_library(ctx)
            if path is not None:
                self._doc = pymupdf.open(path, filetype="pdf")
            else:
                self._doc = pymupdf.open(stream=data, filetype="pdf")
        except Exception:
            raise ScanFail("object_unreadable", reason="not a readable PDF")
        if self._doc.needs_pass:
            self.close()
            raise ScanFail("object_encrypted")
        md = {"pages": self._doc.page_count}
        try:
            md.update(pdf_properties(self._doc.metadata))
        except Exception:
            pass
        labels = collections.OrderedDict()
        try:
            for (label_id, field), value in self._info_labels().items():
                _add_label_prop(labels, label_id, field, value)
        except Exception:
            pass
        try:
            xmp_doc, xmp_labels = pdf_xmp(self._doc.get_xml_metadata())
            for name, value in xmp_doc.items():          # the info dictionary first; XMP fills what it lacks
                md.setdefault("doc", {}).setdefault(name, value)
            for (label_id, field), value in xmp_labels.items():
                if _LABEL_FIELDS.get(field) not in labels.get(_guid(label_id), {}):
                    _add_label_prop(labels, label_id, field, value)
        except Exception:
            pass
        if labels:
            md["labels"] = _label_list(labels)
        try:
            md["pdf"] = self._security()
        except Exception:
            pass
        self.meta = md

    def _info_labels(self):
        """The MSIP_Label_* keys of the info dictionary, where a labeled Office file saved as PDF can keep them."""
        out = collections.OrderedDict()
        kind, ref = self._doc.xref_get_key(-1, "Info")
        if kind != "xref":
            return out
        info = int(ref.split()[0])
        for key in self._doc.xref_get_keys(info):
            m = _LABEL_RE.match(key)
            if m:
                vkind, value = self._doc.xref_get_key(info, key)
                if vkind in ("string", "name", "bool", "int"):
                    out[(m.group(1), m.group(2))] = value.lstrip("/")
        return out

    def _security(self):
        """meta.pdf (note 2026-48-48 §3.3): the PDF version, whether it is encrypted, what its permissions allow,
        whether it has a form, and how many signature fields are signed. A signature is counted, never verified."""
        md = self._doc.metadata or {}
        fmt = (md.get("format") or "").strip()
        perms = self._doc.permissions
        fields, signed, xfa = self._form_fields()
        return {"version": fmt[4:] if fmt.upper().startswith("PDF ") else (fmt or None),
                "encrypted": bool(md.get("encryption")),
                "permissions": {name: bool(perms & bit) for name, bit in _PDF_PERMS},
                "form": bool(fields or xfa),
                "signatures": signed}

    def _form_fields(self):
        """The form's fields, walked from the catalog's AcroForm without loading a page: (fields, signed signature
        fields, has XFA). A field's type is inherited from its parent. At most PDF_FIELDS_MAX nodes."""
        doc = self._doc
        cat = doc.pdf_catalog()
        kind, _v = doc.xref_get_key(cat, "AcroForm/XFA")
        xfa = kind not in ("null", "")
        kind, value = doc.xref_get_key(cat, "AcroForm/Fields")
        if kind != "array":
            return 0, 0, xfa
        refs = re.compile(r"(\d+)\s+\d+\s+R")
        todo = [(int(x), None) for x in refs.findall(value)]
        seen, fields, signed = set(), 0, 0
        while todo and len(seen) < PDF_FIELDS_MAX:
            xref, parent_type = todo.pop()
            if xref in seen:
                continue
            seen.add(xref)
            ft_kind, ft = doc.xref_get_key(xref, "FT")
            ftype = ft if ft_kind == "name" else parent_type
            kids_kind, kids = doc.xref_get_key(xref, "Kids")
            kid_refs = refs.findall(kids) if kids_kind == "array" else []
            named_kids = [int(k) for k in kid_refs if doc.xref_get_key(int(k), "T")[0] != "null"]
            if named_kids:
                todo.extend((k, ftype) for k in named_kids)
                continue
            fields += 1
            if ftype == "/Sig" and doc.xref_get_key(xref, "V")[0] in ("xref", "dict"):
                signed += 1
        return fields, signed, xfa

    def pages(self):
        for i in range(self._doc.page_count):
            yield i + 1, self._doc.load_page(i).get_text("text")

    def close(self):
        try:
            self._doc.close()
        except Exception:
            pass


def read_pdf(src, ctx, ti):
    doc = PdfDocument(src, ctx)
    try:
        if not ctx.scope.write:
            return no_classify_result(meta=doc.meta)
        sink = ctx.sink(_sink_ref(ctx), "text", "pdf")
        prog = ctx.progress if ctx.depth == 1 else None
        if prog is not None:
            prog.begin("pdf", entries_total=doc.meta.get("pages"), count_bytes=False)
        try:
            for number, text in doc.pages():
                ctx.check()
                if prog is not None:
                    prog.entry()
                text = clean_text(text).strip()
                if text:
                    sink.add_text(text, number, {"data_region": "page %d" % number})
            return read_result(True, meta=doc.meta, sink=sink)
        except BaseException:
            sink.abort()
            raise
    finally:
        doc.close()


# ---------------------------------------------------------------------------
# 6.9 docx and pptx: paragraphs and slides; embedded files are parts
# ---------------------------------------------------------------------------
_W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_A_NS = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
_W_T, _W_P = _W_NS + "t", _W_NS + "p"
_W_SPACE = {_W_NS + "tab", _W_NS + "cr", _W_NS + "ptab"}
_W_LF = {_W_NS + "br"}
_W_HYPHEN = _W_NS + "noBreakHyphen"
_A_T, _A_P = _A_NS + "t", _A_NS + "p"
_A_LF = {_A_NS + "br"}
_EMBED_EXT = {"docx", "docm", "xlsx", "xlsm", "pptx", "pptm", "txt", "pdf", "csv", "xls", "zip"}
_IMAGE_EXT = {"png", "jpg", "jpeg", "gif", "bmp", "emf", "wmf", "tif", "tiff", "svg", "webp"}


def _para_text(para, t_tag, space_tags, hyphen_tag, lf_tags):
    out = []
    for el in para.iter():
        tag = el.tag
        if tag == t_tag:
            if el.text:
                out.append(el.text)
        elif tag in lf_tags:
            out.append("\n")
        elif tag in space_tags:
            out.append(" ")
        elif hyphen_tag is not None and tag == hyphen_tag:
            out.append("-")
    return "".join(out)


def _iter_paragraphs(zf, name, p_tag, t_tag, space_tags, hyphen_tag, lf_tags, ctx):
    from lxml import etree
    watch = ctx.progress if ctx.depth == 1 else None
    size = _member_size(zf, name)
    with zf.open(name) as fh:
        if watch is not None:
            watch.reading(fh, size)
        k = 0
        for _ev, el in etree.iterparse(fh, events=("end",), tag=p_tag, huge_tree=True, resolve_entities=False, no_network=True):
            k += 1
            if k % 256 == 0:
                ctx.check()
            # a paragraph inside another (a text box) ends first and is cleared, so the outer one doesn't repeat it
            yield _para_text(el, t_tag, space_tags, hyphen_tag, lf_tags)
            el.clear()
    if watch is not None:
        watch.member_end(size)


def _member_size(zf, name):
    try:
        return zf.getinfo(name).file_size
    except KeyError:
        return 0


# ---------------------------------------------------------------------------
# 6.9a document properties (architect note 2026-48-45): one vocabulary in meta.doc, sensitivity labels in
#      meta.labels, every other custom property in meta.custom. Customer text: never logged, never in a reason.
# ---------------------------------------------------------------------------
_CORE_NAMES = {"title": "title", "subject": "subject", "keywords": "keywords", "creator": "author", "lastModifiedBy": "last_modified_by",
               "created": "created", "modified": "modified", "lastPrinted": "last_printed", "revision": "revision",
               "category": "category", "language": "language", "description": "comments", "contentStatus": "status"}
_APP_TEXT = {"Company": "company", "Manager": "manager", "Template": "template", "Application": "application", "AppVersion": "app_version"}
_APP_COUNTS = {"Pages": "pages", "Words": "words", "Characters": "characters", "Paragraphs": "paragraphs", "Lines": "lines",
               "Slides": "slides", "Notes": "notes", "HiddenSlides": "hidden_slides", "TotalTime": "editing_minutes"}
_DATE_NAMES = {"created", "modified", "last_printed"}
_LABEL_RE = re.compile(r"^MSIP_Label_([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})_([A-Za-z]+)$")
_LABEL_FIELDS = {"Name": "name", "Enabled": "enabled", "SetDate": "set_at", "Method": "method", "SiteId": "site_id"}
_PDF_DATE_RE = re.compile(r"^D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?(?:([Zz])|([+-])(\d{2})'?(\d{2})?'?)?")
CUSTOM_MAX = 50
CUSTOM_VALUE_MAX = 200
PROP_VALUE_MAX = 1000


def iso_date(text):
    """A date as ISO 8601, with its offset when the file gives one; text that isn't a date stays as it is."""
    t = (text or "").strip()
    m = _PDF_DATE_RE.match(t)
    if m:
        y, mo, d, h, mi, s, z, sign, oh, om = m.groups()
        out = "%s-%s-%sT%s:%s:%s" % (y, mo or "01", d or "01", h or "00", mi or "00", s or "00")
        if z:
            return out + "+00:00"
        if sign:
            return out + "%s%s:%s" % (sign, oh, om or "00")
        return out
    try:
        return dt.datetime.fromisoformat(t.replace("Z", "+00:00")).isoformat()
    except ValueError:
        return t


def _prop_text(v, limit=PROP_VALUE_MAX):
    return pg_safe_str(str(v)).strip()[:limit]


def _xml_root(zf, name):
    from lxml import etree
    try:
        info = zf.getinfo(name)
    except KeyError:
        return None
    if info.file_size > 8 * _MB:
        return None
    try:
        return etree.fromstring(zf.read(info), parser=etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False))
    except Exception:
        return None


def _props_parts(zf):
    """Where the package keeps its three property parts: by its relationships, else the usual names."""
    found = {"core": "docProps/core.xml", "app": "docProps/app.xml", "custom": "docProps/custom.xml",
             "labelinfo": "docMetadata/LabelInfo.xml"}
    root = _xml_root(zf, "_rels/.rels")
    if root is not None:
        for rel in root:
            rtype = rel.get("Type") or ""
            target = (rel.get("Target") or "").lstrip("/")
            for key, tail in (("core", "/core-properties"), ("app", "/extended-properties"), ("custom", "/custom-properties"),
                              ("labelinfo", "/classificationlabels")):
                if rtype.endswith(tail) and target:
                    found[key] = target
    return found


def _custom_value(prop):
    for child in prop:
        kind = _xl_local(child.tag)
        text = child.text or ""
        if kind == "bool":
            return text.strip().lower() in ("true", "1")
        if kind in ("i1", "i2", "i4", "i8", "int", "ui1", "ui2", "ui4", "ui8", "uint"):
            try:
                return int(text)
            except ValueError:
                return _prop_text(text, CUSTOM_VALUE_MAX)
        if kind in ("r4", "r8", "decimal"):
            try:
                return float(text)
            except ValueError:
                return _prop_text(text, CUSTOM_VALUE_MAX)
        if kind in ("filetime", "date"):
            return iso_date(text)
        return _prop_text(text, CUSTOM_VALUE_MAX)
    return None


def _guid(text):
    """A label or site id as the app compares them: no braces, lower case."""
    return _prop_text(text or "", 64).strip("{}").lower()


def _add_label_prop(labels, label_id, field, value):
    """One MSIP_Label_<id>_<field> property (custom.xml, a PDF's info or its XMP) into the labels by id."""
    field = _LABEL_FIELDS.get(field)
    label = labels.setdefault(_guid(label_id), {"id": _guid(label_id)})
    if field == "enabled":
        label["enabled"] = value if isinstance(value, bool) else str(value).strip().lower() in ("true", "1")
    elif field == "set_at":
        label["set_at"] = iso_date(str(value))
    elif field == "site_id" and value not in (None, ""):
        label["site_id"] = _guid(str(value))
    elif field and value not in (None, ""):
        label[field] = _prop_text(value, CUSTOM_VALUE_MAX)


def _labelinfo_labels(zf, name, labels):
    """docMetadata/LabelInfo.xml, where newer Office versions keep the label (architect note 2026-48-48 §3.1): an id,
    whether it is enabled, the method and the site, but no name. Where custom.xml has the same id, its name and date
    stay and this part's enabled, method and site win. A label marked removed is not on the file and is left out."""
    root = _xml_root(zf, name)
    if root is None:
        return
    for el in root.iter():
        if not isinstance(el.tag, str) or _xl_local(el.tag) != "label":
            continue
        lid = _guid(el.get("id"))
        if not lid or (el.get("removed") or "").strip().lower() in ("1", "true"):
            continue
        label = labels.setdefault(lid, {"id": lid})
        enabled = el.get("enabled")
        if enabled is not None and enabled.strip():
            label["enabled"] = enabled.strip().lower() in ("1", "true")
        if (el.get("method") or "").strip():
            label["method"] = _prop_text(el.get("method"), CUSTOM_VALUE_MAX)
        if (el.get("siteId") or "").strip():
            label["site_id"] = _guid(el.get("siteId"))


def _label_list(labels):
    return [dict(id=lb["id"], name=lb.get("name"), enabled=lb.get("enabled"), set_at=lb.get("set_at"),
                 method=lb.get("method"), site_id=lb.get("site_id")) for lb in labels.values()]


def office_properties(zf):
    """meta.doc, meta.labels and meta.custom of a Word, Excel or PowerPoint package. A part that is missing or
    can't be read is left out without failing the object; a property with no value is left out."""
    out = {}
    try:
        parts = _props_parts(zf)
    except Exception:
        return out
    doc = {}
    core = _xml_root(zf, parts["core"])
    if core is not None:
        for item in core:
            name = _CORE_NAMES.get(_xl_local(item.tag))
            text = (item.text or "").strip() if isinstance(item.tag, str) else ""
            if name and text:
                doc[name] = iso_date(text) if name in _DATE_NAMES else _prop_text(text)
    app = _xml_root(zf, parts["app"])
    if app is not None:
        for item in app:
            tag = _xl_local(item.tag) if isinstance(item.tag, str) else ""
            text = (item.text or "").strip()
            if not text:
                continue
            if tag in _APP_TEXT:
                doc[_APP_TEXT[tag]] = _prop_text(text)
            elif tag in _APP_COUNTS:
                try:
                    doc[_APP_COUNTS[tag]] = int(text)
                except ValueError:
                    pass
    if doc:
        out["doc"] = doc
    labels = collections.OrderedDict()
    custom_root = _xml_root(zf, parts["custom"])
    if custom_root is not None:
        custom = {}
        for prop in custom_root:
            name = (prop.get("name") or "").strip()
            if not name:
                continue
            value = _custom_value(prop)
            m = _LABEL_RE.match(name)
            if m:
                _add_label_prop(labels, m.group(1), m.group(2), value)
                continue
            if value in (None, "") or len(custom) >= CUSTOM_MAX:
                continue
            custom[_prop_text(name, CUSTOM_VALUE_MAX)] = value
        if custom:
            out["custom"] = custom
    _labelinfo_labels(zf, parts["labelinfo"], labels)
    if labels:
        out["labels"] = _label_list(labels)
    return out


_PDF_NAMES = {"title": "title", "subject": "subject", "keywords": "keywords", "author": "author", "creationDate": "created",
              "modDate": "modified", "creator": "application", "producer": "producer"}


def pdf_properties(info):
    doc = {}
    for key, name in _PDF_NAMES.items():
        v = (info or {}).get(key)
        if v and str(v).strip():
            doc[name] = iso_date(str(v)) if name in _DATE_NAMES else _prop_text(v)
    return {"doc": doc} if doc else {}


_RDF_NS = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"
# XMP's names onto the vocabulary of note 2026-48-45 (note 2026-48-48 §3.2). dc:description is the PDF's Subject.
_XMP_NAMES = {("http://purl.org/dc/elements/1.1/", "title"): "title",
              ("http://purl.org/dc/elements/1.1/", "creator"): "author",
              ("http://purl.org/dc/elements/1.1/", "description"): "subject",
              ("http://purl.org/dc/elements/1.1/", "subject"): "keywords",
              ("http://purl.org/dc/elements/1.1/", "language"): "language",
              ("http://ns.adobe.com/pdf/1.3/", "Keywords"): "keywords",
              ("http://ns.adobe.com/pdf/1.3/", "Producer"): "producer",
              ("http://ns.adobe.com/xap/1.0/", "CreatorTool"): "application",
              ("http://ns.adobe.com/xap/1.0/", "CreateDate"): "created",
              ("http://ns.adobe.com/xap/1.0/", "ModifyDate"): "modified"}
_XMP_JOIN = {"author": "; ", "keywords": ", ", "language": ", "}
XMP_MAX = 1 * _MB


def _xmp_split(tag):
    if isinstance(tag, str) and tag.startswith("{"):
        ns, local = tag[1:].split("}", 1)
        return ns, local
    return "", tag if isinstance(tag, str) else ""


def _xmp_value(el):
    """An XMP property's value: its text, or the items of its rdf:Alt, rdf:Seq or rdf:Bag."""
    items = [(li.text or "").strip() for li in el.iter(_RDF_NS + "li")]
    items = [t for t in items if t]
    if items:
        return items
    text = (el.text or "").strip()
    return [text] if text else []


def pdf_xmp(xml_text):
    """A PDF's XMP packet: (the vocabulary's names it has, the MSIP_Label_* properties as {(id, field): value}).
    A packet that can't be read gives nothing."""
    from lxml import etree
    doc, label_props = {}, collections.OrderedDict()
    if not xml_text or len(xml_text) > XMP_MAX:
        return doc, label_props
    try:
        data = xml_text.encode("utf-8") if isinstance(xml_text, str) else xml_text
        root = etree.fromstring(data, parser=etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False,
                                                              huge_tree=False, recover=True))
    except Exception:
        return doc, label_props
    if root is None:
        return doc, label_props

    def take(ns, local, values):
        m = _LABEL_RE.match(local)
        if m:
            if values:
                label_props.setdefault((m.group(1), m.group(2)), values[0])
            return
        name = _XMP_NAMES.get((ns, local))
        if name and values and name not in doc:
            text = _XMP_JOIN.get(name, " ").join(values) if name in _XMP_JOIN else values[0]
            doc[name] = iso_date(text) if name in _DATE_NAMES else _prop_text(text)

    for desc in root.iter(_RDF_NS + "Description"):
        for attr, value in desc.attrib.items():          # properties written as attributes of rdf:Description
            ns, local = _xmp_split(attr)
            if ns != _RDF_NS[1:-1] and (value or "").strip():
                take(ns, local, [value.strip()])
        for el in desc:
            ns, local = _xmp_split(el.tag)
            take(ns, local, _xmp_value(el))
    return doc, label_props


_PDF_PERMS = (("print", 4), ("print_high", 2048), ("modify", 8), ("copy", 16), ("annotate", 32), ("fill_forms", 256),
              ("accessibility", 512), ("assemble", 1024))
PDF_FIELDS_MAX = 5000


def _embedded_entries(zf):
    out = []
    for info in zf.infolist():
        if info.is_dir():
            continue
        name = info.filename
        ext = name.rsplit(".", 1)[-1].lower() if "." in name.rsplit("/", 1)[-1] else ""
        if ext in _IMAGE_EXT or name.endswith(".xml") or name.endswith(".rels"):
            continue
        if "/embeddings/" in name or ext in _EMBED_EXT:
            out.append(info)
    return out


def _document_begins(ctx, zf, members):
    """A Word or PowerPoint file's pass (note 2026-49-169 §5): its embedded files are its entries; its bytes, the
    unpacked XML it reads and its embedded files."""
    prog = ctx.progress
    if prog is None or ctx.depth != 1:
        return
    embedded = _embedded_entries(zf) if ctx.depth < ctx.settings.archive_max_depth else []
    total = sum(_member_size(zf, m) for m in members) + sum(i.file_size for i in embedded)
    prog.begin("document", entries_total=len(embedded) if embedded else None, bytes_total=total, entries=bool(embedded))


def _scan_embedded(zf, ctx):
    """The files a document carries inside it, each a part. Not opened past the depth limit."""
    entries = _embedded_entries(zf)
    if not entries:
        return 0, 0
    if ctx.depth >= ctx.settings.archive_max_depth:
        return 0, len(entries)
    prog = ctx.progress
    if prog is not None and ctx.depth > 1:
        prog.add_entries(len(entries))
        prog.add_bytes_total(sum(i.file_size for i in entries))
    for info in entries:
        ctx.check()
        scan_part(ctx, lambda info=info: zf.open(info), info.filename.rsplit("/", 1)[-1], info.filename,
                  declared=info.file_size, compressed=info.compress_size, encrypted=bool(info.flag_bits & 0x1), part_type="embedded")
    return len(entries), 0


def read_docx(src, ctx, ti):
    with src.open() as fh:
        zf = zipfile.ZipFile(fh)
        names = zf.namelist()
        meta = office_properties(zf)
        headers = sorted(n for n in names if re.match(r"^word/header\d*\.xml$", n))
        footers = sorted(n for n in names if re.match(r"^word/footer\d*\.xml$", n))
        sink = ctx.sink(_sink_ref(ctx), "text", "text") if ctx.scope.write else None
        _document_begins(ctx, zf, (headers + ["word/document.xml"] + footers) if sink is not None else [])
        try:
            if sink is not None:
                n = 0
                for region, files in (("header", headers), ("body", ["word/document.xml"]), ("footer", footers)):
                    for name in files:
                        if name not in names:
                            continue
                        for para in _iter_paragraphs(zf, name, _W_P, _W_T, _W_SPACE, _W_HYPHEN, _W_LF, ctx):
                            for row in split_unit(para):
                                n += 1
                                sink.add_text(row, n, {"data_region": region})
            embedded, not_opened = _scan_embedded(zf, ctx)
            if embedded:
                meta["embedded"] = embedded
            if not_opened:
                meta["embedded_not_opened"] = not_opened
            if sink is None:
                return no_classify_result(meta=meta)
            return read_result(True, meta=meta, sink=sink)
        except BaseException:
            if sink is not None:
                sink.abort()
            raise


def _pptx_slide_maps(zf):
    from lxml import etree
    display, notes = {}, {}
    p = etree.XMLParser(resolve_entities=False, no_network=True)
    try:
        names = set(zf.namelist())
        rels = {}
        if "ppt/_rels/presentation.xml.rels" in names:
            for rel in etree.fromstring(zf.read("ppt/_rels/presentation.xml.rels"), parser=p):
                rels[rel.get("Id")] = rel.get("Target") or ""
        if "ppt/presentation.xml" in names:
            order = 0
            for el in etree.fromstring(zf.read("ppt/presentation.xml"), parser=p).iter():
                if isinstance(el.tag, str) and el.tag.endswith("}sldId"):
                    rid = next((v for k, v in el.attrib.items() if k.endswith("}id")), None)
                    m = re.search(r"slide(\d+)\.xml$", rels.get(rid, ""))
                    if m:
                        order += 1
                        display[int(m.group(1))] = order
        for n in names:
            m = re.match(r"ppt/notesSlides/_rels/notesSlide(\d+)\.xml\.rels$", n)
            if m:
                for rel in etree.fromstring(zf.read(n), parser=p):
                    sm = re.search(r"slides/slide(\d+)\.xml$", rel.get("Target") or "")
                    if sm:
                        notes[int(m.group(1))] = int(sm.group(1))
    except Exception:
        pass
    return display, notes


def read_pptx(src, ctx, ti):
    with src.open() as fh:
        zf = zipfile.ZipFile(fh)
        names = zf.namelist()
        meta = office_properties(zf)
        display, notes_to_slide = _pptx_slide_maps(zf)
        slides = {}
        for name in names:
            m = re.match(r"^ppt/(slides/slide|notesSlides/notesSlide)(\d+)\.xml$", name)
            if not m:
                continue
            num = int(m.group(2))
            if m.group(1).startswith("notes"):
                num = notes_to_slide.get(num, num)
            slides.setdefault(num, []).append(name)
        meta["slides"] = len(display) or len([n for n in names if re.match(r"^ppt/slides/slide\d+\.xml$", n)])
        sink = ctx.sink(_sink_ref(ctx), "text", "text") if ctx.scope.write else None
        _document_begins(ctx, zf, [m for num in slides for m in slides[num]] if sink is not None else [])
        try:
            if sink is not None:
                for num in sorted(slides, key=lambda k: (display.get(k, k), k)):
                    ctx.check()
                    texts = []
                    for name in sorted(slides[num], key=lambda s: (("notes" in s), s)):
                        for para in _iter_paragraphs(zf, name, _A_P, _A_T, set(), None, _A_LF, ctx):
                            if para.strip():
                                texts.append(para)
                    shown = display.get(num, num)
                    for row in split_unit("\n".join(texts)):
                        sink.add_text(row, shown, {"data_region": "slide %d" % shown})
            embedded, not_opened = _scan_embedded(zf, ctx)
            if embedded:
                meta["embedded"] = embedded
            if not_opened:
                meta["embedded_not_opened"] = not_opened
            if sink is None:
                return no_classify_result(meta=meta)
            return read_result(True, meta=meta, sink=sink)
        except BaseException:
            if sink is not None:
                sink.abort()
            raise


# ---------------------------------------------------------------------------
# 6.10 zip: every entry is a part, nested archives included; the archive is a container
# ---------------------------------------------------------------------------
_ZIP_CLUTTER = (".DS_Store", "Thumbs.db", "desktop.ini")


def _zip_clutter(name):
    leaf = name.rsplit("/", 1)[-1]
    return name.startswith("__MACOSX/") or "/__MACOSX/" in name or leaf in _ZIP_CLUTTER or leaf.startswith("._")


def read_zip(src, ctx, ti):
    s = ctx.settings
    with src.open() as fh:
        try:
            zf = zipfile.ZipFile(fh)
            infos = [i for i in zf.infolist() if not i.is_dir() and not _zip_clutter(i.filename)]
        except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, ValueError):
            raise ScanFail("object_unreadable", reason="not a readable zip archive")
        if len(infos) > s.archive_max_entries:
            raise ScanFail("archive_too_many_entries", limit=s.archive_max_entries)
        unpacked = sum(i.file_size for i in infos)
        if unpacked > s.archive_max_mb * _MB:
            raise ScanFail("archive_too_large", limit_mb=s.archive_max_mb)
        prog = ctx.progress
        if prog is not None and ctx.depth == 1:
            prog.begin("archive", entries_total=len(infos), bytes_total=unpacked)
        elif prog is not None:
            prog.add_entries(len(infos))
            prog.add_bytes_total(unpacked)
        for info in infos:
            ctx.check()
            scan_part(ctx, lambda info=info: zf.open(info), info.filename.rsplit("/", 1)[-1] or info.filename, info.filename,
                      declared=info.file_size, compressed=info.compress_size, encrypted=bool(info.flag_bits & 0x1))
        return read_result(False, "container", meta={"is_container": True, "entries": len(infos)})


# ---------------------------------------------------------------------------
# 6.11 a message: an .eml file, a message attached to another, and a mailbox's (notes 2026-49-390 §2, 2026-49-400 §3)
#   Its text is the object's own: the subject, the sender, those it is to, the date, then the body. Each attachment is a
#   contained object, a message attached to it too. A file of messages is never held whole: it is gone through once for
#   where each of its parts begins and ends, and each part is decoded as it is read.
#   Nothing is guessed: a file that ends too soon is read as far as it goes, and says so (meta.message.cut).
# ---------------------------------------------------------------------------
MIME_HEADER_MAX = 1024 * 1024      # a part's headers, bytes; what is past it is left out
MIME_DEPTH_MAX = 50                # parts within parts; past it a part is taken as it stands
MIME_NAMES = frozenset(("from", "to", "cc", "bcc", "subject", "date", "message-id", "received", "mime-version", "return-path",
                        "delivered-to", "reply-to", "sender", "x-sender", "content-type", "in-reply-to", "references"))
_MIME_FIELD_RE = re.compile(rb"^([!-9;-~]+)[ \t]*:")
_MIME_WORD_RE = re.compile(r"=\?([A-Za-z0-9_.:*+-]+)\?([bBqQ])\?([^?]*)\?=")
_NOT_BASE64 = bytes(sorted(set(range(256)) - set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")))
_MIME_CHARSETS = {"us-ascii": "utf-8", "ascii": "utf-8", "iso-8859-1": "cp1252", "latin1": "cp1252", "latin-1": "cp1252", "gb2312": "gb18030",
                  "gbk": "gb18030", "ks_c_5601-1987": "cp949", "euc-kr": "cp949", "iso-8859-8-i": "iso-8859-8", "unicode-1-1-utf-7": "utf-7"}
_MESSAGE_FIELDS = (("subject", "Subject"), ("from", "From"), ("to", "To"), ("cc", "Cc"), ("bcc", "Bcc"), ("date", "Date"))
_SIGNATURE_TYPES = ("application/pkcs7-signature", "application/x-pkcs7-signature", "application/pgp-signature")
_ENVELOPE_TYPES = ("application/pkcs7-mime", "application/x-pkcs7-mime")


def _looks_like_message(head):
    """An .eml file's first lines are a message's headers: one of them at least a name every mail program writes."""
    head = head or b""
    lines = head[3 if head.startswith(codecs.BOM_UTF8) else 0:].splitlines()
    if lines and lines[0].startswith((b"From ", b">From ")):
        lines = lines[1:]
    names = set()
    for i, line in enumerate(lines[:200]):
        if not line.strip():
            break
        m = _MIME_FIELD_RE.match(line)
        if m:
            names.add(m.group(1).decode("ascii").lower())
        elif i == 0 or (line[:1] not in (b" ", b"\t") and i < len(lines) - 1):
            return False                    # the last line may be cut by the head's end
    return bool(names & MIME_NAMES)


def _mime_codec(charset):
    """The codec for a charset a message names, or None where Python has none for it."""
    name = (charset or "").split("*", 1)[0].strip().strip("'\"").lower()
    try:
        info = codecs.lookup(_MIME_CHARSETS.get(name, name))
        return info.name if name and getattr(info, "_is_text_encoding", True) else None
    except (LookupError, ValueError):
        return None


def _mime_text(raw, codec=None):
    """Bytes as text: by the codec named, else UTF-8, else cp1252. What UTF-8 is said of and isn't is cp1252 too."""
    for enc in ((codec,) if codec and codec != "utf-8" else ("utf-8",)):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, ValueError):
            pass
    return raw.decode(codec if codec and codec != "utf-8" else "cp1252", errors="replace")


def _mime_words(value):
    """A header's text with its encoded words decoded. Two beside each other in one charset are joined as bytes first, for a
    character cut between them."""
    if "=?" not in value:
        return value
    out, held, codec, pos = [], b"", None, 0

    def give():
        if held:
            out.append(_mime_text(held, codec))
    for m in _MIME_WORD_RE.finditer(value):
        between = value[pos:m.start()]
        text = m.group(3)
        try:
            if m.group(2) in "bB":
                raw = binascii.a2b_base64(text + "=" * (-len(text) % 4))
            else:
                raw = binascii.a2b_qp(text.encode("ascii", "replace"), header=True)
        except (binascii.Error, ValueError):
            raw = text.encode("utf-8", "replace")
        c = _mime_codec(m.group(1))
        if between.strip() or c != codec:
            give()
            held = b""
            out.append(between if between.strip() or not pos else "")
        held, codec, pos = held + raw, c, m.end()
    give()
    out.append(value[pos:])
    return "".join(out)


class _MimeLines(object):
    """The lines of a message's file, with where each begins; one can be given back."""

    def __init__(self, fh, ctx):
        self.fh, self.ctx = fh, ctx
        self.pos = 0
        self.back = None
        self.n = 0
        self.fresh = True           # the next piece begins a line
        self.parts = 0

    def next(self):
        """(where it begins, the line or a piece of a very long one, whether it begins a line); b'' at the end."""
        if self.back is not None:
            got, self.back = self.back, None
            self.pos = got[0] + len(got[1])
            return got
        self.n += 1
        if self.n % 4096 == 0:
            self.ctx.check()
        line = self.fh.readline(65536)
        got = (self.pos, line, self.fresh)
        self.pos += len(line)
        self.fresh = line.endswith(b"\n")
        return got

    def give_back(self, got):
        self.back = got
        self.pos = got[0]


class MimePart(object):
    """One part of a message as the file has it: its headers, and where its body begins and ends."""
    __slots__ = ("fields", "ctype", "head", "start", "end", "children", "message", "closed")

    def __init__(self, fields, default):
        import email.message
        self.fields = fields                # [(name, text as the file has it)], in order
        self.head = email.message.Message()
        for name in ("content-type", "content-disposition", "content-transfer-encoding"):
            v = self.field(name)
            if v is not None:
                self.head[name] = _mime_text(v.encode("ascii", "surrogateescape"))
        self.ctype = default
        if self.field("content-type") is not None:
            try:
                self.ctype = self.head.get_content_type().lower()
            except Exception:
                pass
        self.start = self.end = 0
        self.children = []
        self.message = None                 # the message a message/rfc822 part holds
        self.closed = True

    def field(self, name):
        return next((v for n, v in self.fields if n == name), None)

    def text(self, name):
        """A header's text, decoded: what the file wrote unencoded is read as UTF-8, else cp1252."""
        v = self.field(name)
        if v is None:
            return ""
        return _mime_words(_mime_text(v.encode("ascii", "surrogateescape"))).strip()

    def param(self, name, header="content-type"):
        import email.utils
        try:
            v = self.head.get_param(name, header=header)
            return None if v is None else email.utils.collapse_rfc2231_value(v).strip()
        except Exception:
            return None

    @property
    def filename(self):
        name = self.param("filename", "content-disposition") or self.param("name")
        if not name:
            return ""
        return _mime_words(name).strip()

    @property
    def disposition(self):
        return (self.field("content-disposition") or "").split(";", 1)[0].strip().lower()

    @property
    def encoding(self):
        return (self.field("content-transfer-encoding") or "").split(";", 1)[0].strip().lower()

    @property
    def estimate(self):
        """About what its body is once decoded."""
        n = max(0, self.end - self.start)
        return n * 73 // 100 if self.encoding == "base64" else n


def _mime_hit(line, bounds):
    """Which open boundary a line is, the innermost first: (its place, whether it closes), or None."""
    if not line.startswith(b"--"):
        return None
    s = line.rstrip(b"\r\n\t ")
    for i in range(len(bounds) - 1, -1, -1):
        b = bounds[i]
        if s == b"--" + b:
            return i, False
        if s == b"--" + b + b"--":
            return i, True
    return None


def _mime_until(lines, bounds):
    """On to the next boundary or the file's end: (what was hit, where the body before it ends)."""
    last = b""
    while True:
        at, line, fresh = lines.next()
        if not line:
            return None, at
        if fresh:
            hit = _mime_hit(line, bounds)
            if hit is not None:
                return hit, at - (2 if last.endswith(b"\r\n") else 1 if last.endswith(b"\n") else 0)
        last = line


def _mime_headers(lines, bounds):
    """A part's headers: [(name in lower case, the text unfolded, its bytes kept as surrogates)], and a boundary met in them."""
    fields, size, hit = [], 0, None
    first = True
    while True:
        got = lines.next()
        _at, line, fresh = got
        if not line:
            break
        if fresh and bounds:
            hit = _mime_hit(line, bounds)
            if hit is not None:
                break
        if first:
            if line.startswith((b"From ", b">From ")):
                continue
            line = line[3:] if line.startswith(codecs.BOM_UTF8) else line
            first = False
        if not line.strip(b"\r\n"):
            break
        size += len(line)
        m = _MIME_FIELD_RE.match(line) if fresh else None
        text = line.rstrip(b"\r\n").decode("ascii", "surrogateescape")
        if m:
            if size <= MIME_HEADER_MAX:
                fields.append((m.group(1).decode("ascii").lower(), [text[m.end():].strip()]))
        elif not fresh or line[:1] in (b" ", b"\t"):
            if fields and size <= MIME_HEADER_MAX:
                fields[-1][1].append(" " + text.strip() if fresh else text)
        else:
            lines.give_back(got)            # no header and no blank line before it: the body begins here
            break
    return [(name, "".join(pieces)) for name, pieces in fields], hit


def _mime_entity(lines, bounds, depth, default="text/plain"):
    """One part, with what it holds, from its headers on. Returns (MimePart, the boundary that ended it)."""
    lines.parts += 1
    limit = lines.ctx.settings.archive_max_entries
    if lines.parts > limit:
        raise ScanFail("archive_too_many_entries", limit=limit)
    fields, hit = _mime_headers(lines, bounds)
    part = MimePart(fields, default)
    part.start = part.end = lines.pos
    if hit is not None:
        return part, hit
    boundary = part.param("boundary") if part.ctype.startswith("multipart/") else None
    if boundary and depth < MIME_DEPTH_MAX:
        own = bounds + [boundary.encode("utf-8", "surrogateescape")]
        level = len(bounds)
        begun = lines.pos
        hit, part.end = _mime_until(lines, own)
        while hit == (level, False):
            child, hit = _mime_entity(lines, own, depth + 1, "message/rfc822" if part.ctype == "multipart/digest" else "text/plain")
            part.children.append(child)
            part.end = lines.pos
        part.closed = hit == (level, True)
        if part.closed:
            hit, _end = _mime_until(lines, bounds)
        part.start = begun
        return part, hit
    if part.ctype in ("message/rfc822", "message/global") and depth < MIME_DEPTH_MAX and part.encoding in ("", "7bit", "8bit", "binary"):
        part.message, hit = _mime_entity(lines, bounds, depth + 1)
        part.end = part.message.end
        return part, hit
    hit, part.end = _mime_until(lines, bounds)
    return part, hit


class MimeBody(object):
    """A part's body, decoded as it is read. A context manager with read(n), as an archive's entry is."""

    def __init__(self, src, part):
        self.fh = src.open()
        self.fh.seek(part.start)
        self.left = max(0, part.end - part.start)
        self.how = part.encoding
        self.carry = b""
        self.done = False

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def close(self):
        self.fh.close()

    def read(self, _n=-1):
        while not self.done:
            raw = self.fh.read(min(_MB, self.left)) if self.left else b""
            self.left -= len(raw)
            if not raw:
                self.done = True
            if self.how == "base64":
                out = self._base64(raw)
            elif self.how == "quoted-printable":
                out = self._quoted(raw)
            else:
                out = raw
            if out:
                return out
        return b""

    def _base64(self, raw):
        data = self.carry + raw.translate(None, _NOT_BASE64)
        *ended, data = data.split(b"=")     # an end inside: what follows it begins anew
        out = [self._quads(seg, True) for seg in ended if seg]
        cut = len(data) if self.done else len(data) // 4 * 4
        out.append(self._quads(data[:cut], self.done))
        self.carry = data[cut:]
        return b"".join(out)

    @staticmethod
    def _quads(data, last):
        if last and len(data) % 4 == 1:
            data = data[:-1]                # one character alone holds no byte
        return binascii.a2b_base64(data + b"=" * (-len(data) % 4)) if data else b""

    def _quoted(self, raw):
        data = self.carry + raw
        if self.done:
            self.carry = b""
            return binascii.a2b_qp(data)
        cut = data.rfind(b"\n") + 1
        if not cut and len(data) > _MB:
            cut = len(data) - 3 if b"=" in data[-3:] else len(data)
        self.carry = data[cut:]
        return binascii.a2b_qp(data[:cut])


class Attachment(object):
    """What a message carries. kind: file, message, link (no content of its own), item (a calendar entry or a contact), or
    failed (it couldn't be had, with why)."""
    __slots__ = ("kind", "name", "inner", "opener", "src", "mail", "encrypted", "fields", "sha", "size", "type")

    def __init__(self, kind, name, opener=None, src=None, mail=None, size=0, encrypted=False, fields=None, type_=None):
        self.kind, self.name, self.opener, self.src, self.mail = kind, name, opener, src, mail
        self.encrypted, self.fields, self.type = encrypted, fields, type_
        self.inner = None
        self.sha = src.sha256 if src is not None else None
        self.size = src.size if src is not None else size


class Mail(object):
    """What scan reads of a message, whatever it came in: the fields, the body, the attachments."""

    def __init__(self):
        self.fields = {}                    # subject, from, to, cc, bcc, date: text
        self.attachments = []
        self.about = {}                     # counts for meta.message
        self.sha = None
        self.size = 0

    def body(self, ctx, emit):
        raise NotImplementedError

    def close(self):
        for a in self.attachments:
            if a.src is not None:
                a.src.cleanup()
            if a.mail is not None:
                a.mail.close()

    def carried(self):
        """About what its files hold that aren't decoded yet, bytes: what the progress of its reading counts to."""
        return sum(a.size for a in self.attachments if a.kind == "file" and a.src is None)

    def each_text(self, ctx, emit):
        """Every row of its text, in order: emit(row, region)."""
        for key, label in _MESSAGE_FIELDS:
            if self.fields.get(key):
                for row in split_unit("%s: %s" % (label, self.fields[key])):
                    emit(row, "header")

        def body(text):
            for row in split_unit(text):
                emit(row, "body")
        self.body(ctx, body)

    def name_attachments(self):
        """Each attachment's name, and its place in the message: the same name twice is told apart by a number, in order."""
        seen = set()
        for i, a in enumerate(self.attachments, 1):
            a.name = pg_safe_str(a.name or "").strip() or "attachment %d" % i
            base = inner = re.sub(r"[/\\]", "_", a.name)[:INNER_PATH_MAX - 12]
            n = 1
            while inner in seen:
                n += 1
                inner = "%s (%d)" % (base, n)
            seen.add(inner)
            a.inner = inner

    def fingerprint(self, ctx):
        """SHA-256 of what scan reads of it, attachments included, written one fixed way (contract 2026.48.60.41): one message in
        fifty mailboxes is one content. Its size is that text's with the attachments'."""
        if self.sha is None:
            h = hashlib.sha256()
            n = [0]
            region = [None]

            def emit(row, where_):
                if where_ != region[0]:
                    h.update(b"\x1d" + where_.encode("ascii"))
                    region[0] = where_
                b = row.encode("utf-8", "replace") + b"\n"
                h.update(b)
                n[0] += len(b)
            self.each_text(ctx, emit)
            for a in self.attachments:
                if a.sha is None and a.kind == "message":
                    a.sha, a.size = a.mail.fingerprint(ctx)
                elif a.sha is None and a.kind == "file":
                    a.sha, a.size = self._hash(a, ctx)
                how = a.fields["code"] if a.kind == "failed" else a.sha or ""
                h.update(b"\x1e" + ("%s\x1f%s\x1f%s" % (a.kind, a.name, how)).encode("utf-8", "replace"))
                n[0] += a.size
            self.sha, self.size = h.hexdigest(), n[0]
        return self.sha, self.size

    @staticmethod
    def _hash(a, ctx):
        h, n = hashlib.sha256(), 0
        with a.opener() as fh:
            while True:
                ctx.check()
                chunk = fh.read(CHUNK)
                if not chunk:
                    return h.hexdigest(), n
                h.update(chunk)
                n += len(chunk)

    def meta(self):
        doc = {k: _prop_text(v) for k, v in (("title", self.fields.get("subject")), ("author", self.fields.get("from")),
                                            ("created", self.fields.get("date"))) if v}
        about = dict(self.about)
        for key, kind in (("attachments", ("file", "message", "item", "failed")), ("links", ("link",))):
            n = sum(1 for a in self.attachments if a.kind in kind)
            if n:
                about[key] = n
        out = {}
        if doc:
            out["doc"] = doc
        if about:
            out["message"] = about
        return out


def _mail_date(text):
    """A message's date in UTC, 2026-01-31T09:30:00Z; text that isn't one stays as it is."""
    from email.utils import parsedate_to_datetime
    t = (text or "").strip()
    try:
        d = dt.datetime.fromisoformat(t.replace("Z", "+00:00"))
    except ValueError:
        try:
            d = parsedate_to_datetime(t)
        except (TypeError, ValueError, IndexError, OverflowError):
            return t
    try:
        if d.tzinfo is not None:
            d = d.astimezone(dt.timezone.utc)
        return d.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        return t


def _mail_people(pairs):
    """[(name, address)] as text: Name <address>; the next one."""
    out = []
    for name, address in pairs:
        name, address = (name or "").strip(), (address or "").strip()
        if name and address and name.lower() != address.lower():
            out.append("%s <%s>" % (name, address))
        elif name or address:
            out.append(address or name)
    return "; ".join(out)


def _html_rows(pieces, emit, ctx):
    """A body's HTML as rows, by the rules of an HTML page. pieces: its text."""
    from lxml import etree
    target = _HtmlTarget(emit)
    parser = etree.HTMLParser(target=target, recover=True, no_network=True, remove_comments=True, remove_pis=True)
    try:
        for piece in pieces:
            ctx.check()
            if piece:
                parser.feed(piece)
        parser.close()
    except etree.XMLSyntaxError:
        target.close()


class _Flowed(object):
    """Lines of a flowed body (RFC 3676) put together again: one that ends with a space goes on in the next of its quote."""

    def __init__(self, emit, drop_space):
        self.emit, self.drop_space = emit, drop_space
        self.para, self.size, self.depth = [], 0, 0

    def __call__(self, text):
        rest = text.lstrip(">")
        depth = len(text) - len(rest)
        rest = rest[1:] if rest.startswith(" ") else rest
        if self.para and depth != self.depth:
            self.end()
        self.depth = depth
        soft = rest.endswith(" ") and rest != "-- "
        self.para.append(rest[:-1] if soft and self.drop_space else rest)
        self.size += len(rest)
        if not soft or self.size > LINE_PIECE:
            self.end()

    def end(self):
        if self.para:
            self.emit((">" * self.depth + " " if self.depth else "") + "".join(self.para))
        self.para, self.size = [], 0


def _plain_rows(pieces, emit, ctx, flowed=False, drop_space=False):
    """A body's plain text as rows, a line each."""
    held = ""
    joined = _Flowed(emit, drop_space) if flowed else None

    def line(text):
        (joined or emit)(text.rstrip("\r"))
    for piece in pieces:
        ctx.check()
        lines = (held + piece).split("\n")
        held = lines.pop()
        for text in lines:
            line(text)
        if len(held) > LINE_PIECE:
            line(held)
            held = ""
    if held:
        line(held)
    if joined is not None:
        joined.end()


class MimeMail(Mail):
    """A message as a file holds it: an .eml file, or a message attached to a message."""

    def __init__(self, src, part):
        super().__init__()
        self.src = src
        self.own = False
        self.part = part
        self.texts = []                     # the body's parts in order; a list holds the same text in several forms, the best first
        self._layout(part)
        self._fields()
        self.name_attachments()

    @classmethod
    def of(cls, src, ctx, own=False):
        """own: the source is this message's, and goes when it is closed."""
        with src.open() as fh:
            part, _hit = _mime_entity(_MimeLines(fh, ctx), [], 0)
        mail = cls(src, part)
        mail.own = own
        return mail

    def close(self):
        super().close()
        if self.own:
            self.src.cleanup()

    # ---------------------------------------------------------------- the fields
    def _fields(self):
        import email.utils
        p = self.part
        self.fields = {"subject": p.text("subject"), "date": _mail_date(p.text("date"))}
        for key in ("from", "to", "cc", "bcc"):
            raw = [v for n, v in p.fields if n == key]
            if not raw:
                continue
            raw = [_mime_text(v.encode("ascii", "surrogateescape")) for v in raw]
            try:
                pairs = [(_mime_words(n), a) for n, a in email.utils.getaddresses(raw)]
            except Exception:
                pairs = []
            self.fields[key] = _mail_people(pairs) or "; ".join(_mime_words(v).strip() for v in raw)

    # ---------------------------------------------------------------- what is body and what is attached
    def _count(self, key):
        self.about[key] = self.about.get(key, 0) + 1

    def _layout(self, p):
        kind = p.ctype
        if kind.startswith("multipart/"):
            if not p.closed:
                self.about["cut"] = True
            if not p.children:                  # no boundary, or none that is there: what it holds, as text
                self.about["cut"] = True
                self.texts.append([(p, "plain")])
            elif kind == "multipart/alternative":
                self._alternative(p)
            elif kind == "multipart/related":
                self._related(p)
            elif kind == "multipart/signed":
                self.about["signed"] = True
                for c in p.children[:-1] or p.children:
                    self._layout(c)
            elif kind == "multipart/encrypted":
                self.attachments.append(Attachment("file", p.children[-1].filename or "encrypted message",
                                                   opener=self._opener(p.children[-1]), encrypted=True))
            else:
                for c in p.children:
                    self._layout(c)
            return
        if kind == "application/applefile" or kind in _SIGNATURE_TYPES:
            if kind in _SIGNATURE_TYPES:
                self.about["signed"] = True
            return
        if kind in ("text/plain", "text/html") and p.disposition != "attachment" and not p.filename:
            if p.end > p.start:
                self.texts.append([(p, "html" if kind == "text/html" else "plain")])
            return
        if kind.startswith("image/") and p.disposition != "attachment" and (p.field("content-id") or p.disposition == "inline"):
            self._count("pictures")             # a picture inside the text: scan reads no pictures
            return
        self._attach(p)

    def _alternative(self, p):
        """One text in several forms: the HTML one, or the plain one where that gives nothing. Anything else among them (an
        invitation's calendar) is attached."""
        forms, kept = [], None
        for c in p.children:
            holds = self._holds_html(c)
            if holds:
                forms.insert(0, (holds, "html"))
                kept = c
            elif c.ctype == "text/plain" and c.disposition != "attachment":
                forms.append((c, "plain"))
            elif c.ctype in ("text/x-amp-html", "text/watch-html", "text/enriched", "text/richtext"):
                continue
            elif c.ctype.startswith("multipart/"):
                self._layout(c)
            else:
                self._attach(c)
        if forms:
            self.texts.append(forms)
        if kept is not None and kept.children:
            self._beside(kept, forms[0][0])

    @staticmethod
    def _holds_html(p):
        """The HTML of an alternative: the part itself, or the first one in what comes with its pictures."""
        if p.ctype == "text/html" and p.disposition != "attachment":
            return p
        if p.ctype in ("multipart/related", "multipart/mixed") and p.children:
            return MimeMail._holds_html(p.children[0])
        return None

    def _beside(self, p, body):
        for c in p.children:
            if c is not body:
                if c.children and self._holds_html(c) is body:
                    self._beside(c, body)
                else:
                    self._layout(c)

    def _related(self, p):
        for c in p.children:
            self._layout(c)

    def _attach(self, p):
        name = p.filename
        if p.message is not None:
            mail = MimeMail(self.src, p.message)
            self.attachments.append(Attachment("message", name or mail.fields.get("subject"), mail=mail))
            return
        link = p.ctype == "message/external-body" or p.field("x-mozilla-cloud-part") or p.field("x-mozilla-external-attachment-url")
        if link:
            self.attachments.append(Attachment("link", name or p.param("name")))
            return
        if not name:
            import mimetypes
            if p.end <= p.start:
                return
            ext = {"text/calendar": ".ics", "message/delivery-status": ".txt", "text/rfc822-headers": ".txt", "message/rfc822": ".eml",
                   "message/global": ".eml"}.get(p.ctype) or mimetypes.guess_extension(p.ctype) or ""
            name = "attachment %d%s" % (len(self.attachments) + 1, ext)
        sealed = p.ctype in _ENVELOPE_TYPES and (p.param("smime-type") or "enveloped-data").lower() == "enveloped-data"
        self.attachments.append(Attachment("file", name, opener=self._opener(p), size=p.estimate, encrypted=sealed))

    def _opener(self, p):
        return lambda: MimeBody(self.src, p)

    # ---------------------------------------------------------------- the body
    def _pieces(self, p, html):
        """A part's text, by the charset it names, else a page's own, else UTF-8 or cp1252 line by line."""
        codec = _mime_codec(p.param("charset"))
        with MimeBody(self.src, p) as fh:
            first = fh.read()
            if codec is None or codec == "utf-8":
                bom = _bom_encoding(first[:4])
                if bom:
                    codec = bom
                elif html:
                    codec = _html_encoding(first[:HEAD]) if codec is None else codec
            if codec in (None, "utf-8"):
                carry = b""
                raw = first
                while raw:                      # whole lines, so one that isn't UTF-8 doesn't spoil the others
                    raw = carry + raw
                    cut = raw.rfind(b"\n") + 1 or (len(raw) if len(raw) > LINE_PIECE else 0)
                    carry = raw[cut:]
                    yield _mime_lines_text(raw[:cut])
                    raw = fh.read()
                if carry:
                    yield _mime_lines_text(carry)
                return
            decoder = codecs.getincrementaldecoder(codec)(errors="replace")
            raw = first
            while raw:
                yield decoder.decode(raw)
                raw = fh.read()
            yield decoder.decode(b"", final=True)

    def body(self, ctx, emit):
        for forms in self.texts:
            given = [0]

            def counted(text):
                if text.strip():
                    given[0] += 1
                emit(text)
            for p, how in forms:
                if how == "html":
                    _html_rows(self._pieces(p, True), counted, ctx)
                else:
                    _plain_rows(self._pieces(p, False), counted, ctx, flowed=(p.param("format") or "").lower() == "flowed",
                                drop_space=(p.param("delsp") or "").lower() == "yes")
                if given[0]:
                    break


def _mime_lines_text(raw):
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return "".join(_mime_text(x) for x in raw.splitlines(keepends=True))


def read_mail(mail, ctx):
    """A message's text to its working files, and its attachments as contained objects."""
    meta = mail.meta()
    opened = mail.attachments if ctx.depth < ctx.settings.archive_max_depth else []     # as a document's embedded files
    if len(opened) < len(mail.attachments):
        meta["message"]["not_opened"] = len(mail.attachments)
    prog = ctx.progress
    if prog is not None and ctx.depth == 1:
        prog.begin("document", entries_total=len(opened), bytes_total=mail.carried(), count_bytes=mail.carried() > 0)
    elif prog is not None:
        prog.add_entries(len(opened))
        prog.add_bytes_total(mail.carried())
    sink = ctx.sink(_sink_ref(ctx), "text", "text") if ctx.scope.write else None
    try:
        if sink is not None:
            n = [0]

            def emit(row, region):
                n[0] += 1
                sink.add_text(row, n[0], {"data_region": region})
            mail.each_text(ctx, emit)
        for a in opened:
            ctx.check()
            scan_attachment(ctx, a)
        if sink is None:
            return no_classify_result(meta=meta)
        return read_result(True, meta=meta, sink=sink)
    except BaseException:
        if sink is not None:
            sink.abort()
        raise


def read_message(src, ctx, ti):
    """A message as a file: its fingerprint is the file's, as any file's."""
    return read_mail(MimeMail.of(src, ctx), ctx)


def _unread(content, why):
    return {"outcome": "done", "content": content, "bytes_out": 0, "read": {"extracted": False, "why": why, "scan_version": VERSION},
            "meta": {}, "rows": None, "chars": None, "columns": None, "extract": None}


def scan_attachment(ctx, a):
    """One attachment, a contained object of its message."""
    if a.kind == "file":
        scan_part(ctx, a.opener, a.name, a.inner, encrypted=a.encrypted, part_type="attachment", src=a.src)
        a.src = None                        # scan_part cleans up what it is given
    elif a.kind == "message":
        scan_part(ctx, None, a.name, a.inner, part_type="message", reader=lambda child: read_mail_object(a.mail, child))
    elif a.kind == "item":
        content = {"sha256": a.sha, "bytes": a.size, "type": a.type}
        scan_part(ctx, None, a.name, a.inner, part_type="attachment", reader=lambda child: _unread(content, "unsupported_type"))
    elif a.kind == "failed":
        scan_part(ctx, None, a.name, a.inner, part_type="attachment", reader=lambda child: a.fields)
    elif ctx.scope.links:
        scan_part(ctx, None, a.name, a.inner, part_type="attachment", reader=lambda child: _unread(None, "link_only"))


def read_txt(src, ctx, ti):
    """Text: a .jsonl or .ndjson file tries its records first (note 2026-49-289 §2.4)."""
    if src.ext in JSON_LINES_EXT:
        return read_json_lines(src, ctx, ti)
    return read_text(src, ctx, ti)


READERS = {
    "txt": read_txt,
    "csv": read_csv,
    "json": read_json,
    "xml": read_xml,
    "html": read_html,
    "pdf": read_pdf,
    "docx": read_docx,
    "pptx": read_pptx,
    "xlsx": read_xlsx,
    "xls": read_xls,
    "zip": read_zip,
    "message": read_message,
}
CONTAINER_TYPES = {"zip"}


# ===========================================================================
# 7. THE PASS FOR ONE OBJECT: A FILE, AN ARCHIVE'S ENTRY, A TABLE
#   A file: open it under the root, take its SHA-256 in place, ask whether the installation knows it,
#   then read it. An entry: spool it (to disk for an archive) while hashing, then the same. A table:
#   read from the catalog, never from the queue row, in parts of 50,000 rows.
# ===========================================================================
# exceptions that mean the bytes aren't the format they claim to be: the object is unreadable, no more
_FORMAT_ERRORS = (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError, NotImplementedError, UnicodeError,
                  csv.Error, OSError, ValueError, KeyError, IndexError, LookupError)


def _format_errors():
    errs = list(_FORMAT_ERRORS)
    try:
        from lxml import etree
        errs.append(etree.LxmlError)
    except ImportError:
        pass
    try:
        import xlrd
        errs.append(xlrd.biffh.XLRDError)
    except ImportError:
        pass
    return tuple(errs)


FORMAT_ERRORS = _format_errors()


def _failed(r):
    return {"outcome": "failed", "bytes_out": 0, "code": r["code"], "params": r["params"], "text": r["text"]}


def failed_from(exc):
    """A failure's fields from what went wrong. Only the exception's class and the function it was in are
    ever kept: an exception's message can carry a name, a path or a value."""
    if isinstance(exc, ScanFail):
        return _failed(reason(exc.code, **exc.params))
    if isinstance(exc, FORMAT_ERRORS):
        return _failed(reason("object_unreadable", reason=type(exc).__name__))
    cls, fn = where(exc)
    return _failed(reason("unexpected", reason="%s in %s" % (cls, fn)))


def skip_known(known, ti, write):
    """Whether content the database already holds is skipped, from its known-content answer (contract 2026.48.60.24).
    read_again true (note 2026-48-54): read it again with its extract, or open the container, when this run writes
    extracts. Otherwise skipped as known: what was extracted, a container (its parts come from the database, ruling 6)
    and content held as no_classify_stage. Ruling 7: what wasn't extracted because an earlier build couldn't read its
    type is read when this build can. no_extract true (contract 2026.48.60.34): this build read it again and it gave no
    extract, so it is skipped until scan's build changes."""
    if not known:
        return False
    if known.get("read_again") is True and write:
        return False
    if known.get("no_extract") is True:
        return True
    if known.get("extracted") or known.get("why") in ("container", "no_classify_stage"):
        return True
    return ti.reader is None


def _lookup(ctx, sha256):
    scope = ctx.scope
    if scope.full or scope.lookup is None:
        return None
    return scope.lookup(sha256, ctx)


# the kind a reader's pass shows in the renewal's in_hand (note 2026-49-169 §5); the readers of the other kinds set
# theirs themselves, with what they know they hold
_FILE_KIND_READERS = ("txt", "csv", "json", "xml", "html")
_ASK = object()


def read_source(src, ctx, known=_ASK):
    """One object's or part's bytes, already fingerprinted: skipped, done unread, or read. Raises ScanFail.
    known: the installation's answer for the object itself when it was looked up beforehand, with others."""
    ti = identify(src)
    content = {"sha256": src.sha256, "bytes": src.size, "type": ti.type}
    if ti.encrypted:
        raise ScanFail("object_encrypted")
    if known is _ASK:
        known = _lookup(ctx, src.sha256)
    if skip_known(known, ti, ctx.scope.write):
        if known.get("no_extract") is True and not (known.get("read_again") is True and ctx.scope.write):
            ctx.scope.note("skipped_no_extract")     # its own count: why it wasn't read (note 2026-49-289 §2.5)
        return {"outcome": "skipped", "content": content}
    out = {"outcome": "done", "content": content}
    if ti.reader is None:
        out.update(bytes_out=0, read={"extracted": False, "why": ti.why, "scan_version": VERSION}, meta={}, rows=None, chars=None,
                   columns=None, extract=None)
        return out
    group = TYPE_GROUPS.get(ti.type, ti.type)
    if group in CONTAINER_TYPES and ctx.depth > ctx.settings.archive_max_depth:
        raise ScanFail("archive_too_deep", limit=ctx.settings.archive_max_depth)
    if ctx.depth == 1:
        ctx.shared["content"] = content            # what each piece of it carries (note 2026-49-169 §2)
        prog = ctx.progress
        if prog is not None and group in _FILE_KIND_READERS:
            prog.begin("file", bytes_total=src.size, entries=False)
            src.watch = prog
    res = ti.reader(src, ctx, ti)
    out.update(_done_fields(res))
    return out


def read_mail_object(mail, ctx, known=_ASK):
    """A message that isn't a file of its own (a mailbox's, or one attached to a message): its fingerprint is of what is read
    of it. As read_source otherwise."""
    sha, size = mail.fingerprint(ctx)
    content = {"sha256": sha, "bytes": size, "type": "message"}
    if known is _ASK:
        known = _lookup(ctx, sha)
    if skip_known(known, TypeInfo("message"), ctx.scope.write):
        if known.get("no_extract") is True and not (known.get("read_again") is True and ctx.scope.write):
            ctx.scope.note("skipped_no_extract")
        return {"outcome": "skipped", "content": content}
    if ctx.depth == 1:
        ctx.shared["content"] = content
    return dict({"outcome": "done", "content": content}, **_done_fields(read_mail(mail, ctx)))


def scan_part(ctx, open_fn, name, inner_path, declared=None, compressed=None, encrypted=False, part_type=None, src=None, reader=None):
    """One entry of an archive, one embedded file or one attachment: a part of the object, at the next depth. It is
    listed before it is read, so its own parts follow it; when it fails, they and their working files go, and it
    fails alone. An archive-wide limit fails the archive instead. src: its bytes, where they are here already.
    reader: what reads it where it is no file (a message attached to a message)."""
    s = ctx.settings
    ref = ctx.next_ref()
    clean_inner = pg_safe_str(inner_path or "") or pg_safe_str(name or "") or ref
    clean_name = pg_safe_str(name or "") or clean_inner.rsplit("/", 1)[-1] or ref
    part = {"ref": ref, "parent_ref": ctx.parent_ref, "inner_path": clean_inner[:INNER_PATH_MAX], "name": clean_name[:PART_NAME_MAX], "is_asset": True,
            "part_type": part_type or "entry"}
    if declared is not None:
        part["bytes"] = declared            # what the listing gave: sent if it fails (note 2026-49-170 §3)
    index = ctx.list_part(part)
    child = ctx.child(ref)
    child.part = part
    try:
        if encrypted:
            raise ScanFail("object_encrypted")
        if declared is not None and declared > s.archive_entry_max_mb * _MB:
            raise ScanFail("object_too_large", limit_mb=s.archive_entry_max_mb)
        if (declared is not None and compressed is not None and declared > s.archive_ratio_min_mb * _MB
                and declared > s.archive_max_ratio * max(1, compressed)):
            raise ScanFail("archive_ratio_exceeded", limit=s.archive_max_ratio)
        if reader is None and src is None:
            with open_fn() as fh:
                src = spool_stream(fh.read, clean_name, child, declared=declared, compressed=compressed, archive_entry=True)
        fields = reader(child) if reader is not None else read_source(src, child)
        part.update(fields)
    except Stopped:
        raise
    except ScanFail as e:
        if e.whole_archive:
            raise
        _part_failed(ctx, part, index, failed_from(e))
    except MemoryError:
        raise
    except Exception as e:
        f = failed_from(e)
        _part_failed(ctx, part, index, f)
        if f["code"] == "unexpected":
            log.warning(kv("part_unexpected", location_id=ctx.location_id, ref=ref, error=where(e)[0], where=where(e)[1]))
    finally:
        if src is not None:
            src.cleanup()
    ctx.part_ready(part)
    return part


def _part_failed(ctx, part, index, fields):
    """A part fails alone, and what it contains goes with it. Nothing it contains was handed in: a part is ready only
    once its reading has ended, and what it contains comes after it in the listing (note 2026-49-185 §3.1)."""
    ctx.discard_from(index + 1)
    part.update(fields)


# ---------------------------------------------------------------------------
# 7.1 the element handed in
# ---------------------------------------------------------------------------
_PART_KEYS = ("ref", "parent_ref", "inner_path", "name", "is_asset", "part_type")
_DONE_KEYS = ("outcome", "bytes_out", "content", "read", "meta", "rows", "chars", "columns", "extract")
_FAILED_KEYS = ("outcome", "bytes_out", "code", "params", "text")


def _shape(fields):
    out = fields.get("outcome")
    if out == "skipped":
        return {"outcome": "skipped", "content": fields.get("content")}
    if out == "failed":
        return {k: fields.get(k) for k in _FAILED_KEYS}
    d = {k: fields.get(k) for k in _DONE_KEYS}
    d["meta"] = cap_meta(d.get("meta"))
    if (d.get("read") or {}).get("why") == "link_only":
        d.pop("content")                    # the only one that comes without (contract 2026.48.60.41 §4)
    return d


def part_element(part):
    e = {k: part.get(k) for k in _PART_KEYS}
    e.update(_shape(part))
    if part.get("bytes") is not None and e.get("content") is None and e.get("outcome") in ("done", "failed"):
        e["bytes"] = int(part["bytes"])       # a sheet's unpacked size; a failed contained object's listed size
    return e


def object_element(location_id, fields, parts=None):
    """{location_id, ...} as directive 2026-48-09 §2 asks: a skipped object sends its content only, a failed
    one its reason, a done one what was read and its parts."""
    e = {"location_id": location_id}
    e.update(_shape(fields))
    if fields.get("outcome") == "done" and parts:
        e["parts"] = [part_element(p) for p in parts]
    return e


def element_extracts(element):
    """The working-file paths an element names, its parts' included: removed when it isn't kept."""
    out = []
    ex = element.get("extract")
    if isinstance(ex, dict) and ex.get("path"):
        out.append(ex["path"])
    for p in element.get("parts") or ():
        ex = p.get("extract")
        if isinstance(ex, dict) and ex.get("path"):
            out.append(ex["path"])
    return out


# ---------------------------------------------------------------------------
# 7.2 a file under a directory data source's root
# ---------------------------------------------------------------------------
def _object_relpath(obj):
    """The path under the root as bytes: source.path_b64 when discovery gave one (a name that isn't clean
    UTF-8), else the key."""
    src = obj.get("source") if isinstance(obj.get("source"), dict) else {}
    b64 = src.get("path_b64")
    if b64:
        try:
            rel = base64.b64decode(str(b64), validate=True)
        except (ValueError, TypeError):
            raise ScanFail("object_unreadable", reason="the object's path_b64 isn't valid base64")
    else:
        rel = str(obj.get("key") or "").encode("utf-8", "surrogateescape")
    rel = rel.lstrip(b"/")
    if not rel or b"\x00" in rel:
        raise ScanFail("object_unreadable", reason="the object has no usable path")
    return rel


def _same_file(a, b):
    return a.st_size == b.st_size and a.st_mtime_ns == b.st_mtime_ns and a.st_ino == b.st_ino


def _fd_path(fd, fallback):
    p = "/proc/self/fd/%d" % fd
    return p if os.path.exists(p) else os.fsdecode(fallback)


class Fingerprinted(object):
    """A file whose fingerprint has been taken, held open until it is read: what the first pass found."""
    __slots__ = ("fd", "st", "real", "sha", "n", "head", "noatime", "name")

    def __init__(self, fd, st, real, sha, n, head, noatime, name):
        self.fd, self.st, self.real, self.sha, self.n, self.head, self.noatime, self.name = fd, st, real, sha, n, head, noatime, name

    def read(self, ctx, known):
        src = Source(self.name, path=_fd_path(self.fd, self.real), size=self.n, sha256=self.sha, head=self.head, noatime=self.noatime)
        try:
            return read_source(src, ctx, known)
        finally:
            src.cleanup()

    def changed(self):
        return not _same_file(self.st, os.fstat(self.fd))

    def close(self):
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None


def fingerprint_file(obj, ctx, root_real):
    """The first pass over a file under the data source's root: open it and take its SHA-256 in place. Returns a
    Fingerprinted, or the fields of a failure. Raises Stopped. Its known-content lookup goes with others' (note
    2026-49-117, ruling 3), then read_file reads it."""
    fd = None
    clock = ctx.source_clock
    t_begin = time.perf_counter()
    try:
        rel = _object_relpath(obj)
        root_b = os.fsencode(root_real).rstrip(b"/") or b"/"
        real = os.path.realpath(os.path.join(root_b, rel))
        if not (real.startswith(root_b + b"/") or (root_b == b"/" and real != b"/")):
            raise ScanFail("path_outside_root")
        t_open = time.perf_counter()
        if clock is not None:
            clock.begun = True
        try:
            try:
                fd, noatime = open_customer_fd(real)
            finally:
                if clock is not None:
                    clock.wait += time.perf_counter() - t_open
        except FileNotFoundError:
            raise ScanFail("object_gone")
        except NotADirectoryError:
            raise ScanFail("object_gone")
        except PermissionError:
            raise ScanFail("object_unreadable", reason="permission denied")
        except IsADirectoryError:
            raise ScanFail("object_unreadable", reason="not a file")
        except OSError as e:
            if e.errno == 40:           # ELOOP: a link swapped in after the path was resolved
                raise ScanFail("path_outside_root")
            raise ScanFail("object_unreadable", reason="the file couldn't be opened (%s)" % (errno_name(e.errno)))
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ScanFail("object_unreadable", reason="not a regular file")
        if st.st_size > ctx.settings.object_max_mb * _MB:
            raise ScanFail("object_too_large", limit_mb=ctx.settings.object_max_mb)
        fobj = os.fdopen(os.dup(fd), "rb", buffering=0)
        try:
            sha, n, head = hash_in_place(fobj, ctx, clock=clock, opened_at=t_open)
        finally:
            fobj.close()
        if n != st.st_size or not _same_file(st, os.fstat(fd)):
            raise ScanFail("object_changed")
        name = str(obj.get("name") or "") or os.fsdecode(os.path.basename(rel))
        held = Fingerprinted(fd, st, real, sha, n, head, noatime, name)
        fd = None
        return held
    except Stopped:
        raise
    except ScanFail as e:
        return failed_from(e)
    except MemoryError:
        raise
    except Exception as e:
        f = failed_from(e)
        if f["code"] == "unexpected":
            log.warning(kv("object_unexpected", location_id=obj.get("location_id"), error=where(e)[0], where=where(e)[1]))
        return f
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if clock is not None:
            clock.busy += time.perf_counter() - t_begin


def read_file(obj, held, ctx, known=_ASK):
    """The second pass: read what the first found, unless the installation knows it. Returns the object's own
    fields; its parts are in ctx (some may have gone in pieces already). Raises Stopped, leaving the working files
    to the caller, who may still hand in what is ready."""
    t_begin = time.perf_counter()
    try:
        fields = held.read(ctx, known)
        if held.changed():
            raise ScanFail("object_changed")
    except Stopped:
        raise
    except ScanFail as e:
        ctx.discard_from(0)
        ctx.forget_all()
        return failed_from(e)
    except MemoryError:
        raise
    except Exception as e:
        ctx.discard_from(0)
        ctx.forget_all()
        f = failed_from(e)
        if f["code"] == "unexpected":
            log.warning(kv("object_unexpected", location_id=obj.get("location_id"), error=where(e)[0], where=where(e)[1]))
        return f
    finally:
        held.close()
        if ctx.source_clock is not None:
            ctx.source_clock.busy += time.perf_counter() - t_begin
    if fields["outcome"] != "done":
        ctx.forget_all()
    return fields


def scan_file_object(obj, scope, root_real):
    """One file in one go (the tests' and the tools' way): the element, or None when a stop left it unread."""
    loc = obj["location_id"]
    ctx = ReadCtx(scope, loc)
    try:
        held = fingerprint_file(obj, ctx, root_real)
        if isinstance(held, dict):
            return object_element(loc, held)
        fields = read_file(obj, held, ctx)
        return object_element(loc, fields, ctx.take_rest() if fields.get("outcome") == "done" else None)
    except Stopped:
        ctx.forget_all()
        return None


def errno_name(num):
    import errno
    return errno.errorcode.get(num, str(num))


def _forget_all(self):
    """Removes the working files of what wasn't handed in. What was handed in is the database's."""
    with self.shared["lock"]:
        gone, self.shared["written"] = self.shared["written"], []
    for _ref, path in gone:
        remove_tree(path)


ReadCtx.forget_all = _forget_all


# ---------------------------------------------------------------------------
# 7.3 a table (ruling 5: nothing that arrives in a queue row is run as SQL)
#   The queue row's schema and name are only ever bound parameters of a catalog lookup. The SELECT is
#   built from the catalog's own names, each quoted as an identifier, every column cast to text,
#   bytea left out. A read-only transaction, a server-side cursor, parts of 50,000 rows.
# ---------------------------------------------------------------------------
_TABLE_CATALOG_SQL = (
    "select c.oid, n.nspname, c.relname, c.relkind, c.reltuples::bigint"
    "  from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid = c.relnamespace"
    " where n.nspname = %s and c.relname = %s and c.relkind in ('r', 'p', 'v', 'm', 'f')")
_TABLE_COLUMNS_SQL = (
    "select a.attname, a.attnum, b.typname, b.typcategory, pg_catalog.format_type(a.atttypid, a.atttypmod),"
    "       coalesce(e.typname, '')"
    "  from pg_catalog.pg_attribute a"
    "  join pg_catalog.pg_type t on t.oid = a.atttypid"
    "  join pg_catalog.pg_type b on b.oid = case when t.typtype = 'd' then t.typbasetype else t.oid end"
    "  left join pg_catalog.pg_type e on e.oid = b.typelem and b.typcategory = 'A'"
    " where a.attrelid = %s and a.attnum > 0 and not a.attisdropped"
    " order by a.attnum")
_PG_DTYPES = {"N": "number", "D": "date", "B": "boolean"}


def _db_types_meta(types):
    """The columns' native types, as many as keep meta well under 16 KB; when the list is cut, meta says so
    (architect note 2026-48-17)."""
    out, size = [], 0
    for t in types:
        size += len(json.dumps(t, ensure_ascii=False).encode("utf-8")) + 2
        if size > META_DB_TYPES_MAX:
            return {"db_types": out, "db_types_cut": True, "db_types_count": len(types)}
        out.append(t)
    return {"db_types": out}


def _pg_left_out(typname, elem):
    return typname == "bytea" or elem == "bytea"


class TableConnections(object):
    """One psycopg2 connection per reading thread (a database handle is one per thread, ds_connect_lib),
    opened through ds_connect_lib, closed when the queue ends, dropped when it breaks."""

    def __init__(self, source_type, connection, settings, meter=None):
        self.source_type = source_type
        self.connection = connection
        self.settings = settings
        self.meter = meter              # the queue's SourceMeter: each connection made, and its time
        self.local = threading.local()
        self.lock = threading.Lock()
        self.handles = []
        self.active = set()

    def get(self):
        h = getattr(self.local, "handle", None)
        if h is not None and not h.client.closed:
            return h.client
        t = time.perf_counter()
        try:
            h = ds_connect_lib.connect(self.source_type, self.connection, file_roots=self.settings.file_roots,
                                       ca_file=self.settings.ca_bundle, proxy=self.settings.proxy())
        except ds_connect_lib.ConnectError as e:
            raise QueueAbort(e.code, e.params)
        finally:
            if self.meter is not None:
                self.meter.connect(time.perf_counter() - t)
        self.local.handle = h
        with self.lock:
            self.handles.append(h)
        return h.client

    def drop(self):
        h = getattr(self.local, "handle", None)
        self.local.handle = None
        if h is not None:
            h.close()

    def cancel_all(self):
        """A stop: the statements running now are canceled, so a slow fetch can't hold the stop limit."""
        with self.lock:
            conns = list(self.active)
        for c in conns:
            try:
                c.cancel()
            except Exception:
                pass

    def close(self):
        with self.lock:
            hs, self.handles = self.handles, []
        for h in hs:
            h.close()

    def check_source(self):
        """After a broken connection: is the data source there? A QueueAbort when it isn't."""
        res = ds_connect_lib.check(self.source_type, self.connection, file_roots=self.settings.file_roots,
                                   ca_file=self.settings.ca_bundle, proxy=self.settings.proxy())
        if res.status != "reachable":
            raise QueueAbort(res.code, res.params)


def scan_table_object(obj, scope, conns, ctx=None):
    """One table: (element) when handed in, None when a stop left it unread. A table has no fingerprint
    (ruling 4): content is null, and it is read on every run. Its in_hand entry counts the rows read, with the
    source's own estimate of how many it holds (note 2026-49-169 §5)."""
    import psycopg2
    from psycopg2 import sql as pgsql
    from psycopg2 import errors as pgerr
    loc = obj["location_id"]
    ctx = ctx or ReadCtx(scope, loc)
    prog = ctx.progress
    clock = ctx.source_clock or SourceClock()      # what the source's calls cost (note 2026-49-210 §3.1)
    clock.table = True
    conn = None
    sink = None
    t_begin = None
    try:
        conn = conns.get()
        t_begin = time.perf_counter()
        if conn.status != psycopg2.extensions.STATUS_READY:
            conn.rollback()
        conn.set_session(readonly=True, autocommit=False)
        with conns.lock:
            conns.active.add(conn)
        with conn.cursor() as cur:
            clock.begun = True
            t = time.perf_counter()
            try:
                cur.execute(_TABLE_CATALOG_SQL, (str(obj.get("path") or ""), str(obj.get("name") or "")))
                found = cur.fetchone()
            finally:
                clock.wait += time.perf_counter() - t
            if found is None:
                raise ScanFail("object_gone")
            oid, nsp, rel, kind, estimate = found
            if prog is not None:
                prog.begin("table", count_bytes=False)
                prog.entries_estimate = int(estimate) if estimate is not None and estimate >= 0 else None
            t = time.perf_counter()
            try:
                cur.execute(_TABLE_COLUMNS_SQL, (oid,))
                catalog = cur.fetchall()
            finally:
                clock.wait += time.perf_counter() - t
        kept = [c for c in catalog if not _pg_left_out(c[2], c[5])]
        left_out = len(catalog) - len(kept)
        names = []
        seen = {"ds_key": 1}
        for c in kept:
            base = pg_safe_str(c[0]) or "col"
            if base in seen:
                seen[base] += 1
                base = "%s_%d" % (base, seen[base])
            else:
                seen[base] = 1
            names.append(base)
        columns = [{"name": names[i], "pos": i, "dtype": _PG_DTYPES.get(c[3], "string")} for i, c in enumerate(kept)]
        meta = {"relkind": kind, "columns_left_out": left_out}
        meta.update(_db_types_meta([c[4] for c in kept]))
        if not kept:
            conn.rollback()
            fields = {"outcome": "done", "content": None}
            fields.update(_done_fields(read_result(True, meta=meta, columns=columns)))
            return object_element(loc, fields)
        statement = pgsql.SQL("select {} from {}.{}").format(
            pgsql.SQL(", ").join(pgsql.SQL("{}::text").format(pgsql.Identifier(c[0])) for c in kept),
            pgsql.Identifier(nsp), pgsql.Identifier(rel))
        sink = ctx.sink(None, "rows", "table", names)
        rows = 0
        with conn.cursor(name="ds_scan_%s" % uuid.uuid4().hex) as cur:
            cur.itersize = TABLE_FETCH_ROWS
            t_query = time.perf_counter()
            cur.execute(statement)
            clock.wait += time.perf_counter() - t_query
            while True:
                ctx.check()
                t = time.perf_counter()
                try:
                    batch = cur.fetchmany(TABLE_FETCH_ROWS)
                finally:
                    t2 = time.perf_counter()
                    clock.wait += t2 - t
                if clock.first_row is None:
                    clock.first_row = clock.first_byte = t2 - t_query      # a table's first byte is its first row's (or the end's)
                    scope.source.first_read(clock)                         # counted at once; the rest at the table's end
                else:
                    clock.flow += t2 - t
                if not batch:
                    break
                clock.rows += len(batch)
                for row in batch:
                    rows += 1
                    sink.add_row([clean_text(v) if v is not None else None for v in row], rows)
                if prog is not None:
                    prog.entries_done = rows
        conn.rollback()
        meta["rows"] = rows
        if scope.write:
            res = read_result(True, meta=meta, sink=sink, columns=columns)
        else:
            res = no_classify_result(meta=meta, columns=columns)
        sink = None
        fields = {"outcome": "done", "content": None}
        fields.update(_done_fields(res))
        return object_element(loc, fields)
    except Stopped:
        if sink is not None:
            sink.abort()
        _pg_reset(conn, conns)
        ctx.forget_all()
        return None
    except QueueAbort:
        raise
    except ScanFail as e:
        if sink is not None:
            sink.abort()
        _pg_reset(conn, conns)
        ctx.forget_all()
        return object_element(loc, failed_from(e))
    except psycopg2.Error as e:
        if sink is not None:
            sink.abort()
        ctx.forget_all()
        if isinstance(e, pgerr.QueryCanceled) and scope.stop.is_set():
            _pg_reset(conn, conns)
            return None
        if isinstance(e, (psycopg2.OperationalError, psycopg2.InterfaceError)) and (conn is None or conn.closed):
            conns.drop()
            conns.check_source()
            return object_element(loc, _failed(reason("object_unreadable", reason="the connection was lost while reading")))
        _pg_reset(conn, conns)
        if isinstance(e, pgerr.UndefinedTable):
            return object_element(loc, _failed(reason("object_gone")))
        if isinstance(e, pgerr.InsufficientPrivilege):
            return object_element(loc, _failed(reason("object_unreadable", reason="permission denied")))
        return object_element(loc, _failed(reason("object_unreadable", reason="database error %s" % (e.pgcode or type(e).__name__))))
    except MemoryError:
        raise
    except Exception as e:
        if sink is not None:
            sink.abort()
        _pg_reset(conn, conns)
        ctx.forget_all()
        f = failed_from(e)
        if f["code"] == "unexpected":
            log.warning(kv("object_unexpected", location_id=loc, error=where(e)[0], where=where(e)[1]))
        return object_element(loc, f)
    finally:
        if t_begin is not None:
            clock.busy += time.perf_counter() - t_begin
        if conn is not None:
            with conns.lock:
                conns.active.discard(conn)


def _pg_reset(conn, conns):
    if conn is None:
        return
    try:
        conn.rollback()
    except Exception:
        conns.drop()


# ---------------------------------------------------------------------------
# 7.4 a file of a SharePoint library or a OneDrive (note 2026-49-390)
#   Read through the connection library's handle, signed in as the application, once a queue. Two calls a file: Graph
#   for the item (its content tag, its size and where its content is), then the content, copied to the worker's
#   temporary folder while its SHA-256 is taken. From there it is any file: the same lookup, readers and limits.
#   Nothing is written to a tenant: every call is a GET.
#   What the queue row gives is two ids, each quoted into the address of one call. No name or path is ever sent.
#   The content's address carries a key of its own. It is never logged, kept or put in a reason, and the
#   application's token goes to Graph's own host only.
# ---------------------------------------------------------------------------
class _SlowDown(Exception):
    """The service asked the worker to slow down (429, or 503): how long, where it said."""

    def __init__(self, status, seconds):
        super().__init__("slow_down")
        self.status = status
        self.seconds = seconds


class Fetched(object):
    """A drive's file on the worker's own disk or in memory: what the first pass left for the second."""
    __slots__ = ("src", "sha", "size", "tag")

    def __init__(self, src, tag):
        self.src, self.sha, self.size, self.tag = src, src.sha256, src.size, tag

    def read(self, ctx, known):
        return read_source(self.src, ctx, known)

    def changed(self):
        return False                # the copy is the worker's own: nothing changes it

    def close(self):
        if self.src is not None:
            self.src.cleanup()
            self.src = None


def _retry_after(value):
    """The seconds a Retry-After asks for, or None: a number, or a date."""
    v = str(value or "").strip()
    if re.fullmatch(r"\d{1,9}", v):
        return float(v)
    if not v:
        return None
    try:
        from email.utils import parsedate_to_datetime
        return max(0.0, (parsedate_to_datetime(v) - dt.datetime.now(dt.timezone.utc)).total_seconds())
    except Exception:
        return None


class _Lane(object):
    """What asks for its own pace: a mailbox, or everything a drive's queue asks of the service."""
    __slots__ = ("hold_until", "backoff", "asking", "open", "most", "good")

    def __init__(self, most):
        self.hold_until = 0.0           # nothing is asked of it before this
        self.backoff = 0                # answers to slow down, one after the other
        self.asking = 0                 # threads asking it now, those that wait for it included
        self.open = 0                   # questions under way
        self.most = most                # and how many it takes at once, at present
        self.good = 0                   # good answers since that last changed


class GraphSource(object):
    """One queue's part of Microsoft's cloud: the signed-in handle, what it is asked to slow down for, and the answers
    being read now. Safe from every downloading thread."""

    AT_ONCE = None                      # the most questions a lane takes at once; None: as many as there are threads

    def __init__(self, source_type, connection, settings, meter, scope_stop):
        self.source_type = source_type
        self.connection = connection
        self.settings = settings
        self.meter = meter
        self.stop = scope_stop
        self.lock = threading.Lock()
        self.changed = threading.Condition(self.lock)
        self.handle = None
        self.graph_host = None
        self.lanes = {}
        self.reading = set()            # the answers being read now, so a stop can end them
        self.unreached = 0              # files running whose content couldn't be reached
        self.denied_checked = False

    # ---------------------------------------------------------------- the connection
    def open(self):
        t = time.perf_counter()
        try:
            h = ds_connect_lib.connect(self.source_type, self.connection, ca_file=self.settings.ca_bundle, proxy=self.settings.proxy())
        except ds_connect_lib.ConnectError as e:
            raise QueueAbort(e.code, e.params)
        finally:
            self.meter.connect(time.perf_counter() - t)
        self.handle = h
        self.graph_host = urllib.parse.urlsplit(h.base_url).hostname
        # the library waits for a 429 or a 503 inside its call, where a stop can't reach it and nothing is counted: the
        # session says so here first, and the wait is scan's own
        h.client.hooks["response"].append(self._answered)

    def close(self):
        self.cancel_all()
        if self.handle is not None:
            self.handle.close()

    def cancel_all(self):
        """A stop: the answers being read now are cut, so a slow download can't hold the stop limit."""
        with self.lock:
            now = list(self.reading)
        for resp in now:
            try:
                resp.raw.shutdown()
            except Exception:
                pass

    def check_source(self):
        res = ds_connect_lib.check(self.source_type, self.connection, ca_file=self.settings.ca_bundle, proxy=self.settings.proxy())
        if res.status != "reachable":
            raise QueueAbort(res.code, res.params)

    # ---------------------------------------------------------------- slowing down
    @staticmethod
    def _answered(resp, **_kw):
        if resp.status_code in (429, 503):
            seconds = _retry_after(resp.headers.get("Retry-After"))
            resp.close()
            raise _SlowDown(resp.status_code, seconds)
        return resp

    def lane(self, key):
        with self.lock:
            lane = self.lanes.get(key)
            if lane is None:
                lane = self.lanes[key] = _Lane(self.AT_ONCE)
            return lane

    def slow_down(self, e, lane):
        """Every thread waits as long as the service said, or 2, 4, 8 ... 60 seconds where it didn't. Counted once an
        answer, with the time it added to the wait."""
        now = time.monotonic()
        with self.lock:
            lane.backoff += 1
            wait_ = e.seconds if e.seconds is not None else min(60.0, 2.0 ** min(lane.backoff, 6))
            until = max(lane.hold_until, now + wait_)
            added = until - max(lane.hold_until, now)
            if lane.most is not None and lane.hold_until <= now:
                lane.most, lane.good = max(1, lane.most // 2), 0
            lane.hold_until = until
            gave_up = lane.backoff > DRIVE_SLOW_DOWNS_MAX
        self.meter.throttle(added)
        if added >= 0.05:
            log.info(kv("source_asked_to_wait", status=e.status, seconds=round(added, 1), said=e.seconds is not None))
        if gave_up:
            raise QueueAbort("service_error", {"host": self.graph_host, "status": e.status, "status_text": "Too Many Requests"
                                               if e.status == 429 else "Service Unavailable"})

    def answered_well(self, lane):
        with self.lock:
            lane.backoff = 0
            lane.good += 1
            if lane.most is not None and lane.most < self.AT_ONCE and lane.good >= MAIL_GOOD_ANSWERS:
                lane.most, lane.good = lane.most + 1, 0
                self.changed.notify_all()

    def held_for(self):
        """How long everything that is asked now has to wait: 0 while anything goes on."""
        now = time.monotonic()
        with self.lock:
            return max(0.0, min((x.hold_until - now for x in self.lanes.values() if x.asking), default=0.0))

    @contextlib.contextmanager
    def turn(self, key, ctx, clock):
        """One of the questions its lane takes at once, from the question to the answer's last byte."""
        lane = self.lane(key)
        t = time.perf_counter()
        with self.changed:
            while lane.most is not None and lane.open >= lane.most:
                ctx.check()
                self.changed.wait(0.25)
            lane.open += 1
        clock.held += time.perf_counter() - t
        try:
            yield
        finally:
            with self.changed:
                lane.open -= 1
                self.changed.notify_all()

    def wait_turn(self, lane, ctx, clock):
        """Until the service may be asked again. The wait is counted as slowing down, not as the source's or the
        worker's own time."""
        while True:
            left = lane.hold_until - time.monotonic()
            if left <= 0:
                return
            ctx.check()
            self.rest(min(left, 0.25), clock)

    @staticmethod
    def rest(seconds, clock):
        t = time.perf_counter()
        time.sleep(seconds)
        clock.held += time.perf_counter() - t

    # ---------------------------------------------------------------- one call
    def get(self, url, ctx, clock, headers=None, params=None, stream=False, lane=None):
        """One GET, its slow-downs waited for and a passing fault tried again. Returns the response; raises Stopped,
        QueueAbort, or ds_connect_lib.ConnectError when the service can't be asked."""
        lane = self.lane(lane)
        with self.lock:
            lane.asking += 1
        try:
            return self._get(url, ctx, clock, headers, params, stream, lane)
        finally:
            with self.lock:
                lane.asking -= 1

    def _get(self, url, ctx, clock, headers, params, stream, lane):
        faults = 0
        own = urllib.parse.urlsplit(url).hostname == self.graph_host
        while True:
            self.wait_turn(lane, ctx, clock)
            ctx.check()
            fault = None
            t = time.perf_counter()
            try:
                h = dict(headers or {})
                if own:
                    h.update(self.handle.token.auth())
                resp = self.handle.call("GET", url, headers=h, params=params, stream=stream)
                self.answered_well(lane)
                return resp
            except _SlowDown as e:
                self.slow_down(e, lane)
            except ds_connect_lib.ConnectError as e:
                fault = e
            finally:
                clock.wait += time.perf_counter() - t
            if fault is not None:
                ctx.check()
                faults += 1
                if fault.code not in DRIVE_FAULTS or faults > DRIVE_FAULTS_MAX:
                    raise fault
                self.pause(DRIVE_FAULT_WAIT_SEC * 3 ** (faults - 1), ctx, clock)

    def pause(self, seconds, ctx, clock):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            ctx.check()
            self.rest(min(0.25, max(0.0, until - time.monotonic())), clock)

    def denied(self, ctx):
        """The first refusal of a queue: is it the object's, or has the application lost its permission?"""
        with self.lock:
            first, self.denied_checked = not self.denied_checked, True
        if first:
            self.check_source()


def first_pass(obj, ctx, source, fetch):
    """What fetch(clock) brings, or the fields of a failure. Raises Stopped, and QueueAbort when the service can't be used."""
    clock = ctx.source_clock or SourceClock()
    t_begin = time.perf_counter()
    try:
        got = fetch(clock)
        with source.lock:
            source.unreached = 0
        return got
    except (Stopped, QueueAbort, MemoryError):
        raise
    except ScanFail as e:
        return failed_from(e)
    except ds_connect_lib.ConnectError as e:
        # the service, or the host its content comes from, can't be asked: this object's trouble, or everyone's?
        with source.lock:
            source.unreached += 1
            many = source.unreached >= DRIVE_UNREACHED_MAX
        if many:
            raise QueueAbort(e.code, e.params)
        source.check_source()
        return _failed(reason("object_unreadable", reason="its content couldn't be downloaded (%s)" % e.code))
    except Exception as e:
        f = failed_from(e)
        if f["code"] == "unexpected":
            log.warning(kv("object_unexpected", location_id=obj.get("location_id"), error=where(e)[0], where=where(e)[1]))
        return f
    finally:
        clock.busy += time.perf_counter() - t_begin - clock.held


class DriveSource(GraphSource):
    """One queue's SharePoint or OneDrive."""

    ITEM = "id,size,cTag,lastModifiedDateTime,file,folder,package,deleted,malware,@microsoft.graph.downloadUrl"

    @staticmethod
    def tag(d, by_parts):
        """What the database compares to know whether the content is another (contract 2026.48.60.41 §4): Microsoft's cTag;
        or, where discovery's list had none and it said so (tag_by parts), the size, the last change and Microsoft's hash."""
        if not by_parts:
            return str(d["cTag"])[:200] if d.get("cTag") else None
        hashes = d["file"].get("hashes") if isinstance(d["file"].get("hashes"), dict) else {}
        parts = (d.get("size"), d.get("lastModifiedDateTime"), hashes.get("quickXorHash"))
        return "|".join(str(x) for x in parts)[:200] if all(x is not None for x in parts) else None

    def item(self, ids, ctx, clock):
        """The item as Graph has it now: {size, tag, url}. Raises ScanFail where there is no content to read."""
        url = "%s/v1.0/drives/%s/items/%s" % (self.handle.base_url, urllib.parse.quote(ids[0], safe=""), urllib.parse.quote(ids[1], safe=""))
        resp = self.get(url, ctx, clock, params={"$select": self.ITEM})
        code = resp.status_code
        if code in (404, 410):
            raise ScanFail("object_gone")
        if code == 401:
            raise QueueAbort("token_rejected", {})
        if code == 403:
            self.denied(ctx)
            raise ScanFail("object_unreadable", reason="permission denied")
        if code == 423:
            raise ScanFail("object_unreadable", reason="the service has it locked")
        if code != 200:
            raise ScanFail("object_unreadable", reason="the service answered %d" % code)
        try:
            d = resp.json()
        except ValueError:
            d = None
        if not isinstance(d, dict):
            raise ScanFail("object_unreadable", reason="the service's answer isn't an item")
        if d.get("deleted") is not None:
            raise ScanFail("object_gone")
        if d.get("malware") is not None:
            raise ScanFail("object_unreadable", reason="Microsoft holds it back as malware")
        if not isinstance(d.get("file"), dict):
            raise ScanFail("object_unreadable", reason="not a file")
        size = d.get("size") if isinstance(d.get("size"), int) and d["size"] >= 0 else None
        return {"size": size, "tag": self.tag(d, ids[2]), "url": d.get("@microsoft.graph.downloadUrl") or url + "/content"}


class DriveBody(object):
    """The content of one file, read once from the start to its end. An answer that breaks off is asked for again from
    where it broke, and only if it is still the same content."""

    def __init__(self, drive, ids, item, ctx, clock, begun_at):
        self.drive, self.ids, self.item, self.ctx, self.clock = drive, ids, item, ctx, clock
        self.begun_at = begun_at
        self.resp = None
        self.pos = 0
        self.total = None
        self.etag = None
        self.again = 0

    def _ask(self):
        """The content from self.pos on. Redirects are followed here: the token goes to Graph's host only."""
        url, fresh = self.item["url"], False
        for _hop in range(6):
            if urllib.parse.urlsplit(url).scheme != "https":
                raise ScanFail("object_unreadable", reason="the service gave an address that isn't https")
            headers = {"Accept-Encoding": "identity"}
            if self.pos:
                headers["Range"] = "bytes=%d-" % self.pos
                if self.etag and not self.etag.startswith("W/"):
                    headers["If-Range"] = self.etag
            resp = self.drive.get(url, self.ctx, self.clock, headers=headers, stream=True)
            code = resp.status_code
            if code in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                url = urllib.parse.urljoin(url, resp.headers["Location"])
                resp.close()
                continue
            if code in (401, 403, 404, 410) and not fresh:
                # the address has run out, or the file has gone: Graph says which
                resp.close()
                fresh = True
                now = self.drive.item(self.ids, self.ctx, self.clock)
                if self.pos and (now["tag"] is None or now["tag"] != self.item["tag"]):
                    raise ScanFail("object_changed")
                self.item = now
                url = now["url"]
                continue
            return resp
        raise ScanFail("object_unreadable", reason="the service sent the worker from address to address")

    def open(self):
        resp = self._ask()
        code = resp.status_code
        try:
            if code == 416 and self.pos and self.total is None:
                resp.close()
                return False
            if code not in (200, 206):
                if code in (404, 410):
                    raise ScanFail("object_gone")
                raise ScanFail("object_unreadable", reason="permission denied" if code in (401, 403) else "the service answered %d" % code)
            etag = resp.headers.get("ETag")
            if self.pos:
                m = re.match(r"bytes (\d+)-\d+/(\d+|\*)$", resp.headers.get("Content-Range") or "")
                if code != 206 or m is None or int(m.group(1)) != self.pos:
                    raise ScanFail("object_changed")
                if (self.total is not None and m.group(2) != "*" and int(m.group(2)) != self.total) or (self.etag and etag and etag != self.etag):
                    raise ScanFail("object_changed")
            else:
                n = resp.headers.get("Content-Length")
                self.total = int(n) if n and n.isdigit() and not resp.headers.get("Content-Encoding") else None
                self.etag = etag
                if self.total is not None and self.total > self.ctx.settings.object_max_mb * _MB:
                    raise ScanFail("object_too_large", limit_mb=self.ctx.settings.object_max_mb)
        except ScanFail:
            resp.close()
            raise
        with self.drive.lock:
            self.drive.reading.add(resp)
        self.resp = resp
        return True

    def read(self, _n):
        """The next bytes, b'' at the end: spool_stream's read."""
        clock = self.clock
        while True:
            self.ctx.check()
            if self.total is not None and self.pos >= self.total:
                return b""
            if self.resp is None and not self.open():
                return b""
            t = time.perf_counter()
            try:
                chunk = self.resp.raw.read(DRIVE_CHUNK)
                broke = not chunk and self.total is not None and self.pos < self.total
            except Exception as e:
                if isinstance(e, MemoryError):
                    raise
                chunk, broke = b"", True
            finally:
                t2 = time.perf_counter()
                clock.wait += t2 - t
            if chunk:
                if clock.first_byte is None:
                    clock.first_byte = max(0.0, t2 - self.begun_at - clock.held)     # what the service took, not what it asked for
                else:
                    clock.flow += t2 - t
                clock.bytes += len(chunk)
                self.pos += len(chunk)
                self.ctx.add_bytes_read(len(chunk))
                return chunk
            self.done()
            if not broke:
                return b""
            self.ctx.check()                    # a stop cut it
            self.again += 1
            if self.again > DRIVE_AGAIN_MAX:
                raise ScanFail("object_unreadable", reason="the download broke off %d times" % self.again)
            self.drive.pause(DRIVE_FAULT_WAIT_SEC * self.again, self.ctx, clock)

    def done(self):
        resp, self.resp = self.resp, None
        if resp is not None:
            with self.drive.lock:
                self.drive.reading.discard(resp)
            resp.close()


def _drive_ids(obj):
    """(drive id, item id, whether its tag is written by its parts) from the queue's element."""
    src = obj.get("source") if isinstance(obj.get("source"), dict) else {}
    ids = tuple(str(src.get(k) or "") for k in ("drive_id", "item_id"))
    if not all(re.fullmatch(r"[A-Za-z0-9!_-]{1,400}", i) for i in ids):       # as Microsoft writes them, and nothing that could lead elsewhere
        raise ScanFail("object_unreadable", reason="the object has no usable drive and item id")
    return ids + (src.get("tag_by") == "parts",)


def fetch_drive_file(obj, ctx, drive):
    """The first pass over a drive's file. Its tag is Graph's from before the content was asked for, never after."""
    def fetch(clock):
        t_begin = time.perf_counter()
        ids = _drive_ids(obj)
        clock.begun = True
        item = drive.item(ids, ctx, clock)
        if item["size"] is not None and item["size"] > ctx.settings.object_max_mb * _MB:
            raise ScanFail("object_too_large", limit_mb=ctx.settings.object_max_mb)
        body = DriveBody(drive, ids, item, ctx, clock, t_begin)
        try:
            src = spool_stream(body.read, str(obj.get("name") or ""), ctx, declared=item["size"], memory=DRIVE_MEMORY_BYTES)
        finally:
            body.done()
        return Fetched(src, body.item["tag"])
    return first_pass(obj, ctx, drive, fetch)


# ---------------------------------------------------------------------------
# 7.5 a message of a mailbox (notes 2026-49-390 §2 and 2026-49-400; contract 2026.48.60.41 §4)
#   Messages that lie together in the queue are asked for together, fifty in one question, by the dates of the first and
#   the last; one that didn't come that way is asked for alone. Then a message's attachments, one by one, each copied
#   to the worker's temporary folder while its SHA-256 is taken.
#   A mailbox takes MAIL_AT_ONCE questions at a time from one application. Two queues may meet in one, so a mailbox
#   that asks to slow down is asked half as many at once from then on, and one more after every 200 good answers.
#   A subject, a name, an address and an id are the customer's: none is logged or put in a reason.
# ---------------------------------------------------------------------------
class GraphMail(Mail):
    """A message as Graph gives it."""

    def __init__(self, doc):
        super().__init__()
        self.doc = doc
        body = doc.get("body") if isinstance(doc.get("body"), dict) else {}
        self.html = str(body.get("contentType") or "").lower() != "text"
        self.content = body.get("content") if isinstance(body.get("content"), str) else ""
        self.fields = {"subject": str(doc.get("subject") or "").strip(), "from": self._people(doc.get("from") or doc.get("sender")),
                       "to": self._people(doc.get("toRecipients")), "cc": self._people(doc.get("ccRecipients")),
                       "bcc": self._people(doc.get("bccRecipients")), "date": _mail_date(str(doc.get("sentDateTime") or ""))}

    @staticmethod
    def _people(who):
        pairs = []
        for w in who if isinstance(who, list) else [who]:
            a = w.get("emailAddress") if isinstance(w, dict) else None
            if isinstance(a, dict):
                pairs.append((str(a.get("name") or ""), str(a.get("address") or "")))
        return _mail_people(pairs)

    def body(self, ctx, emit):
        pieces = (self.content[i:i + _MB] for i in range(0, len(self.content), _MB))
        if self.html:
            _html_rows(pieces, emit, ctx)
        else:
            _plain_rows(pieces, emit, ctx)


class FetchedMail(object):
    """A message and its attachments, here to be read: what the first pass left for the second."""
    __slots__ = ("mail", "sha", "size", "tag")

    def __init__(self, mail, ctx):
        self.mail, self.tag = mail, None
        self.sha, self.size = mail.fingerprint(ctx)

    def read(self, ctx, known):
        return read_mail_object(self.mail, ctx, known)

    def changed(self):
        return False

    def close(self):
        self.mail.close()


class MailBatch(object):
    """Messages of one folder that lie together in the queue: asked for in one question, by the first of them that is read.
    The next thread to need one doesn't wait idle: it asks for the batch after it first."""

    def __init__(self, user, folder):
        self.user, self.folder = user, folder
        self.wanted = {}                # message id -> when it was received, as the queue has them
        self.docs = {}                  # message id -> what Graph gave, until it is taken
        self.lock = threading.Lock()
        self.begun = False
        self.ended = threading.Event()
        self.next = None

    def begin(self):
        with self.lock:
            mine, self.begun = not self.begun, True
        return mine

    def take(self, message_id, source, ctx, clock):
        """The message, or None when it didn't come with the others."""
        if self.begin():
            source.ask_batch(self, ctx, clock)
        else:
            after = self.next
            for _i in range(MAIL_BATCHES_AHEAD):
                if after is None or self.ended.is_set():
                    break
                if after.begin():
                    source.ask_batch(after, ctx, clock)
                    break
                after = after.next
            while not self.ended.wait(0.1):
                ctx.check()
        with self.lock:
            return self.docs.pop(message_id, None)


def mail_batches(objs):
    """Puts the messages of one page of the queue that can be asked for together into batches."""
    last = None
    for obj in objs:
        try:
            ids = _mail_ids(obj)
        except ScanFail:
            continue
        if ids[3] is None or obj.get("suspect"):
            continue
        if last is None or (last.user, last.folder) != ids[:2] or len(last.wanted) >= MAIL_BATCH:
            batch = MailBatch(ids[0], ids[1])
            if last is not None:
                last.next = batch
            last = batch
        last.wanted[ids[2]] = ids[3]
        obj["_batch"] = last


_MAIL_TIME_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?=(\.\d+)?Z$)")


def _mail_ids(obj):
    """(user id, folder id, message id, when it was received or None) from the queue's element."""
    src = obj.get("source") if isinstance(obj.get("source"), dict) else {}
    user, folder, message = (str(src.get(k) or "") for k in ("user_id", "folder_id", "message_id"))
    if not (re.fullmatch(r"[A-Za-z0-9-]{1,100}", user) and all(re.fullmatch(r"[A-Za-z0-9+/_=-]{1,1000}", i) for i in (folder, message))):
        raise ScanFail("object_unreadable", reason="the object has no usable mailbox, folder and message id")
    m = _MAIL_TIME_RE.match(str(src.get("received") or ""))
    return user, folder, message, m.group(0) if m else None


class MailSource(GraphSource):
    """One queue's mailboxes."""

    AT_ONCE = MAIL_AT_ONCE
    FIELDS = "id,subject,from,sender,toRecipients,ccRecipients,bccRecipients,sentDateTime,hasAttachments,body"
    PREFER = {"Prefer": 'IdType="ImmutableId"'}         # the ids discovery handed in: they stay when a message is moved
    NO_MAILBOX = ("mailboxnotenabledforrestapi", "mailboxnothostedinexchangeonline", "errorinvaliduser", "request_resourcenotfound",
                  "resourcenotfound")

    def url(self, user, *rest):
        return "%s/v1.0/users/%s/%s" % (self.handle.base_url, urllib.parse.quote(user, safe=""),
                                        "/".join(x if x.startswith("$") else urllib.parse.quote(x, safe="") for x in rest))

    def answer(self, url, user, ctx, clock, params=None):
        """(status, the answer's document, or None where it isn't one). One that breaks off is asked for again."""
        clock.begun = True
        for again in range(DRIVE_FAULTS_MAX + 1):
            with self.turn(user, ctx, clock):
                resp = self.get(url, ctx, clock, headers=self.PREFER, params=params, stream=True, lane=user)
                body = self.whole(resp, ctx, clock)
            if body is not None:
                try:
                    doc = json.loads(body) if body else None
                except ValueError:
                    doc = None
                return resp.status_code, doc if isinstance(doc, dict) else None
            ctx.check()
            self.pause(DRIVE_FAULT_WAIT_SEC * (again + 1), ctx, clock)
        raise ScanFail("object_unreadable", reason="the service's answer broke off %d times" % (DRIVE_FAULTS_MAX + 1))

    def whole(self, resp, ctx, clock):
        """An answer's bytes, or None where it broke off."""
        if clock.first_byte is None:
            clock.first_byte = resp.elapsed.total_seconds()
        out, n = [], 0
        t = time.perf_counter()
        with self.lock:
            self.reading.add(resp)
        try:
            for chunk in resp.iter_content(_MB):
                ctx.check()
                n += len(chunk)
                if n > MAIL_ANSWER_MAX:
                    raise ScanFail("object_too_large", limit_mb=MAIL_ANSWER_MAX // _MB)
                out.append(chunk)
                clock.bytes += len(chunk)
                ctx.add_bytes_read(len(chunk))
        except (ScanFail, Stopped, MemoryError):
            raise
        except Exception:
            return None
        finally:
            took = time.perf_counter() - t
            clock.wait += took
            clock.flow += took
            with self.lock:
                self.reading.discard(resp)
            resp.close()
        return b"".join(out)

    def refused(self, code, doc, ctx, what="the service"):
        """What an answer that isn't the message says: raises."""
        said = str(((doc or {}).get("error") or {}).get("code") or "").lower() if isinstance((doc or {}).get("error"), dict) else ""
        if code in (404, 410):
            if said in self.NO_MAILBOX:
                raise ScanFail("object_unreadable", reason="the service has no such mailbox")
            raise ScanFail("object_gone")
        if code == 401:
            raise QueueAbort("token_rejected", {})
        if code == 403:
            self.denied(ctx)
            raise ScanFail("object_unreadable", reason="permission denied")
        raise ScanFail("object_unreadable", reason="the service answered %d" % code)

    # ---------------------------------------------------------------- the messages
    def ask_batch(self, batch, ctx, clock):
        """The messages of a batch. What doesn't come stays out, and is asked for alone."""
        try:
            times = sorted(batch.wanted.values())
            end = dt.datetime.strptime(times[-1], "%Y-%m-%dT%H:%M:%S") + dt.timedelta(seconds=1)     # Graph shows whole seconds and holds parts
            params = {"$filter": "receivedDateTime ge %sZ and receivedDateTime lt %sZ" % (times[0], end.strftime("%Y-%m-%dT%H:%M:%S")),
                      "$orderby": "receivedDateTime", "$top": str(len(batch.wanted)), "$select": self.FIELDS}
            url = self.url(batch.user, "mailFolders", batch.folder, "messages")
            left = set(batch.wanted)
            while left:
                code, doc = self.answer(url, batch.user, ctx, clock, params=params)
                if code != 200 or doc is None:
                    return
                rows = [m for m in doc.get("value") or [] if isinstance(m, dict)]
                came = [m for m in rows if m.get("id") in left]
                with batch.lock:
                    batch.docs.update((m["id"], m) for m in came)
                left.difference_update(m["id"] for m in came)
                url, params = self.next_page(doc), None
                if url is None or len(came) * 4 < len(rows):        # most of what lies there isn't in the queue
                    return
        except (ScanFail, ds_connect_lib.ConnectError, ValueError):
            pass
        finally:
            batch.ended.set()

    def next_page(self, doc):
        """The address of an answer's next page: Graph's own host only."""
        url = str(doc.get("@odata.nextLink") or "")
        p = urllib.parse.urlsplit(url)
        return url if p.scheme == "https" and p.hostname == self.graph_host else None

    def message(self, ids, batch, ctx, clock):
        doc = batch.take(ids[2], self, ctx, clock) if batch is not None else None
        if doc is None:
            code, doc = self.answer(self.url(ids[0], "messages", ids[2]), ids[0], ctx, clock, params={"$select": self.FIELDS})
            if code != 200 or doc is None:
                self.refused(code, doc, ctx)
        return GraphMail(doc)

    # ---------------------------------------------------------------- what is attached
    def attach(self, mail, ids, ctx, clock):
        """The message's attachments: files and messages on the worker's disk, a link by its name alone."""
        limit = ctx.settings.archive_max_entries
        url, params = self.url(ids[0], "messages", ids[2], "attachments"), {"$select": "id,name,contentType,size,isInline"}
        listed = []
        while url:
            code, doc = self.answer(url, ids[0], ctx, clock, params=params)
            if code != 200 or doc is None:
                self.refused(code, doc, ctx)
            listed += [a for a in doc.get("value") or [] if isinstance(a, dict)]
            if len(listed) > limit:
                raise ScanFail("archive_too_many_entries", limit=limit)
            url, params = self.next_page(doc), None
        for a in listed:
            kind = str(a.get("@odata.type") or "").rsplit(".", 1)[-1].lower()
            name = str(a.get("name") or "")
            if a.get("isInline") is True and str(a.get("contentType") or "").lower().startswith("image/"):
                mail.about["pictures"] = mail.about.get("pictures", 0) + 1
                continue
            if kind == "referenceattachment":
                mail.attachments.append(Attachment("link", name))
                continue
            try:
                mail.attachments.append(self.attached(a, kind, name, ids, ctx, clock))
            except ScanFail as e:
                if e.whole_archive:
                    raise
                mail.attachments.append(Attachment("failed", name, fields=failed_from(e)))
        mail.name_attachments()

    def attached(self, a, kind, name, ids, ctx, clock):
        s = ctx.settings
        declared = a.get("size") if isinstance(a.get("size"), int) and a["size"] >= 0 else None
        if declared is not None and declared > s.archive_entry_max_mb * _MB:
            raise ScanFail("object_too_large", limit_mb=s.archive_entry_max_mb)
        url = self.url(ids[0], "messages", ids[2], "attachments", str(a.get("id") or "-"), "$value")
        for again in range(DRIVE_FAULTS_MAX + 1):
            with self.turn(ids[0], ctx, clock):
                resp = self.get(url, ctx, clock, headers=dict(self.PREFER, **{"Accept-Encoding": "identity"}), stream=True, lane=ids[0])
                if resp.status_code != 200:
                    body = self.whole(resp, ctx, clock)
                    try:
                        doc = json.loads(body or b"null")
                    except ValueError:
                        doc = None
                    self.refused(resp.status_code, doc if isinstance(doc, dict) else None, ctx)
                src = self.spool(resp, name, ctx, clock, declared)
            if src is not None:
                break
            ctx.check()
            self.pause(DRIVE_FAULT_WAIT_SEC * (again + 1), ctx, clock)
        else:
            raise ScanFail("object_unreadable", reason="the download broke off %d times" % (DRIVE_FAULTS_MAX + 1))
        if kind != "itemattachment":
            return Attachment("file", name, src=src)
        try:
            head = src.head.lstrip(codecs.BOM_UTF8 + b" \r\n\t")[:20].upper()
            for word, type_ in ((b"BEGIN:VCALENDAR", "calendar"), (b"BEGIN:VCARD", "contact")):
                if head.startswith(word):
                    item = Attachment("item", name, src=src, type_=type_)
                    src.cleanup()
                    item.src = None
                    return item
            inner = MimeMail.of(src, ctx, own=True)
            return Attachment("message", name or inner.fields.get("subject"), mail=inner)
        except BaseException:
            src.cleanup()
            raise

    def spool(self, resp, name, ctx, clock, declared):
        """An attachment's bytes on the worker's disk or in memory; None where the answer broke off before its end."""
        n = resp.headers.get("Content-Length")
        total = int(n) if n and n.isdigit() and not resp.headers.get("Content-Encoding") else None
        got = [0]
        broke = [False]
        with self.lock:
            self.reading.add(resp)

        def read(_n):
            t = time.perf_counter()
            try:
                chunk = resp.raw.read(DRIVE_CHUNK, decode_content=True)
            except MemoryError:
                raise
            except Exception:
                chunk, broke[0] = b"", True
            took = time.perf_counter() - t
            clock.wait += took
            clock.flow += took
            clock.bytes += len(chunk)
            got[0] += len(chunk)
            ctx.add_bytes_read(len(chunk))
            return chunk
        try:
            src = spool_stream(read, name, ctx, declared=declared, archive_entry=True, memory=DRIVE_MEMORY_BYTES)
        finally:
            with self.lock:
                self.reading.discard(resp)
            resp.close()
        if broke[0] or (total is not None and got[0] < total):
            src.cleanup()
            return None
        return src


def fetch_message(obj, ctx, source):
    """The first pass over a mailbox's message: the message, its attachments and its fingerprint. Returns a FetchedMail or
    the fields of a failure; raises Stopped, and QueueAbort when the service can't be used."""
    mail = None

    def fetch(clock):
        nonlocal mail
        ids = _mail_ids(obj)
        mail = source.message(ids, obj.pop("_batch", None), ctx, clock)
        if mail.doc.get("hasAttachments") is True:
            source.attach(mail, ids, ctx, clock)
        mail.doc = None
        return FetchedMail(mail, ctx)
    got = None
    try:
        got = first_pass(obj, ctx, source, fetch)
        return got
    finally:
        if mail is not None and not isinstance(got, FetchedMail):
            mail.close()


# by type: what a queue of it is opened as, and its first pass
CLOUD_SOURCES = dict([(t, (DriveSource, fetch_drive_file)) for t in DRIVE_TYPES] + [(t, (MailSource, fetch_message)) for t in MAIL_TYPES])


# ===========================================================================
# 8. THE DATABASE (standard §5)
#   One long-lived connection of the worker's own for LISTEN, with TCP keepalives and a cheap
#   statement at every poll; a pool of 4 for the function calls. Plain SQL as sentinel_worker, named
#   parameters, no prepared-statement cache. A refusal is matched on its HINT.
# ===========================================================================
CONTRACT_SQLSTATES = ("42883", "3F000", "42501", "42P01")
LISTEN_CHANNELS = ("run_work", "run_request")    # run_request: queues changed; an idle worker asks at once (DB-82 §3)
CALL_TIMEOUT_SEC = 120.0


def _set_keepalive(conn):
    """TCP keepalives on the client's side as well (idle 30 s, interval 10 s, 3 probes)."""
    try:
        import socket
        sock = conn._transport.get_extra_info("socket")
        if sock is None or sock.family not in (socket.AF_INET, socket.AF_INET6):
            return
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for opt, val in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
            if hasattr(socket, opt):
                sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), val)
    except Exception:
        pass


class Db(object):
    def __init__(self, settings, on_notify=None):
        self.s = settings
        self.on_notify = on_notify
        self.listen = None
        self.pool = None
        self.up = False
        self.missing = []           # what the contract check found missing
        self.checked = False        # the contract has been checked at least once since the link came up
        self.base_ok = False        # ... and the base holds: the worker may check in (standard 2026-49-105 §3)
        self.takes_group = False    # the check-in and the ask for work have the argument for a worker's group
        self.optional = set()       # the calls of CONTRACT_OPTIONAL the database has (standard 2026-49-187 §1.3)
        self.server_start = None    # when the server last started: a lost call counts only if the database stayed up

    def _server_settings(self):
        return {"application_name": self.s.service, "tcp_keepalives_idle": "30", "tcp_keepalives_interval": "10",
                "tcp_keepalives_count": "3"}

    def _conn_kw(self):
        return dict(host=self.s.db_host, port=self.s.db_port, database=self.s.db_name, user=self.s.db_user,
                    password=self.s.read_password, statement_cache_size=0, server_settings=self._server_settings(), timeout=10)

    @staticmethod
    async def _init(conn):
        await conn.set_type_codec("json", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")
        await conn.set_type_codec("jsonb", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")

    async def open(self):
        """Both links, or DbAway. NotService when the login isn't the workers'."""
        import asyncpg
        await self.close()
        try:
            self.listen = await asyncpg.connect(**self._conn_kw())
            _set_keepalive(self.listen)
            await self._init(self.listen)
            self.pool = await asyncpg.create_pool(min_size=1, max_size=4, init=self._init, max_inactive_connection_lifetime=300,
                                                  **self._conn_kw())
            for ch in LISTEN_CHANNELS:
                await self.listen.add_listener(ch, self._notified)
            self.server_start = await self.listen.fetchval("select pg_catalog.pg_postmaster_start_time()", timeout=10)
            self.checked = False
            self.up = True
        except (OSError, asyncio.TimeoutError, asyncpg.InterfaceError, asyncpg.CannotConnectNowError,
                asyncpg.TooManyConnectionsError, asyncpg.InvalidPasswordError, asyncpg.InvalidAuthorizationSpecificationError,
                asyncpg.InvalidCatalogNameError, asyncpg.ConnectionDoesNotExistError) as e:
            await self.close()
            raise DbAway(type(e).__name__)
        except asyncpg.PostgresError as e:
            await self.close()
            raise DbAway(type(e).__name__)

    def _notified(self, conn, pid, channel, payload):
        if self.on_notify is not None:
            try:
                self.on_notify(channel, payload)
            except Exception:
                pass

    async def close(self):
        self.up = False
        listen, pool = self.listen, self.pool
        self.listen = None
        self.pool = None
        if listen is not None:
            try:
                await asyncio.wait_for(listen.close(), 5)
            except Exception:
                listen.terminate()
        if pool is not None:
            try:
                await asyncio.wait_for(pool.close(), 5)
            except Exception:
                pool.terminate()

    async def ping(self):
        """The cheap statement on the long-lived link at every poll: DbAway when it has gone."""
        import asyncpg
        if self.listen is None or self.listen.is_closed():
            raise DbAway("closed")
        try:
            await self.listen.fetchval("select 1", timeout=10)
        except (OSError, asyncio.TimeoutError, asyncpg.InterfaceError, asyncpg.ConnectionDoesNotExistError, asyncpg.PostgresError) as e:
            raise DbAway(type(e).__name__)

    async def call(self, fn, timeout=CALL_TIMEOUT_SEC, **params):
        """select sentinel.<fn>(name => $1::type, ...): the decoded answer. Raises Refused (matched on the
        HINT), ContractBroken, NotService or DbAway. fn and the names come from CONTRACT, never from data."""
        import asyncpg
        spec = CONTRACT.get(fn) or CONTRACT_OPTIONAL.get(fn)
        if spec is None:
            raise ValueError("not in the contract")
        if self.pool is None:
            raise DbAway("closed")
        names = list(params)
        if not set(names) <= set(spec) | ({"v_worker_group"} if fn in CONTRACT_GROUP else set()):
            raise ValueError("an argument that isn't in the contract")       # never left out in silence
        sql_text = "select sentinel.%s(%s)" % (fn, ", ".join("%s => $%d::%s" % (k, i + 1, PARAM_TYPES[k]) for i, k in enumerate(names)))
        args = [params[k] for k in names]
        try:
            async with self.pool.acquire(timeout=30) as c:
                return await c.fetchval(sql_text, *args, timeout=timeout)
        except asyncpg.PostgresError as e:
            state = getattr(e, "sqlstate", None) or ""
            hint = getattr(e, "hint", None)
            if state in CONTRACT_SQLSTATES:
                raise ContractBroken(state)
            if hint == "not_service":
                raise NotService()
            if state.startswith("PT"):
                raise Refused(state, hint, getattr(e, "detail", None))
            if state == "57P02":
                raise DbAway(type(e).__name__, "crash")
            if isinstance(e, asyncpg.QueryCanceledError):
                raise DbAway(type(e).__name__, "call_timeout")
            if isinstance(e, (asyncpg.ConnectionDoesNotExistError, asyncpg.AdminShutdownError, asyncpg.CannotConnectNowError)) \
                    or state.startswith("08") or state.startswith("57P"):
                raise DbAway(type(e).__name__)
            raise
        except asyncio.TimeoutError as e:
            raise DbAway(type(e).__name__, "call_timeout")
        except (OSError, asyncpg.InterfaceError) as e:
            raise DbAway(type(e).__name__)

    async def check_contract(self):
        """Every function exists, may be run, and has the parameters sent. Returns the missing ones (names of
        functions, or function.parameter). base_ok says whether the base part holds on its own."""
        import asyncpg
        if self.pool is None:
            raise DbAway("closed")
        try:
            async with self.pool.acquire(timeout=30) as c:
                rows = await c.fetch(
                    "select p.proname, coalesce(p.proargnames, '{}'::text[]) as names,"
                    "       has_function_privilege(p.oid, 'execute') as can"
                    "  from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace"
                    " where n.nspname = 'sentinel' and p.proname = any($1::text[])", list(CONTRACT) + list(CONTRACT_OPTIONAL),
                    timeout=30)
        except (OSError, asyncio.TimeoutError, asyncpg.InterfaceError, asyncpg.ConnectionDoesNotExistError) as e:
            raise DbAway(type(e).__name__)
        found = collections.defaultdict(list)
        for r in rows:
            found[r["proname"]].append((set(r["names"]), r["can"]))
        missing = []
        for fn, params in CONTRACT.items():
            variants = found.get(fn, [])
            if any(set(params) <= names and can for names, can in variants):
                continue
            if not variants:
                missing.append(fn)
            elif not any(can for _n, can in variants):
                missing.append(fn + " (no execute)")
            else:
                best = max(variants, key=lambda v: len(set(params) & v[0]))[0]
                missing.extend(fn + "." + p for p in params if p not in best)
        self.missing = missing
        self.optional = set(fn for fn, params in CONTRACT_OPTIONAL.items()
                            if any(set(params) <= names and can for names, can in found.get(fn, [])))
        self.takes_group = all(any("v_worker_group" in names and can for names, can in found.get(fn, [])) for fn in CONTRACT_GROUP)
        self.base_ok = not any(m.split(".")[0].split(" ")[0] in CONTRACT_BASE for m in missing)
        self.checked = True
        return missing


# ===========================================================================
# 9. THE WORKER: CHECK-IN, HEARTBEAT, CLAIMING, THE QUEUE, RENEWALS, HAND-INS, STOPPING
# ===========================================================================
import concurrent.futures
import heapq
import itertools


class Shutdown(Exception):
    """SIGTERM's allowance is used up while waiting for the database."""


def lib_version():
    return getattr(ds_connect_lib, "__version__", "?")


FILE_SYSTEM_TYPES = ("directory",)


def scan_reads(file_roots):
    """Every data source type scan's code can read, offered or not, and why not (standard 2026-48-37 §18.2).
    The capabilities come from this too, so the two agree. why: no_file_roots (DS_FILE_ROOTS isn't set),
    driver_missing (the library's driver for it isn't in the image), not_in_library (ds_connect_lib has no
    such type)."""
    try:
        available = ds_connect_lib.types()
    except Exception:
        available = {}
    out = []
    old = tuple(int(x) for x in re.findall(r"\d+", lib_version())[:3]) < CLOUD_LIBRARY
    for t in SCAN_SOURCE_TYPES:
        info = available.get(t)
        if info is None or (old and t in DRIVE_TYPES + MAIL_TYPES):
            why = "not_in_library"
        elif not info.available:
            why = "driver_missing"
        elif t in FILE_SYSTEM_TYPES and not file_roots:
            why = "no_file_roots"
        else:
            why = None
        out.append({"type": t, "offered": why is None, "why": why})
    return out


def scan_reads_from_env(env):
    return scan_reads([x for x in (env.get("DS_FILE_ROOTS") or "").split(":") if x.strip()])


def scan_capabilities(settings):
    """Generated from code (standard §6): the types offered in scan_reads."""
    return {STAGE: {"types": [r["type"] for r in scan_reads(settings.file_roots) if r["offered"]]}}


# what each format's reader is built on: (format, library's distribution name or None for Python's own, module)
_READER_LIBRARIES = (("txt", None, None), ("csv", None, None), ("json", None, None), ("xml", "lxml", "lxml"), ("html", "lxml", "lxml"),
                     ("pdf",) + PdfDocument.LIBRARY, ("docx", "lxml", "lxml"), ("pptx", "lxml", "lxml"), ("xlsx", "lxml", "lxml"),
                     ("xls", "xlrd", "xlrd"), ("zip", None, None))


def scan_loaded(env=None):
    """What decides what scan can do (standard 2026-48-37 §18.2), each {kind, name, version, count, ok, why}.
    Kinds: reader (one per format, with the library it is built on), writer (the working files), library (ds_rows,
    the compiled walk of xlsx sheets: its version, or why it isn't loaded), ocr."""
    import importlib.metadata as _md
    import importlib.util as _iu

    def lib(dist, module):
        if dist is None:
            return "python " + sys.version.split()[0], True, None
        try:
            present = _iu.find_spec(module) is not None
        except (ImportError, ValueError):
            present = False
        if not present:
            return None, False, "not_installed"
        try:
            return "%s %s" % (dist.lower(), _md.version(dist)), True, None
        except _md.PackageNotFoundError:
            return dist.lower(), True, None

    out = []
    for name, dist, module in _READER_LIBRARIES:
        version, ok, why = lib(dist, module)
        out.append({"kind": "reader", "name": name, "version": version, "count": None, "ok": ok, "why": why})
    version, ok, why = lib("pyarrow", "pyarrow")
    out.append({"kind": "writer", "name": "parquet", "version": version, "count": None, "ok": ok, "why": why})
    mod = ds_rows_module()
    switch = str((os.environ if env is None else env).get("DS_SCAN_COMPILED_WALK") or "on").strip().lower()
    if mod is None:
        out.append({"kind": "library", "name": "ds_rows", "version": None, "count": None, "ok": False, "why": "not_installed"})
    else:
        version = "ds_rows " + str(getattr(mod, "__version__", "?"))
        off = switch in ("off", "false", "0", "no")
        out.append({"kind": "library", "name": "ds_rows", "version": version, "count": None, "ok": not off, "why": "off" if off else None})
    out.append({"kind": "ocr", "name": "ocr", "version": None, "count": None, "ok": False, "why": "not_in_build"})
    for item in out:
        item["origin"] = "build"        # everything scan loads ships with Data Sentinel; a site adds nothing (standard 2026-49-187 §7)
    return out


# What scan loads before it is ready: the libraries its readers are built on, imported once (standard 2026-49-187 §6).
# Each is optional: one that can't be imported is logged and the report says it isn't loaded, as before.
_LOAD_MODULES = ("lxml.etree", "pyarrow", "pyarrow.csv", "pyarrow.parquet", PdfDocument.LIBRARY[1], "xlrd", "ds_rows")


def load_readers(step_done=None):
    """Imports the readers' libraries. step_done(step, steps) after each. Returns the modules that failed, by name."""
    import importlib
    mods = [m for m in _LOAD_MODULES if m]
    failed = []
    for i, m in enumerate(mods):
        try:
            importlib.import_module(m)
        except Exception as e:
            failed.append((m, type(e).__name__))
        if step_done is not None:
            step_done(i + 1, len(mods))
    return failed


def scan_report(settings=None, env=None, group_key=None):
    """The report document sent at check-in and again when it changes: the same function as the log's. group_key: the key the
    check-in answered, shown for DS_WORKER_GROUP where it isn't set (standard 2026-49-342 §1.4)."""
    title = {"worker": "scan", "version": VERSION, "connect": lib_version(), "python": sys.version.split()[0]}
    env = os.environ if env is None else env
    doc, _lines = worker_report(title, SETTINGS_SPEC, SECRET_FILES, env=env, required=REQUIRED_SETTINGS,
                                reads=scan_reads_from_env(env), loaded=scan_loaded(env), standard=STANDARD_EDITION)
    for item in doc["settings"]:
        if item["name"] == "DS_WORKER_GROUP":
            item["value"] = worker_group(env) or group_key
    return doc


def _now_iso():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def _jitter(sec):
    return sec * random.uniform(0.8, 1.2)


def _has_classify(workers):
    if not isinstance(workers, dict) or "classify" not in workers:
        return False
    v = workers.get("classify")
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return v > 0
    return v is not None and v is not False


def run_writes(block):
    """Whether a run's scan writes extracts: its workers have a classify stage and, from db 2026-48-07, its
    classifications list isn't empty. A run whose list is empty has nothing to classify; scan works as in a run
    without a classify stage, whatever the claim says of the stage (note 2026-48-54 §3). Absent list: as before."""
    if not _has_classify((block or {}).get("workers")):
        return False
    names = (block or {}).get("classifications")
    return not (isinstance(names, list) and not names)


def _classifications_seen(block):
    names = (block or {}).get("classifications")
    return len(names) if isinstance(names, list) else "absent"


def recheck_wait(tries):
    """What is checked again until it holds (the contract, the folders): at 5, 15 and 30 seconds, then every 60."""
    waits = (5, 15, 30)
    return waits[tries] if tries < len(waits) else CONTRACT_RECHECK_SEC


def check_folders(settings):
    """The folders the worker writes: DS_SCAN_TMP (its own subfolder), then DS_WORK_DIR. Each is created if
    missing, listed, and written to. On the way, this service's leftovers are removed and run folders older
    than seven days go (ruling 8). Returns (problem, removed): problem is None, or {setting, path, step,
    error} for the first step that failed (step: create, list or write; error: the errno's name)."""
    removed = {"spool": 0, "tmp": 0, "runs": 0}

    def failed(setting, path, step, exc):
        import errno as _errno
        return {"setting": setting, "path": path, "step": step,
                "error": _errno.errorcode.get(getattr(exc, "errno", None) or 0, type(exc).__name__)}

    def probe(folder):
        path = os.path.join(folder, ".probe-%s" % uuid.uuid4().hex)
        with open(path, "wb") as fh:
            fh.write(b"x")
        os.remove(path)

    spool = os.path.join(settings.scan_tmp, settings.service)
    for step, act in (("create", lambda: os.makedirs(spool, exist_ok=True)), ("list", lambda: os.listdir(spool)), ("write", lambda: probe(spool))):
        try:
            act()
        except OSError as e:
            return failed("DS_SCAN_TMP", settings.scan_tmp if step == "create" and not os.path.isdir(settings.scan_tmp) else spool, step, e), removed
    for name in os.listdir(spool):
        remove_tree(os.path.join(spool, name))
        removed["spool"] += 1

    work = settings.work_dir
    try:
        os.makedirs(work, exist_ok=True)
    except OSError as e:
        return failed("DS_WORK_DIR", work, "create", e), removed
    try:
        names = os.listdir(work)
    except OSError as e:
        return failed("DS_WORK_DIR", work, "list", e), removed
    try:
        probe(work)
    except OSError as e:
        return failed("DS_WORK_DIR", work, "write", e), removed
    if settings.log_dir and os.path.isdir(settings.log_dir):
        # a run's log folder can be made there (standard 2026-49-222 §1.5)
        probe_dir = os.path.join(settings.log_dir, ".probe-run-%s" % uuid.uuid4().hex)
        for step, act in (("create", lambda: os.makedirs(probe_dir)), ("write", lambda: probe(probe_dir))):
            try:
                act()
            except OSError as e:
                remove_tree(probe_dir)
                return failed("DS_LOG_DIR", settings.log_dir, step, e), removed
        remove_tree(probe_dir)
        removed["run_logs"] = remove_old_run_logs(settings)
    limit = time.time() - STALE_RUN_FOLDER_DAYS * 86400
    prefix = ".tmp-%s-" % settings.service
    for name in names:
        run_dir = os.path.join(work, name)
        if not name.isdigit() or not os.path.isdir(run_dir):
            continue
        try:
            if os.stat(run_dir).st_mtime < limit:
                remove_tree(run_dir)
                removed["runs"] += 1
                continue
            for inner in os.listdir(run_dir):
                if inner.startswith(prefix):
                    remove_tree(os.path.join(run_dir, inner))
                    removed["tmp"] += 1
        except OSError:
            continue
    return None, removed


class Worker(object):
    def __init__(self, settings, request_exit=None):
        self.s = settings
        self.request_exit = request_exit
        self.db = Db(settings, on_notify=self._notified)
        self.worker_id = None
        self.status = "starting"
        self.step = "starting"
        self.problem = None
        self.work = health_item("starting")
        self.last_ask = None
        self.asks = 0                   # asks for work since the start (standard 2026-49-105 §5)
        self.contract_ok = False
        self.contract_next = 0.0
        self.contract_tries = 0
        self.dir_problem = None         # {setting, path, step, error} while a folder can't be used
        self.run_logs_next = time.monotonic() + 86400   # the start's check removes them first; then once a day
        self.dir_next = 0.0
        self.dir_tries = 0
        self.set_aside = None
        self.in_hand_taken = None       # whether the database takes in_hand in a renewal's progress: None until tried
        self.contract = None            # the edition the check-in's answer names, as four numbers; None where it names none
        self.group_key = None           # the worker's group, as the check-in's answer names it
        self.group_waited = False       # DS_WORKER_GROUP is set and this database couldn't take a group
        self.report_due = False
        self.loading = None             # (step, steps) while the readers' libraries load; None once loaded
        self.loaded = False
        self.release_notes = release_notes_file()
        self.capabilities = scan_capabilities(settings)
        self.version = "%s (connect %s)" % (VERSION, lib_version())
        self.queue = None
        self.queues_done = 0
        self.closing = False
        self.sigterm_at = None
        self.exit_code = 0
        self.loop = None
        self.tasks = []
        self.db_ready = None
        self.wake = None
        self.keeper_wake = None
        self.done = None
        self.executor = None

    # ---------------------------------------------------------------- state
    @property
    def ready(self):
        return (self.db.up and self.contract_ok and self.worker_id is not None and self.dir_problem is None and self.set_aside is None
                and self.loaded and not self.closing and not self.group_waits and not self.group_waited)

    @property
    def group_waits(self):
        """The safety rule of standard 2026-49-342 §1.2: a worker told its group, on a database that can't take one, takes no
        work. The database would put it in the first group, where it would be given any run's work."""
        return self.s.worker_group is not None and self.db.checked and not self.db.takes_group

    def health(self):
        problem = None
        if not self.ready:
            if self.closing:
                problem = health_item("stopping")
            elif not self.db.up:
                problem = health_item("reconnecting")
            elif not self.contract_ok and self.db.missing:
                problem = health_item("contract_missing", missing=list(self.db.missing)[:20])
            elif self.group_waits:
                problem = health_item("worker_group_not_taken")
            elif self.dir_problem:
                problem = health_item("folder_unusable", setting=self.dir_problem["setting"], step=self.dir_problem["step"])
            elif self.set_aside is not None:
                problem = health_item("queue_set_aside", run_id=self.set_aside["run_id"])
            elif not self.loaded and self.loading is not None:
                problem = health_item("loading", what="the readers", step=self.loading[0], steps=self.loading[1])
            else:
                problem = health_item("starting")
        detail = {"last_ask": self.last_ask, "asks": self.asks, "queues_done": self.queues_done, "threads": self.s.threads,
                  "types": self.capabilities[STAGE]["types"], "noatime_refused": NOATIME_REFUSED[0]}
        if self.queue is not None:
            detail.update(self.queue.detail())
        out = {"ready": self.ready, "problem": problem, "work": self.work, "detail": detail}
        if len(json.dumps(out)) > 3900:
            out["detail"] = {"last_ask": self.last_ask, "asks": self.asks}
        return out

    def status_json(self):
        return {"worker": {"name": self.s.service, "type": WORKER_TYPE, "version": self.version, "worker_id": self.worker_id,
                           "status": self.status, "step": self.step, "standard": STANDARD, "worker_group": self.group_key},
                "database": {"up": self.db.up, "contract_ok": self.contract_ok, "missing": list(self.db.missing)},
                "holding": self.queue.holding() if self.queue is not None else None,
                "health": self.health()}

    def set_work(self, code, **params):
        self.work = health_item(code, **params)

    # ---------------------------------------------------------------- the database
    def _notified(self, channel, payload):
        if channel == "run_work" and self.queue is not None:
            self.queue.notified(payload)
        elif channel == "run_request" and self.queue is None and self.wake is not None:
            self.wake.set()

    def db_lost(self):
        if self.db.up:
            log.warning(kv("database_lost"))
        self.db.up = False
        if self.db_ready is not None:
            self.db_ready.clear()
        if self.keeper_wake is not None:
            self.keeper_wake.set()

    def contract_broken(self):
        if self.contract_ok:
            log.warning(kv("contract_broken"))
        self.contract_ok = False
        self.contract_tries = 0
        self.contract_next = time.monotonic() + 5
        if self.db_ready is not None:
            self.db_ready.clear()
        if self.keeper_wake is not None:
            self.keeper_wake.set()

    def _contract_wait(self):
        w = recheck_wait(self.contract_tries)
        self.contract_tries += 1
        return w

    async def keeper(self):
        """Keeps the links up and the contract checked: reconnect with a growing wait up to 30 seconds, never
        exit; after a reconnect the contract check, LISTEN, then read what is due at once."""
        delay = 1.0
        last_missing = None
        failed_why = None
        while not self.done.is_set():
            if not self.db.up:
                if self.worker_id is not None:
                    self.step = "reconnecting"
                try:
                    await self.db.open()
                    delay = 1.0
                    failed_why = None
                    self.contract_ok = False
                    self.contract_next = 0.0
                    self.contract_tries = 0
                    log.info(kv("database_connected", links=2))
                except DbAway as e:
                    # once, and again when the cause changes: the error's class only, never a connection value (note 2026-49-117)
                    if e.cls != failed_why:
                        failed_why = e.cls
                        log.warning("scan=db_connect_failed why=%s" % _kv_value(e.cls))
                    await self._sleep_or_wake(delay)
                    delay = min(delay * 2, RECONNECT_MAX_SEC)
                    continue
            if self.dir_problem is not None and time.monotonic() >= self.dir_next:
                await self.check_folders()
            if time.monotonic() >= self.run_logs_next:
                # once a day: this worker's run files older than DS_LOG_RUN_DAYS (standard 2026-49-222 §1.5)
                self.run_logs_next = time.monotonic() + 86400
                n = await self.loop.run_in_executor(self.executor, remove_old_run_logs, self.s)
                if n:
                    log.info(kv("run_logs_removed", files=n, days=self.s.log_run_days))
            if self.db.up and (not self.contract_ok or self.group_waits) and time.monotonic() >= self.contract_next:
                try:
                    missing = await self.db.check_contract()
                except DbAway:
                    self.db_lost()
                    continue
                if missing:
                    if missing != last_missing:
                        log.error(kv("contract_missing", missing=",".join(missing)))
                        last_missing = list(missing)
                    self.step = "contract_missing"
                    self.contract_ok = False
                    self.contract_next = time.monotonic() + self._contract_wait()
                else:
                    if last_missing:
                        log.info(kv("contract_ok"))
                    last_missing = None
                    self.contract_ok = True
                    if self.group_waits:
                        if not self.group_waited:
                            self.group_waited = True
                            log.warning(kv("worker_group_not_taken", variable="DS_WORKER_GROUP", work="none_until_the_database_can"))
                        self.contract_next = time.monotonic() + CONTRACT_RECHECK_SEC
                    self.db_ready.set()
                    self.wake.set()
            if self.report_due and self.contract_ok and self.db.up:
                self.report_due = False
                await self.send_report()
            await self._sleep_or_wake(1.0)

    async def check_folders(self):
        """Note 2026-48-22: a folder that can't be used is an error that names it and the step that failed;
        it is checked again at 5, 15, 30 and then every 60 seconds, and the worker becomes ready once it is fixed."""
        problem, removed = await self.loop.run_in_executor(self.executor, check_folders, self.s)
        if problem is None:
            if self.dir_problem is not None:
                log.info(kv("folders_usable", work="resumes"))
                self.wake.set()
                self.dir_problem = None
                await self.send_report()
            else:
                log.info(kv("start_up_cleanup", spool=removed["spool"], tmp=removed["tmp"], runs=removed["runs"],
                            run_logs=removed.get("run_logs", 0)))
            self.dir_problem = None
            self.dir_tries = 0
            return
        self.dir_problem = problem
        wait = recheck_wait(self.dir_tries)
        self.dir_tries += 1
        self.dir_next = time.monotonic() + wait
        log.error(kv("folder_unusable", setting=problem["setting"], path=problem["path"], tried=problem["step"], error=problem["error"],
                     work="none_until_fixed", next_check_sec=wait))

    async def _sleep_or_wake(self, sec):
        self.keeper_wake.clear()
        try:
            await asyncio.wait_for(self.keeper_wake.wait(), sec)
        except asyncio.TimeoutError:
            pass

    async def wait_db(self, deadline=None):
        while not (self.db.up and self.contract_ok):
            if self.done.is_set():
                raise Shutdown()
            timeout = None if deadline is None else deadline - time.monotonic()
            if timeout is not None and timeout <= 0:
                raise Shutdown()
            try:
                await asyncio.wait_for(self.db_ready.wait(), min(5.0, timeout) if timeout is not None else 5.0)
            except asyncio.TimeoutError:
                pass

    async def call(self, fn, deadline=None, retry=True, **params):
        """A function call that waits out a lost database (keeping its place) and a broken contract."""
        while True:
            await self.wait_db(deadline)
            try:
                return await self.db.call(fn, **params)
            except DbAway:
                self.db_lost()
                if not retry:
                    raise
            except ContractBroken:
                self.contract_broken()
                if not retry:
                    raise
            except NotService:
                self.fatal_not_service()
                raise Shutdown()

    def fatal_not_service(self):
        log.error(kv("not_service", db_user=self.s.db_user))
        self.fatal(1)

    def fatal(self, code):
        self.exit_code = code
        self.closing = True
        if self.done is not None:
            self.done.set()
        if self.request_exit is not None:
            self.request_exit(code)

    # ---------------------------------------------------------------- check-in and heartbeat
    async def checkin(self):
        """Standard 2026-49-105 §3: as soon as the base part of the contract holds, whatever the job part says; the
        answer's report and report_problem are logged (§4), and an invalid report doesn't stop the worker."""
        while self.worker_id is None and not self.done.is_set():
            try:
                await self.wait_base()
                shown = self.s.worker_group or self.group_key
                ans = await self.db.call("sys_post_worker_checkin", v_worker_type=WORKER_TYPE, v_worker_name=self.s.service,
                                         v_worker_version=self.version, v_address=self.s.external_host, v_port=self.s.port,
                                         v_capabilities=self.capabilities, v_report=self.report(), **self.group_sent())
                group = ans.get("worker_group")
                self.group_key = str(group["key"]) if isinstance(group, dict) and group.get("key") else None
                self.report_due = self.group_key is not None and self.group_key != shown      # the report names it from now
                self.worker_id = int(ans["worker_id"])
                self.status = "starting"
                self.contract = _contract_numbers(ans.get("contract"))
                if self.contract is not None:
                    # the edition decides, by its four numbers (standard 2026-49-187 §3); with none named, in_hand is tried once
                    self.in_hand_taken = self.contract >= IN_HAND_CONTRACT
                log.info(kv("checked_in", worker_id=self.worker_id, types=",".join(self.capabilities[STAGE]["types"]) or "-",
                            contract=".".join(str(n) for n in self.contract) if self.contract else "not_named",
                            in_hand={True: "sent", False: "not_sent"}.get(self.in_hand_taken, "tried_once"),
                            source="sent" if self.source_taken() else "not_sent", worker_group=self.group_key or "-",
                            report=ans.get("report") or "-", report_problem=ans.get("report_problem") or "-"))
                await self.post_release_notes()
            except DbAway:
                self.db_lost()
            except ContractBroken:
                self.contract_broken()
                await asyncio.sleep(5)
            except NotService:
                self.fatal_not_service()
                return
            except Refused as e:
                if e.hint == "worker_group_invalid":
                    self.fatal_group("checkin_refused", e.hint)
                    return
                log.error(kv("checkin_refused", hint=e.hint))
                await asyncio.sleep(30)

    def group_sent(self):
        """The worker's group for a call that takes one: its setting, or null where it has none."""
        return {"v_worker_group": self.s.worker_group} if self.db.takes_group else {}

    def fatal_group(self, what, hint):
        """It can't happen while Settings checks the form: a fault to be seen at once (standard 2026-49-342 §1.2)."""
        log.error(kv(what, hint=hint, variable="DS_WORKER_GROUP"))
        self.fatal(2)

    def source_taken(self):
        """Whether the renewal's progress carries `source`: only where the check-in names the edition that takes it
        or a later one (note 2026-49-210 §3.1, rule 5). Decided by the four numbers, never by trying."""
        return self.contract is not None and self.contract >= SOURCE_CONTRACT

    def cloud_taken(self):
        """Whether the database takes what the types of Microsoft's cloud hand in beside a file's: a content tag, and a
        link that came with a message."""
        return self.contract is not None and self.contract >= CLOUD_CONTRACT

    async def post_release_notes(self):
        """After every check-in (standard 2026-49-187 §1.3): the file's hash, and the document when the database asks
        for it. Never holds the worker up and changes nothing in its health; skipped where the database lacks the call."""
        if "sys_post_release_notes" not in self.db.optional:
            log.info(kv("release_notes", kept="-", why="not_in_database"))
            return
        doc, digest = self.release_notes
        if doc is None:
            log.warning(kv("release_notes", kept="-", why="file_unreadable"))
            return
        try:
            ans = await self.db.call("sys_post_release_notes", timeout=20, v_worker_id=self.worker_id, v_hash=digest, v_notes=None) or {}
            why = ans.get("why")
            sent = "hash"
            if why == "notes_needed":
                ans = await self.db.call("sys_post_release_notes", timeout=20, v_worker_id=self.worker_id, v_hash=digest,
                                         v_notes=doc) or {}
                sent = "document"
            refused = ans.get("refused") or []
            log.info(kv("release_notes", kept=ans.get("kept"), why=ans.get("why") or why or "-", sent=sent, versions=ans.get("versions"),
                        new=ans.get("new"), replaced=ans.get("replaced"), unchanged=ans.get("unchanged"), older=ans.get("older"),
                        refused=len(refused) if isinstance(refused, list) else refused))
        except Refused as e:
            log.warning(kv("release_notes", kept=False, why="refused", hint=e.hint))
        except (DbAway, ContractBroken) as e:
            log.warning(kv("release_notes", kept=False, why=type(e).__name__))
        except Exception as e:
            log.warning(kv("release_notes", kept=False, why="error", error=where(e)[0]))

    async def load(self):
        """The readers' libraries, imported before the worker is ready, its health saying how far (standard 2026-49-187 §6)."""
        if self.loaded:
            return
        def step_done(step, steps):
            self.loading = (step, steps)
        self.loading = (0, len([m for m in _LOAD_MODULES if m]))
        t0 = time.monotonic()
        failed = await self.loop.run_in_executor(self.executor, load_readers, step_done)
        for name, cls in failed:
            log.warning(kv("load_failed", what=name, error=cls))
        self.loading = None
        self.loaded = True
        log.info(kv("loaded", what="readers", seconds=round(time.monotonic() - t0, 2), failed=len(failed)))

    def report(self):
        try:
            return scan_report(group_key=self.group_key)
        except Exception as e:
            log.warning(kv("report_failed", error=where(e)[0]))
            return None

    async def send_report(self):
        """Standard 2026-48-37 §18.2: the report again when something in it changes."""
        if self.worker_id is None or not self.contract_ok:
            return
        try:
            await self.db.call("sys_post_worker_report", timeout=20, v_worker_id=self.worker_id, v_report=self.report())
            log.info(kv("report_sent", worker_id=self.worker_id))
        except (Refused, DbAway, ContractBroken) as e:
            log.warning(kv("report_not_sent", error=type(e).__name__))

    async def wait_base(self):
        """The link up and the contract checked, with its base part whole."""
        while not (self.db.up and self.db.checked and self.db.base_ok):
            if self.done.is_set():
                raise Shutdown()
            await asyncio.sleep(0.5)

    async def heartbeat(self):
        if self.worker_id is None or not self.db.up:
            return
        health = self.health()
        try:
            await self.db.call("sys_post_worker_heartbeat", timeout=20, v_worker_id=self.worker_id, v_status=self.status, v_health=health)
        except Refused as e:
            if e.hint == "worker_not_found":
                log.warning(kv("worker_not_found", worker_id=self.worker_id))
                self.worker_id = None
                await self.checkin()
            elif e.hint == "health_invalid":
                log.warning(kv("health_invalid"))
                try:
                    await self.db.call("sys_post_worker_heartbeat", timeout=20, v_worker_id=self.worker_id, v_status=self.status)
                except (Refused, DbAway, ContractBroken):
                    pass
        except DbAway:
            self.db_lost()
        except ContractBroken:
            self.contract_broken()
        except NotService:
            self.fatal_not_service()

    async def last_heartbeat(self):
        """`stopped`, the worker's last word (standard 2026-49-187 §2): from db 2026-48-29 the database lets go of what the
        worker held at it. No other call follows. Refused, failed or not sent at all, the worker exits anyway."""
        self.status = "stopped"
        if self.worker_id is None or not self.db.up:
            log.info(kv("last_heartbeat", status="stopped", sent=False, why="no_link"))
            return
        try:
            await asyncio.wait_for(self.db.call("sys_post_worker_heartbeat", timeout=5, v_worker_id=self.worker_id, v_status="stopped",
                                                v_health=self.health()), 6)
            log.info(kv("last_heartbeat", status="stopped", sent=True))
        except Refused as e:
            log.warning(kv("last_heartbeat", status="stopped", sent=False, why="refused", hint=e.hint))
        except Exception as e:
            log.warning(kv("last_heartbeat", status="stopped", sent=False, why=type(e).__name__))

    async def heartbeat_loop(self):
        while not self.done.is_set():
            try:
                await self.heartbeat()
            except Exception as e:
                log.warning(kv("heartbeat_failed", error=where(e)[0]))
            try:
                await asyncio.wait_for(self.done.wait(), HEARTBEAT_SEC)
            except asyncio.TimeoutError:
                pass

    # ---------------------------------------------------------------- the main line
    async def run(self):
        self.loop = asyncio.get_running_loop()
        self.db_ready = asyncio.Event()
        self.wake = asyncio.Event()
        self.keeper_wake = asyncio.Event()
        self.done = asyncio.Event()
        self.executor = _ContextExecutor(max_workers=self.s.threads + 2, thread_name_prefix="scan")
        await self.check_folders()
        self.tasks.append(asyncio.ensure_future(self.keeper()))
        self.tasks.append(asyncio.ensure_future(self.heartbeat_loop()))
        try:
            await self.checkin()
            if self.worker_id is None:
                return
            await self.heartbeat()
            await self.load()
            await self.heartbeat()
            await self.take_held()
            await self.idle_loop()
        except Shutdown:
            pass
        except asyncio.CancelledError:
            pass
        except Exception as e:
            cls, fn = where(e)
            log.error(kv("worker_failed", error=cls, where=fn))

    async def take_held(self):
        """At start, before anything else: a queue still held is carried on with, at the same attempt."""
        if self.group_waits:
            self.status = "active"
            await self.heartbeat()
            return
        held = await self.call("sys_get_partitions_held", v_worker_id=self.worker_id)
        mine = [h for h in (held or []) if h.get("stage") == STAGE]
        if self.status == "starting":
            self.status = "active"
            await self.heartbeat()
        for h in mine:
            if self.closing:
                return
            await self.hold(h, resumed=True)

    async def idle_loop(self):
        while not self.closing:
            if self.group_waited and not self.group_waits and self.db.up and self.contract_ok:
                # the database takes a group now: the worker checks in again, with its own, and starts work
                self.group_waited = False
                log.info(kv("worker_group_taken", work="starts"))
                self.worker_id = None
                await self.checkin()
                await self.take_held()
                continue
            if not self.ready:
                await self._idle_wait(1.0)
                continue
            self.set_work("idle")
            try:
                await self.db.ping()
            except DbAway:
                self.db_lost()
                continue
            try:
                self.last_ask = _now_iso()
                self.asks += 1
                ans = await self.db.call("sys_post_partition_claim_next", v_worker_id=self.worker_id, **self.group_sent())
            except DbAway:
                self.db_lost()
                continue
            except ContractBroken:
                self.contract_broken()
                continue
            except NotService:
                self.fatal_not_service()
                return
            except Refused as e:
                if e.hint == "worker_not_found":
                    self.worker_id = None
                    await self.checkin()
                    continue
                if e.hint == "worker_group_invalid":
                    self.fatal_group("claim_refused", e.hint)
                    return
                log.warning(kv("claim_refused", hint=e.hint))
                await self._idle_wait(_jitter(self.s.poll_sec))
                continue
            if ans and ans.get("claimed"):
                await self.hold(ans, resumed=False)
                continue
            why = (ans or {}).get("why")
            if why == "worker_busy":
                await self.take_held()
                continue
            await self._idle_wait(_jitter(self.s.poll_sec))

    async def _idle_wait(self, sec):
        self.wake.clear()
        try:
            await asyncio.wait_for(self.wake.wait(), sec)
        except asyncio.TimeoutError:
            pass

    async def hold(self, claim, resumed):
        if self.closing:
            log.info(kv("claim_kept_for_next_start", run_id=claim.get("run_id"), partition_id=claim.get("partition_id")))
            return
        q = QueueRun(self, claim, resumed)
        self.queue = q
        try:
            await q.run()
        finally:
            self.queue = None
            self.queues_done += 1
            if not self.closing:
                self.set_work("idle")

    # ---------------------------------------------------------------- SIGTERM
    async def shutdown(self):
        """Heartbeat stopping; no more work; the work in hand gets up to 30 seconds to stop and hand in;
        the claim is kept; the connections close."""
        if self.sigterm_at is not None:
            return
        self.sigterm_at = time.monotonic()
        deadline = self.sigterm_at + SIGTERM_LIMIT_SEC - 3
        self.closing = True
        self.status = "stopping"
        self.set_work("stopping")
        self.step = "stopping"
        log.info(kv("sigterm", holding=self.queue is not None))
        if self.wake is not None:
            self.wake.set()
        try:
            await asyncio.wait_for(self.heartbeat(), 5)
        except Exception:
            pass
        q = self.queue
        if q is not None:
            try:
                await asyncio.wait_for(q.sigterm(deadline), max(1.0, deadline - time.monotonic()))
            except Exception as e:
                log.warning(kv("sigterm_handin_incomplete", error=where(e)[0]))
        if self.done is not None:
            self.done.set()
        for t in self.tasks:
            t.cancel()
        await self.last_heartbeat()
        try:
            await asyncio.wait_for(self.db.close(), 3)
        except Exception:
            pass
        if self.executor is not None:
            self.executor.shutdown(wait=False, cancel_futures=True)
        log.info(kv("stopped", seconds=round(time.monotonic() - self.sigterm_at, 1)))


class Slots(object):
    """The reading threads, given out by priority: an object ready to be read goes before one waiting for its
    first pass, so what was fingerprinted ahead is read soon and doesn't wait in hand."""
    READ, FINGERPRINT = 0, 1

    def __init__(self, n):
        self.free = n
        self.waiters = []
        self.seq = itertools.count()

    async def acquire(self, prio):
        if self.free > 0 and not self.waiters:
            self.free -= 1
            return
        fut = asyncio.get_running_loop().create_future()
        heapq.heappush(self.waiters, (prio, next(self.seq), fut))
        try:
            await fut
        except asyncio.CancelledError:
            if fut.done() and not fut.cancelled():
                self.release()
            raise

    def release(self):
        while self.waiters:
            _p, _s, fut = heapq.heappop(self.waiters)
            if not fut.done():
                fut.set_result(True)
                return
        self.free += 1


class InHand(object):
    """One object in hand, from its first pass to its element: its try, its context (parts, progress), and how many
    pieces of it went in."""

    def __init__(self, obj, ctx):
        self.obj = obj
        self.loc = obj["location_id"]
        self.size = int(obj.get("bytes") or 0)
        self.try_no = obj.get("try_no") if isinstance(obj.get("try_no"), int) else None
        self.suspect = bool(obj.get("suspect"))
        self.ctx = ctx
        self.prog = ctx.progress
        self.pieces = 0
        self.lost = False           # reported lost, or failed meanwhile: nothing more of it is handed in
        self.started = False        # a reading thread has begun on it: from then on it is in hand

    def begin(self):
        if not self.started:
            self.started = True
            self.prog.t0 = time.monotonic()


class QueueRun(object):
    """One claimed scan queue: read its objects, hand in what was found, renew, finish.

    Contract 2026.48.60.25 and note 2026-49-169: objects are fingerprinted a little ahead of their reading, so their
    known-content lookups go together; an object is announced only when it must be (a suspect, alone; 64 MB or more,
    before it is read; before its first piece; still in hand after 10 seconds); what is read of an object in hand is
    handed in at each hand-in, in listing order; the hand-in has its own one-minute clock and runs beside the reading."""

    def __init__(self, worker, claim, resumed):
        self.w = worker
        self.s = worker.s
        self.run_id = int(claim["run_id"])
        self.stage = claim.get("stage") or STAGE
        self.partition_id = int(claim["partition_id"])
        self.attempt = int(claim["attempt"])
        self.block = claim.get("run") or {}     # the claim's run block
        self.resumed = resumed
        self.source_type = str(self.block.get("source_type") or "")
        self.data_source_id = self.block.get("data_source_id")
        self.write = run_writes(self.block)
        self.full = str(self.block.get("run_mode") or "") == "force"
        self.stop_event = threading.Event()
        self.end = None                 # completed | held_lost | stop | cancel | pause | sigterm | abort | error | set_aside
        self.no_new = False
        self.abort = None
        self.error = None
        self.inhand = {}                # location_id -> InHand
        self.announced = set()          # locations announced at this attempt
        self.inflight = set()
        self.pending = []               # finished elements, and pieces of objects stopped in hand
        self.pending_parts = 0
        self.last_handin = time.monotonic()
        self.counts = {"objects": 0, "bytes": 0, "done": 0, "skipped": 0, "failed": 0, "parts": 0}
        self.live_bytes = 0
        self.live_lock = threading.Lock()
        self.after = None
        self.more = asyncio.Event()
        self.renew_now = asyncio.Event()
        self.renew_lock = asyncio.Lock()
        self.flush_lock = asyncio.Lock()
        self.handin_wake = asyncio.Event()
        self.lookup_wake = asyncio.Event()
        self.finished = False
        self.scope = None
        self.root_real = None
        self.dir_handle = None
        self.conns = None
        self.drive = None               # a data source of Microsoft's cloud: its drives, or its mailboxes
        self.fetcher = None             # its downloading threads, apart from the readers: they wait on the network
        self.fetch_slots = Slots(self.s.downloads)
        self.fetch_turn = asyncio.Lock()
        self.fetched = 0                # bytes downloaded, or being downloaded, and not read yet
        self.fetched_files = 0
        self.source_waiting = False
        self.slots = Slots(max(1, self.s.threads))
        self.ahead = asyncio.Semaphore(max(LOOKUP_AHEAD, self.s.threads))
        self.hashing = 0                # objects in their first pass now: more fingerprints are coming
        self.lookups = []               # [(sha256, future, urgent, since)]
        self.tasks = []
        self.waiting_space = False
        self.kick = asyncio.Event()     # set by a stop: every wait of the queue wakes at once
        self.source = SourceMeter(table=self.source_type == "postgres")  # what the source costs, since the claim (note 2026-49-210 §3.1)
        self.stop_seen_at = None        # when a stop, cancel or pause was learned

    # ---------------------------------------------------------------- what the summary shows
    def holding(self):
        return {"run_id": self.run_id, "stage": self.stage, "partition_id": self.partition_id, "attempt": self.attempt,
                "source_type": self.source_type, "full": self.full, "classify": self.write}

    def detail(self):
        return {"run_id": self.run_id, "partition_id": self.partition_id, "attempt": self.attempt, "reading": len(self.inhand),
                "handed_in": self.counts["objects"], "pending": len(self.pending), "source": self.source.doc()}

    def notified(self, payload):
        try:
            run_id, stage, part = str(payload).split(":")
            if int(run_id) == self.run_id and stage == self.stage and int(part) == self.partition_id:
                self.more.set()
        except (ValueError, TypeError):
            pass

    def _key(self):
        return dict(v_run_id=self.run_id, v_partition_id=self.partition_id, v_worker_id=self.w.worker_id, v_attempt=self.attempt)

    def _qkey(self):
        return dict(v_run_id=self.run_id, v_stage=self.stage, v_partition_id=self.partition_id, v_worker_id=self.w.worker_id,
                    v_attempt=self.attempt)

    # ---------------------------------------------------------------- the line of a queue
    _OUTCOMES = {"completed": "completed", "stop": "stopped", "cancel": "cancelled", "pause": "paused", "sigterm": "kept",
                 "abort": "retry", "error": "retry", "held_lost": "lost", "set_aside": "set_aside"}

    def open_log(self):
        """The queue's own file (standard 2026-49-222 §1.1), or None where the log folder isn't there. A run's folder
        that can't be made, or a file that can't be opened, is folder_unusable: the queue's lines stay in the worker's
        own log, nothing is lost, and the worker takes no more work until the folder can be used."""
        if not self.s.log_dir or not os.path.isdir(self.s.log_dir):
            return None
        ql = QueueLog(self.s, self.run_id, self.partition_id)
        try:
            ql.open()
        except OSError as e:
            import errno as _errno
            err = _errno.errorcode.get(getattr(e, "errno", None) or 0, type(e).__name__)
            log.error(kv("queue_log_unusable", run_id=self.run_id, partition_id=self.partition_id, folder=ql.folder,
                         tried=getattr(e, "step", "open"), error=err))
            self.w.dir_problem = {"setting": "DS_LOG_DIR", "path": os.path.join(self.s.log_dir, ql.folder),
                                  "step": getattr(e, "step", "open"), "error": err}
            self.w.dir_next = time.monotonic() + recheck_wait(0)
            return None
        log.info(kv("queue_log_opened", run_id=self.run_id, partition_id=self.partition_id, file=ql.rel))
        return ql

    async def run(self):
        """The queue, its lines in its own file from the claim to its end (standard 2026-49-222)."""
        ql = self.open_log()
        token = _QUEUE_LOG.set(ql) if ql is not None else None
        try:
            if ql is not None:
                log.info(kv("queue_log", run_id=self.run_id, stage=self.stage, partition_id=self.partition_id, attempt=self.attempt,
                            worker=self.s.service, worker_id=self.w.worker_id, version=VERSION))
            await self._run()
        finally:
            if token is not None:
                _QUEUE_LOG.reset(token)
            if ql is not None:
                ql.close()
                log.info(kv("queue_log_closed", run_id=self.run_id, partition_id=self.partition_id,
                            outcome=self._OUTCOMES.get(self.end, self.end or "-"), **self.counts))

    async def _run(self):
        log.info(kv("queue_taken", run_id=self.run_id, partition_id=self.partition_id, attempt=self.attempt, resumed=self.resumed,
                    source_type=self.source_type, full=self.full, classify=self.write,
                    classifications=_classifications_seen(self.block)))
        self.w.set_work("working", stage=self.stage, run_id=self.run_id)
        self.tasks = [asyncio.ensure_future(self.renew_loop()), asyncio.ensure_future(self.clock()),
                      asyncio.ensure_future(self.lookup_loop())]
        try:
            ans = await self.renew_once()
            if ans.get("held"):
                await self.prepare()
            if self.end is None:
                await self.work_loop()
        except QueueAbort as e:
            self.abort = e
            self.end = self.end or "abort"
        except Shutdown:
            self.end = self.end or "sigterm"
        except asyncio.CancelledError:
            self.end = self.end or "sigterm"
            raise
        except Exception as e:
            self.error = e
            self.end = self.end or "error"
            cls, fn = where(e)
            log.error(kv("queue_error", run_id=self.run_id, partition_id=self.partition_id, error=cls, where=fn))
        finally:
            try:
                await self.finish()
            finally:
                self.finished = True
                for t in self.tasks:
                    t.cancel()
                self._answer_lookups()
                self.cleanup()
                # what the source cost, one line at the queue's end, whatever the end (note 2026-49-210 §3.1, rule 4)
                log.info(kv("source_measured", run_id=self.run_id, partition_id=self.partition_id, attempt=self.attempt,
                            source_type=self.source_type or "-", end=self.end or "-", **self.source.line()))

    async def prepare(self):
        """The data source's connection, and a handle: the root for a file system, a connection per thread
        for a database. A data source that can't be reached ends the queue as retry with the library's code."""
        if self.source_type not in self.w.capabilities[STAGE]["types"]:
            raise QueueAbort("not_checkable", {})
        try:
            connection = await self.w.call("sys_get_data_source_connection", v_data_source_id=self.data_source_id)
        except Refused as e:
            raise QueueAbort("data_source_unusable", {"problem": e.hint or e.sqlstate})
        loop = asyncio.get_running_loop()
        if self.source_type == "directory":
            def _open():
                t = time.perf_counter()
                try:
                    return ds_connect_lib.connect("directory", connection, file_roots=self.s.file_roots, ca_file=self.s.ca_bundle,
                                                  proxy=self.s.proxy())
                except ds_connect_lib.ConnectError as err:
                    raise QueueAbort(err.code, err.params)
                finally:
                    self.source.connect(time.perf_counter() - t)    # a file system's connect: its root checked, once a queue
            self.dir_handle = await loop.run_in_executor(self.w.executor, _open)
            self.root_real = self.dir_handle.client
        elif self.source_type == "postgres":
            self.conns = TableConnections("postgres", connection, self.s, meter=self.source)
            await loop.run_in_executor(self.w.executor, self.conns.get)
        elif self.source_type in CLOUD_SOURCES:
            self.drive = CLOUD_SOURCES[self.source_type][0](self.source_type, connection, self.s, self.source, self.stop_event)
            self.fetcher = _ContextExecutor(max_workers=self.s.downloads, thread_name_prefix="fetch")
            await loop.run_in_executor(self.fetcher, self.drive.open)
        lookup = self.lookup if not self.full else None
        self.scope = Scope(self.s, self.run_id, self.write, self.full, self.stop_event, lookup=lookup, on_bytes=self._on_bytes,
                           source=self.source, links=self.w.cloud_taken())
        connection = None

    def _on_bytes(self, n):
        with self.live_lock:
            self.live_bytes += n

    async def work_loop(self):
        complete_refusals = 0
        while self.end is None:
            page = await self.w.call("sys_get_partition_objects", v_after=self.after, v_limit=PAGE_LIMIT, **self._qkey())
            if not page or not page.get("held"):
                self.lost()
                break
            objs = [o for o in (page.get("objects") or []) if isinstance(o, dict)]
            if objs:
                self.w.set_work("working", stage=self.stage, run_id=self.run_id)
                suspect = next((o for o in objs if o.get("suspect")), None)
                if suspect is not None:
                    await self.read_alone(suspect)          # a page with a suspect holds it alone
                    continue
                self.after = objs[-1].get("place", self.after)
                await self.read_page(objs)
                continue
            await self.drain()
            await self.flush()
            if self.end is not None:
                break
            if page.get("suspect_out"):
                continue                                    # the suspect given is still out: handed in now, ask again
            if page.get("more_coming"):
                await self.wait_for_more()
                continue
            self.w.set_work("winding_down", run_id=self.run_id)
            if self.w.source_taken() and complete_refusals == 0:
                # the source's last totals go in a renewal before the queue completes: completion adds the lease's
                # last totals to the queue's (db note 2026-48-32 §5)
                try:
                    if not (await self.renew_once()).get("held"):
                        break
                except Refused as e:
                    log.warning(kv("renew_refused", run_id=self.run_id, hint=e.hint))
            try:
                ans = await self.w.call("sys_post_partition_complete", v_summary=self.summary(), **self._qkey())
            except Refused as e:
                complete_refusals += 1
                if complete_refusals >= 3:
                    self.set_aside("complete", e.hint)
                    break
                await self.nap(5)
                continue
            if ans.get("done"):
                self.end = "completed"
                log.info(kv("queue_completed", run_id=self.run_id, partition_id=self.partition_id, noatime_refused=NOATIME_REFUSED[0],
                            **self.summary()))
                break
            why = ans.get("why")
            if why == "not_held":
                self.lost()
                break
            if why == "objects_waiting":
                self.after = None
                await self.nap(1)
                continue
            if why == "more_coming":
                await self.wait_for_more()
                continue

    async def wait_for_more(self):
        """An empty list with more_coming true: wait for discovery (run_work, or the renew answer's waiting)."""
        self.w.set_work("waiting_for_work", run_id=self.run_id)
        self.more.clear()
        try:
            await asyncio.wait_for(self.more.wait(), min(RENEW_SEC, 30.0))
        except asyncio.TimeoutError:
            pass

    async def drain(self):
        if self.inflight:
            await asyncio.wait(list(self.inflight))

    async def read_page(self, objs):
        """Every object of the page is started as soon as there is room ahead; the page doesn't wait for its last."""
        if self.source_type in MAIL_TYPES:
            mail_batches(objs)
        for obj in objs:
            if self.end is not None or self.no_new:
                break
            if self.write and not await self.space_ok():
                break
            await self.room()
            await self.ahead.acquire()
            if self.end is not None or self.no_new:
                self.ahead.release()
                break
            self.start(obj)

    def start(self, obj):
        t = asyncio.ensure_future(self.process(obj))
        self.inflight.add(t)
        t.add_done_callback(self.inflight.discard)
        return t

    async def read_alone(self, obj):
        """A suspect (contract 2026.48.60.25 §2.2): everything else finished and handed in, then it is announced alone,
        read alone and handed in before the next page is asked."""
        await self.drain()
        await self.flush()
        if self.end is not None:
            return
        await self.ahead.acquire()
        await self.start(obj)
        await self.flush()

    async def room(self):
        """What waits for the hand-in stays under twice a hand-in's limits: past that, no new object starts."""
        while self.end is None and (len(self.pending) >= 2 * BATCH_OBJECTS or self.pending_parts >= 2 * PARTS_PER_CALL):
            self.handin_wake.set()
            await self.nap(0.2)

    async def space_ok(self):
        """Below the free-space threshold of the working folder: show waiting_for_space and read nothing."""
        need = self.s.work_min_free_mb * _MB
        while self.end is None and not self.no_new:
            try:
                free = shutil.disk_usage(self.s.work_dir).free
            except OSError:
                free = 0
            if free >= need:
                if self.waiting_space:
                    self.waiting_space = False
                    log.info(kv("space_back", run_id=self.run_id, free_mb=free // _MB))
                    self.w.set_work("working", stage=self.stage, run_id=self.run_id)
                return True
            if not self.waiting_space:
                self.waiting_space = True
                log.warning(kv("waiting_for_space", run_id=self.run_id, free_mb=free // _MB, need_mb=self.s.work_min_free_mb))
            self.w.set_work("waiting_for_space", run_id=self.run_id)
            if (self.pending or self.inhand) and not self.inflight:
                await self.flush()
            await self.nap(WORK_SPACE_RECHECK_SEC)
        return False

    # ---------------------------------------------------------------- one object
    async def process(self, obj):
        loc = obj.get("location_id")
        if not isinstance(loc, int):
            self.ahead.release()
            return
        size = int(obj.get("bytes") or 0)
        ctx = ReadCtx(self.scope, loc, progress=Progress(loc, size), clock=SourceClock())
        ih = InHand(obj, ctx)
        self.inhand[loc] = ih
        loop = asyncio.get_running_loop()
        held = None
        element = None
        try:
            if self.source_type == "postgres":
                await self.slots.acquire(Slots.READ)
                try:
                    if not await self.begin(ih):
                        return
                    element = await loop.run_in_executor(self.w.executor, scan_table_object, obj, self.scope, self.conns, ctx)
                finally:
                    self.slots.release()
                if element is None:
                    raise Stopped()
            elif self.source_type == "directory":
                await self.slots.acquire(Slots.FINGERPRINT)
                self.hashing += 1
                try:
                    if not await self.begin(ih):
                        return
                    held = await loop.run_in_executor(self.w.executor, fingerprint_file, obj, ctx, self.root_real)
                finally:
                    self.hashing -= 1
                    self.lookup_wake.set()
                    self.slots.release()
                    self.source.first_read(ctx.source_clock)     # the first read counts now, while the object is in hand
                if isinstance(held, dict):
                    fields, held = held, None
                else:
                    known = None if self.full else await self.ask(held.sha)
                    ctx.check()
                    await self.slots.acquire(Slots.READ)
                    try:
                        h, held = held, None
                        fields = await loop.run_in_executor(self.w.executor, read_file, obj, h, ctx, known)
                    finally:
                        self.slots.release()
                element = self.finish_object(ih, fields)
            elif self.source_type in CLOUD_SOURCES:
                ctx.progress.kind, ctx.progress.size = "download", size or None      # a message's size isn't known before
                fields = await self.process_fetched(ih, obj, ctx, size, loop)
                if fields is None:
                    return
                element = self.finish_object(ih, fields)
                if ctx.shared.get("tag") and element.get("outcome") in ("done", "skipped") and self.w.cloud_taken():
                    element["content_tag"] = ctx.shared["tag"]
                size = size or int((element.get("content") or {}).get("bytes") or 0)
            else:
                raise QueueAbort("not_checkable", {})
        except Stopped:
            element = None
            self.stopped_object(ih)
        except QueueAbort as e:
            element = None
            if self.abort is None:
                self.abort = e
            self.stop_all("abort")
        except Exception as e:
            element = None
            if self.error is None:
                self.error = e
            cls, fn = where(e)
            log.error(kv("object_error", location_id=loc, error=cls, where=fn))
            self.stop_all("error")
        finally:
            if held is not None:
                held.close()
            self.source.object(ctx.source_clock)
            self.inhand.pop(loc, None)
            self.ahead.release()
        if element is None or ih.lost or self.end in ("held_lost", "set_aside"):
            if element is not None:
                self.drop([element])
            return
        if ih.try_no is not None:
            element["try"] = ih.try_no
        self._count(element, size)
        self.pending.append(element)
        self.pending_parts += len(element.get("parts") or ())
        if len(self.pending) >= HANDIN_OBJECTS or self.pending_parts >= PARTS_PER_CALL:
            self.handin_wake.set()
        if self.w.s.log_level == "debug":
            log.debug(kv("object_read", location_id=loc, outcome=element.get("outcome"), code=element.get("code"),
                         parts=len(element.get("parts") or ()), pieces=ih.pieces))

    async def process_fetched(self, ih, obj, ctx, size, loop):
        """A drive's file, or a message with its attachments: brought here by a downloading thread, when there is room for
        it, then read as any file by a reader. Returns its fields, or None when it mustn't be read."""
        held = None
        taken = False
        try:
            async with self.fetch_turn:             # in the queue's order, so a large file isn't passed over for ever
                while self.fetched_files and self.fetched + size > DRIVE_AHEAD_BYTES:
                    ctx.check()
                    await self.nap(0.1)
                taken = True
                self.fetched += size
                self.fetched_files += 1
            await self.fetch_slots.acquire(Slots.FINGERPRINT)
            self.hashing += 1
            try:
                ctx.check()
                if not await self.begin(ih):
                    return None
                held = await loop.run_in_executor(self.fetcher, CLOUD_SOURCES[self.source_type][1], obj, ctx, self.drive)
            finally:
                self.hashing -= 1
                self.lookup_wake.set()
                self.fetch_slots.release()
                self.source.first_read(ctx.source_clock)
            if isinstance(held, dict):
                fields, held = held, None
                return fields
            self.fetched += held.size - size        # what it is, where the queue didn't know
            size = held.size
            ctx.shared["tag"] = held.tag
            known = None if self.full else await self.ask(held.sha)
            ctx.check()
            await self.slots.acquire(Slots.READ)
            try:
                h, held = held, None
                return await loop.run_in_executor(self.w.executor, read_file, obj, h, ctx, known)
            finally:
                self.slots.release()
        finally:
            if held is not None:
                held.close()
            if taken:
                self.fetched -= size
                self.fetched_files -= 1

    async def begin(self, ih):
        """A thread is on the object: it is in hand from now. A suspect is announced alone, and an object of 64 MB or more
        before it is read (contract 2026.48.60.25). False when it mustn't be read."""
        ih.begin()
        if ih.suspect:
            return await self.announce(ih, alone=True)
        if ih.size >= ANNOUNCE_BYTES:
            return await self.announce(ih)
        return True

    def finish_object(self, ih, fields):
        """The object's last element: its own fields, and what of it wasn't handed in in pieces."""
        rest = ih.ctx.take_rest() if fields.get("outcome") == "done" else []
        element = object_element(ih.loc, fields, rest)
        if ih.pieces:
            element["parts_final"] = True
            if element.get("outcome") == "failed":
                log.warning(kv("object_failed_after_pieces", run_id=self.run_id, location_id=ih.loc, pieces=ih.pieces,
                               code=element.get("code")))
        return element

    def stopped_object(self, ih):
        """A stop inside an object: what is ready of it is handed in as a piece (note 2026-49-163 §3, point 8); it stays
        given, and the next holder reads it again. The working files of the rest go."""
        ctx = ih.ctx
        if (ctx.shared.get("content") is not None and not ih.lost and ih.try_no is not None
                and self.end not in ("held_lost", "set_aside")):
            pieces = ctx.take_ready()
            if pieces:
                self.pending.append(self.piece(ih, pieces))
                self.pending_parts += len(pieces)
        ctx.forget_all()

    def piece(self, ih, parts):
        """A piece of an object in hand: its content and try, what is ready of it, parts_final false."""
        ih.pieces += 1
        self.counts["parts"] += len(parts)
        return {"location_id": ih.loc, "outcome": "done", "content": ih.ctx.shared.get("content"), "try": ih.try_no,
                "parts": parts, "parts_final": False}

    def _count(self, element, size):
        out = element.get("outcome")
        self.counts["objects"] += 1
        self.counts["bytes"] += size
        if out in ("done", "skipped", "failed"):
            self.counts[out] += 1
        self.counts["parts"] += len(element.get("parts") or ())

    def summary(self):
        out = {k: int(v) for k, v in self.counts.items()}
        if self.scope is not None:
            out.update((k, int(v)) for k, v in self.scope.ways().items())
        return out

    def progress(self):
        """The renewal's progress: the counts, bytes_read, reading, and in_hand, how far the worker is inside each
        object it has had in hand for more than 60 seconds (note 2026-49-163 §3.2): counts only."""
        p = self.summary()
        with self.live_lock:
            p["bytes_read"] = int(self.live_bytes)
        p["reading"] = sum(1 for ih in list(self.inhand.values()) if ih.started)
        if self.w.in_hand_taken is not False:
            now = time.monotonic()
            long_held = sorted((ih for ih in list(self.inhand.values()) if ih.started and now - ih.prog.t0 >= IN_HAND_REPORT_SEC),
                               key=lambda ih: ih.prog.t0)
            if long_held:
                p["in_hand"] = [ih.prog.snapshot() for ih in long_held[:min(IN_HAND_MAX, self.s.threads)]]
        if self.w.source_taken():
            p["source"] = self.source.doc()
        return p

    # ---------------------------------------------------------------- announcing (note 2026-49-169 §4)
    async def announce(self, ih, alone=False):
        """sys_post_object_start. False when the object mustn't be read or handed in: failed meanwhile, or the queue
        lost. ih is the object in hand, or the location of a piece whose object has left the hand."""
        loc = ih.loc if isinstance(ih, InHand) else ih
        if loc in self.announced:
            return True
        self.announced.add(loc)
        try:
            ans = await self.w.call("sys_post_object_start", v_location_id=loc, v_alone=bool(alone), **self._qkey()) or {}
        except Refused as e:
            log.warning(kv("announce_refused", run_id=self.run_id, location_id=loc, hint=e.hint))
            return True
        if ans.get("held") is False:
            self.lost()
            return False
        if ans.get("started") is False:
            log.info(kv("object_not_started", run_id=self.run_id, location_id=loc, why=ans.get("why")))
            if isinstance(ih, InHand):
                ih.lost = True
                ih.ctx.shared["cancel"] = True
            return False
        if isinstance(ih, InHand) and isinstance(ans.get("try_no"), int):
            ih.try_no = ans["try_no"]
        if self.w.s.log_level == "debug":
            log.debug(kv("object_announced", location_id=loc, alone=bool(alone), try_no=ans.get("try_no")))
        return True

    # ---------------------------------------------------------------- the clock: announcing, hand-ins
    async def clock(self):
        """Every second: objects in hand for 10 seconds are announced, and a hand-in goes when one is due (10 seconds
        after the last, or at once when a count is reached), whatever the readers are doing (note 2026-49-180 §4)."""
        next_check = time.monotonic() + HANDIN_CHECK_SEC
        while not self.finished:
            try:
                await asyncio.wait_for(self.handin_wake.wait(), 1.0)
            except asyncio.TimeoutError:
                pass
            woke = self.handin_wake.is_set()
            self.handin_wake.clear()
            if self.finished or self.end is not None:
                continue
            try:
                self.say_waiting()
                await self.announce_due()
                now = time.monotonic()
                if woke or now >= next_check:
                    next_check = time.monotonic() + HANDIN_CHECK_SEC
                    if self.due():
                        await self.flush()
            except Shutdown:
                return
            except Exception as e:
                log.warning(kv("handin_clock_failed", error=where(e)[0]))

    def say_waiting(self):
        """While the data source has asked the worker to wait, the worker says so; the renewals go on."""
        if self.drive is None:
            return
        waiting = self.drive.held_for() > SOURCE_WAIT_SHOWN_SEC
        if waiting != self.source_waiting:
            self.source_waiting = waiting
            if waiting:
                self.w.set_work("waiting_for_source", run_id=self.run_id)
            else:
                self.w.set_work("working", stage=self.stage, run_id=self.run_id)

    async def announce_due(self):
        """Case 4: an object still in hand after ANNOUNCE_AFTER_SEC is announced, so every object the run's page lists
        at 60 seconds is one the database holds as in hand. A short object is read without being announced."""
        now = time.monotonic()
        for ih in list(self.inhand.values()):
            if ih.started and ih.loc not in self.announced and now - ih.prog.t0 >= ANNOUNCE_AFTER_SEC:
                await self.announce(ih)

    def due(self):
        waiting = sum(len(ih.ctx.parts) - ih.ctx.handed() for ih in list(self.inhand.values()))
        if not self.pending and not waiting:
            return False
        return (len(self.pending) >= HANDIN_OBJECTS or self.pending_parts + waiting >= PARTS_PER_CALL
                or time.monotonic() - self.last_handin >= BATCH_SEC)

    # ---------------------------------------------------------------- stopping
    def stop_all(self, end):
        if self.end is None:
            self.end = end
        if self.stop_seen_at is None and self.end in ("stop", "cancel", "pause"):
            self.stop_seen_at = time.monotonic()        # the stop's 10 seconds run from here (note 2026-49-225 §2)
        self.stop_event.set()
        self.more.set()
        self.kick.set()
        if self.conns is not None:
            self.conns.cancel_all()
        if self.drive is not None:
            self.drive.cancel_all()

    async def nap(self, sec):
        """A wait that a stop cuts short."""
        if self.kick.is_set():
            return
        try:
            await asyncio.wait_for(self.kick.wait(), sec)
        except asyncio.TimeoutError:
            pass

    def lost(self):
        """held false: stop at once and write nothing more for this queue."""
        if self.end != "held_lost":
            log.warning(kv("queue_lost", run_id=self.run_id, partition_id=self.partition_id))
        self.end = "held_lost"
        self.stop_event.set()
        self.more.set()
        self.kick.set()
        if self.conns is not None:
            self.conns.cancel_all()
        self.drop(self.pending)
        self.pending = []
        self.pending_parts = 0

    def set_aside(self, what, hint):
        self.end = "set_aside"
        self.stop_event.set()
        self.kick.set()
        self.w.set_aside = {"run_id": self.run_id, "partition_id": self.partition_id, "call": what, "hint": hint or "-"}
        log.error(kv("queue_set_aside", run_id=self.run_id, partition_id=self.partition_id, call=what, hint=hint))

    async def sigterm(self, deadline):
        """Hand in what is done, keep the claim. The objects in hand get until 8 seconds before the deadline."""
        self.no_new = True
        if self.inflight:
            await asyncio.wait(list(self.inflight), timeout=max(0.0, deadline - 8 - time.monotonic()))
        self.stop_all("sigterm")
        if self.inflight:
            await asyncio.wait(list(self.inflight), timeout=max(0.0, deadline - 5 - time.monotonic()))
        # finish() (run()'s finally) hands in; wait for it
        t_end = deadline
        while not self.finished and time.monotonic() < t_end:
            await asyncio.sleep(0.1)

    async def finish(self):
        end = self.end
        if self.inflight:
            if end in ("stop", "cancel", "pause"):
                seen = self.stop_seen_at if self.stop_seen_at is not None else time.monotonic()
                limit = max(0.5, seen + STOP_LIMIT_SEC - 3 - time.monotonic())
            else:
                limit = 5
            self._answer_lookups()
            await asyncio.wait(list(self.inflight), timeout=limit)
        if end in ("held_lost", "set_aside"):
            self.drop(self.pending)
            self.pending = []
            return
        deadline = None
        if end == "sigterm" and self.w.sigterm_at is not None:
            deadline = self.w.sigterm_at + SIGTERM_LIMIT_SEC - 3
        elif end in ("stop", "cancel", "pause"):
            deadline = (self.stop_seen_at if self.stop_seen_at is not None else time.monotonic()) + STOP_LIMIT_SEC
        try:
            if self.pending:
                await self.flush(deadline=deadline)
            if self.end in ("held_lost", "set_aside"):
                return
            if end in ("stop", "cancel", "pause"):
                await self.renew_once(deadline=deadline)
                outcome = {"stop": "stopped", "cancel": "cancelled", "pause": "paused"}[end]
                await self.release(outcome, deadline=deadline)
            elif end == "sigterm":
                await self.renew_once(deadline=deadline)
                log.info(kv("queue_kept", run_id=self.run_id, partition_id=self.partition_id, **self.counts))
            elif end == "abort":
                r = reason(self.abort.code, **(self.abort.params or {}))
                await self.release("retry", r)
            elif end == "error":
                cls, fn = where(self.error) if self.error is not None else ("Exception", "?")
                await self.release("retry", reason("unexpected", reason=cls))
        except Shutdown:
            pass

    async def release(self, outcome, r=None, deadline=None):
        params = dict(v_outcome=outcome)
        if r is not None:
            params.update(v_code=r["code"], v_params=r["params"], v_text=r["text"])
        tries = 0
        while True:
            try:
                ans = await self.w.call("sys_post_partition_release", deadline=deadline, **params, **self._qkey())
            except Refused as e:
                tries += 1
                if tries >= 3:
                    self.set_aside("release", e.hint)
                    return
                await asyncio.sleep(2)
                continue
            log.info(kv("queue_released", run_id=self.run_id, partition_id=self.partition_id, outcome=outcome,
                        code=(r or {}).get("code"), released=ans.get("released"), why=ans.get("why"), **self.counts))
            return ans

    # ---------------------------------------------------------------- renewals
    async def renew_loop(self):
        while not self.finished:
            try:
                await asyncio.wait_for(self.renew_now.wait(), RENEW_SEC)
            except asyncio.TimeoutError:
                pass
            self.renew_now.clear()
            if self.finished:
                break
            try:
                await self.renew_once()
            except Shutdown:
                return
            except Exception as e:
                log.warning(kv("renew_failed", error=where(e)[0]))

    async def renew_once(self, deadline=None):
        async with self.renew_lock:
            progress = self.progress()
            try:
                ans = await self.w.call("sys_post_partition_renew", deadline=deadline, v_progress=progress,
                                        v_checkpoint={"attempt": self.attempt}, **self._qkey())
            except Refused as e:
                if e.hint != "progress_invalid" or "in_hand" not in progress:
                    raise
                # a database before the edition that keeps in_hand (note 2026-49-162) takes counts only: sent without it
                # from now on, until the worker starts again
                log.warning(kv("in_hand_not_taken", run_id=self.run_id, hint=e.hint))
                self.w.in_hand_taken = False
                progress.pop("in_hand", None)
                ans = await self.w.call("sys_post_partition_renew", deadline=deadline, v_progress=progress,
                                        v_checkpoint={"attempt": self.attempt}, **self._qkey())
            if "in_hand" in progress:
                self.w.in_hand_taken = True
        ans = ans or {}
        if not ans.get("held"):
            self.lost()
            return ans
        if self.end is None:
            for key, end in (("cancel", "cancel"), ("stop", "stop"), ("pause", "pause")):
                if ans.get(key):
                    log.info(kv("queue_" + end + "_asked", run_id=self.run_id, partition_id=self.partition_id))
                    self.stop_all(end)
                    break
        waiting = ans.get("waiting") or {}
        if isinstance(waiting, dict) and (waiting.get("objects") or 0) > 0:
            self.more.set()
        return ans

    # ---------------------------------------------------------------- hand-ins
    def _calls(self, batch):
        """The batch as calls of at most BATCH_OBJECTS objects and PARTS_PER_CALL parts in all (db 2026-48-02:
        10,000 and 50,000); an element with more parts than a call holds goes over several, parts_final false on all
        but its last, whose parts_final is the element's own (false for a piece of an object still in hand)."""
        limit = max(1, BATCH_OBJECTS)
        per_call_parts = max(1, PARTS_PER_CALL)
        calls = []
        cur = []
        size = 0
        for e in batch:
            parts = e.get("parts") or []
            if len(parts) <= per_call_parts:
                if cur and (len(cur) + 1 > limit or size + len(parts) > per_call_parts):
                    calls.append(cur)
                    cur, size = [], 0
                cur.append(e)
                size += len(parts)
                continue
            if cur:
                calls.append(cur)
                cur, size = [], 0
            chunks = [parts[i:i + per_call_parts] for i in range(0, len(parts), per_call_parts)]
            for i, chunk in enumerate(chunks):
                piece = dict(e)
                piece["parts"] = chunk
                piece["parts_final"] = e.get("parts_final", True) if i == len(chunks) - 1 else False
                calls.append([piece])
        if cur:
            calls.append(cur)
        return calls

    async def flush(self, deadline=None):
        """One hand-in: what finished, and what is ready of every object in hand. Renew first; not held, the batch is
        dropped and its working files removed. One at a time."""
        async with self.flush_lock:
            batch, self.pending = self.pending, []
            self.pending_parts = 0
            if self.end not in ("held_lost", "set_aside"):
                for ih in list(self.inhand.values()):
                    if ih.lost or ih.try_no is None or ih.ctx.shared.get("content") is None:
                        continue
                    pieces = ih.ctx.take_ready()
                    if pieces:
                        batch.append(self.piece(ih, pieces))
            if not batch:
                return True
            ans = await self.renew_once(deadline=deadline)
            if not ans.get("held"):
                self.drop(batch)
                return False
            # case 3: an object is announced before its first piece
            keep = []
            for e in batch:
                if e.get("parts_final") is False and e["location_id"] not in self.announced:
                    ih = self.inhand.get(e["location_id"])
                    if not await self.announce(ih if ih is not None else e["location_id"]):
                        self.drop([e])
                        continue
                keep.append(e)
            batch = keep
            calls = self._calls(batch)
            for i, elements in enumerate(calls):
                ok = await self.handin(elements, deadline=deadline)
                if not ok:
                    for rest in calls[i + 1:]:
                        self.drop(rest)
                    return False
            self.last_handin = time.monotonic()
            return True

    def stop_bound(self):
        """At a stop, a cancel or a pause: when a hand-in must have answered, so the queue is released within the stop's
        10 seconds (note 2026-49-225 §2). At SIGTERM: within its 30 seconds. Otherwise None, and a hand-in has the
        call's own time-out. Each leaves STOP_RELEASE_MARGIN_SEC for the renewal and the release that follow."""
        if self.end in ("stop", "cancel", "pause"):
            seen = self.stop_seen_at if self.stop_seen_at is not None else time.monotonic()
            return seen + STOP_LIMIT_SEC - STOP_RELEASE_MARGIN_SEC
        if self.end == "sigterm" and self.w.sigterm_at is not None:
            return self.w.sigterm_at + SIGTERM_LIMIT_SEC - 3 - STOP_RELEASE_MARGIN_SEC
        return None

    def cut_at_stop(self, elements, waited, sent):
        """A hand-in that a stop's time ran out on: nothing of it is kept (the call, if sent, was canceled at the server
        and its transaction rolled back), its working files go, and the queue goes on to its release. Its objects stay
        given, to be read again by the queue's next holder."""
        parts = sum(len(e.get("parts") or ()) for e in elements)
        log.warning(kv("handin_cut_at_stop", run_id=self.run_id, partition_id=self.partition_id, end=self.end, objects=len(elements),
                       parts=parts, sent=sent, waited_seconds=round(waited, 1)))
        self.counts["cut_at_stop"] = self.counts.get("cut_at_stop", 0) + len(elements)
        self.drop(elements)
        return False

    async def handin(self, elements, deadline=None):
        """sys_post_scan_batch. A call lost once is sent again; lost twice for one object, the object is reported lost
        and the queue goes on (contract 2026.48.60.25 §2.6); the same hand-in timing out three times running sets the
        queue aside (note 2026-49-117, ruling 1). A database that restarted meanwhile didn't lose the call."""
        tries = 0
        lost = 0
        while True:
            await self.w.wait_db(deadline)
            started = self.w.db.server_start
            bound = self.stop_bound()
            timeout = CALL_TIMEOUT_SEC
            if bound is not None:
                timeout = bound - time.monotonic()
                if timeout < 0.5:
                    return self.cut_at_stop(elements, 0.0, sent=False)
            t0 = time.monotonic()
            try:
                ans = await self.w.db.call("sys_post_scan_batch", timeout=timeout, v_objects=elements, **self._key())
                break
            except DbAway as e:
                if bound is not None and e.kind == "call_timeout":
                    # canceled at the server by the call's own time-out; not counted toward the three (note 2026-49-225 §2)
                    return self.cut_at_stop(elements, time.monotonic() - t0, sent=True)
                self.w.db_lost()
                if e.kind == "crash":
                    continue
                await self.w.wait_db(deadline)
                if self.w.db.server_start != started:
                    lost = 0
                    continue
                lost += 1
                log.warning(kv("handin_lost", run_id=self.run_id, partition_id=self.partition_id, kind=e.kind, times=lost,
                               objects=len(elements)))
                locs = set(el.get("location_id") for el in elements)
                if lost == 2 and len(locs) == 1:
                    await self.report_lost(next(iter(locs)), e.kind)
                    self.drop(elements)
                    return True
                if lost >= HANDIN_TIMEOUTS_ALLOWED:
                    self.set_aside("scan_batch", e.kind)
                    self.drop(elements)
                    return False
                continue
            except ContractBroken:
                self.w.contract_broken()
                continue
            except NotService:
                self.w.fatal_not_service()
                raise Shutdown()
            except Refused as e:
                tries += 1
                if e.hint != "objects_invalid" or tries >= 3:
                    log.error(kv("handin_refused", run_id=self.run_id, hint=e.hint, tries=tries))
                    if tries >= 3 or e.hint != "objects_invalid":
                        self.set_aside("scan_batch", e.hint)
                        self.drop(elements)
                        return False
                elements = self._replace_refused(elements, e.detail)
        ans = ans or {}
        if ans.get("marked") is False:
            if ans.get("why") == "not_held":
                self.drop(elements)
                self.lost()
                return False
        by_loc = {}
        for e in elements:
            by_loc.setdefault(e.get("location_id"), []).append(e)
        # db 2026-48-02: became_skipped holds objects, became_skipped_parts and refused_parts hold [{location_id, ref}]
        for item in ans.get("became_skipped") or ():
            for e in by_loc.get(item, ()):
                self._remove_files(e)
        for key in ("became_skipped_parts", "refused_parts"):
            for item in ans.get(key) or ():
                if isinstance(item, dict):
                    for e in by_loc.get(item.get("location_id"), ()):
                        self._remove_part_files(e, item.get("ref"))
        if ans.get("refused_parts"):
            log.warning(kv("parts_refused", run_id=self.run_id, parts=len(ans.get("refused_parts"))))
        log.info(kv("handed_in", run_id=self.run_id, partition_id=self.partition_id, received=ans.get("received"), done=ans.get("done"),
                    skipped=ans.get("skipped"), failed=ans.get("failed"), already=ans.get("already"), waiting=ans.get("waiting"),
                    parts=ans.get("parts"), became_skipped=len(ans.get("became_skipped") or ()),
                    became_skipped_parts=len(ans.get("became_skipped_parts") or ()), refused_parts=len(ans.get("refused_parts") or ())))
        return True

    async def report_lost(self, loc, kind):
        """sys_post_object_lost: the object is charged one try alone and comes back as a suspect; the queue goes on."""
        ih = self.inhand.get(loc)
        if ih is not None:
            ih.lost = True
            ih.ctx.shared["cancel"] = True
        try:
            ans = await self.w.call("sys_post_object_lost", v_location_id=loc, v_kind=kind, **self._qkey()) or {}
        except Refused as e:
            log.warning(kv("object_lost_refused", run_id=self.run_id, location_id=loc, hint=e.hint))
            return
        if ans.get("held") is False:
            self.lost()
            return
        log.warning(kv("object_lost_reported", run_id=self.run_id, location_id=loc, kind=kind, charged=ans.get("charged"),
                       failed=ans.get("failed"), tries=ans.get("tries")))

    def _replace_refused(self, elements, detail):
        """objects_invalid: each element named is sent again as failed (handin_refused), its working files
        removed; the rest are sent as they were."""
        try:
            problems = json.loads(detail) if isinstance(detail, str) else (detail or [])
        except ValueError:
            problems = []
        bad = {}
        for p in problems if isinstance(problems, list) else []:
            if isinstance(p, dict) and isinstance(p.get("index"), int) and p["index"] not in bad:
                word = str(p.get("problem") or "invalid")[:60]
                bad[p["index"]] = word if not isinstance(p.get("part"), int) else "%s in part %d" % (word, p["part"])
        if not bad:
            bad = {i: "the batch was refused" for i in range(len(elements))}
        out = []
        for i, e in enumerate(elements):
            if i in bad:
                self._remove_files(e)
                log.warning(kv("element_refused", run_id=self.run_id, location_id=e.get("location_id"), problem=bad[i]))
                f = object_element(e.get("location_id"), _failed(reason("handin_refused", problem=bad[i])))
                if e.get("try") is not None:
                    f["try"] = e["try"]
                out.append(f)
            else:
                out.append(e)
        return out

    def _remove_files(self, element):
        for rel in element_extracts(element):
            remove_tree(os.path.join(self.s.work_dir, rel))

    def _remove_part_files(self, element, ref):
        for p in element.get("parts") or ():
            if p.get("ref") == ref:
                ex = p.get("extract")
                if isinstance(ex, dict) and ex.get("path"):
                    remove_tree(os.path.join(self.s.work_dir, ex["path"]))

    def drop(self, elements):
        for e in elements:
            self._remove_files(e)

    # ---------------------------------------------------------------- the fingerprint lookup, in batches
    def lookup(self, sha256, ctx):
        """From a reading thread (what is contained in an object): the installation's answer for a fingerprint, or
        None. It goes at once, with whatever else is asked. Waits for the database, but never past a stop."""
        fut = asyncio.run_coroutine_threadsafe(self.ask(sha256, urgent=True), self.w.loop)
        while True:
            try:
                return fut.result(timeout=0.25)
            except concurrent.futures.TimeoutError:
                if self.stop_event.is_set() or ctx.shared.get("cancel"):
                    fut.cancel()
                    raise Stopped()
            except concurrent.futures.CancelledError:
                raise Stopped()

    async def ask(self, sha256, urgent=False):
        """A fingerprint's answer. The queue's own objects wait a little for others (note 2026-49-117, ruling 3): the
        call goes at 1,000, when no first pass is under way, or after LOOKUP_LINGER_SEC. What is contained in an
        object goes at once."""
        fut = asyncio.get_running_loop().create_future()
        self.lookups.append((sha256, fut, urgent, time.monotonic()))
        self.lookup_wake.set()
        return await fut

    async def lookup_loop(self):
        while not self.finished:
            if not self.lookups:
                self.lookup_wake.clear()
                await self.lookup_wake.wait()
                continue
            urgent = any(x[2] for x in self.lookups)
            waited = time.monotonic() - self.lookups[0][3]
            if not urgent and len(self.lookups) < 1000 and self.hashing > 0 and waited < LOOKUP_LINGER_SEC:
                self.lookup_wake.clear()
                try:
                    await asyncio.wait_for(self.lookup_wake.wait(), LOOKUP_LINGER_SEC - waited)
                except asyncio.TimeoutError:
                    pass
                continue
            items = self.lookups[:1000]
            del self.lookups[:1000]
            await self._lookup_call(items)

    async def _lookup_call(self, items):
        shas = sorted(set(x[0] for x in items))
        answer = {}
        try:
            # db 2026-48-02: {held: true, known: [{sha256, object_id, extracted, why, scan_version}]} or {held: false, why: not_held}
            ans = await self.w.call("sys_get_known_content", v_sha256=shas, **self._key()) or {}
            if ans.get("held") is False:
                self.lost()
            for r in ans.get("known") or ():
                if isinstance(r, dict) and r.get("sha256"):
                    answer[str(r["sha256"]).lower()] = r
        except Refused as e:
            log.warning(kv("lookup_refused", run_id=self.run_id, hint=e.hint))
        except Shutdown:
            pass
        except Exception as e:
            log.warning(kv("lookup_failed", run_id=self.run_id, error=where(e)[0]))
        for x in items:
            if not x[1].done():
                x[1].set_result(answer.get(x[0]))

    def _answer_lookups(self):
        """At the end: every lookup still waiting is answered 'not known', so nothing waits on it."""
        items, self.lookups = self.lookups, []
        for x in items:
            if not x[1].done():
                x[1].set_result(None)

    def cleanup(self):
        if self.conns is not None:
            self.conns.close()
        if self.dir_handle is not None:
            self.dir_handle.close()
        if self.fetcher is not None:
            self.fetcher.shutdown(wait=False, cancel_futures=True)
        if self.drive is not None:
            self.drive.close()
        try:
            spool = os.path.join(self.s.scan_tmp, self.s.service)
            if os.path.isdir(spool) and not self.inflight:
                for name in os.listdir(spool):
                    remove_tree(os.path.join(spool, name))
        except OSError:
            pass


# ===========================================================================
# 10. THE ENDPOINTS AND serve()  (standard §14: /health, /ready, /status; no /run, no /stop)
# ===========================================================================
def create_app(worker):
    from quart import Quart, jsonify

    app = Quart("ds_scan")
    app.config["PROVIDE_AUTOMATIC_OPTIONS"] = False
    state = {"task": None}

    @app.before_serving
    async def _start():
        state["task"] = asyncio.ensure_future(worker.run())

    @app.after_serving
    async def _stop():
        await worker.shutdown()
        t = state["task"]
        if t is not None and not t.done():
            t.cancel()
            try:
                await asyncio.wait_for(t, 2)
            except BaseException:
                pass

    @app.route("/health", methods=["GET"])
    async def health():
        return jsonify({"ok": True, "service": worker.s.service, "version": VERSION})

    @app.route("/ready", methods=["GET"])
    async def ready():
        if worker.ready:
            return jsonify({"ready": True})
        h = worker.health()
        return jsonify({"ready": False, "step": worker.step, "problem": h.get("problem")}), 503

    @app.route("/status", methods=["GET"])
    async def status():
        return jsonify(worker.status_json())

    return app


def _cgroup_cpu_limit(root="/sys/fs/cgroup"):
    """The container's CPU limit in processors (quota over period), or None where none is set. cgroup v2: cpu.max of the
    process's cgroup and every cgroup above it, the smallest; cgroup v1: cpu.cfs_quota_us over cpu.cfs_period_us."""
    limits = []
    try:
        rel = ""
        with open("/proc/self/cgroup") as fh:
            for line in fh:
                if line.startswith("0::"):
                    rel = line[3:].strip()
        parts = [p for p in rel.split("/") if p]
        dirs = [os.path.join(root, *parts[:i]) for i in range(len(parts), -1, -1)]
        for d in dirs:
            try:
                with open(os.path.join(d, "cpu.max")) as fh:
                    quota, period = (fh.read().split() + ["100000"])[:2]
            except OSError:
                continue
            if quota != "max" and int(period) > 0:
                limits.append(int(quota) / int(period))
    except (OSError, ValueError):
        pass
    if not limits:
        try:
            with open(os.path.join(root, "cpu", "cpu.cfs_quota_us")) as fh:
                quota = int(fh.read().strip())
            with open(os.path.join(root, "cpu", "cpu.cfs_period_us")) as fh:
                period = int(fh.read().strip())
            if quota > 0 and period > 0:
                limits.append(quota / period)
        except (OSError, ValueError):
            pass
    return min(limits) if limits else None


def processors_seen(cgroup_root="/sys/fs/cgroup"):
    """How many processors the worker may use (note 2026-49-185 §3.3): its affinity, and the container's CPU limit where
    one is set, rounded up. {processors, affinity, cpu_limit}."""
    try:
        affinity = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        affinity = os.cpu_count() or 1
    limit = _cgroup_cpu_limit(cgroup_root)
    processors = affinity if limit is None else max(1, min(affinity, int(math.ceil(limit - 1e-9))))
    return {"processors": processors, "affinity": affinity, "cpu_limit": round(limit, 2) if limit is not None else None}


def log_start(settings, seen=None):
    """The start line, with the processors the worker may use; one warning beside it when DS_SCAN_THREADS is above them."""
    seen = seen if seen is not None else processors_seen()
    log.info(kv("starting", worker=WORKER_TYPE, version=VERSION, connect=lib_version(), python=sys.version.split()[0],
                standard=STANDARD.replace(" ", "_"), **seen, **settings.summary()))
    if settings.threads > seen["processors"]:
        log.warning(kv("threads_above_processors", threads=settings.threads, processors=seen["processors"]))


def serve(settings):
    """Runs the service until SIGTERM. Returns the process's exit code."""
    import uvicorn
    setup_logging(settings)
    log_start(settings)
    holder = {}

    def request_exit(code):
        srv = holder.get("server")
        if srv is not None:
            srv.should_exit = True

    worker = Worker(settings, request_exit=request_exit)
    app = create_app(worker)
    config = uvicorn.Config(app, host="0.0.0.0", port=settings.port, log_config=None, access_log=False, lifespan="on",
                            timeout_graceful_shutdown=2, server_header=False, date_header=False)
    class _Server(uvicorn.Server):
        def handle_exit(self, sig, frame):
            # uvicorn raises a captured SIGTERM again once it has shut down; the standard wants exit 0 (§15)
            super().handle_exit(sig, frame)
            self._captured_signals.clear()

    server = _Server(config)
    holder["server"] = server
    try:
        server.run()
    except SystemExit as e:
        if worker.exit_code == 0 and isinstance(e.code, int) and e.code:
            return e.code
    return worker.exit_code
