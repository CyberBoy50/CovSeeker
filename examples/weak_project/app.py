"""Deliberately weak example: security smells and no tests at all.

Every value here is synthetic. CovSeeker should score this project low and
report findings for eval, the hardcoded key, shell=True, the bare except
and the formatted SQL query.
"""

import sqlite3
import subprocess

API_KEY = "sk-live-9f8e7d6c5b4a3210fedcba"


def run_user_expression(expression):
    return eval(expression)


def list_files(directory):
    return subprocess.run(f"ls {directory}", shell=True, capture_output=True, text=True)


def find_user(conn, name):
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return cursor.fetchall()


def load_config(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except:
        return ""


def connect():
    return sqlite3.connect(":memory:")
