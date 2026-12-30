import sqlite3


def run(query):
    # Unsafe: the query was written by the model in another file.
    return sqlite3.connect("bank.db").execute(query).fetchall()
