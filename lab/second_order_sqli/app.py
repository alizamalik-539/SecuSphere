import sqlite3

from fastapi import FastAPI
from pydantic import BaseModel


app = FastAPI(title="Second-Order SQLi Local Lab")

connection = sqlite3.connect(
    ":memory:",
    check_same_thread=False,
)


class StoredValue(BaseModel):
    value: str


def reset_database() -> None:
    connection.executescript(
        """
        DROP TABLE IF EXISTS stored_inputs;
        DROP TABLE IF EXISTS lookup_values;

        CREATE TABLE stored_inputs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            value TEXT NOT NULL
        );

        CREATE TABLE lookup_values (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            label TEXT NOT NULL
        );

        INSERT INTO lookup_values (label)
        VALUES ('normal-value');
        """
    )
    connection.commit()


reset_database()


@app.get("/")
def home():
    return {
        "lab": "second-order-sqli",
        "status": "ready",
    }


@app.post("/reset")
def reset():
    reset_database()
    return {"status": "reset"}


@app.post("/store")
def store(payload: StoredValue):
    cursor = connection.execute(
        "INSERT INTO stored_inputs (value) VALUES (?)",
        (payload.value,),
    )
    connection.commit()

    return {
        "status": "stored",
        "record_id": cursor.lastrowid,
    }


@app.get("/trigger/{record_id}")
def trigger(record_id: int):
    row = connection.execute(
        "SELECT value FROM stored_inputs WHERE id = ?",
        (record_id,),
    ).fetchone()

    if row is None:
        return {
            "status": "not_found",
        }

    stored_value = row[0]

    vulnerable_query = (
        "SELECT id, label FROM lookup_values "
        f"WHERE label = '{stored_value}'"
    )

    try:
        results = connection.execute(
            vulnerable_query
        ).fetchall()
    except sqlite3.Error as exc:
        return {
            "status": "database_error",
            "error": str(exc),
        }

    return {
        "status": "ok",
        "results": results,
    }
