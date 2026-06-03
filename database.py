import sqlite3

DB_NAME = "securepass.db"


def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def create_tables():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            master_password_hash TEXT NOT NULL,
            mfa_secret TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS passwords (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            website TEXT NOT NULL,
            account_username TEXT NOT NULL,
            encrypted_password TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    conn.commit()
    conn.close()


def add_user(username, password_hash, mfa_secret):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO users (username, master_password_hash, mfa_secret)
        VALUES (?, ?, ?)
    """, (username, password_hash, mfa_secret))

    conn.commit()
    conn.close()


def get_user_by_username(username):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM users WHERE username = ?
    """, (username,))

    user = cursor.fetchone()
    conn.close()
    return user


def add_password(user_id, website, account_username, encrypted_password):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO passwords (user_id, website, account_username, encrypted_password)
        VALUES (?, ?, ?, ?)
    """, (user_id, website, account_username, encrypted_password))

    conn.commit()
    conn.close()


def get_passwords_by_user(user_id):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM passwords WHERE user_id = ?
    """, (user_id,))

    passwords = cursor.fetchall()
    conn.close()
    return passwords


def delete_password(password_id, user_id):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        DELETE FROM passwords
        WHERE id = ? AND user_id = ?
    """, (password_id, user_id))

    conn.commit()
    conn.close()
