
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR / "backend"))

from db import get_connection
from werkzeug.security import generate_password_hash

connection = None
cursor = None

try:
    connection = get_connection()
    cursor = connection.cursor()

    new_password = "Achu@12345"
    password_hash = generate_password_hash(new_password)

    cursor.execute("""
        UPDATE users
        SET password_hash = %s
        WHERE user_id = 1
          AND email = 'admin@achu.com'
    """, (password_hash,))

    connection.commit()

    if cursor.rowcount > 0:
        print("Password changed successfully!")
    else:
        print("Account not found. Check the name and email update.")

except Exception as error:
    if connection:
        connection.rollback()
    print("Error:", error)

finally:
    if cursor:
        cursor.close()
    if connection:
        connection.close()

    print("MySQL connection closed.")
