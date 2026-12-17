

from flask import Flask, request, jsonify, session, send_file
from functools import wraps
from pathlib import Path
import os
from werkzeug.security import generate_password_hash, check_password_hash
from db import get_connection

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent

app.secret_key = os.getenv(
    "FLASK_SECRET_KEY",
    "local-development-only-change-me"
)


# ==================================================
# AUTHENTICATION DECORATORS
# Supports both @login_required and @login_required()
# ==================================================

def login_required(func=None):

    def decorator(view_func):

        @wraps(view_func)
        def wrapper(*args, **kwargs):

            if "user_id" not in session:
                return jsonify({"message": "Please login first"}), 401

            return view_func(*args, **kwargs)

        return wrapper

    if func is None:
        return decorator

    return decorator(func)


def role_required(allowed_roles):

    def decorator(func):

        @wraps(func)
        def wrapper(*args, **kwargs):

            if "user_id" not in session:
                return jsonify({"message": "Please login first"}), 401

            if session.get("role") not in allowed_roles:
                return jsonify({"message": "Access denied"}), 403

            return func(*args, **kwargs)

        return wrapper

    return decorator


# ==================================================
# HOME AND STATUS
# ==================================================

@app.route("/", methods=["GET"])
def home():
    return send_file(BASE_DIR / "frontend" / "index.html")


@app.route("/api/status", methods=["GET"])
def api_status():
    return jsonify({
        "message": "HIPAA Compliance Management System API",
        "status": "Running"
    }), 200


@app.route("/api/database-test", methods=["GET"])
def database_test():

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()
        cursor.execute("SELECT DATABASE()")
        result = cursor.fetchone()

        return jsonify({
            "message": "Database connected successfully",
            "database": result[0]
        }), 200

    except Exception as error:
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# ==================================================
# USER REGISTRATION
# ==================================================

@app.route("/api/register", methods=["POST"])
def register():

    data = request.get_json(silent=True) or {}

    name = data.get("name")
    email = data.get("email")
    password = data.get("password")
    role = data.get("role", "Employee")

    allowed_roles = [
        "Compliance Manager",
        "Auditor",
        "Client Admin",
        "Employee"
    ]

    if not name or not email or not password:
        return jsonify({"message": "All fields are required"}), 400

    if role not in allowed_roles:
        return jsonify({"message": "Invalid role"}), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            "SELECT user_id FROM users WHERE email = %s",
            (email,)
        )

        if cursor.fetchone():
            return jsonify({"message": "Email already registered"}), 409

        password_hash = generate_password_hash(password)

        cursor.execute("""
            INSERT INTO users (name, email, password_hash, role)
            VALUES (%s, %s, %s, %s)
        """, (name, email, password_hash, role))

        connection.commit()

        return jsonify({
            "message": "Registration successful",
            "user_id": cursor.lastrowid
        }), 201

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# ==================================================
# USER LOGIN
# ==================================================

@app.route("/api/login", methods=["POST"])
def login():

    data = request.get_json(silent=True) or {}

    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({
            "message": "Email and password are required"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT user_id, name, email, password_hash, role, org_id
            FROM users
            WHERE email = %s
        """, (email,))

        user = cursor.fetchone()

        if not user or not check_password_hash(
            user["password_hash"], password
        ):
            return jsonify({
                "message": "Invalid email or password"
            }), 401

        session.clear()

        session["user_id"] = user["user_id"]
        session["name"] = user["name"]
        session["email"] = user["email"]
        session["role"] = user["role"]
        session["org_id"] = user["org_id"]

        return jsonify({
            "message": "Login successful",
            "user": {
                "user_id": user["user_id"],
                "name": user["name"],
                "email": user["email"],
                "role": user["role"],
                "org_id": user["org_id"]
            }
        }), 200

    except Exception as error:
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/me", methods=["GET"])
@login_required()
def current_user():

    return jsonify({
        "user_id": session["user_id"],
        "name": session["name"],
        "email": session["email"],
        "role": session["role"],
        "org_id": session.get("org_id")
    }), 200


@app.route("/api/logout", methods=["POST"])
@login_required()
def logout():

    session.clear()

    return jsonify({
        "message": "Logout successful"
    }), 200


# ==================================================
# ORGANIZATION MANAGEMENT
# One GET route and one POST route only
# ==================================================

@app.route("/api/organizations", methods=["GET"])
@role_required(["Compliance Manager", "Auditor", "Client Admin"])
def get_organizations():

    connection = None
    cursor = None

    try:
        role = session.get("role")
        org_id = session.get("org_id")

        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        if role == "Client Admin":

            if not org_id:
                return jsonify({
                    "message": "No organization assigned to this account"
                }), 403

            cursor.execute("""
                SELECT
                    org_id,
                    org_name,
                    address,
                    contact_email AS email
                FROM organizations
                WHERE org_id = %s
            """, (org_id,))

        else:

            cursor.execute("""
                SELECT
                    org_id,
                    org_name,
                    address,
                    contact_email AS email
                FROM organizations
                ORDER BY org_id ASC
            """)

        return jsonify(cursor.fetchall()), 200

    except Exception as error:
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/organizations", methods=["POST"])
@role_required(["Compliance Manager"])
def add_organization():

    data = request.get_json(silent=True) or {}

    org_name = data.get("org_name")
    address = data.get("address")
    contact_email = data.get("contact_email")

    if not org_name or not contact_email:
        return jsonify({
            "message": "Organization name and email are required"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO organizations
            (org_name, address, contact_email)
            VALUES (%s, %s, %s)
        """, (org_name, address, contact_email))

        connection.commit()

        return jsonify({
            "message": "Organization added successfully",
            "org_id": cursor.lastrowid
        }), 201

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# ==================================================
# HIPAA FRAMEWORK - CONTROL LIBRARY
# ==================================================

@app.route("/api/controls", methods=["GET"])
@role_required([
    "Compliance Manager",
    "Auditor",
    "Client Admin",
    "Employee"
])
def get_controls():

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                control_id,
                control_name,
                category,
                requirement
            FROM controls
            ORDER BY control_id ASC
        """)

        controls = cursor.fetchall()

        return jsonify({
            "message": "Controls retrieved successfully",
            "controls": controls
        }), 200

    except Exception as error:
        return jsonify({
            "message": str(error)
        }), 500

    finally:
        if cursor:
            cursor.close()

        if connection:
            connection.close()



# ==================================================
# COMPLIANCE ASSESSMENT
# ==================================================

@app.route("/api/assessments", methods=["POST"])
@role_required(["Compliance Manager", "Auditor", "Client Admin"])
def create_assessment():

    data = request.get_json(silent=True) or {}
    org_id = data.get("org_id")

    if not org_id:
        return jsonify({
            "message": "Organization ID is required"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            "SELECT org_id FROM organizations WHERE org_id = %s",
            (org_id,)
        )

        if not cursor.fetchone():
            return jsonify({"message": "Organization not found"}), 404

        cursor.execute("""
            INSERT INTO assessments
            (org_id, assessment_date, status)
            VALUES (%s, CURDATE(), %s)
        """, (org_id, "In Progress"))

        connection.commit()

        return jsonify({
            "message": "Assessment created successfully",
            "assessment_id": cursor.lastrowid
        }), 201

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route(
    "/api/assessments/<int:assessment_id>/responses",
    methods=["POST"]
)
@role_required(["Compliance Manager", "Auditor", "Client Admin"])
def submit_assessment_response(assessment_id):

    data = request.get_json(silent=True) or {}

    control_id = data.get("control_id")
    answer = data.get("answer")

    allowed_answers = [
        "Yes",
        "No",
        "Partially Implemented"
    ]

    if not control_id or answer not in allowed_answers:
        return jsonify({
            "message": "Invalid assessment response"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            "SELECT assessment_id FROM assessments WHERE assessment_id = %s",
            (assessment_id,)
        )

        if not cursor.fetchone():
            return jsonify({"message": "Assessment not found"}), 404

        cursor.execute(
            "SELECT control_id FROM controls WHERE control_id = %s",
            (control_id,)
        )

        if not cursor.fetchone():
            return jsonify({"message": "Control not found"}), 404

        cursor.execute("""
            INSERT INTO assessment_responses
            (assessment_id, control_id, answer, status)
            VALUES (%s, %s, %s, %s)
        """, (assessment_id, control_id, answer, "Not Reviewed"))

        connection.commit()

        return jsonify({
            "message": "Assessment response submitted successfully",
            "response_id": cursor.lastrowid
        }), 201

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route(
    "/api/assessments/<int:assessment_id>/responses",
    methods=["GET"]
)
@login_required()
def get_assessment_responses(assessment_id):

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                ar.response_id,
                ar.assessment_id,
                ar.control_id,
                c.control_name,
                ar.answer,
                ar.status
            FROM assessment_responses ar
            JOIN controls c ON ar.control_id = c.control_id
            WHERE ar.assessment_id = %s
            ORDER BY ar.response_id DESC
        """, (assessment_id,))

        return jsonify(cursor.fetchall()), 200

    except Exception as error:
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# ==================================================
# RISK REGISTER
# ==================================================

@app.route("/api/risks", methods=["POST"])
@role_required(["Compliance Manager", "Auditor", "Client Admin"])
def add_risk():

    data = request.get_json(silent=True) or {}

    org_id = data.get("org_id")
    risk_description = data.get("risk_description")
    severity = data.get("severity")

    allowed_severities = ["Low", "Medium", "High", "Critical"]

    if not org_id or not risk_description or severity not in allowed_severities:
        return jsonify({"message": "Invalid risk details"}), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            "SELECT org_id FROM organizations WHERE org_id = %s",
            (org_id,)
        )

        if not cursor.fetchone():
            return jsonify({"message": "Organization not found"}), 404

        cursor.execute("""
            INSERT INTO risks
            (org_id, risk_description, severity, status)
            VALUES (%s, %s, %s, %s)
        """, (org_id, risk_description, severity, "Open"))

        connection.commit()

        return jsonify({
            "message": "Risk added successfully",
            "risk_id": cursor.lastrowid
        }), 201

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/risks", methods=["GET"])
@login_required()
def get_risks():

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT risk_id, org_id, risk_description, severity, status
            FROM risks
            ORDER BY risk_id DESC
        """)

        return jsonify(cursor.fetchall()), 200

    except Exception as error:
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# ==================================================
# EVIDENCE MANAGEMENT
# ==================================================

@app.route("/api/evidence", methods=["POST"])
@role_required(["Compliance Manager", "Auditor", "Client Admin"])
def add_evidence():

    data = request.get_json(silent=True) or {}

    org_id = data.get("org_id")
    control_id = data.get("control_id")
    file_name = data.get("file_name")

    if not org_id or not control_id or not file_name:
        return jsonify({
            "message": "Organization ID, control ID and file name are required"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            "SELECT org_id FROM organizations WHERE org_id = %s",
            (org_id,)
        )

        if not cursor.fetchone():
            return jsonify({"message": "Organization not found"}), 404

        cursor.execute(
            "SELECT control_id FROM controls WHERE control_id = %s",
            (control_id,)
        )

        if not cursor.fetchone():
            return jsonify({"message": "Control not found"}), 404

        cursor.execute("""
            INSERT INTO evidence
            (org_id, control_id, file_name, review_status)
            VALUES (%s, %s, %s, %s)
        """, (org_id, control_id, file_name, "Pending"))

        connection.commit()

        return jsonify({
            "message": "Evidence submitted successfully",
            "evidence_id": cursor.lastrowid
        }), 201

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/evidence", methods=["GET"])
@login_required()
def get_evidence():

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                evidence_id,
                org_id,
                control_id,
                file_name,
                review_status
            FROM evidence
            ORDER BY evidence_id DESC
        """)

        return jsonify(cursor.fetchall()), 200

    except Exception as error:
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# ==================================================
# AUDIT MANAGEMENT - FINDINGS
# ==================================================

@app.route("/api/findings", methods=["POST"])
@role_required(["Compliance Manager", "Auditor"])
def add_finding():

    data = request.get_json(silent=True) or {}

    org_id = data.get("org_id")
    description = data.get("description")
    severity = data.get("severity")
    corrective_action = data.get("corrective_action", "")

    allowed_severities = ["Low", "Medium", "High", "Critical"]

    if not org_id or not description or severity not in allowed_severities:
        return jsonify({"message": "Invalid finding details"}), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            "SELECT org_id FROM organizations WHERE org_id = %s",
            (org_id,)
        )

        if not cursor.fetchone():
            return jsonify({"message": "Organization not found"}), 404

        cursor.execute("""
            INSERT INTO findings
            (org_id, description, severity, corrective_action, status)
            VALUES (%s, %s, %s, %s, %s)
        """, (org_id, description, severity, corrective_action, "Open"))

        connection.commit()

        return jsonify({
            "message": "Finding added successfully",
            "finding_id": cursor.lastrowid
        }), 201

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/findings", methods=["GET"])
@login_required()
def get_findings():

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                finding_id,
                org_id,
                description,
                severity,
                status,
                corrective_action
            FROM findings
            ORDER BY finding_id DESC
        """)

        return jsonify(cursor.fetchall()), 200

    except Exception as error:
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/findings/<int:finding_id>", methods=["PUT"])
@role_required(["Compliance Manager", "Auditor"])
def update_finding(finding_id):

    data = request.get_json(silent=True) or {}

    status = data.get("status")
    corrective_action = data.get("corrective_action", "")

    allowed_statuses = ["Open", "In Progress", "Resolved"]

    if status not in allowed_statuses:
        return jsonify({"message": "Invalid finding status"}), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            SELECT finding_id FROM findings WHERE finding_id = %s
        """, (finding_id,))

        if not cursor.fetchone():
            return jsonify({"message": "Finding not found"}), 404

        cursor.execute("""
            UPDATE findings
            SET status = %s, corrective_action = %s
            WHERE finding_id = %s
        """, (status, corrective_action, finding_id))

        connection.commit()

        return jsonify({
            "message": "Finding updated successfully"
        }), 200

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# ==================================================
# VENDOR MANAGEMENT
# ==================================================

@app.route("/api/vendors", methods=["GET"])
@role_required(["Compliance Manager", "Client Admin"])
def get_vendors():

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        if session.get("role") == "Client Admin":

            org_id = session.get("org_id")

            if not org_id:
                return jsonify({
                    "message": "Organization not assigned"
                }), 400

            cursor.execute("""
                SELECT vendor_id, org_id, vendor_name, baa_status
                FROM vendors
                WHERE org_id = %s
                ORDER BY vendor_id DESC
            """, (org_id,))

        else:

            cursor.execute("""
                SELECT vendor_id, org_id, vendor_name, baa_status
                FROM vendors
                ORDER BY vendor_id DESC
            """)

        return jsonify(cursor.fetchall()), 200

    except Exception as error:
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/vendors", methods=["POST"])
@role_required(["Compliance Manager", "Client Admin"])
def add_vendor():

    data = request.get_json(silent=True) or {}

    vendor_name = data.get("vendor_name", "").strip()
    baa_status = data.get("baa_status", "Pending")

    allowed_statuses = ["Pending", "Signed", "Not Required"]

    if not vendor_name:
        return jsonify({"message": "Vendor name is required"}), 400

    if baa_status not in allowed_statuses:
        return jsonify({"message": "Invalid BAA status"}), 400

    if session.get("role") == "Client Admin":
        org_id = session.get("org_id")
    else:
        org_id = data.get("org_id")

    if not org_id:
        return jsonify({"message": "Organization ID is required"}), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            "SELECT org_id FROM organizations WHERE org_id = %s",
            (org_id,)
        )

        if not cursor.fetchone():
            return jsonify({"message": "Organization not found"}), 404

        cursor.execute("""
            INSERT INTO vendors (org_id, vendor_name, baa_status)
            VALUES (%s, %s, %s)
        """, (org_id, vendor_name, baa_status))

        connection.commit()

        return jsonify({
            "message": "Vendor added successfully",
            "vendor_id": cursor.lastrowid
        }), 201

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/vendors/<int:vendor_id>", methods=["PUT"])
@role_required(["Compliance Manager", "Client Admin"])
def update_vendor(vendor_id):

    data = request.get_json(silent=True) or {}

    vendor_name = data.get("vendor_name", "").strip()
    baa_status = data.get("baa_status")

    allowed_statuses = ["Pending", "Signed", "Not Required"]

    if not vendor_name:
        return jsonify({"message": "Vendor name is required"}), 400

    if baa_status not in allowed_statuses:
        return jsonify({"message": "Invalid BAA status"}), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        if session.get("role") == "Client Admin":

            org_id = session.get("org_id")

            cursor.execute("""
                UPDATE vendors
                SET vendor_name = %s, baa_status = %s
                WHERE vendor_id = %s AND org_id = %s
            """, (vendor_name, baa_status, vendor_id, org_id))

        else:

            cursor.execute("""
                UPDATE vendors
                SET vendor_name = %s, baa_status = %s
                WHERE vendor_id = %s
            """, (vendor_name, baa_status, vendor_id))

        if cursor.rowcount == 0:
            return jsonify({"message": "Vendor not found"}), 404

        connection.commit()

        return jsonify({
            "message": "Vendor updated successfully"
        }), 200

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/vendors/<int:vendor_id>", methods=["DELETE"])
@role_required(["Compliance Manager", "Client Admin"])
def delete_vendor(vendor_id):

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        if session.get("role") == "Client Admin":

            org_id = session.get("org_id")

            cursor.execute("""
                DELETE FROM vendors
                WHERE vendor_id = %s AND org_id = %s
            """, (vendor_id, org_id))

        else:

            cursor.execute("""
                DELETE FROM vendors WHERE vendor_id = %s
            """, (vendor_id,))

        if cursor.rowcount == 0:
            return jsonify({"message": "Vendor not found"}), 404

        connection.commit()

        return jsonify({
            "message": "Vendor deleted successfully"
        }), 200

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# ==================================================
# USER MANAGEMENT
# ==================================================

@app.route("/api/users", methods=["GET"])
@role_required(["Compliance Manager"])
def get_users():

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT user_id, name, email, role
            FROM users
            ORDER BY user_id DESC
        """)

        return jsonify(cursor.fetchall()), 200

    except Exception as error:
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/users", methods=["POST"])
@role_required(["Compliance Manager"])
def add_user():

    data = request.get_json(silent=True) or {}

    name = data.get("name")
    email = data.get("email")
    password = data.get("password")
    role = data.get("role")

    allowed_roles = [
        "Compliance Manager",
        "Auditor",
        "Client Admin",
        "Employee"
    ]

    if not name or not email or not password or not role:
        return jsonify({"message": "All fields are required"}), 400

    if role not in allowed_roles:
        return jsonify({"message": "Invalid user role"}), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            "SELECT user_id FROM users WHERE email = %s",
            (email.strip(),)
        )

        if cursor.fetchone():
            return jsonify({"message": "Email already registered"}), 409

        password_hash = generate_password_hash(password)

        cursor.execute("""
            INSERT INTO users (name, email, password_hash, role)
            VALUES (%s, %s, %s, %s)
        """, (name.strip(), email.strip(), password_hash, role))

        connection.commit()

        return jsonify({
            "message": "User added successfully",
            "user_id": cursor.lastrowid
        }), 201

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/users/<int:user_id>", methods=["PUT"])
@role_required(["Compliance Manager"])
def update_user(user_id):

    data = request.get_json(silent=True) or {}

    name = data.get("name")
    email = data.get("email")
    role = data.get("role")

    allowed_roles = [
        "Compliance Manager",
        "Auditor",
        "Client Admin",
        "Employee"
    ]

    if not name or not email or role not in allowed_roles:
        return jsonify({
            "message": "Valid name, email and role are required"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            "SELECT user_id FROM users WHERE user_id = %s",
            (user_id,)
        )

        if not cursor.fetchone():
            return jsonify({"message": "User not found"}), 404

        cursor.execute("""
            SELECT user_id FROM users
            WHERE email = %s AND user_id != %s
        """, (email.strip(), user_id))

        if cursor.fetchone():
            return jsonify({
                "message": "Email already used by another user"
            }), 409

        cursor.execute("""
            UPDATE users
            SET name = %s, email = %s, role = %s
            WHERE user_id = %s
        """, (name.strip(), email.strip(), role, user_id))

        connection.commit()

        return jsonify({
            "message": "User updated successfully"
        }), 200

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/users/<int:user_id>", methods=["DELETE"])
@role_required(["Compliance Manager"])
def delete_user(user_id):

    if user_id == session.get("user_id"):
        return jsonify({
            "message": "You cannot delete your own account"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            "DELETE FROM users WHERE user_id = %s",
            (user_id,)
        )

        if cursor.rowcount == 0:
            return jsonify({"message": "User not found"}), 404

        connection.commit()

        return jsonify({
            "message": "User deleted successfully"
        }), 200

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# ==================================================
# EMPLOYEE MANAGEMENT - CLIENT ADMIN
# ==================================================

@app.route("/api/employees", methods=["GET"])
@role_required(["Client Admin"])
def get_employees():

    org_id = session.get("org_id")

    if not org_id:
        return jsonify({"message": "Organization not assigned"}), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT user_id, name, email, role, org_id
            FROM users
            WHERE org_id = %s AND role = 'Employee'
            ORDER BY user_id DESC
        """, (org_id,))

        return jsonify({
            "employees": cursor.fetchall()
        }), 200

    except Exception as error:
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/employees", methods=["POST"])
@role_required(["Client Admin"])
def add_employee():

    data = request.get_json(silent=True) or {}

    name = data.get("name", "").strip()
    email = data.get("email", "").strip()
    password = data.get("password", "")
    org_id = session.get("org_id")

    if not name or not email or not password:
        return jsonify({
            "message": "Name, email and password are required"
        }), 400

    if not org_id:
        return jsonify({"message": "Organization not assigned"}), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            "SELECT user_id FROM users WHERE email = %s",
            (email,)
        )

        if cursor.fetchone():
            return jsonify({"message": "Email already registered"}), 409

        password_hash = generate_password_hash(password)

        cursor.execute("""
            INSERT INTO users
            (name, email, password_hash, role, org_id)
            VALUES (%s, %s, %s, %s, %s)
        """, (name, email, password_hash, "Employee", org_id))

        connection.commit()

        return jsonify({
            "message": "Employee added successfully",
            "user_id": cursor.lastrowid
        }), 201

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/employees/<int:user_id>", methods=["PUT"])
@role_required(["Client Admin"])
def update_employee(user_id):

    data = request.get_json(silent=True) or {}

    name = data.get("name", "").strip()
    email = data.get("email", "").strip()
    org_id = session.get("org_id")

    if not name or not email:
        return jsonify({"message": "Name and email are required"}), 400

    if not org_id:
        return jsonify({"message": "Organization not assigned"}), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            SELECT user_id FROM users
            WHERE user_id = %s
              AND org_id = %s
              AND role = 'Employee'
        """, (user_id, org_id))

        if not cursor.fetchone():
            return jsonify({"message": "Employee not found"}), 404

        cursor.execute("""
            SELECT user_id FROM users
            WHERE email = %s AND user_id != %s
        """, (email, user_id))

        if cursor.fetchone():
            return jsonify({"message": "Email already registered"}), 409

        cursor.execute("""
            UPDATE users
            SET name = %s, email = %s
            WHERE user_id = %s
              AND org_id = %s
              AND role = 'Employee'
        """, (name, email, user_id, org_id))

        connection.commit()

        return jsonify({
            "message": "Employee updated successfully"
        }), 200

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


@app.route("/api/employees/<int:user_id>", methods=["DELETE"])
@role_required(["Client Admin"])
def delete_employee(user_id):

    org_id = session.get("org_id")

    if not org_id:
        return jsonify({"message": "Organization not assigned"}), 400

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            DELETE FROM users
            WHERE user_id = %s
              AND org_id = %s
              AND role = 'Employee'
        """, (user_id, org_id))

        if cursor.rowcount == 0:
            return jsonify({"message": "Employee not found"}), 404

        connection.commit()

        return jsonify({
            "message": "Employee deleted successfully"
        }), 200

    except Exception as error:
        if connection:
            connection.rollback()
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# ==================================================
# REPORTS SUMMARY
# ==================================================

@app.route("/api/reports/summary", methods=["GET"])
@role_required(["Compliance Manager"])
def get_reports_summary():

    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)

        report = {}

        tables = {
            "total_organizations": "organizations",
            "total_controls": "controls",
            "total_assessments": "assessments",
            "total_risks": "risks",
            "total_evidence": "evidence",
            "total_vendors": "vendors",
            "total_findings": "findings"
        }

        for report_key, table_name in tables.items():

            cursor.execute(
                f"SELECT COUNT(*) AS total FROM {table_name}"
            )

            report[report_key] = cursor.fetchone()["total"]

        cursor.execute(
            "SELECT COUNT(*) AS total FROM risks WHERE status = %s",
            ("Open",)
        )

        report["open_risks"] = cursor.fetchone()["total"]

        cursor.execute(
            "SELECT COUNT(*) AS total FROM findings WHERE status = %s",
            ("Open",)
        )

        report["open_findings"] = cursor.fetchone()["total"]

        return jsonify({
            "message": "Reports generated successfully",
            "report": report
        }), 200

    except Exception as error:
        return jsonify({"message": str(error)}), 500

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# ==================================================
# RUN APPLICATION - KEEP THIS AT THE VERY BOTTOM
# ==================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
