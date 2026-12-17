
import os
import ipaddress
import json
import hmac
import secrets
import base64
import binascii
import csv
import hashlib
import io
import zipfile
from datetime import datetime, timedelta, timezone
from security.time_utils import EAT, format_eat, utc_timestamp
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    render_template,
    redirect,
    url_for,
    request,
    send_file,
    session,
    flash,
    abort,
    jsonify
)

from werkzeug.security import check_password_hash
from flask.sessions import SecureCookieSessionInterface

from security.administrator_management import (
    create_administrator_invitation,
    register_administrator,
    register_first_administrator,
    deactivate_administrator,
    reactivate_administrator,
)

from database.database import (
    get_connection,
    initialize_application_database,
    archive_device,
    restore_device,
    authorize_device,
    deactivate_device_authorization,
    get_device_archive_status,
    get_device_management_audit,
    DEVICE_OWNER_TYPES,
    migrate_evidence_chain,
    migrate_administrator_invitations,
    migrate_administrator_roles,
    migrate_scan_runs,
    migrate_device_enrollment_codes,
    start_scan_run,
    finish_scan_run,
)

from detection.device_detection import detect_devices
from security.metadata_correlation import analyze_metadata_correlations
from monitor.scheduler_settings import (
    get_scheduler_settings,
    save_scheduler_settings,
    ALLOWED_INTERVALS,
)
from reports.forensic_report import generate_forensic_report
from reports.forensic_report import generate_device_management_audit_pdf

from security.evidence_chain import verify_chain
from security.forensic_integrity import (
    verify_database_records,
    create_anchor_manifest,
    verify_anchor_manifest,
)

from security.device_identity import (
    create_enrollment_invitation,
    enroll_device_with_invitation,
    create_enrollment_code,
    enroll_device_with_code,
    set_identity_status,
    issue_authentication_challenge,
    verify_authentication,
)


app = Flask(__name__)

# Centralized display timezone for application templates.
app.config["DISPLAY_TIMEZONE"] = "Africa/Nairobi"
app.jinja_env.filters["eat_datetime"] = format_eat

# Load and protect the persistent Flask secret key.
from security.platform_security import (
    secure_directory,
    secure_private_file,
)

SECRET_KEY_FILE = (
    Path(__file__).resolve().parent
    / "instance"
    / "flask_secret_key"
)

secure_directory(SECRET_KEY_FILE.parent)

# Create the secret exclusively on fresh installations.
if not SECRET_KEY_FILE.exists():
    generated_secret = secrets.token_hex(32)

    file_descriptor = os.open(
        str(SECRET_KEY_FILE),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    with os.fdopen(file_descriptor, "w") as secret_file:
        secret_file.write(generated_secret)

secure_private_file(SECRET_KEY_FILE)

app.secret_key = SECRET_KEY_FILE.read_text().strip()

if len(app.secret_key) < 64:
    raise RuntimeError("Flask secret key is invalid.")

class RequestAwareSessionInterface(SecureCookieSessionInterface):
    """Require Secure cookies except for direct localhost HTTP development."""

    def get_cookie_secure(self, app):
        if request.is_secure:
            return True

        try:
            client_address = ipaddress.ip_address(request.remote_addr)
        except (ValueError, TypeError):
            return True

        return not client_address.is_loopback


app.session_interface = RequestAwareSessionInterface()

# Session security settings.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=True,
    PERMANENT_SESSION_LIFETIME=1800,
    MAX_CONTENT_LENGTH=16 * 1024
)


# ============================================================
# AUTHENTICATION AND SECURITY FUNCTIONS
# ============================================================

def log_authentication_event(
    username,
    action,
    success,
    administrator_id=None
):
    """
    Record authentication activity without storing passwords.
    """

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO authentication_audit (
                administrator_id,
                username,
                action,
                success,
                timestamp,
                source_ip
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            administrator_id,
            username,
            action,
            int(success),
            datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            ),
            request.remote_addr
        ))

        connection.commit()

    finally:
        connection.close()


def generate_csrf_token():
    """
    Generate a session-bound CSRF token.
    """

    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)

    return session["_csrf_token"]


def validate_csrf_token():
    """
    Validate the submitted CSRF token.
    """

    submitted_token = request.form.get(
        "csrf_token",
        ""
    )

    stored_token = session.get("_csrf_token", "")

    if (
        not submitted_token
        or not stored_token
        or not hmac.compare_digest(
            submitted_token,
            stored_token
        )
    ):
        abort(400, description="Invalid CSRF token.")


def login_required(view_function):
    """
    Restrict access to authenticated administrators.
    """

    @wraps(view_function)
    def wrapped_view(*args, **kwargs):

        administrator_id = session.get("administrator_id")

        if not administrator_id:
            return redirect(
                url_for(
                    "login",
                    next=request.path
                )
            )

        if not is_active_administrator(administrator_id):
            session.clear()
            flash(
                "Your administrator account is inactive. Please contact the system owner.",
                "danger"
            )
            return redirect(url_for("login"))

        return view_function(*args, **kwargs)

    return wrapped_view


def owner_required(view_function):
    """Allow only active full administrators to access a route."""

    @wraps(view_function)
    @login_required
    def wrapped_view(*args, **kwargs):
        administrator_id = session.get("administrator_id")
        connection = get_connection()

        try:
            account = connection.execute(
                """
                SELECT role
                FROM administrators
                WHERE id = ? AND is_active = 1
                """,
                (administrator_id,)
            ).fetchone()
        finally:
            connection.close()

        if account is None or account[0] != "OWNER":
            abort(403, description="Administrator privileges are required.")

        return view_function(*args, **kwargs)

    return wrapped_view


def is_active_administrator(administrator_id):
    """Confirm that the session administrator is still active."""

    if (
        not isinstance(administrator_id, int)
        or isinstance(administrator_id, bool)
        or administrator_id <= 0
    ):
        return False

    connection = get_connection()

    try:
        row = connection.execute(
            "SELECT 1 FROM administrators WHERE id = ? AND is_active = 1",
            (administrator_id,)
        ).fetchone()

        return row is not None

    finally:
        connection.close()


# ============================================================
# LOGIN AND LOGOUT ROUTES
# ============================================================

@app.context_processor
def inject_security_functions():
    is_owner = False
    current_role = None

    administrator_id = session.get("administrator_id")

    if administrator_id is not None:
        connection = get_connection()
        try:
            account = connection.execute(
                """
                SELECT role
                FROM administrators
                WHERE id = ? AND is_active = 1
                """,
                (administrator_id,)
            ).fetchone()

            if account:
                current_role = account[0]
                is_owner = current_role == "OWNER"
        finally:
            connection.close()

    return {
        "csrf_token": generate_csrf_token,
        "is_owner": is_owner,
        "current_role": current_role
    }


def first_administrator_exists():
    connection = get_connection()
    try:
        return connection.execute("""
            SELECT 1
            FROM administrators
            LIMIT 1
        """).fetchone() is not None
    finally:
        connection.close()


@app.route("/setup", methods=["GET", "POST"])
def initial_administrator_setup():

    # First-administrator registration is restricted to the local host.
    if request.remote_addr not in ("127.0.0.1", "::1"):
        abort(403)

    if first_administrator_exists():
        flash(
            "Initial registration is closed. Please sign in.",
            "info"
        )
        return redirect(url_for("login"))

    if request.method == "POST":
        validate_csrf_token()

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if password != confirm_password:
            flash("The passwords do not match.", "danger")
            return render_template(
                "initial_administrator_setup.html",
                csrf_token=generate_csrf_token
            )

        try:
            administrator = register_first_administrator(
                username,
                password,
                request.remote_addr
            )

            session.clear()
            session["administrator_id"] = administrator["administrator_id"]
            session["administrator_username"] = administrator["username"]
            session.permanent = True
            generate_csrf_token()

            log_authentication_event(
                administrator["username"],
                "LOGIN",
                True,
                administrator["administrator_id"]
            )

            flash(
                "Initial administrator account created successfully.",
                "success"
            )
            return redirect(url_for("dashboard"))

        except ValueError as error:
            flash(str(error), "danger")

    return render_template(
        "initial_administrator_setup.html",
        csrf_token=generate_csrf_token
    )


@app.route("/login", methods=["GET", "POST"])
def login():

    # Redirect administrators who are already logged in.
    if session.get("administrator_id"):
        return redirect(url_for("dashboard"))

    # Fresh installations must create their first administrator.
    if not first_administrator_exists():
        return redirect(url_for("initial_administrator_setup"))

    if request.method == "POST":

        validate_csrf_token()

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        connection = get_connection()

        try:
            cursor = connection.cursor()

            cursor.execute("""
                SELECT id, username, password_hash
                FROM administrators
                WHERE username = ? COLLATE NOCASE
                AND is_active = 1
            """, (username,))

            administrator = cursor.fetchone()

        finally:
            connection.close()

        # Verify the submitted credentials.
        if (
            administrator
            and check_password_hash(
                administrator[2],
                password
            )
        ):

            # Prevent session fixation.
            session.clear()

            session["administrator_id"] = administrator[0]
            session["administrator_username"] = administrator[1]
            session.permanent = True

            # Generate a fresh CSRF token.
            generate_csrf_token()

            log_authentication_event(
                administrator[1],
                "LOGIN",
                True,
                administrator[0]
            )

            flash("Login successful.", "success")

            return redirect(url_for("dashboard"))

        # Record unsuccessful login without storing the password.
        log_authentication_event(
            username if username else "Unknown",
            "LOGIN",
            False
        )

        flash(
            "Invalid username or password.",
            "danger"
        )

    return render_template(
        "login.html",
        csrf_token=generate_csrf_token
    )




@app.route("/administrator/invitations", methods=["GET", "POST"])
@owner_required
def administrator_invitations():
    """Allow active administrators to issue registration invitations."""

    invitation = None

    if request.method == "POST":
        validate_csrf_token()

        try:
            lifetime = int(request.form.get("lifetime_minutes", "10"))

            invitation = create_administrator_invitation(
                session["administrator_id"],
                lifetime_minutes=lifetime,
                source_ip=request.remote_addr
            )

            flash(
                "Administrator invitation created. "
                "Copy the token now; it will not be displayed again.",
                "success"
            )

        except (ValueError, TypeError) as error:
            flash(str(error), "danger")

    return render_template(
        "administrator_invitations.html",
        invitation=invitation,
        csrf_token=generate_csrf_token
    )


@app.route("/administrator/accounts", methods=["GET"])
@owner_required
def administrator_accounts():
    """Display administrator accounts to authenticated administrators."""

    connection = get_connection()

    try:
        accounts = connection.execute("""
            SELECT id, username, created_at, is_active, role
            FROM administrators
            ORDER BY created_at ASC, id ASC
        """).fetchall()
    finally:
        connection.close()

    return render_template(
        "administrator_accounts.html",
        accounts=accounts,
        current_administrator_id=session["administrator_id"],
        csrf_token=generate_csrf_token
    )


@app.route(
    "/administrator/accounts/<int:administrator_id>/deactivate",
    methods=["POST"]
)
@owner_required
def administrator_account_deactivate(administrator_id):
    """Deactivate another administrator with safeguards and auditing."""

    validate_csrf_token()

    try:
        result = deactivate_administrator(
            session["administrator_id"],
            administrator_id,
            source_ip=request.remote_addr
        )

        flash(
            "Administrator account "
            + result["username"]
            + " was deactivated.",
            "success"
        )

    except ValueError as error:
        flash(str(error), "danger")

    return redirect(url_for("administrator_accounts"))


@app.route(
    "/administrator/accounts/<int:administrator_id>/reactivate",
    methods=["POST"]
)
@owner_required
def administrator_account_reactivate(administrator_id):
    """Reactivate an inactive administrator with CSRF and audit controls."""

    validate_csrf_token()

    try:
        result = reactivate_administrator(
            session["administrator_id"],
            administrator_id,
            source_ip=request.remote_addr
        )
        flash(
            "Administrator account " + result["username"] + " was reactivated.",
            "success"
        )
    except ValueError as error:
        flash(str(error), "danger")

    return redirect(url_for("administrator_accounts"))


@app.route("/administrator/register", methods=["GET", "POST"])
def administrator_register():
    """Register a read-only Viewer using a valid one-time invitation."""

    if session.get("administrator_id"):
        if is_active_administrator(session["administrator_id"]):
            return redirect(url_for("dashboard"))
        session.clear()

    if request.method == "POST":
        validate_csrf_token()

        invitation_token = request.form.get("invitation_token", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if password != confirm_password:
            flash("The passwords do not match.", "danger")
        else:
            try:
                registered = register_administrator(
                    invitation_token,
                    username,
                    password,
                    source_ip=request.remote_addr
                )

                flash(
                    "Viewer account created successfully. You can now sign in.",
                    "success"
                )
                return redirect(url_for("login"))

            except ValueError as error:
                flash(str(error), "danger")

    return render_template(
        "administrator_register.html",
        csrf_token=generate_csrf_token
    )


@app.route("/logout", methods=["POST"])
@login_required
def logout():

    validate_csrf_token()

    administrator_id = session.get(
        "administrator_id"
    )

    username = session.get(
        "administrator_username",
        "Unknown"
    )

    log_authentication_event(
        username,
        "LOGOUT",
        True,
        administrator_id
    )

    session.clear()

    return redirect(url_for("login"))

# ============================================================
# DATABASE FUNCTIONS
# ============================================================

def get_devices():
    """
    Get all known devices from the devices table.
    """
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            ip_address,
            mac_address,
            hostname,
            status,
            first_seen,
            last_seen
        FROM devices
        ORDER BY last_seen DESC
    """)

    devices = cursor.fetchall()

    connection.close()

    return devices


def get_security_events():
    """
    Get all recorded security events including
    investigation and resolution information.
    """
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            event_type,
            ip_address,
            mac_address,
            timestamp,
            severity,
            description,
            status,
            classification,
            investigation_notes,
            resolution_notes,
            investigated_at,
            resolved_at
        FROM security_events
        ORDER BY timestamp DESC
    """)

    events = cursor.fetchall()

    connection.close()

    return events


def get_security_event(event_id):
    """
    Get one specific security event.
    """
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            event_type,
            ip_address,
            mac_address,
            timestamp,
            severity,
            description,
            status,
            classification,
            investigation_notes,
            resolution_notes,
            investigated_at,
            resolved_at
        FROM security_events
        WHERE id = ?
    """, (event_id,))

    event = cursor.fetchone()

    connection.close()

    return event


def get_device_by_mac(mac_address):
    """
    Find a device using its MAC address.
    """
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            ip_address,
            mac_address,
            hostname,
            status,
            first_seen,
            last_seen
        FROM devices
        WHERE UPPER(TRIM(mac_address))
              = UPPER(TRIM(?))
    """, (mac_address,))

    device = cursor.fetchone()

    connection.close()

    return device


def get_device_observations(mac_address):
    """
    Get the observation history of a specific device.
    """
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            ip_address,
            mac_address,
            hostname,
            observed_at,
            hostname_source
        FROM device_observations
        WHERE UPPER(TRIM(mac_address))
              = UPPER(TRIM(?))
        ORDER BY observed_at DESC
    """, (mac_address,))

    observations = cursor.fetchall()

    connection.close()

    return observations


def get_observations():
    """
    Get all forensic device observations.
    """
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            o.id,
            o.ip_address,
            o.mac_address,
            o.hostname,
            o.observed_at,
            COALESCE(d.status, 'Unknown')
        FROM device_observations o
        LEFT JOIN devices d
            ON UPPER(TRIM(o.mac_address))
             = UPPER(TRIM(d.mac_address))
        ORDER BY o.observed_at DESC
    """)

    observations = cursor.fetchall()

    connection.close()

    return observations


def get_last_observation_time():
    """
    Get the timestamp of the most recent network observation.
    """
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT MAX(observed_at)
        FROM device_observations
    """)

    result = cursor.fetchone()

    connection.close()

    if result and result[0]:
        return result[0]

    return None


def get_current_devices():
    """
    Get devices detected during the most recent network scan.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT MAX(observed_at)
        FROM device_observations
    """)

    result = cursor.fetchone()

    latest_scan = result[0] if result else None

    if not latest_scan:
        connection.close()
        return []

    cursor.execute("""
        SELECT
            o.ip_address,
            o.mac_address,
            o.hostname,
            d.status,
            o.observed_at
        FROM device_observations o
        LEFT JOIN devices d
            ON UPPER(TRIM(o.mac_address))
             = UPPER(TRIM(d.mac_address))
        WHERE o.observed_at = ?
        ORDER BY o.ip_address
    """, (latest_scan,))

    current_devices = cursor.fetchall()

    connection.close()

    # Enrich observations with offline MAC analysis.
    # Existing tuple positions 0-4 remain unchanged.
    from monitor.mac_analysis import analyze_mac_address

    enriched_devices = []

    for device in current_devices:
        try:
            analysis = analyze_mac_address(device[1])
            enriched_devices.append(
                tuple(device) + (
                    analysis["vendor"],
                    analysis["address_type"],
                    analysis["mac_assessment"],
                )
            )
        except (ValueError, KeyError):
            enriched_devices.append(
                tuple(device) + (
                    "Unavailable",
                    "Unclassified",
                    "MAC analysis could not be completed.",
                )
            )

    return enriched_devices

# ============================================================
# DASHBOARD STATISTICS
# ============================================================

def get_dashboard_statistics():
    connection = get_connection()
    cursor = connection.cursor()

    # Total known devices
    cursor.execute("""
        SELECT COUNT(*)
        FROM devices
    """)
    total_known_devices = cursor.fetchone()[0]

    # Authorized devices
    cursor.execute("""
        SELECT COUNT(*)
        FROM authorized_devices
        WHERE status = 'Authorized'
    """)
    total_authorized_devices = cursor.fetchone()[0]

    # Potentially unauthorized devices
    cursor.execute("""
        SELECT COUNT(*)
        FROM devices
        WHERE status = 'Potentially Unauthorized'
    """)
    total_potentially_unauthorized = cursor.fetchone()[0]

    # Total security events
    cursor.execute("""
        SELECT COUNT(*)
        FROM security_events
    """)
    total_security_events = cursor.fetchone()[0]

    # Event status statistics
    cursor.execute("""
        SELECT status, COUNT(*)
        FROM security_events
        GROUP BY status
    """)
    status_rows = cursor.fetchall()

    status_statistics = {
        "Open": 0,
        "Under Investigation": 0,
        "Resolved": 0
    }

    for status, count in status_rows:
        if status in status_statistics:
            status_statistics[status] = count

    # Event classification statistics
    cursor.execute("""
        SELECT classification, COUNT(*)
        FROM security_events
        GROUP BY classification
    """)
    classification_rows = cursor.fetchall()

    classification_statistics = {
        "Unclassified": 0,
        "Confirmed Unauthorized": 0,
        "False Positive": 0,
        "Controlled Test": 0
    }

    for classification, count in classification_rows:
        if classification in classification_statistics:
            classification_statistics[classification] = count

    # Event severity statistics
    cursor.execute("""
        SELECT severity, COUNT(*)
        FROM security_events
        GROUP BY severity
    """)
    severity_rows = cursor.fetchall()

    severity_statistics = {
        "Low": 0,
        "Medium": 0,
        "High": 0,
        "Critical": 0
    }

    for severity, count in severity_rows:
        if severity in severity_statistics:
            severity_statistics[severity] = count

    connection.close()

    return {
        "total_known_devices": total_known_devices,
        "total_authorized_devices": total_authorized_devices,
        "total_potentially_unauthorized": total_potentially_unauthorized,
        "total_security_events": total_security_events,

        "open_events": status_statistics["Open"],
        "investigating_events": status_statistics["Under Investigation"],
        "resolved_events": status_statistics["Resolved"],

        "classification_statistics": classification_statistics,
        "severity_statistics": severity_statistics
    }


def get_dashboard_activity():
    """Return EAT event trends for two seven-day periods and recent admin activity."""
    connection = get_connection()

    try:
        cursor = connection.cursor()

        today = datetime.now(EAT).date()

        current_dates = [
            today - timedelta(days=offset)
            for offset in range(6, -1, -1)
        ]

        previous_dates = [
            today - timedelta(days=offset)
            for offset in range(13, 6, -1)
        ]

        current_counts = {day: 0 for day in current_dates}
        previous_counts = {day: 0 for day in previous_dates}

        cursor.execute("""
            SELECT timestamp
            FROM security_events
            WHERE timestamp IS NOT NULL
        """)

        for (stored_timestamp,) in cursor.fetchall():
            try:
                parsed = datetime.fromisoformat(
                    str(stored_timestamp).strip().replace("Z", "+00:00")
                )

                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=EAT)

                event_date = parsed.astimezone(EAT).date()

                if event_date in current_counts:
                    current_counts[event_date] += 1
                elif event_date in previous_counts:
                    previous_counts[event_date] += 1

            except (TypeError, ValueError, OverflowError):
                continue

        current_values = [
            current_counts[day] for day in current_dates
        ]

        previous_values = [
            previous_counts[day] for day in previous_dates
        ]

        current_total = sum(current_values)
        previous_total = sum(previous_values)

        if previous_total == 0:
            percentage_change = 0.0 if current_total == 0 else None
            comparison_status = (
                "No change" if current_total == 0 else "New activity"
            )
        else:
            percentage_change = round(
                ((current_total - previous_total) / previous_total) * 100,
                1
            )

            if current_total > previous_total:
                comparison_status = "Increase"
            elif current_total < previous_total:
                comparison_status = "Decrease"
            else:
                comparison_status = "No change"

        cursor.execute("""
            SELECT
                username,
                action,
                success,
                timestamp,
                source_ip
            FROM authentication_audit
            ORDER BY timestamp DESC, id DESC
            LIMIT 8
        """)

        recent_admin_activity = cursor.fetchall()

        return {
            "event_trend_labels": [
                day.strftime("%d %b") for day in current_dates
            ],
            "event_trend_values": current_values,
            "previous_event_trend_values": previous_values,
            "current_event_total": current_total,
            "previous_event_total": previous_total,
            "event_percentage_change": percentage_change,
            "event_comparison_status": comparison_status,
            "recent_admin_activity": recent_admin_activity,
        }

    finally:
        connection.close()


# ============================================================
# DASHBOARD
# ============================================================

@app.route("/")
@login_required
def dashboard():

    devices = get_devices()

    current_devices = get_current_devices()

    events = get_security_events()

    # --------------------------------------------------------
    # Archived device rediscovery alerts
    # --------------------------------------------------------

    archived_device_alerts = [
        event for event in events
        if event[1] == "Archived Device Rediscovered"
        and event[7] != "Resolved"
    ]

    # --------------------------------------------------------
    # Dashboard statistics
    # --------------------------------------------------------

    statistics = get_dashboard_statistics()

    activity_data = get_dashboard_activity()

    # --------------------------------------------------------
    # Current device statistics
    # --------------------------------------------------------

    total_known_devices = len(devices)

    current_detected = len(current_devices)

    current_authorized = sum(
        1
        for device in current_devices
        if device[3] == "Authorized"
    )

    current_unauthorized = sum(
        1
        for device in current_devices
        if device[3] == "Potentially Unauthorized"
    )

    # --------------------------------------------------------
    # Last scan
    # --------------------------------------------------------

    # --------------------------------------------------------
    # Recent network scan history
    # --------------------------------------------------------

    scan_history_connection = get_connection()

    try:
        scan_history = scan_history_connection.execute("""
            SELECT
                id,
                source,
                status,
                started_at,
                finished_at,
                devices_observed,
                error_message
            FROM scan_runs
            ORDER BY started_at DESC, id DESC
            LIMIT 10
        """).fetchall()

    finally:
        scan_history_connection.close()

    scheduler_config = get_scheduler_settings()

    last_scan = get_last_observation_time()

    scan_count = request.args.get("scan_count")
    scan_status = request.args.get("scan_status")

    # --------------------------------------------------------
    # Render dashboard
    # --------------------------------------------------------

    return render_template(
        "dashboard.html",

        devices=devices,

        current_devices=current_devices,

        events=events,

        archived_device_alerts=archived_device_alerts,

        statistics=statistics,

        # Existing dashboard values
        total_known_devices=total_known_devices,

        current_detected=current_detected,

        current_authorized=current_authorized,

        current_unauthorized=current_unauthorized,

        total_events=len(events),

        last_scan=last_scan,

        scan_count=scan_count,

        scan_status=scan_status,
        scan_history=scan_history,
        scheduler_config=scheduler_config,
        scheduler_intervals=ALLOWED_INTERVALS,


        # New event statistics
        total_security_events=statistics[
            "total_security_events"
        ],

        open_events=statistics[
            "open_events"
        ],

        investigating_events=statistics[
            "investigating_events"
        ],

        resolved_events=statistics[
            "resolved_events"
        ],

        classification_statistics=statistics[
            "classification_statistics"
        ],
        severity_statistics=statistics["severity_statistics"],

        event_trend_labels=activity_data["event_trend_labels"],
        event_trend_values=activity_data["event_trend_values"],
        previous_event_trend_values=activity_data["previous_event_trend_values"],
        current_event_total=activity_data["current_event_total"],
        previous_event_total=activity_data["previous_event_total"],
        event_percentage_change=activity_data["event_percentage_change"],
        event_comparison_status=activity_data["event_comparison_status"],
        recent_admin_activity=activity_data["recent_admin_activity"]
    )

# ============================================================
# ============================================================
def launch_scheduler_service():
    """Launch the scheduler as a detached process if it is not already active."""
    import subprocess
    import sys

    project_root = Path(__file__).resolve().parent
    command = [
        sys.executable,
        "-m",
        "monitor.scheduler_service",
    ]

    try:
        if os.name == "nt":
            flags = (
                getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                | getattr(subprocess, "DETACHED_PROCESS", 0)
            )
            subprocess.Popen(
                command,
                cwd=str(project_root),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
                close_fds=True,
            )
        else:
            subprocess.Popen(
                command,
                cwd=str(project_root),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
        return True, None
    except OSError as error:
        return False, str(error)


# RECURRING SCAN SCHEDULER SETTINGS
# ============================================================

@app.route("/scheduler/settings", methods=["POST"])
@owner_required
def update_recurring_scan_settings():
    validate_csrf_token()

    enabled = request.form.get("enabled") == "1"

    try:
        interval_minutes = int(request.form.get("interval_minutes", "15"))
        save_scheduler_settings(
            enabled,
            interval_minutes,
            session["administrator_id"],
        )
        if enabled:
            launched, launch_error = launch_scheduler_service()
            if launched:
                flash(
                    "Recurring scan settings saved. "
                    "The scheduler service is being started.",
                    "success",
                )
            else:
                flash(
                    "Settings were saved, but the scheduler could not "
                    f"be launched: {launch_error}",
                    "error",
                )
        else:
            flash(
                "Recurring scans disabled. The scheduler will stop "
                "scheduling new scans.",
                "success",
            )
    except (ValueError, TypeError) as error:
        flash(str(error), "error")

    return redirect(url_for("dashboard"))


# NETWORK SCANNING
# ============================================================

@app.route("/scan", methods=["POST"])
@owner_required
def scan_network():

    validate_csrf_token()

    scan_run_id = None

    print()
    print("=" * 60)
    print("STARTING NETWORK SCAN")
    print("=" * 60)

    try:
        scan_run_id = start_scan_run(
            source="manual",
            initiated_by=session["administrator_id"]
        )

        detected_devices = detect_devices(scan_run_id=scan_run_id)
        device_count = len(detected_devices)

        finish_scan_run(
            scan_run_id,
            status="success",
            devices_observed=device_count
        )

        print(
            f"SCAN COMPLETED: "
            f"{device_count} device(s) detected."
        )

        scan_status = "success"

    except Exception as error:

        app.logger.exception(
            "Manual network scan failed."
        )

        if scan_run_id is not None:
            try:
                finish_scan_run(
                    scan_run_id,
                    status="failed",
                    error_message=(
                        f"{type(error).__name__}: "
                        "Manual scan execution failed."
                    )
                )
            except Exception:
                app.logger.exception(
                    "Could not finalize failed manual scan history."
                )

        scan_status = "failed"
        device_count = None

        print("NETWORK SCAN FAILED.")
        print("See application logs for technical details.")

    print("=" * 60)
    print()

    redirect_arguments = {
        "scan_status": scan_status
    }

    if scan_status == "success":
        redirect_arguments["scan_count"] = device_count

    return redirect(
        url_for("dashboard", **redirect_arguments)
    )


# ============================================================
# FORENSIC TIMELINE
# ============================================================

@app.route("/timeline")
@login_required
def forensic_timeline():

    observations = get_observations()

    return render_template(
        "timeline.html",

        observations=observations,

        total_observations=len(observations)
    )

# ============================================================
# READ-ONLY FORENSIC METADATA CORRELATION
# ============================================================

def get_metadata_correlation(mac_address, observations):
    """Compare network observations with historical authenticated metadata."""
    connection = get_connection()
    try:
        related_observations = connection.execute("""
            SELECT
                id,
                ip_address,
                mac_address,
                hostname,
                observed_at,
                hostname_source
            FROM device_observations
            ORDER BY observed_at DESC, id DESC
            LIMIT 1000
        """).fetchall()

        authenticated_history = connection.execute("""
            SELECT
                h.identity_id,
                i.device_name,
                h.ip_address,
                h.mac_address,
                h.hostname,
                h.verified_at,
                i.status
            FROM device_connection_history AS h
            JOIN device_identities AS i
              ON i.identity_id = h.identity_id
            ORDER BY h.verified_at DESC, h.id DESC
            LIMIT 500
        """).fetchall()
    finally:
        connection.close()

    return analyze_metadata_correlations(
        mac_address,
        observations,
        related_observations=related_observations,
        authenticated_history=authenticated_history,
    )


# ============================================================
# FORENSIC REPORT GENERATION
# ============================================================

@app.route("/event/<int:event_id>/report")
@login_required
def generate_event_report(event_id):

    event = get_security_event(event_id)

    if event is None:
        return "Security event not found.", 404

    mac_address = event[3]

    device = get_device_by_mac(mac_address)

    observations = get_device_observations(mac_address)

    connection = get_connection()
    try:
        integrity_results = {
            "chain": verify_chain(connection),
            "database": verify_database_records(connection),
        }
        latest = connection.execute("""
            SELECT record_hash
            FROM evidence_chain
            ORDER BY id DESC
            LIMIT 1
        """).fetchone()
        integrity_results["latest_hash"] = latest[0] if latest else None
    finally:
        connection.close()

    report_path = generate_forensic_report(
        event,
        device,
        observations,
        integrity=integrity_results,
        metadata_correlation=get_metadata_correlation(
            mac_address, observations
        )
    )

    return send_file(
        report_path,
        as_attachment=True,
        download_name=report_path.name,
        mimetype="application/pdf"
    )

# ============================================================
# SECURITY EVENT INVESTIGATION
# ============================================================

@app.route("/event/<int:event_id>")
@login_required
def event_investigation(event_id):

    event = get_security_event(event_id)

    if event is None:

        return "Security event not found.", 404

    mac_address = event[3]

    device = get_device_by_mac(mac_address)

    device_archive_status = get_device_archive_status(mac_address)

    observations = get_device_observations(mac_address)
    metadata_correlation = get_metadata_correlation(
        mac_address, observations
    )

    return render_template(
        "event_investigation.html",

        event=event,

        device=device,

        device_archive_status=device_archive_status,

        observations=observations,

        observation_count=len(observations),

        metadata_correlation=metadata_correlation
    )


# ============================================================
# SECURITY EVENT MANAGEMENT
# ============================================================

@app.route("/event/<int:event_id>/update", methods=["POST"])
@owner_required
def update_security_event(event_id):

    validate_csrf_token()

    # --------------------------------------------------------
    # Allowed values
    # --------------------------------------------------------

    allowed_statuses = {
        "Open",
        "Under Investigation",
        "Resolved"
    }

    allowed_classifications = {
        "Unclassified",
        "Confirmed Unauthorized",
        "False Positive",
        "Controlled Test"
    }

    # --------------------------------------------------------
    # Get submitted values
    # --------------------------------------------------------

    status = request.form.get(
        "status",
        "Open"
    ).strip()

    classification = request.form.get(
        "classification",
        "Unclassified"
    ).strip()

    investigation_notes = request.form.get(
        "investigation_notes",
        ""
    ).strip()

    resolution_notes = request.form.get(
        "resolution_notes",
        ""
    ).strip()

    # --------------------------------------------------------
    # Validate status
    # --------------------------------------------------------

    if status not in allowed_statuses:
        return "Invalid event status.", 400

    # --------------------------------------------------------
    # Validate classification
    # --------------------------------------------------------

    if classification not in allowed_classifications:
        return "Invalid event classification.", 400

    # --------------------------------------------------------
    # Open database
    # --------------------------------------------------------

    connection = get_connection()

    try:
        cursor = connection.cursor()

        # --------------------------------------------------------
        # Confirm event exists
        # --------------------------------------------------------

        cursor.execute("""
            SELECT
                id,
                investigated_at,
                resolved_at,
                status,
                classification
            FROM security_events
            WHERE id = ?
        """, (event_id,))

        existing_event = cursor.fetchone()

        if existing_event is None:


            return "Security event not found.", 404

        current_investigated_at = existing_event[1]
        current_resolved_at = existing_event[2]
        old_status = existing_event[3]
        old_classification = existing_event[4]

        # --------------------------------------------------------
        # Current timestamp
        # --------------------------------------------------------

        current_time = utc_timestamp()

        investigated_at = current_investigated_at
        resolved_at = current_resolved_at

        # --------------------------------------------------------
        # Under Investigation
        # --------------------------------------------------------

        if status == "Under Investigation":

            if not investigated_at:
                investigated_at = current_time

            resolved_at = None

        # --------------------------------------------------------
        # Resolved
        # --------------------------------------------------------

        elif status == "Resolved":

            if not investigated_at:
                investigated_at = current_time

            if not resolved_at:
                resolved_at = current_time

        # --------------------------------------------------------
        # Open
        # --------------------------------------------------------

        elif status == "Open":

            resolved_at = None

        # --------------------------------------------------------
        # Update security event
        # --------------------------------------------------------

        cursor.execute("""
            UPDATE security_events
            SET
                status = ?,
                classification = ?,
                investigation_notes = ?,
                resolution_notes = ?,
                investigated_at = ?,
                resolved_at = ?
            WHERE id = ?
        """, (
            status,
            classification,
            investigation_notes,
            resolution_notes,
            investigated_at,
            resolved_at,
            event_id
        ))

        investigation_history_timestamp = utc_timestamp()

        cursor.execute("""
            INSERT INTO security_event_investigation_history (
                event_id,
                administrator_id,
                administrator_username,
                old_status,
                new_status,
                old_classification,
                new_classification,
                investigation_notes,
                resolution_notes,
                timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event_id,
            session.get("administrator_id"),
            session.get("administrator_username", "Unknown"),
            old_status,
            status,
            old_classification,
            classification,
            investigation_notes,
            resolution_notes,
            investigation_history_timestamp,
        ))

        history_id = cursor.lastrowid

        from security.evidence_chain import append_chain_record

        append_chain_record(
            cursor,
            "SECURITY_EVENT_INVESTIGATION",
            history_id,
            {
                "event_id": event_id,
                "administrator_id": session.get("administrator_id"),
                "administrator_username": session.get(
                    "administrator_username", "Unknown"
                ),
                "old_status": old_status,
                "new_status": status,
                "old_classification": old_classification,
                "new_classification": classification,
                "investigation_notes": investigation_notes,
                "resolution_notes": resolution_notes,
            },
            investigation_history_timestamp,
        )

        connection.commit()
        connection.close()

        # --------------------------------------------------------
        # Return to event page with success message
        # --------------------------------------------------------

        return redirect(
            url_for(
                "event_investigation",
                event_id=event_id,
                updated="success"
            )
        )

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# DEVICE MANAGEMENT
# ============================================================

@app.route("/devices")
@login_required
def device_management():

    connection = get_connection()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            SELECT
                d.id,
                d.ip_address,
                d.mac_address,
                d.hostname,
                d.status,
                d.first_seen,
                d.last_seen,
                d.is_archived,
                d.archived_at,
                COALESCE(a.device_name, ''),
                COALESCE(a.owner_type, ''),
                COALESCE(a.status, 'Not Authorized')
            FROM devices d
            LEFT JOIN authorized_devices a
                ON UPPER(TRIM(d.mac_address)) =
                   UPPER(TRIM(a.mac_address))
            ORDER BY d.is_archived ASC, d.last_seen DESC
        """)

        devices = cursor.fetchall()

        # Retrieve every registered authorization, including
        # devices that have not yet been discovered.
        cursor.execute("""
            SELECT
                a.mac_address,
                a.device_name,
                a.owner_type,
                a.status,
                a.authorized_at,
                a.authorized_by,
                a.deactivated_at,
                a.deactivated_by,
                d.id,
                d.ip_address,
                d.status,
                d.is_archived,
                d.last_seen
            FROM authorized_devices a
            LEFT JOIN devices d
                ON UPPER(TRIM(a.mac_address)) =
                   UPPER(TRIM(d.mac_address))
            ORDER BY a.device_name COLLATE NOCASE
        """)

        authorized_registry = cursor.fetchall()

        cursor.execute("""
            SELECT
                mac_address,
                action,
                administrator_username,
                details,
                timestamp
            FROM device_management_audit
            ORDER BY id DESC
            LIMIT 100
        """)

        audit_entries = cursor.fetchall()

    finally:
        connection.close()

    return render_template(
        "devices.html",
        devices=devices,
        authorized_registry=authorized_registry,
        audit_entries=audit_entries
    )



@app.route("/device-management/audit", methods=["GET"])
@login_required
def device_management_audit_viewer():
    """Display searchable, read-only device-management audit history."""

    search_term = request.args.get("q", "").strip()[:100]
    selected_action = request.args.get("action", "").strip()

    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1

    audit_data = get_device_management_audit(
        search_term=search_term,
        action=selected_action,
        page=page,
        per_page=50
    )

    return render_template(
        "device_management_audit.html",
        audit_data=audit_data,
        search_term=search_term
    )


@app.route("/device-management/audit/export", methods=["GET"])
@login_required
def export_device_management_audit():
    """Export all matching device-management audit records with integrity metadata."""

    search_term = request.args.get("q", "").strip()[:100]
    selected_action = request.args.get("action", "").strip()[:100]

    # Retrieve every matching record using the existing tested pagination helper.
    first_page = get_device_management_audit(
        search_term=search_term,
        action=selected_action,
        page=1,
        per_page=100
    )

    records = list(first_page["records"])
    total_pages = first_page["total_pages"]

    for page_number in range(2, total_pages + 1):
        page_data = get_device_management_audit(
            search_term=search_term,
            action=first_page["selected_action"],
            page=page_number,
            per_page=100
        )
        records.extend(page_data["records"])

    export_time = datetime.now(timezone.utc).isoformat(timespec="seconds")

    csv_buffer = io.StringIO(newline="")
    writer = csv.writer(csv_buffer)

    writer.writerow([
        "Audit ID",
        "Device ID",
        "MAC Address",
        "Action",
        "Administrator ID",
        "Administrator Username",
        "Details",
        "Timestamp (EAT)"
    ])

    for record in records:
        display_record = list(record)
        if len(display_record) >= 8:
            display_record[7] = format_eat(display_record[7])
        writer.writerow(display_record)

    csv_bytes = csv_buffer.getvalue().encode("utf-8-sig")
    csv_hash = hashlib.sha256(csv_bytes).hexdigest()

    manifest = (
        "DEVICE MANAGEMENT AUDIT EXPORT\n"
        "===============================\n"
        f"Generated (EAT): {format_eat(export_time)}\n"
        f"Search filter: {search_term or 'None'}\n"
        f"Action filter: {first_page['selected_action'] or 'None'}\n"
        f"Records exported: {len(records)}\n"
        f"CSV filename: device_management_audit.csv\n"
        f"CSV SHA-256: {csv_hash}\n"
        "\n"
        "This export is a read-only snapshot of matching audit records.\n"
        "The SHA-256 value verifies the integrity of the CSV file.\n"
        "It does not independently prove the authenticity of the source records.\n"
    )

    package_buffer = io.BytesIO()

    with zipfile.ZipFile(
        package_buffer,
        mode="w",
        compression=zipfile.ZIP_DEFLATED
    ) as archive:
        archive.writestr("device_management_audit.csv", csv_bytes)
        archive.writestr("export_manifest.txt", manifest)

    package_buffer.seek(0)

    filename = (
        "device_management_audit_"
        + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        + ".zip"
    )

    response = send_file(
        package_buffer,
        mimetype="application/zip",
        as_attachment=True,
        download_name=filename
    )
    response.headers["X-Audit-CSV-SHA256"] = csv_hash
    response.headers["Cache-Control"] = "no-store"

    return response



@app.route("/device-management/audit/export/pdf", methods=["GET"])
@login_required
def export_device_management_audit_pdf():
    """Download all matching audit records as a PDF report."""

    search_term = request.args.get("q", "").strip()[:100]
    selected_action = request.args.get("action", "").strip()[:100]

    first_page = get_device_management_audit(
        search_term=search_term,
        action=selected_action,
        page=1,
        per_page=100
    )

    records = list(first_page["records"])

    for page_number in range(2, first_page["total_pages"] + 1):
        page_data = get_device_management_audit(
            search_term=search_term,
            action=first_page["selected_action"],
            page=page_number,
            per_page=100
        )
        records.extend(page_data["records"])

    generated_at = datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )

    pdf_buffer = generate_device_management_audit_pdf(
        records=records,
        search_term=search_term,
        selected_action=first_page["selected_action"],
        generated_at=generated_at
    )

    pdf_bytes = pdf_buffer.getvalue()
    pdf_hash = hashlib.sha256(pdf_bytes).hexdigest()
    pdf_buffer.seek(0)

    filename = (
        "device_management_audit_"
        + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        + ".pdf"
    )

    response = send_file(
        pdf_buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename
    )

    response.headers["X-Audit-PDF-SHA256"] = pdf_hash
    response.headers["Cache-Control"] = "no-store"

    return response


@app.route("/devices/authorize", methods=["POST"])
@owner_required
def authorize_device_route():

    validate_csrf_token()

    mac_address = request.form.get("mac_address", "").strip()
    device_name = request.form.get("device_name", "").strip()

    if not mac_address or not device_name:
        flash("MAC address and device name are required.", "error")
        return redirect(url_for("device_management"))

    if len(device_name) > 100:
        flash("Device name must not exceed 100 characters.", "error")
        return redirect(url_for("device_management"))

    try:
        owner_type = request.form.get("owner_type", "School").strip()

        result = authorize_device(
            mac_address,
            device_name,
            session["administrator_id"],
            session["administrator_username"],
            owner_type=owner_type,
        )

        if result:
            flash("Device authorized successfully.", "success")
        else:
            flash("Device is already authorized or was not found.", "warning")

    except ValueError as error:
        flash(str(error), "error")

    return redirect(url_for("device_management"))


@app.route("/devices/deactivate", methods=["POST"])
@owner_required
def deactivate_device_route():

    validate_csrf_token()

    mac_address = request.form.get("mac_address", "").strip()

    if not mac_address:
        flash("MAC address is required.", "error")
        return redirect(url_for("device_management"))

    try:
        result = deactivate_device_authorization(
            mac_address,
            session["administrator_id"],
            session["administrator_username"]
        )

        if result:
            flash("Device authorization deactivated.", "success")
        else:
            flash("No active authorization was found.", "warning")

    except ValueError as error:
        flash(str(error), "error")

    return redirect(url_for("device_management"))


@app.route("/devices/archive", methods=["POST"])
@owner_required
def archive_device_route():

    validate_csrf_token()

    mac_address = request.form.get("mac_address", "").strip()

    if not mac_address:
        flash("MAC address is required.", "error")
        return redirect(url_for("device_management"))

    try:
        result = archive_device(
            mac_address,
            session["administrator_id"],
            session["administrator_username"]
        )

        if result:
            flash("Device archived. Historical records were preserved.", "success")
        else:
            flash("Device was not found or is already archived.", "warning")

    except ValueError as error:
        flash(str(error), "error")

    return redirect(url_for("device_management"))


@app.route("/devices/restore", methods=["POST"])
@owner_required
def restore_device_route():

    validate_csrf_token()

    mac_address = request.form.get("mac_address", "").strip()
    review_notes = request.form.get("review_notes", "").strip()
    submitted_event_id = request.form.get("event_id", "").strip()

    if not mac_address:
        flash("MAC address is required.", "error")
        return redirect(url_for("device_management"))

    if len(review_notes) < 10:
        flash(
            "Please provide a meaningful restoration justification "
            "of at least 10 characters.",
            "error"
        )
        return redirect(url_for("device_management"))

    if len(review_notes) > 2000:
        flash("Restoration justification cannot exceed 2000 characters.", "error")
        return redirect(url_for("device_management"))

    event_id = None

    if submitted_event_id:
        try:
            event_id = int(submitted_event_id)
        except ValueError:
            flash("Invalid security event reference.", "error")
            return redirect(url_for("device_management"))

        related_event = get_security_event(event_id)

        if (
            related_event is None
            or related_event[3].upper().strip() != mac_address.upper().strip()
        ):
            flash(
                "The referenced security event does not belong to this device.",
                "error"
            )
            return redirect(url_for("device_management"))

    try:
        result = restore_device(
            mac_address,
            session["administrator_id"],
            session["administrator_username"],
            review_notes
        )

        if result:
            flash(
                "Device restored. The restoration justification "
                "has been recorded in the management audit.",
                "success"
            )
        else:
            flash("Device was not found or is not archived.", "warning")

    except ValueError as error:
        flash(str(error), "error")
        result = False

    if result and event_id is not None:
        return redirect(
            url_for("event_investigation", event_id=event_id)
        )

    return redirect(url_for("device_management"))



# ============================================================
# CRYPTOGRAPHIC DEVICE ENROLLMENT
# ============================================================

def get_pending_device_identities():
    """Return pending cryptographic identities for administrator review."""

    connection = get_connection()

    try:
        return connection.execute("""
            SELECT
                identity_id,
                device_name,
                key_fingerprint,
                created_at,
                status
            FROM device_identities
            WHERE status = 'PENDING'
            ORDER BY created_at ASC
        """).fetchall()

    finally:
        connection.close()


def get_device_identity_history():
    """Return read-only identity, MAC identifier and authentication history."""

    connection = get_connection()

    try:
        identities = connection.execute("""
            SELECT
                identity_id,
                device_name,
                key_fingerprint,
                status,
                created_at,
                last_verified_at
            FROM device_identities
            ORDER BY created_at DESC
        """).fetchall()

        mac_identifiers = connection.execute("""
            SELECT
                identity_id,
                identifier_value,
                first_seen,
                last_seen
            FROM device_identifiers
            WHERE identifier_type = 'MAC'
            ORDER BY identity_id, first_seen ASC
        """).fetchall()

        authentication_history = connection.execute("""
            SELECT
                id,
                identity_id,
                ip_address,
                mac_address,
                hostname,
                verified_at
            FROM device_connection_history
            ORDER BY verified_at DESC, id DESC
            LIMIT 200
        """).fetchall()

        return identities, mac_identifiers, authentication_history

    finally:
        connection.close()


@app.route(
    "/device-identities/enrollment",
    methods=["GET", "POST"]
)
@owner_required
def device_identity_enrollment():

    administrator_id = session.get("administrator_id")

    if not is_active_administrator(administrator_id):
        session.clear()
        flash(
            "Your administrator account is inactive. Please contact an administrator.",
            "error"
        )
        return redirect(url_for("login"))

    invitation = None
    enrollment_code = None
    enrollment_code_expiry = None

    if request.method == "POST":
        validate_csrf_token()

        action = request.form.get("action", "create_token")
        submitted_lifetime = request.form.get(
            "lifetime_minutes",
            "10"
        )

        allowed_lifetimes = {"5", "10", "15", "30"}

        if submitted_lifetime not in allowed_lifetimes:
            flash("Select a valid enrollment lifetime.", "error")

        elif action == "create_code":
            try:
                result = create_enrollment_code(
                    administrator_id,
                    int(submitted_lifetime)
                )
                enrollment_code = result["code"]
                enrollment_code_expiry = result["expires_at"]

            except ValueError as error:
                flash(str(error), "error")

            except Exception:
                flash(
                    "The numeric enrollment code could not be created.",
                    "error"
                )

        elif action == "create_token":
            try:
                invitation = create_enrollment_invitation(
                    administrator_id,
                    int(submitted_lifetime)
                )

            except ValueError as error:
                flash(str(error), "error")

            except Exception:
                flash(
                    "The enrollment invitation could not be created.",
                    "error"
                )

        else:
            flash("Invalid enrollment action.", "error")

    pending_identities = get_pending_device_identities()

    (
        registered_identities,
        identity_mac_history,
        authentication_history
    ) = get_device_identity_history()

    response = app.make_response(render_template(
        "device_enrollment.html",
        pending_identities=pending_identities,
        registered_identities=registered_identities,
        identity_mac_history=identity_mac_history,
        authentication_history=authentication_history,
        invitation=invitation,
        enrollment_code=enrollment_code,
        enrollment_code_expiry=enrollment_code_expiry
    ))

    # Protect the one-time invitation token displayed in this response.
    response.headers["Cache-Control"] = (
        "no-store, no-cache, must-revalidate, private"
    )
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"

    return response


@app.route(
    "/api/v1/device-enrollment",
    methods=["POST"]
)
def api_device_enrollment():

    if not request.is_json:
        return jsonify({
            "success": False,
            "error": "Content-Type must be application/json."
        }), 400

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        return jsonify({
            "success": False,
            "error": "A valid JSON object is required."
        }), 400

    required_fields = {
        "invitation_token",
        "public_key",
        "device_name"
    }

    if set(payload.keys()) != required_fields:
        return jsonify({
            "success": False,
            "error": "The request must contain invitation_token, public_key and device_name only."
        }), 400

    invitation_token = payload.get("invitation_token")
    encoded_public_key = payload.get("public_key")
    device_name = payload.get("device_name")

    if not all(
        isinstance(value, str)
        for value in (
            invitation_token,
            encoded_public_key,
            device_name
        )
    ):
        return jsonify({
            "success": False,
            "error": "All enrollment fields must be text."
        }), 400

    if not 32 <= len(encoded_public_key) <= 128:
        return jsonify({
            "success": False,
            "error": "Invalid public-key encoding."
        }), 400

    try:
        public_key = base64.b64decode(
            encoded_public_key,
            validate=True
        )

        result = enroll_device_with_invitation(
            invitation_token,
            public_key,
            device_name
        )

        return jsonify({
            "success": True,
            "message": "Device enrolled and awaiting administrator approval.",
            "identity_id": result["identity_id"],
            "fingerprint": result["fingerprint"],
            "status": result["status"]
        }), 201

    except (ValueError, binascii.Error):
        return jsonify({
            "success": False,
            "error": "Enrollment was rejected. Check the invitation and public-key details."
        }), 400

    except Exception:
        return jsonify({
            "success": False,
            "error": "The enrollment request could not be processed."
        }), 500



@app.route(
    "/api/v1/device-enrollment/code",
    methods=["POST"]
)
def api_device_enrollment_with_code():
    """Enroll an endpoint using an administrator-issued numeric code."""

    if not request.is_json:
        return jsonify({
            "success": False,
            "error": "JSON request required."
        }), 400

    payload = request.get_json(silent=True)

    required_fields = {
        "enrollment_code",
        "public_key",
        "device_name"
    }

    if not isinstance(payload, dict) or set(payload) != required_fields:
        return jsonify({
            "success": False,
            "error": "Invalid enrollment request."
        }), 400

    enrollment_code = payload["enrollment_code"]
    encoded_public_key = payload["public_key"]
    device_name = payload["device_name"]

    if not all(isinstance(value, str) for value in (
        enrollment_code, encoded_public_key, device_name
    )):
        return jsonify({
            "success": False,
            "error": "Invalid enrollment request."
        }), 400

    if not 32 <= len(encoded_public_key) <= 128:
        return jsonify({
            "success": False,
            "error": "Invalid public-key encoding."
        }), 400

    try:
        public_key = base64.b64decode(
            encoded_public_key,
            validate=True
        )

        result = enroll_device_with_code(
            enrollment_code=enrollment_code,
            public_key=public_key,
            device_name=device_name,
            source_ip=request.remote_addr or ""
        )

        response = jsonify({
            "success": True,
            "message": "Device enrolled and awaiting administrator approval.",
            "identity_id": result["identity_id"],
            "fingerprint": result["fingerprint"],
            "status": result["status"]
        })
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response, 201

    except (ValueError, binascii.Error):
        return jsonify({
            "success": False,
            "error": "Enrollment rejected."
        }), 400

    except Exception:
        app.logger.exception(
            "Numeric device enrollment failed unexpectedly."
        )
        return jsonify({
            "success": False,
            "error": "Enrollment could not be processed."
        }), 500


@app.route(
    "/device-identities/<identity_id>/approve",
    methods=["POST"]
)
@owner_required
def approve_device_identity(identity_id):

    validate_csrf_token()

    administrator_id = session.get("administrator_id")

    if not is_active_administrator(administrator_id):
        session.clear()
        flash(
            "Your administrator account is inactive. Please log in again.",
            "error"
        )
        return redirect(url_for("login"))

    try:
        set_identity_status(
            identity_id,
            "ACTIVE",
            administrator_id
        )

        flash(
            "Device identity approved and activated successfully.",
            "success"
        )

    except ValueError as error:
        flash(str(error), "error")

    except Exception:
        flash(
            "The device identity could not be approved.",
            "error"
        )

    return redirect(url_for("device_identity_enrollment"))



# ============================================================
# CRYPTOGRAPHIC DEVICE AUTHENTICATION API
# ============================================================

@app.route(
    "/api/v1/device-authentication/challenge",
    methods=["POST"]
)
def api_device_authentication_challenge():

    if not request.is_json:
        return jsonify({
            "success": False,
            "error": "Content-Type must be application/json."
        }), 400

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        return jsonify({
            "success": False,
            "error": "A valid JSON object is required."
        }), 400

    if set(payload.keys()) != {"identity_id"}:
        return jsonify({
            "success": False,
            "error": "The request must contain identity_id only."
        }), 400

    identity_id = payload.get("identity_id")

    if (
        not isinstance(identity_id, str)
        or not identity_id
        or len(identity_id) > 64
    ):
        return jsonify({
            "success": False,
            "error": "Invalid identity identifier."
        }), 400

    try:
        result = issue_authentication_challenge(identity_id)

        response = jsonify({
            "success": True,
            "identity_id": result["identity_id"],
            "challenge_id": result["challenge_id"],
            "challenge": result["challenge"],
            "signed_message": result["signed_message"],
            "issued_at": result["issued_at"],
            "expires_at": result["expires_at"]
        })

        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"

        return response, 200

    except ValueError:
        return jsonify({
            "success": False,
            "error": "Challenge request rejected. Verify device identity and approval status."
        }), 400

    except Exception:
        app.logger.exception(
            "Device authentication challenge could not be issued."
        )

        return jsonify({
            "success": False,
            "error": "The authentication challenge could not be issued."
        }), 500


@app.route(
    "/api/v1/device-authentication/verify",
    methods=["POST"]
)
def api_device_authentication_verify():

    if not request.is_json:
        return jsonify({
            "success": False,
            "error": "Content-Type must be application/json."
        }), 400

    payload = request.get_json(silent=True)

    if not isinstance(payload, dict):
        return jsonify({
            "success": False,
            "error": "A valid JSON object is required."
        }), 400

    required_fields = {
        "identity_id",
        "challenge_id",
        "challenge",
        "signature"
    }

    allowed_fields = required_fields | {"metadata"}

    if (
        not required_fields.issubset(payload.keys())
        or set(payload.keys()) - allowed_fields
    ):
        return jsonify({
            "success": False,
            "error": "The authentication request contains missing or unsupported fields."
        }), 400

    identity_id = payload["identity_id"]
    challenge_id = payload["challenge_id"]
    encoded_challenge = payload["challenge"]
    encoded_signature = payload["signature"]
    metadata = payload.get("metadata", {})

    if not all(
        isinstance(value, str) and value
        for value in (
            identity_id,
            challenge_id,
            encoded_challenge,
            encoded_signature
        )
    ):
        return jsonify({
            "success": False,
            "error": "Authentication fields must be non-empty text."
        }), 400

    if len(identity_id) > 64 or len(challenge_id) > 64:
        return jsonify({
            "success": False,
            "error": "Invalid authentication identifiers."
        }), 400

    if len(encoded_challenge) > 64 or len(encoded_signature) > 128:
        return jsonify({
            "success": False,
            "error": "Invalid authentication data encoding."
        }), 400

    if not isinstance(metadata, dict):
        return jsonify({
            "success": False,
            "error": "Metadata must be a JSON object."
        }), 400

    # The server determines the observed source IP.
    # Endpoints cannot supply or override this value.
    allowed_metadata = {
        "mac_address",
        "hostname",
        "os_name",
        "os_version"
    }

    if set(metadata.keys()) - allowed_metadata:
        return jsonify({
            "success": False,
            "error": "Unsupported metadata field."
        }), 400

    clean_metadata = dict(metadata)
    clean_metadata["ip_address"] = request.remote_addr

    try:
        challenge = base64.b64decode(
            encoded_challenge,
            validate=True
        )

        signature = base64.b64decode(
            encoded_signature,
            validate=True
        )

        result = verify_authentication(
            identity_id=identity_id,
            challenge_id=challenge_id,
            challenge=challenge,
            signature=signature,
            metadata=clean_metadata
        )

        response = jsonify({
            "success": True,
            "authenticated": result["authenticated"],
            "identity_id": result["identity_id"],
            "verified_at": result["verified_at"]
        })

        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"

        return response, 200

    except (ValueError, binascii.Error):
        return jsonify({
            "success": False,
            "authenticated": False,
            "error": "Authentication rejected."
        }), 401

    except Exception:
        app.logger.exception(
            "Device authentication verification failed unexpectedly."
        )

        return jsonify({
            "success": False,
            "authenticated": False,
            "error": "Authentication could not be processed."
        }), 500


# APPLICATION START
# ============================================================


# ============================================================
# FORENSIC EVIDENCE VERIFICATION
# ============================================================

@app.route("/forensic/evidence", methods=["GET"])
@login_required
def forensic_evidence_verification():
    connection = get_connection()

    try:
        chain_result = verify_chain(connection)
        database_result = verify_database_records(connection)

        row = connection.execute("""
            SELECT id, record_hash
            FROM evidence_chain
            ORDER BY id DESC
            LIMIT 1
        """).fetchone()

        count = connection.execute(
            "SELECT COUNT(*) FROM evidence_chain"
        ).fetchone()[0]

        latest_id = row[0] if row else None
        latest_hash = row[1] if row else None

    finally:
        connection.close()

    return render_template(
        "forensic_evidence.html",
        chain=chain_result,
        database_check=database_result,
        latest_id=latest_id,
        latest_hash=latest_hash,
        chain_count=count,
        anchor_result=None,
    )


@app.route("/forensic/evidence/anchor", methods=["POST"])
@owner_required
def download_evidence_anchor():
    validate_csrf_token()

    connection = get_connection()
    try:
        manifest = create_anchor_manifest(connection)
    finally:
        connection.close()

    output = io.BytesIO(
        (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    )
    output.seek(0)

    return send_file(
        output,
        mimetype="application/json",
        as_attachment=True,
        download_name="wifi_security_evidence_anchor.json",
    )


@app.route("/forensic/evidence/verify-anchor", methods=["POST"])
@login_required
def verify_evidence_anchor():
    validate_csrf_token()

    uploaded = request.files.get("anchor_file")

    if uploaded is None or not uploaded.filename:
        abort(400, description="Select an anchor manifest to verify.")

    raw = uploaded.read(16385)

    if len(raw) > 16384:
        abort(400, description="The anchor manifest exceeds the allowed size.")

    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        abort(400, description="The uploaded anchor is not valid JSON.")

    connection = get_connection()

    try:
        result = verify_anchor_manifest(connection, manifest)
        chain_result = verify_chain(connection)
        database_result = verify_database_records(connection)

        row = connection.execute("""
            SELECT id, record_hash
            FROM evidence_chain
            ORDER BY id DESC
            LIMIT 1
        """).fetchone()

        count = connection.execute(
            "SELECT COUNT(*) FROM evidence_chain"
        ).fetchone()[0]

    finally:
        connection.close()

    return render_template(
        "forensic_evidence.html",
        chain=chain_result,
        database_check=database_result,
        latest_id=row[0] if row else None,
        latest_hash=row[1] if row else None,
        chain_count=count,
        anchor_result=result,
    )



if __name__ == "__main__":
    import sys
    from server_setup import initialize_server

    server_files = initialize_server(sys.modules[__name__])

    from security.server_config import build_server_config

    server_config = build_server_config(server_files)

    app.run(
        host=server_config["host"],
        port=server_config["port"],
        debug=False,
        use_reloader=False,
        ssl_context=server_config["ssl_context"],
    )
