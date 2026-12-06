"""نظام إدارة مدرسة — Flask + SQLite

الصلاحيات: مدير (admin) / مدرس (teacher) / طالب (student)
التشغيل:  python app.py   ثم افتح  http://127.0.0.1:5000
"""
import os
import secrets
import sqlite3
from datetime import date
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.environ.get("SCHOOL_DB", os.path.join(BASE_DIR, "school.db"))

app = Flask(__name__)
# غيّر المفتاح ده قبل نشر الموقع فعليًا (متغير بيئة SECRET_KEY)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-this-secret-key")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

ROLE_AR = {"admin": "مدير", "teacher": "مدرس", "student": "طالب"}
STATUS_AR = {"present": "حاضر", "absent": "غائب", "late": "متأخر"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS classes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'teacher', 'student')),
    class_id INTEGER REFERENCES classes(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS subjects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    class_id INTEGER NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
    teacher_id INTEGER REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
    student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    day TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('present', 'absent', 'late')),
    UNIQUE (subject_id, student_id, day)
);
CREATE TABLE IF NOT EXISTS grades (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
    student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    score REAL NOT NULL,
    max_score REAL NOT NULL,
    UNIQUE (subject_id, student_id, title)
);
CREATE TABLE IF NOT EXISTS announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


# ---------------------------------------------------------------- قاعدة البيانات
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def hash_pw(password):
    return generate_password_hash(password, method="pbkdf2:sha256")


def init_db():
    db = sqlite3.connect(DATABASE)
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript(SCHEMA)
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        seed(db)
    db.commit()
    db.close()


def seed(db):
    """بيانات تجريبية عشان تقدر تجرب النظام فورًا."""
    def add_class(name):
        return db.execute("INSERT INTO classes(name) VALUES (?)", (name,)).lastrowid

    def add_user(username, password, name, role, class_id=None):
        return db.execute(
            "INSERT INTO users(username, password_hash, full_name, role, class_id) "
            "VALUES (?, ?, ?, ?, ?)",
            (username, hash_pw(password), name, role, class_id)).lastrowid

    def add_subject(name, class_id, teacher_id):
        return db.execute(
            "INSERT INTO subjects(name, class_id, teacher_id) VALUES (?, ?, ?)",
            (name, class_id, teacher_id)).lastrowid

    c1, c2 = add_class("الصف الأول"), add_class("الصف الثاني")
    add_user("admin", "admin123", "مدير النظام", "admin")
    t1 = add_user("teacher1", "teacher123", "أ. محمد أحمد", "teacher")
    t2 = add_user("teacher2", "teacher123", "أ. سارة علي", "teacher")

    first = [add_user(u, "student123", n, "student", c1) for u, n in
             [("student1", "أحمد محمود"), ("student2", "منى خالد"), ("student3", "يوسف حسن")]]
    for u, n in [("student4", "ليلى إبراهيم"), ("student5", "عمر سمير")]:
        add_user(u, "student123", n, "student", c2)

    math = add_subject("الرياضيات", c1, t1)
    science = add_subject("العلوم", c1, t2)
    add_subject("اللغة العربية", c2, t2)

    today = date.today().isoformat()
    for sid, score, status in zip(first, [45, 38, 49], ["present", "late", "present"]):
        db.execute("INSERT INTO grades(subject_id, student_id, title, score, max_score) "
                   "VALUES (?, ?, ?, ?, ?)", (math, sid, "اختبار الشهر الأول", score, 50))
        db.execute("INSERT INTO attendance(subject_id, student_id, day, status) "
                   "VALUES (?, ?, ?, ?)", (math, sid, today, status))
    for sid, score in zip(first, [18, 20, 15]):
        db.execute("INSERT INTO grades(subject_id, student_id, title, score, max_score) "
                   "VALUES (?, ?, ?, ?, ?)", (science, sid, "كويز 1", score, 20))
    db.execute("INSERT INTO announcements(title, body) VALUES (?, ?)",
               ("مرحبًا بكم في العام الدراسي الجديد",
                "نتمنى لجميع الطلاب والمدرسين عامًا دراسيًا موفقًا."))


# ---------------------------------------------------------------- الجلسات والصلاحيات
@app.before_request
def load_user_and_check_csrf():
    g.user = None
    if request.endpoint == "static":
        return
    uid = session.get("user_id")
    if uid is not None:
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        if g.user is None:
            session.pop("user_id", None)
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf", "")
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400)


@app.context_processor
def inject_globals():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return {
        "csrf_token": session["csrf"],
        "current_user": g.get("user"),
        "ROLE_AR": ROLE_AR,
        "statuses": STATUS_AR,
    }


def login_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            if roles and g.user["role"] not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator


@app.errorhandler(400)
def bad_request(_e):
    return render_template("error.html", code=400,
                           message="الطلب غير صالح أو انتهت الجلسة. حدّث الصفحة وحاول مرة أخرى."), 400


@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403, message="ليس لديك صلاحية لفتح هذه الصفحة."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404, message="الصفحة غير موجودة."), 404


# ---------------------------------------------------------------- دخول وخروج
@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE username = ?",
                                (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["csrf"] = secrets.token_hex(16)
            return redirect(url_for("dashboard"))
        flash("اسم المستخدم أو كلمة المرور غير صحيحة", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/password", methods=["GET", "POST"])
@login_required()
def change_password():
    if request.method == "POST":
        old = request.form.get("old_password", "")
        new = request.form.get("new_password", "")
        if not check_password_hash(g.user["password_hash"], old):
            flash("كلمة المرور الحالية غير صحيحة", "error")
        elif len(new) < 6:
            flash("كلمة المرور الجديدة يجب ألا تقل عن 6 أحرف", "error")
        else:
            db = get_db()
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                       (hash_pw(new), g.user["id"]))
            db.commit()
            flash("تم تغيير كلمة المرور", "success")
            return redirect(url_for("dashboard"))
    return render_template("change_password.html")


# ---------------------------------------------------------------- الصفحة الرئيسية
def build_student_report(student):
    db = get_db()
    report = []
    if student["class_id"] is None:
        return report
    subjects = db.execute(
        "SELECT s.*, u.full_name AS teacher_name FROM subjects s "
        "LEFT JOIN users u ON u.id = s.teacher_id WHERE s.class_id = ? ORDER BY s.name",
        (student["class_id"],)).fetchall()
    for s in subjects:
        grades = db.execute(
            "SELECT title, score, max_score FROM grades "
            "WHERE subject_id = ? AND student_id = ? ORDER BY id",
            (s["id"], student["id"])).fetchall()
        total = sum(x["score"] for x in grades)
        maximum = sum(x["max_score"] for x in grades)
        att = {"present": 0, "absent": 0, "late": 0}
        for r in db.execute(
                "SELECT status, COUNT(*) AS n FROM attendance "
                "WHERE subject_id = ? AND student_id = ? GROUP BY status",
                (s["id"], student["id"])):
            att[r["status"]] = r["n"]
        report.append({
            "subject": s,
            "grades": grades,
            "percent": round(total / maximum * 100, 1) if maximum else None,
            "attendance": att,
        })
    return report


@app.route("/")
@login_required()
def dashboard():
    db = get_db()
    role = g.user["role"]
    announcements = db.execute(
        "SELECT * FROM announcements ORDER BY id DESC LIMIT 5").fetchall()
    if role == "admin":
        queries = {
            "students": "SELECT COUNT(*) FROM users WHERE role = 'student'",
            "teachers": "SELECT COUNT(*) FROM users WHERE role = 'teacher'",
            "classes": "SELECT COUNT(*) FROM classes",
            "subjects": "SELECT COUNT(*) FROM subjects",
        }
        stats = {k: db.execute(q).fetchone()[0] for k, q in queries.items()}
        return render_template("admin/dashboard.html", stats=stats,
                               announcements=announcements)
    if role == "teacher":
        subjects = db.execute(
            "SELECT s.*, c.name AS class_name, "
            "(SELECT COUNT(*) FROM users u WHERE u.role = 'student' "
            " AND u.class_id = s.class_id) AS students_count "
            "FROM subjects s JOIN classes c ON c.id = s.class_id "
            "WHERE s.teacher_id = ? ORDER BY c.name, s.name",
            (g.user["id"],)).fetchall()
        return render_template("teacher/dashboard.html", subjects=subjects,
                               announcements=announcements)
    class_row = None
    if g.user["class_id"] is not None:
        class_row = db.execute("SELECT * FROM classes WHERE id = ?",
                               (g.user["class_id"],)).fetchone()
    return render_template("student/dashboard.html", class_row=class_row,
                           report=build_student_report(g.user),
                           announcements=announcements)


# ---------------------------------------------------------------- المدير: المستخدمون
def create_user(role, form, class_id=None):
    full_name = form.get("full_name", "").strip()
    username = form.get("username", "").strip()
    password = form.get("password", "")
    if not full_name or not username or len(password) < 6:
        flash("الاسم واسم المستخدم مطلوبان، وكلمة المرور 6 أحرف على الأقل", "error")
        return False
    db = get_db()
    if class_id is not None and not db.execute(
            "SELECT 1 FROM classes WHERE id = ?", (class_id,)).fetchone():
        class_id = None
    try:
        db.execute(
            "INSERT INTO users(username, password_hash, full_name, role, class_id) "
            "VALUES (?, ?, ?, ?, ?)",
            (username, hash_pw(password), full_name, role, class_id))
        db.commit()
    except sqlite3.IntegrityError:
        flash("اسم المستخدم مستخدم من قبل، اختر اسمًا آخر", "error")
        return False
    flash("تمت الإضافة بنجاح", "success")
    return True


def users_page(role, endpoint):
    db = get_db()
    if request.method == "POST":
        class_id = request.form.get("class_id", type=int) if role == "student" else None
        if create_user(role, request.form, class_id):
            return redirect(url_for(endpoint))
    users = db.execute(
        "SELECT u.*, c.name AS class_name FROM users u "
        "LEFT JOIN classes c ON c.id = u.class_id WHERE u.role = ? ORDER BY u.id DESC",
        (role,)).fetchall()
    classes = db.execute("SELECT * FROM classes ORDER BY name").fetchall()
    return render_template("admin/users.html", role=role, is_student=(role == "student"),
                           users=users, classes=classes)


@app.route("/admin/students", methods=["GET", "POST"])
@login_required("admin")
def admin_students():
    return users_page("student", "admin_students")


@app.route("/admin/teachers", methods=["GET", "POST"])
@login_required("admin")
def admin_teachers():
    return users_page("teacher", "admin_teachers")


@app.route("/admin/users/<int:uid>/delete", methods=["POST"])
@login_required("admin")
def admin_delete_user(uid):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ? AND role IN ('student', 'teacher')",
                      (uid,)).fetchone()
    if user is None:
        abort(404)
    db.execute("DELETE FROM users WHERE id = ?", (uid,))
    db.commit()
    flash("تم الحذف", "success")
    return redirect(url_for("admin_students" if user["role"] == "student" else "admin_teachers"))


# ---------------------------------------------------------------- المدير: الفصول والمواد
@app.route("/admin/classes", methods=["GET", "POST"])
@login_required("admin")
def admin_classes():
    db = get_db()
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name:
            flash("اسم الفصل مطلوب", "error")
        else:
            try:
                db.execute("INSERT INTO classes(name) VALUES (?)", (name,))
                db.commit()
                flash("تمت إضافة الفصل", "success")
                return redirect(url_for("admin_classes"))
            except sqlite3.IntegrityError:
                flash("الفصل موجود بالفعل", "error")
    classes = db.execute(
        "SELECT c.*, "
        "(SELECT COUNT(*) FROM users u WHERE u.role = 'student' AND u.class_id = c.id) AS students_count, "
        "(SELECT COUNT(*) FROM subjects s WHERE s.class_id = c.id) AS subjects_count "
        "FROM classes c ORDER BY c.name").fetchall()
    return render_template("admin/classes.html", classes=classes)


@app.route("/admin/classes/<int:cid>/delete", methods=["POST"])
@login_required("admin")
def admin_delete_class(cid):
    db = get_db()
    db.execute("DELETE FROM classes WHERE id = ?", (cid,))
    db.commit()
    flash("تم حذف الفصل (والمواد التابعة له)", "success")
    return redirect(url_for("admin_classes"))


@app.route("/admin/subjects", methods=["GET", "POST"])
@login_required("admin")
def admin_subjects():
    db = get_db()
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        class_id = request.form.get("class_id", type=int)
        teacher_id = request.form.get("teacher_id", type=int)
        class_ok = class_id and db.execute("SELECT 1 FROM classes WHERE id = ?",
                                           (class_id,)).fetchone()
        if teacher_id and not db.execute(
                "SELECT 1 FROM users WHERE id = ? AND role = 'teacher'",
                (teacher_id,)).fetchone():
            teacher_id = None
        if not name or not class_ok:
            flash("اسم المادة والفصل مطلوبان", "error")
        else:
            db.execute("INSERT INTO subjects(name, class_id, teacher_id) VALUES (?, ?, ?)",
                       (name, class_id, teacher_id))
            db.commit()
            flash("تمت إضافة المادة", "success")
            return redirect(url_for("admin_subjects"))
    subjects = db.execute(
        "SELECT s.*, c.name AS class_name, u.full_name AS teacher_name FROM subjects s "
        "JOIN classes c ON c.id = s.class_id LEFT JOIN users u ON u.id = s.teacher_id "
        "ORDER BY c.name, s.name").fetchall()
    classes = db.execute("SELECT * FROM classes ORDER BY name").fetchall()
    teachers = db.execute("SELECT * FROM users WHERE role = 'teacher' ORDER BY full_name").fetchall()
    return render_template("admin/subjects.html", subjects=subjects, classes=classes,
                           teachers=teachers)


@app.route("/admin/subjects/<int:sid>/delete", methods=["POST"])
@login_required("admin")
def admin_delete_subject(sid):
    db = get_db()
    db.execute("DELETE FROM subjects WHERE id = ?", (sid,))
    db.commit()
    flash("تم حذف المادة", "success")
    return redirect(url_for("admin_subjects"))


@app.route("/admin/announcements", methods=["GET", "POST"])
@login_required("admin")
def admin_announcements():
    db = get_db()
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        body = request.form.get("body", "").strip()
        if not title or not body:
            flash("العنوان والنص مطلوبان", "error")
        else:
            db.execute("INSERT INTO announcements(title, body) VALUES (?, ?)", (title, body))
            db.commit()
            flash("تم نشر الإعلان", "success")
            return redirect(url_for("admin_announcements"))
    items = db.execute("SELECT * FROM announcements ORDER BY id DESC").fetchall()
    return render_template("admin/announcements.html", items=items)


@app.route("/admin/announcements/<int:aid>/delete", methods=["POST"])
@login_required("admin")
def admin_delete_announcement(aid):
    db = get_db()
    db.execute("DELETE FROM announcements WHERE id = ?", (aid,))
    db.commit()
    flash("تم حذف الإعلان", "success")
    return redirect(url_for("admin_announcements"))


# ---------------------------------------------------------------- المدرس
def get_teacher_subject(subject_id):
    subject = get_db().execute(
        "SELECT s.*, c.name AS class_name FROM subjects s "
        "JOIN classes c ON c.id = s.class_id WHERE s.id = ? AND s.teacher_id = ?",
        (subject_id, g.user["id"])).fetchone()
    if subject is None:
        abort(404)
    return subject


def class_students(class_id):
    return get_db().execute(
        "SELECT * FROM users WHERE role = 'student' AND class_id = ? ORDER BY full_name",
        (class_id,)).fetchall()


def parse_day(value):
    try:
        return date.fromisoformat(value).isoformat()
    except (TypeError, ValueError):
        return None


@app.route("/teacher/subject/<int:subject_id>/attendance", methods=["GET", "POST"])
@login_required("teacher")
def teacher_attendance(subject_id):
    subject = get_teacher_subject(subject_id)
    db = get_db()
    students = class_students(subject["class_id"])
    if request.method == "POST":
        day = parse_day(request.form.get("day"))
        if not day:
            flash("تاريخ غير صالح", "error")
            return redirect(url_for("teacher_attendance", subject_id=subject_id))
        for s in students:
            status = request.form.get(f"status_{s['id']}")
            if status in STATUS_AR:
                db.execute(
                    "INSERT INTO attendance(subject_id, student_id, day, status) "
                    "VALUES (?, ?, ?, ?) ON CONFLICT(subject_id, student_id, day) "
                    "DO UPDATE SET status = excluded.status",
                    (subject_id, s["id"], day, status))
        db.commit()
        flash("تم حفظ الحضور", "success")
        return redirect(url_for("teacher_attendance", subject_id=subject_id, day=day))
    day = parse_day(request.args.get("day")) or date.today().isoformat()
    current = {r["student_id"]: r["status"] for r in db.execute(
        "SELECT student_id, status FROM attendance WHERE subject_id = ? AND day = ?",
        (subject_id, day))}
    return render_template("teacher/attendance.html", subject=subject,
                           students=students, day=day, current=current)


@app.route("/teacher/subject/<int:subject_id>/grades", methods=["GET", "POST"])
@login_required("teacher")
def teacher_grades(subject_id):
    subject = get_teacher_subject(subject_id)
    db = get_db()
    students = class_students(subject["class_id"])
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        max_score = request.form.get("max_score", type=float)
        if not title or max_score is None or not (0 < max_score <= 1000):
            flash("اسم التقييم والدرجة العظمى (رقم موجب) مطلوبان", "error")
            return redirect(url_for("teacher_grades", subject_id=subject_id))
        entries, bad = [], []
        for s in students:
            raw = request.form.get(f"score_{s['id']}", "").strip()
            if not raw:
                continue
            try:
                score = float(raw)
            except ValueError:
                bad.append(s["full_name"])
                continue
            if not (0 <= score <= max_score):
                bad.append(s["full_name"])
                continue
            entries.append((s["id"], score))
        if bad:
            flash("درجات غير صالحة للطلاب: " + "، ".join(bad), "error")
        elif not entries:
            flash("لم تُدخل أي درجة", "error")
        else:
            for student_id, score in entries:
                db.execute(
                    "INSERT INTO grades(subject_id, student_id, title, score, max_score) "
                    "VALUES (?, ?, ?, ?, ?) ON CONFLICT(subject_id, student_id, title) "
                    "DO UPDATE SET score = excluded.score, max_score = excluded.max_score",
                    (subject_id, student_id, title, score, max_score))
            db.commit()
            flash("تم حفظ الدرجات", "success")
        return redirect(url_for("teacher_grades", subject_id=subject_id))
    titles = db.execute(
        "SELECT title, MAX(max_score) AS max_score, MIN(id) AS first_id FROM grades "
        "WHERE subject_id = ? GROUP BY title ORDER BY first_id", (subject_id,)).fetchall()
    matrix = {(r["student_id"], r["title"]): r["score"] for r in db.execute(
        "SELECT student_id, title, score FROM grades WHERE subject_id = ?", (subject_id,))}
    return render_template("teacher/grades.html", subject=subject, students=students,
                           titles=titles, matrix=matrix)


@app.route("/teacher/subject/<int:subject_id>/grades/delete", methods=["POST"])
@login_required("teacher")
def teacher_delete_assessment(subject_id):
    get_teacher_subject(subject_id)
    title = request.form.get("title", "")
    db = get_db()
    db.execute("DELETE FROM grades WHERE subject_id = ? AND title = ?", (subject_id, title))
    db.commit()
    flash("تم حذف التقييم", "success")
    return redirect(url_for("teacher_grades", subject_id=subject_id))


init_db()

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", "5000")),
            debug=os.environ.get("FLASK_DEBUG") == "1")
