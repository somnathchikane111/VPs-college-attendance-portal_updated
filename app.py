import streamlit as st
import pandas as pd
import psycopg2
import hashlib
import os
from datetime import datetime
import io

# --- PAGE CONFIG ---
st.set_page_config(page_title="College Attendance Portal", layout="wide")

# --- DATABASE CONNECTION ---
def get_connection():
    # Reads DATABASE_URL from .streamlit/secrets.toml (local) or Streamlit Cloud Secrets
    return psycopg2.connect(st.secrets["DATABASE_URL"])

# --- SECURITY / PASSWORD HASHING ---
def hash_password(password: str, salt: bytes = None) -> str:
    if salt is None:
        salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100_000)
    return f"{salt.hex()}:{pwd_hash.hex()}"

def verify_password(password: str, stored_value: str) -> bool:
    try:
        salt_hex, hash_hex = stored_value.split(":")
        salt = bytes.fromhex(salt_hex)
        check_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100_000).hex()
        return check_hash == hash_hex
    except Exception:
        return False

# --- DATABASE SETUP (RUNS ONCE PER SERVER START) ---
@st.cache_resource
def init_db():
    conn = get_connection()
    c = conn.cursor()
    
    # Users table
    c.execute('''CREATE TABLE IF NOT EXISTS users (
                    user_id SERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL
                )''')

    # Classes & Students table
    c.execute('''CREATE TABLE IF NOT EXISTS students (
                    id SERIAL PRIMARY KEY,
                    class_name TEXT,
                    sr_no TEXT,
                    enrollment_no TEXT,
                    student_name TEXT
                )''')

    # Subjects table (up to 15 per class)
    c.execute('''CREATE TABLE IF NOT EXISTS subjects (
                    id SERIAL PRIMARY KEY,
                    class_name TEXT,
                    subject_name TEXT
                )''')

    # Attendance Sessions table
    c.execute('''CREATE TABLE IF NOT EXISTS sessions (
                    session_id SERIAL PRIMARY KEY,
                    class_name TEXT,
                    subject_name TEXT,
                    session_type TEXT,
                    date_str TEXT,
                    time_str TEXT,
                    marked_by TEXT
                )''')

    # Attendance Records table
    c.execute('''CREATE TABLE IF NOT EXISTS records (
                    record_id SERIAL PRIMARY KEY,
                    session_id INTEGER REFERENCES sessions(session_id) ON DELETE CASCADE,
                    enrollment_no TEXT,
                    student_name TEXT,
                    status TEXT
                )''')

    # Seed default accounts if table is empty
    c.execute("SELECT COUNT(*) FROM users")
    if c.fetchone()[0] == 0:
        default_accounts = [
            ("hod", "Head of Department", hash_password("admin123"), "HOD"),
            ("classteacher1", "Prof. A. Kulkarni", hash_password("class123"), "Class Teacher"),
            ("teacher1", "Prof. S. Deshmukh", hash_password("teach123"), "Subject Teacher")
        ]
        c.executemany(
            "INSERT INTO users (username, full_name, password_hash, role) VALUES (%s, %s, %s, %s)",
            default_accounts
        )

    conn.commit()
    c.close()
    conn.close()
    return True

try:
    init_db()
except Exception as e:
    st.error(f"Database Connection Error: Please check your DATABASE_URL in Streamlit Secrets. Details: {e}")
    st.stop()

# --- HELPER FUNCTIONS ---
def authenticate_user(username, password):
    conn = get_connection()
    c = conn.cursor()
    c.execute(
        "SELECT user_id, username, full_name, password_hash, role FROM users WHERE username = %s",
        (username.strip(),)
    )
    row = c.fetchone()
    c.close()
    conn.close()
    if row and verify_password(password, row[3]):
        return {"user_id": row[0], "username": row[1], "full_name": row[2], "role": row[4]}
    return None

def get_classes():
    conn = get_connection()
    df = pd.read_sql_query("SELECT DISTINCT class_name FROM students ORDER BY class_name", conn)
    conn.close()
    return df['class_name'].tolist()

def get_subjects(class_name):
    conn = get_connection()
    df = pd.read_sql_query(
        "SELECT subject_name FROM subjects WHERE class_name = %s ORDER BY id",
        conn, params=(class_name,)
    )
    conn.close()
    return df['subject_name'].tolist()

def get_students(class_name):
    conn = get_connection()
    df = pd.read_sql_query(
        "SELECT sr_no, enrollment_no, student_name FROM students WHERE class_name = %s ORDER BY CAST(sr_no AS INTEGER)",
        conn, params=(class_name,)
    )
    conn.close()
    return df

# --- LOGIN SCREEN ---
if "auth_user" not in st.session_state:
    st.session_state["auth_user"] = None

if st.session_state["auth_user"] is None:
    st.title("College Attendance Portal — Login")
    
    col_l, col_r = st.columns([1, 1.2])
    with col_l:
        with st.form("login_form"):
            username_input = st.text_input("Username")
            password_input = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign In", type="primary", use_container_width=True)

            if submitted:
                user = authenticate_user(username_input, password_input)
                if user:
                    st.session_state["auth_user"] = user
                    st.rerun()
                else:
                    st.error("Invalid username or password.")

    with col_r:
        st.info(
            "**Default Starter Credentials (Change after first login):**\n"
            "- **HOD:** `hod` / `admin123`\n"
            "- **Class Teacher:** `classteacher1` / `class123`\n"
            "- **Subject Teacher:** `teacher1` / `teach123`"
        )
    st.stop()

# --- AUTHENTICATED SIDEBAR ---
current_user = st.session_state["auth_user"]
role = current_user["role"]

st.sidebar.markdown(f"### Logged in as:\n**{current_user['full_name']}**")
st.sidebar.caption(f"Role: `{role}` | User: `{current_user['username']}`")

with st.sidebar.expander("Change My Password"):
    with st.form("self_pwd_form"):
        old_p = st.text_input("Current Password", type="password")
        new_p = st.text_input("New Password", type="password")
        if st.form_submit_button("Update Password"):
            if authenticate_user(current_user["username"], old_p) and len(new_p) >= 6:
                conn = get_connection()
                c = conn.cursor()
                c.execute(
                    "UPDATE users SET password_hash = %s WHERE user_id = %s",
                    (hash_password(new_p), current_user["user_id"])
                )
                conn.commit()
                c.close()
                conn.close()
                st.success("Password updated!")
            else:
                st.error("Check current password or ensure new password is at least 6 characters.")

if st.sidebar.button("Logout", use_container_width=True):
    st.session_state["auth_user"] = None
    st.rerun()

# ==========================================
# ROLE 1: CLASS TEACHER PORTAL
# ==========================================
if role == "Class Teacher":
    st.title("Class Teacher Portal")
    st.markdown("Upload student lists and configure up to **15 subjects** per class.")

    col1, col2 = st.columns(2)

    with col1:
        st.subheader("1. Upload Student Excel Sheet")
        class_name_input = st.text_input("Enter Class Name (e.g., SY-CO-A, TY-IF):")
        
        sample_df = pd.DataFrame({
            "Sr. No.": [1, 2, 3],
            "Enrollment no.": ["21001", "21002", "21003"],
            "Name of student": ["Aarav Sharma", "Priya Patel", "Rohan Verma"]
        })
        buffer = io.BytesIO()
        with pd.ExcelWriter(buffer, engine='openpyxl') as writer:
            sample_df.to_excel(writer, index=False)
        st.download_button(
            label="Download Sample Excel Format",
            data=buffer.getvalue(),
            file_name="student_upload_template.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        )

        uploaded_file = st.file_uploader("Upload Excel (.xlsx)", type=["xlsx"])

        if st.button("Save Student List", type="primary") and uploaded_file and class_name_input:
            try:
                df = pd.read_excel(uploaded_file)
                df.columns = [str(c).strip().lower() for c in df.columns]
                
                sr_col = [c for c in df.columns if 'sr' in c][0]
                enr_col = [c for c in df.columns if 'enroll' in c][0]
                name_col = [c for c in df.columns if 'name' in c][0]

                conn = get_connection()
                c = conn.cursor()
                c.execute("DELETE FROM students WHERE class_name = %s", (class_name_input.strip(),))
                
                for _, row in df.iterrows():
                    c.execute(
                        "INSERT INTO students (class_name, sr_no, enrollment_no, student_name) VALUES (%s, %s, %s, %s)",
                        (class_name_input.strip(), str(row[sr_col]), str(row[enr_col]), str(row[name_col]))
                    )
                conn.commit()
                c.close()
                conn.close()
                st.success(f"Successfully uploaded {len(df)} students for class **{class_name_input}**!")
            except Exception as e:
                st.error(f"Error reading file. Ensure columns are 'Sr. No.', 'Enrollment no.', and 'Name of student'. Details: {e}")

    with col2:
        st.subheader("2. Manage Subjects (Max 15)")
        existing_classes = get_classes()
        
        if not existing_classes:
            st.info("Upload a student list first to create a class.")
        else:
            selected_class = st.selectbox("Select Class to Add Subjects:", existing_classes)
            current_subjects = get_subjects(selected_class)
            
            st.write(f"**Current Subjects ({len(current_subjects)}/15):**")
            if current_subjects:
                for idx, sub in enumerate(current_subjects, 1):
                    st.text(f"{idx}. {sub}")
            else:
                st.caption("No subjects added yet.")

            if len(current_subjects) < 15:
                new_subject = st.text_input("New Subject Name (e.g., Data Structures):")
                if st.button("Add Subject") and new_subject:
                    if new_subject.strip() in current_subjects:
                        st.warning("Subject already exists for this class.")
                    else:
                        conn = get_connection()
                        c = conn.cursor()
                        c.execute(
                            "INSERT INTO subjects (class_name, subject_name) VALUES (%s, %s)",
                            (selected_class, new_subject.strip())
                        )
                        conn.commit()
                        c.close()
                        conn.close()
                        st.rerun()
            else:
                st.warning("Maximum limit of 15 subjects reached for this class.")

# ==========================================
# ROLE 2: SUBJECT TEACHER PORTAL
# ==========================================
elif role == "Subject Teacher":
    st.title("Subject Teacher Attendance Portal")
    
    classes = get_classes()
    if not classes:
        st.warning("No classes available. Ask a Class Teacher to upload student data first.")
        st.stop()

    col1, col2, col3 = st.columns(3)
    with col1:
        sel_class = st.selectbox("Select Class:", classes)
    with col2:
        subjects = get_subjects(sel_class)
        sel_subject = st.selectbox("Select Subject:", subjects if subjects else ["No subjects added"])
    with col3:
        session_type = st.radio("Lecture Type:", ["TH (Theory)", "PH (Practical)"], horizontal=True)

    if not subjects:
        st.stop()

    st.divider()
    
    students_df = get_students(sel_class)
    
    if 'attendance_df' not in st.session_state or st.session_state.get('last_class') != sel_class:
        students_df['Status'] = 'P'
        st.session_state['attendance_df'] = students_df
        st.session_state['last_class'] = sel_class

    st.subheader(f"Mark Attendance — {sel_class} | {sel_subject}")
    st.caption("All students are set to **P (Present)** by default. Click the 'Status' cell to change to **A (Absent)**.")

    edited_df = st.data_editor(
        st.session_state['attendance_df'],
        column_config={
            "sr_no": st.column_config.TextColumn("Sr. No.", disabled=True),
            "enrollment_no": st.column_config.TextColumn("Enrollment No.", disabled=True),
            "student_name": st.column_config.TextColumn("Name of Student", disabled=True),
            "Status": st.column_config.SelectboxColumn(
                "Attendance (P / A)",
                options=["P", "A"],
                required=True,
                default="P"
            )
        },
        hide_index=True,
        use_container_width=True
    )

    if st.button("Submit Attendance & Generate Summary", type="primary"):
        now = datetime.now()
        date_str = now.strftime("%Y-%m-%d")
        time_str = now.strftime("%I:%M %p")
        lec_type_short = "TH" if "TH" in session_type else "PH"

        conn = get_connection()
        c = conn.cursor()
        c.execute(
            """INSERT INTO sessions (class_name, subject_name, session_type, date_str, time_str, marked_by)
               VALUES (%s, %s, %s, %s, %s, %s) RETURNING session_id""",
            (sel_class, sel_subject, lec_type_short, date_str, time_str, current_user["full_name"])
        )
        session_id = c.fetchone()[0]

        for _, row in edited_df.iterrows():
            c.execute(
                "INSERT INTO records (session_id, enrollment_no, student_name, status) VALUES (%s, %s, %s, %s)",
                (session_id, row['enrollment_no'], row['student_name'], row['Status'])
            )
        conn.commit()
        c.close()
        conn.close()

        st.success("Attendance Saved Successfully to Cloud Database!")

        st.subheader("Attendance Summary (Ready to Copy)")
        absentees = edited_df[edited_df['Status'] == 'A']
        present_count = len(edited_df[edited_df['Status'] == 'P'])
        
        if absentees.empty:
            absent_text = "None (100% Present)"
        else:
            absent_lines = [f"{r['sr_no']} ({r['enrollment_no']}) - {r['student_name']}" for _, r in absentees.iterrows()]
            absent_text = "\n".join(absent_lines)

        copy_report = f"""Date: {date_str}
Time: {time_str}
Class: {sel_class}
Subject: {sel_subject} ({lec_type_short})
Faculty: {current_user['full_name']}
Present: {present_count} / {len(edited_df)}

Absent Roll Numbers & Names:
{absent_text}"""

        st.code(copy_report, language="text")

# ==========================================
# ROLE 3: HEAD OF DEPARTMENT (HOD) PORTAL
# ==========================================
elif role == "HOD":
    st.title("HOD Analytics & User Administration")

    tab_dash, tab_users = st.tabs(["Attendance Dashboard & Reports", "Manage Faculty Accounts"])

    # --- TAB 1: ANALYTICS DASHBOARD ---
    with tab_dash:
        conn = get_connection()
        records_df = pd.read_sql_query('''
            SELECT r.record_id, r.enrollment_no, r.student_name, r.status,
                   s.class_name, s.subject_name, s.session_type, s.date_str, s.time_str, s.marked_by
            FROM records r
            JOIN sessions s ON r.session_id = s.session_id
        ''', conn)
        conn.close()

        if records_df.empty:
            st.info("No attendance records submitted yet.")
        else:
            col_f1, col_f2, col_f3 = st.columns(3)
            with col_f1:
                filter_class = st.selectbox("Filter by Class:", ["All"] + records_df['class_name'].unique().tolist())
            with col_f2:
                filter_date = st.selectbox("Filter by Date:", ["All"] + sorted(records_df['date_str'].unique().tolist(), reverse=True))
            with col_f3:
                filter_type = st.selectbox("Filter by TH / PH:", ["All", "TH", "PH"])

            filtered_df = records_df.copy()
            if filter_class != "All":
                filtered_df = filtered_df[filtered_df['class_name'] == filter_class]
            if filter_date != "All":
                filtered_df = filtered_df[filtered_df['date_str'] == filter_date]
            if filter_type != "All":
                filtered_df = filtered_df[filtered_df['session_type'] == filter_type]

            total_records = len(filtered_df)
            total_present = len(filtered_df[filtered_df['status'] == 'P'])
            total_absent = len(filtered_df[filtered_df['status'] == 'A'])
            att_pct = (total_present / total_records * 100) if total_records > 0 else 0

            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Total Lectures Conducted", filtered_df[['class_name', 'subject_name', 'date_str', 'time_str']].drop_duplicates().shape[0])
            m2.metric("Overall Attendance %", f"{att_pct:.1f}%")
            m3.metric("Total Present Marks", total_present)
            m4.metric("Total Absent Marks", total_absent)

            st.divider()

            c1, c2 = st.columns(2)
            with c1:
                st.subheader("Attendance % by Subject")
                sub_stats = filtered_df.groupby('subject_name')['status'].apply(lambda x: (x == 'P').mean() * 100).reset_index(name='Attendance %')
                st.bar_chart(sub_stats.set_index('subject_name'))

            with c2:
                st.subheader("Daily Absentee Count")
                daily_abs = filtered_df[filtered_df['status'] == 'A'].groupby('date_str').size().reset_index(name='Absent Students')
                if not daily_abs.empty:
                    st.line_chart(daily_abs.set_index('date_str'))
                else:
                    st.caption("No absentees in selected filter.")

            st.subheader("Absent Students Log")
            absent_log = filtered_df[filtered_df['status'] == 'A'][
                ['date_str', 'time_str', 'class_name', 'subject_name', 'session_type', 'marked_by', 'enrollment_no', 'student_name']
            ]
            st.dataframe(absent_log, use_container_width=True, hide_index=True)

            st.subheader("Student-Wise Attendance Summary")
            student_summary = filtered_df.groupby(['class_name', 'enrollment_no', 'student_name']).agg(
                Total_Lectures=('status', 'count'),
                Present=('status', lambda x: (x == 'P').sum()),
                Absent=('status', lambda x: (x == 'A').sum())
            ).reset_index()
            student_summary['Percentage (%)'] = (student_summary['Present'] / student_summary['Total_Lectures'] * 100).round(2)
            st.dataframe(student_summary, use_container_width=True, hide_index=True)

            out_buffer = io.BytesIO()
            with pd.ExcelWriter(out_buffer, engine='openpyxl') as writer:
                absent_log.to_excel(writer, sheet_name="Absent_Log", index=False)
                student_summary.to_excel(writer, sheet_name="Student_Percentages", index=False)

            st.download_button(
                label="Download Full HOD Excel Report",
                data=out_buffer.getvalue(),
                file_name=f"HOD_Attendance_Report_{datetime.now().strftime('%Y%m%d')}.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            )

    # --- TAB 2: FACULTY USER MANAGEMENT ---
    with tab_users:
        st.subheader("Create & Manage Faculty Accounts")
        u_col1, u_col2 = st.columns([1, 1.5])

        with u_col1:
            with st.form("create_user_form"):
                st.markdown("**Add New User**")
                new_uname = st.text_input("Username (e.g., prof_patil)")
                new_fname = st.text_input("Full Name (e.g., Prof. R. Patil)")
                new_role = st.selectbox("Assign Role", ["Subject Teacher", "Class Teacher", "HOD"])
                new_pwd = st.text_input("Temporary Password", type="password")
                
                if st.form_submit_button("Create Account", type="primary"):
                    if new_uname and new_fname and len(new_pwd) >= 6:
                        try:
                            conn = get_connection()
                            c = conn.cursor()
                            c.execute(
                                "INSERT INTO users (username, full_name, password_hash, role) VALUES (%s, %s, %s, %s)",
                                (new_uname.strip(), new_fname.strip(), hash_password(new_pwd), new_role)
                            )
                            conn.commit()
                            c.close()
                            conn.close()
                            st.success(f"Account created for {new_fname} ({new_role}).")
                            st.rerun()
                        except psycopg2.IntegrityError:
                            st.error("That username already exists.")
                    else:
                        st.warning("Fill all fields and use a password of at least 6 characters.")

        with u_col2:
            st.markdown("**Existing Accounts**")
            conn = get_connection()
            users_df = pd.read_sql_query("SELECT user_id, username, full_name, role FROM users ORDER BY user_id", conn)
            conn.close()
            st.dataframe(users_df, use_container_width=True, hide_index=True)

            deletable_users = users_df[users_df['username'] != current_user['username']]['username'].tolist()
            if deletable_users:
                del_user = st.selectbox("Select User to Remove:", deletable_users)
                if st.button("Delete Selected User"):
                    conn = get_connection()
                    c = conn.cursor()
                    c.execute("DELETE FROM users WHERE username = %s", (del_user,))
                    conn.commit()
                    c.close()
                    conn.close()
                    st.success(f"Removed user `{del_user}`.")
                    st.rerun()
