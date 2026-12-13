# College Attendance Management Portal (Neon PostgreSQL + Streamlit)

## Deployment Steps
1. Create a free PostgreSQL database on https://neon.com and copy your Pooled Connection String.
2. Upload `app.py`, `requirements.txt`, and `.gitignore` to a GitHub repository.
3. Deploy on https://share.streamlit.io and paste your `DATABASE_URL` inside **Settings -> Secrets**:
   ```toml
   DATABASE_URL = "postgresql://user:password@ep-xyz-pooler.aws.neon.tech/neondb?sslmode=require"
   ```

## Default Starter Credentials
- **HOD:** `hod` / `admin123`
- **Class Teacher:** `classteacher1` / `class123`
- **Subject Teacher:** `teacher1` / `teach123`
