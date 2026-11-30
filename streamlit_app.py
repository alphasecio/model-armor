"""Model Armor demo for running outside Google Cloud.

If local credentials are available (a file named by GOOGLE_APPLICATION_CREDENTIALS,
or the gcloud application default credentials file), they are used and the
project is fixed by configuration. Otherwise each user uploads their own service
account key, which is parsed in memory, kept only in that user's session, and
never written to disk or the environment.
"""

import hashlib
import json
import os
from typing import Optional

import streamlit as st
from google.auth.exceptions import GoogleAuthError
from google.oauth2 import credentials as user_credentials
from google.oauth2 import service_account

from core import CLOUD_PLATFORM_SCOPE, GoogleAuth, run

ADC_FILENAME = "application_default_credentials.json"


def _credentials_from_info(info, allow_user_credentials: bool):
    """Return (credentials, project_id) for parsed credential JSON, or raise ValueError."""
    kind = info.get("type") if isinstance(info, dict) else None
    if kind == "service_account":
        credentials = service_account.Credentials.from_service_account_info(info, scopes=[CLOUD_PLATFORM_SCOPE])
        return credentials, info.get("project_id", "")
    if kind == "authorized_user" and allow_user_credentials:
        # Created by `gcloud auth application-default login`; keeps the scopes granted at login.
        credentials = user_credentials.Credentials.from_authorized_user_info(info)
        return credentials, info.get("quota_project_id", "")
    raise ValueError("unsupported credential type")


def _local_credentials_source() -> Optional[tuple[str, str]]:
    """Return (label, path) of local credentials, or None if there are none."""
    env_path = os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if env_path:
        return "GOOGLE_APPLICATION_CREDENTIALS", env_path

    # Same location gcloud writes application default credentials to.
    config_dir = os.getenv("CLOUDSDK_CONFIG", "").strip()
    if not config_dir:
        if os.name == "nt":
            appdata = os.getenv("APPDATA", "").strip()
            config_dir = os.path.join(appdata, "gcloud") if appdata else ""
        else:
            config_dir = os.path.join(os.path.expanduser("~"), ".config", "gcloud")
    path = os.path.join(config_dir, ADC_FILENAME) if config_dir else ""
    return ("gcloud application default credentials", path) if path and os.path.isfile(path) else None


def _local_credentials():
    """Load local credentials once per session: (credentials, project_id, label, error)."""
    if "local_credentials" not in st.session_state:
        result = (None, "", "", None)
        source = _local_credentials_source()
        if source is not None:
            label, path = source
            try:
                with open(path, encoding="utf-8") as f:
                    credentials, project = _credentials_from_info(json.load(f), allow_user_credentials=True)
                result = (credentials, project, label, None)
            except (OSError, ValueError, GoogleAuthError):
                result = (None, "", label, f"Could not load local credentials from {label}; upload a key instead.")
        st.session_state.local_credentials = result
    return st.session_state.local_credentials


def _local_auth_ui(credentials, key_project: str, label: str) -> GoogleAuth:
    # Server-side credentials: the project is fixed by configuration, like the Cloud Run app.
    project_id = os.getenv("GOOGLE_CLOUD_PROJECT_ID") or key_project or ""
    st.text_input("**Credentials**", value=f"Local ({label})", disabled=True)
    st.text_input(
        "**Project ID**",
        value=project_id,
        disabled=True,
        help="Set by the GOOGLE_CLOUD_PROJECT_ID environment variable.",
    )
    problem = None if project_id else "Google Cloud project ID is not configured. Set GOOGLE_CLOUD_PROJECT_ID."
    return GoogleAuth(credentials=credentials, project_id=project_id, cache_key="local", problem=problem)


def _upload_auth_ui() -> GoogleAuth:
    creds_file = st.file_uploader("**Google Cloud credentials file**", type="json", max_upload_size=1)

    credentials, key_project, cache_key = None, "", ""
    if creds_file is None:
        st.session_state.pop("service_account", None)
    else:
        raw = creds_file.getvalue()
        cache_key = hashlib.sha256(raw).hexdigest()
        cached = st.session_state.get("service_account")
        if cached is None or cached[0] != cache_key:
            try:
                credentials, key_project = _credentials_from_info(json.loads(raw), allow_user_credentials=False)
                st.session_state.service_account = (cache_key, credentials, key_project)
            except (ValueError, GoogleAuthError):
                st.session_state.pop("service_account", None)
                st.error("That file is not a valid service account key.")
                cache_key = ""
        else:
            _, credentials, key_project = cached

    project_id = st.text_input("**Project ID**", value=os.getenv("GOOGLE_CLOUD_PROJECT_ID") or key_project).strip()

    problem = None
    if credentials is None:
        problem = "Please upload a Google Cloud service account key file."
    elif not project_id:
        problem = "Please provide the Google Cloud project ID."
    return GoogleAuth(credentials=credentials, project_id=project_id, cache_key=cache_key, problem=problem)


def auth_ui() -> GoogleAuth:
    credentials, key_project, label, error = _local_credentials()
    if credentials is not None:
        return _local_auth_ui(credentials, key_project, label)
    if error:
        st.warning(error)
    return _upload_auth_ui()


run(auth_ui)
