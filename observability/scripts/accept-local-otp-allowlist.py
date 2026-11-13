#!/usr/bin/env python3
"""Run the owner-approved local OTP allowlist acceptance; never touches AWS."""
import argparse
import os
from pathlib import Path
import subprocess

from local_otp_evidence import private_directory

ROOT = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("output", type=Path)
parser.add_argument("--confirm-local-otp", action="store_true",
                    help="confirm the isolated local test-account OTP configuration")
args = parser.parse_args()
if not args.confirm_local_otp:
    parser.error("--confirm-local-otp is required")
private_directory(args.output)
environment = {key: value for key, value in os.environ.items()
               if not key.startswith(("APP_MAIL_", "FLARE_LIVE_"))}
environment.update(FLARE_LOCAL_OTP_ACCEPTANCE="true",
                   APP_SENSITIVE_ACTION_CONFIRMATION_ENABLED="true",
                   APP_SENSITIVE_ACTION_CONFIRMATION_ACCOUNT_ALLOWLIST="confirmation-password,confirmation-email,confirmation-mail-fault,confirmation-db-fault,confirmation-password-runtime",
                   JDK_JAVA_OPTIONS="-Xmx512m -XX:ActiveProcessorCount=2",
                   MAVEN_OPTS="-Xmx128m")
result = subprocess.run(["mvn", "-q", "-f", "backend/pom.xml",
                         "-Dtest=SensitiveActionLocalAllowlistAcceptanceTest", "test"],
                        cwd=ROOT, env=environment, timeout=250)
raise SystemExit(result.returncode)
