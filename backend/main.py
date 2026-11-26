
"""
AI-IPS
Artificial Intelligence Intrusion Prevention System

Phase 1: Environment verification
"""

import sys
import platform

APP_NAME = "AI-IPS"
APP_VERSION = "0.1.0"


def main():
    print("=" * 45)
    print(f"  {APP_NAME} - Network Security System")
    print("=" * 45)

    print(f"Version: {APP_VERSION}")
    print(f"Python: {sys.version.split()[0]}")
    print(f"Operating System: {platform.system()}")

    print("\n[+] Environment initialized")
    print("[+] AI detection modules: Pending")
    print("[+] Packet analyzer: Pending")
    print("[+] Prevention engine: Disabled")
    print("\nAI-IPS is ready for Phase 2 development.")


if __name__ == "__main__":
    main()
