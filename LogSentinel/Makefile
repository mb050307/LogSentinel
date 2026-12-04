# ==============================================================================
# LOGSENTINEL: Makefile
# Course: Linux & Shell Programming (CSET-213)
# ==============================================================================

.PHONY: all install test demo status report clean help web dashboard

all: install

help:
	@echo "LogSentinel Build & Execution Automation"
	@echo "Available targets:"
	@echo "  make install   - Verify dependencies and set execution permissions"
	@echo "  make test      - Run automated evaluation test suite (all 5 scenarios)"
	@echo "  make demo      - Execute live demo of Attack Scenarios (Brute Force + RevShell)"
	@echo "  make status    - Display configuration, active detection rules & sources"
	@echo "  make report    - List all generated security incident reports"
	@echo "  make web       - Launch LogSentinel Interactive Web SOC Dashboard"
	@echo "  make clean     - Remove generated reports and temporary files"

install:
	@bash install.sh

test:
	@bash bin/logsentinel test

demo:
	@echo "=== DEMO 1: Replaying Scenario 2 (SSH Brute-Force to Compromise) ==="
	@bash bin/logsentinel replay ssh_brute_force
	@echo ""
	@echo "=== DEMO 2: Replaying Scenario 5 (Reverse Shell & Rogue Beacon) ==="
	@bash bin/logsentinel replay reverse_shell

status:
	@bash bin/logsentinel status

report:
	@bash bin/logsentinel report

web: dashboard

dashboard:
	@bash open_dashboard.sh

clean:
	@rm -rf reports/*.md reports/*.json reports/*.scored reports/*.cand reports/*.txt /tmp/logsentinel_*
	@printf 'window.LOGSENTINEL_BASH_REPORTS = [];\n' > web/generated_reports.js
	@echo "[CLEAN] Cleaned all generated reports and temporary buffers."
