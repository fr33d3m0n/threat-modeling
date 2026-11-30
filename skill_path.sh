#!/bin/sh
# Threat Modeling Skill | Version 3.3.0 (20261130b) | https://github.com/fr33d3m0n/threat-modeling | License: BSD-3-Clause

# POSIX Skill Path Detection Helper for threat-modeling skill
# Usage: SKILL_PATH=$(sh skill_path.sh)
#        python3 "$SKILL_PATH/scripts/unified_kb_query.py" --stride spoofing

set -eu
unset CDPATH 2>/dev/null || true

SKILL_NAME="threat-modeling"

# 1. Check $SKILL_PATH (Codex sets this; F-09: require SKILL.md presence)
if [ -n "${SKILL_PATH:-}" ] && [ -d "${SKILL_PATH}" ] && [ -f "${SKILL_PATH}/SKILL.md" ]; then
    (CDPATH= cd -- "${SKILL_PATH}" && pwd)
    exit 0
fi

# 2. Check $CLAUDE_SKILL_DIR (Claude Code sets this; F-09: require SKILL.md presence)
if [ -n "${CLAUDE_SKILL_DIR:-}" ] && [ -d "${CLAUDE_SKILL_DIR}" ] && [ -f "${CLAUDE_SKILL_DIR}/SKILL.md" ]; then
    (CDPATH= cd -- "${CLAUDE_SKILL_DIR}" && pwd)
    exit 0
fi

# 3. Check if running from skill directory itself
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
if [ -f "${SCRIPT_DIR}/SKILL.md" ]; then
    printf '%s\n' "${SCRIPT_DIR}"
    exit 0
fi

# 4. Probe known install paths (F-09: require SKILL.md presence)
for candidate in \
    "${HOME}/.codex/skills/${SKILL_NAME}" \
    "${HOME}/.claude/skills/${SKILL_NAME}" \
    "${HOME}/.e1/skills/${SKILL_NAME}" \
    "${HOME}/.gemini/antigravity-cli/skills/${SKILL_NAME}" \
    ".codex/skills/${SKILL_NAME}" \
    ".claude/skills/${SKILL_NAME}" \
    ".e1/skills/${SKILL_NAME}"
do
    if [ -d "${candidate}" ] && [ -f "${candidate}/SKILL.md" ]; then
        (CDPATH= cd -- "${candidate}" && pwd)
        exit 0
    fi
done

echo "Error: ${SKILL_NAME} skill not found" >&2
echo "Install locations checked:" >&2
echo "  - \$SKILL_PATH (env)" >&2
echo "  - \$CLAUDE_SKILL_DIR (env)" >&2
echo "  - ${SCRIPT_DIR}/ (script location)" >&2
echo "  - ~/.codex/skills/${SKILL_NAME}" >&2
echo "  - ~/.claude/skills/${SKILL_NAME}" >&2
echo "  - ~/.e1/skills/${SKILL_NAME}" >&2
echo "  - ~/.gemini/antigravity-cli/skills/${SKILL_NAME}" >&2
echo "  - .codex/skills/${SKILL_NAME}" >&2
echo "  - .claude/skills/${SKILL_NAME}" >&2
echo "  - .e1/skills/${SKILL_NAME}" >&2
exit 1
