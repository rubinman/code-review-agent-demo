# Code Review Agent

A dependency-light CI agent that reviews git diffs and flags:
- changes to protected core paths
- disallowed patterns such as shell execution or credential literals
- layer violations in common controller/core layouts
- large risky changes that deserve human review

## Files
- `code_review_agent.py` - the executable review agent
- `code_review_policy.example.json` - starter policy file

## Usage

```bash
python code_review_agent.py \
  --repo . \
  --base origin/main \
  --head HEAD \
  --policy code_review_policy.json \
  --output review-report.json \
  --human
```

Exit codes:
- `0` - no blocking findings
- `1` - blocking findings were detected
- `2` - git/policy/runtime error

## Policy file
The policy file is JSON. Example:

```json
{
  "protected_paths": ["src/core/**", "src/security/**"],
  "protected_symbols": ["TransactionManager"],
  "allow_paths": ["docs/**"],
  "banned_regexes": ["\\bexec\\s*\\(", "(?i)password\\s*[:=]"],
  "large_change_threshold": 120,
  "protected_change_threshold": 20
}
```

## GitHub Actions sketch

```yaml
name: code-review-agent
on:
  pull_request:
    types: [opened, synchronize, reopened]

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run review agent
        run: |
          python tools/code_review_agent.py \
            --repo . \
            --base origin/${{ github.base_ref }} \
            --head ${{ github.sha }} \
            --policy code_review_policy.json \
            --output review-report.json \
            --human
      - name: Upload report
        uses: actions/upload-artifact@v4
        with:
          name: review-report
          path: review-report.json
```
