# testium-sample-public

Sample Rust project used to verify the testium GitHub Action in a real
public repository (ccvass/testium#56).

The `main` branch is clean and its workflow passes. The feature branch adds
findings so the workflow fails the quality gate while the SARIF report is
still uploaded to code scanning.
