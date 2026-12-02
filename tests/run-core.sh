#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
javac -encoding UTF-8 -d "$D" src/main/java/com/qst/security/PasswordPolicy.java src/main/java/com/qst/security/AttackDetector.java tests/CoreTest.java
java -cp "$D" CoreTest
