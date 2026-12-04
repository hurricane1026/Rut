#!/usr/bin/env bash
set -euo pipefail

# Pin LLVM's repository signing key, rather than trusting a failed or substituted download.
readonly expected_fingerprint=6084F3CF814B57C1CF12EFD515CF4D18AF4F7421
key_file=$(mktemp)
trap 'rm -f "$key_file"' EXIT
curl --ipv4 --fail --silent --show-error --location --retry 5 --retry-all-errors \
  --retry-delay 2 --connect-timeout 10 --max-time 60 \
  https://apt.llvm.org/llvm-snapshot.gpg.key --output "$key_file"
gpg --batch --show-keys --with-colons "$key_file" | awk -F: -v expected="$expected_fingerprint" '
  $1 == "pub" { count++ }
  $1 == "fpr" && !fingerprint { fingerprint = $10 }
  END { if (count != 1 || fingerprint != expected) exit 1 }
'
sudo install -m 0644 "$key_file" /usr/share/keyrings/rut-llvm-archive.asc
printf '%s\n' 'deb [signed-by=/usr/share/keyrings/rut-llvm-archive.asc] https://apt.llvm.org/noble/ llvm-toolchain-noble-22 main' | \
  sudo tee /etc/apt/sources.list.d/llvm.list > /dev/null

# A failed index refresh must not silently reuse stale lists.
for attempt in 1 2 3; do
  apt_options=(-o Acquire::Retries=3 -o Acquire::http::Timeout=30
               -o Acquire::https::Timeout=30 -o APT::Update::Error-Mode=any)
  if (( attempt > 1 )); then apt_options+=(-o Acquire::ForceIPv4=true); fi
  if sudo apt-get "${apt_options[@]}" update; then
    exit 0
  fi
  if (( attempt == 3 )); then exit 1; fi
  sleep "$((attempt * 2))"
done
