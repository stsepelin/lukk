#!/usr/bin/env bash
set -euo pipefail

openssl genpkey -algorithm ML-DSA-44 | php -r '
  $key = openssl_pkey_get_private(stream_get_contents(STDIN));
  if (!$key || !openssl_sign("coverage", $signature, $key, 0)
      || openssl_verify("coverage", $signature, openssl_pkey_get_details($key)["key"], 0) !== 1) {
      throw new RuntimeException("PHP requires ML-DSA-44 support with digest 0.");
  }
'
