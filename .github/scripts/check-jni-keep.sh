#!/bin/sh
# Every class the JNI bridge (android/native) names, which it creates by
# name through a constructor, needs a keep rule for its constructors in
# android/app/proguard-rules.pro: R8 removes constructors only JNI calls,
# and release builds then fail with NoSuchMethodError (as v0.2.0 to
# v0.2.2 did for enrollment).
set -eu
cd "$(dirname "$0")/../.."
rules=android/app/proguard-rules.pro
classes=$(grep -rhoE 'jni_str!\("dev/nefario/weft/[A-Za-z0-9_$]+"\)' android/native/src |
  sed -E 's/.*"(.*)".*/\1/; s#/#.#g' | sort -u)
[ -n "$classes" ] || { echo "no JNI classes found in android/native/src" >&2; exit 1; }
missing=0
for class in $classes; do
  if ! grep -qxF -- "-keep class $class { <init>(...); }" "$rules"; then
    echo "$rules: missing '-keep class $class { <init>(...); }' (android/native creates it)" >&2
    missing=1
  fi
done
exit $missing
