#!/usr/bin/env bash
# Finds the minimal set of JAR files that the operations of the protocol need,
# and measures it (docs/project/measurements.md, "Binary size", desktop JVM).
#
# It starts from the runtime dependencies that Maven copies to target/lib,
# without JNA, which only the harness uses. It removes each JAR file in turn
# and keeps it out if the smoke mode, one prepare and assemble per format on
# the 1 MB input through the measured path, still gives the same signatures.
# Build first with "mvn -B verify".
#
# It then builds the smallest Java runtime for the minimal set: jdeps lists
# the modules that the set needs, and jlink links them into target/runtime.
# The smoke mode must give the same signatures on that runtime.
#
# usage: jars.sh
# The Java launcher is $JAVA, or java on the PATH; jdeps and jlink are taken
# from the same directory, so $JAVA must be that of a JDK.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
testdata=$(cd "$here/../../../testdata" && pwd)
java=${JAVA:-java}
classes=$here/target/classes

# Every JAR file in target/lib must be one that the manifest of the harness
# names, so that no file of an earlier version of a dependency is measured.
manifest=$(unzip -p "$here/target/dss-measurements.jar" META-INF/MANIFEST.MF | tr -d '\r' \
    | awk '/^ / { line = line substr($0, 2); next } { if (line != "") print line; line = $0 } END { print line }' \
    | sed -n 's/^Class-Path: //p')
shopt -s nullglob
for jar in "$here"/target/lib/*.jar; do
    case " $manifest " in
        *" lib/$(basename "$jar") "*) ;;
        *)
            echo "jars.sh: target/lib/$(basename "$jar") is not in the manifest of the harness; build again with mvn -B verify" >&2
            exit 1
            ;;
    esac
done
# And every JAR file that the manifest names must be there.
for entry in $manifest; do
    if [ ! -f "$here/target/$entry" ]; then
        echo "jars.sh: target/$entry, named in the manifest of the harness, is missing; build again with mvn -B verify" >&2
        exit 1
    fi
done

all=()
for jar in "$here"/target/lib/*.jar; do
    case $(basename "$jar") in
        jna-*) ;;
        *) all+=("$jar") ;;
    esac
done

joined() {
    local IFS=:
    echo "$*"
}

# Prints the digests of the signatures, or nothing if the run fails.
smoke() {
    "$java" -cp "$classes:$(joined "$@")" net.cyberverso.sigillum.measurements.dss.Main smoke \
        --testdata "$testdata" 2> /dev/null || true
}

# A set is enough when it gives the same signatures as every JAR file.
reference=$(smoke "${all[@]}")
case $reference in
    *ok) ;;
    *)
        echo "jars.sh: the smoke run fails with every JAR file" >&2
        exit 1
        ;;
esac

needed=("${all[@]}")
for jar in "${all[@]}"; do
    without=()
    for kept in "${needed[@]}"; do
        if [ "$kept" != "$jar" ]; then
            without+=("$kept")
        fi
    done
    if [ "$(smoke "${without[@]}")" = "$reference" ]; then
        echo "not needed: $(basename "$jar")"
        needed=("${without[@]}")
    fi
done

echo "Runtime dependencies without JNA: ${#all[@]} files"
"$java" -cp "$classes:$(joined "${all[@]}")" net.cyberverso.sigillum.measurements.dss.Main jar-size "${all[@]}"
echo "Minimal set: ${#needed[@]} files"
for jar in "${needed[@]}"; do
    echo "  $(basename "$jar") $(wc -c < "$jar" | tr -d ' ')"
done
"$java" -cp "$classes:$(joined "${needed[@]}")" net.cyberverso.sigillum.measurements.dss.Main jar-size "${needed[@]}"

# The runtime. --multi-release 21 reads the classes of the multi-release JAR
# files (Bouncy Castle) for Java 21; --ignore-missing-deps skips optional
# dependencies of the libraries that are not in the set.
bin=$(dirname "$(command -v "$java")")
jdeps=(--multi-release 21 --ignore-missing-deps --print-module-deps)
jlink=(--strip-debug --no-header-files --no-man-pages)
modules=$("$bin/jdeps" "${jdeps[@]}" "${needed[@]}" | tail -n 1)
echo "jdeps ${jdeps[*]} <minimal set>: $modules"
runtime=$here/target/runtime
rm -rf "$runtime"
"$bin/jlink" --add-modules "$modules" "${jlink[@]}" --output "$runtime"
echo "jlink --add-modules $modules ${jlink[*]}, $("$bin/jlink" --version)"
echo "Runtime: $("$java" -cp "$classes:$(joined "${needed[@]}")" net.cyberverso.sigillum.measurements.dss.Main \
    tree-size "$runtime")"
if [ "$("$runtime/bin/java" -cp "$classes:$(joined "${needed[@]}")" net.cyberverso.sigillum.measurements.dss.Main \
    smoke --testdata "$testdata" 2> /dev/null || true)" != "$reference" ]; then
    echo "jars.sh: the smoke run does not give the same signatures on the runtime" >&2
    exit 1
fi
echo "The smoke run gives the same signatures on the runtime."
