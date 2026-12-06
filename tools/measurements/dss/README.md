# DSS measurements

A small Java harness that measures [DSS](https://github.com/esig/dss) 6.5.1 on a JVM, following the [measurement protocol](../../../docs/project/measurements.md) of goal G4. It times the prepare and assemble steps of PAdES and of CAdES with detached content, on the 1 MB and 20 MB inputs of the protocol, and reads the peak memory over a series of runs, the peak memory of one call and the start-up time of the JVM. It also measures the minimal set of JAR files and the smallest Java runtime for it. The results are recorded in the protocol document, under *Results*.

## Licensing

The code of this harness is written for sigillum and licensed like the rest of the repository, under Apache-2.0 OR MIT. DSS, under LGPL-2.1, is resolved by Maven from Maven Central, as for [`tools/dss-oracle`](../../dss-oracle/README.md). No artefact that contains DSS is committed, published or distributed. The Maven dependencies are listed below and checked by hand whenever they change.

## Building

The harness needs Java 21 or later and Maven.

```
mvn -B verify
```

The DSS version is set in `pom.xml` (property `dss.version`) and must be that of `tools/dss-oracle/pom.xml`: `VersionPinTest` fails when the two differ, so that the measurements and the oracle use the same DSS. The runtime dependencies are copied to `target/lib`, and `target/dss-measurements.jar` names them in its manifest.

Continuous integration builds and tests the harness on Linux, then signs once in each format through the measured path in a network namespace without network, in `.github/workflows/dss-measurements.yml`. It never runs the measurements, which need a quiet machine.

## Measuring

1. Make sure the machine is quiet: no build, test, fuzzer or other heavy process may run. `run.sh` records the load at the start, after each measurement and at the end.
2. Run a session, then a second one:

   ```
   QUIET_LOAD=3 JAVA=<path to java> ./run.sh <output directory>/session-1
   QUIET_LOAD=3 JAVA=<path to java> ./run.sh <output directory>/session-2
   ```

   With `QUIET_LOAD` set, each JVM that measures waits until the load average over one minute is below it and no process uses more than 20% of a CPU, for at most 10 minutes, and the waits are recorded. The sessions of 2026-11-07 and the reference session of 2026-12-05 used 3 on 10 cores.

3. Print the tables of both sessions and the comparison of their medians:

   ```
   java -jar target/dss-measurements.jar report <output directory>/session-1 <output directory>/session-2
   ```

4. Find the minimal set of JAR files, its size, and the smallest Java runtime for it with `JAVA=<path to java of a JDK> ./jars.sh`.
5. Before committing, cut `conditions.txt` of each session down to its `==` lines and the load averages of its `uptime` lines, so that no process, user or local time of the machine is published. Then keep the two session directories under `results/<date>`, and record the figures in the protocol document.

A session runs every measurement in its own JVM, with `-Xms512m -Xmx2g -XX:+UseG1GC`. The sessions of 2026-10-27 ran before `-Xms512m` was pinned, with the default initial heap of the JVM, which was 512 MiB on that machine. A session writes:

| File | Content |
| --- | --- |
| `environment.txt` | The commit of the harness, the JVM options, the output of `java -version`, and the operating system, CPU and memory of the machine, without its host name |
| `conditions.txt` | The load at the start, after each measurement and at the end, and the busiest processes at the start. The busiest processes at every reading go to a temporary file outside the repository, named at the end of the run, for the person measuring. Before results are committed, `conditions.txt` is cut down to the time, the waits and the load of each reading (step 5): the processes of the machine are not published |
| `inputs/SHA256SUMS` | The SHA-256 digests of the input documents, which are regenerated and then removed |
| `<operation>-<size>/summary.properties` | The figures and readings of one measurement, and the versions and settings of its JVM |
| `<operation>-<size>/runs.csv` | The duration of the cold call, of every warm-up run and of every timed run, in nanoseconds |
| `single-<operation>-<size>-<n>/summary.properties` | The peak memory of one call, in the fresh JVM number n of 5, with the counter before the call, the peak heap use and the duration of the call |

## What is measured

The modes of `target/dss-measurements.jar` follow the protocol:

| Mode | What it does |
| --- | --- |
| `inputs --out <directory>` | Writes the input documents `input-1mb.pdf` and `input-20mb.pdf`, and prints their SHA-256 digests |
| `state --format pades\|cades --document <file> --testdata <directory> --out <file>` | Runs prepare once, signs the data to be signed with the test key, and saves the state of DSS with the signature value and the size and SHA-256 digest of the document, for the assemble measurements |
| `measure --operation <operation> --document <file> [--state <file>] --testdata <directory> [--runs <count>] --out <directory>` | Runs one measurement: `pades-prepare`, `pades-assemble`, `cades-prepare` or `cades-assemble` |
| `single --operation <operation> --document <file> [--state <file>] --testdata <directory> --out <directory>` | Measures the peak memory of one call: one call of the operation in this JVM, between two readings of the counter |
| `describe --format pades\|cades --document <file> --testdata <directory>` | Prints the signed attributes of a signature |
| `smoke --testdata <directory>` | Signs once in each format through the measured path, and prints the SHA-256 digest of each signature |
| `jar-size <jar>...` | Prints the number of files, their size as distributed, and their uncompressed content, the total size of their entries |
| `tree-size <directory>` | Prints the total size of the files under a directory, such as a runtime image |
| `report <session 1> <session 2>` | Prints the tables of two sessions and the comparison of their medians |

Exit codes: 0 success, 1 failure, 2 usage error.

**Inputs.** `InputDocument` writes each PDF directly from ISO 32000-1:2008: pages of 70 lines of text in Helvetica, uncompressed content streams, a classic cross-reference table and no signature. The 1 MB and 20 MB documents differ only in their number of pages, the largest that fits, and in a padding comment at the end of the last content stream, which makes the size exact. The digests are recorded in the protocol document.

**Signing.** Signatures are at baseline B-B, with ECDSA P-256 and SHA-256, the signer `pki/signer-p256` of the test PKI with the chain `pki/ca-ecdsa` and `pki/root-ca`, and the signing time 2029-12-16T10:00:00Z. DSS gets a certificate verifier without any source of certificates, revocation data or timestamps, so it has nothing to fetch. The private-key operation is made outside DSS and outside the timed section, by ECDSA with the deterministic nonces of RFC 6979, so every signature is the same on every run.

**The state between the steps.** DSS keeps its state in the signature parameters. For PAdES, `getDataToSign` stores in them the digest and the prepared revision of the document, and `signDocument` inserts the signature into that revision when it finds them. For CAdES, `signDocument` computes everything again. `signDocument` clears the state at its end. The parameters are serialisable, so the harness saves them with Java object serialisation after a prepare run in a separate process, and every assemble run loads a fresh copy outside the timed section. This differs from the serialisable state of ADR-0005: it holds the whole prepared revision, and only the same DSS version can load it. The saved state names its document by size and SHA-256 digest, and a measurement refuses a state of another document before it starts. A state is read with limits: only classes of DSS, Bouncy Castle and the Java platform, no array longer than the saved state, at most 64 levels and 100,000 references. These checks catch a mistake, such as the state of another input or of another DSS version; they do not make a crafted state safe to read. The harness reads only states that its own `state` mode wrote on the same machine, as `run.sh` does, and a state from anywhere else must not be given to it.

**One run.** Only the call of DSS is timed, with `System.nanoTime()`. Before each run, outside the timed section, the harness makes a new document object over the same bytes, because DSS keeps the digests that it computes in the document object, and new parameters for prepare or a fresh copy of the state for assemble. After each run, it checks that the output is the same as that of the cold call. DSS derives the file identifier of the PAdES revision from the name of the document, so the name is always `input.pdf`.

**Cold call.** The cold call is the first call of the operation in a fresh JVM. Before it, outside the figure, the JVM has loaded the harness, read the inputs, loaded the test key and certificates with DSS (`Dss.load`), created the services and certificate verifier of DSS and the signature parameters, and, for assemble, loaded the saved state. The classes that these steps use are therefore initialised before the cold call, so it is shorter than the first signature of an application that starts from nothing. The start-up of the JVM is reported separately.

**Figures.** The warm-up continues until the median of the last 20 runs is within 2% of that of the previous 20, and stops after 2,000 runs at most. 100 timed runs follow for 1 MB and 30 for 20 MB. The median of an even count is the mean of the two middle values; the 95th percentile and the quartiles of the interquartile range use the nearest-rank method. The start-up time of the JVM runs from the start of the process, as the operating system records it, to the first statement of `main`, which refers to no class of DSS.

**Memory.** The counter of the platform is read once the inputs and, for assemble, the saved state are loaded, before the cold call, and again after the last timed run: `VmHWM` on Linux, and `ledger_phys_footprint_peak` from `task_info` on macOS, read through JNA. The peak heap use over the same interval comes from the heap use before each garbage collection, as the collectors report it, and the heap use at the end. The notifications of the collectors arrive asynchronously, so the reading waits, for at most 5 s, until every collection that ended in the interval has been notified, and fails otherwise. The readings cover the whole process, so they include what the harness allocates outside the timed sections: a fresh copy of the saved state for every assemble run (about 20 MB for PAdES at 20 MB), the document object, and the reading of each output to compare its digest with that of the cold call. They also include the growth of the heap over hundreds of runs, which G1 allows up to the maximum heap.

**Peak memory of one call.** The `single` mode loads the inputs and, for assemble, the saved state, once, reads the counter, makes one call, and reads the counter again; the digest of the output is computed after the second reading. `run.sh` runs it in 5 fresh JVMs per operation and input size, and `report` gives the median, minimum and maximum of the peaks.

**JAR files.** `jars.sh` starts from the runtime dependencies in `target/lib`, without JNA, which only the harness uses. The build empties `target/lib` before it copies them, and `jars.sh` stops if the directory holds a file that the manifest of the harness does not name, so that no JAR file of an earlier version of a dependency is measured. It removes each JAR file in turn and keeps it out if the smoke mode still gives the same signatures, by their digests, as with every JAR file. It then runs `jdeps --multi-release 21 --ignore-missing-deps --print-module-deps` on the minimal set and `jlink --add-modules <modules> --strip-debug --no-header-files --no-man-pages --output target/runtime`, prints the commands, the module list and the size of the image, and checks that the smoke mode gives the same signatures on that runtime.

## Maven dependencies

Runtime dependencies of the harness, as reported by `license-maven-plugin` for DSS 6.5.1. Test-only dependencies (JUnit) are not included. "GNU Lesser General Public License" is the plugin's wording for DSS, which is licensed under LGPL-2.1.

| Artefact | Version | Licence |
| --- | --- | --- |
| `commons-codec:commons-codec` | 1.18.0 | Apache-2.0 |
| `commons-io:commons-io` | 2.22.0 | Apache-2.0 |
| `commons-logging:commons-logging` | 1.4.0 | Apache-2.0 |
| `eu.europa.ec.joinup.sd-dss:dss-alert` | 6.5.1 | GNU Lesser General Public License |
| `eu.europa.ec.joinup.sd-dss:dss-cades` | 6.5.1 | GNU Lesser General Public License |
| `eu.europa.ec.joinup.sd-dss:dss-cms` | 6.5.1 | GNU Lesser General Public License |
| `eu.europa.ec.joinup.sd-dss:dss-cms-object` | 6.5.1 | GNU Lesser General Public License |
| `eu.europa.ec.joinup.sd-dss:dss-crl-parser` | 6.5.1 | GNU Lesser General Public License |
| `eu.europa.ec.joinup.sd-dss:dss-document` | 6.5.1 | GNU Lesser General Public License |
| `eu.europa.ec.joinup.sd-dss:dss-enumerations` | 6.5.1 | GNU Lesser General Public License |
| `eu.europa.ec.joinup.sd-dss:dss-model` | 6.5.1 | GNU Lesser General Public License |
| `eu.europa.ec.joinup.sd-dss:dss-pades` | 6.5.1 | GNU Lesser General Public License |
| `eu.europa.ec.joinup.sd-dss:dss-pades-pdfbox` | 6.5.1 | GNU Lesser General Public License |
| `eu.europa.ec.joinup.sd-dss:dss-spi` | 6.5.1 | GNU Lesser General Public License |
| `eu.europa.ec.joinup.sd-dss:dss-utils` | 6.5.1 | GNU Lesser General Public License |
| `eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons` | 6.5.1 | GNU Lesser General Public License |
| `net.java.dev.jna:jna` | 5.19.1 | Apache-2.0 OR LGPL-2.1-or-later |
| `org.apache.commons:commons-collections4` | 4.6.0 | Apache-2.0 |
| `org.apache.commons:commons-lang3` | 3.21.0 | Apache-2.0 |
| `org.apache.pdfbox:fontbox` | 3.0.8 | Apache-2.0 |
| `org.apache.pdfbox:pdfbox` | 3.0.8 | Apache-2.0 |
| `org.apache.pdfbox:pdfbox-io` | 3.0.8 | Apache-2.0 |
| `org.bouncycastle:bcpkix-jdk18on` | 1.86 | Bouncy Castle Licence |
| `org.bouncycastle:bcprov-jdk18on` | 1.86 | Bouncy Castle Licence |
| `org.bouncycastle:bcutil-jdk18on` | 1.86 | Bouncy Castle Licence |
| `org.slf4j:slf4j-api` | 2.0.20 | MIT |

Dependabot watches this `pom.xml` through the `maven` entry of `.github/dependabot.yml`. Every DSS artefact takes its version from the property `dss.version`, so the `dss` group updates them together with those of `tools/dss-oracle`, and `VersionPinTest` fails if the two pins differ.

On every change to `pom.xml`, regenerate the list with the command below and compare it with this table. Then update the table, and state in the pull request that the licences were checked.

```
mvn org.codehaus.mojo:license-maven-plugin:2.7.1:add-third-party -Dlicense.excludedScopes=test
```

The list is written to `target/generated-sources/license/THIRD-PARTY.txt`.
