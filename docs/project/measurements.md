# Measurements for goal G4

This document sets the protocol for measuring signing latency, memory and binary size, so that the targets of goal G4 in the [charter](charter.md) rest on comparable figures. The same protocol applies to the reference stacks and, later, to sigillum. DSS on a JVM is measured in phase 0, and the EUDI reference stack on Android and iOS at the start of phase 1. The results are recorded in this document, under *Results*, as they are produced.

## Operations

Signing is split into two steps, as described in [ADR-0005](../design/adr/0005-two-step-signing.md). Each step is measured on its own:

| Operation | Input | Output |
| --- | --- | --- |
| PAdES prepare | A PDF document of 1 MB, and one of 20 MB, with the signer's certificate chain | The data to be signed, and the state needed to finish the signature |
| PAdES assemble | The prepared state and a supplied signature value | The signed PDF document |
| CAdES detached prepare | The same 1 MB and 20 MB documents, as binary content | The data to be signed, and the state needed to finish the signature |
| CAdES detached assemble | The prepared state and a supplied signature value | The detached CAdES signature |

In this document, 1 MB is 1,000,000 bytes and 20 MB is 20,000,000 bytes.

An operation that a stack does not provide is recorded as "not provided" and is not replaced by another operation. The signing stack of the EUDI Wallet reference implementation, for example, provides no CAdES.

### Fixed parameters

- **Level.** Signatures are created at baseline level B-B, so that no timestamp or revocation retrieval is involved. A stack that cannot create B-B is reported as a deviation, with any timestamp source replaced by a local stub, and its figures are marked as such. The signed attributes each stack produces are recorded, so that the work done can be compared.
- **Signing time and other variable fields.** The signing time is fixed. Where the stack allows, so are the other fields that would change the data to be signed between runs, such as the document identifier and the dates written by a PAdES incremental update.
- **Prepared state and signature value.** One prepare run is made outside the timed section, and its data to be signed is signed once with a test key. Every timed assemble run reuses that prepared state and signature value. Where a stack's prepared state cannot be reused, each assemble run is preceded, outside the timed section, by its own prepare run and signature.
- **State kept by the stack.** A stack may keep its prepared state inside its own objects rather than in a separate state, as DSS keeps it in its signature parameters, and may change it during assemble. If those objects can be saved with the serialisation of the stack's language, the state counts as saved: it is saved after the prepare run, with the size and SHA-256 digest of the document it belongs to, and each assemble run loads a fresh copy outside the timed section. A state of another document is refused. The result records how the state was saved and its size.
- **Input in memory.** The input document is read into memory before timing starts, so file input and output are excluded. The output is kept in memory.

### Stacks that cannot separate the steps

A stack whose signing call cannot be split is measured as one call with a local test key. The private-key operation is then timed on its own with the same key and reported next to the result. The result is marked as not directly comparable with prepare plus assemble. A stack that separates the steps through a session held in memory, rather than the serialisable state of ADR-0005, is measured step by step, and the difference is noted.

## Inputs

The input documents are generated reproducibly, so that every stack signs the same bytes:

- **Structure.** Each PDF document follows ISO 32000-1:2008, with uncompressed content streams, a classic cross-reference table and no existing signatures. Its pages contain only text in a standard font. The 1 MB and 20 MB files differ only in their number of pages, chosen to reach the stated size. A padding comment at the end of the last content stream makes the size exact.
- **CAdES content.** The binary content for CAdES is the same PDF file read as bytes.
- **Signer.** The signer's certificate chain and key come from the project's test PKI ([ADR-0014](../design/adr/0014-test-pki-and-corpus.md)), with an ECDSA P-256 key and certificate.

The generator and its parameters are recorded with the first results. The SHA-256 digests of the input files are recorded in this document once they are generated, and every result refers to them.

## Metrics

### Latency

The wall-clock time of one operation, measured inside the process with a monotonic clock around the call.

- **Warm-up.** On a JVM, warm-up runs continue until the median of the last 20 runs is within 2% of that of the previous 20, so that just-in-time compilation has settled. The warm-up stops after 2,000 runs at most, and figures that have not settled by then are reported as such. [JMH](https://github.com/openjdk/jmh) may be used instead. On native stacks, at least 10 warm-up runs are made.
- **Runs.** At least 100 timed runs for the 1 MB documents and at least 30 for the 20 MB documents.
- **Figures.** The median, the 95th percentile, the minimum, the maximum and the interquartile range. The median of an even number of runs is the mean of the two middle values. The 95th percentile, and the first and third quartiles whose difference is the interquartile range, use the nearest-rank method: the percentile p of n sorted runs is the run of rank ceil(p / 100 × n), counted from 1.
- **Cold call.** The first call in a fresh process is reported as a separate figure, because it is what a mobile user experiences. For assemble, it is the first assemble call after the prepared state has been loaded. Where the state cannot be saved, the cold assemble call follows a prepare in the same process and is marked as such. On a JVM, start-up time, from process start to the start of `main`, is reported separately as well.

The timed runs are repeated in a second session. If the medians of the two sessions differ by more than 10%, the person running the measurement looks for the cause. Figures whose difference cannot be explained are reported with it, and are not used to set targets.

### Peak memory

The peak memory of a fresh process that runs one operation on one input size, read inside the process from one high-water-mark counter per platform:

| Platform | Counter |
| --- | --- |
| Linux | `VmHWM` in `/proc/self/status` (peak resident set, including shared pages) |
| Android | `VmHWM` in `/proc/self/status` (as on Linux; it includes runtime pages shared with other applications) |
| macOS and iOS | `ledger_phys_footprint_peak` from `task_info` with `TASK_VM_INFO` (the peak of the footprint that iOS uses to limit applications) |

The desktop machine runs Linux or macOS.

The counter is read once the process has loaded its inputs and before the first measured operation, and again after the last run; the difference is reported, with both values. For assemble, the prepared state and the signature value are produced by a separate process and loaded before the first reading, so that the prepare step does not hide the peak of assemble. Where the state cannot be saved, one combined peak for prepare and assemble is reported and marked as such. On a JVM, the heap settings and the garbage collector are recorded, and the peak heap use is reported as well.

This peak covers the cold call, the warm-up and the timed runs, so it includes the growth of the heap over many runs and what the harness allocates between them. It is reported for information. Targets use the peak memory of one call.

### Peak memory of one call

The peak memory of a process that makes a single call, as an application that signs once does:

1. A fresh process loads the input document into memory and, for assemble, the prepared state and signature value produced by a separate process, as above.
2. It reads the counter of the platform, then makes one call of the operation, then reads the counter again. It makes no other call of the operation, no warm-up and no other run.
3. Any work of the harness on the output, such as computing its digest, comes after the second reading.

The second reading is the figure: the peak of the whole process up to the end of the call. It includes the runtime, its start-up, the loaded classes and the inputs, because an application that signs once carries them too. The first reading is reported beside it. On a JVM, the heap settings and the garbage collector are recorded, and the peak heap use during the call is reported as well.

Each operation and input size is measured in 5 fresh processes. The figure is the median of the 5 peaks, reported with their minimum and maximum.

### Binary size

The size that the signing stack adds to an otherwise empty application, built in release mode:

| Platform | How it is measured |
| --- | --- |
| Android | An Android App Bundle built with and without the stack, turned into an APK set with `bundletool build-apks`, and measured with `bundletool get-size total` for a device specification with the `arm64-v8a` ABI only. This gives download sizes. Whether code shrinking (R8) is enabled is recorded |
| iOS | The App Thinning Size Report of Xcode for the recorded iPhone model, with and without the stack |
| Desktop JVM | The minimal set of JAR files needed for the operations: their size as distributed, which is both the download and the installed size of a JVM application, and their uncompressed content, the total size of their entries. The Java runtime is excluded from this figure. It is reported separately as the size of the smallest runtime for the set: `jdeps` lists the modules that the JAR files need, and `jlink` links them into a runtime image, whose files are counted. The JDK, the commands, their options and the module list are recorded, and the operations must give the same output on that runtime |
| Desktop native | The size of the stripped executable with and without the stack |

Each figure states whether it is a download or an installed size, or, for JAR files, their uncompressed content.

## Devices

| Device class | What is recorded |
| --- | --- |
| One mid-range Android device | Manufacturer, model, Android version, CPU, memory |
| One iPhone | Model, iOS version, CPU and memory as published for the model |
| One desktop machine | Manufacturer and model, operating system and version, CPU, memory |

During measurement, mobile devices have at least 80% battery and are not charging. Battery saver or Low Power Mode is off, airplane mode is on, and no other application is in the foreground. Every device runs release builds.

DSS is measured on the desktop machine only, because it does not run on iOS and the EUDI reference implementation does not use it on Android. The EUDI stack is measured on the mobile devices only. Comparisons between these stacks are therefore indirect, through sigillum's own figures on every device.

## What is excluded

- Network time, including the call to a remote signing service, which [ADR-0005](../design/adr/0005-two-step-signing.md) places outside the library.
- The private-key operation, except where it is timed on its own as described above.
- Retrieval of timestamps, certificates and revocation data, which the fixed level avoids.
- File input and output, and the start-up time of a runtime, which is reported separately where it applies.

## Reproducing a result

Every result records:

1. the stack and its version, and the version of each library it depends on;
2. the runtime and build settings: the vendor, version and flags of a JVM; the build configuration, minimum SDK, ABI and R8 setting on Android; the Xcode and Swift versions and build settings on iOS;
3. the device, as described under *Devices*;
4. the signature level, the signed attributes produced, and whether the steps were measured separately;
5. the SHA-256 digests of the input files;
6. the commit of this repository whose harness produced the figures, and the commands used to build and run it, from `tools/measurements/dss`, `tools/measurements/android` or `tools/measurements/ios`;
7. the raw timings and memory readings of every run, kept with the harness output.

A result is reproduced by building and running the same harness at the same commit with the same commands and inputs, on the same device model and operating system version.

## Results

Results for DSS on a JVM are below. Results for the signing stack of the EUDI Wallet reference implementation on Android and on iOS will be added here.

### Inputs

The input documents are generated by `InputDocument` in `tools/measurements/dss`, with the mode `inputs`. Each page holds 70 lines of text in Helvetica at 9 points, one content stream per page. The padding comment is a percent sign followed by `x` characters.

| Input | Pages | SHA-256 |
| --- | --- | --- |
| 1 MB | 170 | `203df880b7bba06be18e85151ce3136ca7cc3157676653d7fab71954f1728a8b` |
| 20 MB | 3,348 | `5125093bd607f049574aabaed799b1884fc3eb717cb7e2aad03eca77e79c71c2` |

### DSS on a JVM, reference session, 2026-12-05

DSS 6.5.1 on a desktop machine, measured with the harness in `tools/measurements/dss`, on a machine left unused for the purpose. These are the reference figures. The stack, the device model, the signatures and the treatment of the state between the steps are as for the sessions of 2026-10-27 below. All four operations are provided, and the steps were measured separately. Every warm-up settled under the rule above, with 40 to 171 runs; 100 timed runs followed for 1 MB and 30 for 20 MB.

**Runtime.** Eclipse Temurin 21.0.13+9 (OpenJDK 64-Bit Server VM), with `-Xms512m -Xmx2g -XX:+UseG1GC`. Class data sharing was on, as by default.

**Device.** As on 2026-10-27, except the operating system: macOS 26.7.3 (build 25G342), where the earlier sessions ran on macOS 26.6.2 (build 25G83).

**Conditions.** The machine was left unused for the sessions, with the display off. No build, test or fuzzer ran. Background processes still ran, and at some readings one of them used most of a core or more. The busiest processes were read at each reading of `conditions.txt` and checked by the person measuring; they are not published. `run.sh` ran with `QUIET_LOAD=3`: before each of the 48 JVMs of a session that measure, it waited until the load average over one minute was below 3 and no process used more than 20% of a CPU. Each session recorded 36 waits, of 15 to 60 s. The load at the readings of `conditions.txt` was 1.14 to 3.16 in session 1 and 1.51 to 2.21 in session 2, on 10 cores. The quiet check runs before each JVM, not during it. Session 1 ran from 22:57:51 to 23:11:08 UTC and session 2 from 23:11:08 to 23:24:09 UTC.

**Outputs.** Every run of an operation gave the same output, and both sessions gave the same outputs as each other and as the earlier sessions. The saved state was 1,035,007 bytes for PAdES at 1 MB, 20,035,020 bytes at 20 MB, and 11,354 bytes for CAdES; these sizes include the size and digest of the document that the state names.

**Latency, session 1.** In milliseconds.

| Operation | Input | Median | 95th percentile | Minimum | Maximum | Interquartile range | Cold call |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PAdES prepare | 1 MB | 2.47 | 2.85 | 2.24 | 4.26 | 0.20 | 140.90 |
| PAdES prepare | 20 MB | 35.04 | 38.38 | 33.13 | 38.77 | 4.19 | 241.22 |
| PAdES assemble | 1 MB | 15.02 | 15.72 | 14.44 | 17.04 | 0.57 | 71.38 |
| PAdES assemble | 20 MB | 285.50 | 286.97 | 275.40 | 288.86 | 2.40 | 329.27 |
| CAdES detached prepare | 1 MB | 4.46 | 4.84 | 4.26 | 6.05 | 0.20 | 102.01 |
| CAdES detached prepare | 20 MB | 80.20 | 81.21 | 79.52 | 82.18 | 0.69 | 177.08 |
| CAdES detached assemble | 1 MB | 4.64 | 5.10 | 4.38 | 5.91 | 0.23 | 66.80 |
| CAdES detached assemble | 20 MB | 80.75 | 81.18 | 79.99 | 81.24 | 0.82 | 146.84 |

**Latency, session 2.** In milliseconds.

| Operation | Input | Median | 95th percentile | Minimum | Maximum | Interquartile range | Cold call |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PAdES prepare | 1 MB | 2.48 | 2.75 | 2.21 | 4.14 | 0.22 | 138.69 |
| PAdES prepare | 20 MB | 36.13 | 39.49 | 33.37 | 39.82 | 4.86 | 238.14 |
| PAdES assemble | 1 MB | 14.76 | 15.27 | 14.41 | 16.80 | 0.37 | 71.23 |
| PAdES assemble | 20 MB | 276.05 | 286.21 | 274.09 | 286.94 | 2.07 | 329.58 |
| CAdES detached prepare | 1 MB | 4.51 | 4.75 | 4.24 | 5.53 | 0.15 | 97.30 |
| CAdES detached prepare | 20 MB | 80.39 | 81.19 | 79.61 | 82.40 | 0.69 | 180.79 |
| CAdES detached assemble | 1 MB | 4.69 | 5.03 | 4.37 | 5.53 | 0.18 | 65.80 |
| CAdES detached assemble | 20 MB | 80.76 | 81.94 | 79.98 | 82.16 | 0.86 | 149.33 |

**Sessions compared.** The medians of the two sessions differ by 0.0% to 3.3%, below the 10% of the protocol:

| Operation | 1 MB | 20 MB |
| --- | --- | --- |
| PAdES prepare | 0.3% | 3.1% |
| PAdES assemble | 1.8% | 3.3% |
| CAdES detached prepare | 1.2% | 0.2% |
| CAdES detached assemble | 1.1% | 0.0% |

For PAdES assemble at 20 MB, most timed runs of a session group around one of two values, about 276 ms or about 286 ms: session 1 around the higher, session 2 around the lower, as in the two sessions of 2026-11-07 in the other order. The difference of 3.3% between the medians comes from that grouping. The readings at which a background process used most of a core or more came after PAdES prepare at 1 MB in session 1, and after CAdES detached assemble at 1 MB and the single calls of PAdES prepare at 20 MB in session 2; the medians of these measurements agree between the sessions within 1.1%, and the peaks of those single calls within 0.4%.

**JVM start-up.** From the start of the process, as macOS records it to the millisecond, to the first statement of `main`, over the eight series of runs of each session:

| Session | Median | Minimum | Maximum |
| --- | --- | --- | --- |
| 1 | 31.4 ms | 30.7 ms | 32.4 ms |
| 2 | 31.2 ms | 30.6 ms | 31.9 ms |

**Peak memory of one call.** The counter is `ledger_phys_footprint_peak`, in MiB (1,048,576 bytes). Each figure is over 5 fresh JVMs; "before" is the counter after the inputs and, for assemble, the state were loaded, and the peak is the counter after the one call.

| Operation | Input | Session 1: before, median | Session 1: peak, median (minimum to maximum) | Session 2: before, median | Session 2: peak, median (minimum to maximum) |
| --- | --- | --- | --- | --- | --- |
| PAdES prepare | 1 MB | 103.3 | 125.9 (125.7 to 126.4) | 102.6 | 125.3 (121.7 to 126.5) |
| PAdES prepare | 20 MB | 139.5 | 259.5 (256.2 to 260.7) | 138.8 | 260.4 (257.0 to 261.8) |
| PAdES assemble | 1 MB | 107.7 | 124.0 (119.5 to 125.2) | 107.2 | 123.5 (121.4 to 123.7) |
| PAdES assemble | 20 MB | 200.6 | 295.6 (289.6 to 295.9) | 200.1 | 296.3 (295.2 to 296.6) |
| CAdES detached prepare | 1 MB | 102.9 | 122.1 (120.5 to 123.0) | 101.3 | 120.2 (118.0 to 121.4) |
| CAdES detached prepare | 20 MB | 138.0 | 224.8 (220.9 to 228.0) | 137.7 | 224.5 (223.8 to 227.1) |
| CAdES detached assemble | 1 MB | 104.8 | 121.6 (117.3 to 122.5) | 102.9 | 118.8 (115.1 to 120.6) |
| CAdES detached assemble | 20 MB | 141.3 | 225.6 (224.5 to 226.4) | 141.8 | 225.9 (224.5 to 226.5) |

The medians of the peaks differ between the sessions by at most 2.3%. The counter before the call includes the JVM, the classes that the harness loaded, the inputs and, for assemble, the state, so the peak is that of a process that has done one signature step, not the memory that the step adds. For PAdES assemble at 20 MB, the counter before the call is about 19 MiB lower than in the sessions of 2026-11-07, and the peak about 3 to 4 MiB lower. The harness now loads the saved state, about 19 MiB, once before the call, not twice; the operating system also changed between these sessions.

**Peak memory over a series.** For information, as described under *Peak memory* above.

| Operation | Input | Session 1: before, after, difference | Session 1: peak heap | Session 2: before, after, difference | Session 2: peak heap |
| --- | --- | --- | --- | --- | --- |
| PAdES prepare | 1 MB | 101.4, 473.6, 372.2 | 359.0 | 104.2, 477.7, 373.5 | 359.1 |
| PAdES prepare | 20 MB | 137.5, 534.0, 396.5 | 327.4 | 140.9, 536.1, 395.2 | 327.5 |
| PAdES assemble | 1 MB | 107.7, 360.5, 252.7 | 292.2 | 108.5, 359.7, 251.2 | 294.2 |
| PAdES assemble | 20 MB | 198.9, 383.4, 184.5 | 232.3 | 200.7, 389.1, 188.3 | 233.1 |
| CAdES detached prepare | 1 MB | 101.9, 342.5, 240.6 | 281.0 | 101.4, 300.8, 199.4 | 245.5 |
| CAdES detached prepare | 20 MB | 141.6, 351.6, 210.0 | 233.0 | 138.1, 349.2, 211.1 | 232.1 |
| CAdES detached assemble | 1 MB | 104.0, 305.0, 201.0 | 232.9 | 106.0, 301.0, 194.9 | 232.5 |
| CAdES detached assemble | 20 MB | 140.7, 360.8, 220.1 | 232.3 | 140.1, 363.8, 223.7 | 231.4 |

As in the earlier sessions, these peaks vary between sessions by more than 10% in places, here for CAdES detached prepare at 1 MB, because they depend on when G1 collects over hundreds of runs. Targets use the peak memory of one call.

**Binary size.** `jars.sh` gave the same result as on 2026-10-27 and 2026-11-07, as its output in `jars.txt` shows: the minimal set is the same 23 files, 15,874,727 bytes as distributed and 32,765,024 bytes of uncompressed content, and the smallest Java runtime for it, with the same four modules, is 81,401,510 bytes. The figures are under *Binary size* below.

**Reproduction.** The sessions ran from a clean, committed harness, at an unpublished commit, 09c8e8e89, which `environment.txt` records without a mark of local changes. The source and scripts of the harness in this repository are those of that commit. After the sessions, `conditions.txt` of each session was cut down to the time, the waits and the load of each reading. `jars.txt` is the output of `jars.sh`, and `report.txt` that of `report`. From `tools/measurements/dss`, with Temurin 21:

```
mvn -B verify
QUIET_LOAD=3 JAVA=<java> ./run.sh results/2026-12-05/session-1
QUIET_LOAD=3 JAVA=<java> ./run.sh results/2026-12-05/session-2
java -jar target/dss-measurements.jar report results/2026-12-05/session-1 results/2026-12-05/session-2
JAVA=<java of a JDK> ./jars.sh
```

The raw timings and memory readings of every run, the environment and the conditions are in `tools/measurements/dss/results/2026-12-05`.

### DSS on a JVM, 2026-11-07

DSS 6.5.1 on a desktop machine, measured with the harness in `tools/measurements/dss`, on a machine left unused for the purpose. These sessions ran with the harness before two corrections: the measurement of one call loaded the saved state twice before the call, and a series loaded it twice before its first reading. The reference session of 2026-12-05 above, run with the corrected harness, replaces them; they are kept as supporting data. The stack, the device, the signatures and the treatment of the state between the steps are as for the sessions of 2026-10-27 below. All four operations are provided, and the steps were measured separately. Every warm-up settled under the rule above, with 40 to 171 runs; 100 timed runs followed for 1 MB and 30 for 20 MB.

**Runtime.** Eclipse Temurin 21.0.13+9 (OpenJDK 64-Bit Server VM), with `-Xms512m -Xmx2g -XX:+UseG1GC`. Class data sharing was on, as by default.

**Conditions.** The machine was left unused for the sessions, with the display off. No build, test or fuzzer ran. Background processes still ran. The busiest processes were read at each reading of `conditions.txt` and checked by the person measuring; they are not published. `run.sh` ran with `QUIET_LOAD=3`: before each of the 48 JVMs of a session that measure, it waited until the load average over one minute was below 3 and no process used more than 20% of a CPU. Each session recorded 36 waits, of 15 to 120 s in session 1 and 15 to 45 s in session 2. The load at the readings of `conditions.txt` was 1.67 to 2.94 in session 1 and 1.25 to 2.97 in session 2, on 10 cores. The quiet check runs before each JVM, not during it. Session 1 ran from 08:18:46 to 08:35:35 UTC and session 2 from 08:35:35 to 08:48:22 UTC.

**Outputs.** Every run of an operation gave the same output, and both sessions gave the same outputs as each other and as the sessions of 2026-10-27. The saved state was 1,035,007 bytes for PAdES at 1 MB, 20,035,020 bytes at 20 MB, and 11,354 bytes for CAdES; these sizes include the size and digest of the document that the state names.

**Latency, session 1.** In milliseconds.

| Operation | Input | Median | 95th percentile | Minimum | Maximum | Interquartile range | Cold call |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PAdES prepare | 1 MB | 2.42 | 2.84 | 2.22 | 4.18 | 0.21 | 140.35 |
| PAdES prepare | 20 MB | 34.32 | 38.90 | 32.70 | 39.02 | 3.90 | 240.15 |
| PAdES assemble | 1 MB | 14.77 | 15.88 | 14.37 | 17.11 | 0.53 | 71.92 |
| PAdES assemble | 20 MB | 276.04 | 286.62 | 274.06 | 286.87 | 2.31 | 328.87 |
| CAdES detached prepare | 1 MB | 4.48 | 4.75 | 4.24 | 5.65 | 0.21 | 99.57 |
| CAdES detached prepare | 20 MB | 80.23 | 80.72 | 79.63 | 80.73 | 0.66 | 181.29 |
| CAdES detached assemble | 1 MB | 4.73 | 5.17 | 4.34 | 5.98 | 0.40 | 69.25 |
| CAdES detached assemble | 20 MB | 80.69 | 81.11 | 79.92 | 82.21 | 0.77 | 150.55 |

**Latency, session 2.** In milliseconds.

| Operation | Input | Median | 95th percentile | Minimum | Maximum | Interquartile range | Cold call |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PAdES prepare | 1 MB | 2.68 | 3.31 | 2.27 | 6.02 | 0.57 | 142.49 |
| PAdES prepare | 20 MB | 35.72 | 38.52 | 32.70 | 39.46 | 4.63 | 239.54 |
| PAdES assemble | 1 MB | 14.78 | 15.55 | 14.33 | 17.65 | 0.53 | 71.98 |
| PAdES assemble | 20 MB | 285.57 | 286.56 | 274.91 | 286.70 | 1.81 | 333.64 |
| CAdES detached prepare | 1 MB | 4.51 | 4.91 | 4.24 | 6.00 | 0.22 | 94.63 |
| CAdES detached prepare | 20 MB | 80.21 | 80.66 | 79.50 | 81.00 | 0.62 | 174.57 |
| CAdES detached assemble | 1 MB | 4.69 | 4.98 | 4.38 | 5.77 | 0.19 | 66.97 |
| CAdES detached assemble | 20 MB | 80.90 | 82.35 | 79.92 | 82.60 | 1.16 | 149.55 |

**Sessions compared.** The medians of the two sessions differ by 0.0% to 4.1%, except PAdES prepare at 1 MB, where they differ by 10.6%:

| Operation | 1 MB | 20 MB |
| --- | --- | --- |
| PAdES prepare | 10.6% | 4.1% |
| PAdES assemble | 0.1% | 3.5% |
| CAdES detached prepare | 0.6% | 0.0% |
| CAdES detached assemble | 0.9% | 0.3% |

The difference for PAdES prepare at 1 MB has a recorded cause. It was the first measurement of session 2. The busiest processes read at its end show a background service of the operating system at 78.8% of a CPU, and the next measurement waited 15 s for a quiet machine. The first 30 timed runs of session 2 took 2.8 to 3.4 ms, with one of 6.0 ms. Without the first 30 runs of each session, the medians are 2.41 ms and 2.57 ms, 6.4% apart. The quiet check of `run.sh` cannot see a background service that starts after a JVM has started. The figures above are as measured.

**JVM start-up.** From the start of the process, as macOS records it to the millisecond, to the first statement of `main`, over the eight series of runs of each session:

| Session | Median | Minimum | Maximum |
| --- | --- | --- | --- |
| 1 | 32.4 ms | 31.3 ms | 33.1 ms |
| 2 | 31.9 ms | 30.9 ms | 43.6 ms |

The slow start-up of session 2 was that of PAdES assemble at 20 MB.

**Peak memory of one call.** The counter is `ledger_phys_footprint_peak`, in MiB (1,048,576 bytes). Each figure is over 5 fresh JVMs; "before" is the counter after the inputs and, for assemble, the state were loaded, and the peak is the counter after the one call.

| Operation | Input | Session 1: before, median | Session 1: peak, median (minimum to maximum) | Session 2: before, median | Session 2: peak, median (minimum to maximum) |
| --- | --- | --- | --- | --- | --- |
| PAdES prepare | 1 MB | 101.5 | 123.7 (122.0 to 128.7) | 102.0 | 124.6 (120.7 to 124.8) |
| PAdES prepare | 20 MB | 140.0 | 260.4 (259.0 to 267.7) | 138.3 | 260.2 (258.0 to 261.1) |
| PAdES assemble | 1 MB | 108.2 | 123.1 (122.3 to 123.8) | 107.3 | 123.1 (122.3 to 125.2) |
| PAdES assemble | 20 MB | 219.1 | 299.0 (297.3 to 300.3) | 219.0 | 300.0 (298.9 to 303.0) |
| CAdES detached prepare | 1 MB | 100.9 | 119.3 (118.6 to 123.6) | 102.3 | 120.0 (117.4 to 123.4) |
| CAdES detached prepare | 20 MB | 139.3 | 225.1 (223.6 to 226.3) | 137.5 | 223.7 (222.9 to 225.4) |
| CAdES detached assemble | 1 MB | 105.8 | 120.8 (119.9 to 122.8) | 105.6 | 122.1 (120.9 to 122.3) |
| CAdES detached assemble | 20 MB | 140.1 | 224.4 (223.5 to 226.9) | 141.2 | 225.9 (224.1 to 227.1) |

The medians of the peaks differ between the sessions by at most 1.1%. The counter before the call includes the JVM, the classes that the harness loaded, the inputs and, for assemble, the state, so the peak is that of a process that has done one signature step, not the memory that the step adds.

**Peak memory over a series.** For information, as described under *Peak memory* above.

| Operation | Input | Session 1: before, after, difference | Session 1: peak heap | Session 2: before, after, difference | Session 2: peak heap |
| --- | --- | --- | --- | --- | --- |
| PAdES prepare | 1 MB | 100.8, 473.9, 373.1 | 359.6 | 101.0, 467.9, 367.0 | 359.3 |
| PAdES prepare | 20 MB | 138.7, 537.5, 398.7 | 326.3 | 139.4, 527.0, 387.6 | 326.4 |
| PAdES assemble | 1 MB | 106.6, 357.0, 250.4 | 292.1 | 107.8, 359.4, 251.6 | 292.3 |
| PAdES assemble | 20 MB | 218.3, 384.4, 166.1 | 233.1 | 220.1, 384.3, 164.2 | 232.3 |
| CAdES detached prepare | 1 MB | 101.6, 307.9, 206.3 | 252.8 | 100.3, 350.0, 249.6 | 281.1 |
| CAdES detached prepare | 20 MB | 137.7, 350.8, 213.1 | 232.3 | 137.0, 347.5, 210.5 | 234.3 |
| CAdES detached assemble | 1 MB | 103.2, 285.7, 182.5 | 209.8 | 105.2, 354.4, 249.2 | 287.9 |
| CAdES detached assemble | 20 MB | 139.9, 361.7, 221.8 | 231.9 | 140.1, 360.9, 220.8 | 232.3 |

As in the sessions of 2026-10-27, these peaks vary between sessions by more than 10% in places, here for CAdES detached at 1 MB, because they depend on when G1 collects over hundreds of runs. Targets use the peak memory of one call.

**Binary size.** `jars.sh` gave the same result as on 2026-10-27, as its output in `jars.txt` shows: the minimal set is the same 23 files, 15,874,727 bytes as distributed and 32,765,024 bytes of uncompressed content, and the smallest Java runtime for it, with the same four modules, is 81,401,510 bytes. The figures are under *Binary size* below.

**Reproduction.** The sessions ran from an uncommitted working tree on top of commit c1c30e4df, which `environment.txt` records with a mark of local changes; that commit does not contain the harness. After the sessions, the harness changed in five ways: the two corrections to the loading of the state named above, and the following three. The `report` command left out the single-call measurements when it read a session from its directory, so its table of the peak memory of one call was empty; the fix changes only how `report` reads a session, and the figures above come from the summaries the sessions wrote. The versions of `maven-enforcer-plugin` and `maven-surefire-plugin` were aligned with those of `tools/dss-oracle`, which changes the build, not the harness. The README describes `QUIET_LOAD`. `conditions.txt` of each session was cut down to the time, the waits and the load of each reading, and `jars.txt` is the output of `jars.sh`. From `tools/measurements/dss`, with Temurin 21:

```
mvn -B verify
QUIET_LOAD=3 JAVA=<java> ./run.sh results/2026-11-07/session-1
QUIET_LOAD=3 JAVA=<java> ./run.sh results/2026-11-07/session-2
java -jar target/dss-measurements.jar report results/2026-11-07/session-1 results/2026-11-07/session-2
JAVA=<java of a JDK> ./jars.sh
```

The raw timings and memory readings of every run, the environment and the conditions are in `tools/measurements/dss/results/2026-11-07`.

### DSS on a JVM, 2026-10-27

DSS 6.5.1 on a desktop machine, measured with the harness in `tools/measurements/dss`. These two sessions ran on a machine that was not idle; they are kept as supporting data. The reference session of 2026-12-05 above gives the reference figures. All four operations are provided, and the steps were measured separately. Every warm-up settled under the rule above, with 40 to 81 runs; 100 timed runs followed for 1 MB and 30 for 20 MB.

**Stack.** DSS 6.5.1 with the PDF backend built on Apache PDFBox (`dss-pades-pdfbox`), `dss-utils-apache-commons` and `dss-cms-object`. The libraries it depends on are Apache PDFBox 3.0.8, Bouncy Castle 1.86, Apache Commons Codec 1.18.0, Commons Collections 4.6.0, Commons IO 2.22.0, Commons Lang 3.21.0, Commons Logging 1.4.0 and SLF4J API 2.0.20, without an SLF4J provider, so DSS does not log.

**Runtime.** Eclipse Temurin 21.0.13+9 (OpenJDK 64-Bit Server VM), with `-Xmx2g -XX:+UseG1GC`: a maximum heap of 2 GiB and the G1 garbage collector. The initial heap was not set; the default of the JVM on this machine was 512 MiB, recorded in each summary. `run.sh` now pins `-Xms512m`, so that later sessions do not depend on the memory of the machine. Class data sharing was on, as by default.

**Device.** Apple MacBook Pro (`MacBookPro18,4`), Apple M1 Max with 10 cores (8 performance, 2 efficiency), 32 GiB of memory, macOS 26.6.2 (build 25G83).

**Conditions.** No build, test or fuzzer ran. Other applications were open, and background services of the operating system were active, one of them at times using more than one core. The load average over one minute was 4.3 to 5.1 in session 1 and 4.5 to 8.5 in session 2, on 10 cores. `conditions.txt` of each session records the load after each measurement; the busiest processes were checked at the same moments. The machine was therefore not quiet, as the README of the harness asks: no build or test ran, but background services did. Session 2 started 9 s after session 1 ended, under the same background load, so the comparison of the sessions tests the repeatability of the figures under these conditions, not under different ones.

**Signatures.** Baseline B-B, ECDSA P-256 with SHA-256, signer `pki/signer-p256` with the chain `pki/ca-ecdsa` and `pki/root-ca`, signing time 2029-12-16T10:00:00Z. DSS needed no timestamp source, so nothing was replaced by a stub. Every run of an operation gave the same output, and both sessions gave the same outputs. The signed attributes, in the order that DSS writes them:

| Format | Signed attributes |
| --- | --- |
| PAdES | 1.2.840.113549.1.9.52, content-type, signing-certificate-v2, message-digest |
| CAdES detached | signing-time, 1.2.840.113549.1.9.52, content-type, mime-type (0.4.0.1733.2.1), signing-certificate-v2, message-digest |

The attribute 1.2.840.113549.1.9.52 is the CMS algorithm protection attribute. PAdES carries the signing time in the signature dictionary instead, as ETSI EN 319 142-1 V1.2.1, clause 6.3, table 1, requires.

**State between the steps.** DSS keeps the prepared state in its signature parameters, not in a separate state as in ADR-0005. For PAdES, prepare stores the digest and the prepared revision of the whole document there, and assemble inserts the signature into that revision. For CAdES, assemble computes the signed attributes and the digest of the content again. The parameters are Java-serialisable, so the harness saved them after prepare, in a separate process, and loaded a fresh copy before each assemble run, outside the timed section. The saved state was 1,034,933 bytes for PAdES at 1 MB, 20,034,946 bytes at 20 MB, and 11,280 bytes for CAdES. The cold assemble call therefore follows a load of the state, not a prepare in the same process. These sizes are those of the format of the sessions; the state now also names the size and SHA-256 digest of its document, which a measurement checks, outside the timed section, before it starts.

**Cold call.** The cold call is the first call of the operation in its JVM. Before it, the harness had read the inputs, loaded the test key and certificates with DSS, created the services and the parameters of DSS and, for assemble, loaded the state. The classes of those steps were therefore initialised before the cold call, which is shorter than the first signature of an application that starts from nothing. The start-up of the JVM is reported below.

**Latency, session 1.** In milliseconds.

| Operation | Input | Median | 95th percentile | Minimum | Maximum | Interquartile range | Cold call |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PAdES prepare | 1 MB | 3.36 | 4.46 | 2.65 | 7.86 | 0.72 | 164.41 |
| PAdES prepare | 20 MB | 36.77 | 40.56 | 33.97 | 40.75 | 4.30 | 251.57 |
| PAdES assemble | 1 MB | 16.01 | 16.95 | 14.87 | 18.52 | 0.63 | 70.52 |
| PAdES assemble | 20 MB | 295.76 | 299.52 | 279.04 | 299.59 | 4.35 | 338.74 |
| CAdES detached prepare | 1 MB | 4.69 | 5.18 | 4.35 | 5.85 | 0.26 | 102.13 |
| CAdES detached prepare | 20 MB | 82.56 | 87.71 | 79.65 | 90.48 | 4.77 | 211.49 |
| CAdES detached assemble | 1 MB | 5.06 | 5.44 | 4.50 | 6.53 | 0.33 | 67.39 |
| CAdES detached assemble | 20 MB | 85.18 | 86.95 | 80.05 | 87.34 | 2.13 | 155.99 |

**Latency, session 2.** In milliseconds.

| Operation | Input | Median | 95th percentile | Minimum | Maximum | Interquartile range | Cold call |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PAdES prepare | 1 MB | 3.27 | 4.17 | 2.35 | 6.85 | 0.56 | 158.31 |
| PAdES prepare | 20 MB | 35.48 | 38.11 | 33.25 | 38.26 | 2.32 | 244.90 |
| PAdES assemble | 1 MB | 16.25 | 16.84 | 15.27 | 18.28 | 0.76 | 70.75 |
| PAdES assemble | 20 MB | 291.53 | 298.11 | 276.64 | 307.43 | 5.96 | 354.18 |
| CAdES detached prepare | 1 MB | 4.66 | 5.04 | 4.27 | 5.72 | 0.42 | 107.05 |
| CAdES detached prepare | 20 MB | 83.78 | 98.69 | 79.63 | 99.51 | 10.48 | 206.89 |
| CAdES detached assemble | 1 MB | 4.90 | 5.40 | 4.48 | 6.23 | 0.27 | 68.04 |
| CAdES detached assemble | 20 MB | 81.83 | 84.45 | 80.01 | 85.78 | 2.84 | 156.79 |

**Sessions compared.** The protocol compares the medians of the timed runs. Those of the two sessions differ by 0.6% to 3.9%, below the 10% of the protocol:

| Operation | 1 MB | 20 MB |
| --- | --- | --- |
| PAdES prepare | 2.8% | 3.5% |
| PAdES assemble | 1.5% | 1.4% |
| CAdES detached prepare | 0.6% | 1.5% |
| CAdES detached assemble | 3.1% | 3.9% |

The other figures vary more. The 95th percentile of CAdES detached prepare at 20 MB is 12.5% higher in session 2, with a wider interquartile range; this coincides with a background service using more than one core, and with the load rising from 4.7 to 8.5. The tails of 30 runs follow such background activity. Only the medians are suitable for setting targets; the 95th percentiles, maxima and cold calls are reported for information.

PAdES assemble takes longer than PAdES prepare. With the saved state, DSS 6.5.1 copies the prepared revision byte by byte to insert the signature (`PAdESUtils.replaceSignature`), which costs more than the PDFBox processing of prepare. This is the path that DSS takes when the parameters of prepare are kept, as the protocol requires.

**JVM start-up.** From the start of the process, as macOS records it to the millisecond, to the first statement of `main`. Each measurement ran in its own JVM, so each session gives eight figures:

| Session | Median | Minimum | Maximum |
| --- | --- | --- | --- |
| 1 | 37.2 ms | 35.6 ms | 39.1 ms |
| 2 | 38.6 ms | 36.1 ms | 91.7 ms |

The two slow start-ups of session 2, 80.6 ms and 91.7 ms, were those of the last two measurements, while a background service used more than one core.

**Peak memory.** The counter is `ledger_phys_footprint_peak`. Each measurement ran in its own JVM; the readings are before the cold call and after the last timed run, in MiB (1,048,576 bytes). The peak heap use covers the same interval.

| Operation | Input | Session 1: before, after, difference | Session 1: peak heap | Session 2: before, after, difference | Session 2: peak heap |
| --- | --- | --- | --- | --- | --- |
| PAdES prepare | 1 MB | 99.6, 475.0, 375.4 | 368.0 | 101.1, 475.2, 374.1 | 369.1 |
| PAdES prepare | 20 MB | 138.8, 526.9, 388.1 | 326.5 | 138.6, 632.9, 494.4 | 350.6 |
| PAdES assemble | 1 MB | 111.9, 362.3, 250.4 | 294.2 | 105.1, 370.8, 265.7 | 285.6 |
| PAdES assemble | 20 MB | 221.7, 383.6, 161.9 | 233.2 | 219.1, 385.8, 166.7 | 232.2 |
| CAdES detached prepare | 1 MB | 98.4, 298.4, 200.0 | 235.3 | 97.2, 292.8, 195.5 | 237.7 |
| CAdES detached prepare | 20 MB | 134.2, 346.1, 211.9 | 234.9 | 135.2, 350.3, 215.1 | 234.0 |
| CAdES detached assemble | 1 MB | 103.9, 333.8, 229.9 | 267.5 | 102.1, 289.6, 187.5 | 224.4 |
| CAdES detached assemble | 20 MB | 139.0, 361.2, 222.2 | 233.1 | 139.4, 365.0, 225.7 | 233.3 |

The peaks cover the warm-up and timed runs as well as the cold call, so they include the growth of the heap that G1 allows up to its 2 GiB limit; they are not the memory of one call. They also include what the harness allocates outside the timed sections: a fresh copy of the saved state before every assemble run (about 20 MB for PAdES at 20 MB), the document object, and the reading of each output to compare its digest with that of the cold call. For assemble, the counter before the cold call includes the loaded state.

The memory figures differ between the sessions by more than 10% in places: the difference for PAdES prepare at 20 MB is 388.1 MiB and 494.4 MiB, and for CAdES detached assemble at 1 MB 229.9 MiB and 187.5 MiB, with peak heap use of 267.5 MiB and 224.4 MiB. When G1 collects, and how far it grows the heap, depends on the timing of hundreds of runs, so the peak over a whole measurement varies. These memory figures are therefore not suitable for setting targets as they stand. A target needs a measurement of the memory of one call, which the protocol now defines under *Peak memory of one call*.

**Binary size.** The Java runtime is excluded from the JAR figures and given below them. The runtime dependencies that Maven resolves for the three DSS modules above are 25 JAR files. Removing each in turn and signing again in both formats showed that `dss-crl-parser` and `fontbox` are not needed for these operations, which leaves 23 files:

| Set | Files | As distributed (download and installed) | Uncompressed content |
| --- | --- | --- | --- |
| Maven runtime dependencies | 25 | 17,533,570 bytes | 37,027,432 bytes |
| Minimal set | 23 | 15,874,727 bytes | 32,765,024 bytes |

Bouncy Castle accounts for 9,354,919 bytes of the minimal set, and Apache PDFBox for 2,122,489 bytes. A test signature in each format gave the same output with the minimal set as with all 25 files.

The smallest Java runtime for the minimal set, built on 2026-10-27 with the `jdeps` and `jlink` of Temurin 21.0.13+9 for macOS on arm64, is 81,401,510 bytes (installed size, the files of the image). `jdeps --multi-release 21 --ignore-missing-deps --print-module-deps` on the 23 files lists the modules `java.base`, `java.desktop`, `java.naming` and `java.sql`; `java.desktop` is needed by `dss-pades`, `dss-pades-pdfbox`, Apache PDFBox and Commons Lang, `java.naming` by Bouncy Castle, and `java.sql` by `dss-spi` and Bouncy Castle, as `jdeps -s` reports. `jlink --add-modules java.base,java.desktop,java.naming,java.sql --strip-debug --no-header-files --no-man-pages` links them. The test signatures give the same output on that runtime. `jars.sh` builds it in `target/runtime`.

The peak memory of one call was not measured in these sessions; the reference session of 2026-12-05 above measures it.

**Reproduction.** The sessions ran from an uncommitted working tree on top of commit 41a3e78. `environment.txt` names that commit without a mark of local changes, because the check of `run.sh` did not see new files; that commit does not contain the harness. After the sessions, `run.sh`, `jars.sh`, the README and parts of the harness changed. The changes to the harness are outside the timed sections: the saved state now names its document and is read with limits, the macOS counter loads its library on the first reading, the smoke mode prints the digests of its signatures, the generator reaches some small sizes that it missed, a mode measures the peak memory of one call, and `jars.sh` builds the runtime. The timed calls and the inputs of 1 MB and 20 MB, whose digests a test pins, are unchanged. `conditions.txt` was cut down by hand after the sessions to the load lines, and the host name was removed from `environment.txt`. From `tools/measurements/dss`, with Temurin 21:

```
mvn -B verify
JAVA=<java> ./run.sh results/2026-10-27/session-1
JAVA=<java> ./run.sh results/2026-10-27/session-2
java -jar target/dss-measurements.jar report results/2026-10-27/session-1 results/2026-10-27/session-2
./jars.sh
```

`run.sh` now also measures the peak memory of one call, which these sessions did not, and pins `-Xms512m`.

The raw timings and memory readings of every run, the environment and the conditions are in `tools/measurements/dss/results/2026-10-27`.
