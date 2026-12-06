package net.cyberverso.sigillum.measurements.dss;

import java.io.PrintStream;
import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * The modes of the command line of the harness that measures DSS on a JVM,
 * following the measurement protocol of goal G4 (docs/project/measurements.md).
 */
final class Cli {

    private static final String USAGE = """
            usage: dss-measurements <mode> [options]
              inputs --out <directory>
              state --format pades|cades --document <file> --testdata <directory> --out <file>
              measure --operation <operation> --document <file> [--state <file>] --testdata <directory>
                  [--runs <count>] --out <directory>
              describe --format pades|cades --document <file> --testdata <directory>
              smoke --testdata <directory>
              single --operation <operation> --document <file> [--state <file>] --testdata <directory>
                  --out <directory>
              jar-size <jar>...
              tree-size <directory>
              report <session 1> <session 2>
            operations: pades-prepare, pades-assemble, cades-prepare, cades-assemble""";

    private Cli() {
    }

    /** A command line that the harness does not accept. */
    static final class UsageException extends Exception {
        private static final long serialVersionUID = 1L;

        UsageException(String message) {
            super(message);
        }
    }

    /**
     * Runs one mode.
     *
     * @param arguments the command line
     * @param out the standard output
     * @param err the error output
     * @param mainStart the time at which {@code main} started, or {@code null} when the harness runs in
     *        another program, such as the tests
     * @return the exit code: 0 for success, 1 for a failure, 2 for a usage error
     */
    static int run(String[] arguments, PrintStream out, PrintStream err, Instant mainStart) {
        try {
            if (arguments.length == 0) {
                throw new UsageException("no mode");
            }
            List<String> rest = List.of(arguments).subList(1, arguments.length);
            switch (arguments[0]) {
                case "inputs" -> inputs(options(rest, Set.of("--out"), Set.of("--out")), out);
                case "state" -> state(options(rest, Set.of("--format", "--document", "--testdata", "--out"),
                        Set.of("--format", "--document", "--testdata", "--out")));
                case "measure" -> measure(options(rest,
                        Set.of("--operation", "--document", "--state", "--testdata", "--runs", "--out"),
                        Set.of("--operation", "--document", "--testdata", "--out")), mainStart);
                case "single" -> single(options(rest,
                        Set.of("--operation", "--document", "--state", "--testdata", "--out"),
                        Set.of("--operation", "--document", "--testdata", "--out")), mainStart);
                case "tree-size" -> treeSize(rest, out);
                case "describe" -> describe(options(rest, Set.of("--format", "--document", "--testdata"),
                        Set.of("--format", "--document", "--testdata")), out);
                case "smoke" -> smoke(options(rest, Set.of("--testdata"), Set.of("--testdata")), out);
                case "jar-size" -> jarSize(rest, out);
                case "report" -> report(rest, out);
                default -> throw new UsageException("unknown mode " + arguments[0]);
            }
            return 0;
        } catch (UsageException e) {
            err.println(e.getMessage());
            err.println(USAGE);
            return 2;
        } catch (Exception e) {
            err.println("dss-measurements: " + e);
            return 1;
        }
    }

    private static Map<String, String> options(List<String> arguments, Set<String> allowed, Set<String> required)
            throws UsageException {
        Map<String, String> options = new HashMap<>();
        for (int i = 0; i < arguments.size(); i += 2) {
            String option = arguments.get(i);
            if (!allowed.contains(option)) {
                throw new UsageException("unknown option " + option);
            }
            if (i + 1 >= arguments.size()) {
                throw new UsageException(option + " needs a value");
            }
            if (options.put(option, arguments.get(i + 1)) != null) {
                throw new UsageException(option + " is given twice");
            }
        }
        for (String option : required) {
            if (!options.containsKey(option)) {
                throw new UsageException(option + " is required");
            }
        }
        return options;
    }

    private static <T> T parse(String option, String value, java.util.function.Function<String, T> parser)
            throws UsageException {
        try {
            return parser.apply(value);
        } catch (IllegalArgumentException e) {
            throw new UsageException(option + ": " + e.getMessage());
        }
    }

    private static void inputs(Map<String, String> options, PrintStream out) throws Exception {
        Path directory = Path.of(options.get("--out"));
        Files.createDirectories(directory);
        for (long size : new long[] {InputDocument.ONE_MB, InputDocument.TWENTY_MB}) {
            String name = "input-" + (size / InputDocument.ONE_MB) + "mb.pdf";
            byte[] document = InputDocument.generate(size);
            Files.write(directory.resolve(name), document);
            out.println(Measurement.sha256(document) + "  " + name);
        }
    }

    private static void state(Map<String, String> options) throws Exception {
        Format format = parse("--format", options.get("--format"), Format::fromId);
        Path target = Path.of(options.get("--out"));
        if (Files.exists(target)) {
            throw new java.io.IOException(target + " exists");
        }
        byte[] document = Files.readAllBytes(Path.of(options.get("--document")));
        Dss dss = Dss.load(Path.of(options.get("--testdata")));
        var parameters = dss.parameters(format);
        var data = dss.prepare(format, new eu.europa.esig.dss.model.InMemoryDocument(document, Measurement.DOCUMENT_NAME),
                parameters);
        Files.write(target, PreparedState.of(format, document, parameters, dss.sign(data)).save());
    }

    private static void measure(Map<String, String> options, Instant mainStart) throws Exception {
        Operation operation = parse("--operation", options.get("--operation"), Operation::fromId);
        Integer runs = options.containsKey("--runs")
                ? parse("--runs", options.get("--runs"), Integer::valueOf) : null;
        if (runs != null && runs < 1) {
            throw new UsageException("--runs must be at least 1");
        }
        Path directory = freeDirectory(options);
        Instant processStart = processStart();
        byte[] document = Files.readAllBytes(Path.of(options.get("--document")));
        byte[] state = options.containsKey("--state") ? Files.readAllBytes(Path.of(options.get("--state"))) : null;
        Dss dss = Dss.load(Path.of(options.get("--testdata")));
        MemoryCounter counter = MemoryCounter.forOperatingSystem(System.getProperty("os.name"));
        Measurement.Result result = Measurement.run(operation, document, state,
                runs != null ? runs : Measurement.timedRuns(document.length), WarmUp.PROTOCOL, dss, counter);
        ResultFile.write(directory, result, context(processStart, mainStart, state));
    }

    private static void single(Map<String, String> options, Instant mainStart) throws Exception {
        Operation operation = parse("--operation", options.get("--operation"), Operation::fromId);
        Path directory = freeDirectory(options);
        Instant processStart = processStart();
        byte[] document = Files.readAllBytes(Path.of(options.get("--document")));
        byte[] state = options.containsKey("--state") ? Files.readAllBytes(Path.of(options.get("--state"))) : null;
        Dss dss = Dss.load(Path.of(options.get("--testdata")));
        MemoryCounter counter = MemoryCounter.forOperatingSystem(System.getProperty("os.name"));
        SingleCall.Result result = SingleCall.run(operation, document, state, dss, counter);
        ResultFile.writeSingle(directory, result, context(processStart, mainStart, state));
    }

    private static Path freeDirectory(Map<String, String> options) throws java.io.IOException {
        Path directory = Path.of(options.get("--out"));
        if (Files.exists(directory.resolve(ResultFile.SUMMARY))) {
            throw new java.io.IOException(directory + " holds a result already");
        }
        return directory;
    }

    private static Instant processStart() {
        return ProcessHandle.current().info().startInstant()
                .orElseThrow(() -> new IllegalStateException("the start time of the process is unknown"));
    }

    /** The start-up time, and the versions and settings of the JVM, recorded with every measurement. */
    private static Map<String, String> context(Instant processStart, Instant mainStart, byte[] state) {
        Instant start = mainStart != null ? mainStart : Instant.now();
        Map<String, String> context = new TreeMap<>();
        context.put("startup.ns", Long.toString(Duration.between(processStart, start).toNanos()));
        context.put("process.start", processStart.toString());
        context.put("main.start", start.toString());
        for (String property : List.of("java.version", "java.vendor", "java.vm.name", "java.vm.version",
                "java.runtime.version", "os.name", "os.version", "os.arch")) {
            context.put(property, System.getProperty(property));
        }
        context.put("jvm.arguments", String.join(" ", ManagementFactory.getRuntimeMXBean().getInputArguments()));
        context.put("gc", ManagementFactory.getGarbageCollectorMXBeans().stream()
                .map(GarbageCollectorMXBean::getName).collect(Collectors.joining(", ")));
        context.put("heap.max", Long.toString(Runtime.getRuntime().maxMemory()));
        context.put("heap.initial", Long.toString(ManagementFactory.getMemoryMXBean().getHeapMemoryUsage().getInit()));
        context.put("processors", Integer.toString(Runtime.getRuntime().availableProcessors()));
        context.put("dss.version", Versions.dss());
        context.put("harness.version", Versions.harness());
        context.put("state.size", state == null ? "0" : Integer.toString(state.length));
        return context;
    }

    private static void describe(Map<String, String> options, PrintStream out) throws Exception {
        Format format = parse("--format", options.get("--format"), Format::fromId);
        byte[] document = Files.readAllBytes(Path.of(options.get("--document")));
        Dss dss = Dss.load(Path.of(options.get("--testdata")));
        for (String name : Smoke.signedAttributes(dss, format, document)) {
            out.println(name);
        }
    }

    private static void smoke(Map<String, String> options, PrintStream out) throws Exception {
        for (String line : Smoke.run(Dss.load(Path.of(options.get("--testdata"))))) {
            out.println(line);
        }
        out.println("ok");
    }

    private static void jarSize(List<String> arguments, PrintStream out) throws Exception {
        if (arguments.isEmpty()) {
            throw new UsageException("jar-size needs at least one JAR file");
        }
        List<Path> jars = new ArrayList<>();
        for (String argument : arguments) {
            jars.add(Path.of(argument));
        }
        JarSizes sizes = JarSizes.of(jars);
        out.println("files " + sizes.files() + " distributed " + sizes.distributed() + " content "
                + sizes.content());
    }

    private static void treeSize(List<String> arguments, PrintStream out) throws Exception {
        if (arguments.size() != 1) {
            throw new UsageException("tree-size needs one directory");
        }
        out.println("bytes " + JarSizes.treeSize(Path.of(arguments.get(0))));
    }

    private static void report(List<String> arguments, PrintStream out) throws Exception {
        if (arguments.size() != 2) {
            throw new UsageException("report needs the directories of two sessions");
        }
        List<Map<String, String>> first = Report.readSession(Path.of(arguments.get(0)));
        List<Map<String, String>> second = Report.readSession(Path.of(arguments.get(1)));
        for (int i = 0; i < 2; i++) {
            List<Map<String, String>> session = i == 0 ? first : second;
            out.println("Session " + (i + 1) + ", latency:\n");
            out.println(Report.figures(session));
            out.println("Session " + (i + 1) + ", JVM start-up:\n");
            out.println(Report.startup(session));
            out.println("Session " + (i + 1) + ", memory:\n");
            out.println(Report.memory(session));
            out.println("Session " + (i + 1) + ", peak memory of one call:\n");
            out.println(Report.singleCall(session));
        }
        out.println("Comparison of the medians:\n");
        out.print(Report.comparison(first, second));
    }
}
