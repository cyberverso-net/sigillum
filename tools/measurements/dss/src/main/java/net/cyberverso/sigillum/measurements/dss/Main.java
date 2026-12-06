package net.cyberverso.sigillum.measurements.dss;

import java.io.PrintStream;
import java.time.Instant;

/**
 * The entry point of the harness. It reads the time first, then hands over to
 * {@link Cli}. It refers to no class of DSS, so that the start-up time of the
 * JVM, from the start of the process to the start of {@code main}, includes no
 * loading of DSS.
 */
public final class Main {

    private Main() {
    }

    /**
     * Runs the harness and exits with its code: 0 for success, 1 for a
     * failure, 2 for a usage error.
     *
     * @param arguments the command line
     */
    public static void main(String[] arguments) {
        Instant start = Instant.now();
        System.exit(Cli.run(arguments, System.out, System.err, start));
    }

    /**
     * Runs the harness in another program, such as the tests.
     *
     * @param arguments the command line
     * @param out the standard output
     * @param err the error output
     * @return the exit code
     */
    static int run(String[] arguments, PrintStream out, PrintStream err) {
        return Cli.run(arguments, out, err, null);
    }
}
