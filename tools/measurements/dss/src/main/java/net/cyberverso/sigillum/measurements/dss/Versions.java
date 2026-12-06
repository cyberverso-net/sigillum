package net.cyberverso.sigillum.measurements.dss;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.Properties;

/** The versions of the harness and of DSS, which Maven writes at build time. */
final class Versions {

    private static final Properties VERSIONS = load();

    private Versions() {
    }

    /** Returns the DSS version against which the harness is built. */
    static String dss() {
        return VERSIONS.getProperty("dss.version");
    }

    /** Returns the version of the harness. */
    static String harness() {
        return VERSIONS.getProperty("harness.version");
    }

    private static Properties load() {
        Properties properties = new Properties();
        try (InputStream in = Versions.class.getResourceAsStream("/dss-measurements.properties")) {
            if (in == null) {
                throw new IllegalStateException("dss-measurements.properties is missing from the build");
            }
            properties.load(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return properties;
    }
}
