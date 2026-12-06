package net.cyberverso.sigillum.measurements.dss;

import java.util.Locale;

/** The signature formats of the protocol: PAdES, and CAdES with detached content. */
enum Format {
    PADES, CADES;

    /**
     * Returns the name of the format on the command line.
     *
     * @return {@code pades} or {@code cades}
     */
    String id() {
        return name().toLowerCase(Locale.ROOT);
    }

    /**
     * Returns the format of a name on the command line.
     *
     * @param id {@code pades} or {@code cades}
     * @return the format
     * @throws IllegalArgumentException if the name is not a format
     */
    static Format fromId(String id) {
        for (Format format : values()) {
            if (format.id().equals(id)) {
                return format;
            }
        }
        throw new IllegalArgumentException("--format must be pades or cades: " + id);
    }
}
