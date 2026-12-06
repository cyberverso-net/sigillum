package net.cyberverso.sigillum.measurements.dss;

/** The operations of the protocol (docs/project/measurements.md, "Operations"), named as on the command line. */
enum Operation {
    PADES_PREPARE("pades-prepare", Format.PADES, false),
    PADES_ASSEMBLE("pades-assemble", Format.PADES, true),
    CADES_PREPARE("cades-prepare", Format.CADES, false),
    CADES_ASSEMBLE("cades-assemble", Format.CADES, true);

    private final String id;
    private final Format format;
    private final boolean assemble;

    Operation(String id, Format format, boolean assemble) {
        this.id = id;
        this.format = format;
        this.assemble = assemble;
    }

    /**
     * Returns the name of the operation on the command line.
     *
     * @return the name, such as {@code pades-prepare}
     */
    String id() {
        return id;
    }

    /**
     * Returns the signature format.
     *
     * @return the format
     */
    Format format() {
        return format;
    }

    /**
     * Reports whether the operation is the assemble step.
     *
     * @return {@code true} for assemble, {@code false} for prepare
     */
    boolean assemble() {
        return assemble;
    }

    /**
     * Returns the operation of a name on the command line.
     *
     * @param id the name
     * @return the operation
     * @throws IllegalArgumentException if the name is not an operation
     */
    static Operation fromId(String id) {
        for (Operation operation : values()) {
            if (operation.id.equals(id)) {
                return operation;
            }
        }
        throw new IllegalArgumentException(
                "--operation must be pades-prepare, pades-assemble, cades-prepare or cades-assemble: " + id);
    }
}
