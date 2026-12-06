package net.cyberverso.sigillum.measurements.dss;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.List;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipFile;

/**
 * The size of a set of JAR files, as the protocol measures binary size on a
 * desktop JVM (docs/project/measurements.md, "Binary size").
 *
 * @param files the number of JAR files
 * @param distributed the total size of the JAR files as distributed, in bytes: both the download and the
 *        installed size, since a JVM application installs its JAR files as they are
 * @param content the uncompressed content: the total uncompressed size of their entries, in bytes
 */
record JarSizes(int files, long distributed, long content) {

    /**
     * Measures a set of JAR files.
     *
     * @param jars the files
     * @return the sizes
     * @throws IOException if a file cannot be read or is not a ZIP archive
     */
    /**
     * Returns the total size of the regular files under a directory, such as
     * a runtime image built with {@code jlink}.
     *
     * @param directory the directory
     * @return the total size in bytes
     * @throws IOException if the directory cannot be read
     */
    static long treeSize(Path directory) throws IOException {
        try (Stream<Path> files = Files.walk(directory)) {
            long total = 0;
            for (Path file : files.filter(path -> Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)).toList()) {
                total += Files.size(file);
            }
            return total;
        }
    }

    static JarSizes of(List<Path> jars) throws IOException {
        long distributed = 0;
        long content = 0;
        for (Path jar : jars) {
            distributed += Files.size(jar);
            try (ZipFile zip = new ZipFile(jar.toFile())) {
                Enumeration<? extends ZipEntry> entries = zip.entries();
                while (entries.hasMoreElements()) {
                    ZipEntry entry = entries.nextElement();
                    if (entry.getSize() < 0) {
                        throw new ZipException(jar + ": entry " + entry.getName() + " has no size");
                    }
                    content += entry.getSize();
                }
            }
        }
        return new JarSizes(jars.size(), distributed, content);
    }
}
