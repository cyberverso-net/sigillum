package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class JarSizesTest {

    @Test
    void theSizesAreTheFilesAsDistributedAndTheirUncompressedContent(@TempDir Path directory) throws IOException {
        Path one = jar(directory.resolve("one.jar"), 10_000, 300);
        Path two = jar(directory.resolve("two.jar"), 5_000);
        JarSizes sizes = JarSizes.of(List.of(one, two));
        assertEquals(2, sizes.files());
        assertEquals(Files.size(one) + Files.size(two), sizes.distributed());
        assertEquals(15_300, sizes.content());
    }

    @Test
    void theSizeOfADirectoryTreeIsThatOfItsFiles(@TempDir Path directory) throws IOException {
        Files.write(directory.resolve("a"), new byte[1000]);
        Path sub = Files.createDirectories(directory.resolve("lib/server"));
        Files.write(sub.resolve("b"), new byte[234]);
        assertEquals(1234, JarSizes.treeSize(directory));
        assertThrows(IOException.class, () -> JarSizes.treeSize(directory.resolve("missing")));
    }

    @Test
    void aFileThatIsNotAJarIsAnError(@TempDir Path directory) throws IOException {
        Path text = Files.writeString(directory.resolve("x.jar"), "not a zip");
        assertThrows(IOException.class, () -> JarSizes.of(List.of(text)));
    }

    private static Path jar(Path file, int... sizes) throws IOException {
        try (OutputStream out = Files.newOutputStream(file); ZipOutputStream zip = new ZipOutputStream(out)) {
            for (int i = 0; i < sizes.length; i++) {
                zip.putNextEntry(new ZipEntry("entry" + i));
                zip.write(new byte[sizes[i]]);
                zip.closeEntry();
            }
        }
        return file;
    }
}
