package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class VersionPinTest {

    @Test
    void theDssVersionIsThatOfTheOracle() throws IOException {
        String oracle = Files.readString(Path.of("../../dss-oracle/pom.xml"));
        Matcher pin = Pattern.compile("<dss\\.version>([^<]+)</dss\\.version>").matcher(oracle);
        assertTrue(pin.find(), "tools/dss-oracle/pom.xml sets dss.version");
        assertEquals(pin.group(1), Versions.dss());
    }

    @Test
    void theHarnessNamesItsOwnVersion() {
        assertEquals("0.0.0", Versions.harness());
    }
}
