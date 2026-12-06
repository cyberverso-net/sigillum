package net.cyberverso.sigillum.measurements.dss;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.Test;

class InputDocumentTest {

    @Test
    void theSizesOfTheProtocolAreInDecimalMegabytes() {
        assertEquals(1_000_000L, InputDocument.ONE_MB);
        assertEquals(20_000_000L, InputDocument.TWENTY_MB);
    }

    @Test
    void theDocumentsHaveExactlyTheStatedSize() {
        assertEquals(1_000_000, InputDocument.generate(InputDocument.ONE_MB).length);
        assertEquals(20_000_000, InputDocument.generate(InputDocument.TWENTY_MB).length);
        assertEquals(123_457, InputDocument.generate(123_457).length);
    }

    @Test
    void aSizeWhereTheLastStreamLengthGainsADigitIsReached() {
        // One page: the padding takes the length of the content stream from four digits to five,
        // which adds two bytes at once, so 10,260 bytes cannot be reached with one page.
        assertEquals(10_259, InputDocument.generate(10_259).length);
        assertEquals(10_261, InputDocument.generate(10_261).length);
        assertThrows(IllegalArgumentException.class, () -> InputDocument.generate(10_260));
        assertEquals(40_000, InputDocument.generate(40_000).length);
    }

    @Test
    void theInputsOfTheRecordedResultsKeepTheirDigests() throws Exception {
        // The digests recorded in docs/project/measurements.md.
        assertEquals("203df880b7bba06be18e85151ce3136ca7cc3157676653d7fab71954f1728a8b",
                MeasurementTest.sha256(InputDocument.generate(InputDocument.ONE_MB)));
        assertEquals("5125093bd607f049574aabaed799b1884fc3eb717cb7e2aad03eca77e79c71c2",
                MeasurementTest.sha256(InputDocument.generate(InputDocument.TWENTY_MB)));
    }

    @Test
    void theDocumentsAreReproduced() {
        assertArrayEquals(InputDocument.generate(InputDocument.ONE_MB), InputDocument.generate(InputDocument.ONE_MB));
    }

    @Test
    void thePageCountIsTheLargestThatFitsWithTheShortestPaddingComment() {
        int pages = InputDocument.pageCount(InputDocument.ONE_MB);
        assertTrue(InputDocument.withPages(pages, InputDocument.MIN_PADDING).length <= InputDocument.ONE_MB);
        assertTrue(InputDocument.withPages(pages + 1, InputDocument.MIN_PADDING).length > InputDocument.ONE_MB);
        int large = InputDocument.pageCount(InputDocument.TWENTY_MB);
        assertTrue(large > 19 * pages, large + " pages for 20 MB, " + pages + " for 1 MB");
    }

    @Test
    void theTwoSizesDifferOnlyInTheirPagesAndPadding() {
        String small = text(InputDocument.withPages(3, 0));
        String large = text(InputDocument.withPages(4, 0));
        // The first three pages are written identically.
        int firstContentEnd = small.indexOf("endstream", small.indexOf("9 0 obj"));
        assertEquals(small.substring(small.indexOf("3 0 obj"), firstContentEnd),
                large.substring(large.indexOf("3 0 obj"), large.indexOf("endstream", large.indexOf("9 0 obj"))));
    }

    @Test
    void theStructureFollowsIso32000WithAClassicCrossReferenceTable() {
        byte[] pdf = InputDocument.withPages(5, 40);
        String text = text(pdf);
        assertTrue(text.startsWith("%PDF-1.7\n%"));
        assertTrue(text.endsWith("%%EOF\n"));
        assertFalse(text.contains("/Filter"), "content streams are uncompressed");
        assertFalse(text.contains("/Sig"), "no signature");
        assertFalse(text.contains("/ObjStm"), "no object streams");
        // startxref points to the cross-reference table.
        Matcher startxref = Pattern.compile("startxref\n(\\d+)\n%%EOF\n$").matcher(text);
        assertTrue(startxref.find());
        int xref = Integer.parseInt(startxref.group(1));
        assertTrue(text.startsWith("xref\n0 ", xref));
        // Every in-use entry points to its object.
        Matcher entries = Pattern.compile("(\\d{10}) 00000 n\\r\\n").matcher(text.substring(xref));
        int object = 1;
        while (entries.find()) {
            int offset = Integer.parseInt(entries.group(1));
            assertTrue(text.startsWith(object + " 0 obj\n", offset), "object " + object);
            object++;
        }
        // Catalogue, page tree, font, and a page and its content per page.
        assertEquals(3 + 2 * 5 + 1, object);
        assertTrue(text.contains("/Size " + object));
    }

    @Test
    void eachStreamLengthMatchesItsData() {
        String text = text(InputDocument.withPages(4, 57));
        Matcher stream = Pattern.compile("<< /Length (\\d+) >>\nstream\n").matcher(text);
        int count = 0;
        while (stream.find()) {
            int length = Integer.parseInt(stream.group(1));
            assertTrue(text.startsWith("\nendstream\n", stream.end() + length), "stream " + count);
            count++;
        }
        assertEquals(4, count);
    }

    @Test
    void thePaddingIsACommentAtTheEndOfTheLastContentStream() {
        String text = text(InputDocument.withPages(2, 10));
        int last = text.lastIndexOf("\nendstream\n");
        assertEquals("\n%xxxxxxxx", text.substring(last - 10, last));
        assertFalse(text(InputDocument.withPages(2, 0)).contains("%x"));
        assertThrows(IllegalArgumentException.class, () -> InputDocument.withPages(2, 1));
    }

    @Test
    void pdfBoxReadsTheTextPages() throws Exception {
        byte[] pdf = InputDocument.generate(200_000);
        try (PDDocument document = Loader.loadPDF(pdf)) {
            int pages = InputDocument.pageCount(200_000);
            assertEquals(pages, document.getNumberOfPages());
            PDFTextStripper stripper = new PDFTextStripper();
            stripper.setStartPage(pages);
            stripper.setEndPage(pages);
            assertTrue(stripper.getText(document).contains("Page " + pages + ", line 1."));
        }
    }

    @Test
    void aSizeBelowOnePageIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> InputDocument.generate(500));
    }

    private static String text(byte[] pdf) {
        return new String(pdf, StandardCharsets.ISO_8859_1);
    }
}
