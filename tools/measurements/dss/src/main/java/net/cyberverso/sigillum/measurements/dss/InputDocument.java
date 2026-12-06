package net.cyberverso.sigillum.measurements.dss;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;

/**
 * The input documents of the measurement protocol (docs/project/measurements.md,
 * "Inputs"), generated reproducibly.
 *
 * <p>Each document is a PDF file written directly from ISO 32000-1:2008: a
 * header and binary comment (clause 7.5.2), the objects of the body (clause
 * 7.5.3), a cross-reference table of one subsection (clause 7.5.4), and a
 * trailer with the file identifiers of clause 14.4 (clause 7.5.5). There is
 * no compression, no object stream and no signature. The objects are the
 * catalogue, the page tree, one standard Type 1 font (Helvetica, clause
 * 9.6.2.2), and for each page a page object and its content stream. Every
 * page holds 70 lines of text, drawn with the text operators of clause 9.4.
 *
 * <p>Documents of different sizes differ only in their number of pages, the
 * largest that fits, and in a padding comment (clause 7.2.3) at the end of the
 * last content stream, which makes the size exact. The last content stream is
 * the last object of the body, so the padding moves no other object.
 */
final class InputDocument {

    /** 1 MB of the protocol: 1,000,000 bytes. */
    static final long ONE_MB = 1_000_000L;

    /** 20 MB of the protocol: 20,000,000 bytes. */
    static final long TWENTY_MB = 20_000_000L;

    /** The shortest padding comment: an end of line and a percent sign. */
    static final int MIN_PADDING = 2;

    /** The lines of text on each page. */
    static final int LINES_PER_PAGE = 70;

    private static final String FILE_ID = fileId();

    private InputDocument() {
    }

    /**
     * Generates the document of a size.
     *
     * @param size the size in bytes
     * @return the document
     * @throws IllegalArgumentException if no document with at least one page has that size
     */
    static byte[] generate(long size) {
        for (int pages = pageCount(size); pages >= 1; pages--) {
            // The length grows by at least one byte per byte of padding, and by more where a stream
            // length or an offset gains a digit. Estimate linearly, then search a small window.
            int estimate = (int) (MIN_PADDING + size - length(pages, MIN_PADDING));
            for (int step = 0; step < 4 && estimate >= MIN_PADDING; step++) {
                long length = length(pages, estimate);
                if (length == size) {
                    return withPages(pages, estimate);
                }
                estimate += (int) (size - length);
            }
            for (int padding = Math.max(MIN_PADDING, estimate - 16); padding <= estimate + 16; padding++) {
                if (length(pages, padding) == size) {
                    return withPages(pages, padding);
                }
            }
        }
        throw new IllegalArgumentException("no document has exactly " + size + " bytes");
    }

    /**
     * Returns the number of pages of the document of a size: the largest
     * number whose document, with the shortest padding comment, is not longer.
     *
     * @param size the size in bytes
     * @return the number of pages
     * @throws IllegalArgumentException if a document of one page is longer
     */
    static int pageCount(long size) {
        long one = length(1, MIN_PADDING);
        if (one > size) {
            throw new IllegalArgumentException("a document of one page is longer than " + size + " bytes");
        }
        long perPage = length(2, MIN_PADDING) - one;
        int pages = (int) Math.max(1, (size - one) / perPage + 1);
        while (pages > 1 && length(pages, MIN_PADDING) > size) {
            pages--;
        }
        while (length(pages + 1, MIN_PADDING) <= size) {
            pages++;
        }
        return pages;
    }

    /**
     * Writes a document.
     *
     * @param pages the number of pages, at least one
     * @param padding the length of the padding comment in bytes, 0 for none, otherwise at least
     *        {@value #MIN_PADDING}
     * @return the document
     */
    static byte[] withPages(int pages, int padding) {
        ByteSink sink = new ByteSink();
        write(sink, pages, padding);
        return sink.bytes();
    }

    private static long length(int pages, int padding) {
        CountingSink sink = new CountingSink();
        write(sink, pages, padding);
        return sink.count;
    }

    private static void write(Sink sink, int pages, int padding) {
        if (pages < 1) {
            throw new IllegalArgumentException("at least one page: " + pages);
        }
        if (padding != 0 && padding < MIN_PADDING) {
            throw new IllegalArgumentException("a padding comment has at least " + MIN_PADDING + " bytes");
        }
        int objects = 3 + 2 * pages;
        long[] offsets = new long[objects + 1];
        sink.ascii("%PDF-1.7\n");
        // A comment of four bytes above 127, so that the file is read as binary (clause 7.5.2).
        sink.bytes(new byte[] {'%', (byte) 0xE2, (byte) 0xE3, (byte) 0xCF, (byte) 0xD3, '\n'});

        offsets[1] = sink.position();
        sink.ascii("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        offsets[2] = sink.position();
        StringBuilder kids = new StringBuilder();
        for (int page = 1; page <= pages; page++) {
            kids.append(page == 1 ? "" : " ").append(pageObject(page)).append(" 0 R");
        }
        sink.ascii("2 0 obj\n<< /Type /Pages /Kids [" + kids + "] /Count " + pages + " >>\nendobj\n");
        offsets[3] = sink.position();
        sink.ascii("3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");

        for (int page = 1; page <= pages; page++) {
            int pageObject = pageObject(page);
            offsets[pageObject] = sink.position();
            sink.ascii(pageObject + " 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                    + "/Resources << /Font << /F1 3 0 R >> >> /Contents " + (pageObject + 1) + " 0 R >>\nendobj\n");
            String content = content(page);
            if (page == pages && padding > 0) {
                content = content + "\n%" + "x".repeat(padding - MIN_PADDING);
            }
            offsets[pageObject + 1] = sink.position();
            sink.ascii((pageObject + 1) + " 0 obj\n<< /Length " + content.length() + " >>\nstream\n" + content
                    + "\nendstream\nendobj\n");
        }

        long xref = sink.position();
        sink.ascii("xref\n0 " + (objects + 1) + "\n0000000000 65535 f\r\n");
        for (int object = 1; object <= objects; object++) {
            sink.ascii(String.format(Locale.ROOT, "%010d 00000 n\r\n", offsets[object]));
        }
        sink.ascii("trailer\n<< /Size " + (objects + 1) + " /Root 1 0 R /ID [<" + FILE_ID + "> <" + FILE_ID
                + ">] >>\nstartxref\n" + xref + "\n%%EOF\n");
    }

    private static int pageObject(int page) {
        return 2 + 2 * page;
    }

    /** The content stream of a page, without a final end of line. */
    private static String content(int page) {
        StringBuilder content = new StringBuilder("BT\n/F1 9 Tf\n11 TL\n50 800 Td\n");
        for (int line = 1; line <= LINES_PER_PAGE; line++) {
            content.append("(Page ").append(page).append(", line ").append(line)
                    .append(". This line is part of a measurement input of sigillum.) Tj T*\n");
        }
        return content.append("ET").toString();
    }

    private static String fileId() {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest("sigillum measurement input".getBytes(StandardCharsets.US_ASCII));
            return HexFormat.of().withUpperCase().formatHex(digest, 0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required of every Java platform", e);
        }
    }

    /** Where a document is written: into memory, or only counted. */
    private interface Sink {
        void bytes(byte[] bytes);

        long position();

        default void ascii(String text) {
            bytes(text.getBytes(StandardCharsets.US_ASCII));
        }
    }

    private static final class ByteSink implements Sink {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        @Override
        public void bytes(byte[] bytes) {
            out.writeBytes(bytes);
        }

        @Override
        public long position() {
            return out.size();
        }

        byte[] bytes() {
            return out.toByteArray();
        }
    }

    private static final class CountingSink implements Sink {
        private long count;

        @Override
        public void bytes(byte[] bytes) {
            count += bytes.length;
        }

        @Override
        public void ascii(String text) {
            count += text.length();
        }

        @Override
        public long position() {
            return count;
        }
    }
}
