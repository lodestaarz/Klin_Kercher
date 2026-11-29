package com.example.klin_kercher.core.file;

import com.example.klin_kercher.core.FileHashes;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.function.LongConsumer;

/**
 * Lê o arquivo UMA vez e, durante essa leitura:
 *  - calcula SHA-256, SHA-1 e MD5;
 *  - guarda os primeiros bytes (para descobrir o tipo real do arquivo);
 *  - procura marcadores de conteúdo perigoso (macros do Office, JavaScript em PDF…);
 *  - anota os nomes dos itens internos, se o arquivo for um ZIP (APK, DOCX, JAR…).
 *
 * Assim um arquivo grande não precisa ser lido várias vezes.
 */
public final class FileScanner {

    // Identificadores dos marcadores procurados no conteúdo
    public static final String VBA_PROJECT_OLE = "vba_project_ole";
    public static final String MACROS_OLE = "macros_ole";
    public static final String PDF_JAVASCRIPT = "pdf_javascript";
    public static final String PDF_JS = "pdf_js";
    public static final String PDF_OPENACTION = "pdf_openaction";
    public static final String PDF_LAUNCH = "pdf_launch";
    public static final String PDF_EMBEDDED = "pdf_embedded";
    public static final String HTML_SCRIPT = "html_script";
    public static final String EICAR = "eicar";

    private static final int DEFAULT_HEADER_SIZE = 8192;
    private static final int BUFFER_SIZE = 64 * 1024;
    /** A cada quantos bytes lidos o progresso é informado. */
    private static final long PROGRESS_STEP = 1_000_000;

    /** Um padrão de bytes procurado no conteúdo. Vários marcadores podem ter o mesmo id. */
    public static final class Marker {
        private final String id;
        private final byte[] bytes;

        public Marker(String id, byte[] bytes) {
            this.id = id;
            this.bytes = bytes.clone();
        }

        public static Marker ascii(String id, String text) {
            return new Marker(id, text.getBytes(StandardCharsets.ISO_8859_1));
        }

        public static Marker utf16le(String id, String text) {
            return new Marker(id, text.getBytes(StandardCharsets.UTF_16LE));
        }

        public String getId() {
            return id;
        }

        byte[] bytes() {
            return bytes;
        }

        public static final List<Marker> DEFAULTS = Collections.unmodifiableList(Arrays.asList(
                // Office antigo (doc/xls/ppt, formato OLE): fluxo "_VBA_PROJECT" gravado em UTF-16
                utf16le(VBA_PROJECT_OLE, "_VBA_PROJECT"),
                utf16le(MACROS_OLE, "Macros"),
                // PDF
                ascii(PDF_JAVASCRIPT, "/JavaScript"),
                // "/JS" seguido de um delimitador, para não confundir com bytes aleatórios
                ascii(PDF_JS, "/JS "), ascii(PDF_JS, "/JS("), ascii(PDF_JS, "/JS<"),
                ascii(PDF_JS, "/JS/"), ascii(PDF_JS, "/JS\n"), ascii(PDF_JS, "/JS\r"),
                ascii(PDF_OPENACTION, "/OpenAction"),
                ascii(PDF_LAUNCH, "/Launch"),
                ascii(PDF_EMBEDDED, "/EmbeddedFile"),
                // Páginas e imagens SVG com código
                ascii(HTML_SCRIPT, "<script"), ascii(HTML_SCRIPT, "<SCRIPT"), ascii(HTML_SCRIPT, "<Script"),
                // Teste padrão de antivírus
                ascii(EICAR, "EICAR-STANDARD-ANTIVIRUS-TEST-FILE")));
    }

    /** O que foi apurado na leitura do arquivo. */
    public static final class Result {
        private final FileHashes hashes;
        private final long size;
        private final byte[] header;
        private final Map<String, Integer> markerCounts;
        private final List<String> zipEntries;
        private final boolean zipEncrypted;

        public Result(FileHashes hashes, long size, byte[] header, Map<String, Integer> markerCounts,
                      List<String> zipEntries, boolean zipEncrypted) {
            this.hashes = hashes;
            this.size = size;
            this.header = header;
            this.markerCounts = markerCounts;
            this.zipEntries = zipEntries;
            this.zipEncrypted = zipEncrypted;
        }

        public FileHashes getHashes() {
            return hashes;
        }

        /** Tamanho do arquivo em bytes. */
        public long getSize() {
            return size;
        }

        /** Primeiros bytes do arquivo. */
        public byte[] getHeader() {
            return header;
        }

        /** Nomes dos itens internos, quando o arquivo é um ZIP (APK, DOCX, JAR…). */
        public List<String> getZipEntries() {
            return zipEntries;
        }

        /** Algum item do ZIP é protegido por senha. */
        public boolean isZipEncrypted() {
            return zipEncrypted;
        }

        /** Quantas vezes o marcador apareceu. */
        public int count(String markerId) {
            Integer n = markerCounts.get(markerId);
            return n == null ? 0 : n;
        }

        public boolean has(String markerId) {
            return count(markerId) > 0;
        }
    }

    private final List<Marker> markers;
    private final int headerSize;

    public FileScanner() {
        this(Marker.DEFAULTS, DEFAULT_HEADER_SIZE);
    }

    public FileScanner(List<Marker> markers, int headerSize) {
        this.markers = markers;
        this.headerSize = headerSize;
    }

    public Result scan(InputStream input) throws IOException {
        return scan(input, bytesRead -> { }, () -> false);
    }

    /**
     * @param onProgress chamado com o total de bytes lidos (para barra de progresso).
     * @param isCancelled permite interromper arquivos muito grandes.
     * @throws CancellationException se {@code isCancelled} passar a devolver true durante a leitura
     */
    public Result scan(InputStream input, LongConsumer onProgress, BooleanSupplier isCancelled) throws IOException {
        MessageDigest sha256 = digest("SHA-256");
        MessageDigest sha1 = digest("SHA-1");
        MessageDigest md5 = digest("MD5");
        ByteArrayOutputStream header = new ByteArrayOutputStream(headerSize);
        MultiPatternMatcher matcher = new MultiPatternMatcher(markers);
        ZipEntrySniffer zip = new ZipEntrySniffer();
        byte[] buf = new byte[BUFFER_SIZE];
        long total = 0;
        long lastReport = 0;
        while (true) {
            if (isCancelled.getAsBoolean()) throw new CancellationException("cancelado");
            int n = input.read(buf);
            if (n < 0) break;
            if (n == 0) continue;
            sha256.update(buf, 0, n);
            sha1.update(buf, 0, n);
            md5.update(buf, 0, n);
            if (header.size() < headerSize) header.write(buf, 0, Math.min(n, headerSize - header.size()));
            matcher.feed(buf, n);
            zip.feed(buf, n);
            total += n;
            if (total - lastReport >= PROGRESS_STEP) {
                onProgress.accept(total);
                lastReport = total;
            }
        }
        onProgress.accept(total);
        return new Result(
                new FileHashes(hex(sha256.digest()), hex(sha1.digest()), hex(md5.digest())),
                total,
                header.toByteArray(),
                matcher.counts(),
                Collections.unmodifiableList(zip.names()),
                zip.isEncrypted());
    }

    private static MessageDigest digest(String algorithm) {
        try {
            return MessageDigest.getInstance(algorithm);
        } catch (NoSuchAlgorithmException e) {
            // SHA-256, SHA-1 e MD5 existem em todo Android e em toda JVM
            throw new IllegalStateException(algorithm + " indisponível", e);
        }
    }

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    /** Bytes → texto hexadecimal minúsculo. */
    public static String hex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX[v >>> 4];
            out[i * 2 + 1] = HEX[v & 0x0F];
        }
        return new String(out);
    }

    /**
     * Procura vários padrões de bytes ao mesmo tempo num fluxo lido em pedaços
     * (autômato de Aho-Corasick). Encontra padrões mesmo quando caem na divisa entre dois pedaços.
     */
    static final class MultiPatternMatcher {
        private static final int MAX_COUNT = 1_000_000;

        private final List<Marker> markers;
        /** Para cada estado, o próximo estado ao ler cada byte (0 a 255). */
        private final List<int[]> next = new ArrayList<>();
        /** Para cada estado, para onde voltar quando o byte lido não continua nenhum padrão. */
        private final List<Integer> fail = new ArrayList<>();
        /** Para cada estado, os marcadores que terminam ali. */
        private final List<List<Integer>> output = new ArrayList<>();
        private final int[] counts;
        private int state = 0;

        MultiPatternMatcher(List<Marker> markers) {
            this.markers = markers;
            this.counts = new int[markers.size()];
            newNode();
            // 1) árvore com todos os padrões
            for (int idx = 0; idx < markers.size(); idx++) {
                int s = 0;
                for (byte b : markers.get(idx).bytes()) {
                    int c = b & 0xFF;
                    if (next.get(s)[c] == -1) next.get(s)[c] = newNode();
                    s = next.get(s)[c];
                }
                output.get(s).add(idx);
            }
            // 2) ligações de retorno, percorrendo a árvore em largura
            ArrayDeque<Integer> queue = new ArrayDeque<>();
            for (int c = 0; c < 256; c++) {
                int child = next.get(0)[c];
                if (child == -1) {
                    next.get(0)[c] = 0;
                } else {
                    fail.set(child, 0);
                    queue.add(child);
                }
            }
            while (!queue.isEmpty()) {
                int r = queue.removeFirst();
                for (int c = 0; c < 256; c++) {
                    int s = next.get(r)[c];
                    if (s == -1) {
                        next.get(r)[c] = next.get(fail.get(r))[c];
                    } else {
                        queue.add(s);
                        fail.set(s, next.get(fail.get(r))[c]);
                        output.get(s).addAll(output.get(fail.get(s)));
                    }
                }
            }
        }

        private int newNode() {
            int[] row = new int[256];
            Arrays.fill(row, -1);
            next.add(row);
            fail.add(0);
            output.add(new ArrayList<Integer>());
            return next.size() - 1;
        }

        void feed(byte[] buf, int len) {
            int s = state;
            for (int i = 0; i < len; i++) {
                s = next.get(s)[buf[i] & 0xFF];
                List<Integer> found = output.get(s);
                if (!found.isEmpty()) {
                    for (int idx : found) {
                        if (counts[idx] < MAX_COUNT) counts[idx]++;
                    }
                }
            }
            state = s;
        }

        /** Id do marcador → quantas vezes apareceu (só os encontrados). */
        Map<String, Integer> counts() {
            Map<String, Integer> out = new HashMap<>();
            for (int i = 0; i < markers.size(); i++) {
                if (counts[i] > 0) {
                    String id = markers.get(i).getId();
                    Integer previous = out.get(id);
                    out.put(id, (previous == null ? 0 : previous) + counts[i]);
                }
            }
            return out;
        }
    }

    /**
     * Lê os nomes dos itens de um ZIP enquanto o arquivo passa, procurando os cabeçalhos
     * locais ("PK" seguido dos bytes 3 e 4). Não descompacta nada.
     */
    static final class ZipEntrySniffer {
        private static final int MAX_ENTRIES = 5000;
        private static final int LOCAL_HEADER_SIGNATURE = 0x504B0304;
        /** Tamanho da parte fixa do cabeçalho local, depois da assinatura. */
        private static final int FIXED_HEADER_SIZE = 26;

        private final List<String> names = new ArrayList<>();
        private boolean encrypted = false;

        private int last4 = 0;
        private final byte[] header = new byte[FIXED_HEADER_SIZE];
        private int headerPos = -1;
        private byte[] nameBuf = null;
        private int namePos = 0;
        private int flags = 0;

        List<String> names() {
            return names;
        }

        boolean isEncrypted() {
            return encrypted;
        }

        void feed(byte[] buf, int len) {
            if (names.size() >= MAX_ENTRIES) return;
            for (int i = 0; i < len; i++) {
                byte b = buf[i];
                if (nameBuf != null) {
                    // lendo o nome do item
                    nameBuf[namePos++] = b;
                    if (namePos == nameBuf.length) {
                        Charset charset = (flags & 0x800) != 0 ? StandardCharsets.UTF_8 : StandardCharsets.ISO_8859_1;
                        String name = new String(nameBuf, charset);
                        if (isPrintable(name)) {
                            names.add(name);
                            if ((flags & 1) != 0) encrypted = true;
                        }
                        nameBuf = null;
                    }
                    continue;
                }
                if (headerPos >= 0) {
                    // lendo a parte fixa do cabeçalho
                    header[headerPos++] = b;
                    if (headerPos == FIXED_HEADER_SIZE) {
                        headerPos = -1;
                        flags = (header[2] & 0xFF) | ((header[3] & 0xFF) << 8);
                        int nameLen = (header[22] & 0xFF) | ((header[23] & 0xFF) << 8);
                        if (nameLen >= 1 && nameLen <= 1024) {
                            nameBuf = new byte[nameLen];
                            namePos = 0;
                        }
                    }
                    continue;
                }
                // procurando a assinatura do próximo item
                last4 = (last4 << 8) | (b & 0xFF);
                if (last4 == LOCAL_HEADER_SIGNATURE) {
                    headerPos = 0;
                    last4 = 0;
                }
            }
        }

        private static boolean isPrintable(String name) {
            if (name.isEmpty()) return false;
            for (int i = 0; i < name.length(); i++) {
                char c = name.charAt(i);
                if (c < 32 || c == 127) return false;
            }
            return true;
        }
    }
}
