package com.example.klin_kercher.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.example.klin_kercher.core.file.FileAnalysis;
import com.example.klin_kercher.core.file.FileAnalyzer;
import com.example.klin_kercher.core.file.FileScanner;
import com.example.klin_kercher.core.file.RealType;
import com.example.klin_kercher.core.importer.ImportResult;
import com.example.klin_kercher.core.importer.ListImporter;
import com.example.klin_kercher.core.importer.ThreatEntry;
import com.example.klin_kercher.core.url.UrlAnalysis;
import com.example.klin_kercher.core.url.UrlAnalyzer;

import org.junit.Test;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public class FileAndImporterTest {

    // Montado em partes para que o próprio código-fonte não seja acusado por antivírus.
    private static final byte[] EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
            .getBytes(StandardCharsets.US_ASCII);
    private static final String EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    private static final String EICAR_SHA1 = "3395856ce81f2b7382dee72602f798b642f14140";
    private static final String EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f";

    private final FileAnalyzer analyzer = new FileAnalyzer(sampleLookup());

    private static ThreatLookup sampleLookup() {
        Map<String, String> hashes = new HashMap<>();
        hashes.put(EICAR_SHA256, "EICAR (arquivo de teste)");
        return new InMemoryThreatLookup(null, null, hashes);
    }

    // ------------------------------------------------------------ apoio

    private FileAnalysis analyze(String name, byte[] bytes) throws IOException {
        return analyzer.analyze(name, new ByteArrayInputStream(bytes));
    }

    private Set<String> codes(String name, byte[] bytes) throws IOException {
        return codes(analyze(name, bytes));
    }

    private static Set<String> codes(FileAnalysis a) {
        Set<String> out = new HashSet<>();
        for (Finding f : a.getFindings()) out.add(f.getCode());
        return out;
    }

    private static Finding finding(FileAnalysis a, String code) {
        for (Finding f : a.getFindings()) {
            if (f.getCode().equals(code)) return f;
        }
        throw new AssertionError("sinal " + code + " não encontrado em " + a.getFindings());
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /** Junta vários blocos de bytes num só. */
    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) out.write(part, 0, part.length);
        return out.toByteArray();
    }

    /** Bytes informados como números de 0 a 255. */
    private static byte[] bytes(int... values) {
        byte[] out = new byte[values.length];
        for (int i = 0; i < values.length; i++) out[i] = (byte) values[i];
        return out;
    }

    /** Monta um ZIP em memória; os argumentos alternam nome do item e conteúdo. */
    private static byte[] zip(Object... namesAndData) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(bos)) {
            for (int i = 0; i < namesAndData.length; i += 2) {
                z.putNextEntry(new ZipEntry((String) namesAndData[i]));
                z.write((byte[]) namesAndData[i + 1]);
                z.closeEntry();
            }
        }
        return bos.toByteArray();
    }

    private static String repeat(String s, int times) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < times; i++) sb.append(s);
        return sb.toString();
    }

    private static BufferedReader reader(String... lines) {
        return new BufferedReader(new StringReader(String.join("\n", lines)));
    }

    private static Set<String> values(List<ThreatEntry> entries) {
        Set<String> out = new HashSet<>();
        for (ThreatEntry e : entries) out.add(e.getValue());
        return out;
    }

    private static Map<String, String> asMap(List<ThreatEntry> entries) {
        Map<String, String> out = new HashMap<>();
        for (ThreatEntry e : entries) out.put(e.getValue(), e.getLabel());
        return out;
    }

    /** Entrega 1 byte por leitura, para testar padrões que caem na divisa entre leituras. */
    private static final class OneByteStream extends FilterInputStream {
        OneByteStream(InputStream input) {
            super(input);
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            return super.read(b, off, Math.min(1, len));
        }
    }

    // ------------------------------------------------------------ hashes

    @Test
    public void hashesAreCorrectInOnePass() throws IOException {
        FileScanner.Result r = new FileScanner().scan(new ByteArrayInputStream(EICAR));
        assertEquals(EICAR_SHA256, r.getHashes().getSha256());
        assertEquals(EICAR_SHA1, r.getHashes().getSha1());
        assertEquals(EICAR_MD5, r.getHashes().getMd5());
        assertEquals(68L, r.getSize());
    }

    @Test
    public void knownHashIsCritical() throws IOException {
        FileAnalysis a = analyze("teste.txt", EICAR);
        assertEquals(Verdict.PERIGOSO, a.getVerdict());
        assertTrue(finding(a, "HASH_MATCH").getDetail().contains("EICAR"));
        // sem a base, ainda é reconhecido pela assinatura de teste
        FileAnalysis semBase = new FileAnalyzer().analyze("x.com", new ByteArrayInputStream(EICAR));
        assertTrue(codes(semBase).contains("EICAR"));
    }

    @Test
    public void markersAcrossReadBoundaries() throws IOException {
        byte[] pdf = utf8("%PDF-1.7\n1 0 obj << /OpenAction 2 0 R >> endobj 2 0 obj << /S /JavaScript /JS (app.alert(1)) >>");
        FileScanner.Result r = new FileScanner().scan(new OneByteStream(new ByteArrayInputStream(pdf)));
        assertTrue(r.has(FileScanner.PDF_JAVASCRIPT));
        assertTrue(r.has(FileScanner.PDF_JS));
        assertTrue(r.has(FileScanner.PDF_OPENACTION));
    }

    @Test
    public void scanReportsProgressAndCanBeCancelled() throws IOException {
        byte[] big = new byte[2_500_000];
        long[] last = {0};
        int[] calls = {0};
        FileScanner.Result r = new FileScanner().scan(new ByteArrayInputStream(big), read -> {
            last[0] = read;
            calls[0]++;
        }, () -> false);
        assertEquals(2_500_000L, r.getSize());
        assertEquals(2_500_000L, last[0]);
        assertTrue(calls[0] >= 2);

        try {
            new FileScanner().scan(new ByteArrayInputStream(big), read -> { }, () -> true);
            throw new AssertionError("a leitura deveria ter sido cancelada");
        } catch (CancellationException expected) {
            // certo: a leitura parou
        }
    }

    // ------------------------------------------------------------ tipos e disfarces

    @Test
    public void disguisedExecutable() throws IOException {
        byte[] exe = concat(bytes(0x4D, 0x5A, 0x90, 0), new byte[200]);
        FileAnalysis a = analyze("fatura.pdf", exe);
        assertEquals(RealType.PE_EXE, a.getRealType());
        assertEquals(Verdict.PERIGOSO, a.getVerdict());
        assertTrue(codes(a).contains("DISGUISED_EXECUTABLE"));
    }

    @Test
    public void apkDetectedEvenWithWrongName() throws IOException {
        byte[] apk = zip("AndroidManifest.xml", new byte[50], "classes.dex", utf8("dex\n035"), "res/x.png", new byte[10]);
        assertEquals(RealType.APK, analyze("app.apk", apk).getRealType());
        assertEquals(Verdict.SUSPEITO, analyze("app.apk", apk).getVerdict());
        FileAnalysis disguised = analyze("comprovante.jpg", apk);
        assertEquals(Verdict.PERIGOSO, disguised.getVerdict());
    }

    @Test
    public void doubleExtension() throws IOException {
        assertTrue(codes("boleto.pdf.apk", new byte[10]).contains("DOUBLE_EXTENSION"));
        assertTrue(codes("foto.jpg        .exe", new byte[10]).contains("DOUBLE_EXTENSION"));
        assertFalse(codes("relatorio.2024.pdf", utf8("%PDF-1.4")).contains("DOUBLE_EXTENSION"));
        assertFalse(codes("app-v1.2.apk", new byte[10]).contains("DOUBLE_EXTENSION"));
        // U+202E inverte a direção do texto: na tela, "fatura" + "fdp.exe" aparece como "faturaexe.pdf"
        assertTrue(codes("fatura‮fdp.exe", new byte[10]).contains("RTLO_NAME"));
    }

    @Test
    public void officeMacros() throws IOException {
        byte[] docm = zip("[Content_Types].xml", new byte[5], "word/document.xml", new byte[5],
                "word/vbaProject.bin", new byte[20]);
        FileAnalysis a = analyze("contrato.docx", docm);
        assertEquals(RealType.OOXML, a.getRealType());
        assertEquals(Severity.ALTO, finding(a, "OFFICE_MACRO").getSeverity()); // .docx não deveria ter macro
        assertEquals(Severity.MEDIO, finding(analyze("planilha.xlsm", docm), "OFFICE_MACRO").getSeverity());

        byte[] clean = zip("[Content_Types].xml", new byte[5], "word/document.xml", new byte[5]);
        assertEquals(Verdict.SEM_SINAIS, analyze("contrato.docx", clean).getVerdict());

        byte[] ole = concat(bytes(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1), new byte[500],
                "_VBA_PROJECT".getBytes(StandardCharsets.UTF_16LE));
        assertTrue(codes("antigo.doc", ole).contains("OFFICE_MACRO"));
    }

    @Test
    public void pdfJavascript() throws IOException {
        byte[] pdf = utf8("%PDF-1.7\n<< /OpenAction << /S /JavaScript /JS (this.exportDataObject()) >> >>");
        FileAnalysis a = analyze("documento.pdf", pdf);
        assertEquals(Severity.ALTO, finding(a, "PDF_JAVASCRIPT").getSeverity());
        byte[] plain = utf8("%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj");
        assertEquals(Verdict.SEM_SINAIS, analyze("documento.pdf", plain).getVerdict());
    }

    @Test
    public void zipContents() throws IOException {
        byte[] z = zip("leia.txt", new byte[5], "nota_fiscal.pdf.exe", bytes(0x4D, 0x5A));
        FileAnalysis a = analyze("nota.zip", z);
        assertTrue(codes(a).contains("ZIP_HAS_EXECUTABLE"));
        assertEquals(Verdict.PERIGOSO, a.getVerdict());

        // marca o primeiro item como protegido por senha (bit 0 das flags, posição 6 do cabeçalho)
        byte[] enc = zip("documento.pdf", new byte[30]);
        enc[6] = (byte) (enc[6] | 1);
        assertTrue(codes("documento.zip", enc).contains("ZIP_ENCRYPTED"));
    }

    @Test
    public void htmlPretendingToBePdf() throws IOException {
        byte[] html = utf8("<!DOCTYPE html><html><body><form>Senha</form></body></html>");
        assertTrue(codes("boleto.pdf", html).contains("DISGUISED_HTML"));
    }

    @Test
    public void ordinaryFilesHaveNoRisk() throws IOException {
        byte[] png = concat(bytes(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A), new byte[100]);
        assertEquals(Verdict.SEM_SINAIS, analyze("foto.png", png).getVerdict());
        assertEquals(Verdict.SEM_SINAIS, analyze("notas.txt", utf8("Lista de compras\narroz\nfeijão")).getVerdict());
        assertEquals(RealType.TEXT, analyze("notas.txt", utf8("abc")).getRealType());
    }

    @Test
    public void detectsCommonFileTypes() throws IOException {
        assertEquals(RealType.RAR, analyze("a.rar", concat(bytes(0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00), new byte[20])).getRealType());
        assertEquals(RealType.JPEG, analyze("a.jpg", concat(bytes(0xFF, 0xD8, 0xFF, 0xE0), new byte[20])).getRealType());
        assertEquals(RealType.ELF, analyze("a.bin", concat(bytes(0x7F, 0x45, 0x4C, 0x46), new byte[20])).getRealType());
        assertEquals(RealType.SVG, analyze("a.svg", utf8("<?xml version=\"1.0\"?><svg xmlns=\"x\"></svg>")).getRealType());
        assertEquals(RealType.EMPTY, analyze("vazio.txt", new byte[0]).getRealType());
        assertTrue(codes("imagem.svg", utf8("<svg><script>alert(1)</script></svg>")).contains("SVG_SCRIPT"));
    }

    // ------------------------------------------------------------ importação

    @Test
    public void importHashesInSeveralFormats() throws IOException {
        ImportResult r = ListImporter.parseHashes(reader(
                "# MalwareBazaar recent",
                "# \"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"sha1_hash\",\"reporter\",\"file_name\",\"file_type_guess\",\"mime_type\",\"signature\",\"clamav\",\"vtpercent\",\"imphash\"",
                "\"2026-10-01 10:00:00\",\"" + repeat("a", 64) + "\",\"" + repeat("b", 32) + "\",\"" + repeat("c", 40)
                        + "\",\"x\",\"f.exe\",\"exe\",\"app/x\",\"AgentTesla\",\"n/a\",\"n/a\",\"" + repeat("f", 32) + "\"",
                repeat("D", 64),
                repeat("e", 32) + "  ; comentário",
                "linha inválida",
                repeat("a", 64)));
        assertEquals(5, r.getHashes().size());
        assertEquals("AgentTesla", r.getHashes().get(0).getLabel());
        assertTrue(values(r.getHashes()).contains(repeat("d", 64)));
        assertFalse("imphash não é hash de arquivo", values(r.getHashes()).contains(repeat("f", 32)));
        assertEquals(1, r.getSkippedLines());
    }

    @Test
    public void importDomainsInSeveralFormats() throws IOException {
        ImportResult r = ListImporter.parseDomainsAndUrls(reader(
                "[Adblock Plus 2.0]",
                "! comentário",
                "# comentário",
                "0.0.0.0 golpe-um.com",
                "127.0.0.1 localhost",
                "127.0.0.1\tgolpe-dois.net # tab",
                "||golpe-tres.org^$third-party",
                "@@||exemplo-permitido.com^",
                "golpe-quatro.xyz",
                "*.golpe-cinco.top",
                "http://golpe-seis.shop/login/index.php",
                "https://drive.google.com/uc?id=abc123",
                "http://45.10.20.30:8080/bins/x86",
                "https://golpe-sete.com/",
                "texto qualquer"));
        Set<String> d = values(r.getDomains());
        assertEquals(
                new HashSet<>(Arrays.asList("golpe-um.com", "golpe-dois.net", "golpe-tres.org", "golpe-quatro.xyz",
                        "golpe-cinco.top", "golpe-seis.shop", "45.10.20.30", "golpe-sete.com")),
                d);
        Set<String> u = values(r.getUrls());
        assertTrue(u.contains("golpe-seis.shop/login/index.php"));
        assertTrue(u.contains("drive.google.com/uc?id=abc123")); // só o endereço exato: Google Drive não é bloqueado
        assertFalse(d.contains("drive.google.com"));
        assertEquals(2, r.getSkippedLines()); // "localhost" e "texto qualquer"
    }

    @Test
    public void importUrlhausCsv() throws IOException {
        ImportResult r = ListImporter.parseDomainsAndUrls(reader(
                "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter",
                "\"123\",\"2026-10-01 10:00:00\",\"http://golpe.example.net/a.apk\",\"online\",\"2026-10-01\","
                        + "\"malware_download\",\"apk\",\"https://urlhaus.abuse.ch/url/123/\",\"x\""));
        assertEquals(1, r.getUrls().size());
        assertEquals("golpe.example.net/a.apk", r.getUrls().get(0).getValue());
        assertEquals("malware_download", r.getUrls().get(0).getLabel());
    }

    @Test
    public void importedUrlsMatchAnalyzer() throws IOException {
        ImportResult r = ListImporter.parseDomainsAndUrls(reader("http://Site-Invadido.com.br/wp/boleto.php?id=1", ""));
        ThreatLookup lookup = new InMemoryThreatLookup(asMap(r.getDomains()), asMap(r.getUrls()), null);
        UrlAnalysis a = new UrlAnalyzer(lookup).analyze("https://site-invadido.com.br/wp/boleto.php?id=1");
        boolean blocked = false;
        for (Finding f : a.getFindings()) {
            if (f.getCode().equals("BLOCKLIST")) blocked = true;
        }
        assertTrue(blocked);
    }

    @Test
    public void importStopsAtTheLimit() throws IOException {
        ImportResult r = ListImporter.parseDomainsAndUrls(reader("um.example.com", "dois.example.com", "tres.example.com"), 2);
        assertEquals(2, r.getDomains().size());
    }

    // ------------------------------------------------------------ base embutida

    /** Garante que os arquivos em assets/base (gerados por tools/atualizar_base.py) são lidos sem erro. */
    @Test
    public void bundledAssetsParse() throws IOException {
        File dir = null;
        for (String path : Arrays.asList("src/main/assets/base", "app/src/main/assets/base")) {
            if (new File(path).isDirectory()) dir = new File(path);
        }
        if (dir == null) return; // executado fora do projeto

        File[] all = dir.listFiles();
        assertTrue("não foi possível listar " + dir.getPath(), all != null);
        int lists = 0;
        int hashes = 0;
        for (File f : all) {
            String name = f.getName();
            if (!name.endsWith(".txt") && !name.endsWith(".csv")) continue;
            lists++;
            ImportResult r;
            try (BufferedReader in = new BufferedReader(
                    new InputStreamReader(Files.newInputStream(f.toPath()), StandardCharsets.UTF_8))) {
                r = name.startsWith("hashes_") ? ListImporter.parseHashes(in) : ListImporter.parseDomainsAndUrls(in);
            }
            assertTrue(name + " está vazio", r.getTotal() > 0);
            hashes += r.getHashes().size();
            if (name.equals("hashes_padrao.txt")) {
                String label = asMap(r.getHashes()).get(EICAR_SHA256);
                assertTrue("EICAR ausente de " + name, label != null && label.startsWith("EICAR"));
            }
        }
        assertTrue("nenhuma lista em " + dir.getPath(), lists > 0);
        assertTrue(hashes >= 3);
    }
}
