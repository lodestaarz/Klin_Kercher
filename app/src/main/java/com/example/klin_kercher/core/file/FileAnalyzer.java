package com.example.klin_kercher.core.file;

import com.example.klin_kercher.core.Finding;
import com.example.klin_kercher.core.InMemoryThreatLookup;
import com.example.klin_kercher.core.Severity;
import com.example.klin_kercher.core.Strings;
import com.example.klin_kercher.core.ThreatLookup;
import com.example.klin_kercher.core.ThreatMatch;
import com.example.klin_kercher.core.Verdict;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.LongConsumer;

/**
 * Verifica um arquivo no aparelho: compara os hashes com a base local e procura sinais
 * de arquivo perigoso. Não é um antivírus completo: não executa nem descompacta o arquivo.
 */
public final class FileAnalyzer {

    // Caracteres invisíveis que mudam a direção do texto e fazem "fdp.exe" aparecer como "exe.pdf"
    private static final char RIGHT_TO_LEFT_OVERRIDE = '‮';
    private static final char LEFT_TO_RIGHT_OVERRIDE = '‭';
    private static final char LEFT_TO_RIGHT_ISOLATE = '⁦';
    private static final char RIGHT_TO_LEFT_ISOLATE = '⁧';

    /** Extensões do Office que, por definição, não deveriam conter macros. */
    private static final Set<String> MACRO_FREE_EXTENSIONS = Strings.setOf("docx", "xlsx", "pptx", "dotx", "ppsx");

    /** Arquivos de apoio comuns dentro de ZIPs legítimos, que não contam como "programa dentro". */
    private static final Set<String> HARMLESS_INNER_EXTENSIONS = Strings.setOf("bin", "so", "dll", "sh");

    private final ThreatLookup lookup;
    private final FileScanner scanner;

    /** Analisador sem base local: só as verificações do próprio arquivo. */
    public FileAnalyzer() {
        this(InMemoryThreatLookup.EMPTY);
    }

    public FileAnalyzer(ThreatLookup lookup) {
        this(lookup, new FileScanner());
    }

    public FileAnalyzer(ThreatLookup lookup, FileScanner scanner) {
        this.lookup = lookup;
        this.scanner = scanner;
    }

    public FileAnalysis analyze(String fileName, InputStream input) throws IOException {
        return evaluate(fileName, scanner.scan(input));
    }

    /**
     * @param onProgress chamado com o total de bytes lidos
     * @param isCancelled permite interromper a leitura (ver {@link FileScanner#scan})
     */
    public FileAnalysis analyze(String fileName, InputStream input, LongConsumer onProgress,
                                BooleanSupplier isCancelled) throws IOException {
        return evaluate(fileName, scanner.scan(input, onProgress, isCancelled));
    }

    /** Tira as conclusões a partir do que o {@link FileScanner} apurou. */
    public FileAnalysis evaluate(String fileName, FileScanner.Result scan) {
        List<Finding> findings = new ArrayList<>();
        List<String> zipEntries = scan.getZipEntries();
        RealType realType = FileTypeDetector.detect(scan.getHeader(), zipEntries);
        String ext = FileTypeDetector.extensionOf(fileName);
        FileCategory claimed = FileTypeDetector.EXTENSION_CATEGORY.get(ext);

        // 1) Base local de hashes
        ThreatMatch match = lookup.matchHash(scan.getHashes());
        if (match != null) {
            String label = Strings.isNullOrBlank(match.getLabel()) ? "" : " Identificado como: " + match.getLabel() + ".";
            String source = match.getSource() == null ? "" : " Fonte: " + match.getSource() + ".";
            findings.add(new Finding(
                    "HASH_MATCH", Severity.CRITICO,
                    "Arquivo conhecido como malicioso",
                    "A impressão digital (hash) deste arquivo está na base local de ameaças." + label + source));
        }
        if (scan.has(FileScanner.EICAR) && match == null) {
            findings.add(new Finding(
                    "EICAR", Severity.CRITICO,
                    "Arquivo de teste de antivírus (EICAR)",
                    "Este arquivo contém a assinatura de teste EICAR. Ele é inofensivo, mas todo antivírus deve acusá-lo."));
        }

        // 2) Nome do arquivo
        nameChecks(fileName, findings);

        // 3) Nome x conteúdo
        boolean disguisedExecutable = false;
        boolean disguisedHtml = false;
        FileCategory real = realType.getCategory();
        if (claimed != null && real != FileCategory.UNKNOWN && claimed != real) {
            boolean officeZip = realType == RealType.OOXML && claimed == FileCategory.ARCHIVE;
            boolean textAsDocument = realType == RealType.TEXT && claimed == FileCategory.DOCUMENT;
            if (real == FileCategory.EXECUTABLE) {
                disguisedExecutable = true;
                findings.add(new Finding(
                        "DISGUISED_EXECUTABLE", Severity.ALTO,
                        "Programa disfarçado de ." + ext,
                        "O nome diz que é " + claimed.getLabel() + " (." + ext + "), mas o conteúdo é: "
                                + realType.getLabel() + ". Esse disfarce é típico de vírus. Não abra nem instale."));
            } else if (real == FileCategory.WEB && claimed == FileCategory.DOCUMENT) {
                disguisedHtml = true;
                findings.add(new Finding(
                        "DISGUISED_HTML", Severity.MEDIO,
                        "Não é um ." + ext + ": é uma página da web",
                        "Páginas salvas como anexo são usadas para imitar telas de login de bancos e e-mail. "
                                + "Não digite senhas se ela abrir."));
            } else if (claimed != FileCategory.EXECUTABLE && !officeZip && !textAsDocument) {
                // (um nome de programa com conteúdo inofensivo não é um disfarce perigoso)
                findings.add(new Finding(
                        "TYPE_MISMATCH", Severity.BAIXO,
                        "Extensão não corresponde ao conteúdo",
                        "O nome indica " + claimed.getLabel() + " (." + ext + "), mas o arquivo é: "
                                + realType.getLabel() + "."));
            }
        }

        // 4) Tipos que merecem atenção por si só
        if (!disguisedExecutable) {
            switch (realType) {
                case APK:
                    findings.add(new Finding(
                            "APK", Severity.MEDIO,
                            "Instalador de aplicativo (APK)",
                            "Só instale se você mesmo baixou de uma fonte confiável. Bancos, lojas e órgãos do governo "
                                    + "nunca mandam aplicativo por mensagem ou e-mail."));
                    break;
                case PE_EXE:
                case MACHO:
                    findings.add(new Finding(
                            "DESKTOP_EXECUTABLE", Severity.MEDIO,
                            "Programa de computador",
                            realType.getLabel()
                                    + ". Não funciona no celular; se veio por mensagem, não repasse nem abra no computador."));
                    break;
                case DEX:
                case ELF:
                case SCRIPT:
                case JAR:
                    findings.add(new Finding(
                            "EXECUTABLE_CODE", Severity.MEDIO,
                            "Contém código executável",
                            realType.getLabel() + ". Arquivos assim podem executar ações no aparelho."));
                    break;
                case LNK:
                    findings.add(new Finding(
                            "LNK", Severity.ALTO,
                            "Atalho do Windows",
                            "Atalhos (.lnk) recebidos por e-mail ou mensagem são usados para executar comandos escondidos."));
                    break;
                default:
                    break;
            }
        }

        // 5) Macros do Office
        boolean ooxmlMacro = false;
        boolean xlmMacro = false;
        for (String entry : zipEntries) {
            if (Strings.lower(entry).endsWith("vbaproject.bin")) ooxmlMacro = true;
            if (entry.startsWith("xl/macrosheets/")) xlmMacro = true;
        }
        boolean oleMacro = realType == RealType.OLE
                && (scan.has(FileScanner.VBA_PROJECT_OLE) || scan.has(FileScanner.MACROS_OLE));
        if (ooxmlMacro || xlmMacro || oleMacro) {
            boolean macroFreeExt = MACRO_FREE_EXTENSIONS.contains(ext);
            findings.add(new Finding(
                    "OFFICE_MACRO", macroFreeExt || xlmMacro ? Severity.ALTO : Severity.MEDIO,
                    xlmMacro ? "Planilha com macros antigas (Excel 4.0)" : "Documento com macros",
                    (macroFreeExt ? "Arquivos ." + ext + " não deveriam ter macros, mas este tem. " : "")
                            + "Macros podem instalar vírus. Se abrir, NÃO clique em \"Habilitar conteúdo\" ou \"Habilitar macros\"."));
        }

        // 6) PDF
        if (realType == RealType.PDF) {
            if (scan.has(FileScanner.PDF_LAUNCH)) {
                findings.add(new Finding(
                        "PDF_LAUNCH", Severity.ALTO,
                        "PDF tenta abrir outro programa",
                        "O PDF contém o comando /Launch, que pede para executar um arquivo ou programa."));
            }
            if (scan.has(FileScanner.PDF_JAVASCRIPT) || scan.has(FileScanner.PDF_JS)) {
                boolean runsOnOpen = scan.has(FileScanner.PDF_OPENACTION);
                findings.add(new Finding(
                        "PDF_JAVASCRIPT", runsOnOpen ? Severity.ALTO : Severity.MEDIO,
                        runsOnOpen ? "PDF executa código ao ser aberto" : "PDF com JavaScript",
                        "Documentos comuns não precisam de JavaScript. Isso é usado para explorar falhas em leitores de PDF."));
            }
            if (scan.has(FileScanner.PDF_EMBEDDED)) {
                findings.add(new Finding(
                        "PDF_EMBEDDED", Severity.BAIXO,
                        "PDF com outro arquivo dentro",
                        "O PDF traz um anexo embutido. Não abra o anexo se não souber o que é."));
            }
        }

        // 7) Conteúdo de ZIP comum
        if (realType == RealType.ZIP) {
            List<String> programs = new ArrayList<>();
            String innerDouble = null;
            for (String entry : zipEntries) {
                String name = Strings.substringAfterLast(entry, '/');
                String x = FileTypeDetector.extensionOf(name);
                if (FileTypeDetector.EXTENSION_CATEGORY.get(x) == FileCategory.EXECUTABLE
                        && !HARMLESS_INNER_EXTENSIONS.contains(x)) {
                    programs.add(name);
                }
                if (innerDouble == null && doubleExtension(name) != null) innerDouble = name;
            }
            if (!programs.isEmpty()) {
                String shown = String.join(", ", programs.subList(0, Math.min(3, programs.size())));
                String more = programs.size() > 3 ? " e mais " + (programs.size() - 3) : "";
                findings.add(new Finding(
                        "ZIP_HAS_EXECUTABLE", Severity.ALTO,
                        "Arquivo compactado com programa dentro",
                        "Contém: " + shown + more + ". Vírus costumam chegar assim, dentro de um .zip."));
            } else if (innerDouble != null) {
                findings.add(new Finding(
                        "ZIP_DOUBLE_EXTENSION", Severity.ALTO,
                        "Arquivo interno com extensão dupla",
                        "Dentro do ZIP há \"" + innerDouble + "\", que finge ser outro tipo de arquivo."));
            }
            if (scan.isZipEncrypted()) {
                findings.add(new Finding(
                        "ZIP_ENCRYPTED", Severity.MEDIO,
                        "Compactado com senha",
                        "Não é possível ver o que há dentro. Golpistas mandam .zip com senha justamente para escapar dos antivírus."));
            }
        }

        // 8) Páginas da web e SVG com código
        if (realType == RealType.SVG && scan.has(FileScanner.HTML_SCRIPT)) {
            findings.add(new Finding(
                    "SVG_SCRIPT", Severity.MEDIO,
                    "Imagem SVG com código",
                    "Esta imagem contém JavaScript. SVGs assim são usados para abrir páginas falsas."));
        } else if (realType == RealType.HTML && !disguisedHtml) {
            findings.add(new Finding(
                    "HTML_FILE", Severity.BAIXO,
                    "Página da web salva em arquivo",
                    "Se recebeu como anexo, cuidado: é um jeito comum de mostrar uma tela de login falsa."));
        }

        if (scan.getSize() == 0) {
            findings.add(new Finding("EMPTY", Severity.INFO, "Arquivo vazio", "O arquivo não tem conteúdo."));
        }

        List<Finding> sorted = new ArrayList<>(findings);
        Collections.sort(sorted, (a, b) -> b.getSeverity().compareTo(a.getSeverity()));
        return new FileAnalysis(fileName, scan.getSize(), scan.getHashes(), realType, ext,
                Collections.unmodifiableList(sorted), Verdict.from(findings), zipEntries.size());
    }

    private static void nameChecks(String fileName, List<Finding> out) {
        if (fileName.indexOf(RIGHT_TO_LEFT_OVERRIDE) >= 0 || fileName.indexOf(LEFT_TO_RIGHT_OVERRIDE) >= 0
                || fileName.indexOf(LEFT_TO_RIGHT_ISOLATE) >= 0 || fileName.indexOf(RIGHT_TO_LEFT_ISOLATE) >= 0) {
            out.add(new Finding(
                    "RTLO_NAME", Severity.ALTO,
                    "Nome com caractere invisível que inverte o texto",
                    "O nome usa um caractere especial que faz \"fdp.exe\" aparecer como \"exe.pdf\". É truque de vírus."));
        }
        DoubleExtension dbl = doubleExtension(fileName);
        if (dbl != null) {
            FileCategory fakeCategory = FileTypeDetector.EXTENSION_CATEGORY.get(dbl.getFake());
            out.add(new Finding(
                    "DOUBLE_EXTENSION", Severity.ALTO,
                    "Extensão dupla: parece ." + dbl.getFake() + ", mas é ." + dbl.getReal(),
                    "O nome \"" + Strings.trim(fileName) + "\" tenta parecer "
                            + (fakeCategory != null ? fakeCategory.getLabel() : "outro tipo") + ", "
                            + "mas o que vale é a última extensão (." + dbl.getReal() + "). Ex.: boleto.pdf.apk é um aplicativo."));
        }
    }

    /** As duas últimas extensões de um nome como "boleto.pdf.apk". */
    public static final class DoubleExtension {
        private final String fake;
        private final String real;

        DoubleExtension(String fake, String real) {
            this.fake = fake;
            this.real = real;
        }

        /** A extensão que o nome finge ter ("pdf"). */
        public String getFake() {
            return fake;
        }

        /** A extensão que vale de verdade ("apk"). */
        public String getReal() {
            return real;
        }
    }

    /**
     * Reconhece nomes como "boleto.pdf.apk" ou "foto.jpg      .exe": uma extensão inofensiva
     * seguida de uma de programa. Retorna null se o nome não for assim.
     */
    public static DoubleExtension doubleExtension(String name) {
        String clean = Strings.trim(name).replace(RIGHT_TO_LEFT_OVERRIDE, ' ').replace(LEFT_TO_RIGHT_OVERRIDE, ' ');
        List<String> parts = Strings.split(clean, '.');
        if (parts.size() < 3) return null;
        String real = Strings.lower(Strings.trim(parts.get(parts.size() - 1)));
        String fake = Strings.lower(Strings.trim(parts.get(parts.size() - 2)));
        if (FileTypeDetector.EXTENSION_CATEGORY.get(real) != FileCategory.EXECUTABLE) return null;
        FileCategory fakeCategory = FileTypeDetector.EXTENSION_CATEGORY.get(fake);
        if (fakeCategory == null || fakeCategory == FileCategory.EXECUTABLE) return null;
        return new DoubleExtension(fake, real);
    }
}
