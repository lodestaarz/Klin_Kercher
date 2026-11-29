package com.example.klin_kercher.core.file;

/** Tipo real do arquivo, descoberto pelo conteúdo (assinatura nos primeiros bytes). */
public enum RealType {
    APK("Aplicativo Android (APK)", FileCategory.EXECUTABLE),
    DEX("Código de aplicativo Android (DEX)", FileCategory.EXECUTABLE),
    JAR("Programa Java (JAR)", FileCategory.EXECUTABLE),
    PE_EXE("Programa do Windows (EXE/DLL)", FileCategory.EXECUTABLE),
    ELF("Programa Linux/Android nativo (ELF)", FileCategory.EXECUTABLE),
    MACHO("Programa do macOS/iOS", FileCategory.EXECUTABLE),
    SCRIPT("Script executável", FileCategory.EXECUTABLE),
    LNK("Atalho do Windows (LNK)", FileCategory.EXECUTABLE),
    PDF("Documento PDF", FileCategory.DOCUMENT),
    OOXML("Documento do Office (docx/xlsx/pptx)", FileCategory.DOCUMENT),
    OLE("Documento do Office antigo (doc/xls/ppt)", FileCategory.DOCUMENT),
    ODF("Documento OpenDocument", FileCategory.DOCUMENT),
    RTF("Documento RTF", FileCategory.DOCUMENT),
    TEXT("Texto", FileCategory.DOCUMENT),
    HTML("Página da web (HTML)", FileCategory.WEB),
    SVG("Imagem SVG", FileCategory.WEB),
    PNG("Imagem PNG", FileCategory.IMAGE),
    JPEG("Imagem JPEG", FileCategory.IMAGE),
    GIF("Imagem GIF", FileCategory.IMAGE),
    WEBP("Imagem WebP", FileCategory.IMAGE),
    BMP("Imagem BMP", FileCategory.IMAGE),
    HEIF("Imagem HEIC/HEIF", FileCategory.IMAGE),
    MP4("Vídeo MP4/MOV", FileCategory.MEDIA),
    MP3("Áudio MP3", FileCategory.MEDIA),
    OGG("Áudio OGG/Opus", FileCategory.MEDIA),
    WAV("Áudio WAV", FileCategory.MEDIA),
    MKV("Vídeo MKV/WebM", FileCategory.MEDIA),
    ZIP("Arquivo ZIP", FileCategory.ARCHIVE),
    RAR("Arquivo RAR", FileCategory.ARCHIVE),
    SEVEN_ZIP("Arquivo 7-Zip", FileCategory.ARCHIVE),
    GZIP("Arquivo GZIP", FileCategory.ARCHIVE),
    EMPTY("Arquivo vazio", FileCategory.UNKNOWN),
    UNKNOWN("Tipo não identificado", FileCategory.UNKNOWN);

    private final String label;
    private final FileCategory category;

    RealType(String label, FileCategory category) {
        this.label = label;
        this.category = category;
    }

    public String getLabel() {
        return label;
    }

    public FileCategory getCategory() {
        return category;
    }
}
