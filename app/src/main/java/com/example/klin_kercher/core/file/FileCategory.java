package com.example.klin_kercher.core.file;

/** Grupo de tipos de arquivo, usado para comparar o que o nome promete com o que o arquivo é. */
public enum FileCategory {
    EXECUTABLE("programa ou aplicativo"),
    DOCUMENT("documento"),
    IMAGE("imagem"),
    MEDIA("áudio ou vídeo"),
    ARCHIVE("arquivo compactado"),
    WEB("página da web"),
    UNKNOWN("desconhecido");

    private final String label;

    FileCategory(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }
}
