package com.example.klin_kercher.core;

/**
 * Um sinal encontrado durante a análise.
 *
 * Este pacote (core) é Java puro: não usa nenhuma API do Android,
 * por isso pode ser testado com JUnit comum (app/src/test).
 */
public final class Finding {

    private final String code;
    private final Severity severity;
    private final String title;
    private final String detail;

    /**
     * @param code identificador estável (útil em testes e para traduções futuras)
     * @param title frase curta mostrada em destaque
     * @param detail explicação em linguagem simples
     */
    public Finding(String code, Severity severity, String title, String detail) {
        this.code = code;
        this.severity = severity;
        this.title = title;
        this.detail = detail;
    }

    public String getCode() {
        return code;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getTitle() {
        return title;
    }

    public String getDetail() {
        return detail;
    }

    @Override
    public String toString() {
        return code + "(" + severity + "): " + title;
    }
}
